#include "StdAfx.h"
#include "TCPTransport.h"
#include "TCPConnection.h"
#include "TCPConnTable.h"
#include "TxContext.h"
#include "RxContext.h"
#include "../SIPStackImpl.h"

namespace SIP { namespace impl {

// static flag
bool TCPTransport::isFirst = false;

/* Only outgoing variant, used for TLS on Windows
TCPTransport::TCPTransport( SIPTxPointImpl &p ) throw (IOException)
: txPoint(p), trans(Transport::TLS_TCP), m_socket(INVALID_SOCKET), closing(false)
#ifdef WINDOWS
	, hNetworkEvents( INVALID_HANDLE_VALUE )
#endif
{
}*/

bool
TCPTransport::openConnection( const URI &targetHost, ConnectionHandler &h )
	throw (IOException)
{
	// keep it?
	// this->connHandler = &h;

	Hop target( targetHost );
	SocketAddress peer;
	target.toSockAddress( peer );
	TCPConnection &c = this->openConnectionInternal( peer, &h );
	return c.connected;
}

TCPConnection& 
TCPTransport::openConnectionInternal( const SocketAddress &to, 
									 ConnectionHandler *h ) 
	throw (IOException)
{
	return ConnectionTable::findOrOpen( to, *this, h, this->trans );
}

void 
TCPTransport::onConnectionClosed( TCPConnection &c )
{
	TraceEx( "onConnectionClosed c=%p", &c );
	ConnectionTable::onClosed( c );
}

// virtual
unsigned
TCPTransport::doSendReq( SIPRequest &r, TxContext &tx ) 
	throw (IOException,ParseException,NeedMoreBufferException)
{
	// need a Content-Length for TCP / TLS
	using RFC3261::ContentLengthHeader;
	
	ContentLengthHeader* cur = r.getContentLengthHeader();
	
	// if (cur) cur->setSerialize( false );	// temporarily suppress, but dont remove! does not work well
	
	ContentLengthHeader cl( cur ? cur->getValue() : 0 );
	if (!cur) {
		r.prependHeader( cl );	// *always* put it first, replace if already present does not work well
	}

	// Testing connection reuse (alias)
	Param alias( "alias" );

	// Dont add it for ACK: my reuse impl will only accept upon 2xx response
	if (r.getMethodToken() != M_ACK ) {
		// can be already there, eg in case of auth challenge or CANCEL
		r.getFirstViaHeader().addParameter( alias, false );

		// can happen in case of CANCEL
		// assert( !r.getFirstViaHeader().hasName("v") );	// indirect way to check == generated
	}
	return this->doSendInternal( r, tx, r.firstLine, 0 );
}

// virtual
unsigned
TCPTransport::doSendRes( SIPResponse &r, TxContext &tx ) 
	throw (IOException,ParseException,BadResponse,NeedMoreBufferException)
{
	// need a Content-Length for TCP / TLS	
	using RFC3261::ContentLengthHeader;
	ContentLengthHeader* cur = r.getContentLengthHeader();
	if (cur) r.removeHeader( *cur );
	ContentLengthHeader cl( cur ? cur->getValue() : 0 );	
	r.prependHeader( cl );	// *always* put it first, replace if already present
	return this->doSendInternal( r, tx, r.firstLine, 0 );
}

unsigned
TCPTransport::doSendInternal( SIPMessage &r, TxContext &tx, 
							 Header *h, unsigned nbytes, TOKEN prevType )
	throw (IOException,NeedMoreBufferException)
{
	// tx.lp = this;
	bool backupTried = false;
	char *extra = 0;			// allocated on demand
	unsigned bytesInBuf = 0;
	do {
		try {
			TCPConnection &c = this->openConnectionInternal( tx.addr, 0 );

			/// @todo Move this logic to parent class, then use too for UDP responses

			char *buf = tx.startOfMessage();
			unsigned bufsize = tx.bufsize;
	again:
			try {
				while (h) {
					unsigned n = h->serialize( &buf[ nbytes ], bufsize - nbytes, prevType );
					nbytes += n;
					prevType = h->getType();
					h = h->getNext();
				}
			} catch (NeedMoreBufferException &) {
				char *e = new char[ nbytes ];
				if (extra) {
					::memcpy( e, extra, nbytes - bytesInBuf );
					delete [] extra;
				} else bytesInBuf = nbytes;
				extra = e;
				buf = extra - nbytes;
				bufsize = 2*nbytes;				
				goto again;
			}
		
			// append unparsed parts, if any
			util::string rest;
			if (r.rx) {
				rest = r.rx->getUnparsedPart();
			} else {

				// write end-of-headers, always +4 room
				::memcpy( &buf[nbytes], "\r\n\r\n", 4 );
				nbytes += 4;
			
				rest = r.body;
			}

			int limit = bufsize - nbytes;
			if (extra) {
				nbytes += (int) rest.getAsCStr( &buf[nbytes], limit );
				tx.msgsize = bytesInBuf;
				tx.excess.set1( extra, nbytes - bytesInBuf );
			} else {

				tx.msgsize = nbytes;

				// See if we need to send in two parts				
				if (rest.getLength() <= limit) {
					tx.msgsize += (int) rest.getAsCStr( &buf[nbytes], limit );					
				} else {
					tx.excess = rest.getIndependentCopy();
				}
			}
			return c.send( tx );
		} catch (IOException &ioe) {
			// IOException, try backup for requests
			if ( r.isRequest() ) {
				if (!backupTried) {
					SIPMessage::TYPE ty = ((SIPRequest&)r).getType();
					if ( txPoint.app.getBackupAddress( ty, &tx.addr ) ) {
						backupTried = true;
						TraceEx( "Trying backup address for request..." );
						continue;
					}
				}
			} else {
				// see if non-default port was tried
				unsigned short defaultPort = Transport::getDefaultPort(this->trans);
				if ( tx.addr.getPort() != defaultPort ) {
					tx.addr.setPort( defaultPort );
					continue;
				}
			}
			throw ioe;			// Lots of throwing back and forth (3x), optimize?
		}
	} while (1);
}

// called from UDPTransceiver
unsigned 
TCPTransport::sendTwoParts( TxContext& tx ) throw (IOException)
{
	return this->openConnectionInternal( tx.addr, 0 ).send( tx );
}

unsigned
TCPTransport::switchToTCP( SIPRequest &req, Header *next, TxContext &tx, TOKEN prevType )
{
	// Cannot put CL at beginning here, already partially serialized
	RFC3261::ContentLengthHeader cl( 0 );
	if (req.getContentLengthHeader()==0) {
		req.appendHeader( cl );
	}
	return this->doSendInternal( req, tx, next, tx.msgsize, prevType );
}


void 
TCPTransport::retransmit( SIPMessage::TYPE t, TxContext& tx ) throw (IOException)
{
	// should be 2xx or ACK for 2xx, should not happen for proxies
	this->openConnectionInternal( tx.addr, 0 ).retransmit( t, tx );
}

}}	// namespace

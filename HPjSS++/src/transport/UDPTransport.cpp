/*
 * This is the *common* part of the code
 */
#include "StdAfx.h"

#include "UDPTransport.h"
#include "../SIPStackImpl.h"
#include "RxContext.h"
#include "TxContext.h"
#include "../transaction/TransactionBase.h"
#include "../parser/SIPParser.h"

#ifdef LINUX
#include <arpa/inet.h>		// inet_ntoa
#include <errno.h>
#include <netdb.h>			// addrinfo
#endif

namespace SIP { namespace impl {

UDPTransport::~UDPTransport()
{
	// just in case?
	this->close();
}

void 
UDPTransport::onMessage( RxContext &rx ) throw()
{
	// Support STUN
	if ( rx.startOfMessage()[0] <= 0x1 ) {
		// @note rx is 1899 bytes in size, bit too many resources for a STUN message?
		this->processSTUN( rx );
		return;
	}

	TOKEN m = M_RESPONSE;	// avoid response below, since parsing may fail
	string err;
	try {
		m = SIPParser::parseMessage( rx );

		// RFC3261 18.3 If there are additional bytes in
		// the transport packet beyond the end of the body, they MUST be
		// discarded.
		if ( txPoint.options & SIPStack::E_TX_UDP_CHECK_CONTENTLENGTH ) {
			RFC3261::ContentLengthHeader *cl = rx.msg->getContentLengthHeader();
			if (cl) {
				unsigned len = cl->getValue();
				unsigned bodylen = rx.getBody().getLength();	// parses!
				if ( len > bodylen ) {
					LOG( E_LEVEL_WARNING, E_TRANSPORT, "UDP packet smaller than C-L" );
					// SHOULD send 400 error for requests, should discard responses
					err = "Invalid UDP Content-Length";
					throw IOException( err.getChars() );
				} else if (len < bodylen) {
					LOG( E_LEVEL_WARNING, E_TRANSPORT, "UDP packet larger than C-L" );
					// discard superfluous bytes, process
					rx.used -= (bodylen - len);
				}
			} // else (for UDP) the message body is assumed to
				// end at the end of the transport packet
		}

		this->txPoint.onMessage( rx, m );	// direct call
		return;
	} catch (BadRequest &br) {
		// rx.msg can be 0, when BadRequest was thrown during request construction
		if ( m != M_ACK && rx.msg ) {
			this->txPoint.sendErrorResponse( br.getCode(), br.what(), 0, 
				* (SIPRequest*) rx.msg, 0 );
		}
	} catch (...) {
		// can be BadRequest or IOException from above
		LOG( E_LEVEL_WARNING, E_TRANSPORT, "Caught an exception, sending bad request" );

		if ( m != M_RESPONSE && m != M_ACK) {
			this->txPoint.sendErrorResponse( BAD_REQUEST, err, 0, 
				* (SIPRequest*) rx.msg, 0 );
		}
	}
	rx.state = Context::S_POOLED;
	SIPStackImpl::instance->releaseMsgContext( rx );
}

unsigned
UDPTransport::doSendReq( SIPRequest &r, TxContext &tx, util::Timer *retransmissionTimer, unsigned t1 ) 
	throw (NeedMoreBufferException,IOException)
{
	Param rport("rport");	// doesn't hurt to use this (UDP only)
	if ( r.getMethodToken() != M_ACK ) {
		// dont replace if existing: may be a locally generated CANCEL, which
		// copies the Via header from the INVITE which already has 'rport'
		r.getFirstViaHeader().addParameter( rport, false );
	}

	// "A client that sends a request to a multicast address MUST add the
    // "maddr" parameter to its Via header field value
	//
	// multicast ==  range of 224.0.0.0 to 239.255.255.255. (for IPV4)
	//			     or 255.255.255.255
#ifndef IPV6
	char ip[64];
	Param maddr("maddr", string::INVALID );	// XX Stays valid long enough?
	if ( tx.addr.isMultiCast() ) {
		int len = tx.addr.toIPString( ip );
		maddr.setValue( util::string(ip,len) );
		// dont replace (for ACK and CANCEL)
		r.getFirstViaHeader().addParameter( maddr, false );
	}
#endif

	unsigned nbytes = 0;
	Header *h = r.firstLine;
	TOKEN prevType = END_OF_HEADERS;
	char *buf = tx.startOfMessage();
	try {		
		for (; h; h = h->getNext()) {
			unsigned n = h->serialize( &buf[ nbytes ], tx.bufsize - nbytes, prevType );			
			prevType = h->getType();
			
			// Dont wait for exception
			if ((nbytes += n) > UDPTXLIMIT) {
				goto switch_to_tcp;
			}
		}
	} catch (NeedMoreBufferException &) {
		TraceEx( "UDP: buffer underrun; switching to TCP..." );
		goto switch_to_tcp;
	}
	
	// append unparsed parts, if any
	{
		util::string rest;
		if (r.rx) {
			rest = r.rx->getUnparsedPart();
		} else {

			// write end-of-headers; buffer size should be sufficient
			assert( tx.bufsize >= nbytes+4 );

			::memcpy( &buf[nbytes], "\r\n\r\n", 4 );
			nbytes += 4;
		
			rest = r.body;
		}

		// See if we need to switch to TCP
		int limit = UDPTXLIMIT - nbytes;
		if (rest.getLength() <= limit) {
			tx.msgsize = nbytes + (int) rest.getAsCStr( &buf[nbytes], limit );

			// set retrans timer here, if needed
			if (retransmissionTimer) {
				SIPStackImpl::instance->setTimer( *retransmissionTimer, t1 );
			}
			return this->send( tx );	// fits
		} else {
			tx.msgsize = nbytes;
			tx.excess = rest.getIndependentCopy();			
			return txPoint.switchToTCP( tx );
		}
	}

switch_to_tcp:
	tx.msgsize = nbytes;
	return txPoint.switchToTCP( r, h->getNext(), tx, h->getType() );		
}

// virtual
unsigned
UDPTransport::doSendRes( SIPResponse &r, TxContext &tx ) 
	throw (IOException,ParseException,BadResponse,NeedMoreBufferException)
{
//
// Send up to 1500 bytes, then abort (no switch to TCP for responses)
// TODO: even try to send larger over UDP, better that than give up
//
	int nbytes = 0;
	util::string rest;
	char *buf = tx.startOfMessage();

	TOKEN prevType = END_OF_HEADERS;
	for (Header *h = r.firstLine; h; h = h->getNext()) {
		unsigned n = h->serialize( &buf[ nbytes ], tx.bufsize - nbytes, prevType );
		assert( n );	// 0 means modified, TODO?
		prevType = h->getType();
		nbytes += n;
	}	/// @todo: grow automatically if needed
	
	// append unparsed parts, if any
	if (r.rx) {
		rest = r.rx->getUnparsedPart();
	} else {

		// write end-of-headers, always +4 room
		::memcpy( &buf[nbytes], "\r\n\r\n", 4 );
		nbytes += 4;
	
		rest = r.body;
	}
	tx.msgsize = nbytes;

	// See if it fits
	int limit = tx.bufsize - nbytes;
	if (rest.getLength() <= limit) {
		tx.msgsize += (int) rest.getAsCStr( &buf[nbytes], limit );
	} else {
		tx.excess = rest.getIndependentCopy();
	}

	// Tell link layer that progress was made: sending a response
	// means we got a request from them (only works on Linux)
	//
	// This avoids ARP requests on the LAN
	//
	tx.flags |= Context::F_MSG_CONFIRM;
	return this->send( tx );	// fits
}

// virtual
void
UDPTransport::retransmit( SIPMessage::TYPE reqtype, TxContext& tx ) throw (IOException)
{
	assert( tx.iopoint == this );

	// Check for port unreachable (only) for retransmissions
	if ( isUnreachable( tx.addr ) ) {

		// for responses: try default port if non-default was chosen based on Via / rport
		if ( reqtype == SIPMessage::RESPONSE ) {
			/* Dont do this
			int defaultPort = Transport::getDefaultPort(Transport::UDP);
			if ( tx.addr.getPort() != defaultPort ) {
				tx.addr.setPort( defaultPort );
				goto send_it;
			}
			*/

			// @todo see RFC3263: if top Via has a hostname, do FQDN lookup

		} else if ( this->txPoint.app.getBackupAddress( reqtype, &tx.addr ) ) {

			// for HA / failover: ask application for backup address
			// Should be based on the URI, but we only have the
			// resolved address here...
			goto send_it;
		}
		
		// tx.state = Context::S_ISSUED;	already so
		assert( tx.state == Context::S_ISSUED );
		throw IOException( "retransmit: Port unreachable and no backup" );
	}

send_it:
	// could maintain counters, use for overload detection
	tx.flags |= Context::F_RETRANS;		// needed for tracing
	this->send( tx );
}

// virtual 
bool 
UDPTransport::enableKeepalive( bool STUNSupported )
{
	return false;	// must call sendSTUN repeatedly
}

/**
 * Current draft says STUN can only be used on UDP
 */
bool
UDPTransport::sendSTUN( const SocketAddress &to )
{
	// generate & send STUN packet
	static const unsigned char bindingRequest[20] = { 
		0x00, 0x01,				// type: Binding request
		0x00, 0x00,				// msg length excl header: 0
		0x21, 0x12, 0xA4, 0x42,	// magic cookie
		// rest (12): random transaction id
		0,0,0,0,0,0,0,0,0,0,0,0
	};
	// @todo fill in transaction id, retransmit STUN packet
	int err = ::sendto( this->m_socket, (char*) bindingRequest, 
		sizeof(bindingRequest), 0, (sockaddr*) &to, sizeof(to) );
	return err==0;
}

void
UDPTransport::processSTUN( RxContext &packet ) throw()
{
	// Cannot process if incomplete
	if ( packet.used >= 20 ) {

		unsigned char* m = (unsigned char*) packet.startOfMessage();
		unsigned atts_len = (m[2]<<8) | m[3];

		// Cannot process if atts incomplete
		if ( packet.used < (20 + atts_len) ) goto release;

		// check magic cookie, if not found ignore silently
		if ( htonl( *((unsigned*) &m[4]) ) != 0x2112a442 ) {
			TraceEx( "Invalid magic STUN cookie, ignoring packet of length %d: \n%.100s", packet.used, m );
			goto release;
		}

		// structure: 00|m11|m10|m9|m8|m7|c1 | m6|m5|m4|c0|m3|m2|m1|m0
		switch ( ((m[0] & 0x01) << 1) | ((m[1] & 0x10)>>4) )
		{
		case 0:		// request (class 00)
		{
			const byte addrlen = packet.addr.getAddressSize();
			byte *res = (byte*) ::alloca( packet.used + 8 + addrlen );
			::memcpy( res, m, packet.used );

			res[0] |= 0x01;			// change request into response
			res[3] = (byte) (8 + packet.addr.getAddressSize());	// fix length
			
			// add XOR-mapped address
			byte* tlv = &res[ packet.used ];
			*tlv++ = 0x00;
			*tlv++ = 0x20;	// Xor-mapped address
			*tlv++ = 0x00;	// length (upper byte)
			*tlv++ = (byte) (4 + addrlen);	// length

			// remote port, XOR-mapped with magic cookie
			*tlv++ = 0;	// unused
			*tlv++ = packet.addr.getAddressFamily() == AF_INET6 ? 0x2 : 0x1 ; // address type (IPv4 or IPv6)
			*tlv++ = (byte) ((packet.addr.getPort() >> 8) ^ 0x21);
			*tlv++ = (byte) ((packet.addr.getPort() & 0xff) ^ 0x12);

			int len = packet.addr.getIPBytes( tlv );
			for (int i=0; i<len; ++i) {
				tlv[i] ^= m[4+i];	// Xor-map with transaction id
			}
			int nbytes = ::sendto( this->m_socket, (char*) res, 
				packet.used + 8 + addrlen, 0, (sockaddr*) &packet.addr, sizeof(packet.addr) );
			TraceEx( "STUN response sent, bytes=%d", nbytes );
			break;
		}

		case 1:		// indication (class 01)
			TraceEx( "Ignoring STUN indication..."  );
			break;
		
		case 2:		// success response (class 10)
			m += 20;	// start of attributes
			while (atts_len>0)
			{
				int att_len = (m[2] << 8) | m[3];
				switch ( (m[0] << 8) | m[1] )
				{
				case 0x0020:	// XOR-mapped address
				{
					// fix port
					m[6] ^= 0x21;
					m[7] ^= 0x12;

					// fix IP (v4 or v6), XOR-ed with transaction id
					for (int n=0; n<(att_len-4); ++n) {
						m[8+n] ^= (byte) packet.msgbytes[4+n];
					}
					// no break
				}

				case 0x0001:	// mapped address
				{
					// XX Be very careful here... It *SHOULD* be aligned, else crash WinCE
					// When using TLS, windows allocates the rx buffer... -> misaligned!
					// assert( ((intptr_t)m&3) == 0 );
					// UNALIGNED sockaddr_in *ipport2 = (sockaddr_in*) &m[4];

					sockaddr_in ipport;
					ipport.sin_family = (sa_family_t) ((m[5]<<8) | m[4]);
					ipport.sin_port   = (in_port_t) ((m[7]<<8) | m[6]);
					// IPv4 only for now...
					ipport.sin_addr.s_addr = (m[11]<<24)|(m[10]<<16)|(m[9]<<8)|(m[8]);

					TraceEx( "STUN response: IP:port = %s:%d", 
						inet_ntoa( ipport.sin_addr ), htons( ipport.sin_port ) );
					txPoint.onSTUNResponse( inet_ntoa( ipport.sin_addr ), htons( ipport.sin_port ) );
					break;
				}

				default:
					TraceEx( "Skipping unknown STUN attribute" );
				}
				att_len = ((4+att_len+3)/4)*4;	// calc real length, incl header & padding
				atts_len -= att_len;
				m += att_len;			
			}
			break;

		case 3:		// error response
			TraceEx( "Ignoring STUN error response..."  );
			break;

		default:
			TraceEx( "Invalid STUN message, ignored"  );
		}
	}
	
	// trace to app (todo pass pointer to bytes if !=startOfMessage)
release:
	SIPStackImpl::instance->traceIncoming( packet );
	packet.state = Context::S_POOLED;
	SIPStackImpl::instance->releaseMsgContext( packet );
}

}}	// namespace

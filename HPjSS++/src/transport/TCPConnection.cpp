#include "StdAfx.h"

#include "TCPConnection.h"
#include "TCPTransport.h"
#include "TxContext.h"
#include "../parser/SIPParser.h"
#include "../transaction/TransactionBase.h"
#include "../SIPStackImpl.h"

#ifdef LINUX
#include <errno.h>
#endif

namespace SIP { namespace impl {

enum {
	E_RX_BUF = 5000	// on PDA, bytes accumulate easily!
};

TCPConnection::~TCPConnection()
{
	TraceEx( "~TCPConnection(%p)", this );
	this->close();

	if (partial!=0) {
		partial->state = Context::S_POOLED;
		SIPStackImpl::instance->releaseMsgContext( *partial );
	}

#ifdef TCP_USE_STUN
	SIPStackImpl::instance->cancelTimer( keepAliveTimer );
#endif

	transactionState.removeReferences( *this );

	// this calls ~transactionState
}

void 
TCPConnection::signalConnectionChange( bool up ) {

	assert( handler );

	char buf[64];
	URI target = peer.toSIPURI( buf, this->transport == Transport::TLS_TCP );

	// transport=tcp added, needed?
	Param transport("transport","tcp");
	target.setTransportParam( transport );
	if (up) {
		handler->onConnectionUp( transceiver.txPoint, target );
	} else {
		handler->onConnectionLost( transceiver.txPoint, target );
	}
}

bool 
TCPConnection::readData()	// called when at least 1 byte is readable
{
	char peek;
	int remaining = 0;
	while ( (remaining = ::recv( m_socket, &peek, 1, MSG_PEEK )) > 0 )
	{
		int room = this->m_uBufsize - this->m_uNextIndex;
		// TODO resize buffer if remaining > room

		// Note: may be encrypted data for TLS
		int bytes = ::recv( m_socket, 
			(char*) this->partial->startOfMessage() + this->m_uNextIndex, room, 0 );
	
		TraceEx( "\nTCP::recv got %d bytes", bytes );
		if (bytes>0) {
			this->m_uNextIndex += bytes;
			this->onIncomingData( *this->partial );			
		} else if (bytes==0) {
			return true;	// close it down
		} else {
			// Some error, close connection
			return true;
		}
	}
	return false;
}

static const char* findCRLFCRLF( const char* msg, const char* end )
{
	assert( end > msg );
	// TraceEx( "findCRLFCRLF msg=%p end=%p", msg, end );

	if ((end -= 3) <= msg) return 0;	// dont look too far

	// find end-of-headers, efficiently! TODO: MMX?
	// look for alignment
	while (((uintptr_t)msg)&3) {
finelook:
		if (*msg=='\r') {
			if (*++msg=='\n' && *++msg=='\r' && *++msg=='\n') {
				return ++msg;		// points *after* CRLFCRLF
			}
		} else ++msg;
	}
	
	// subtract '\r'+1, check for sign bits (triggers on '\t', '\n' and chars > (0x80+0x11) (rare)
	// alignment OK for Win CE
	while (msg < end) {
		register unsigned chk = *((unsigned*)msg);
		if ((chk-0x0e0e0e0e)&0x80808080) {	// check for possibility of '\r' presence
			goto finelook;
		}
		msg += 4;
	}
	return 0;				// not found
}

// virtual 
void
TCPConnection::onIncomingData( RxContext &rcv ) 
	throw (IOException,NeedMoreBufferException,ParseException)
{

	do {
		//
		// Can be in 2 possible states: waiting until end-of-headers, or waiting until
		// end-of-body
		//
		if (this->m_iBodyMissing == 0) {	// Waiting for headers
			// TraceEx( "Look for EoH in %d to %d", this->m_uScannedUntil, this->m_uNextIndex );
			const char* eoh = findCRLFCRLF( rcv.startOfMessage() + this->m_uScannedUntil, 
				rcv.startOfMessage() + this->m_uNextIndex );
			if (eoh) {
				this->m_uBodyStart = eoh - rcv.startOfMessage();
				TOKEN m = SIPParser::parseMessage( *partial );
				if (rcv.msg) {
					RFC3261::ContentLengthHeader *cl = rcv.msg->getContentLengthHeader();
					if (cl) {
						this->m_iBodyMissing = cl->getValue();

						// block bogus values (allocation will fail), support max. 100K
						if ( this->m_iBodyMissing > 100*1024 ) {
							throw IOException( "TCP message > 100K" );
						}

						// setup for second half, loop and continue below
						m_uScannedUntil = m_uBodyStart + m_iBodyMissing;
						goto body;
					} else {
						// MUST have Content-Length for TCP
						throw IOException( "No Content-Length for TCP received" );
					}
				} else {
					// huh?
					throw IOException( "BUG - parse error", m );
				}
			} else {
				this->m_uScannedUntil = this->m_uNextIndex;
				return;
			}
		} else {	// Waiting for body
body:
			if ( (this->m_iBodyMissing <= (int) (m_uNextIndex-m_uBodyStart))) {
				RxContext *rx = this->partial;
				rx->used = this->m_uScannedUntil;
				
				// Alloc new RxContex for next time
				this->partial = SIPStackImpl::instance->getRxContext( *this, m_uBufsize, peer );

				// If there is more bytes, copy those remaining
				if ( (this->m_iBodyMissing -= (m_uNextIndex-m_uBodyStart)) < 0 ) {
					::memcpy( (void*) this->partial->startOfMessage(), 
						rx->endOfMessage(), this->m_uNextIndex = -m_iBodyMissing );
					this->m_iBodyMissing = 0;
				} else {
					this->m_uNextIndex = 0;
				}
				
				transceiver.txPoint.onMessage( *rx, rx->msg->getMethodToken() );
				this->m_uScannedUntil = 0;				
			} else {
				// wait some more
				return;
			}
		}
	} while ( this->m_uNextIndex > 0 );
}


/*** old code
		rx->used = msgsize;
		RxContext *r2 = 0;
		try {
			r2 = this->onIncomingData( *rx );
			if (r2) {
				do {
					int alreadyIn = (int) (r2->parsedUntil-r2->startOfMessage());
					msgsize = ::recv( m_socket, (char*) r2->parsedUntil, r2->used - alreadyIn, 0 );
					TraceEx( "\nTCP::recv(2) got %d bytes", msgsize );
					if (msgsize>0) {
						r2->parsedUntil = r2->startOfMessage(); // reset!
						r2->used = msgsize + alreadyIn;		// in case not all was received
						r2 = this->onIncomingData( *r2 );
						if (r2==0) {
							// ::fprintf( stderr, "\nr2(2)==0, exiting" );
							return;
						}
					} else {
						TraceEx( "TCP::recv(2) error: %d", ERRNO );
						if ( ERRNO == WSAEWOULDBLOCK ) {
							this->partial = r2;	// save it for next turn
							return;				// continue waiting for more data
						} else {
							rx = r2;
							break;
						}
					}
				} while (1);
			} else {
				return;
			}
		} catch ( NeedMoreBufferException & ) {	// e.g. thrown by RxContext::append
			
			TraceEx( "\nTCP insufficient buffers" );

			// exception can come from 2nd call to onIncomingData
			if (r2) {
				r2->state = Context::S_POOLED;
				SIPStackImpl::instance->releaseMsgContext( *r2 );
			}

			// continue below to release connection
		}
	} else {		
		TraceEx( "TCP::recv error: %d", ERRNO );
		::fprintf( stderr, "\nTCP::recv error: %d", ERRNO );
	}
	rx->state = Context::S_POOLED;
	SIPStackImpl::instance->releaseMsgContext( *rx );

	// signal the ongoing transaction(s) here. There can be 1 per connection? or more?
	/// @todo better set a timer to call this from timer thread, this blocks TCP processor thread
	transactionState.reportConnectionError( *this );

	// can happen e.g. when a RST is received from the other side, when it closed and
	// we sent it more data (due to large round trip delays)
	this->connectionLost( true );
}*/


// virtual 
void 
TCPConnection::connectionLost( bool closeNow )
{
	TraceEx( "TCPConnection::connectionLost -> will delete this connection: ", closeNow );
	if (closeNow) this->close();
	
	// Signal app if present
	if (handler) {
		this->signalConnectionChange( false );
	}

	// delete this;	// XX OK ? this calls close()
}



/* virtual 
RxContext* 
TCPConnection::onIncomingData( RxContext &rx ) 
	throw (IOException,NeedMoreBufferException,ParseException)
{
	// Note: for TCP we may want to re-submit this rx
	// "used" should not be cleared in receive above
	TraceEx( "TCP(%p): got data rx=%p size=%d\n", this, &rx, rx.used );

#ifdef TCP_USE_STUN
	alive = true;
#endif

	// Algorithm is as follows:
	// 1. Check for STUN (response)
	// 2. locate CRLFCRLF (i.e. double CRLF at end of headers)
	//		Not Found -> receive some more data
	// 3. locate Content-Length starting beginning
	//		Not Found -> protocol error
	// 4. Check if used >= (indexof(CRLFCRLF) - start) + content-length
	//		False -> receive some more data (remember CRLFCRLF index)
	//
	// Two state variables:
	// this->bodyTail = point of incomplete body to append
	// this->partial  = partial message being constructed
	RxContext *target = &rx;
	const char* start = rx.startOfMessage();
	if (this->partial) {
		assert( partial != &rx );
		partial->append( rx, E_RX_BUF );	// note: may throw!
		start = partial->startOfMessage();	// msgbuf may have changed in append()
		rx.state = Context::S_POOLED;
		SIPStackImpl::instance->releaseMsgContext( rx );
		target = partial;
		partial = NULL;

		/// @todo for large bodies: jump ahead to cl check
		// if ( target->msg ) goto find_cl;
		// need to initiate variables below
	} else do {
next_msg:
		// for TCP, leading CRLF should be ignored
		while ( *start=='\r' || *start=='\n' ) {	// allow also single chars
			++start;
			// --target->used; this affects target->endOfMessage!
		}

		// check for CRLF keep-alive, @todo if yes send back CRLF
		if ( start == target->endOfMessage() ) {
			TraceEx( "TCP CRLF pong or CRLFCRLF keep-alive ping" );
			rx.state = Context::S_POOLED;
			SIPStackImpl::instance->releaseMsgContext( rx );
			return 0;
		}

		// check for STUN request or response, current draft says this is not allowed(!)
		if ( ((unsigned char) *start) <= 0x01 ) {
			TraceEx( "First byte <= 1, possibly STUN request / response" );

			//
			//const char *next = this->processSTUN( *target, start, 
			//	(unsigned) (target->endOfMessage() - start) );
			//if ( next > start ) {
			//	if ( next != target->endOfMessage() ) {
			//		start = next;
			//		break;	// continue below
			//	}
			}
			//
			
			// unable to process STUN or no more data
			rx.state = Context::S_POOLED;
			SIPStackImpl::instance->releaseMsgContext( rx );
			return 0;
		} else break;
	} while (1);

	// here: this->partial == NULL
	assert( partial == NULL );

	const char* end = target->endOfMessage();
	const char* bodyStart = findCRLFCRLF( start, end );
	const char* errorStr = 0;
	if (bodyStart) {
		target->parsedUntil = start;
		TOKEN m;
		try {
			m = SIPParser::parseMessage( *target );
		} catch (ParseException &pe) {
			errorStr = pe.what();
			goto error;
		}
		if (target->msg) {
find_cl:
			RFC3261::ContentLengthHeader *cl = target->msg->getContentLengthHeader();
			if (cl) {
				unsigned hdrsSize = (unsigned) (bodyStart - start);
				unsigned msgSize = hdrsSize + cl->getValue();

				// block bogus values (allocation will fail), support max. 100K
				if ( msgSize > 100*1024 ) {
					errorStr = "TCP message > 100K";
					goto error;
				}

				int remBytes = target->used - msgSize;
				if ( remBytes >= 0 ) {

					// copy remaining bytes to a new RxContext
					RxContext *remainder = NULL;
					if ( remBytes > 0 ) {
						assert( remBytes < E_RX_BUF );

						remainder = SIPStackImpl::instance->getRxContext( *this, E_RX_BUF, peer );
						remainder->used = remBytes;
						::memcpy( (void*) remainder->startOfMessage(), 
							start + msgSize, remBytes );

						target->used = msgSize;
					}

					// @todo make sure there is a stop at the end
					// ((char*) target->startOfMessage())[ msgSize ] = 0;

					// this releases *target!
					// ::fprintf( stderr, "\nPassing rx=%p to onMessage", target );
					transceiver.txPoint.onMessage( *target, m );
					if ( remainder ) {
						target = remainder;
						start = remainder->startOfMessage();
						goto next_msg;
					} else return 0;
				} else {				
					// still some body part missing, allocate & return exact size?
					// downside: already did some parsing, losing that here
					RxContext *r = SIPStackImpl::instance->getRxContext( *this, msgSize, peer );
					r->used = 0;
					r->append( *target, msgSize );	// should not throw!
					target->state = Context::S_POOLED;
					SIPStackImpl::instance->releaseMsgContext( *target );

					r->used = msgSize;
					r->parsedUntil = (char*) r->endOfMessage() + remBytes; // abuse parsedUntil, remBytes is negative here
					return r;
				}
			} else {
				errorStr = "Missing Content-Length in TCP message";
				goto error;
			}
		} else {
			errorStr = "Parse error in TCP message";
			goto error;
		}
	} // else still part of headers missing

	// still some headers/body part missing
	TraceEx( "Missing parts, setting this->partial=%p", target );
	assert( partial == 0 );
	this->partial = target;
	return 0;

error:
	target->state = Context::S_POOLED;
	SIPStackImpl::instance->releaseMsgContext( *target );
	this->close();
	throw IOException( errorStr );
}*/

void 
TCPConnection::prepareTxForSending( TxContext &tx )
{
	tx.iopoint = this;	
	Context::STATE st = tx.swapStateAtomic( Context::S_TXING );
	assert( st == Context::S_ISSUED );

	// Call tracing *before* sending, some apps take some time 
	// here but after tx the bytes may be gone!
	if ( tx.excess.isValid() ) {
		SIPStackImpl::instance->traceOutgoing2( tx.startOfMessage(), 
			tx.msgsize, tx.excess, tx.addr );
	} else {
		SIPStackImpl::instance->traceOutgoing( tx.startOfMessage(), tx.msgsize, 
			tx.addr, (tx.flags & Context::F_RETRANS) != 0 );
	}
}

// virtual
void
TCPConnection::retransmit( SIPMessage::TYPE t, TxContext &tx ) throw (IOException)
{
	// Should only happen for 2xx to INVITE or ACK	
	TraceEx( "TCPConnection retransmit (2xx for INVITE or ACK?)" );
	tx.flags |= Context::F_RETRANS;		// needed for tracing
	this->send( tx );
}

#ifdef TCP_USE_STUN

void
TCPConnection::keepAlive()
{
	TraceEx( "STUN-keepalive for connection %p, interval(ms)=%u", 
		this, kaIntervalMs );

	if (!alive) {

/*
		// generate & send STUN packet
		static const unsigned char bindingRequest[20] = { 
			0x00, 0x01,				// type: Binding request
			0x00, 0x00,				// msg length excl header: 0
			0x21, 0x12, 0xA4, 0x42,	// magic cookie
			// rest (12): random transaction id
			0,0,0,0,0,0,0,0,0,0,0,0
		};

		/// @todo STUN transaction, retransmit for UDP, assign id
*/

		static const unsigned char CRLFCRLF[4] = { '\r', '\n', '\r', '\n' };

		// use a TxContext, works too for TLS
		TxContext &stunTx = SIPStackImpl::instance->getTxContext( peer, sizeof(CRLFCRLF) );
		::memcpy( stunTx.startOfMessage(), CRLFCRLF, sizeof(CRLFCRLF) );
		stunTx.msgsize = sizeof(CRLFCRLF);
		try {
			this->send( stunTx );
		} catch (...) {
			stunTx.state = Context::S_ISSUED;	// prevent assert()
			stunTx.release();
			this->close();	// ?? ok ??
			return;			// dont set timer again
		}
		stunTx.state = Context::S_ISSUED;	// prevent assert()
		stunTx.release();
	}
	alive = false;

	// re-set timer
	SIPStackImpl::instance->setTimer( this->keepAliveTimer, kaIntervalMs );
}

// static
void
TCPConnection::onKeepAliveTimer( void * _this )
{
	((TCPConnection*)_this)->keepAlive();
}
#endif

/* virtual 
unsigned 
TCPConnection::sendResponse( SIPResponse &res )
{
	// TODO: could optimize a little, response should go over *this
	// connection!
	return transceiver.sendResponse( res );
}
*/

}}	// namespace

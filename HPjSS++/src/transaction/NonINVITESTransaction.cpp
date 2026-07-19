#include "StdAfx.h"
#include "NonINVITESTransaction.h"
#include "SIPResponse.h"
#include "../dialog/DialogImpl.h"

namespace SIP { namespace impl {

NonINVITESTransaction::NonINVITESTransaction( )
: ServerTransactionBase( ), hTimerJ(timerJ, this), clientRetransmissions(0)
{
}

NonINVITESTransaction::~NonINVITESTransaction()
{
	// just in case
	// SIPStackImpl::instance->cancelTimer( hTimerJ );
}

bool
NonINVITESTransaction::reuse()
{
	assert( hTimerJ.isStopped() );

	ServerTransactionBase::doReuse();
	clientRetransmissions = 0;
	cidHash = 0;
	return false;
}

void
NonINVITESTransaction::onRequest( SIPRequest &r )
{
	// stack.trace( "\nNIST::onRequest state=%d", state );
	// LOG( E_LEVEL_TRACE, E_TRANSACTION|E_LOG_DEBUG, "NIST: retransmitted request" );

	// normally only retransmissions, but CANCEL is theoretically allowed
	if (r.getType() == msgtype) {
again:		
		switch (state)
		{
		case RETRANSMITTING:
			YIELD();
			goto again;

		case TRYING:
			TraceEx( "NIST retransmission received, but still TRYING" );

			// according to RFC4320 (nit-fix), can send 100 trying after 
			// Timer E reaches T2 (default 4 seconds) for UDP
			//
			// Could be done in NonINVITECT when timer E fires, but that
			// may have different timing. So instead, do it upon 4th
			// retransmission from the client (0,1,2,4,8*T1=T2)
			//
			// Reason is potential delayed recovery from a lost final response
			// (both for proxies and UAS). Downside is that we don't shut up 
			// the UAC
			//
			if RARELY(++clientRetransmissions == 4) {
				this->sendTrying();
			}
			break;

		case PROCEEDING:
		case COMPLETED:
			// keep counting, to detect when late responses should be quenched
			++clientRetransmissions;	
			
			// resend last provisional or finalresponse, don't go 
			// via dialog again
			try {
#ifndef NDEBUG
				TraceEx( "NIST(%p state=%d) request retransmission, time since first request=%dms, our T1=%dms", 
					this, state, getMilliSeconds() - this->rxTime, getTransceiver().getT1() );
#endif

				retransmit();
				// assert(tx); may be 0 when error occurred in parallel (eg timer E)
				if ( TxContext *t = tx) {
					this->onTXComplete( *t );
				}
			} catch (...) {
				TraceEx( "NIST(%p) error in retransmit", this );				
				SIPStackImpl::instance->cancelTimer( hTimerJ );	// only needed in COMPLETED
				this->reportError( E_ST_TX_ERROR );
			}
			break;

		default:
			LOG( E_LEVEL_ERROR, E_TRANSACTION, "NIST::onRequest state=%d not handled", state );
		}
	} else if ( r.getMethodToken() == M_CANCEL ) {	// *extremely* rare: CANCEL for non-INVITE
		// XXX Hardcoded to use ST for now, app could decide stateless?
		ServerTransaction &st = io->getNewServerTransaction( r, dialog );

		// stack can do this; not many options here
		G_SIPResponse ok( OK, r );

		// RFC3261: To-tag of the response SHOULD be the same
		Param tag("tag", dialog ? dialog->getLocalTag() : string::INVALID );
		if (dialog) {
			ok.getToHeader().setTag( tag );
		}

		st.sendResponse( ok );	// first respond to CANCEL, statelessly?

		// app must propagate CANCEL or send 487 to the request (UAS)
		if (state==PROCEEDING) {
			getTransceiver().processCancel( *this );
		}
	} else {
		LOG( E_LEVEL_ERROR, E_TRANSACTION, "NIST::onRequest weird msgtype:%d", r.getType() );
	}
    
    // Only retransmissions (and no dialog associated anymore)
    // so nothing to forward
    return;
}

void
NonINVITESTransaction::sendTrying()
{
	if ( this->changeStateAtomic( TRYING, PROCEEDING ) == TRYING ) {
		doSendTrying();
	} else {
		TraceEx( "sendTrying: not in TRYING state, but in %d", state );
	}
}

unsigned
NonINVITESTransaction::sendResponse( SIPResponse &res ) 
	throw (IOException,BadRequest,BadResponse,ProtocolException,ParseException)
{
	// TraceEx( "NIST sendResponse(%d) state=%d", res.getStatusCode(), state );

#ifndef NDEBUG
	if ( rxReq && !this->getRequest().getFirstViaBranch().equals(
		res.getFirstViaHeader().getBranch() )) {
			LOG( E_LEVEL_WARNING, E_TRANSACTION, "NIST: response via mismatch!" );
	}
#endif

	addRef();	// before testing state
again:	
	STATE s = state;
	switch (s)
	{
		case RETRANSMITTING:
			YIELD();
			goto again;

		case UNDEFINED:
			switch ( this->changeStateAtomic( UNDEFINED, TRYING ) ) {
				case UNDEFINED:		// OK
				case TRYING:		// RACE with another sendResponse, OK
				break;

			default:
				assert(0);
				return 0;
			}
			// no break

        case TRYING:
			switch ( this->changeStateAtomic( TRYING, PROCEEDING ) )
			{
			case TRYING:
				break;	// OK

			case RETRANSMITTING:	// should not happen if in TRYING
			case TERMINATED:
			case UNDEFINED:
				goto done;			// RACE with timeout timer or sendResponse x2

			default:
				assert(0);
				goto done;
			}

			// no break
            
        case PROCEEDING:            
		{
			bool term = false;			
			if ( IS_FINAL( res.getStatusCode() ) ) {
again2:			switch ( this->changeStateAtomic( PROCEEDING, COMPLETED ) ) {
					case PROCEEDING:
						break;	// OK
	
					case RETRANSMITTING:
						YIELD();
						goto again2;		// RACE with onRequest

					case UNDEFINED:
					case TERMINATED:
					case COMPLETED:		// RACE with sendResponse
						assert(0);
						goto done;		

					default:
						assert(0);
						goto done;
				}
				if ( io && io->getTransport() == Transport::UDP ) {
					// Set timer 'J' to T1*64 seconds
					// TraceEx( "Setting timer J to 64*T1 = %d", 64 * T1 );
					// XXX Should use client T1 value
					SIPStackImpl::instance->setTimer( hTimerJ, 
						64*getTransceiver().getT1() );
				} else term = true;
            }			
			unsigned s;
			try {
				TxContext &t = getTransceiver().sendResponseTX( res );
				this->lastResponseSent = &t;
				s = t.msgsize;
				this->onTXComplete( t );	/// @todo optimize flow
				if (decRef()) TransactionState::reuseST( *this );
			} catch (...) {
				TraceEx( "NIST(%p) error sending response", this );

				if (!term) SIPStackImpl::instance->cancelTimer( hTimerJ );
				this->unregister();
				state = TERMINATED;
				if (decRef()) TransactionState::reuseST( *this );
				// report it synchronously
				// SIPStackImpl::instance->onSTError( SIPMessageHandler::E_ST_TX_ERROR, *this );
				throw;	// pass it on
			}
			if (term) {
				this->terminate();
			} else if ( this->hash & 0x80000000 ) {		// test if request is RFC3261 compliant
				/*
				 * Release RX context early
				 *
				 * This is a trade-off, as it is needed for ST matching when 
				 * retransmissions are received. Via hostvalue can no longer be
				 * compared (could compensate for that, but rare case)
				 *
				 * Not for non-RFC3261 requests: need more info for matching
				 * Do this *after* serializing the response; it may depend on Rx content
				 *
				 * XXX Major bug, hard to find!!! When released here, SIPStackImpl::onMessage
				 * may release a RxContext that is reused for another message
				 */

				/**
				 * Update: at high call rates, hash clashes do occur (and SIPp does not send
				 * 32-bit randomness, probably more clients dont). Therefore, at this point
				 * calculate a hash over the call-id, to make mismatches less likely
				 */
				this->cidHash = rxReq->msg->getCallIDHeader().hash();

				// SIPStackImpl now adds a refcount, which releaseRXBuf() checks for
				// If no refs left it is reused, else it is merely disassociated
				releaseRXBuf();
			} else {
				LOG( E_LEVEL_WARNING, E_TRANSACTION | E_PERFORMANCE, 
					"Warning: non-RFC3261 client, cannot release Rx buf" );
			}
			return s;
		}

        default:
            // discard, throw exception
			TraceEx( "\nInvalid NIST state for sendResponse: %d", s );
			if (decRef()) TransactionState::reuseST( *this );
            throw ProtocolException( INVALID, "sendResponse: Invalid NIST state" );
	}

done:
	if (decRef()) TransactionState::reuseST( *this );
	return 0;
}

void
NonINVITESTransaction::onTimerJ()
{
	assert( state == COMPLETED || state == RETRANSMITTING );

	TraceEx( "\ntimer J fired, terminating NIST(%p)", this );	
	this->terminate();
}

void
NonINVITESTransaction::timerJ( void * p )
{
	NonINVITESTransaction* _this = (NonINVITESTransaction*) p;
	_this->onTimerJ();
}

// virtual
void 
NonINVITESTransaction::abort() {

	// Always cancel timer
	SIPStackImpl::instance->cancelTimer( hTimerJ );

	// e.g. called when a BAD_REQUEST response cannot be formulated
	if (state!=TERMINATED && state!=UNDEFINED) {
		this->reportError( E_ST_ABORTED );
	}
}


}}

#include "StdAfx.h"

#include "INVITESTransaction.h"
#include "SIPResponse.h"
#include "NonINVITESTransaction.h"
#include "../dialog/DialogImpl.h"

namespace SIP { namespace impl {

INVITESTransaction::INVITESTransaction( )
: ServerTransactionBase( ), hTimerG(timerG,this), hTimerH(timerH,this)
, appCallback(0), timeG(0), isCanceled(false)
{
}

/*
 * Put this here, since this is basically a destructor
 */
bool
INVITESTransaction::reuse()	// called from TransactionState (!)
{
	assert( hTimerG.isStopped() );
	assert( hTimerH.isStopped() );

	// Always restore, safest
	hTimerH.setCallback( timerH );	// is rewritten with app timer

	ServerTransactionBase::doReuse();
	isCanceled = false;
	appCallback = 0;
	return true;	// i.e. this is an INVITE ST
}

// virtual
void
INVITESTransaction::abort() {
	// e.g. called when a BAD_REQUEST response cannot be formulated
	if (state!=TERMINATED && state!=UNDEFINED) {
		SIPStackImpl::instance->cancelTimer( hTimerG );
		SIPStackImpl::instance->cancelTimer( hTimerH );
		this->reportError( E_ST_ABORTED );
	}

	// TODO: upon shutdown, send 487 response?
}

// virtual
unsigned
INVITESTransaction::sendResponse( SIPResponse &res )
	throw (IOException,BadRequest,BadResponse,ProtocolException,ParseException)
{
	ResponseCode r = res.getStatusCode();
	TraceEx( "IST(%p) sendResponse(%d) state=%d dialog=%p",
		this, r, state, this->dialog );
retry:
	STATE s = state;
	switch (s) {

	// case UNDEFINED:	should not occur, set to PROCEEDING when trying is sent

	case RETRANSMITTING:
		YIELD();
		goto retry;			// should end at one point

	case PROCEEDING:
	{
		// Increment(!) first, to avoid a RACE condition:
		// state <- TERMINATED ||
		// onTxComplete for 180: remaining==0, state==TERMINATED -> reuse this transaction
		addRef();

		// decRef will happen in STBase::onTxComplete

		// Set timer & state before sending response, to avoid RACE with ACK
		if (IS_SUCCESS(r)) {

			// Change state before sending response, to lock out parallel responses
			DialogImpl *d = this->dialog;
			if (this->changeStateAtomic( PROCEEDING,
				d ? TERMINATED_UAS : TERMINATED ) == PROCEEDING ) {

				//
				// @see http://bugs.sipit.net/show_bug.cgi?id=769
				//
				// This does not solve retransmitted (possibly forked) INVITEs at proxies
				//
				if (d) {
					// handle retransmission of 2xx (13.3.1.4)
					// dont unregister() yet, to catch retransmitted INVITEs

					// now done in initUAS
					// dialog->setINVITEST( this );

					// done in doSendResponse
					// res.getToHeader().setTag( dialog->getToTag( res, SIPMessage::INVITE ) );

					// reusing timer G and H for something else here!
					// XXX T1 should be taken as "T1 used by the client"!
					// However, we don't know that. We could detect it upon
					// a retransmission, but for TCP those won't happen, nor
					// under normal conditions
					//
					// Best estimate is lp->getT1, but that may not be accurate
					//
					timeG = 1;
					try {
						unsigned T1 = getTransceiver().getT1();
						SIPStackImpl::instance->setTimer( hTimerG, T1 );	// can be still running 100rel
						SIPStackImpl::instance->setTimer( hTimerH, 64 * T1 );

						return this->doSendResponse( res );
						// postpone decRef, reuse
					} catch (...) {
						SIPStackImpl::instance->cancelTimer( hTimerH );
						SIPStackImpl::instance->cancelTimer( hTimerG );
						state = TERMINATED;

						this->unregister();

						this->dialog = 0;
						d->setINVITEST(0);
						d->onSTError();
						d->release();

						if (decRef()) TransactionState::reuseST( *this );

						// report it synchronously
						// SIPStackImpl::instance->onSTError( SIPMessageHandler::E_ST_TX_ERROR, *this );
						throw;
					}
				} else {
					this->unregister();

					unsigned s;
					try {
						s = getTransceiver().sendResponse( res );
					} catch (...) {
						// report it synchronously
						// SIPStackImpl::instance->onSTError( SIPMessageHandler::E_ST_TX_ERROR, *this );
						if (decRef()) TransactionState::reuseST( *this );
						throw;
					}
					if (decRef()) TransactionState::reuseST( *this );
					return s;
				}
			} else {
				assert(0);
			}
			return 0;
		} else if (IS_FINAL_ERROR(r)) {

			// stop application timer, if set
			SIPStackImpl::instance->cancelTimer( hTimerH );

			switch ( this->changeStateAtomic( PROCEEDING, COMPLETED ) )
			{
			case PROCEEDING:

				// Filter 408 responses after having received CANCEL
				if ( r != REQUEST_TIMEOUT || !this->isCanceled ) break;	// OK
				TraceEx( "Filtering 408 timeout response for IST" );
				this->state = TERMINATED;

				// fall through

			case COMPLETED:		// RACE with parallel sendResponse
			case UNDEFINED:
			case TERMINATED:
				this->unregister();
				if (decRef()) TransactionState::reuseST( *this );
				return 0;

			default:
				assert(0);
			}

			// 3xx-6xx ends any dialog for first INVITE; application should use dialog->sendResponse
			// when a dialog exists

			// in any case, set timeout timer H at 64*T1 (~32 seconds by default)
			// XXX Should use client T1 value here
			timeG = 1;
			if (IOPoint *i = io) {
				// For certain error responses, free resources immediately?
				// if ( r!=BAD_REQUEST ) {
				unsigned T1 = i->getTransceiver().getT1();
				if (i->getTransport() == Transport::UDP) {
					SIPStackImpl::instance->setTimer( hTimerG, T1 );
				}
				SIPStackImpl::instance->setTimer( hTimerH, 64*T1 );
			}
		}

		try {
			return this->doSendResponse( res );	// 1xx or 3xx-6xx responses
		} catch (...) {
			if (IS_FINAL_ERROR(r)) {
				SIPStackImpl::instance->cancelTimer( hTimerG );
				SIPStackImpl::instance->cancelTimer( hTimerH );
			}
			state = TERMINATED;
			this->unregister();
			if (DialogImpl *d = this->getClearDialogAtomic()) {
				d->setINVITEST(0);
				d->onSTError();
				d->release();
			}
			if (decRef()) TransactionState::reuseST( *this );

			throw;			// pass it on
		}
	}

	case TERMINATED:
	case TERMINATED_UAS:
		// ST gone, forward 2xx statelessly
		if ( IS_SUCCESS(r) ) {
			TraceEx( "IST TERMINATED, forwarding 2xx response statelessly" );
			return SIPStackImpl::instance->sendResponse( res );
		}
		// no break

	default:
		TraceEx( "Invalid IST state for sendResponse code=%d: %d", r, s );
		throw ProtocolException( INVALID, "sendResponse: Invalid IST state" );
	}
}

/**
 * This is most likely called for a *retransmission* of the original request.
 * Other possibilities are CANCEL (SHOULD be only for INVITE)
 * or ACK for non-2xx (again, only for INVITE)
 */
void
INVITESTransaction::onRequest( SIPRequest &r )
{
	LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG,
		"IST(%p)::onRequest state=%d", this, state );

	// First see if this transaction accepts it, then if the dialog does
again:
	STATE s = state;
	switch (s)
    {
	case UNDEFINED:		// could be a retransmission just after we reused in parallel
		TraceEx( "IST request in UNDEFINED state, ignoring" );
		return;

	case RETRANSMITTING:
		YIELD();
		goto again;

    case COMPLETED:
        // Only happens when TU sent 3xx-6xx response, uses same transport as original request
		if (r.getMethodToken() == M_ACK) {

            // cancel timers
			SIPStackImpl::instance->cancelTimer( hTimerG );
			SIPStackImpl::instance->cancelTimer( hTimerH );

			// could also read from top Via, better to base on actual transport
			if ( io->getTransport() != Transport::UDP ) {
                this->terminate();	// RACE handled atomically
            } else {
				// RACE with retransmission timer
retry: switch ( this->changeStateAtomic( COMPLETED, CONFIRMED ) )
				{
				case COMPLETED:	// ok, common
					freeTX();

					// start timer 'I' fire after T4 seconds (default = 5 sec)
					TraceEx( "IST(%p) set timer I", this );
					hTimerG.setCallback( timerI );
					SIPStackImpl::instance->setTimer( hTimerG, getTransceiver().getT4() );
					break;

				case RETRANSMITTING:
					YIELD();
					goto retry;

				case CONFIRMED:		// RACE with another ACK
					return;

				default:
					assert(0);
				}
            }
            return;
        }
        // no break

    case PROCEEDING:
        switch (r.getMethodToken())
        {
		case M_INVITE:
			// retransmit last response, do not bother dialog
			if (tx) {
				// TraceEx( "IST onRequest: retransmit response" );
#ifndef NDEBUG
				TraceEx( "IST request retransmission, time since first request=%dms, our T1=%dms",
					getMilliSeconds() - this->rxTime, getTransceiver().getT1() );
#endif
				retransmit();	// may fail, TERMINATE then?
				assert(tx);
				if (tx) {
					this->onTXComplete(*tx);
				}
			} else {
				TraceEx( "IST onRequest: no TX??" );
			}
            return;

        case M_CANCEL:
		{
			// Always respond, but only affects session if PROCEEDING

			// XXX Hardcoded ST for now, app could decide stateless?
			ServerTransaction &st = io->getNewServerTransaction( r, dialog );

			// stack can do this; not many options here
			G_SIPResponse ok( OK, r );

			// RFC3261: To-tag of the response SHOULD be the same
			if (dialog) {
				ok.setToTag( dialog->getLocalTag() );
			}
			st.sendResponse( ok );	// first respond to CANCEL, statelessly?

			// app must propagate CANCEL or send 487 to INVITE (UAS)
			if (state==PROCEEDING) {
				// Pass the ListeningPoint for the *INVITE*. It could be
				// that the INVITE came over TCP, and the CANCEL over UDP
				isCanceled = true;
				getTransceiver().processCancel( *this );
			}
			return;
		}

		default:		// all other requests
			return;
        }

	case CONFIRMED:	// after ACK, waiting for timer I. Probably ACK, ignore (absorb)
		TraceEx( "INVITE ST onIncomingRequest in CONFIRMED state, ignoring"  );
		return;

	case TERMINATED_UAS:	// ACK should arrive via dialog, broken UAC may use same branch
							// handled in base class (matching)
							// Can be retransmitted INVITE too
    case TERMINATED:
		TraceEx( "INVITE ST onIncomingRequest in TERMINATED(_UAS) state"  );
		if ( r.getMethodToken() == M_CANCEL ) {
			getTransceiver().sendErrorResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST,
				"Transaction not found", 0, r, 0 );
		}	// else ignore it
		return;

	default:
		LOG( E_LEVEL_WARNING, E_TRANSACTION,
			"IST::onRequest in state %d", state );
		assert(0);
		return;
    }
}

/**
 * @note Potential RACE with receiving a retransmitted INVITE or ACK
 * RACE between timers is not possible, due to single timer thread executing all timers
 */
void
INVITESTransaction::onTimerG() throw()
{
	// still no ACK to 2xx or non-2xx received?
	//LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG,
	//	"IST: timer G(%d) state=%d", timeG, state );

	addRef();	// RACE?
	STATE old = state;
	try {
		switch ( old )
		{
		case PROCEEDING:	// 100rel timer
			if (this->changeStateAtomic( PROCEEDING, RETRANSMITTING ) != PROCEEDING) goto end;

			// SHOULD send 500 after 64*T1, like this it is 1+2+4+8+16+32 = 63*T1 (when timeG==128)
			if ( (timeG *= 2) > 64 ) {
				TraceEx( "Timeout while transmitting 100rel response" );
				this->changeStateAtomic( RETRANSMITTING, PROCEEDING );
				assert( dialog );
				dialog->sendResponse( SERVER_INTERNAL_ERROR, this->getRequest(), this, 0, string("") );
				goto end;
			}
			break;

		case COMPLETED:
			if (this->changeStateAtomic( COMPLETED, RETRANSMITTING ) != COMPLETED) goto end;
			// since timeG is only 8 bits, it may easily overflow
			// Check for that, don't automatically do *= 2. Too large -> T2 is used
			// Assumption: T2 = 8*T1, and client uses default values
			timeG = (timeG<=4) ? (timeG*2) : 8;
			break;

		case TERMINATED_UAS:		// 2xx retransmission at UAS
			// assert( dialog ); can be 0 see STBase line 426
			if (this->changeStateAtomic( TERMINATED_UAS, RETRANSMITTING ) != TERMINATED_UAS) {
				LOG( E_LEVEL_WARNING, E_TRANSACTION,
					"IST: timer G state change to RETRANSMITTING failed?" );
				goto end;
			}
			timeG = (timeG<=4) ? (timeG*2) : 8;
			break;

		default:
			// May happen upon shutdown
			TraceEx( "onTimerG -> ignored" );
			// assert(0);
			goto end;
		}

		LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG,
			"IST(%p) timer G(%d*t1): retransmit 2xx or 3xx-6xx response dialog=%p", this,
				timeG, dialog );

		// debug: mark it! Change SIP/2.0 into SIP/2.n
		// tx->msgbytes[6] = tx->msgbytes[6] + 1;
		if (TransactionBase::retransmit( hTimerG,
			getTransceiver().getT1() * timeG, SIPMessage::RESPONSE )) {
			assert( tx );
			this->onTXComplete( *tx );
		}
	} catch (...) {
		// assume it's port unreachable

		LOG( E_LEVEL_ERROR, E_TRANSACTION,
			"IST(%p) exception in retransmission, aborting (state=%d refcount=%d)",
			this, state, this->refcount );
		SIPStackImpl::instance->cancelTimer( hTimerH );

		// Take care of RACE with timer H, this does NOT really solve it!
		if ( this->changeStateAtomic( RETRANSMITTING, old ) == RETRANSMITTING ) {
			this->reportError( E_ST_TX_ERROR );
		} else {
			TraceEx( "### NOT reporting error, parallel timer!" );
		}
		goto end;
	}

	// There can be a parallel timer H
	// assert( state == RETRANSMITTING );

	this->changeStateAtomic( RETRANSMITTING, old );

end:
	if (decRef()) TransactionState::reuseST( *this );
}

void
INVITESTransaction::timerG( void * p )
{
	INVITESTransaction* _this = (INVITESTransaction*) p;
	_this->onTimerG();
}

/**
 * Note: timer H is reused for retransmission of 2xx responses too!
 * and for application timer!
 */
void
INVITESTransaction::onTimerH() throw()
{
	LOG( E_LEVEL_TRACE, E_TRANSACTION, "IST(%p) timer H state=%d", this, state );

// If there is a dialog, current state can be
// either COMPLETED or TERMINATED_UAS (or RETRANSMITTING)
retry: switch ( this->changeStateAtomic( COMPLETED, TERMINATED ) ) {

	case TERMINATED:	// i.e. ACK was received, only waiting to block INVITE retransmissions
		if (isTerminated()) {
			this->unregister();		// was hanging around for retransmitted INVITEs
			TransactionState::reuseST( *this );
		} else {
			TraceEx( "Not terminated?" );
			assert(0);
		}
		break;

	case TERMINATED_UAS:	// 64*T1 after retransmitting 2xx response
		assert( dialog );
		if ( DialogImpl *d = dialog ) {
			d->setINVITEST(0);		// avoid call to on2xxACK
		}

		// fix it then
		if ( this->changeStateAtomic( TERMINATED_UAS, TERMINATED ) != TERMINATED_UAS ) {
			TraceEx( "XXX parallel update! Ignoring timer H..." );
			return;
		}

		// !! prevent duplicate unregister! bit of a hack, but
		// this->io = 0; Causes errors later on

		// no break

	case COMPLETED:	// OK, means no ACK after 3xx-6xx response received
		SIPStackImpl::instance->cancelTimer( hTimerG );

		// notify application of timeout
		this->reportError( E_IST_ACK_TIMEOUT );
		break;

	case RETRANSMITTING:
		YIELD();
		goto retry;

	default:
		assert(0);
	}
}

void
INVITESTransaction::timerH( void * p )
{
	INVITESTransaction* _this = (INVITESTransaction*) p;
	_this->onTimerH();
}

void
INVITESTransaction::timerI( void * p )
{
	INVITESTransaction* _this = (INVITESTransaction*) p;
	_this->onTimerI();
}

void
INVITESTransaction::onTimerI() throw()	// exists to catch any retransmitted ACKs
{
	// should be highly unlikely, 5 seconds after any retransmission
	assert( tx == 0 );

	if (this->changeStateAtomic( CONFIRMED, TERMINATED ) == CONFIRMED) {
		this->unregister();
		hTimerG.setCallback( timerG );	// restore
		if (isTerminated()) {
			TraceEx( "TimerI -> reusing IST(%p)\n", this );
			TransactionState::reuseST( *this );
		} else {
			TraceEx( "TimerI(%p) -> refcount still %d", this, refcount );
		}
	} else {
		TraceEx( "IST Timer I: state change failed, state=%d\n", state );
		assert(0);
	}
}


/**
 * ACK to 2xx has a different branch, and is routed directly to the dialog
 * The dialog then calls this method, such that we can stop the timer
 *
 * @note Also called when BYE is received and a 2xx response is sent
 */
void
INVITESTransaction::on2xxACK()
{
	again: switch (this->changeStateAtomic( TERMINATED_UAS, TERMINATED ))  {

	case PROCEEDING:	// e.g. 180 sent, but waiting for ringing timer
		SIPStackImpl::instance->cancelTimer( hTimerG );		// stop ringing timer
		try {
			assert( dialog );
			dialog->sendResponse( REQUEST_TERMINATED, this->getRequest(), this, 0, string::INVALID );
		} catch (...) {
			TraceEx( "Exception when sending 487" );
		}
		break;

	case TERMINATED_UAS:	// OK
		SIPStackImpl::instance->cancelTimer( hTimerG );

		//
		// May be better to wait a bit longer anyway, an INVITE retransmission may still
		// arrive after the ACK. This is a trade-off between robustness and resource usage
		//
#ifdef ROBUSTNESS
		// Let the 64*T1 timer fire
#else
		SIPStackImpl::instance->cancelTimer( hTimerH );
		this->unregister();
		if (this->isTerminated()) {
			TransactionState::reuseST( *this );
		}
#endif
		break;

	case RETRANSMITTING:
		YIELD();
		goto again;

	case TERMINATED:	// happens during forking, multiple 2xx responses
					// are routed to a single IST instance
		break;


	default:
		TraceEx( "on2xxACK: not TERMINATED_UAS but %d", state );	// could be
		assert(0);
	}
}

// virtual
bool
INVITESTransaction::setTimer( unsigned ms, timerFunction f )
{
	assert( appCallback==0 );

	/* @todo if there is a dialog, set a refcount to avoid it being freed
	if (Dialog *d = dialog) {
		d->addRef(); -> then dec it somewhere too!
	}*/

	hTimerH.setCallback( timerApp );	// overload timer H
	this->appCallback = f;
	SIPStackImpl::instance->setTimer( hTimerH, ms );
	return true;
}

// static CALLBACK
void
INVITESTransaction::timerApp( void * _this )
{
	INVITESTransaction *ist = (INVITESTransaction*) _this;
	ist->onAppTimer();
}

void
INVITESTransaction::onAppTimer()
{
	timerFunction callback = this->appCallback;
	this->appCallback = 0;
	hTimerH.setCallback( timerH );
	try {
		callback( *this, dialog );
	} catch (...) {
		TraceEx( "Exception in application callback" );
	}
}

bool
INVITESTransaction::isMergedInternal( const SIPRequest &invite ) const
{
	// If the From tag, Call-ID, and CSeq exactly match those associated with an ongoing
	// transaction, but the request does not match that transaction (based
    // on the matching rules in Section 17.2.3),

	// at this point, transaction matching has already been performed (and there was no match)
	SIPRequest &req = this->getRequest();
	if ( req.getCallIDHeader().equals( invite.getCallIDHeader() ) ) {
		if ( req.getCSeqHeader().getSequenceNumber() == invite.getCSeqHeader().getSequenceNumber() ) {
			if ( req.getFromHeader().getTag().equalsIgnoreCase( invite.getFromHeader().getTag() ) ) {
				return true;
			}
		}
	}
	return false;
}

void
INVITESTransaction::start100relTimer()
{
	assert( state == PROCEEDING );

	// reuse timer G for this purpose, may already be running for previous 1xx response
	if ( hTimerG.isStopped() ) {
		this->timeG = 1;
		SIPStackImpl::instance->setTimer( hTimerG, getTransceiver().getT1() );
	} else {
		// @todo queue response?
		TraceEx( "Could not start 100rel timer, already running" );
	}
}

void
INVITESTransaction::onPRACK()	// matching done by DialogImpl
{
	assert( state == PROCEEDING );
	if ( state == PROCEEDING ) {
		SIPStackImpl::instance->cancelTimer( hTimerG );
	} else {
		TraceEx( "onPRACK: not in PROCEEDING but %d", state );
	}
}

}}

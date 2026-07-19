#include "StdAfx.h"
#include "defs.h"

#include "INVITECTransaction.h"
#include "INVITESTransaction.h"

#include "../parser/SIPParser.h"
#include "NonINVITECTransaction.h"	// for sendCancel
#include "../SIPTxPointImpl.h"
#include "TransactionState.h"
#include "../transport/IOPoint.h"

namespace SIP { namespace impl {

#define hTimerA retransmissionTimer

INVITECTransaction::INVITECTransaction( )
: ClientTransactionBase(timerA), hTimerB(timerB, this), timeA(0)
, timerC(false)
{
	
}

INVITECTransaction::~INVITECTransaction()
{
	// just in case timers are still running
	this->abort();

	// this->tx can be !=0 when final response was never received
	this->freeTX();
}

void
INVITECTransaction::reuse()
{
	assert( retransmissionTimer.isStopped() );
	assert( hTimerB.isStopped() );

	// always restore it, safest
	retransmissionTimer.setCallback( timerA );

	ClientTransactionBase::doReuse();
	timerC = false;
	TransactionState::reuseICT( *this );
}

unsigned	// very similar to the non-INVITE case, except for state value and timer name
INVITECTransaction::sendRequest( Param *viaParams, bool rtt ) 
	throw (IOException,	NeedMoreBufferException,
			ParseException, InvalidArgumentException)
{
	if (state == UNDEFINED) {
		state = CALLING;

		if (rtt) flags = (E_FLAGS) (flags | E_MEASURE_RTT);

		// avoid RACE condition with response being received before 
		// timers are set -> set timers before sending
		// AND handle firing before cancel in exception
		this->addRef();

		// in any case, set timeout timer B at 64*T1 (~32 seconds by default)
		/// @todo for TCP/SCTP, start timer *after connecting*!
		SIPStackImpl::instance->setTimer( hTimerB, 64*getTransceiver().getT1() );

		timeA = 1;
		try {
			TxContext &txc = ClientTransactionBase::doSendRequest( viaParams );
			unsigned n = txc.msgsize;
			this->onTXComplete( txc );
			if (ServerTransaction *s = st) {
				// Send Trying *after* forwarding the request! @todo in case of DNS, send it earlier
				((INVITESTransaction*)s)->sendTrying();
			}
			if (decRef()) this->reuse();
			return n;
		} catch (...) {		// catch any, usually IndexOutOfBounds
			SIPStackImpl::instance->cancelTimer( hTimerB );
			
			// In case sendTrying throws... now no longer possible
			// SIPStackImpl::instance->cancelTimer( hTimerA );
			// this->unregister();
			state = TERMINATED;
			if (decRef()) this->reuse();	// super class called unregister in doSendRequest
			throw;	// pass on
		}
	} else {
		throw IOException( "Invalid CT state for sendRequest" );
	}
}

void
INVITECTransaction::onTXComplete( TxContext &c )		// c == request bytes
{
	c.state = Context::S_ISSUED;

	/**
	 * c can be INVITE or ACK to 3xx-6xx
	 *
	 * INVITE onTXComplete is most likely in CALLING, but can happen in any state
	 * ACK onTXComplete can only happen in COMPLETED or TERMINATED
	 *
	 * When ACK is sent, the INVITE is freed. So if this->tx!=0, the onTXComplete
	 * is for a retransmission
	 */
// again:
	STATE s = state;
	switch (s)
	{
	case CALLING:				// must be INVITE, so (re)save it (common)
	case CALLING_CANCELED:
	case PROCEEDING:			// keep it here too, for CANCEL / ACK
	case PROCEEDING_NAT:		// generation
	case PROCEEDING_CANCELED:
		assert( this->tx==0 || this->tx == &c );
		this->tx = &c;	
		break;

	case RETRANSMITTING:
		// YIELD();
		// goto again;
		assert( this->tx == &c );	// XXX could be replaced in mean time
		break;

//	case INTER_PROCEEDING:
	case COMPLETED:
		// most likely ACK for 3xx-6xx, but can be INVITE. 
		c.release();
		break;

	case TERMINATING:	// can happen
	case TERMINATED:
	case TERMINATED_UAC:
		// assert( this->tx == 0 );
		c.release();
		break;

	default:
		LOG( E_LEVEL_ERROR, E_TRANSACTION, 
			"Unexpected state: %d state now %d", s, state );
		assert(0);
	}

	// if ( decRef() ) this->reuse();
}

TransactionBase::STATE 
INVITECTransaction::nextState( ResponseCode r, bool calling ) const 
{
	if ( r < OK ) {
		// Stay in current state except when CALLING
		return calling ? PROCEEDING : state;
	} else if ( r < 300 ) {
		DialogImpl *d = this->dialog;
		return d && d->awaitEarlyDialogs() ? TERMINATED_UAC : TERMINATED;
	} else {
		// Can become COMPLETED or TERMINATED, depending on transport used
		// In COMPLETED, timer D is started for UDP
		bool isReliable = !(tx && tx->iopoint && !tx->iopoint->isReliable());
		return isReliable ? TERMINATED : COMPLETED;
	}
}

// virtual 
void 
INVITECTransaction::onResponse( SIPResponse &r )
{
	assert( tx==0 || tx->state != Context::S_POOLED );
	assert( next==0 );	// not in pool

	TraceEx( "ICT(%p) onResponse %d state=%d refs=%d dialog=%p", 
		this, r.getStatusCode(), state, refcount, dialog );

	addRef();

	// Always cancel these, may already have been done by previous response...
	// SIPStackImpl::instance->cancelTimer( hTimerA );
	// except that hTimerA may be running as timer D!
	// SIPStackImpl::instance->cancelTimer( hTimerB );

	// Note: RFC3581 says that for NAT traversal, retransmissions should continue about
	// every 20 seconds, regardless of provisional responses!

	ResponseCode c = r.getStatusCode();
	// SIPStackImpl::instance->trace( "\nICT::onResponse: %d", c );

	TxContext *ack = 0;

again:
	switch (state)
	{
	case UNDEFINED:		// dangerous, should not happen...
		LOG( E_LEVEL_ERROR, E_TRANSACTION, 
			"ICT: XXX reponse(%d) received while in pool", c );
		goto release;

	case CALLING_CANCELED:
		if (IS_PROVISIONAL(c)) this->cancel();	// CANCEL now	
		this->changeStateAtomic( CALLING_CANCELED, CALLING );
		// no break

	case CALLING:
	case RETRANSMITTING:	// proceed, but with caution! probably still CALLING
		switch ( this->changeStateAtomic( CALLING, nextState(c,true) ) ) {
			case CALLING:
				// cannot free INVITE being kept for retransmit yet:
				// needed to generate CANCEL or ACK
				SIPStackImpl::instance->cancelTimer( hTimerA );
				SIPStackImpl::instance->cancelTimer( hTimerB );
				break;	// OK

			case PROCEEDING:		// RACE with another onResponse
			case PROCEEDING_NAT:
			case TERMINATED:
			case UNDEFINED:
			// case TIMEOUT:
				// XX 2xx responses should be passed?
				LOG( E_LEVEL_ERROR, E_TRANSACTION, "ICT filtering response=%d", c );
				goto release;	// RACE with timeout

			case RETRANSMITTING:	// @todo is this state really needed? why?
				YIELD();
				goto again;

			default:
				LOG( E_LEVEL_ERROR, E_TRANSACTION, 
					"ICT unexpected state in CALLING->PROCEEDING: %d", state );
				goto release;
		}

	    // Usually, but not necessarily
		// assert( state == PROCEEDING );

		if (c==SIP::TRYING) {
			// dont filter: REFER reporting 100
			// goto release;	// not to dialog or application
		} else {

			// Check if measuring RTT, this would be a good time 
			// (100 above is only to first proxy, not RTT!)
			if ( flags & E_MEASURE_RTT ) {
				getTransceiver().reportMeasurement( txTime );
			}
			this->timerC = false;	// update timer C for provisional responses

			// For provisional responses: check if UDP/NAT is present
			if ( IS_PROVISIONAL(c) ) {
				RFC3261::ViaHeader &via = r.getFirstViaHeader();
				if ( via.getTransport() == Transport::UDP ) {

					const string received = via.getReceived();
					
					// Sufficient to check 'received'; rport may or may not be set/different
					if ( received.isValid() && Scan::isIPAddress( via.getHost() )
						&& !received.equals( via.getHost() ) /* could check != 127.0.0.1 */ ) {

						/// @todo if our via uses FQDN, need to change the check to detect NAT

						if (this->changeStateAtomic( PROCEEDING, PROCEEDING_NAT ) == PROCEEDING) {
							// restart timer A for this, every 20 seconds
							// see RFC3581 section 3: every 20 seconds
							// @note Also done for proxies, OK?
							LOG( E_LEVEL_TRACE, E_TRANSACTION, 
								"Setting retransmission timer for NAT traversal" );
							this->timeA = 20000 / getTransceiver().getT1();
							SIPStackImpl::instance->setTimer( hTimerA, 20000 );
						}
					}
				}
			} else if (IS_SUCCESS(c)) {
				this->on2xx();
			} else {	// 3xx-6xx
				if (this->tx) {
					ack = sendErrorACK(r);	// TCP -> null returned
				} else {
					LOG( E_LEVEL_ERROR, E_TRANSACTION, 
						"Cannot send ACK for non-2xx (no tx)" );
					this->reportError( E_CT_TX_ERROR );
					goto release;
				}
			}
		}
		break;

	case PROCEEDING:
	case PROCEEDING_NAT:
	case PROCEEDING_CANCELED:
		switch ( this->changeStateAtomic( state, nextState(c,false) ) ) { 

		case PROCEEDING_NAT:
			if ( IS_FINAL(c) ) {
				// Stop NAT timer
				SIPStackImpl::instance->cancelTimer( hTimerA );
			}
			goto proceeding;

		case PROCEEDING_CANCELED:
			if ( IS_FINAL(c) ) {
				// Stop CANCEL timer
				SIPStackImpl::instance->cancelTimer( hTimerB );
			}
			// no break

		case PROCEEDING:
proceeding:
			assert( hTimerB.isStopped() );	// timeout timer should be stopped by now
			if ( IS_SUCCESS(c) ) {
				this->on2xx();
			} else if ( IS_FINAL_ERROR(c) ) {
				if (this->tx) {
					ack = sendErrorACK(r);	// TCP -> null returned
				} else {
					LOG( E_LEVEL_ERROR, E_TRANSACTION, 
						"Cannot send ACK for non-2xx (no tx)" );
					this->reportError( E_CT_TX_ERROR );
					goto release;
				}
			} else if (c!=SIP::TRYING) {	// else 1xx: update timer C
				this->timerC = false;
			}
			break;		

		case RETRANSMITTING:	// should not occur
			assert(0);
			YIELD();
			goto again;

		case TERMINATED:	// retransmission of a 2xx				
			LOG( E_LEVEL_ERROR, E_TRANSACTION, 
				"Received retransmitted 2xx in parallel, ignoring if UAS..." );
			goto release; // proxy: never block it?

		default:
			assert(0);
		}	// end switch
		break;

	case COMPLETED:
		
		if (IS_FINAL_ERROR(c)) {	// retransmission, resend ACK (which is now in TX)
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"ICT(%p) COMPLETED re-sending ACK for retransmitted error response=%d", this, c );
			try {
				this->retransmit();
				if (TxContext *t = tx) t->state = Context::S_ISSUED;
			} catch (...) {
				// stop timer D
				SIPStackImpl::instance->cancelTimer( hTimerA );
				this->reportError( E_CT_TX_ERROR );
			}
		} else {
			// In some cases, a 2xx (or 1xx) might follow a 3xx-6xx. Block it
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"ICT: 1xx/2xx response (%d) in COMPLETED state, filtered", c );
		}
		goto release;	// not to app

	case TERMINATED_UAC:
		if ( IS_FINAL_ERROR(c) || (c == SIP::TRYING) ) {
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"ICT TERMINATED_UAC got 2nd response(%d)", c );

			// in case reuse succeeds, this becomes null
			SIPTxPointImpl& txp = this->getTransceiver();
			if (decRef()) this->reuse();
			txp.processResponse( r, 0 );	// without ct/dialog match
			return;
		} else {
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"ICT passing forked/retransmitted 1xx/2xx response=%d", c );
		}
		break;

	case TERMINATED:	// e.g. retransmitted 2xx response received or 180
		LOG( E_LEVEL_WARNING, E_TRANSACTION, 
			"ICT TERMINATED filtering response=%d", c );
		goto release;

	default:
		LOG( E_LEVEL_ERROR, E_TRANSACTION, 
			"onResponse: ICT invalid state: %d res=%d", state, c );
		goto release;	// not to app or dialog
	}

	// pass through dialog
	try {
		if ( DialogImpl *d = dialog ) {
			d->onResponse( r, this->getTransceiver(), this );
		} else {
			txPoint->processResponse( r, this );
		}

	} catch (...) {
		// if (decRef()) this->reuse();
		// throw;
	}

	// clear this->tx here, instead of earlier
	if ( state >= COMPLETED && (state!=TERMINATED_UAC) ) {

		this->freeTX();	// this is still the INVITE

		this->tx = ack;	// for UDP, keep ACK in case retransmitted 3xx-6xx comes

		// release any ST early here
		if (st) {
			bool ctRemoved = ((ServerTransactionBase*)st)->removeCT(this);
			assert(ctRemoved);
			st = 0;
		}
	} else assert( ack==0 );
		
release:
	// this->unregister();
	if (decRef()) {
		// timerA could have been set above for NAT traversal
		// SIPStackImpl::instance->cancelTimer( hTimerA );
		this->reuse();
	}
}

// private
void 
INVITECTransaction::on2xx()
{
	assert( state == TERMINATED || state == TERMINATED_UAC );

	// don't reuse yet, stack needs associated ST
	// don't unregister in case of B2BUA
	if (state!=TERMINATED_UAC) {
		this->unregister();

		// If there is a dialog, still need to release() it! 64*T1 timer not used
		if ( DialogImpl *d = dialog) {
			// safer here than in awaitEarlyDialogs (when false), - : extra if check
			d->endEarlyDialogsAfterTimeout();	// incl ending early dialogs!					
		}
	} else {
		// Reuse timer B for cleanup after 64*T1
		TraceEx( "Starting 64*T1 timer for forked responses..., dialog=%p", dialog );
		assert( dialog );
		SIPStackImpl::instance->setTimer( hTimerB, 64 * getTransceiver().getT1() );
	}
}

// private
TxContext*
INVITECTransaction::sendErrorACK( const SIPResponse &r )
{
	LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG, 
		"ICT(%p) Sending ACK to non-2xx", this );

	// May not always be true!
	// assert( tx->state == Context::S_DONE_TX );

	assert( this->tx );			// INVITE needs to be there!
	assert( this->id != 0 );	// need to be still registered
	assert( state == COMPLETED || state == TERMINATED );

	/// @todo Does not always work for TCP!
	// TxContext* inviteTx = this->getClearTXAtomic();
	TxContext* inviteTx = this->tx;		// dont clear yet
	if (!inviteTx) return 0;

	try {
		RxContext original( *inviteTx );		// quite large object, can throw !
		if (SIPParser::parseMessage( original ) == M_INVITE) {
			
			SIPRequest &origRq = * (SIPRequest*) original.msg;
			
			class G_ACK : public G_SIPRequest {
				Param to_tag;
			public:
				inline G_ACK( SIPRequest &originalInvite, const util::string &tag ) 
					: G_SIPRequest(M_ACK,originalInvite), to_tag( "tag", tag )
				{
					// Tag could (in theory) be invalid
					if (to_tag.isValid()) {
						m_to.setTag( to_tag );	// comes from response
					} else {
						// Should not be there, else response would have had the same tag, but...
						m_to.removeParameter( "tag" );
					}
				}
			} ack( origRq, r.getToHeader().getTag() );

			RFC3261::ViaHeader &via = origRq.getFirstViaHeader();
			origRq.removeHeader( via );
			ack.prependHeader( via );

			// associate with this transaction (for retransmission)
			// this->tx is set to a new ACK TxContext upon onTxComplete
			TxContext &t = SIPStackImpl::instance->getTxContext( 
				inviteTx->addr, original.used );
			// error ACK means progress!
			t.flags |= Context::F_MSG_CONFIRM;
			
			/// @todo already points to right transport
			// inviteTx->iopoint->doSendReq
			try {
				getTransceiver().doSendReq( ack, t, NULL );		// set CT=0
			} catch (...) {
				t.state = Context::S_ISSUED;
				t.release();
				throw;
			}

			t.state = Context::S_ISSUED;

			// only start timer D after succesful tx, no problem with RACE
			if ( state == COMPLETED ) {

				// cancel, in case NAT timer was active (done already)
				// SIPStackImpl::instance->cancelTimer( hTimerA );

				hTimerA.setCallback( timerD );
				// Minimum time is 32 seconds as per 17.1.1.2
				unsigned timerMs = 64*getTransceiver().getT1();
				if (timerMs < 32000) timerMs = 32000;
				LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG, 
					"ICT(%p) Starting timer D ms=%d ref=%d", this, timerMs, refcount );
				SIPStackImpl::instance->setTimer( hTimerA, timerMs );
				return &t;
			} else {
				t.release();
				this->unregister();
				return 0;	// no need to keep it
			}			
		} else {
			TraceEx( "Unable to parse original INVITE request" );
			assert(0);
		}
	} catch (...) {
		LOG( E_LEVEL_ERROR, E_TRANSACTION, "Error sending ACK to non-2xx" );			
		// SIPStackImpl::instance->onTxComplete( *inviteTx );
		// should not be needed
		// SIPStackImpl::instance->cancelTimer( hTimerA );
		// hTimerA.setCallback( timerA );
		this->reportError( E_CT_TX_ERROR );
		return 0;	// response not to app: CT now reused
	}

	return 0;
}

void
INVITECTransaction::timerA( void * p )	// retransmission timer, only UDP
{
	// Could use dynamic_cast, but that requires RTTI
	INVITECTransaction* _this = static_cast<INVITECTransaction*>( p );
	_this->onTimerA();
}

void
INVITECTransaction::onTimerA()
{
	// Usually CALLING, can be NAT and PROCEEDING
	STATE cur = state;
	switch (this->changeStateAtomic( CALLING, RETRANSMITTING ))
	{
	case PROCEEDING_NAT:
		if (this->changeStateAtomic( PROCEEDING_NAT, RETRANSMITTING ) != PROCEEDING_NAT) return;
		TraceEx( "ICT: retransmit for NAT traversal" );
		// keep timeA at 20 seconds
		break;
		
	case CALLING:
		TraceEx( "ICT: retransmit, interval (in T1) = %d)", timeA );
		timeA = (timeA<=32) ? 2*timeA : 64;
		break;

	case CALLING_CANCELED:
	default:
		TraceEx( "ICT(%p) stops retransmitting, state=%d\n", this, state );
		return;
	}

	try {		
		if (retransmit( hTimerA, timeA*getTransceiver().getT1(), msgtype )) {
			if ( TxContext *t = tx ) this->onTXComplete( *t );
		}
	} catch (...) {
		TraceEx( "Exception during retransmit" );
		SIPStackImpl::instance->cancelTimer( hTimerB );
		this->reportError( E_CT_TX_ERROR );
		return;
	}
	this->changeStateAtomic( RETRANSMITTING, cur );	// restore
	assert( state != RETRANSMITTING );	// beware of loops!
}

void
INVITECTransaction::timerB( void * p )
{
	INVITECTransaction* _this = (INVITECTransaction*) p;
	_this->onTimerB();
}

void
INVITECTransaction::onTimerB()
{
	TraceEx( "ICT(%p) timer B (timeout) state=%d", this, state );

	// addRef(); ?? in theory, RACE with TERMINATING-->TERMINATED, but that is nowhere
again: switch ( this->changeStateAtomic( CALLING, TERMINATING ) ) {

	case CALLING_CANCELED:	
		state = TERMINATING;
		// no break

	case CALLING:	// OK	
		SIPStackImpl::instance->cancelTimer( hTimerA );
		goto cleanup;

	case RETRANSMITTING:
		YIELD();
		goto again;

	case PROCEEDING:
	case PROCEEDING_NAT:		// timer A running here!
	{
		STATE s = state;
		if (this->changeStateAtomic( s, TERMINATING ) == s) {
			SIPStackImpl::instance->cancelTimer( hTimerA );
			goto cleanup;			
		}
		break;
	}

	// Timer B is also set to 64*t1 when sending CANCEL (in PROCEEDING state)
	case PROCEEDING_CANCELED:	
		if (this->changeStateAtomic( PROCEEDING_CANCELED, TERMINATING ) == PROCEEDING_CANCELED) {
			
			// timer A may be running here (NAT)
			SIPStackImpl::instance->cancelTimer( hTimerA );

			// dont trigger E_CT_TIMEOUT, it sends a 408 response
			this->reportError( E_CT_ABORTED );
			return;
		}
		break;

	case COMPLETED:	// error response already received, RACE, ignore it
		return;

	case TERMINATED_UAC:	// finished waiting for forked 2xx responses
		if (this->changeStateAtomic( TERMINATED_UAC, TERMINATED ) == TERMINATED_UAC) {
			DialogImpl *d = dialog;
			this->dialog = 0;
			TraceEx( "ICT: done waiting for 1xx/2xx forked responses,dialog=%p", d );
			this->unregister();
			if (d) d->endEarlyDialogsAfterTimeout();
			if (isTerminated()) this->reuse();
			break;
		}
		// no break

	default:
		assert(0);
	}	
	return;

cleanup:
	assert( retransmissionTimer.isStopped() );
	this->reportError( E_CT_TIMEOUT );	
}

void
INVITECTransaction::onTimerC() throw (IOException,InsufficientMemoryException)
{
	LOG( E_LEVEL_TRACE, E_TRANSACTION, 
		"ICT(%p) timerC state=%d st=%p ref=%d", this, state, this->st, refcount );

	// RACE conditions can still occur, even though unlikely...
	if ( state == PROCEEDING || state == PROCEEDING_NAT ) {
		// cancel() uses timer B, if it fails it won't be retried, and we cleanup next round
		this->cancel();
	} else {
		this->abort();	// reuse this function, E_CT_ABORTED right code?
	}
}

/**
 * Timer D is started upon entering the 'COMPLETED' state, when a
 * final error response (3xx-6xx) is received. This state handles
 * retransmitted responses (by re-sending the ACK)
 */
void
INVITECTransaction::timerD( void * p )
{
	INVITECTransaction* _this = (INVITECTransaction*) p;
	_this->onTimerD();
}

void
INVITECTransaction::onTimerD()
{
	this->addRef();
	if ( this->changeStateAtomic( COMPLETED, TERMINATED ) == COMPLETED ) {

		// always unregister
		this->unregister();

		LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG, 
			"onTimerD() -> reusing ICT(%p) state=%d refcount=%d", 
			this, state, refcount );
		assert( state == TERMINATED );
		if (decRef()) {
			this->reuse();
		} else {
			// can happen with stress testing, first 408 and then 180/200 on same ICT
			TraceEx( "ICT(%p) not reused state=%d", this, state );
			// assert(0);
		}
	} else {
		LOG( E_LEVEL_TRACE, E_TRANSACTION, "onTimerD changeStateAtomic failed state=%d", state );
		if (decRef()) this->reuse();
		assert(0);
	}
}

// virtual
void
INVITECTransaction::cancel() 
	throw (IOException,InsufficientMemoryException,ParseException)
{
	// Only after a 1xx response was received
	switch (state)
	{
	case CALLING:
		this->changeStateAtomic( CALLING, CALLING_CANCELED );
		break;

	case PROCEEDING_NAT:
		// Stop NAT timer
		SIPStackImpl::instance->cancelTimer( hTimerA );
		// no break

	case PROCEEDING:	
	{
		TxContext *orig = tx;	// dont clear it! Needed to generate ACK later
		if (orig==0) throw IOException( "Cannot cancel(), orig==0" );
				
		// quite large object
		RxContext original( *orig );
		if (SIPParser::parseMessage( original )) {
			SIPRequest &origReq = * (SIPRequest*) original.msg;
			class G_CANCEL : public G_SIPRequest {
				public: inline G_CANCEL( SIPRequest &originalInvite )
					: G_SIPRequest( M_CANCEL, originalInvite )
				{
				}
			} cancel( origReq );
			
			// No need to associate with CANCEL ST
			NonINVITECTransaction &ct = (NonINVITECTransaction&)
				TransactionState::getNewClientTransaction( cancel, *txPoint, 0 );

			// XX if this->dialog!=null, need to associate with the transaction?
			// No need, we start a timer for this CT too

			// after transmission, req becomes invalid. We can pass it here
			ct.initCancel( this->id, txPoint );	// same branch id
			
			RFC3261::ViaHeader &via = origReq.getFirstViaHeader();
			origReq.removeHeader( via );
			cancel.prependHeader( via );

			// SHOULD check that still no response was received..
			STATE cur = state;
			assert( cur == PROCEEDING || cur == PROCEEDING_NAT );

			// Need to start a timer for 64*t1, also because 
			// CANCEL may return 481
			// and then the proxy keeps doing a CANCEL/481 exchange
			//
			// Note: Strictly speaking not needed for proxies, 
			// they have timer C

			// timerB could still be running when no 1xx was received yet
			// XXX Should leave it running, it might fire sooner?
			// 
			// Update (SIPPING discussion, my idea): if CANCEL was received,
			// don't send 408 when this timer fires. So it's OK to reuse timer B here
			//
			SIPStackImpl::instance->cancelTimer( hTimerB );

			// If there is a dialog and this is the first ICT, set its state to
			// Terminating to avoid sending BYE in parallel
			if ( DialogImpl *d = dialog ) {
				d->onCancel();
			}

			unsigned t1 = getTransceiver().getT1();
			SIPStackImpl::instance->setTimer( hTimerB, 64*t1 );

			// An exception may occur here, the 64*T1 timer handles cleanup
			ct.sendCancel( orig->addr, cancel, t1, original.used );
			this->changeStateAtomic( cur, PROCEEDING_CANCELED );
		}
		break;
	}

	default:
		TraceEx( "Invalid state for CANCEL" );
	}
}

void 
INVITECTransaction::abort()
{
	// TraceEx( "ICT(%p)::abort state=%d", this, state );

again: switch ( state ) {

	case CALLING:
	case CALLING_CANCELED:
	{
		STATE cur = state;
		if ( this->changeStateAtomic( cur, TERMINATING ) == cur ) {
			SIPStackImpl::instance->cancelTimer( hTimerA );
			SIPStackImpl::instance->cancelTimer( hTimerB );			
		} else return;
		break;
	}

	case PROCEEDING_CANCELED:
		// Timer B may still be doing 64*T1, stop it
		SIPStackImpl::instance->cancelTimer( hTimerB );	
		// no break

	case PROCEEDING:	
	{
		STATE cur = state;
		if ( this->changeStateAtomic( cur, TERMINATING ) == cur ) {

		} else return;
		break;
	}

	case PROCEEDING_NAT:
		if ( this->changeStateAtomic( PROCEEDING_NAT, TERMINATING ) == PROCEEDING_NAT ) {
			SIPStackImpl::instance->cancelTimer( hTimerA );
		} else return;
		break;

	case COMPLETED:
		if ( this->changeStateAtomic( COMPLETED, TERMINATING ) == COMPLETED ) {
			SIPStackImpl::instance->cancelTimer( hTimerA );		// == timer D
		} else {
			assert(0);
			return;
		}
		
		// dialog already decreased 'remainingCTs' upon error response, may have been
		// kept around to allow challenge response
		dialog = 0;
		break;

	case RETRANSMITTING:
		YIELD();
		goto again;

	case TERMINATED_UAC:
		if ( this->changeStateAtomic( TERMINATED_UAC, TERMINATING ) == TERMINATED_UAC ) {
			SIPStackImpl::instance->cancelTimer( hTimerB );		// 64*T1 timer for early dialogs
			if (DialogImpl *d = dialog) {
				dialog = 0;
				d->endEarlyDialogsAfterTimeout();				
			}
		} else {
			assert(0);
			return;
		}
		break;

	case TERMINATED:
	default:
		return;
	};

	this->reportError( E_CT_ABORTED );
}

}}

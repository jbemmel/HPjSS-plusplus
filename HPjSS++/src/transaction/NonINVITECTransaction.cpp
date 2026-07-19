#include "StdAfx.h"
#include "NonINVITECTransaction.h"
#include "NonINVITESTransaction.h"
#include "SIPResponse.h"
#include "../dialog/DialogImpl.h"

namespace SIP { namespace impl {

#define hTimerE retransmissionTimer

NonINVITECTransaction::NonINVITECTransaction()
: ClientTransactionBase(timerE), hTimerF(timerF,this), timeE(0)
{
}

// virtual
NonINVITECTransaction::~NonINVITECTransaction()
{
	// just in case timers are still running
	this->abort();

	assert( this->tx == 0 );
}

void
NonINVITECTransaction::reuse()
{
	assert( hTimerE.isStopped() );
	assert( hTimerF.isStopped() );
	TraceEx( "NICT(%p) reuse", this );

	hTimerF.setCallback( timerF );	// always restore

	ClientTransactionBase::doReuse();
	TransactionState::reuseNICT( *this );
}

unsigned
NonINVITECTransaction::sendRequest( Param *viaParams, bool rtt )
	throw (IOException,	NeedMoreBufferException,
			ParseException, InvalidArgumentException)
{
	if ( changeStateAtomic(UNDEFINED, TransactionBase::TRYING) == UNDEFINED ) {
		
		assert( hTimerE.isStopped() );

		if (rtt) flags = (E_FLAGS) (flags | E_MEASURE_RTT);

		// in any case, set timeout timer F at 64*T1 (~32 seconds by default)
		// TraceEx( "setTimerF for CT(%p) to %d", this, 64*getTransceiver().getT1() );
		SIPStackImpl::instance->setTimer( hTimerF, 64*getTransceiver().getT1() );

		timeE = 1;
		this->addRef();		// avoid RACE with timer F
		try {
			TxContext &tx = ClientTransactionBase::doSendRequest( viaParams );
			unsigned n = tx.msgsize;
			this->onTXComplete(tx);
			if (this->decRef()) {

				// XXX in some way, timer E is still running here sometimes @todo find out why
				SIPStackImpl::instance->cancelTimer( hTimerE );
				this->reuse();
			}
			return n;
		} catch (...) {
			SIPStackImpl::instance->cancelTimer( hTimerF );
			state = TERMINATED;
			req = 0;	// in case 'no suitable transport' was thrown
			
			// Dialog is caller, like this count gets decremented twice
			// if (dialog) dialog->onCTError( *this, true );

			if (decRef()) {
				this->reuse();	// ClientTransactionBase called unregister
			}
			throw;	// report synchronously, not via stack.onCTError
		}
	} else {
		LOG( E_LEVEL_WARNING, E_TRANSACTION, 
			"NICT sendRequest state!=UNDEFINED" );
		throw IOException( "Invalid NICT state" );	// report as async error?
	}
}

void
NonINVITECTransaction::onTXComplete( TxContext &c )		// c == request bytes
{
	//LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG, 
	//	"NICT(%p) onTXComplete(%p)", this, &c );
	assert( c.state == Context::S_TXING );
	c.state = Context::S_ISSUED;

// again:
	STATE s = state;
	switch (s)
	{
	case TRYING:
	case PROCEEDING:
		assert( this->tx==0 || this->tx == &c );
		this->v_tx = &c;	// (re)set it
		break;

	case RETRANSMITTING:	
		// YIELD();	// On Linux and WinCE, onTxComplete is synchronous!
		// goto again;
		assert( this->tx == &c );	// XXX could be replaced in mean time
		break;

	default:
		assert( s==COMPLETED || s==TERMINATING || s==TERMINATED );
		assert( this->tx==0 || this->tx == &c );
		this->v_tx = 0;		// no need for atomic, can only be the request
		c.release();
	}

	// if ( decRef() ) this->reuse();
}


// virtual 
void 
NonINVITECTransaction::cancel() 
	throw (IOException,InsufficientMemoryException,ParseException)
{
	// For now, nothing. INFO may be CANCELed, though few people do that
	// Should abandon the transaction here
	// TraceEx( "Warning: SHOULD NOT CANCEL non-INVITE request" );

	this->abort();
}


void	// state changes when moving to COMPLETED (TERMINATED for reliable transports)
NonINVITECTransaction::onCompleted( ResponseCode c )	
{
	SIPStackImpl::instance->cancelTimer( hTimerE );
	SIPStackImpl::instance->cancelTimer( hTimerF );
	
	bool isUnreliable = (tx==0) || !tx->iopoint->isReliable();

	if ( isUnreliable ) {
		// timer K: reuse timerF handle
		hTimerF.setCallback( timerK );
		SIPStackImpl::instance->setTimer( hTimerF, getTransceiver().getT4() );
	} else {
		this->unregister();
	}
}

// virtual
void 
NonINVITECTransaction::onResponse( SIPResponse &r )
{
	ResponseCode c = r.getStatusCode();
	
	// Protect against case where r==1xx and 2xx overtakes it 
	// (should not happen on mono-thread UDP...)
	addRef();

	LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG, 
		"NICT(%p) onResponse: %d state=%d", this, c, state );

#ifndef NDEBUG
	if ( this->req && !this->req->getFirstViaBranch().equals( 
		r.getFirstViaHeader().getBranch() ) ) {
		LOG( E_LEVEL_WARNING, E_TRANSACTION, "NICT Via branch mismatch in response!" );
	}
#endif

	// By far most common: final (2xx or other) response, TRYING
	// Could optimize this
	// if LIKELY( IS_FINAL(c) && state == TransactionBase::TRYING ) {
	
	bool isReliable = SIPTxPointImpl::getRXContext(r)->iopoint->isReliable();

	switch (state)
	{
    case TransactionBase::TRYING:

		if LIKELY(IS_FINAL(c)) {
trying1: switch (this->changeStateAtomic( TransactionBase::TRYING, 
			 isReliable ? TERMINATED : COMPLETED ))
		{
		case TransactionBase::TRYING:	// OK, common
			break;	// OK

		case COMPLETED:		// RACE with a retransmitted response
		case TERMINATED:
		case UNDEFINED:
			goto release;	// RACE with timeout timer

		case RETRANSMITTING:
			// don't wait, but make sure state is accurate
			if RARELY(this->changeStateAtomic( RETRANSMITTING, COMPLETED ) != RETRANSMITTING) {
				LOG( E_LEVEL_WARNING, E_TRANSACTION, "looping" );
				goto trying1;
			}
			break;

		default:
			assert(0);
			goto release;
		}

		// check for timestamp
		if (flags & E_MEASURE_RTT) {
			getTransceiver().reportMeasurement( txTime );
		}

		this->onCompleted(c);

		} else {	// provisional response
trying2: switch (this->changeStateAtomic( TransactionBase::TRYING, PROCEEDING ))
		{
		case TransactionBase::TRYING:
			if RARELY( c == SIP::TRYING ) goto release;
			break;	// OK

		case COMPLETED:		// RACE with a retransmitted response
		case TERMINATED:
		case UNDEFINED:
		// case TIMEOUT:
			goto release;	// RACE with timeout timer

		case RETRANSMITTING:
			// don't wait, but make sure state is accurate
			if RARELY(this->changeStateAtomic( RETRANSMITTING, PROCEEDING ) != RETRANSMITTING) {
				LOG( E_LEVEL_WARNING, E_TRANSACTION, "looping" );
				goto trying2;
			}
			break;

		default:
			assert(0);
			goto release;
		}

		// check for timestamp
		if (flags & E_MEASURE_RTT) {
			getTransceiver().reportMeasurement( txTime );
		}
		
		// Cancel & restart timer E
		if ( !isReliable) {
			SIPStackImpl::instance->cancelTimer( hTimerE );
			assert( state == PROCEEDING );

			// Assumption: T2 == 8*T1
			SIPStackImpl::instance->setTimer( hTimerE, getTransceiver().getT2() );	
		}
	}
	break;	// end case (TRYING)
          
	case RETRANSMITTING:
	case PROCEEDING:
		if ( IS_FINAL(c) ) {  // 200-699

			STATE s;
again:		switch ( s = this->changeStateAtomic( PROCEEDING, 
				isReliable ? TERMINATED : COMPLETED ) )
			{
			case TRYING:	// can happen when RETRANSMITTING moved to TRYING
				YIELD();
				goto trying1;

			case PROCEEDING:
				this->onCompleted(c);
				break;

			case RETRANSMITTING:
				YIELD();
				goto again;

			case COMPLETED:
				TraceEx( "NICT in COMPLETED state: ignoring response %d", c );
				goto release;

			default:
				TraceEx( "NICT invalid state: %d (now=%d) in onResponse", s, state );
				assert(0);
			}
		} else if ( c == SIP::TRYING ) goto release;
		break;
            
    // Only unreliable transports will see this state
    case COMPLETED:
	case TERMINATED:
		TraceEx( "NICT onResponse: ignoring (retransmission?) state=%d", state );
		goto release;	// not to dialog or app
	}

	// filter CANCEL responses from app/dialog (dialog refcount is not increased for CANCEL)
	if (msgtype != SIPMessage::CANCEL) {
		try {
			// XX have seen RACE with CTError on other CT here, dialog may be pooled?
			if ( DialogImpl *d = dialog ) {
				d->onResponse( r, *txPoint, this );
			} else {
				txPoint->processResponse( r, this );
			}
		} catch (...) {	// can also be failed authentication
			// For UDP Timer K still running, it will unregister; for TCP already unregistered
			// assert( hTimerF.getCallback() == timerK );

			TraceEx( "## exception in NICT(%p):onResponse", this );

			// this->unregister();
			// SIPStackImpl::instance->cancelTimer( hTimerF );	// stop timer K
			// if ( decRef() ) this->reuse();
			// throw;
		}
	}

	// here, *after* going through app, release request tx if COMPLETED or later
	if (this->state >= COMPLETED) {
		this->freeTX();
	}
	
release:	
	if ( decRef() ) {
		// this->unregister();
		this->reuse();
	}
}

void
NonINVITECTransaction::onTimerK()	// only called for unreliable transports, blocks retransmissions
{
	assert( state == COMPLETED || state == UNDEFINED );

	// debugging: on linux, the assert fires
#ifndef NDEBUG
	if ( TxContext *t = tx) {
		LOG( E_LEVEL_WARNING, E_TRANSACTION, 
			"timerK: tx not freed, timeE=%d st_retrans=%d state=%d contents:\n%.*s",
			timeE, st ? ((NonINVITESTransaction*) st)->getRetransmissionsReceived() : 0,
			state, t->msgsize, t->startOfMessage() );
	}
#endif
	// assert( !tx );		// TX should have been freed long ago

	// TraceEx( "NICT(%p) timerK fired state=%d refcount=%d", this, state, refcount );

	this->addRef();		// prevent parallel reuseCT
again:	switch (this->changeStateAtomic( COMPLETED, TERMINATED ))
	{
	case UNDEFINED:
		decRef();
		return;

	case COMPLETED:
		this->unregister();
		if (decRef()) {
			this->reuse();
		} else {
			TraceEx( "NICT (%p): refcount!=0, not reusing yet (IOComplete should follow?)", this );
		}
		break;

	case RETRANSMITTING:
		YIELD();
		goto again;

	default:
		assert(0);
		if (decRef()) this->reuse();
	}
}

void
NonINVITECTransaction::timerK( void * p )
{
	NonINVITECTransaction* _this = (NonINVITECTransaction*) p;
	_this->onTimerK();
}

void
NonINVITECTransaction::onTimerE()
{
	LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG, 
		"NICT(%p) timer E(%d) state=%d", this, 
		timeE, state );

	STATE oldstate = state;
	switch (oldstate) {
		case TRYING:
			timeE *= 2;

			// RFC4320 NIT fixes: for any transport, after T2 send 100 Trying
			// Though not strictly true, assume T2 = 8 * T1, to avoid sending
			// trying more than once
			//
			// But the RFC probably meant T2 *as seen by the client*
			// so better do this in NIST, after 3 retransmissions from the client
			break;
		
		case PROCEEDING:
			timeE = 8;	// min below will select T2(8*t1) as interval
			break;

		default:
			return;
	}
	if (this->changeStateAtomic( oldstate, RETRANSMITTING ) == oldstate) {
		try {
			// TraceEx( "NICT: time=%dms retransmit tx=%p", getMilliSeconds(), tx );
			if (retransmit( hTimerE, 
				(timeE<=8?timeE:8) * getTransceiver().getT1(), msgtype )) {
				// tx may be 0 when still busy transmitting
				this->onTXComplete( *tx );
			}
		} catch (...) {
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"NICT(%p) Exception in retransmit (probably port unreachable IO)", this );
			
			// usually port unreachable
			SIPStackImpl::instance->cancelTimer( hTimerF );
			this->reportError( E_CT_TX_ERROR );
			return;
		}
		// Atomic should not be needed, but just in case
		this->changeStateAtomic( RETRANSMITTING, oldstate );
	} else {
		LOG( E_LEVEL_WARNING, E_TRANSACTION, 
			"NICT: cannot retransmit oldstate=%d", oldstate );
	}
}

void
NonINVITECTransaction::timerE( void * p )
{
	NonINVITECTransaction* _this = (NonINVITECTransaction*) p;
	_this->onTimerE();
}

void
NonINVITECTransaction::onTimerF()
{
	LOG( E_LEVEL_TRACE, E_TRANSACTION, "NICT(%p) timer F state=%d", this, state );
	STATE old = TRYING;

again: switch ( this->changeStateAtomic( old, TERMINATING ) ) 
	{
	case PROCEEDING:			// can also be
		if (old==TRYING) {
			old = PROCEEDING;
			goto again;
		}
		// no break

	case TRYING:						// OK
		SIPStackImpl::instance->cancelTimer( hTimerE );	// stop retransmit
		this->reportError( E_CT_TIMEOUT );
		break;

	case RETRANSMITTING:
		YIELD();
		goto again;

	case COMPLETED:	// ie RACE with onResponse changing state, just before cancel
		return;

	default:
		assert(0);
	}
}

void
NonINVITECTransaction::timerF( void * p )
{
	NonINVITECTransaction* _this = (NonINVITECTransaction*) p;
	_this->onTimerF();
}

void 
NonINVITECTransaction::abort()
{
	// TraceEx( "NICT(%p)::abort state=%u", this, this->state );
	STATE old = TRYING;

again: switch ( this->changeStateAtomic( old, TERMINATING ) ) 
	{
	case UNDEFINED:
		return;					// ignore

	case PROCEEDING:			// can also be, though rare
		if (old==TRYING) {
			old = PROCEEDING;
			goto again;
		}
		// no break

	case TRYING:						// OK
		SIPStackImpl::instance->cancelTimer( hTimerE );	// stop retransmit
		SIPStackImpl::instance->cancelTimer( hTimerF );
		this->reportError( E_CT_ABORTED );
		break;

	case COMPLETED:		// only waiting for timer K, same processing as there
		if ( this->changeStateAtomic( COMPLETED, TERMINATED ) == COMPLETED ) {
			SIPStackImpl::instance->cancelTimer( hTimerF );	// == timer K
			this->unregister();
			if (this->isTerminated()) {
				this->reuse();
			}
		}
		break;

	case RETRANSMITTING:
		YIELD();
		goto again;
	
	case TERMINATING:
	case TERMINATED:
		break;

	default:
		TraceEx( "NICT abort() failed, state is %d", state );
		assert(0);
	}
}

/**
 * Same as NonINVITECT::sendRequest, except that the branch-id isn't random
 * and it must be sent to the same next hop
 */
unsigned
NonINVITECTransaction::sendCancel( const SocketAddress &origHop, 
								  SIPRequest &cancel, unsigned nt1, unsigned bufsize ) 
	throw (IOException, SIPException)
{
	addRef();
	if ( this->changeStateAtomic( UNDEFINED, TRYING ) == UNDEFINED ) {

		// in any case, set timeout timer F at 64*T1 (~32 seconds by default)
		if (nt1==0) nt1 = getTransceiver().getT1();
		SIPStackImpl::instance->setTimer( hTimerF, 64*nt1 );

		timeE = 1;

		// Add this pointer as separate 'i' via parameter, to find back
		// this CT for responses
		intptr_t idbuf[2];
		int len = Scan::ptr2ascii( idbuf, this );	// len==8 for 64 bit
		Param i("i",string( (char*) idbuf, len ) );
		RFC3261::ViaHeader &via = cancel.getFirstViaHeader();
		via.addParameter( i );
		
		TxContext &t = SIPStackImpl::instance->getTxContext( origHop, bufsize );
		try {
			unsigned n = getTransceiver().doSendReq( cancel, t, this );
			this->onTXComplete( t );	// XX @todo simplify logic
			if (decRef()) this->reuse();
			return n;
		} catch (...) {
			this->tx = 0;
			t.release();

			// i.e. TX buffer to small or unable to connect (TCP)
			// treat as synchronous transport error, abort
			SIPStackImpl::instance->cancelTimer( hTimerE );	

			//
			// In extreme cases, timerF may already have fired. 
			//
			SIPStackImpl::instance->cancelTimer( hTimerF );
			this->unregister();
			state = TERMINATED;
			if (decRef()) {
				this->reuse();
			}
			throw;	// report as async error?
		}
	} else {
		if (decRef()) this->reuse();
		throw IOException( "Invalid NICT state" );	// report as async error?
	}
}

}}

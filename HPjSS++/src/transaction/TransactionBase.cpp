#include "StdAfx.h"
#include "TransactionBase.h"
#include "SIPStack.h"
#include "../SIPTxPointImpl.h"
#include "../transport/IOPoint.h"

namespace SIP { namespace impl {

TransactionBase::TransactionBase( /*SIPStackImpl& s*/ )
: /*stack(s),*/ dialog(0), io(0), refcount(0), state(UNDEFINED), flags(E_NONE)
, msgtype(SIPMessage::NONE)
{

}

TransactionBase::~TransactionBase()
{
	// Prevent crash of pending IO completion event referring to this transaction
	freeTX();
}

bool
TransactionBase::retransmit( Timer &t, unsigned msInterval, SIPMessage::TYPE type )
	throw (IOException)
{
	// assert( tx );	Can be 0, when already retransmitting
	// TraceEx( "TransactionBase::retransmit %d", timesT1 );

	// don't clear it, we need the reference to tx upon shutdown
	if (TxContext *tc = (TxContext*) tx) {
		// may be in the process of transmitting
		// TODO Need to lock tc here!
		IOPoint *io = tc->iopoint;
		if (io && (tc->state == Context::S_ISSUED)) {

			// set timer before sending, to avoid RACE?
			// SIPStackImpl::instance->setTimer( t, msInterval );
			// min( timesT1 * lp->getT1(), lp->getT2()) );

			// Forget about measuring RTT for retransmissions ?
			// No, only indication that original RTT might have been too small
			// this->flags = (E_FLAGS) (this->flags & ~E_MEASURE_RTT);

			/// @todo could pass timer + intervalcount here, iopoint knows its T1
			io->retransmit( type, *tc );
			SIPStackImpl::instance->setTimer( t, msInterval );
			return true;
		} else {
			// This happens when the IOCompleteEvent is extremely 
			// delayed (4sec), e.g. when specifying an IP address of a 
			// remote server that is not listening
			LOG( E_LEVEL_WARNING, E_TRANSACTION,
				"Transaction: retransmit(timer) failed (perhaps DNS ongoing),"
				"tc->state=%d io=%p", tc->state, io );

			// If still waiting, re-set the timer to try again later
			if ( tc->state != Context::S_ISSUED ) {
				SIPStackImpl::instance->setTimer( t, msInterval );
			}
		}
	} else {
		LOG( E_LEVEL_WARNING, E_TRANSACTION, 
			"retransmit: unable to get TX for retransmit" );
		// assert(0);
	}
	return false;
}

void
TransactionBase::retransmit() throw (IOException)
{
	STATE cur = state;
	switch (cur)
	{
	case RETRANSMITTING:
		TraceEx( "Already RETRANSMITTING" );
		break;

	case PROCEEDING:
	case COMPLETED:
		if (this->changeStateAtomic( cur, RETRANSMITTING ) == cur) {
			// don't clear it? Could do so now!
			if (TxContext *t = (TxContext*) tx) {
				if (t->state == Context::S_ISSUED) {
					// this will check state==S_ISSUED too,
					// exception thrown
					t->iopoint->retransmit( SIPMessage::RESPONSE, *t );
				} else {
					LOG( E_LEVEL_WARNING, E_TRANSACTION, 
						"retransmit: invalid TxContext state:%d", t->state );
					// assert(0);

					// XX Should reuse t here?
				}
			} else {
				//
				// Can happen: when just transitioned from PROCEEDING, final response was
				// sent but onTxComplete must still be called. Retransmit can then safely
				// be skipped (since it is in progress already)
				//
				// Or already RETRANSMITTING
				//
				LOG( E_LEVEL_WARNING, E_TRANSACTION, 
					"TB: Unable to retransmit, tx=0 (state:%d)", state );
			}

			assert( state == RETRANSMITTING );
			this->changeStateAtomic( RETRANSMITTING, cur ); // needs to be atomic?
			assert( state != RETRANSMITTING );	// beware of loops!
			break;
		}
		// else fallthrough

	default:
		TraceEx( "ST(%p) : not retransmitting, cur=%d state=%d", this, cur, state );
		assert( state != RETRANSMITTING );
	}
}

void
TransactionBase::doReuse()
{
	assert( state == TERMINATED );

	// Saw this happen upon shutdown
	assert( refcount==0 );

	// if there is still a TX context, release it
	// XXX if there is not, potential onTxComplete when in pool ?
	// No, NICT frees tx much earlier
	freeTX();

	dialog = 0;
	io = 0;

	flags = E_NONE;
	msgtype = SIPMessage::NONE;
	state = UNDEFINED;
}


}}	// namespace

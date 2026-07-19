#ifndef TRANSACTION_BASE_H
#define TRANSACTION_BASE_H

#include "../transport/TxObserver.h"

/*
#include "SIPRequest.h"
#include "mystring.h"
#include "../SIPStackImpl.h"
#include "../transport/TxContext.h"
#include "../transport/RxContext.h"
#include "../util/TimerFactory.h"
#include "../transport/IOPoint.h"
*/

namespace SIP { namespace impl {

class IOPoint;
class DialogImpl;

class TransactionBase : public TxObserver
{
public:
	enum STATE {
		UNDEFINED,
		
		CALLING,
		CALLING_CANCELED,	//< Pseudo ICT state, CALLING and CANCEL received (not forwarded)
		TRYING,

		RETRANSMITTING,		//< pseudo-state

		PROCEEDING,
		PROCEEDING_NAT,		//< Pseudo ICT state, PROCEEDING with retransmissions for NAT
		PROCEEDING_CANCELED,//< Pseudo ICT state, PROCEEDING and CANCEL received (forwarded)

		COMPLETED,
		CONFIRMED,

		TERMINATING,		//< Pseudo state, to avoid reuse while reporting an error

		/**
		 * pseudo-state, waiting for forked responses after 2xx (UAC / B2BUA applications)
		 */
		TERMINATED_UAC,

		/** 
		 * pseudo-state, absorbing retransmissions & retransmitting 2xx (IST)
		 */
		TERMINATED_UAS,
		TERMINATED,		
	};

	inline STATE getState() const { return state; }

	// used e.g. for registrations
	inline DialogImpl* setDialog( DialogImpl &d ) {
		// In case of forking at B2BUA, only take first Dialog
		if (!dialog) {
			dialog = &d;
			return 0;
		}
		return dialog;
	}

	inline DialogImpl* getDialog() const {
		return dialog;
	}

	inline void clearDialog() {
		this->dialog = 0;
	}

	inline DialogImpl* getClearDialogAtomic() {
		return (DialogImpl*) XCHG_PTR( &v_dialog, 0 );
	}

	inline bool isCompleted() const {
		return state >= COMPLETED;
	}

	inline bool isTerminated() const { 
		return (state==TERMINATED) && refcount==0; 
	}

	inline SIPMessage::TYPE getMessageType() const { 
		return msgtype; 
	}

	inline void addRef() {
		//TraceEx( "addRef this=%p count=%d", this, refcount );
		ATOMIC_INC_NORET( &refcount );
	}

	inline bool decRef() {
		//TraceEx( "decRef this=%p count=%d", this, refcount );
		assert( refcount>0 );
		return (ATOMIC_DEC( &refcount ) == 0) && state==TERMINATED;
	}
	
	// XXX this->io not set correctly! @todo fix it
	// inline IOPoint* getIOPoint() const { return io; }

protected:
	union {
		DialogImpl* dialog;			// used for routing responses (CT), and timeout / CANCEL (ST)
		void* volatile v_dialog;
	};

	IOPoint *io;

	/**
	 * Need a reference count to avoid reusing transactions while
	 * IO events are pending
	 */
	volatile int refcount;

	union {
		volatile STATE state;
		unsigned volatile v_state;
	};

	enum E_FLAGS {
		E_NONE			= 0,
		E_MEASURE_RTT	= 1,	//< Use this transaction to measure RTT (except when retransmission)
	} flags;

	// Copy of message type, needed e.g. for ST matching
	SIPMessage::TYPE msgtype;
		
	TransactionBase();	
	virtual ~TransactionBase();

	bool retransmit( util::Timer &t, unsigned msInterval, SIPMessage::TYPE type ) 
		throw (IOException);

	/**
	 * Retransmits current tx context (if any), without timer
	 */
	void retransmit() throw (IOException);

	void doReuse();

	/**
	 * Change the state atomically, if it is equal to the given current value
	 * @return initial value of the state, before changing
	 */
	inline STATE changeStateAtomic( STATE oldstate, STATE newstate ) {
		// TraceEx( "Transaction(%p): try change state %d->%d cur=%d", this, oldstate, newstate, state );

		return (STATE) CMPXCHG( &v_state, newstate, oldstate );
	}


};

}}

#endif

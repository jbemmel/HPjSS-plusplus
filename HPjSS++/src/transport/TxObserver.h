#ifndef TXOBSERVER_H
#define TXOBSERVER_H

#include "../util/AtomicStack2.h"

namespace SIP { namespace impl {

class TxContext;
class SIPTxPointImpl;

/**
 * A TxObserver maintains a reference to a TxContext, and can be part of an atomic stack
 */
class TxObserver : public util::StackItem
{
public:
	inline bool isTXEqual( TxContext *t ) const { return this->tx == t; }

	inline TxContext* getClearTXAtomic() {
		return (TxContext*) XCHG_PTR( &v_tx, 0 );
	}

	inline void clearIfEqual( TxContext &c ) {
		CMPXCHG_PTR( &v_tx, 0, &c );
	}

	inline TxContext* getTX() const { return tx; }

protected:
	inline TxObserver() : util::StackItem(), tx(0) {}

	inline void setTX( TxContext &tc );
	inline void freeTX();

	union {
		TxContext* tx;		//< the request(CT) or last response(ST), for retransmissions
		void* volatile v_tx;
	};
};

}}	// namespace

#include "../SIPStackImpl.h"

namespace SIP { namespace impl {

inline void TxObserver::setTX( TxContext &tc ) {

	assert( tx != &tc );

	// If there is an existing tx, see if it can be freed now
	TxContext *cur = (TxContext*) XCHG_PTR( &v_tx, &tc );

	// Try to free current, wont happen when it is not DONE_TX
	if (cur) {
		// TraceEx( "setTX: freeing tx=%p state=%d", cur, cur->state );
		cur->release();
	} else {
		// TraceEx( "setTX: cur==0");
	}
}

inline void TxObserver::freeTX() {
	if (TxContext *t = getClearTXAtomic()) {
		t->release();
	}
}


}}

#endif

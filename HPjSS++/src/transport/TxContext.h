#ifndef TXCONTEXT_H
#define TXCONTEXT_H

#include "Context.h"
#include "SIPMessage.h"

namespace SIP { namespace impl {

class TxObserver;

#define TXBUFSIZE 1472		//< 1500 - IP(20) - UDP(8)
#define UDPTXLIMIT 1300		//< Anything larger should be sent over TCP

/**
 * A TxContext contains all state needed during transmission of a SIP message
 *
 * ClientTransactions contain a TxContext for retransmissions
 */
class TxContext : public Context
{
// for now
public:

	/**
	 * In order to support HA / failover, a backup address is determined
	 * upon transmission. A transport failure to the primary address results
	 * in this backup being tried
	 *
	 * XX manner to calculate backup hop differs for UA / proxy
	 * UA is much simpler: check "the other" registration for its Service-Route
	 */
	// SOCKSTRUCT backupAddress;

	string excess;		//< Allocated when sending over TCP, defines leftover

	unsigned msgsize;	//< Valid bytes (excluding excess)
	unsigned bufsize;	//< Size of allocated buffer below

	// debug
	//static TxContext *firstTx;
	//TxContext *nextTx, *prevTx;

	// Start of raw bytes memory, TODO could align this by 16/32 bytes
	// TxContext is used for reparsing sent request!
	uintptr_t msgbuf;

public:


	inline void* operator new( size_t s, unsigned msgbytes ) throw() {	// XX throw() true?
		// Note that 'msgbuf' already gives us 4 or 8 bytes more than msgbytes
		
		// Note: 23/11/07 discovered a BUG in MS implementation! when size is > 9012 it crashes?
		// return ::_aligned_malloc( s+msgbytes, 32 );
		void *p = 0;
		int err = ::posix_memalign( &p, 16, s+msgbytes );
		assert( err==0 );
		assert( ((reinterpret_cast<uintptr_t>(p)) & 15) == 0 );
		return p;

	}

	inline void operator delete( void* p /*, unsigned */ ) throw() {
		// TraceEx( "*** Aligned free %p", p );
		// ::_aligned_free( p );
		::free( p );
	}

	inline TxContext( STATE s, const SocketAddress &a ) throw()
		: Context( s, 0, a ), msgsize(0)
	{
		/* debug
		this->nextTx = firstTx;
		this->prevTx = 0;

		if (firstTx) firstTx->prevTx = this;
		firstTx = this;
		*/
	}

	inline char* startOfMessage() const {
		return (char*) &msgbuf;
	}

	inline void initNext( TxContext &next, unsigned nbytes ) {
		next.iopoint = this->iopoint;	// ?? needed ??
		next.flags = this->flags;
		this->iopoint = 0;
		this->msgsize = nbytes;
	}

	// inline bool useTransForTX() const { return trans != 0; }

	inline void release();

	inline bool isDone() {
		return this->tryChangeState( Context::S_ISSUED, Context::S_POOLED );
	}

	inline ~TxContext() {
		excess.freeIndependentCopy();

		/* debug
		if (firstTx == this) {
			firstTx = nextTx;
			if (nextTx) nextTx->prevTx = 0;
		} else {
			if (nextTx) nextTx->prevTx = prevTx;
			if (prevTx) prevTx->nextTx = nextTx;
		}*/
	}

	/**
	 * Clears this TxContext, called by stack (Linux only)
	 */
	inline void reuse() {
		// TraceEx( "TxContext::reuse this=%p", this );
		// assert( trans==0 || !trans->isTXEqual( this ) );

		excess.freeIndependentCopy();

		flags = F_NONE;
		iopoint = 0;
		msgsize = 0;	// not strictly needed, but clearer
	}
};

}}	// namespace

#endif

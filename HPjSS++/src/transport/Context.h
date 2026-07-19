#ifndef CONTEXT_H
#define CONTEXT_H

#include "../StdAfx.h"
#include "defs.h"
#include "../util/FIFOQueue.h"
#include "SocketAddress.h"

#ifdef LINUX
#include <netinet/in.h>
#endif

namespace SIP { namespace impl {

class IOPoint;

/**
 * Abstract base class for both RX and TX contexts, to share common elements
 * IO completion routine gets both rx and tx; better if common members are accessible
 */
class Context : public QueueItem
{
// for now: public
public:
	SocketAddress addr;	//< Address from which this message was received / to which it is sent
	IOPoint* iopoint;	//< IOPoint on which this was received, also used for replies

	enum STATE {
		S_POOLED,		//< In (or about to be put in) resource pool
		S_ISSUED,		//< Removed from resource pool (or new)
		S_RXING,		//< Receiving
		S_TXING,		
		// S_DONE_TX,	//< Transmitted, now changed to S_ISSUED
		S_DONE_RX,		//< Received
		S_RX_TRANS,		//< Received and associated with a (Server) transaction
		S_DELETED		//< destructor called
	};

	union {
		STATE state;
		volatile unsigned u_state;
	};

	enum FLAGS {
		F_NONE			= 0x00,		///< Initializer
		F_RETRANS		= 0x01,		///< If set, this is a transmission

		F_MSG_CONFIRM	= 0x800,	///< On Linux, indicate progress to linklayer
	};

	unsigned flags;	// could be less bits

protected:

	inline Context( STATE s, IOPoint *iop ) 
		: iopoint(iop), state( s ), flags( F_NONE ) 
	{
	}

	inline Context( STATE s, IOPoint *iop, const SocketAddress &a ) 
		: addr(a), iopoint(iop), state( s ), flags( F_NONE ) 
	{
	}


public:
	// virtual ~Context() {}

	// inline bool isRX() const { return (flags & F_RX) != 0; }

	/**
	 * Atomically replaces the current state with the new state
	 */
	inline STATE swapStateAtomic( STATE newState ) {
		return (STATE) XCHG( &u_state, newState );
	}

	/**
	 * Atomically enters newState when the current state matches oldState
	 */
	inline bool tryChangeState( STATE oldState, STATE newState ) {
		return CMPXCHG( &u_state, newState, oldState ) 
			== (unsigned) oldState;
	}

	/**
	 * Atomically enters newState when the current state matches oldState, 
	 * and returns original state
	 */
	inline STATE tryChangeState2( STATE oldState, STATE newState ) {
		return (STATE) CMPXCHG( &u_state, newState, oldState );
	}
};

}}	// namespace

#endif

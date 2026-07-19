#ifndef INVITECT_H
#define INVITECT_H

#include "ClientTransactionBase.h"

namespace SIP { namespace impl {

/**
 * Used for INVITE Client Transactions (17.1)
 */
class INVITECTransaction : public ClientTransactionBase
{
	Timer hTimerB;

	unsigned timeA;	// 8 bits would be enough

	bool timerC;	//< Cheap timer C implementation for proxies: mark and sweep

	static void CALLBACK timerA( void *_this );
	static void CALLBACK timerB( void *_this );
	static void CALLBACK timerD( void *_this );

	void onTimerA();
	void onTimerB();
	void onTimerD();

	virtual void onResponse( SIPResponse &r );
	virtual void onTXComplete( TxContext &c );

public:
	INVITECTransaction( );
	virtual ~INVITECTransaction( );

	// inlined because the common case does nothing
	inline void processTimerC() 
		throw (IOException,InsufficientMemoryException) {
		if (isRegistered()) {
			if (timerC) {
				this->onTimerC();
			} else {
				timerC = true;	// mark for next time
			}
			// debugging
			// if (st) this->st->getRequest().print( stderr );
		} else if (refcount || state!=TransactionBase::UNDEFINED) {
			TraceEx( "ICT pending refcount(%d): %p", refcount, this );			
		}
	}

	void onTimerC() throw (IOException,InsufficientMemoryException);

	virtual void cancel() 
		throw (IOException,InsufficientMemoryException,ParseException);

	void abort();

	virtual void reuse();

	virtual unsigned sendRequest( Param *viaParams, bool measureRTT ) 
		throw (IOException,	NeedMoreBufferException,
				ParseException, InvalidArgumentException);

private:
	TxContext* sendErrorACK( const SIPResponse &r );
	void on2xx();
	STATE nextState( ResponseCode c, bool calling ) const;
};

}}

#endif

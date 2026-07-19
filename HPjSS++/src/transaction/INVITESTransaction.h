#ifndef INVITEST_H
#define INVITEST_H

#include "ServerTransactionBase.h"

namespace SIP { namespace impl {

class INVITESTransaction : public ServerTransactionBase
{
	Timer hTimerG, hTimerH;
	timerFunction appCallback;

	unsigned timeG;		// 8 bits would be enough
	
	bool isCanceled;	// Used to filter 408 responses

	static void CALLBACK timerG( void *_this );
	static void CALLBACK timerH( void *_this );
	static void CALLBACK timerI( void *_this );

	static void CALLBACK timerApp( void *_this );

	void onTimerG() throw();
	void onTimerH() throw();
	void onTimerI() throw();
	void onAppTimer();

	virtual void onRequest( SIPRequest &r );

	bool isMergedInternal( const SIPRequest &invite ) const;

public:
	INVITESTransaction( );
	
	virtual unsigned sendResponse( SIPResponse& res ) 
		throw (IOException,BadRequest,BadResponse,ProtocolException,ParseException);

	virtual bool reuse();

	virtual void abort();

	/// API function, used by application
	virtual bool setTimer( unsigned ms, timerFunction callback );

	void on2xxACK();	//< Called for ACK on 2xx by dialog

	void start100relTimer();
	void onPRACK();

	// Called from INVITECT
	inline void sendTrying() {

	// If there are multiple branches, dont do it more than once
	// If already other responses were sent, dont do it either
	//
	// Could introduce a pseudo state for this, but then state changing
	// code becomes too complex
	//
		if (lastResponseSent==0 && state <= PROCEEDING) {
			ServerTransactionBase::doSendTrying();
		}
	}

	inline void setRetransTimer( unsigned ms ) {
		SIPStackImpl::instance->setTimer( hTimerG, ms );
	}

	inline void retrans100rel() {
		this->retransmit();
		if (TxContext *t = this->tx) this->onTXComplete( *t );
	}

	inline bool isMergedRequest( const SIPRequest &invite ) const {
		if (this->state >= PROCEEDING && this->state <= CONFIRMED) {
			return isMergedInternal( invite );
		}
		return false;
	}
};

}}

#endif

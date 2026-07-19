#ifndef NONINVITEST_H
#define NONINVITEST_H

#include "ServerTransactionBase.h"

namespace SIP { namespace impl {

class NonINVITESTransaction : public ServerTransactionBase
{
	Timer hTimerJ;
	unsigned clientRetransmissions;		// need for sending trying

	static void CALLBACK timerJ( void *_this );
	void onTimerJ();

	virtual void onRequest( SIPRequest &r );

public:
	NonINVITESTransaction();
	virtual ~NonINVITESTransaction();

	virtual unsigned sendResponse( SIPResponse& res ) 
		throw (IOException,BadRequest,BadResponse,ProtocolException,ParseException);

	virtual bool reuse();

	virtual void abort();

	virtual bool setTimer( unsigned , timerFunction  ) { return false; }

	// called by NonINVITECT
	void sendTrying();

	inline unsigned getRetransmissionsReceived() const { 
		return clientRetransmissions; 
	}
};

}}

#endif

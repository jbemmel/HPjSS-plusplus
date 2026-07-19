#ifndef NONINVITECT_H
#define NONINVITECT_H

#include "ClientTransactionBase.h"

namespace SIP { namespace impl {

class NonINVITECTransaction : public ClientTransactionBase
{
	Timer hTimerF;
	unsigned timeE;		// 8 bits would be enough

	static void CALLBACK timerE( void *_this );
	static void CALLBACK timerF( void *_this );
	static void CALLBACK timerK( void *_this );

	void onTimerE();
	void onTimerF();
	void onTimerK();

protected:
	virtual void onResponse( SIPResponse &r );

	void onCompleted( ResponseCode c );

public:
	NonINVITECTransaction( );
	virtual ~NonINVITECTransaction();

	void abort();

	virtual void cancel() throw (IOException,InsufficientMemoryException,ParseException);
	virtual void reuse();
	virtual unsigned sendRequest( Param *viaParams, bool measureRTT ) 
		throw (IOException,	NeedMoreBufferException, ParseException, InvalidArgumentException);

	inline void initCancel( unsigned inviteId, SIPTxPointImpl *tx ) {
		this->id  = inviteId;
		this->req = 0;			// becomes invalid after TX
		this->txPoint = tx;
	}

	unsigned sendCancel( const SocketAddress &origHop, SIPRequest &cancel, unsigned t1, unsigned bufsize ) 
		throw (IOException, SIPException);

private:
	void onTXComplete( TxContext &c );
};

}}

#endif

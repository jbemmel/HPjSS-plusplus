#ifndef UDPTRANSPORT_H
#define UDPTRANSPORT_H

#include "../SIPTxPointImpl.h"
#include "IOPoint.h"

#include "../util/AtomicStack2.h"
#include "../util/crit_section.h"
#include "../util/TimerFactory.h"

namespace SIP { 
namespace impl {

/**
 * Represents a UDP transport
 *
 * @note Maximum UDP data size is 
 * 0xffff - (sizeof(IP Header) + sizeof(UDP Header)) = 65535-(20+8) = 65507
 * see http://support.microsoft.com/kb/822061
 */
class UDPTransport : public IOPoint
{
	friend class SIPTxPointImpl;

public:
	UDPTransport( SIPTxPointImpl &p ) throw (IOException);
	virtual ~UDPTransport();

	// IOPoint
	virtual void close() throw (IOException);
	virtual bool enableKeepalive( bool STUNSupported );

	//virtual unsigned sendResponse( SIPResponse &res )
	//	throw (IOException,InvalidArgumentException,ParseException);

	/**
	 * Sends a STUN packet to the given address, used for keep-alive
	 * and to detect public IP+port mapping
	 */
	bool sendSTUN( const SocketAddress &to );

protected:
	void startListening( const TrafficProfile &p ) throw (IOException);
	void onMessage( RxContext &rx ) throw();

	void processSTUN( RxContext &packet ) throw();

	virtual void retransmit( SIPMessage::TYPE reqtype, TxContext& tx ) throw (IOException);

#ifdef WINDOWS
   /**
	* On Windows CE BindIOCompletion is not available, so we use the IO completion 
	* routine parameter instead. This requires that the calling thread enters an
	* alertable state, which we can only guarantee if it is our own thread
    */
	static DWORD WINAPI ThreadProc( LPVOID _this );
	HANDLE hEvent;
#endif	// WINDOWS

	// Internal methods
	unsigned doSendReq( SIPRequest &m, TxContext &tx, util::Timer *retransmissionTimer, unsigned t1 ) 
		throw (NeedMoreBufferException,IOException);
	
	unsigned doSendRes( SIPResponse &m, TxContext &tx ) 
		throw (IOException,ParseException,BadResponse,NeedMoreBufferException);

	unsigned send( TxContext& tx ) throw (IOException);

#ifdef LINUX
	static void* listenerProc( void* );
	void* receiveLoop();

	util::CrititalSection rxLock;
	SocketAddress icmpError;
#ifdef UDP_USE_SIGNALS
	int mySignal;
#endif

	volatile int nThreads;	// == 1
#endif	

private:
	bool multithread,closing;
};

}}

#endif

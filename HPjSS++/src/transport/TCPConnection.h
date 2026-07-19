#ifndef TCPCONNECTION_H
#define TCPCONNECTION_H

#include "SIPTxPoint.h"
#include "Hop.h"
#include "SocketAddress.h"

#include "IOPoint.h"
#include "../util/TimerFactory.h"

namespace SIP { namespace impl {

#ifdef _WIN32_WCE
#define TCP_USE_STUN
#endif

class TCPTransport;

/**
 * Represents a TCP connection with a peer
 *
 * @todo refcount transactions that refer to this object, dont delete it until all are done
 */
class TCPConnection : public IOPoint
{
protected:
	TCPTransport &transceiver;
	TCPConnection *nextInBucket;

	util::SyncEvent hEvent;

	SocketAddress peer;
	
	union {
		RxContext *partial;			//< Partial message received
		void* volatile v_partial;
	};

	unsigned m_uBufsize;		//< buffer allocation size used for this connection
	unsigned m_uScannedUntil;	//< Point until where EoH was searched
	unsigned m_uNextIndex;		//< Index where next bytes must be read
	unsigned m_uBodyStart;		//< Index where body starts
	int m_iBodyMissing;			//< Remaining bytes missing for body

	// unsigned msgSize;			// Current message size
	ConnectionHandler *handler;
	
	bool connected;				// if already connected or not

	friend class TCPTransport;

protected:
	// Used for active connections
	TCPConnection( TCPTransport &t, const SocketAddress &remote, 
		ConnectionHandler *h, Transport::TRANSPORT tr ) throw (IOException);

	virtual void doConnect();

	// Used for passive connections
	TCPConnection( TCPTransport &t, const SocketAddress &remote, 
		int accepted, Transport::TRANSPORT tr ) throw (IOException);

	/// @todo refcount such that this is not deleted until all transactions are gone!!
	virtual ~TCPConnection();

#ifdef WINDOWS
	static DWORD WINAPI thread( LPVOID _this );
#endif

	int waitForConnect() throw (IOException);
	
	friend class ConnectionTable;
	void receiveLoop();

	// IOPoint
	virtual void connectionLost( bool closeNow );
	virtual bool enableKeepalive( bool STUNSupported );

	//virtual unsigned sendResponse( SIPResponse &res )
	//	throw (IOException,InvalidArgumentException,ParseException);

	// overridden for SCTP
	virtual bool readData();

	// overriden for TLS
	virtual void onIncomingData( RxContext &rx ) 
		throw (IOException,NeedMoreBufferException,ParseException);

	inline void setHandler( ConnectionHandler &h ) {
		this->handler = &h;
	}

	void signalConnectionChange( bool up );

	void handleTxError( unsigned err ) const throw (IOException);

public:
	/*
	inline bool connectsTo( const Hop &target ) {
		// TODO: check !isClosed
		return target.matches( peer );
	}
	*/

	inline bool connectsTo( const SocketAddress &s, Transport::TRANSPORT t) const {
		// works for both IPV4 and IPV6
		return t == this->transport && peer.equals(s);
	}

	virtual void close();

	/**
	 * Non-blocking transmission of a message.
	 * @param tx - tx context containing the serialized message and to address
	 */
	virtual unsigned send( TxContext& tx ) throw (IOException);

	/**
	 * Same as @see send(), except that the implementation may take 
	 * special actions (e.g. see if a port unreachable was received)
	 *
	 * Should mostly get called for unreliable transports, or for 2xx
	 * to INVITE (by UAS)
	 */
	virtual void retransmit( SIPMessage::TYPE msgtype, TxContext& tx ) throw (IOException);

	/**
	 * Calculates a hash value for this connection based on the peer
	 * address (IP+port)
	 */
	inline unsigned hash() const {
		return peer.hash();
	}

protected:
	void prepareTxForSending( TxContext &tx );

#ifdef TCP_USE_STUN
	static void CALLBACK onKeepAliveTimer( void *_this );
	void keepAlive();	

	util::Timer keepAliveTimer;
	unsigned kaIntervalMs;
	bool alive;
#endif
};

}}	// namespace

#endif

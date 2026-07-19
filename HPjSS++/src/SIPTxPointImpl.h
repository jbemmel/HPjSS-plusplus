#ifndef SIPTXPOINTIMPL_H
#define SIPTXPOINTIMPL_H

#include "SIPTxPoint.h"
#include "transaction/TransactionState.h"
#include "transport/SocketAddress.h"

#ifdef LINUX
#include <netinet/in.h>
#endif

/*
#include "ResponseLine.h"
#include "transport/TxContext.h"
#include "transport/Hop.h"
#include "transaction/TransactionState.h"
*/

namespace util {
	class FIFOQueue;
}

namespace SIP { 

class SIPTransactionUser;

namespace impl {

class UDPTransport;
class TCPTransport;
class TLSTransport;

/**
 * Base class for all transceiver implementations (UDP, TCP, etc)
 */
class SIPTxPointImpl : public SIPTxPoint
{
public:
	/**
	 * @return The transport that this TxPoint represents
	 *
	inline Transport::TRANSPORT getTransport() const { return transport; }
	*/

	// inline bool isReliable() const { return transport!=Transport::UDP; }

	inline unsigned getT1() const { return T1; }
	inline unsigned getT2() const { return 8*T1; }	// fixed assumption
	inline unsigned getT4() const { return T4; }

	/**
	 * @return The IP address of TxPoint
	 */
	inline virtual const util::string& getIPAddress() const { return ip; }

	inline const SocketAddress& getAddress() const { return this->addr; }

	virtual bool openConnection( const URI &targetHost, 
		ConnectionHandler &h, Transport::TRANSPORT t ) 
		throw (IOException);

	virtual bool sendSTUN( const URI &targetHost );

	/**
	 * @return The port on which this TxPoint listens / transmits
	 */
	virtual inline unsigned short getPort() const { return addr.getPort(); }

	/**
	 * Checks if this Transceiver matches the given hop
	 * @note Does not check DNS name
	 *
	inline bool matches( const Hop& hop ) const {
		return hop.getTransport() == this->getTransport()
			&& hop.getPort() == this->getPort()
			&& ( hop.getHostName().equalsIgnoreCase( this->getIPAddress() ) 
				|| hop.isLocalhost() );
	}
	*/

	/**
	 * Appends a Via header for this transceiver, and sends the request over the wire
	 */
	TxContext& sendRequestTX( SIPRequest& req, const string& viaBranch, Param *viaParams,
		ClientTransactionBase *ctb  ) 
		throw (IOException,NeedMoreBufferException,ParseException,InvalidArgumentException);

	unsigned doSendReq( SIPRequest& req, TxContext &tx, ClientTransactionBase *ctb ) 
		throw (IOException,UnsupportedTransportException,NeedMoreBufferException);

	TxContext& sendResponseTX( SIPResponse& res )
		throw (IOException,BadRequest,BadResponse,ParseException);

	/**
	 * SIPTxPoint
	 */
	virtual void setTransactionTimers( unsigned t1, unsigned t4 ) 
		throw (InvalidArgumentException);

	virtual void destroy() throw (IOException);
	virtual unsigned sendRequest( SIPRequest& req, Param *viaParams=0 )
		throw (IOException,InvalidArgumentException,NeedMoreBufferException,ParseException);
	virtual unsigned sendResponse( SIPResponse& res ) 
		throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException);

	virtual unsigned sendErrorResponse( ResponseCode err, const util::string& reason, Header* hs,
		SIPRequest& req, ServerTransaction *st ) throw();

	virtual unsigned sendChallenge( SIPRequest &req, 
		const Challenge& ch, bool asProxy = false ) 
		throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException);

	virtual ServerTransaction& getNewServerTransaction( 
		SIPRequest &req, Dialog *dialog )
		throw (TransactionExistsException, InvalidArgumentException,
			   InsufficientMemoryException);

	virtual ClientTransaction& getNewClientTransaction( SIPRequest &req, ServerTransaction* st=0 )
		throw (InvalidArgumentException,InsufficientMemoryException);

	virtual URI getURI( bool secure ) const;

	/**
	 * Helper function, abusing the friend declaration in SIPMessage...
	 */
	inline static RxContext* getRXContext( const SIPMessage &m ) {
		return m.rx;
	}

	inline void processResponse( SIPResponse &r, ClientTransaction *ct ) {
		app.processResponse( r, *this, ct );
	}

	inline void processError( E_ERROR e, void *data ) throw() {
		try {
			app.processError( e, data );
		} catch (...) {
			TraceEx( "app. Exception in processError" );
		}
	}

	inline void processCancel( ServerTransaction &ist ) {
		app.processCancel( ist, *this );
	}

	inline void onSTUNResponse( const char* ip, unsigned port ) {
		app.onPublicAddressDiscovered( ip, port );
	}

protected:
	friend class SIPStackImpl;

	SIPTxPointImpl( SIPTransactionUser& app, const string& _ip,
		unsigned short localport,
		unsigned flags, SIPTxPointImpl *n, const string& lid ) 
		throw (IOException);

	virtual ~SIPTxPointImpl();

	void updateIPAddress() throw (IOException);

	// Updates T1 dynamically
	friend class INVITECTransaction;
	friend class NonINVITECTransaction;
	void reportMeasurement( unsigned txTimeMs );

	void startListening( const TrafficProfile &p ) throw (IOException);

	friend class UDPTransport;
	friend class TCPTransport;
	friend class IOPoint;
	
	inline void setSelectedPort( unsigned short p ) {
		this->addr.setPort( p );
	}

	/**
	 * Switches to TCP for transmission
	 * @param tx - completed TxContext, too big for UDP
	 */
	unsigned switchToTCP( TxContext &tx );

	/**
	 * Switches to TCP for transmission
	 * @param req - request to be sent
	 * @param next - next header to serialize
	 * @param tx - partially completed TxContext
	 * @param prevType - type of previous header
	 */
	unsigned switchToTCP( SIPRequest &req, Header *next, TxContext &tx, TOKEN prevType );

protected:
	friend class TCPConnection;
	friend class SCTPConnection;
	void onMessage( RxContext& context, TOKEN m );

	static util::string ip;	//< The IP address of this TxPoint, for now shared amongst all

	SIPTransactionUser& app;
	SIPTxPointImpl *next;

	unsigned options;	//< Bitmask of SIPStack#E_TX_OPTIONS like transports enabled on this TxPoint

	UDPTransport *udp;
	TCPTransport *tcp;
	TLSTransport *tls_tcp;
	TCPTransport *sctp;

	SocketAddress addr;	//< The ip/port on which this TxPoint is sending/receiving

	char uniqueTag[12];		// A unique tag for this TxP, for filtering

	// Transaction timers
	unsigned T1, T4;

	util::FIFOQueue *queues;

#ifdef WINDOWS
	static DWORD WINAPI queueReader( LPVOID _this );
#endif
#ifdef LINUX
	static void* queueReader( void* );
#endif


private:
	void onRequest( RxContext& context );
	void onResponse( RxContext& context );

	void sendBadRequest( RxContext &reqCtxt, const string& reason, 
		ResponseCode r = BAD_REQUEST, Header *hs = 0  ) throw();

	// Share these amongst all instances (TBD better solution?)
	static char sentby[INET6_ADDRSTRLEN];	// space for IP address, if not provided. May be IPv6
};

}}	// namespace

#endif

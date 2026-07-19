#ifndef TCPTRANSPORT_H
#define TCPTRANSPORT_H

#include "../SIPTxPointImpl.h"

namespace SIP { namespace impl {

class TCPConnection;
class SCTPConnection;
class SocketAddress;

class TCPTransport
{
	friend class SIPTxPointImpl;
	friend class TCPConnection;
	friend class SCTPConnection;

	SIPTxPointImpl &txPoint;
	Transport::TRANSPORT trans;		// TCP, SCTP or TLS_TCP

	bool openConnection( const URI &targetHost, ConnectionHandler &h)
		throw (IOException);

	void startListening( const TrafficProfile &p ) throw (IOException);
	void retransmit( SIPMessage::TYPE t, TxContext& tx ) throw (IOException);

	virtual void close() throw (IOException);

#ifdef WINDOWS
	static DWORD WINAPI doAccept( LPVOID _this );
#endif
#ifdef LINUX
	static void* doAccept( void* );

	void addConnection( TCPConnection &c ) throw (IOException);
	void waitForConnect( TCPConnection &c ) throw (IOException);

#endif

public:
	TCPTransport( SIPTxPointImpl &tx, Transport::TRANSPORT trans ) throw (IOException);
	TCPTransport( SIPTxPointImpl &tx ) throw (IOException);

	~TCPTransport();

	void onConnectionClosed( TCPConnection &c );

	unsigned sendTwoParts( TxContext& first ) throw (IOException);

	inline unsigned getT1() const { return txPoint.getT1(); }

protected:
	/**
	 * Internal send method, override to add content-length
	 */
	unsigned doSendReq( SIPRequest &m, TxContext &tx )
		throw (IOException,ParseException,NeedMoreBufferException);

	unsigned doSendRes( SIPResponse &m, TxContext &tx )
		throw (IOException,ParseException,BadResponse,NeedMoreBufferException);

	unsigned switchToTCP( SIPRequest &r, Header *next, TxContext& tx, TOKEN prevType );

	unsigned doSendInternal( SIPMessage &r, TxContext &tx, Header *h, unsigned nbytes,
		TOKEN prevType = END_OF_HEADERS ) throw (IOException,NeedMoreBufferException);

#ifdef WINDOWS
	inline static int enableAddrChangeEvent( SOCKET s ) {
		DWORD nBytes=0;
		return ::WSAIoctl(s, SIO_ADDRESS_LIST_CHANGE, 0,0,0,0,&nBytes,0,0 );
	}

	bool handleNetworkEvent();
	virtual TCPConnection* createPassive( SocketAddress &addr, SOCKET client );
#endif

	virtual TCPConnection& openConnectionInternal(
		const SocketAddress &to, ConnectionHandler* )
		throw (IOException);

	void closeWithError( const char* err ) throw (IOException);

#ifdef WINDOWS
	// dont use util here
	HANDLE hNetworkEvents;
#endif
#ifdef LINUX
	void acceptClient();

	int epoll_fd;
#endif

	// Save the connection handler, for refresh?
	// ConnectionHandler *connHandler;

	int m_socket;
	bool closing;

	static bool isFirst;
};

}}	// namespace

#endif

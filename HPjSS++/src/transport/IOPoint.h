#ifndef IOPOINT_H
#define IOPOINT_H

#include "RxContext.h"
#include "Transport.h"
#include "../transaction/TransactionState.h"
#include "../SIPTxPointImpl.h"

namespace SIP {

class TxContext;
class SIPMessage;
class SIPResponse;

namespace impl {

class TransactionBase;
class ServerTransactionBase;
class Hop;
class SIPTxPointImpl;

/**
 * Internal interface for routing IO read completion events and
 * IO transmission requests
 */
class IOPoint
{
public:
	/**
	 * Enables keep-alives on this IOPoint
	 * @return true iff succeeded (for UDP need to call sendSTUN explicitly)
	 */
	virtual bool enableKeepalive( bool STUNSupported ) = 0;

	virtual void connectionLost( bool closeNow ) { /* default empty */ }

	inline Transport::TRANSPORT getTransport() const { return transport; }

	inline SIPTxPointImpl& getTransceiver() const { return txPoint; }

	inline bool isReliable() const { return transport!=Transport::UDP; }

	/**
	 * Use to route a response over the same TxPoint / connection
	 * as the request came in on? needed?
	 */
	// virtual unsigned sendResponse( SIPResponse &res )
	//	throw (IOException,InvalidArgumentException,ParseException) = 0;

	virtual void retransmit( SIPMessage::TYPE reqtype, TxContext &tx ) = 0;

	/**
	 * Returns the current load on this IOPoint, in terms of
	 * the percentage of INVITE servertransactions in use
	 * @return load as 0..100
	 */
	inline unsigned getLoad( bool ist ) const {
		return transactionState.getLoad(ist);
	}

	inline ServerTransaction& getNewServerTransaction(
		SIPRequest &req, Dialog *dialog  ) {
		return transactionState.getNewServerTransaction( req, *this, dialog );
	}

	inline ServerTransactionBase* findST( const SIPRequest &req ) const {
		return transactionState.findST( req );
	}

	inline void unregisterST( ServerTransactionBase &st ) {
		transactionState.unregisterST(st);
	}

	inline ClientTransactionBase* findCT( const SIPResponse &res ) const {
		return transactionState.findCT( res );
	}

	/**
	 * Helper function
	 * @return socket
	 */
	static int createListeningSocket( Transport::TRANSPORT t,
		unsigned short& port ) throw (IOException);

	/**
	 * @note Not adding 'udp' explicitly here
	 */
	inline URI getURI( Param &transport ) const {
		URI u = txPoint.getURI( getTransport() == Transport::TLS_TCP );
		switch ( this->getTransport() )
		{
		case Transport::TCP:
			transport.setValue( "tcp" );
			u.setTransportParam( transport );
			break;

		case Transport::SCTP:
			transport.setValue( "sctp" );
			u.setTransportParam( transport );
			break;

		default: ;
		}
		return u;
	}

	inline bool isMergedRequest( const SIPRequest &invite ) const {
		return transactionState.isMergedRequest( invite );
	}

protected:
	IOPoint( SIPTxPointImpl &txp, Transport::TRANSPORT t );
	void closeWithError( const char* err ) throw (IOException);

	void onPortUnreachable( const SocketAddress &hostport ) const;
	bool isUnreachable( const SocketAddress &hostport ) const;

	SIPTxPointImpl &txPoint;

	/**
	 * ServerTransaction state is *per transport* (UDP or TCPConnection)
	 * This means that when the connection is closed, all remaining
	 * ServerTransactions are terminated
	 */
	TransactionState transactionState;

	int m_socket;
	Transport::TRANSPORT transport;	//< Used for port unreachable
};

}}	// namespace

#endif

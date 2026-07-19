#ifndef SCTPCONNECTION_H
#define SCTPCONNECTION_H

#include "TCPConnection.h"

namespace SIP { namespace impl {

/**
 * Represents a SCTP connection / association with a peer
 */
class SCTPConnection : public TCPConnection
{
	friend class ConnectionTable;
	friend class TCPTransport;

protected:
	// Used for active connections
	SCTPConnection( TCPTransport &t, const SocketAddress &remote,
		ConnectionHandler *h ) throw (IOException);

	// Used for passive connections
	SCTPConnection( TCPTransport &t, const SocketAddress &remote,
		int accepted ) throw (IOException);

	// Override TCPConnection doConnect
	virtual void doConnect();

	virtual ~SCTPConnection();

	virtual bool readData();
	virtual void onIncomingData( RxContext &rx )
		throw (IOException,NeedMoreBufferException,ParseException);

public:
	/**
	 * Non-blocking transmission of a message.
	 * @param tx - tx context containing the serialized message and to address
	 */
	virtual unsigned send( TxContext& tx ) throw (IOException);
};

}}	// namespace

#endif

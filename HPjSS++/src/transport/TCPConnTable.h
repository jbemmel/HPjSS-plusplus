#ifndef CONNECTION_TABLE_H
#define CONNECTION_TABLE_H

#include "defs.h"
#include "../util/crit_section.h"

namespace SIP { namespace impl {

class TCPConnection;
class TCPTransport;
class SocketAddress;

class ConnectionTable
{
	static TCPConnection **connections;

public:
	static void initialize( unsigned logMaxParallelConnections );
	static void deinitialize();

	static TCPConnection& findOrOpen( 
		const SocketAddress &peer, TCPTransport &t, ConnectionHandler *h,
		Transport::TRANSPORT trans );

	static void addPassive( TCPConnection& accepted );

	static void onClosed( TCPConnection &c );

private:
	static util::CrititalSection crit;
	static unsigned mask;
};

}}

#endif

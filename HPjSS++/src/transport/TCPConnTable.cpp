#include "StdAfx.h"
#include "TCPConnTable.h"

#include "TCPConnection.h"
#include "SCTPConnection.h"
#include "TCPTransport.h"

#ifdef WINDOWS
#include "TLSConnection.h"
#endif

namespace SIP { namespace impl {

// statics
unsigned ConnectionTable::mask = 0;
TCPConnection** ConnectionTable::connections = 0;
util::CrititalSection ConnectionTable::crit;

// static 
void 
ConnectionTable::initialize( unsigned logMax )
{
	connections = new TCPConnection*[ 1<<logMax ];
	memset( connections, 0, sizeof(TCPConnection*) * (1<<logMax) );
	mask = (1<<logMax) - 1;

	TraceEx( "Connection table: initialized with %d hash buckets", mask+1 );
}

// static 
void 
ConnectionTable::deinitialize()
{
	crit.enter();

	// for all connections: close, remove from table
	if (TCPConnection** cs = connections) {

		// prevent parallel onClosed
		connections = 0;

		for (unsigned n=0; n<=mask; ++n) {
			if ( TCPConnection *head = cs[n]) {
				TCPConnection *next;
				do {
					next = head->nextInBucket;
					head->close();
				} while ( (head = next) );
			}
		}
		delete [] cs;
	}

	crit.leave();
}


TCPConnection&
ConnectionTable::findOrOpen( const SocketAddress &peer, TCPTransport &t,
							ConnectionHandler *h, Transport::TRANSPORT trans )
{
	assert( connections );

	unsigned index = peer.hash() & mask;
	crit.enter();

	for (TCPConnection *c = connections[ index ]; c; c = c->nextInBucket ) {
		if ( c->connectsTo( peer, trans ) ) {
			crit.leave();
			return *c;
		}
	}

	// Allocate after looking for a place
#ifndef NDEBUG
	char ip[64];
	int len = peer.toString( ip );
	TraceEx( "ConnectionTable: creating new connection to %.*s", len, ip );
#endif
	TCPConnection *c2 = 0;
	try {
#ifdef WINDOWS
		c2 = trans==Transport::TLS_TCP 
			? new TLSConnection( (TLSTransport&) t, peer, h )
			: new TCPConnection( t, peer, h, trans );
#else
		assert( trans != Transport::TLS_TCP );
		c2 = trans==Transport::SCTP 
			? new SCTPConnection( t, peer, h )
			: new TCPConnection( t, peer, h, trans );
#endif
	} catch (...) {
		crit.leave();
		throw;	// pass it on
	}
	c2->nextInBucket = connections[index];
	connections[index] = c2;
	crit.leave();

	// start receive loop, on WinCE this blocks so dont
	// only if handler==0
//#ifndef _WIN32_WCE
//	c->receiveLoop();
//#endif
	return *c2;
}

void
ConnectionTable::addPassive( TCPConnection &accepted )
{
	unsigned index = accepted.hash() & mask;
	crit.enter();
	
	for (TCPConnection *c = connections[ index ]; c; c = c->nextInBucket ) {
		if ( c->connectsTo( accepted.peer, accepted.transport ) ) {
			crit.leave();
			throw InvalidArgumentException( "Connection exists" );
		}
	}

	// Allocate after looking for a place
#ifndef NDEBUG
	char ip[64];
	int len = accepted.peer.toString( ip );
	TraceEx( "ConnectionTable: adding passive connection to %.*s", len, ip );
#endif

	accepted.nextInBucket = connections[index];
	connections[index] = &accepted;
	crit.leave();
}

void
ConnectionTable::onClosed( TCPConnection &c )
{
	if ( connections==0 ) {
		LOG( E_LEVEL_WARNING, E_TRANSPORT, "Connections already 0!" );
		return;
	}

	unsigned index = c.hash() & mask;
	
	crit.enter();
	for (TCPConnection *t = connections[ index ], *prev=0; t; 
		prev=t, t = t->nextInBucket ) {
		if ( t == &c ) {
			if (prev) 
				prev->nextInBucket = c.nextInBucket;
			else
				connections[ index ] = c.nextInBucket;
			c.nextInBucket = 0;
			crit.leave();

			TraceEx( "TCP: Connection removed from table: %p", &c );
			return;
		}
	}
	crit.leave();

	// assert(t);
#ifndef NDEBUG
	LOG( E_LEVEL_WARNING, E_TRANSPORT, "onClose called twice, or connection not registered" );
#endif
}

}}	// namespace

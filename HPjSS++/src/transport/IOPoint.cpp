#include "StdAfx.h"

#include "IOPoint.h"
#include "../SIPStackImpl.h"
#include "../transaction/TransactionBase.h"
#include "Hop.h"

#ifdef LINUX
#include <arpa/inet.h>		// inet_ntoa
#include <errno.h>
#include <sys/unistd.h>   // close, cygwin
#endif

namespace SIP { namespace impl {

// #entries in unreachable cache
#define UNREACHABLE_CACHE 4

// max time to consider unreachable, in secs
#define UNREACHABLE_TIME 5

// static: 1 global cache (for all transports)
/// @todo when 503 is received, record it here too; each send() must check
static struct CACHE_ENTRY {
	SocketAddress sockaddr;
	Transport::TRANSPORT transport : 8;
	byte count;		//< Number of port_unreachables received for it
	clock_t time;	//< moment it was set, since start of program
} unreachable[ UNREACHABLE_CACHE ];

#if defined(LINUX) && !defined(CYGWIN)
/**
 * Use a 1-entry Rx/TxContext pool per thread
 */
PER_THREAD RxContext* perThreadRxContext = 0;
PER_THREAD TxContext* perThreadTxContext = 0;
#endif

void
IOPoint::closeWithError( const char* err ) throw (IOException)
{
	// dont make virtual call here! called from constructor
	// close();
	CLOSE_SOCKET( m_socket );
	m_socket = INVALID_SOCKET;
	throw IOException( err, ERRNO );
}

IOPoint::IOPoint( SIPTxPointImpl &tx, Transport::TRANSPORT t )
: txPoint(tx), m_socket(INVALID_SOCKET), transport(t)
{
}

int
IOPoint::createListeningSocket( Transport::TRANSPORT t, unsigned short& port ) throw (IOException)
{
	TraceEx( "createListeningSocket transport=%d port=%d", t, port );

	/* see http://pf.itd.nrl.navy.mil/pipermail/protolib-users/2006-June/000011.html
	WSAPROTOCOL_INFO info[4];
	DWORD size = sizeof(info);
	int protocols[] = { 17, 0 };	// UDP only
	int nProtocols = ::WSAEnumProtocols( protocols, info, &size );
	TraceEx( "#protocols: %d err=%x", nProtocols, ::WSAGetLastError() );

	for ( int n=0; n<nProtocols; ++n) {
		if ( (info[n].dwServiceFlags1 & XP1_QOS_SUPPORTED) == 0 ) {
			TraceEx( "UDP provider without QoS support: %s", info[n].szProtocol );
		}
	}*/

	int s = INVALID_SOCKET;

	int af = AF_INET;
	int socktype, proto;

	switch (t)
	{
	case Transport::UDP: 
		socktype = SOCK_DGRAM;  proto = IPPROTO_UDP; 
		break;

	case Transport::TCP:
	case Transport::TLS_TCP:
		socktype = SOCK_STREAM; proto = IPPROTO_TCP; 
		break;

#ifdef IPPROTO_SCTP // LINUX
	case Transport::SCTP:
		// SOCK_STREAM works, but does not preserve message boundaries!
		socktype = SOCK_SEQPACKET; proto = IPPROTO_SCTP; 
		break;
#endif

	default:
		throw IOException( "Transport not supported" );
	}


#ifdef IPV6
	char portBuf[6];
	Scan::utoa( port, portBuf );	// XX also if "0" ?
	addrinfo *AI;

	// By setting the AI_PASSIVE flag in the hints to getaddrinfo, we're
    // indicating that we intend to use the resulting address(es) to bind
    // to a socket(s) for accepting incoming connections.  This means that
    // when the Address parameter is NULL, getaddrinfo will return one
    // entry per allowed protocol family containing the unspecified address
    // for that family.
	//
	// TODO: for the moment, only used to detect address family. Could
	// do much more
    //
	ADDRINFO hints;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;	// or PF_INET6
	hints.ai_socktype = socktype;
    hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE;

	if (::getaddrinfo( NULL, portBuf, &hints, &AI) != 0) {		// todo: hints
		throw IOException( "getaddrinfo failed" );
	} else {
		af = AI->ai_family;
		// ::freeaddrinfo( AI );
	}
#endif	// IPv6

	// this->m_socket = ::WSASocket(af, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, /*WSA_FLAG_OVERLAPPED*/ 0 );	
	// s = ::WSASocket(af, SOCK_DGRAM, IPPROTO_UDP, &info[0], 0, 0 );
	s = ::socket( af, socktype, proto );
	
	if (s==INVALID_SOCKET) {
#ifdef IPV6
		::freeaddrinfo( AI );
#endif
		throw IOException( "Unable to create socket", ERRNO );
	}

	// set SO_REUSEADDR (before bind), such that restart is smooth? But does 
	// not detect multiple clients opening same port...
	// bool reuse = true;
	// ::setsockopt( s, SOL_SOCKET, SO_REUSEADDR, (const char*) &reuse, sizeof(reuse) );

	// Always bind to 0.0.0.0, to work during network switches
#ifdef IPV6
	if (::bind( s, AI->ai_addr, (int) AI->ai_addrlen ) == SOCKET_ERROR) {
		::freeaddrinfo( AI );
		CLOSE_SOCKET( s );
		throw IOException( "Unable to bind IPv6" );
	}
	::freeaddrinfo( AI );
#else	

	SocketAddress dsa( port );
	if ( ::bind( s, (const sockaddr *) &dsa, sizeof(dsa) ) == SOCKET_ERROR ) {
		LOG( E_LEVEL_ERROR, E_TRANSPORT, "Unable to bind on IP 0.0.0.0 port %d", port );
		CLOSE_SOCKET( s );
		throw IOException( t==Transport::UDP 
			? "Unable to bind UDP"
			: "Unable to bind TCP/TLS/SCTP" );
	} else {
		socklen_t len = sizeof(dsa);		
		int err = ::getsockname( s, (sockaddr *) &dsa, &len );
		if (err==0) {
			port = dsa.getPort();	// in case it was 0
			char buf[64];
			int l = dsa.toString( buf );
			TraceEx( "Bound to address %.*s", l, buf );
		} else {
			TraceEx( "getsockname failed: %d", err );
		}
	}
#endif	// IPv6
	return s;
}

void
IOPoint::onPortUnreachable( const SocketAddress &hostport ) const
{
#ifndef NDEBUG	
	char ip[64];
	int len = hostport.toString( ip );
	TraceEx( "UDP/TCP port unreachable: %.*s", len, ip );
#endif

	int oldest = 0;
	clock_t oldest_time = unreachable[0].time;

	for (int i=0; i<UNREACHABLE_CACHE; ++i) {
		CACHE_ENTRY &e = unreachable[i];
		if ( e.sockaddr.equals( hostport ) && e.transport == this->transport ) {
			e.time = getMilliSeconds();
			++e.count;
			return;
		} else if ( !e.sockaddr.isValid() ) {	// free? then use it, there can be duplicates...
			oldest = i;
			break;
		} else if ( e.time < oldest_time ) {
			oldest = i;
			oldest_time = e.time;
		}
	}

	CACHE_ENTRY &e = unreachable[oldest];
	e.sockaddr = hostport;
	e.transport = transport;
	e.count = 1;
	e.time = getMilliSeconds();
}

bool
IOPoint::isUnreachable( const SocketAddress &hostport ) const
{
#ifdef IPV6
	TraceEx( "TODO: isUnreachable IPV6" );
	// assert(0);
#else
	for (int i=0; i<UNREACHABLE_CACHE; ++i) {

		CACHE_ENTRY &e = unreachable[i];
		if ( e.sockaddr.equals( hostport ) && e.transport == transport ) {
			clock_t now = getMilliSeconds();
			bool valid = (now - e.time) < (UNREACHABLE_TIME * CLOCKS_PER_SEC);

			// invalidate the entry: one-shot unreachable, enough to stop 1 transaction
			// TODO: something smarter, e.g. if many unreachables then longer
			e.sockaddr.invalidate();
			return valid;
		}
	}
#endif
	return false;
}

}}	// namespace

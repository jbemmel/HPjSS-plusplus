#include "StdAfx.h"
#include "SocketAddress.h"

#ifdef LINUX
#include <netinet/ip.h>
#include <netdb.h>			// addrinfo
#include <arpa/inet.h>		// inet_ntoa
#include <errno.h>
#endif

namespace SIP { 
namespace impl {

SocketAddress::SocketAddress( const util::string &ip, unsigned short port )
 throw (ParseException)
{
	::memset( &sockAddr, 0, sizeof(sockAddr) ); 

	// Allow unspecified ip
	if (ip.isValid()) {
		this->parseAddress( ip );
	}
	((sockaddr_in*) &sockAddr)->sin_port = htons( port );
}

SocketAddress::SocketAddress( const util::string &ipport ) 
 throw (ParseException)
{
	::memset( &sockAddr, 0, sizeof(sockAddr) ); 
	this->parseAddress( ipport );
}	

void 
SocketAddress::parseAddress( const util::string &ipport ) 
 throw (ParseException,IndexOutOfBoundsException)
{
	sa_family_t af = ipport.charAt(0)=='[' ? AF_INET6 : AF_INET;

#ifdef LINUX
	// inet_pton only converts IP address, not port or address family
	this->sockAddr.ss_family = af;	// not htons()

	char ipz[64];
	ipport.getAsCStr( ipz, sizeof(ipz) );
	const char *port;
	if ( af == AF_INET6 ) {
		port = strchr( ipz, ']' );
		if (port) ++port;
	} else {
		port = strchr( ipz, ':' );
	}
	if (port) {
		unsigned p = Scan::atou( port );
		if ( p>=0xffff ) throw ParseException( "Port out of range [0..65535]" );
		((sockaddr_in*) &sockAddr)->sin_port = htons( (unsigned short) p );
	}
	int err = inet_pton( af, ipz, 
		(af == AF_INET6)
		? (void*) &((sockaddr_in6*)&sockAddr)->sin6_addr
		: (void*) &((sockaddr_in*)&sockAddr)->sin_addr
	);
	if ( err<=0 ) {
		TraceEx( "inet_pton error: %d", errno );
		throw ParseException( "Error parsing IP:port" );
	}
#else

	// WSAStringToAddress needs a zero-terminated string
#ifdef UNICODE
	TCHAR temp[64];
	int len = MultiByteToWideChar( CP_ACP, 0, ipport.getChars(), 
		ipport.getLength(), temp, 64 );
	temp[len] = 0;
#else
	char temp[64];
	ipport.getAsCStr( temp, sizeof(temp) );	
#endif

	int size = sizeof(sockAddr);
	int err = ::WSAStringToAddress( temp, af, NULL, (LPSOCKADDR) &sockAddr, &size );
	// assert( err==0 );
	if (err) {
		TraceEx( "WSAStringToAddress error: %d", ::WSAGetLastError() );
		throw ParseException( "Error parsing IP:port" );
	}
#endif	// LINUX
}


int
SocketAddress::toString( char buf[64] ) const
{
	if (!this->isValid()) {
		strcpy( buf, "0.0.0.0" );
		return 7;
	}

	// add '[' ']' around IPv6
	char* p = buf;
	unsigned long l = 64;

	// avoid '%'
	if (this->getAddressFamily() == AF_INET6) {
		sockaddr_in6 *a = (sockaddr_in6*) &sockAddr;
		a->sin6_scope_id = 0;
		*p++ = '[';
		--l;
	}
	
#ifdef UNICODE
	TCHAR temp[64];
	int err = ::WSAAddressToString( (SOCKADDR*) &sockAddr, 
		sizeof(sockAddr), NULL, temp, &l );
	assert(err==0);	
	if (err==0) {
		l = WideCharToMultiByte( CP_ACP, 0, temp, l, p, &buf[64]-p, NULL, NULL );
		--l;		// l includes '0' in count
	} else {
		return 0;
	}	
#else
#ifdef LINUX
	const char* err = inet_ntop( this->getAddressFamily(), 
		(this->getAddressFamily() == AF_INET6)
		? (void*) &((sockaddr_in6*)&sockAddr)->sin6_addr
		: (void*) &((sockaddr_in*)&sockAddr)->sin_addr
		, p, l );
	assert( err );
	l = strlen( p );
	unsigned short port = this->getPort();
	if (port) {
		p[l++] = ':';
		l += Scan::utoa( port, &p[l] );
		p[l] = 0;
	}
#else
	int err = ::WSAAddressToString( (SOCKADDR*) &sockAddr, 
		sizeof(sockAddr), NULL, p, &l );
	assert(err==0);	

	// l includes the terminating 0!
	--l;

#endif	// LINUX
#endif
	if (this->getAddressFamily() == AF_INET6) {
		buf[l] = ']';
		buf[++l] = 0;
	}
	return l;
}

}}	// impl


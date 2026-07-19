/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file SocketAddress.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Alcatel-Lucent
 */

#ifndef SOCKETADDRESS_H
#define SOCKETADDRESS_H

#include "defs.h"
#include "URI.h"

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>


namespace SIP { namespace impl {

using namespace SIP;

/**
 * Encapsulates a socket address, i.e. IP address + port
 * Supports both IPv4 and IPv6
 *
 * @ingroup Transport
 *
 * @todo add transport too? replace Hop?
 */
class SocketAddress
{
public:
	inline SocketAddress() {
		::memset( &sockAddr, 0, sizeof(sockAddr) );
		// sockAddr.ss_family = AF_INET6;	// ?? always ok ??
	}

	// Used for binding sockets
	inline SocketAddress( unsigned short port ) {
		::memset( &sockAddr, 0, sizeof(sockAddr) );
		sockAddr.ss_family = AF_INET;	/// @todo IPv6

		this->setPort( port );
	}


	SocketAddress( const util::string &ip, unsigned short port ) throw (ParseException);
	SocketAddress( const util::string &ipport ) throw (ParseException);

	inline bool isValid() const {
		return sockAddr.ss_family != 0;
	}

	inline void invalidate() {
		sockAddr.ss_family = 0;
	}

	inline bool asSockAddr( sockaddr_in &s ) {
		if ( sockAddr.ss_family == AF_INET ) {
			s = *((sockaddr_in*) &sockAddr);
			return true;
		}
		return false;
	}

	inline unsigned getIPBytes( unsigned char buf[16] ) const {
		if ( sockAddr.ss_family == AF_INET6 ) {
			sockaddr_in6* a = (sockaddr_in6*) &sockAddr;
			::memcpy( buf, &a->sin6_addr, sizeof(a->sin6_addr) );
			return sizeof(a->sin6_addr);
		} else {
			// see http://tservice.net.ru/~s0mbre/blog/2006/05/14#2006_05_14
			sockaddr_in* a = (sockaddr_in*) &sockAddr;
			::memcpy( buf, &a->sin_addr.s_addr, sizeof(a->sin_addr.s_addr) );
			return sizeof(a->sin_addr.s_addr);
		}
	}

	/**
	 * Returns a formatted string for this SocketAddress
	 * "[ip6]:port" or "ip4:port"
	 *
	 * @return number of characters output
	 */
	int toString( char buf[64] ) const;

	/**
	 * Returns a formatted string for only the IP address
	 */
	inline int toIPString( char buf[64] ) const {
		int len = this->toString( buf );
		if ( this->getPort() > 0 ) {
			char *port = strrchr( buf, ':' );
			if (port) {
				*port = 0;
				return len - (int) (&buf[len] - port);
			}
		}
		return len;
	}

	inline util::string toUtilString( char buf[64] ) const {
		int len  = this->toString( buf );
		return util::string( buf, len );
	}

	inline URI toSIPURI( char buf[64], bool sips ) const {
		strcpy( buf, sips ? "sips:" : "sip:" );
		string s = this->toUtilString( &buf[ 4 + sips ] );
		return URI( string(buf,s.end()-buf) );	// note: buf size is smaller than 64!
	}

	// Returns the IP address as an unsigned int, in host order
	inline unsigned getIPv4() const {
		assert( getAddressFamily() == AF_INET );
		return htonl( ((sockaddr_in*) &sockAddr)->sin_addr.s_addr );
	}

	inline unsigned short getPort() const {
		// layout is same for both ipv4 and ipv6
		return htons( ((sockaddr_in*) &sockAddr)->sin_port );
	}

	/**
	 * Sets both the IP address, port and type of address
	 */
	inline void set( const struct sockaddr *addr, size_t addrlen ) {
		::memcpy( &sockAddr, addr, addrlen );
	}

	/**
	 * Sets the address family and IP address (not port)
	 */
	inline void setAddress( const SocketAddress &sa ) {
		this->sockAddr.ss_family = sa.getAddressFamily();
		if ( sockAddr.ss_family == AF_INET6 ) {
			sockaddr_in6* a = (sockaddr_in6*) &sockAddr;
			sockaddr_in6* b = (sockaddr_in6*) &sa.sockAddr;

			::memcpy( &a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr) );
		} else {
			// see http://tservice.net.ru/~s0mbre/blog/2006/05/14#2006_05_14
			sockaddr_in* a = (sockaddr_in*) &sockAddr;
			sockaddr_in* b = (sockaddr_in*) &sa.sockAddr;

			a->sin_addr.s_addr = b->sin_addr.s_addr;
		}
	}


	inline void setPort( unsigned short p ) {
		// layout is same for both ipv4 and ipv6
		((sockaddr_in*) &sockAddr)->sin_port = htons(p);
	}

	inline short getAddressFamily() const {
		return sockAddr.ss_family;
	}

	/**
	 * Returns the number of bytes required to represent this address (only IP address part)
	 */
	inline unsigned char getAddressSize() const {
		return (getAddressFamily() == AF_INET6)
			? sizeof(in6_addr) : sizeof(in_addr);
	}

	inline bool equals( const SocketAddress &sa ) const {

		if ( sockAddr.ss_family != sa.sockAddr.ss_family ) return false;

		if ( sockAddr.ss_family == AF_INET6 ) {
			sockaddr_in6* a = (sockaddr_in6*) &sockAddr;
			sockaddr_in6* b = (sockaddr_in6*) &sa.sockAddr;

			return (a->sin6_port == b->sin6_port)
				&& ::memcmp( &a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr) ) == 0;
		} else {
			// see http://tservice.net.ru/~s0mbre/blog/2006/05/14#2006_05_14
			sockaddr_in* a = (sockaddr_in*) &sockAddr;
			sockaddr_in* b = (sockaddr_in*) &sa.sockAddr;

			return a->sin_port == b->sin_port
				&& a->sin_addr.s_addr == b->sin_addr.s_addr;
		}
	}

	inline bool sameIP( const SocketAddress &sa ) const {

		if ( sockAddr.ss_family != sa.sockAddr.ss_family ) return false;

		if ( sockAddr.ss_family == AF_INET6 ) {
			sockaddr_in6* a = (sockaddr_in6*) &sockAddr;
			sockaddr_in6* b = (sockaddr_in6*) &sa.sockAddr;

			return ::memcmp( &a->sin6_addr, &b->sin6_addr,
				sizeof(a->sin6_addr) ) == 0;
		} else {
			// see http://tservice.net.ru/~s0mbre/blog/2006/05/14#2006_05_14
			sockaddr_in* a = (sockaddr_in*) &sockAddr;
			sockaddr_in* b = (sockaddr_in*) &sa.sockAddr;

			return a->sin_addr.s_addr == b->sin_addr.s_addr;
		}
	}

	inline int hash() const {
		if ( sockAddr.ss_family == AF_INET6 ) {
			sockaddr_in6* in6 = (sockaddr_in6*) &sockAddr;
			util::string ip6addr( (char*) &in6->sin6_addr,
				sizeof( in6->sin6_addr ) );
			return (in6->sin6_port) ^ ip6addr.hash();
		} else {
			// see http://tservice.net.ru/~s0mbre/blog/2006/05/14#2006_05_14
			sockaddr_in* addr = (sockaddr_in*) &sockAddr;
			unsigned h = (addr->sin_port) ^ ( addr->sin_addr.s_addr);
			h ^= h >> 16;
			h ^= h >> 8;
			return h;
		}
	}


	inline bool isMultiCast() const {
		if ( sockAddr.ss_family == AF_INET6 ) {
			sockaddr_in6* in6 = (sockaddr_in6*) &sockAddr;
			return IN6_IS_ADDR_MULTICAST( &in6->sin6_addr ) != 0;
		} else {
			sockaddr_in* addr = (sockaddr_in*) &sockAddr;
			return IN_MULTICAST( htonl(addr->sin_addr.s_addr) )
				|| addr->sin_addr.s_addr == INADDR_BROADCAST;
		}
	}

	inline bool isLoopback() const {
		if ( sockAddr.ss_family == AF_INET6 ) {
			sockaddr_in6* in6 = (sockaddr_in6*) &sockAddr;
			return IN6_IS_ADDR_LOOPBACK( &in6->sin6_addr ) != 0;
		} else {
			sockaddr_in* addr = (sockaddr_in*) &sockAddr;
			return addr->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
		}
	}

	inline void operator =( const SocketAddress &s ) {
		::memcpy( &this->sockAddr, &s.sockAddr, sizeof(sockAddr) ); 
	}

private:
	void parseAddress( const util::string &ipport )
		throw (ParseException,IndexOutOfBoundsException);

	sockaddr_storage sockAddr;
};

}}	// namespace

#endif

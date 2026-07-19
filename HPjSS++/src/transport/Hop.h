#ifndef HOP_H
#define HOP_H

#include "defs.h"
#include "mystring.h"
#include "Transport.h"
#include "URI.h"
#include "RFC3261_Headers.h"	// Via
#include "SocketAddress.h"

namespace SIP { namespace impl {

using namespace SIP;

class SocketAddress;

/**
 * Represents the address of a remote entity (IP/hostname + port + transport)
 * Supports both IPv4 and IPv6, and performs DNS SRV lookups
 */
class Hop
{
	static const char* enumDomain; // = "e164.arpa";

	string hostname;
	unsigned short port;
	mutable Transport::TRANSPORT transport;
	bool explicitPort;

	// Doesn't help: Hop object is recreated each time :(
	// mutable SocketAddress cachedResponse;

	bool doNAPTRQuery( char fqdn[128] ) const;
	bool doENUMQuery( const util::string &telno, char result[128] ) const;

public:
	static const util::string LOCALHOST_IP;		// "127.0.0.1", TODO IPV6
	static const util::string LOCALHOST_NAME;	// "localhost"

	Hop( const string& hostOrIp, 
		Transport::TRANSPORT t = Transport::UDP, unsigned short port=0 );

	Hop( const URI& uri ) 
		throw (InvalidArgumentException,ParseException);

	// Used for response routing
	Hop( const RFC3261::ViaHeader & via ) 
		throw (InvalidArgumentException,ParseException);

	void toSockAddress( SocketAddress &s ) const
		throw (IOException,InvalidArgumentException,ParseException);
	
	inline Transport::TRANSPORT getTransport() const { return transport; }
	inline const string& getHostName() const { return hostname; }
	
	inline bool isLocalhost() const { 
		return hostname.equals( LOCALHOST_IP )
			|| hostname.equalsIgnoreCase( LOCALHOST_NAME );
	}

	/**
	 * Returns the port for this Hop, never 0
	 */
	inline unsigned short getPort() const { return port; }

	// bool matches( const SocketAddress &target ) const;
};

}}	// namespace

#endif

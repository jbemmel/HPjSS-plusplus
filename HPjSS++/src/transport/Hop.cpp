#include "StdAfx.h"
#include "Hop.h"
#include "mystring.h"
#include "RFC3261_Headers.h"	// ViaHeader
#include "../parser/Scan.h"
#include "SocketAddress.h"


#ifdef LINUX
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netdb.h>			// addrinfo
#include <arpa/inet.h>		// inet_ntoa

#ifndef CYGWIN
#include <resolv.h>			// SRV queries through res_nquery
extern PER_THREAD struct __res_state dns_context;	// DNS state
#endif

#elif !defined(_WIN32_WCE)
// JB: older versions of Big Windows
#define _WSPIAPI_COUNTOF(_Array) (sizeof(_Array) / sizeof(_Array[0]))
#include <Wspiapi.h>

#define USE_SRV
#include <windns.h>
#include <tchar.h>

/* not yet defined
typedef struct
{
    WORD            wOrder;
    WORD            wPreference;
    char			data[50];	// encoded as <length-char> <n chars>
	//PSTR            pFlags;
	//PSTR            pService;
	//PSTR            pRegex;
	//PSTR            pReplacement;
}
DNS_NAPTR_DATAA, *PDNS_NAPTR_DATAA; */

#endif

namespace SIP {

const string Transport::sUDP( "UDP" );
const string Transport::sTCP( "TCP" );
const string Transport::sTLS( "TLS" );
const string Transport::sSCTP( "SCTP" );
const string Transport::sTLSSCTP( "TLS-SCTP" );

const string&
Transport::toString( TRANSPORT t )
{
	static string sUNKNOWN = string("?",1);

	switch (t)
	{
	case UDP:
		return sUDP;

	case TCP:
		return sTCP;

	case SCTP:
		return sSCTP;

	case TLS_TCP:
		return sTLS;

	case TLS_SCTP:
		return sTLSSCTP;

	case UNKNOWN:
	default:
		TraceEx( "Unknown transport: %d", t );
		// assert(0);
		return sUNKNOWN;
	}
}

namespace impl {

const util::string Hop::LOCALHOST_IP("127.0.0.1");
const util::string Hop::LOCALHOST_NAME("localhost");

Hop::Hop( const string& hostOrIp, Transport::TRANSPORT t, unsigned short p )
: hostname(hostOrIp), port(p), transport(t)
, explicitPort( p!=0 )
{
	if (!explicitPort) {
		this->port = Transport::getDefaultPort(t);
	}
	// ::ZeroMemory( &resolved, sizeof(resolved) );
}

Hop::Hop( const URI& uri )
	throw (InvalidArgumentException,ParseException)
: hostname( uri.getHost() ), port( uri.getPort() )
, transport( Transport::UDP )
, explicitPort( uri.getPort() != 0 )
{
	// Validate URI scheme, also allow tel
	if (!uri.isSIP_URI()) {
		if ( uri.isTEL_URI() ) {
			this->hostname = uri.getPhoneNumber();
		} else {
			throw InvalidArgumentException( "URI scheme not sip(s):" );
		}
	}

	const string& tr = uri.getParameter("transport");
	if ( tr.isValid() ) {
		this->transport = Transport::fromString( tr );
	}

	if (uri.isSecure()) transport = Transport::TLS_TCP;

	if (!explicitPort) {
		this->port = Transport::getDefaultPort(transport);
	}

	// Uncommon case: if the URI contains a 'maddr' parameter, MUST use that
	// (@todo and the indicated ttl for UDP multicast)
	string maddr = uri.getParameter( "maddr" );
	if (maddr.isValid()) {
		this->hostname = maddr;
	}
}

// Used for response routing
Hop::Hop( const RFC3261::ViaHeader &via )
	throw (InvalidArgumentException,ParseException)
: hostname( via.getReceived() )	// can be IPv4 or IPv6 (with '[' ']' removed)
, transport( via.getTransport() )
, explicitPort(true)
{
	// check for rport, via.getPort() returns the default for the transport if not set
	// rport could have no value, then -2 is returned
	int rport = via.getRPort();
	this->port = ( rport>=0 ) ? (unsigned short) rport : via.getPort();

	// 0 is allowed? checked by via header
	//if (port<0 || port>65535) {
	//	throw InvalidArgumentException( "Port out of range" );
	//}

	if (!hostname.isValid()) {
		hostname = via.getHost();
	}
	// ::ZeroMemory( &resolved, sizeof(resolved) );
}

// public
void
Hop::toSockAddress( SocketAddress &s ) const
	throw (IOException,InvalidArgumentException,ParseException)
{
	/* Use caching
	if ( cachedResponse.isValid() ) {
		s = cachedResponse;
		return;
	}
	*/

	// Perform synchronous DNS here, if needed
	if (Scan::isIPAddress( hostname )) {

		// for numeric FQDN, client SHOULD use UDP
		if (this->transport==Transport::UNKNOWN)
			this->transport = Transport::UDP;

		s = SocketAddress( hostname, this->port );

		/// @todo Convert to IPv6 mapped address if needed, for TCP we can support
		// IPv4 (could too for UDP, but need 2 sockets)
		// see http://nl.wikipedia.org/wiki/Internet_Protocol_Version_6
		// ::ffff:1.2.3.4-format is "IPv4-mapped", discouraged
		// ::1.2.3.4 format is "IPv4-compatible"
		// memcpy( ipport, "[::", 4 ); pip += 3;
	} else {
#ifdef _WIN32_WCE
		unsigned len = hostname.getLength() + 1;
		char *host = (char*) ::alloca( len );
		hostname.getAsCStr( host, len );
		hostent* e = ::gethostbyname( host );
		if (e) {
			const char* ip = inet_ntoa( *((in_addr*) e->h_addr_list[0]) );
			s = SocketAddress( ip, this->port );
			TraceEx( "DNS lookup for %s : %s", host, ip );


		} else {
			TraceEx( "DNS lookup failed for %s", host );
			throw IOException( "DNS lookup failed" );
		}

		if (this->transport==Transport::UNKNOWN)
			this->transport = Transport::UDP;
#else
		// Need zero-terminated
		char fqdn[ 128 ];
		unsigned short portFromSRV = this->port;

		// If hostname starts with '+', do ENUM query (currently only tel: URIs)
		if ( hostname[0]=='+' ) {
			if (!this->doENUMQuery( hostname, fqdn )) {
				throw ProtocolException( NOT_FOUND, "ENUM lookup failed" );
			}

			// Recursively construct a new Hop, and resolve that
			const Hop nextHop = Hop( URI( util::string(fqdn) ) );
			nextHop.toSockAddress( s );
			return;
		} else {
			/* int len = */ hostname.getAsCStr( fqdn, sizeof(fqdn) );
		}

		// when explicit port is given client SHOULD use UDP
		if ( explicitPort && this->transport==Transport::UNKNOWN) {
			this->transport = Transport::UDP;
		} else {

#ifdef USE_SRV
			// else should use NAPTR query to determine preferred transport
			// also see RFC3764
			if (!this->doNAPTRQuery(fqdn)) {

				// prepare for SRV
				char temp[128];
				temp[0] = 0;
				::strncat( temp, fqdn, sizeof(temp)-1 );

				const char *trans = "_sip._udp.";
				switch (this->transport)
				{
				case Transport::TLS_TCP:
					trans = "_sips._tcp.";
					break;

				case Transport::TCP:
					trans = "_sip._tcp.";
					break;

				// unknown: search for UDP
				}
				strcpy( fqdn, trans );
				strncat( fqdn, temp, sizeof(temp) - strlen(fqdn) );	// leaves room for \0
			}

/// @todo : Linux
#ifdef LINUX
			union {
				HEADER hdr;
				unsigned char buf[1024];
			} answerbuf;
			int anslen = res_nquery( &dns_context, fqdn, C_IN, T_SRV,
				(char*)&answerbuf, sizeof( answerbuf ) );
#endif

			// Next: try SRV
			PDNS_RECORD result = NULL;
			DNS_STATUS st = DnsQuery_A( fqdn, DNS_TYPE_SRV,
				DNS_QUERY_TREAT_AS_FQDN | DNS_QUERY_NO_NETBT, NULL, &result, NULL );
			if ( st==0 ) {
				PDNS_RECORDA p = (PDNS_RECORDA) result;
				while (p)
				{
					switch (p->wType)
					{
					case DNS_TYPE_SRV:
					{
						DNS_SRV_DATAA &r = p->Data.SRV;
						portFromSRV = r.wPort;
						fqdn[0] = 0;
						::strncat( fqdn, r.pNameTarget, sizeof(fqdn) );	// pads with \0
						break;
					}

					case DNS_TYPE_A:	// typically follows SRV
						TraceEx( "A record in SRV lookup" );
						break;

					default:
						TraceEx( "Other record type in SRV answer" );
					}
					p = p->pNext;
				}
				DnsRecordListFree( result, DnsFreeRecordList );
				result = NULL;
			} else {
				TraceEx( "DNS SRV failed: %d", st );

				// restore FQDN
				hostname.getAsCStr( fqdn, sizeof(fqdn) );
			}

			if (this->transport==Transport::UNKNOWN)
				this->transport = Transport::UDP;

			// Finally, regular A lookup
#endif
		}

		struct addrinfo hints;
		addrinfo* res = 0;
		memset( &hints, 0, sizeof(hints) );
		hints.ai_family = AF_INET; // AF_UNSPEC; // AF_INET6;
		hints.ai_socktype =
			(transport==Transport::UDP||transport==Transport::UNKNOWN)
			? SOCK_DGRAM : SOCK_STREAM;

		// TODO: use native SRV http://msdn2.microsoft.com/en-us/library/ms682016.aspx
		if (::getaddrinfo( fqdn, NULL, &hints, &res ) == 0) {
			s.set( res->ai_addr, res->ai_addrlen );
			// XX could use port info? likely not, it's 0
			// ...except when doing NAPTR lookup
			::freeaddrinfo( res );

			// fill in port too, set() above clears it
			s.setPort( portFromSRV );

			// Cache the result, to avoid indefinite SRV lookups
			// this->cachedResponse = s;
		} else {
			TraceEx( "DNS lookup failed for %.*s", hostname.getLength(), hostname.getChars() );
			throw IOException( "DNS lookup failed" );
		}
#endif
	}
}


bool
Hop::doNAPTRQuery( char fqdn[128] ) const
{
#ifdef LINUX
	return false;
#elif !defined(_WIN32_WCE)
	PDNS_RECORD result = NULL;
	DNS_STATUS st = DnsQuery_A( fqdn, DNS_TYPE_NAPTR,
		DNS_QUERY_TREAT_AS_FQDN | DNS_QUERY_NO_NETBT, NULL, &result, NULL );
	if ( st==0 ) {
		PDNS_RECORDA p = (PDNS_RECORDA) result;
		while (p)
		{
			// SIP(S)+DTX, where X is U,P,S
			switch (p->wType)
			{
			case DNS_TYPE_NAPTR:
			{
				PDNS_NAPTR_DATAA r = (PDNS_NAPTR_DATAA) &p->Data;
				//int flagslen = r->data[0];
				//char *pService = &r->data[ flagslen + 1 ] + 1;
				char *pService = r->pService;

				if ( (this->transport != Transport::TLS_TCP &&
					strnicmp( pService, "SIP+D2", 6 ) == 0 )
					|| strnicmp( pService, "SIPS+D2", 7 ) == 0 ) {
					/// @todo should process order field, for now take first

					char *pReplacement = pService + pService[-1] + 2;
					char *p = fqdn;
					while ( pReplacement[-1] ) {
						::memcpy( p, pReplacement, pReplacement[-1] );
						p += pReplacement[-1];
						*p++ = '.';
						pReplacement += pReplacement[-1] + 1;
					}
					p[-1] = 0;	// replace last '.'
				} else if ( (this->transport != Transport::TLS_TCP &&
					strnicmp( pService, "SIP+E2", 6 ) == 0 )
					|| strnicmp( pService, "SIPS+E2", 7 ) == 0 ) {

					// ENUM support
					char *pRegex = pService + pService[-1] + 2;
					// only support full replacement
					char *start = ::strstr( pRegex, "$!" );
					if (start) {
						char *end   = ::strstr( start+2, "!" );
						if (end) {
							fqdn[0] = 0;
							::strncat( fqdn, start+2, (end-start-2) );
							fqdn[ (end-start-2) ] = 0;
						}
					}
				}
				break;
			}

			case DNS_TYPE_SRV:	// may be included already, @todo
				TraceEx( "SRV result in NAPTR query?" );
				break;

			default:
				TraceEx( "Other record type in NAPTR query: %d", p->wType );
			}
			p = p->pNext;
		}
		DnsRecordListFree( result, DnsFreeRecordList );
		return true;
	} else {
		TraceEx( "DNS NAPTR failed, result: %d", st );
		return false;
	}
#else
	return false;
#endif
}

/*static*/ const char* Hop::enumDomain = "e164.arpa";

bool
Hop::doENUMQuery( const util::string &telno, char query[128] ) const
{
	int cur = 0;

	// digits in reverse order, separated by dots
	int l = telno.getLength()-1;
	if (l<128) for (; l>=0; --l) {
		char d = telno.charAt( l );
		if (Scan::isNumchar[ (u8) d ]) {
			query[cur++] = d;
			query[cur++] = '.';
		}
	}
	query[cur] = 0;

	// append enum Domain
	::strncat( &query[cur], enumDomain, 128 - cur );	// leaves room for \0

	// Perform NAPTR query on the result
	return doNAPTRQuery( query );
}

/*
bool
Hop::matches( const SocketAddress &target ) const
{
	SocketAddress resolved;
	this->toSockAddress(resolved);
	return resolved.equals( target );
}*/

}}	// impl


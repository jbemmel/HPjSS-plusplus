#include "StdAfx.h"
#include "URI.h"
#include "defs.h"

#include "Scan.h"
#include "../SIPStackImpl.h"
#include "../transport/Hop.h"


#ifdef LINUX
#include <netdb.h>			// addrinfo
#endif

namespace SIP {

using impl::Scan;
using impl::Hop;

// static
const string URI::S_SIP("sip");
const string URI::S_SIPS("sips");
const string URI::S_TEL("tel");
const string URI::S_SMS("sms");

const URI URI::invalid;		//< Global instance representing an invalid URI

// static
const string&
URI::schemeToString( SCHEME s )
{
	switch (s)
	{
	case SIP:
		return S_SIP;

	case SIPS:
		return S_SIPS;

	case TEL:
		return S_TEL;

	case SMS:
		return S_SMS;

	default:
		static string S_UNKNOWN("?");
		return S_UNKNOWN;
	}
}

URI::URI( const URI& u )
: serialized( u.serialized )
, scheme( u.scheme )
, user( u.user )
// , password( u.password )
, host( u.host )
, params( u.params )
, added( u.added )
, schemeType( u.schemeType )
, port( u.port )
{

}

URI::URI( SCHEME s, const string& _user, const string& _host, unsigned short _port /*= 0*/ )
	throw (ParseException)
	: scheme( schemeToString(s) ), user(_user), host(_host)
	, added(0), schemeType(s), port(_port)
{
	// for sip(s):, check hostname for invalid characters
	if (isSIP_URI()) {

		// check for valid host string (only for SIP URI)
		if ( host.getLength() < 1 ) {
			throw ParseException( "Empty host part");
		}

		if (host.charAt(0) == '[') {
			Scan::parseIPv6( host.getChars() );
		} else for ( const char *h = host.getChars(); h != host.end(); ++h) {
			if (!Scan::isHostchar[ (u8) *h ] ) {
				throw ParseException( "Invalid character(s) in hostname");
			}
		}
	}
}


bool
URI::equals( const URI& u, unsigned flags ) const
{
	// if either one is invalid, never equal
	if (this->isValid() ^ u.isValid()) return false;

	// first force parse of both
	this->lazyparse();
	u.lazyparse();

	// TODO: more extensive
	return scheme.equalsIgnoreCase( u.scheme )	// HTTP1/1 says case insensitive
		&& ( (flags&E_IGNORE_USER) || user.equals( u.user ) )
		&& (port == u.port	// URI not containing port does not match default!
		|| ((flags&E_MATCH_DEFAULT_PORT)
		    // one of both 0, the other default
			&& ((port+u.port)==Transport::getDefaultPort(this->getTransport()))))
		&& (host.equalsIgnoreCase( u.host )
		|| ((flags&E_MATCH_LOCALHOST) &&
			((host.equals( Hop::LOCALHOST_IP )
				|| host.equalsIgnoreCase( Hop::LOCALHOST_NAME ) )
			||
			(u.host.equals( Hop::LOCALHOST_IP )
				|| u.host.equalsIgnoreCase( Hop::LOCALHOST_NAME )))));

		// && getTransportParam().equalsIgnoreCase( u.getTransportParam(), true );
}

bool
URI::isLocalhost() const
{
	// Check if "localhost" (case insensitive)
	if (this->getHost().equalsIgnoreCase( Hop::LOCALHOST_NAME )) {
		return true;
	} else if (!Scan::isIPAddress( this->host )) {

		// If not an IP address, assume false. Hostname equality should be
		// checked elsewhere (could do that here using DNS lookup, but
		// expensive)
		return false;
	}

	char ip[ 64 ];	// big enough to hold IPv4/IPv6 + terminating 0
	int len = this->host.getAsCStr( ip, sizeof(ip) );
	char *ipFixed = ip;
	if (ip[0]=='[') {
		ip[len-1] = 0;	// remove ']'
		++ipFixed;		// skip '['
	}

// Below does not work on Windows 2000...
#if defined(LINUX) || defined(IPV6)
	// This works for IPv6 too
	struct addrinfo aiHints;
	memset(&aiHints, 0, sizeof(aiHints));
	aiHints.ai_family = AF_UNSPEC;		// both IPv4 and IPv6
	aiHints.ai_flags = AI_NUMERICHOST;	// prevents resolution

	// Really need a call to getaddrinfo here, eg "127.0.0.01"
	// is also localhost
	struct addrinfo *aiList = NULL;
	bool result = false;
	int err = ::getaddrinfo(ipFixed, NULL, &aiHints, &aiList);
	if ( err == 0) {
		// Could use aiList->canonent here?
		if (aiList->ai_family == AF_INET) {
			result = htonl( ((sockaddr_in*) aiList->ai_addr)->sin_addr.s_addr )
						== INADDR_LOOPBACK;
		} else if (aiList->ai_family == AF_INET6) {
			// also check for other forms of "local"
			in6_addr *a = &((sockaddr_in6*) aiList->ai_addr)->sin6_addr;
			result =  IN6_IS_ADDR_LOOPBACK(a)
				   || IN6_IS_ADDR_LINKLOCAL(a)
				   || IN6_IS_ADDR_SITELOCAL(a)
				   || (IN6_IS_ADDR_V4MAPPED(a) &&
					   a->s6_addr[12]==0x7f &&
					   a->s6_addr[13]==00   &&
					   a->s6_addr[14]==00   &&
					   a->s6_addr[15]==01);
		}
		::freeaddrinfo( aiList );
	} else {
		TraceEx( "getaddrinfo failed: %d %s", err, gai_strerror(err) );
	}
	return result;
#else
	// only works for IPv4
	u_long uip = htonl( ::inet_addr( ip ) );
	return uip == INADDR_LOOPBACK || uip == INADDR_BROADCAST;
#endif

}

const char*
URI::parseHostPort( const char host[] ) throw (ParseException)
{
	this->host.setStr( host );
	char c = *host;
	if ( c=='[' ) {		// check for IPv6 address, dont strip '['
		host = Scan::parseIPv6( host );
    } else {
		while ( Scan::isHostchar[ (u8) c ] ) c = *++host;
    }
	this->host.setLength2( host );

    // Sanity check: hostname is mandatory
    if RARELY( this->host.getLength() < 1 ) {
        throw ParseException( "Missing hostname in URI" );
    }

	// no LWS allowed before or after :
    this->port = 0;
	if ( *host==':') {
		unsigned pt = 0;
		for (char d = *++host;Scan::isNumchar[(u8)d];d = *++host) {
			pt = (pt * 10) + d - '0';
		}
		if ( host[-1]==':' ) throw ParseException( "Missing port number" );
		if (pt >= 65536) throw ParseException( "Port out of range" );
		this->port = (unsigned short) pt;
		// Note: RFC2396 allows zero digits, but SIP RFC3261 requires >=1
	}
	return host;
}

const char*
URI::parseSIP( const char p[] )
{
	// start: username or hostname
	this->user.setStr( p );

	// Allow '#' too, although officially it should be encoded
	while ( Scan::isUserchar[ (u8) *p ] || (*p=='#') ) ++p;	   // username? can be '[' for IPv6

    // LWS not allowed before or after ':' or '@'
    const char *portStart = 0;
	if ( *p==':') {			// port or password
        portStart = p++;	// password? skip ':' (port more common)
        while ( Scan::isPasswordchar[ (u8) *p ] ) ++p;	// can be empty
	}

	if ( *p == '@' ) {	// then it was a password, and start was a username
		this->user.setLength2( portStart ? portStart : p );
        // if (portStart) this->password.set2( portStart, p );
		++p;	// skip '@'
	} else {
       	// then it was a host+port, user invalid. Restart scan, more restrictive chars
		p = user.getChars();
		user.invalidate();
	}

	p = this->parseHostPort( p );

    // Once code comes here, params(';) and/or headers('?') may be left
	const char* paramsStart = ( *p == ';' || *p == '?' ) ? p++ : 0;

	// Skip until '>' (or ' ' for request line, or '\r' for headers without '>')
	// checking that chars are valid (could define Scan array for this)
	u8 c;
	while ( Scan::isURIPnamevaluechar[ (u8) (c = *p) ]
		|| c==';' || c=='=' || c=='?' ) ++p;

	// For URIs without surrounding '>', c may be a character allowed
	// in header param value (like '"')

	/// @todo should throw ParseException here? can mean illegal char like '@' in URI
		assert( c=='>' || Scan::isLWS[c] || Scan::isTokenchar[c] || p == serialized.end() );	// detect invalid chars in URI
	// @note c can also be a character valid in tag param but not in URI (like `)

	// fix end
	serialized.setLength2( p );
	if (paramsStart) params.set2( paramsStart, p );
	return p;
}

const char*
URI::parseTEL( const char uri[] )		/// see RFC3966
{
	// TODO: more
	const char* p = uri;

	if (*p=='+') {	// global number: local number except not 'A'..'F', accepting that here anyway
		while (Scan::isPhoneDigitHex[ (u8) *++p ]);
		user.set2( uri, p );
	} else {
		while (Scan::isPhoneDigitHex[ (u8) *++p ]);
		user.set2( uri, p );

		// MUST have phone-context parameter, MUST be first. But any reserved
		// characters must be %-encoded, so no special case here
	}

	const char* paramsStart = ( *p == ';' ) ? p : 0;

	// '+' allowed in phone-context
	while (Scan::isURIPnamevaluechar[ (u8) *p] || *p==';' || *p=='+' || *p=='=') ++p;
	serialized.setLength2( p );
	if (paramsStart) this->params.set2( paramsStart, p );
	return p;
}

/**
 * When this method is called, it has been established that there is in fact
 * an EOL (or 0) somewhere -> no need to check len
 */
const char*
URI::parse2( const util::string& uri ) throw (ParseException)
{
	// serialized = uri;	// keep this, may already be set

	// Case-insensitive first 4 chars
	// HTTP1/1 says it is case *insensitive*, and RFC2396 says it should be
	// lower case, but implementations must accept upper case and treat it
	// as equivalent
	const char *pURI = uri.getChars();
	unsigned u4 = U4c(pURI) | 0x20202020;	// make lowercase (':' ok)

	if ( u4 == U4('s','i','p',':')) {
		this->scheme = S_SIP;
		this->schemeType = SIP;
		return this->parseSIP( pURI+4 );
	} else if ( u4 == U4('t','e','l',':'))  {
		this->scheme = S_TEL;
		this->schemeType = TEL;
		return this->parseTEL( pURI+4 );
	} else if ( u4 == U4('s','i','p','s') && pURI[4]==':') {
		this->scheme = S_SIPS;
		this->schemeType = SIPS;
		return this->parseSIP( pURI+5 );
	} else if ( u4 == U4('s','m','s',':'))  {
		this->scheme = S_SMS;
		this->schemeType = SMS;
		return this->parseTEL( pURI+4 );
	} else {
		this->schemeType = OTHER;
		// scheme         =  ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
		char c = pURI[0];
		if ( !((c>='a'&&c<='z')||(c>='A'&&c<='Z')) ) {

			if (c=='*' && Scan::isLWS[ (u8) pURI[1] ] ) {
				this->schemeType = WILDCARD;
				this->serialized.setLength1(1);
				return ++pURI;
			}
			throw ParseException( "First URI scheme character not ALPHA" );
		}
		const char* s = pURI;
		while ( Scan::isURISchemechar[ (u8) *++s ] );
		if ( *s != ':' ) throw ParseException( "Invalid URI scheme" );
		this->scheme = string( pURI, s );
		while (Scan::isURIchar[ (u8) *++s ]);
		this->host.set2( scheme.end() + 1, s );
		this->serialized.setLength2( s );
		return s;
	}
}

unsigned
Param::serializeURI( char to[], size_t limit ) const
	throw (NeedMoreBufferException)
{
	const Param *p = this;
	int n = 0;
	do {
		if ( p->isHeader() ) return p->serializeURIHeaders( &to[n], limit-n );

		if ((limit-n)<=0) throw NeedMoreBufferException();
		to[n++]= ';';

		assert( p->name.getLength() > 0 );

		n += p->name.getAsEncodedCStr( &to[n], limit-n, Scan::isURIPnamevaluechar );
		if (p->value.isValid()) {
			// if ((limit-n)<=1) throw NeedMoreBufferException(); // getAsEncodedCStr 0-terminates
			to[n++] = '=';
			assert( !p->isQuoted() );
			n += p->value.getAsEncodedCStr( &to[n], limit-n, Scan::isURIPnamevaluechar );
		}
	} while ( (p = p->getNext()) );
	return n;
}

unsigned
Param::serializeURIHeaders( char to[], size_t limit ) const
	throw (NeedMoreBufferException)
{
	const Param *p = this;
	int n = 0;
	do {
		if ((limit-n)<=0) throw NeedMoreBufferException();
		to[n++]= (p==this) ? '?' : '&';

		assert( p->name.getLength() > 0 );

		n += p->name.getAsEncodedCStr( &to[n], limit-n, Scan::isURIHnamevaluechar );
		assert( p->value.isValid() );
		// if ((limit-n)<=1) throw NeedMoreBufferException(); // getAsEncodedCStr 0-terminates here
		to[n++] = '=';
		assert( !p->isQuoted() );
		n += p->value.getAsEncodedCStr( &to[n], limit-n, Scan::isURIHnamevaluechar );
	} while ( (p = p->getNext()) );
	return n;
}

unsigned
URI::serialize( char to[], size_t limit ) const
	throw (NeedMoreBufferException)
{
	int n = serialized.getAsCStr(to,limit);
	if (n>0) {

		// check if any params were removed
		if (params.isValid() && !serialized.includes(params)) {
			n += params.getAsCStr(&to[n],limit-n);
		}
		if (added) {
			n += added->serializeURI( &to[n], limit-n );
		}
		return n;
	} else if (n==0) {
		int n = scheme.getAsCStr( to, limit );	// adds '0', so room for ':' below
		to[n++] = ':';

		// non-SIP URIs: opaque part is in 'host'
		if (!this->isSIP_URI()) {
			if (this->isTEL_URI()) {
				return n + user.getAsCStr( &to[n], limit-n );
			} else {
				return n + host.getAsCStr( &to[n], limit-n );
			}
		}

		if (user.isValid()) {
			n += user.getAsEncodedCStr( &to[n], limit-n, Scan::isUserchar );
			/*if (password.isValid()) {
				if ((limit-n)<=0) throw NeedMoreBufferException();
				to[n++] = ':';
				n += password.getAsEncodedCStr( &to[n], limit-n, Scan::isPasswordchar );
			}
			*/
			// if ((limit-n)<=0) throw NeedMoreBufferException();	// getAsEncodedCStr 0-terminates
			to[n++] = '@';
		}
		n += host.getAsCStr( &to[n], limit-n );
		if (port) {
			if ((limit-n)<=6) throw NeedMoreBufferException();
			to[n++] = ':';
			n += Scan::utoa( port, &to[n] );
		}

		// received URI parameters
		n += params.getAsCStr( &to[n], limit-n );

		// HTML Submit gives '?' at end without anything else
		// assert( paramsStart==0 );

		if (added) n += added->serializeURI( &to[n], limit-n );
		return n;
	} else {
		throw NeedMoreBufferException();
	}
}

string
URI::getParameter( const string& pname ) const throw (ParseException)
{
	if (added) {
		Param *existing = added->find( pname );
		if (existing) {
			return existing->getValue();
		}
	}
	return getRxParameter(pname);
}

string
URI::getRxParameter( const string& pname, const char** nameStart ) const
	throw (ParseException)
{
	this->lazyparse();
	// first char can be '?' for URI with only headers
	if (params.getLength()==0 || params.charAt(0)!=';' ) return string::INVALID;

	const char* i = this->params.getChars();

	assert( params.isValid() );			// danger: taking end() of invalid
	const char* end = params.end();
	int len = pname.getLength();
	do {
		const char* pStart = ++i;	// skip ';', no LWS allowed
		while ( Scan::isURIPnamevaluechar[ (u8) *i] ) ++i;
		const char *pEnd = i;

		// Break if name match
		if ( len == (pEnd-pStart)
				&& (STRNICMP( pStart, pname.getChars(), len )==0)) {

			// Provide start to caller, if asked
			if (nameStart) *nameStart = pStart;

			// while ( Scan::isLWS[*i]) ++i;	no LWS allowed
			if ( *i=='=') {  // optional
				// while ( Scan::isLWS[*++i]);
				const char *valStart = ++i;
				if (*i=='"') {
					i = Scan::findEndQuote( ++i, end );
					return string(valStart+1,i-valStart-1);	// strip quotes
				} else {
					// Some parameters are IPv6 addresses, allow that too
					while ( Scan::isURIPnamevaluechar[ (u8) *i ] ) ++i;
					return string(valStart,i-valStart);
				}
			} else { // flag value
				return string( i, (size_t) 0 );
			}
		}
	} while ( (i = Scan::findSemicolon(i,end)) );	// searches past parameter name

	return string::INVALID;	// not found
}

void
URI::addParameter( Param &p, bool replaceIfExists ) throw (ParseException)
{
	if (added) {
		Param *existing = added->find( p.getName() );
		if (existing) {
			if (replaceIfExists) {
				existing->setValue( p.getValue() );	// or should use Param p object?
			}
			return;
		}
	}

	// this triggers parsing
	const char* namestart;
	string curval = this->getRxParameter( p.getName(), &namestart );
	if ( curval.isValid() ) {
		if (replaceIfExists && !p.valueMatches(curval) ) {
			if (curval.end() == params.end()) {
				params.setLength2( namestart-1 );
				if (serialized.isValid()) serialized.setLength2( namestart-1 );
			} else {
				assert(0);
			}
		} else {
			return;
		}
	}
	p.setNext( added );
	added = &p;


	// serialized.invalidate();
}

string
URI::removeParameter( const string &name, char buf[], unsigned bufsize )
	throw (NeedMoreBufferException,ParseException)
{
	if (added) {
		Param *p = 0;
		added = added->remove(name,p);
		if (p) return p->getValue();
	}

	const char* pNameStart = 0;
	string curValue = getRxParameter( name, &pNameStart );

	if (pNameStart) {
		// If there are any serialized parameters after 'existing',
		// copy them (and any preceeding params) into the work buf
		if (params.end() > curValue.end()) {
			unsigned len = params.getLength() -
				( 1 + name.getLength() + curValue.getLength() );
			if ( curValue.getLength() > 0 ) --len;	// '=' sign too

			if ( len > bufsize ) throw NeedMoreBufferException();

			size_t prefixlen = pNameStart - 1 - params.getChars();
			::memcpy( buf, params.getChars(), prefixlen );
			::memcpy( &buf[prefixlen], curValue.end(), len - prefixlen );

			// remove *all* params from serialized string
			if (serialized.isValid()) serialized.setLength2( params.getChars() );
			this->params = string( buf, len );
		} else {
			// Shorten serialized until parameter p
			if (serialized.isValid()) serialized.setLength2( pNameStart-1 );	// excl ';'

			// The trick below only works in this case;
			assert( curValue.end() == params.end() );

			params.setLength2( pNameStart-1 );	// excl ';'
		}
		return curValue;
	}
	return string::INVALID;
}

URI::Headers
URI::getHeaders( char workbuf[], unsigned limit ) const
{
	// For now, assuming '?' does not occur within quotes,
	// and only works for received URIs
	lazyparse();
	int index = params.indexOf('?');
	if (index>=0) {
		return Headers( string(workbuf, params.substring(index+1).decodeHeaders( workbuf, limit ) ));
	}
	return Headers( string::INVALID );	// invalid
}

URI::Headers::Headers( const string &ser )
: rxbuf(0)
{
	if (ser.getLength() > 0) {
		this->rxbuf = new (0) RxContext( ser );
	}
}

URI::Headers::~Headers()
{
	// need to remove the headers from the message!
	if (rxbuf) {
		string ser = string( rxbuf->msgbytes, rxbuf->used );
		for ( Header *h = rxbuf->msg->getHeaders(); h; )
		{
			Header *next = h->getNext();
			if ( ser.includes( h->getValue() ) ) {
				rxbuf->msg->removeHeader( *h );
			}
			h = next;
		}
	}
	delete rxbuf;
}

void
URI::Headers::append( SIPMessage &to )
{
	if (rxbuf) {

		// temporary, for parsing
		rxbuf->msg = &to;
		RxContext *prev = to.rx;
		to.rx = rxbuf;
		try {
			rxbuf->parseUntil( END_OF_HEADERS );
		} catch (ParseException &pe) {
			to.rx = prev;
			throw pe;
		}
		to.rx = prev;

		/* @todo Fix "body", interpret as "everything after body="
		if ( Header *body = to.getFirstHeader("body") ) {
			to.removeHeader( *body );
			ContentLengthHeader *cl = to.getContentLengthHeader();
			if (!cl) {
				cl = new (to) ContentLengthHeader( body->getValue()
			}
			to.setBody(
		}*/
	}
}

string
URI::canonicalForm( char workbuf[], unsigned limit ) const
{
	assert( this->isSIP_URI() );

	// all URI parameters MUST be removed (including the user-param), and
	// any escaped characters MUST be converted to their unescaped
	// form.
	// @note ignoring password here too
	// @note port component is also ignored, URI typically comes from To header where port is invalid
	int n = S_SIP.getAsCStr( workbuf, limit );	// note: assuming sip: or sips: URI here
	workbuf[n++] = ':';
	n += this->user.decode( &workbuf[n], limit - n );
	workbuf[n++] = '@';
	n += this->host.getAsCStr( &workbuf[n], limit - n );
	return util::string( workbuf, n );
}

}

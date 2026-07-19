#include "StdAfx.h"
#include <time.h>	// for DateHeader

#include "SIPParser.h"	// ParseException
#include "RFC3261_Headers.h"
#include "Scan.h"
#include "HeaderParser.h"
#include "Address.h"
#include "SIPRequest.h"
#include "SIPTxPoint.h"
#include "../transport/RxContext.h"	// for alloc

namespace SIP {

using impl::Scan;

URI&
URIHeaderBase::getURI( bool invalidate )
{
	this->parseValue();
	if (invalidate) {
		serialized.invalidate();	// i.e. URI is changed
	}
	return this->address;
}

bool
URIHeaderBase::isThisElement( const URI &txPointURI ) const
{
	const URI& u = this->getURI();
	return txPointURI.equals( u, URI::E_IGNORE_USER|URI::E_MATCH_DEFAULT_PORT ) 
		|| (u.isLocalhost() && (u.getPort()==txPointURI.getPort()));
}

const char*
URIHeaderBase::doParseValue() throw (ParseException)
{
	// TraceEx( "URIHeaderBase::doParseValue valueStart=%.10s", valuestart );

	const char *e = serialized.end();
	string displayname;
	const char* end = impl::Address::parse( valuestart, e, displayname, address );
	assert( !displayname.isValid() );
	if (end && (end<e)) end = checkParamStart( end );
	return end;
}

// virtual
unsigned
URIHeaderBase::writeModified( char to[], int limit ) const 
	throw (NeedMoreBufferException)
{
	unsigned n = 0;
	if (limit<=0) throw NeedMoreBufferException();
	to[n++] = '<';
	n += address.serialize( &to[n], limit-n );
	if ((limit-n)<=0) {
		throw NeedMoreBufferException();
	}
	to[n++] = '>';
	return n + HeaderWithParams::writeParams( &to[n], limit-n );
}

/**
 * This type of header (e.g. From and To) has a lovely syntax to parse:
 * ( name_addr | addr_spec )
 * where
 *  name_addr = [ display_name ] '<' addr_spec '>'
 *  addr_spec = 'sip:'... | 'sips:'... | absoluteURI
 *  display_name = *( token LWS ) | '"' string '"'
 *  absoluteURI  = scheme ':' stuff
 *
 * Basically this means you know nothing until you see '"', '<' or ':' 
 * (':' is guaranteed present)
 *
 * virtual
 */
const char*
NameAddressHeader::doParseValue() throw (ParseException)
{
	// TraceEx( "NameAddressHeader::doParseValue valueStart=%.10s", valuestart );

	const char *e = serialized.end();
	const char* end = impl::Address::parse( valuestart, e, displayname, address );
	if (end && (end<e)) end = checkParamStart( end );
	return end;
}

// virtual
unsigned
NameAddressHeader::writeModified( char to[], int limit ) const 
	throw (NeedMoreBufferException)
{
	unsigned n = 0;
	if (displayname.getLength() > 0) {  // or 'isValid', then "" can be generated too

		// Always write quotes around displayname (unless not present)
		if (limit<(2+displayname.getLength())) {
			throw NeedMoreBufferException();
		}

		to[0] = '"';
		n = 1 + displayname.getAsCStr( &to[1], limit-2 ); /// @todo escape '\\' and '"'
		to[n++] = '"';
	}
	if ((limit-n)<=0) throw NeedMoreBufferException();
	to[n++] = '<';
	n += address.serialize( &to[n], limit-n );
	if ((limit-n)<=0) {
		throw NeedMoreBufferException();
	}
	to[n++] = '>';
	return n + HeaderWithParams::writeParams( &to[n], limit-n );
}

// virtual
const char*
MultiNameAddressHeader::doParseValue() throw (ParseException)
{
	// Need to remove whitespace after ',', could do if (COMMA)
	this->valuestart = skipWS( this->valuestart );

	const char* e = NameAddressHeader::doParseValue();
	// TraceEx( "MultiNameAddressHeader::doParseValue e=%.10s", e );
	// check for ','
	if ( *e != '\r' ) {
		nextValue = Scan::findComma( e, serialized.end() );
		if ( nextValue && params.isValid() ) {
			// Filter LWS
			const char* e = nextValue;
			while( Scan::isLWS[(u8)e[-1]] ) --e;
			params.setLength2( e );
		}
	}
	return e;
}

// virtual
Header*
MultiNameAddressHeader::getNextSame( bool parseIfNotFound )
	throw (ParseException)
{
	parseValue();
	if ( nextValue && msg && msg->rx ) {
		RxContext &rc = *msg->rx;
		const char* n = nextValue;
		this->nextValue = 0;
		// inserted as this->next
		switch (this->getType())
		{
		case H_CONTACT:
		 {
			void *m = rc.alloc( sizeof(RFC3261::ContactHeader) );
			return new ( m ) RFC3261::ContactHeader( *this, n );
		 }

		case H_RECORD_ROUTE:
		 {
			void *m = rc.alloc( sizeof(RFC3261::RecordRouteHeader) );
			return new ( m ) RFC3261::RecordRouteHeader( *this, n );
		 }

		case H_ROUTE:
		 {
			void *m = rc.alloc( sizeof(RFC3261::RouteHeader) );
			return new ( m ) RFC3261::RouteHeader( *this, n );
		 }

		case H_PASSOCIATEDURI:
		{
			void *m = rc.alloc( sizeof(RFC3455::P_AssociatedURIHeader) );
			return new (m) RFC3455::P_AssociatedURIHeader( *this, n );
		}

		// TODO others?

		default:
			assert( 0 );
		}
	} else return Header::getNextSame( parseIfNotFound );
	return 0;
}

// virtual
void
MultiNameAddressHeader::updateParamInternal( const Param &exist )
{
	// Call to HwP truncates serialized, need to awaken next multi-header
	// if any
	assert( this->flags & PARSED );
	if ( nextValue ) {
		MultiNameAddressHeader *n = (MultiNameAddressHeader*) this->getNextSame(true);
		assert( n );
		if ( n->checkFlag(STARTS_WITH_COMMA) ) {
			assert( n==this->next );	// implied
			n->clearFlag( DONT_SERIALIZE );
		}
	}
	HeaderWithParams::updateParamInternal( exist );
}


// virtual
const char*
NumberHeader::doParseValue() throw (ParseException,BadRequest)
{
	register char d;
	register unsigned v = 0;
	const char* p = valuestart;
	while ( Scan::isNumchar[ (u8) (d = *p++) ] ) {
		v = 10 * v + (d-'0');
	}
	if ( !Scan::isLWS[ (u8) *p ] ) {
		throw ParseException( "Invalid number value" );
	}
	this->value = v;
	return p;
}

// virtual 
unsigned 
NumberHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	// assume a reaonsable limit
	if (limit>=12) {
		return Scan::utoa( value, to );
	} else throw NeedMoreBufferException();
}

// virtual 
unsigned 
TokenHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	return value.getAsCStr( to, limit );
}

// virtual
const char*
TokenHeader::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	while ( Scan::isTokenchar[ (u8) *p ] ) ++p;
	this->value.set2( valuestart, p );
	return p;
}

// virtual 
const char*
TokenHeaderWithParams::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	while (Scan::isTokenchar[ (u8) *p ]) ++p;

	this->value.set2( valuestart, p );
	return checkParamStart(p);
}

// virtual 
unsigned 
TokenHeaderWithParams::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	unsigned n = value.getAsCStr( to, limit );
	return n + HeaderWithParams::writeParams( &to[n], limit-n );
}

// virtual 
const char*
WordHeaderWithParams::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	while ( Scan::isWordchar[ (u8) *p ] ) ++p;

	// Allow 1 '@' (no lws around), minimal 1 char before
	if ( p == valuestart ) {

		// set a valid token, for generating a response (dont call setValue()!)
		// this->serialized.invalidate();
		// this->value.set( "invalid" );
		throw ParseException( "Invalid Call ID" );
	} else if (*p=='@') {
		while ( Scan::isWordchar[ (u8) *++p ] );	// should be minimal 1 char, not checking
	}
	this->value.set2( valuestart, p );
	return checkParamStart(p);
}

// virtual 
const char*
NumberHeaderWithParams::doParseValue() throw (ParseException)
{
	register char d;
	register unsigned v = 0;
	const char* p = valuestart;
	while ( Scan::isNumchar[ (u8) (d = *p++) ] ) {
		v = 10 * v + (d-'0');
	}
	this->value = v;
	return checkParamStart(p-1);
}

// virtual 
unsigned 
NumberHeaderWithParams::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	// assume a reaonsable limit
	if (limit>=12) {
		unsigned n = Scan::utoa( value, to );
		return n + HeaderWithParams::writeParams( &to[n], limit-n );
	} else throw NeedMoreBufferException();
}


// virtual
const char*
TokenListHeader::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	// "Supported" can be empty
	if ( Scan::isTokenchar[ (u8) *p ] ) {
		do {
			while ( Scan::isTokenchar[ (u8) *++p ] );
			while ( Scan::isLWS[(u8) *p ] ) ++p;
			if ( *p != ',' ) break;
			while ( Scan::isLWS[ (u8) *++p ] );
		} while ( 1 );
	} else if ( this->getType() != H_SUPPORTED ) {
		throw ParseException( "Missing token" );
	}	
	this->tokenlist.set2( valuestart, p );
	return p;
}

// virtual
unsigned
TokenListHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	return tokenlist.getAsCStr( to, limit );
}

bool
TokenListHeader::hasToken( const string& t ) const
{
	const char* p = valuestart;	
	do {
		const char* start = p;
		while ( Scan::isTokenchar[ (u8) *p ] ) ++p;

		if (t.equalsIgnoreCaseN( start, p-start )) return true;

		while ( Scan::isLWS[ (u8) *p ] ) ++p;
		if ( *p != ',' ) return false;
		while ( Scan::isLWS[ (u8) *++p ] );
	} while ( 1 );
}

util::string
TokenListHeader::firstNotIn( const string list[] ) const
{
	const char* p = valuestart;	
	do {
		const char* start = p;
		while ( Scan::isTokenchar[ (u8) *p ] ) ++p;

		for (unsigned i=0; list[i].isValid(); ++i) {
			if (list[i].equalsIgnoreCaseN( start, p-start )) goto next_token;
		}
		return util::string( start, p-start );
next_token:
		while ( Scan::isLWS[ (u8) *p ] ) ++p;
		if ( *p != ',' ) return string::INVALID;
		while ( Scan::isLWS[ (u8) *++p ] );
	} while ( 1 );
}

// virtual 
unsigned 
ProductBase::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	return product.getAsCStr( to, limit );
}

// virtual
const char*
ProductBase::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	const char* end = serialized.end();
	do {
        // Strip any comment
        if (*p=='(') {
			p = Scan::findEndComment( p, end );
			while( ++p<end && Scan::isLWS[ (u8) *p ] );
        }

		if (!product.isValid()) product.set1( p, 0 );	// set start, complete len later
		while ( p<end && Scan::isTokenchar[ (u8) *p ]) ++p;
		while ( p<end && Scan::isLWS[ (u8) *p ]) ++p;
        if (p<end && *p=='/') {
			while ( ++p<end && Scan::isLWS[ (u8) *p ]);
			while ( p<end && Scan::isTokenchar[ (u8) *p ]) ++p;
            // strip whitespace around '/' ?
			while ( p<end && Scan::isLWS[ (u8) *p ]) ++p;
        }
	} while (p<end && (Scan::isTokenchar[ (u8) *p ] || *p=='(') );
        
    // Some clients insert invalid values, e.g. including ','
    if ( p!=end ) {
        throw ParseException( "Server contains invalid characters",p );
    }
	this->product.setLength2( p );
	return p;
}

/* virtual
void
MediaTypeListHeader::doParseValue() throw (ParseException)
{
	// todo
	assert(0);
}
*/

// virtual 
unsigned 
TextBase::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	return text.getAsCStr( to, limit );
}

// virtual
const char*
TextBase::doParseValue() throw (ParseException)
{
	const char* end = Scan::parseTextUTF8(valuestart,serialized.end());
	this->text.set2( valuestart, end );
	return end;
}

namespace RFC3261 {

// virtual 
unsigned 
AcceptHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	// Using serialized as this->value
	int n = serialized.getAsCStr( to, limit );
	return n + HeaderWithParams::writeParams( &to[n], limit-n );
}

bool
AuthenticationHeaderBase::parse( Challenge& d ) const
{
	const char* p = valuestart;	
	while ( Scan::isTokenchar[ (u8) *p++ ] );
	d.scheme.set2( valuestart, p-1 );

	do {
		while ( Scan::isLWS[ (u8) *p ] ) ++p;

		const char* name = p;
		while ( Scan::isTokenchar[ (u8) *++p ] );
		size_t namelen = p - name;
		while ( Scan::isLWS[ (u8) *p ] ) ++p;
		if (*p++=='=') {
			while ( Scan::isLWS[ (u8) *p ] ) ++p;

			string *v = 0;
			switch ( name[0] )	// Note: not checking char after 'name', should be '=' or SWS
			{
			case 'a': case 'A':
				if (STRNICMP( name, "algorithm", namelen )==0) {
					v = &d.algorithm;
				} 
				break;

			case 'd': case 'D':
				if (STRNICMP( name, "domain", namelen )==0) {
					v = &d.domain;
				} 
				break;

			case 'n': case 'N':
				if (STRNICMP( name, "nonce", namelen )==0) {
					v = &d.nonce;
				}
				break;
				
			case 'o': case 'O':
				if (STRNICMP( name, "opaque", namelen )==0) {
					v = &d.opaque;
				}
				break;

			case 'q': case 'Q':
				if (STRNICMP( name, "qop", namelen )==0) {
					v = &d.qop_options;
				}
				break;

			case 'r': case 'R':
				if (STRNICMP( name, "realm", namelen )==0) {
					v = &d.realm;
				};
				break;

			case 's': case 'S':
				if (STRNICMP( name, "stale", namelen )==0) {
					d.stale = STRNICMP( p, "true", 4 ) == 0;
					while (Scan::isAlphaNumchar[ (u8) *p ]) ++p;
					goto next;
				}
				break;			
			}

#ifdef _DEBUG
			if (!v) {
				TraceEx( "Unknown param in AuthHeader: %.*s", namelen, name );
			}
#endif

			// reuse name
			if ( p[0]=='"' ) {
				name = ++p;
				p = Scan::findEndQuote( p, serialized.end() );
				if (v) v->set2( name, p );
				++p;	// skip '"'
			} else {
				name = p;
				while ( Scan::isTokenchar[ (u8) *++p ] );
				if (v) v->set2( name, p );
			}
		} else throw ParseException( "Missing '='" );
			
next:
		while ( Scan::isLWS[ (u8) *p ] ) ++p;
	} while( *p++==',' );

	return d.isValid();
}

/**
 * Called by an UAS or proxy application to parse an incoming challenge 
 * response from a UAC
 */
bool
AuthorizationHeader::parse( AuthData& d ) const
{
	const char* p = valuestart;	
	while ( Scan::isTokenchar[ (u8) *p++ ] );
	d.ch.scheme.set2( valuestart, p-1 );

	do {
		while ( Scan::isLWS[ (u8) *p ] ) ++p;

		const char* name = p;
		while ( Scan::isTokenchar[ (u8) *++p ] );
		size_t namelen = p - name;
		while ( Scan::isLWS[ (u8) *p ] ) ++p;
		if (*p++=='=') {
			while ( Scan::isLWS[ (u8) *p ] ) ++p;

/*
	dig-resp          =  username / realm / nonce / digest-uri
                      / dresponse / algorithm / cnonce
                      / opaque / message-qop
                      / nonce-count / auth-param
*/
			string *v = 0;
			switch ( name[0] )	// Note: not checking char after 'name', should be '=' or SWS
			{
			case 'a': case 'A':
				if (STRNICMP( name, "algorithm", namelen )==0) {
					v = &d.ch.algorithm;
				} 
				break;

			case 'c': case 'C':
				if (STRNICMP( name, "cnonce", namelen )==0) {
					v = &d.cr.cnonce;
				} 
				break;

			case 'n': case 'N':
				if (STRNICMP( name, "nonce", namelen )==0) {
					v = &d.ch.nonce;
				} else if (STRNICMP( name, "nc", namelen )==0) {
					// 8lhex
					unsigned nc = 0;
					char c;
					while (Scan::isNumchar[ (u8) (c = *p) ] || (c>='a'&&c<='f')) {
						nc = (nc<<4) | Scan::fromHex( c );
						++p;
					}
					d.cr.nonceCount = nc;
					goto next;
				}
				break;
				
			case 'o': case 'O':
				if (STRNICMP( name, "opaque", namelen )==0) {
					v = &d.ch.opaque;
				}
				break;

			case 'q': case 'Q':
				if (STRNICMP( name, "qop", namelen )==0) {
					v = &d.cr.qop;	// not qop_options
				}
				break;

			case 'r': case 'R':
				if (STRNICMP( name, "realm", namelen )==0) {
					v = &d.ch.realm;
				} else if (STRNICMP( name, "response", namelen )==0) {
					if ( *p == '"' ) {
						::memcpy( d.cr.response, p+1, 32 );
						p += 34;	// skip both quotes and value
						goto next;
					} else throw ParseException( "Missing '\"' for response" );
				}
				break;

			case 'u': case 'U':
				if (STRNICMP( name, "username", namelen )==0) {
					v = &d.cr.user;
				} else if (STRNICMP( name, "uri", namelen )==0) {
					v = &d.ch.domain;	// reuse
				}
				break;
			}
#ifdef _DEBUG
			if (!v) {
				TraceEx( "Unknown param in AuthHeader: %.*s", namelen, name );
			}
#endif

			// reuse name
			if ( p[0]=='"' ) {
				name = ++p;
				p = Scan::findEndQuote( p, serialized.end() );
				if (v) v->set2( name, p );
				++p;	// skip '"'
			} else {
				name = p;
				while ( Scan::isTokenchar[ (u8) *p ] ) ++p;
				if ( name == p ) throw ParseException( "No value provided for parameter" );
				if (v) v->set2( name, p );
			}

		// Might be allowed for non-standard parameter flags
		} else throw ParseException( "Missing '='" );
			
next:
		while ( Scan::isLWS[ (u8) *p ] ) ++p;
	} while( *p++==',' );

	// keep reference to the parsed data
	this->data = &d;

	// check that all required parameters are there..
	return d.ch.isValid() 
		&& d.cr.isValid();
}

bool
AuthenticationInfoHeader::parse( AuthInfoData& d ) const
{
	const char* p = valuestart;	
	do {
		while ( Scan::isLWS[ (u8)*p ] ) ++p;

		const char* name = p;
		while ( Scan::isTokenchar[ (u8) *++p ] );
		size_t namelen = p - name;
		while ( Scan::isLWS[ (u8) *p ] ) ++p;
		if (*p++=='=') {
			while ( Scan::isLWS[ (u8) *p ] ) ++p;

/*
	ainfo                =  nextnonce / message-qop
                         / response-auth / cnonce
                         / nonce-count
*/
			string *v = 0;
			switch ( name[0] )	// Note: not checking char after 'name', should be '=' or SWS
			{
			case 'c': case 'C':
				if (STRNICMP( name, "cnonce", namelen )==0) {
					v = &d.cnonce;
				} 
				break;

			case 'n': case 'N':
				if (STRNICMP( name, "nextnonce", namelen )==0) {
					v = &d.nextNonce;
				} else if (STRNICMP( name, "nc", namelen )==0) {
					// 8lhex
					unsigned nc = 0;
					char c;
					while (Scan::isNumchar[ (u8) (c = *p) ] || (c>='a'&&c<='f')) {
						nc = (nc<<4) | Scan::fromHex( c );
						++p;
					}
					d.nonceCount = nc;
					goto next;
				}
				break;
				
			case 'q': case 'Q':
				if (STRNICMP( name, "qop", namelen )==0) {
					v = &d.qop;
				}
				break;

			case 'r': case 'R':
				if (STRNICMP( name, "rspauth", namelen )==0) {
					if ( *p == '"' ) {
						::memcpy( d.responseAuth, p+1, 32 );
						p += 34;	// skip both quotes and value
						goto next;
					} else throw ParseException( "Missing '\"' for rspauth" );
				}
				break;
			}
#ifdef _DEBUG
			if (!v) {
				TraceEx( "Unknown param in Auth-InfoHeader: %.*s", namelen, name );
			}
#endif

			// reuse name
			if ( p[0]=='"' ) {
				name = ++p;
				p = Scan::findEndQuote( p, serialized.end() );
				if (v) v->set2( name, p );
				++p;	// skip '"'
			} else {
				name = p;
				while ( Scan::isTokenchar[ (u8) *p ] ) ++p;
				if ( name == p ) throw ParseException( "No value provided for parameter" );
				if (v) v->set2( name, p );
			}

		// Might be allowed for non-standard parameter flags
		} else throw ParseException( "Missing '='" );
			
next:
		while ( Scan::isLWS[ (u8) *p ] ) ++p;
	} while( *p++==',' );

	// check that all required parameters are there..
	// RFC2617: The "rspauth", "cnonce", and "nonce-count"
    // directives MUST BE present if "qop=auth" or "qop=auth-int" is
	// specified.
	return !d.qop.isValid() || (d.responseAuth[0] && d.cnonce.isValid() && d.nonceCount > 0);
}

// virtual 
const char*
CSeqHeader::doParseValue() throw (ParseException)
{
	this->seq = 0;
	
	register char d;
	const char* p = valuestart;
	if LIKELY( Scan::isNumchar[ (u8) (d = *p) ] ) {
		do {
			seq = 10 * seq + (d-'0');
		} while ( Scan::isNumchar[ (u8) (d = *++p) ] );
	} else throw ParseException( "Invalid CSeq (missing number)" );

	while (Scan::isLWS[ (u8) *p ]) ++p;
	const char* start = p;
	while (Scan::isTokenchar[ (u8) *++p ]);
	this->method.set2( start, p );
	return p;
}

// virtual 
unsigned 
CSeqHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	if (limit>=12) {
		unsigned n = Scan::utoa( seq, to );
		if ((limit-n)>=12) {	// " REGISTER" is longest (except unknown methods)
			to[n++] = ' ';
			return n + method.getAsCStr(&to[n],limit-n);
		}
	}
	throw NeedMoreBufferException();
}

TOKEN
CSeqHeader::getMethodToken() const throw (ParseException)
{
	const char* m = getMethod().getChars();
	return impl::SIPParser::parseMethodNoWS( &m );
}

unsigned
AllowHeader::getAllowedMethods( const string& list ) throw (ParseException)
{
	unsigned result = 0;
	
	// can be empty
	if (list.isValid()) {
		const char* p = list.getChars();
		while ( Scan::isTokenchar[ (u8) *p ] )
		{
			TOKEN t = impl::SIPParser::parseMethodNoWS( &p );	// p points *at* ',' if any -> correct
			// --p;
			result |= SIPMessage::convert( t );

			while ( Scan::isLWS[ (u8) *p ] ) ++p;
			if ( *p != ',' ) break;
			while ( Scan::isLWS[ (u8) *++p ] );
		}
	}
	return result;
}

// virtual 
const char*
CallIDHeader::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	while ( Scan::isWordchar[ (u8) *p ] ) ++p;

	// Allow 1 '@' (no lws around), minimal 1 char before
	if ( p == valuestart ) {

		// set a valid token, for generating a response (dont call setValue()!)
		// this->serialized.invalidate();
		// this->value.set( "invalid" );
		throw ParseException( "Invalid Call ID" );
	} else if (*p=='@') {
		while ( Scan::isWordchar[ (u8) *++p ] );	// should be minimal 1 char	
	}

	if ( !Scan::isLWS[ (u8) *p ] ) {
		throw ParseException( "Invalid Call ID character" );
	}
	this->value.set2( valuestart, p );
	return p;
}

// virtual 
const char*
ContactHeader::doParseValue() throw (ParseException)
{
	if ( *valuestart == '*' && Scan::isLWS[ (u8) *(valuestart+1) ] ) {
		address.setWildCard();
		return 0;
	} else return MultiNameAddressHeader::doParseValue();

	// RFC2543 allowed a comment to follow the value, ignored here
}


// virtual
unsigned
ContactHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	if (isWildCard()) {
		to[0] = '*';
		return 1;
	} else return NameAddressHeader::writeModified(to,limit);
}


// virtual 
const char*
ContentTypeHeader::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	while ( Scan::isTokenchar[ (u8) *p ] ) ++p;

	// must have 1 '/' (with lws around)
	while (Scan::isLWS[ (u8) *p ]) ++p;
	if (*p!='/') throw ParseException( "Content-Type missing '/'" );
	while (Scan::isLWS[ (u8) *++p ]);
	while ( Scan::isTokenchar[ (u8) *p ] ) ++p;
	this->type_subtype.set2( valuestart, p );
	return checkParamStart( p );

}

// virtual 
unsigned 
ContentTypeHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	unsigned n = type_subtype.getAsCStr( to, limit );
	return n + HeaderWithParams::writeParams( &to[n], limit-n );
}

// virtual 
unsigned 
AuthenticationHeaderBase::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	/*
	Example:

      Proxy-Authenticate: Digest realm="atlanta.com",
       domain="sip:ss1.carrier.com", qop="auth",
       nonce="f84f1cec41e6cbe5aea9c8e88d359",
       opaque="", stale=FALSE, algorithm=MD5
	*/

	int len = SNPRINTF( to, limit,
		"Digest realm=\"%.*s\",qop=\"%.*s\",nonce=\"%.*s\"",
		challenge->realm.getLength(), challenge->realm.getChars(),
		challenge->qop_options.getLength(), challenge->qop_options.getChars(),
		challenge->nonce.getLength(), challenge->nonce.getChars()		
	);
	if (len<0) goto eob;

	// only include algorithm if specified by challenger (defaults to MD5)
	// Although client may select if server omits it
	if (challenge->algorithm.isValid()) {
		int l = SNPRINTF( &to[len], limit-len, ",algorithm=%.*s",
			challenge->algorithm.getLength(), challenge->algorithm.getChars() );
		if (l<0) goto eob;
		len += l;
	}

	// only include opaque if valid
	if (challenge->opaque.isValid()) {
		int l = SNPRINTF( &to[len], limit-len, ",opaque=\"%.*s\"",
			challenge->opaque.getLength(), challenge->opaque.getChars() );
		if (l<0) goto eob;
		len += l;
	}

	// Only include it if TRUE
	if (challenge->stale) {
		int l = SNPRINTF( &to[len], limit-len, ",stale=TRUE" );
		if (l<0) goto eob;
		len += l;
	}

	if (challenge->domain.isValid()) {		
		int l = SNPRINTF( &to[len], limit-len, ",domain=\"%.*s\"",
			challenge->domain.getLength(), challenge->domain.getChars() );
		if (l<0) goto eob;
		len += l;
	}
	return len;

eob:
	throw NeedMoreBufferException();
}

// virtual 
unsigned 
AuthorizationHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	assert( this->msg );
	if (!this->msg) return 0;

/*
	credentials       =  ("Digest" LWS digest-response)
                     / other-response
	digest-response   =  dig-resp *(COMMA dig-resp)
	dig-resp          =  username / realm / nonce / digest-uri
					  / dresponse / algorithm / cnonce
                      / opaque / message-qop
                      / nonce-count / auth-param
*/
	int len = SNPRINTF( to, limit,
		"Digest username=\"%.*s\",realm=\"%.*s\",nonce=\"%.*s\","
		"response=\"%.*s\",algorithm=%.*s,uri=\"",
		data->cr.user.getLength(), data->cr.user.getChars(),
		data->ch.realm.getLength(), data->ch.realm.getChars(),
		data->ch.nonce.getLength(), data->ch.nonce.getChars(),
		32, data->cr.response,
		data->ch.algorithm.getLength(), data->ch.algorithm.getChars()
	);
	if (len<0) goto eob;
	
	// Take URI of request in which this header is contained
	{
		const URI &uri = ((SIPRequest*) this->msg)->getRequestURI();
		len += uri.serialize( &to[len], limit-len);
	}
	if ((limit-len)<=0) goto eob;
	to[len++] = '"';
	
	// return opaque if sent
	if (data->ch.opaque.isValid()) {
		int l= SNPRINTF( &to[len], limit-len, ",opaque=\"%.*s\"",
			data->ch.opaque.getLength(), data->ch.opaque.getChars() );
		if (l<0) goto eob;
		len += l;
	}

	// qop is optional
	if ( data->cr.qop.isValid() ) {
		int l = SNPRINTF( &to[len], limit - len,
		",cnonce=\"%.*s\",nc=%08x,qop=%.*s",		
		data->cr.cnonce.getLength(), data->cr.cnonce.getChars(),
		data->cr.nonceCount,
		data->cr.qop.getLength(), data->cr.qop.getChars()
		);
		if (l<0) goto eob;
		len += l;
	}
	return len;
eob:
	throw NeedMoreBufferException();
}

// virtual 
unsigned 
AuthenticationInfoHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	/*
	Example:
      Authentication-Info: nextnonce="47364c23432d2e131a5fb210812c"
	*/
	int len = 0;
	if ( value->qop.isValid() ) {
		int l = SNPRINTF( &to[len], limit - len,
			"qop=%.*s,cnonce=\"%.*s\",nc=%08x,rspauth=\"%.*s\"",		
			value->qop.getLength(), value->qop.getChars(),
			value->cnonce.getLength(), value->cnonce.getChars(),
			value->nonceCount,
			(unsigned) sizeof(value->responseAuth), value->responseAuth
			);
		if (l<0) throw NeedMoreBufferException();
		len += l;
	} 
	if (value->nextNonce.isValid()) {	// optional
		if (len) to[len++]=',';
		int l = SNPRINTF( to, limit, "nextnonce=\"%.*s\"",
			value->nextNonce.getLength(), value->nextNonce.getChars() );
		if (l<0) throw NeedMoreBufferException();
		len += l;
	}
	return len;
}

TimestampHeader::TimestampHeader()
: NumberHeader( H_TIMESTAMP, ::getMilliSeconds() )
{

}

unsigned
TimestampHeader::getMeasuredMs() const {
	return getMilliSeconds() - getValue();
}

static const char* const DAYS[7] = {
	"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" 
};

static const char* MONTHS[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", 
	"Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

DateHeader::DateHeader( char buf[32] )
: Header( H_DATE, (FLAGS) (PARSED | NEEDS_HNAME) )
{
#ifdef _WIN32_WCE
	SYSTEMTIME now;
	::GetSystemTime( &now );	// in UTC! Could also use this on big windows
	int len = SNPRINTF( buf, 32, "%s, %02d %s %4d %02d:%02d:%02d GMT",
		DAYS[ now.wDayOfWeek ], now.wDay, MONTHS[ now.wMonth - 1 ], now.wYear,
		now.wHour, now.wMinute, now.wSecond
	);
#else
	time_t now = ::time(0);
	tm* t = ::gmtime( &now );	// use UTC (==GMT) here, not localtime!

	// Example: Date: Sat, 13 Nov 2010 23:29:00 GMT
	int len = SNPRINTF( buf, 32, "%s, %02d %s %4d %02d:%02d:%02d GMT",
		DAYS[ t->tm_wday ], t->tm_mday, MONTHS[ t->tm_mon ], t->tm_year + 1900,
		t->tm_hour, t->tm_min, t->tm_sec
	);
#endif
	this->valuestart = buf;
	this->serialized = string( buf, len );
}

static const unsigned short DAYS_TILL_MONTH[12] = {
	0,31,31+28,31+28+31,31+28+31+30,
	3*31+30+28, 3*31+2*30+28, 4*31+2*30+28, 
	5*31+2*30+28, 5*31+3*30+28, 6*31+3*30+28, 
	6*31+4*30+28 };

bool
DateHeader::getValue( tm& t ) const
{
	// this code implements parseValue() (each time)

	// example: Date: Sat, 13 Nov 2010 23:29:00 GMT
	char szDay[4], szMonth[4], szTimeZone[4];
	if (8 == ::sscanf( this->valuestart, 
		"%3s, %2d %3s %4d %2d:%2d:%2d %3s", szDay, 
		&t.tm_mday, szMonth, &t.tm_year, &t.tm_hour, &t.tm_min, 
		&t.tm_sec, szTimeZone) ) {
		
		for (int m=0; m<12; ++m) {
			if ( STRNICMP( MONTHS[m], szMonth, 3 ) == 0 ) {
				t.tm_mon = m;
				t.tm_yday = t.tm_mday + DAYS_TILL_MONTH[m];	// 0..365
				if ( (t.tm_year%4) == 0 && (m>1) ) {		// Feb has 29 days once every 4 years
					++t.tm_yday;
				}
				break;
			}
		}

		for (int d=0; d<7; ++d) {
			if ( STRNICMP( DAYS[d], szDay, 3 ) == 0 ) {
				t.tm_wday = d;		// Days since Sun(=0)..Sat(=6)
				break;
			}
		}

		t.tm_year -= 1900;	// tm.tm_year is since 1900		
		t.tm_isdst = 0;		// SIP date is by definition not in dayligh savings time
		return true;
	}
	return false;
}

// virtual
const char*
MaxForwardsHeader::doParseValue() throw (ParseException,BadRequest)
{
	const char* end = NumberHeader::doParseValue();
	if ( value > 255 ) {
		throw BadRequest( BAD_REQUEST, "Max-Forwards out of range" );
	}
	return end;
}

// virtual
const char*
RetryAfterHeader::doParseValue() throw (ParseException)
{
	register char d;
	register unsigned v = 0;

	const char* p = valuestart;
	for ( ; Scan::isNumchar[ (u8) (d = *p++) ]; ) {
		v = 10 * v + (d-'0');
	}
	this->value = v;
	
	// Strip any comment
	const char* end = serialized.end();
	while( p<end && Scan::isLWS[ (u8) *p ] ) ++p;
	if (*p=='(') {		
		p = Scan::findEndComment( p, end );
		while( ++p<end && Scan::isLWS[ (u8) *p ] );
	}
	return HeaderWithParams::checkParamStart( p );
}

// virtual 
unsigned 
RetryAfterHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	if (limit>=12) {
		unsigned n = Scan::utoa( value, to );
		// note: omitting any 'comment' here
		return n + HeaderWithParams::writeParams( &to[n], limit-n );
	}
	throw NeedMoreBufferException();
}


// virtual 
const char*
WarningHeader::doParseValue() throw (ParseException)
{
	const char *p = valuestart;

	// parse code (not checking if they are digits)
	this->code = ((p[0] - '0') * 100
			   + (p[1] - '0') * 10
			   + (p[2] - '0'));

	hostport.setStr( p += 4 );
	while (Scan::isTokenchar[ (u8) *p ]) ++p;
	hostport.setLength2( p );

	if ( *++p == '"' ) {
		text.setStr( ++p );		// remove quotes
		p = Scan::findEndQuote( p, serialized.end() );
		text.setLength2( p-1 );
	} else throw ParseException( "Missing '\"' in Warning" );
	return p;
}

// virtual 
unsigned 
WarningHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	int l = SNPRINTF( to, limit,
		"%3u %.*s \"%.*s\"",	code, hostport.getLength(), hostport.getChars(), 
		text.getLength(), text.getChars() );
	if (l<0) throw NeedMoreBufferException();
	return (unsigned) l;
}

}}	// namespace

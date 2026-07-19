/*
 * TODO: There is some duplicate code between URI, URI-header and 
 * header parameters
 * They are very similar:
 * SIP-URI          =  "sip:" [ userinfo ] hostport uri-parameters [ headers ]
 * uri-parameters	= *( ";" uri-parameter)
 * headers         =  "?" header *( "&" header )
 * header          =  hname "=" hvalue
 * hname           =  1*( hnv-unreserved / unreserved / escaped )
 * hvalue          =  *( hnv-unreserved / unreserved / escaped )
 * hnv-unreserved  =  "[" / "]" / "/" / "?" / ":" / "+" / "$"
 *
 * typically: *(SEMI generic-param)						Note: allows LWS
 * generic-param  =  token [ EQUAL gen-value ]			Note: allows LWS around '='
 * gen-value      =  token / host / quoted-string
 */

#include "StdAfx.h"
#include "Header.h"
#include "exceptions.h"
#include "defs.h"
#include "Scan.h"
#include "SIPMessage.h"
#include "../transport/RxContext.h"	// alloc

namespace SIP {

using impl::Scan;

HeaderWithParams::~HeaderWithParams() {}

string
HeaderWithParams::getParameter( const string& name ) const throw (ParseException)
{
	// First go through added parameters
	for (Param *a = added; a; a=a->getNext()) {
		if (a->nameMatches( name )) {
			return a->getValue();	// don't return pname
		}
	}
	
	return const_cast<HeaderWithParams*>(this)->getRxParameter( name ).getValue();
}



/**
 * This parses all parameters each time it is called. I tried lazy parsing of parameters 
 * and creating a linked list of them, but that requires memory allocation
 * which degrades performance (3x slower)
 */
Param
HeaderWithParams::getRxParameter( const string& name ) throw (ParseException)
{
	// TraceEx( "### getRxParameter: %.*s this=%p", name.getLength(), name.getChars(), this );

	// Always need to parseValue to find the right ';' to start
	parseValue();

	// TraceEx( "HwP::getRX params.len=%d", params.getLength() );

	// Assumption: parseValue sets this appropriately
	if (params.getLength() > 0) {
		// 'serialized' may have been manipulated by now...
		const char* end = params.end();
		const char* i = params.getChars();
		int len = name.getLength();

		// For headers that consist only of parameters (e.g. P-Charging-Function-Addresses)
		// correct for missing ';' (@todo could check header type and throw ex)
		if ( *i != ';' ) --i;
		do {
			while ( Scan::isLWS[ (u8) *++i]);		// skip ';' first, LWS allowed
			const char* paramsStart = i;
			while ( Scan::isTokenchar[ (u8) *i] ) ++i;
			const char *paramEnd = i;

			// TraceEx( "Checking rx param '%.*s'", paramEnd-paramsStart, paramsStart );

			// Break if name match
			if ( len == (paramEnd-paramsStart) 
				 && (STRNICMP( paramsStart, name.getChars(), len )==0)) {

				// For the name, use the received bytes (not parameter 'name')
			    string pname( paramsStart, paramEnd );

				while ( Scan::isLWS[ (u8) *i]) ++i;	// LWS allowed here
				if ( *i=='=') {  // optional
					while ( Scan::isLWS[ (u8) *++i]);	// here too
					const char *valStart = i;
					if (*i=='"') {
						i = Scan::findEndQuote( ++i, end );
						// strip quotes
						return Param( pname, string(valStart+1,i-valStart-1), Param::E_QUOTED );
					} else if (*i=='[') {
						// Some parameters are IPv6 addresses, allow that too
						while ( ++i < end )
						{
							if (*i==']') return string(valStart,i+1-valStart);
						}
						throw ParseException( "Missing closing ']'" );						
					} else {
						while ( i<end && Scan::isTokenchar[ (u8) *i ] ) ++i;
						return Param( pname, string(valStart,i-valStart) );
					}
				} else { // flag value
					return Param( pname, string(paramEnd, (size_t) 0) );
				}
			}
		} while ( (i = Scan::findSemicolon(i,end)) );	// searches past parameter name
	}
	return Param( string::INVALID );	// invalid
}

void
HeaderWithParams::updateParameter( const Param &p, const string& newValue )
{
	assert( msg && msg->rx );

	this->updateParamInternal( p );
	char* m = (char*) msg->rx->alloc( sizeof(Param) );
	added = new ( m ) Param( p.getName(), newValue, p.isQuoted(), added );
	this->setFlag( ADDED );
}

// virtual
void 
HeaderWithParams::updateParamInternal( const Param &existing )
{
	// This may fail for multi-value headers that are being treated as single
	assert( !checkFlag(MAY_BE_MULTI) );
	assert( msg->rx );
	assert( existing.isValid() );

//	TraceEx( "updateParamInternal ser='%.*s' params='%.*s'",
//				serialized.getLength(), serialized.getChars(),
//				params.getLength(), params.getChars() );

	// If there are any serialized parameters after 'existing',
	// copy them (and any preceeding params) into a newly allocated
	// string
	const char* e = existing.getValue().end();
	const char* h = existing.getName().getChars();

	// Find the preceding ';', skip WS(!)
	// Safety: check to not move before start of this hdr?
	while ( *--h!=';' );

	if (params.end() > e) {	// more params after 'existing'?
		// TraceEx( "More params follow: '%.*s'", params.end()-e, e );
		// remove existing, including preceding ';' (find it!)
		unsigned len = params.getLength() - (e-h);

		assert( msg->rx );
		char *mem = (char*) msg->rx->alloc( len );
		size_t prefixlen = h - params.getChars();
		::memcpy( mem, params.getChars(), prefixlen );
		::memcpy( &mem[prefixlen], e, len - prefixlen );
		
		// remove *all* params from serialized string, if not already done
		if ( msg->rx->inMsgBuf( params.getChars() ) ) {
			serialized.setLength2( params.getChars() );
		}
		this->params = string( mem, len );
	} else {
		// Shorten serialized until parameter p
		if ( msg->rx->inMsgBuf( h ) ) {
			serialized.setLength2( h );	// excl ';'
		}

		// The trick below only works in this case; 
		assert( e == params.end() );
		params.setLength2( h );	// excl ';'
	}
	this->setFlag( NEEDS_PARAMS );

//	TraceEx( "New ser='%.*s' params='%.*s'",
//		serialized.getLength(), serialized.getChars(),
//		params.getLength(), params.getChars() );
}

void
HeaderWithParams::addParameter( Param& p, bool replaceIfExisting ) 
	throw (ParseException)
{
	// don't allow adding multiple anymore?
	// assert( p.getNext() == 0 );

	// Probably a mistake: "transport" parameter belongs to URI, just like "lr"
	assert( !p.getName().equalsIgnoreCase("transport") );
	assert( !p.getName().equalsIgnoreCase("lr") );

	Param existing = this->getRxParameter( p.getName() );
	if ( existing.isValid() ) {
		if (replaceIfExisting) {
			this->updateParamInternal( existing );
			p.setNext( added );
			added = &p;
			this->setFlag( ADDED );
			goto fix_multihdr;
		}
		return;
	} else {

		// need to search if it's there, if so replace
		for (Param *prev=0, *a = added; a; prev=a, a=a->getNext()) {
			if (a->nameMatches(p)) {
				if (replaceIfExisting) {
					if (prev) {
						prev->setNext( &p );
					} else {
						added = &p;
					}
					p.setNext( a->getNext() );
				}
				return;
			}
		}
	}

	if (added) {
		// allow p to be a linked list
		Param *tail = &p;
		for ( Param *tn = tail; (tn = tn->getNext()); tail = tn );
		tail->setNext( added );
	}
	added = &p;
	this->setFlag(ADDED);	// causes Header::serialize to call writeAdditional

	// Added for multi-value headers, jump here from above too
fix_multihdr:
	if (!this->isSingleton()) {
		HeaderWithParams* nextHdr = (HeaderWithParams*) getNextSame();
		if ( nextHdr && nextHdr->checkFlag(STARTS_WITH_COMMA) ) {
			// Shorten serialized to next ',', iff it includes the next header
			const char* e = nextHdr->serialized.getChars();
			if ( this->serialized.end() > e ) {
				while ( Scan::isLWS[(u8)e[-1]] ) --e;
				this->serialized.setLength2( e );
			}
			// Clear flag which prevents next header from being serialized
			nextHdr->clearFlag( Header::DONT_SERIALIZE );
		}
	}
}

Param
HeaderWithParams::removeParameter( const string& name ) 
	throw (ParseException,InsufficientMemoryException)
{
	Param existing = this->getRxParameter( name );
	if ( existing.isValid() ) {
		this->updateParamInternal( existing );
		// flags = (FLAGS) (flags | REMOVED);
	} else {

		// need to search if it's there, if so replace
		for (Param *prev=0, *a = added; a; prev=a, a=a->getNext()) {
			if (a->nameMatches(name.getChars())) {
				if (prev) {
					prev->setNext( a->getNext() );
				} else {
					added = a->getNext();
					if ( added == 0) flags = (FLAGS) (flags & ~ADDED);
				}
				// flags = (FLAGS) (flags | REMOVED);
				return *a;
			}
		}
	}
	return existing;	// can be invalid
}

Param* 
Param::find( const string& name ) const
{
	const Param *p = this;
	do {
		if (p->name.equalsIgnoreCase(name)) {
			return const_cast<Param*>(p);
		}
	} while ( (p = p->getNext()) );
	return 0;
}

Param*
Param::remove( const string& name, Param* &found )
{
	Param *p = this, *prev = 0;
	do {
		if (p->name.equalsIgnoreCase(name)) {
			found = p;
			if (prev) {
				prev->setNext( p->getNext() );
				return this;	// same head
			} else {
				return p->getNext();
			}
		}
		prev = p;
	} while ( (p = p->getNext()) );
	found = 0;
	return this;
}


unsigned 
Param::serializeHeader( char to[], size_t limit ) const 
	throw (NeedMoreBufferException) 
{	
	const Param *p = this;
	int n = 0;
	do {
		if ((limit-n)<=0) throw NeedMoreBufferException();
		to[n++]=';';

		assert( p->name.getLength() > 0 );

		// Header parameter name/value is *not* encoded
		// generic-param  =  token [ EQUAL gen-value ]
		// gen-value      =  token / host / quoted-string
		n += p->name.getAsCStr( &to[n], limit-n );
		if (p->value.isValid()) {
			if (((int)limit-n)<=(1+p->value.getLength()+2) ) throw NeedMoreBufferException();
			to[n++] = '=';
			if (p->isQuoted()) {
				to[n++] = '"';
				n += p->value.getAsCStr( &to[n], limit-n );	// may return -1, checked above
				to[n++] = '"';
			} else {
				n += p->value.getAsCStr( &to[n], limit-n );
			}
		}
	} while ( (p = p->getNext()) );
	return n;
}

unsigned 
HeaderWithParams::writeParams( char to[], unsigned limit ) const
{
	// start with incoming params
	int n = params.getAsCStr( to, limit );

	// characters in header parameter names are restricted to "token"
	// see generic-param rule
	// characters in header parameter values are restricted 
	// to "token" or host (latter is token + {'[',']'} (for IPv6))
	if (added) n += added->serializeHeader( &to[n], limit-n );
	return n;
}

// virtual 
unsigned 
HeaderWithParams::writeAdditional( char to[], int limit ) const
	throw (NeedMoreBufferException,ParseException)
{
	int n = 0;
	if (flags & NEEDS_PARAMS) {
		n = params.getAsCStr( to, limit );
	}
	if (added) {
		n += added->serializeHeader( &to[n], limit-n );
	}
	return n;
}

const char*
HeaderWithParams::checkParamStart( const char* p ) throw (ParseException) 
{
	// filter whitespace, don't go beyond end of this header
	const char* e = serialized.end();
	while ( p<e && Scan::isLWS[(u8)*p] ) ++p;

	char c = *p;
	if (c==';') {
		// Need to filter LWS at end of this header
		while ( Scan::isLWS[(u8)e[-1]] ) --e;
		this->params.set2( p, e );	// can be too long in case of multi-hdr
	} else if (p<e && c!=',') {
		// could report hname here, and the offending char
		TraceEx( "HeaderWithParams::checkParamStart: illegal char=%c", c );
		throw ParseException( "Illegal character(s) in header" );
	}
	return p;
}

}	// namespace

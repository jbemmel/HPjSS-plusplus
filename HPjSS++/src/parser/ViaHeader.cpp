#include "StdAfx.h"
#include "RFC3261_Headers.h"
#include "Scan.h"
#include "../transport/RxContext.h"	// alloc

namespace SIP {
namespace RFC3261 {

using impl::Scan;

ViaHeader::ViaHeader( const string& sentBy, int p, Transport::TRANSPORT t, Param& branch )
: HeaderWithParams(H_VIA,PARSED, branch.getValue().isValid() ? &branch : 0 )
, host(sentBy), port(p), nextValue(0), transport(t)
{
	// branch may be invalid
	assert( t!=Transport::UNKNOWN );
}

ViaHeader::ViaHeader( ViaHeader &first, const char* comma )
: HeaderWithParams( first, comma )
, port(-2), nextValue(0), transport(Transport::UNKNOWN)
{
	TraceEx( "Multi-line Via header instantiated: %.20s", comma );
}

Header*
ViaHeader::getNextSame( bool parseIfNotFound ) throw(ParseException)
{
	parseValue();
	if ( nextValue ) {
		RxContext &rc = *msg->rx;
		void *m = rc.alloc( sizeof(ViaHeader) );
		const char* n = nextValue;
		this->nextValue = 0;
		// inserted as this->next
		return new ( m ) ViaHeader( *this, n );
	} else return Header::getNextSame( parseIfNotFound );
}

// virtual
void
ViaHeader::updateParamInternal( const Param &exist )
{
	// Call to HwP truncates serialized, need to awaken next multi-header
	// if any
	assert( this->flags & PARSED );
	if ( nextValue ) {
		ViaHeader *n = (ViaHeader*) this->getNextSame(true);
		assert( n );
		if ( n->checkFlag(STARTS_WITH_COMMA) ) {
			n->clearFlag( DONT_SERIALIZE );
		}
	}
	HeaderWithParams::updateParamInternal( exist );
}

const string
ViaHeader::getProtocol() const throw (ParseException)
{
	if (serialized.isValid()) {
		// dont bother to parse, assume 7 chars long "SIP/2.0"
		return serialized.substring(0,7);
	} else return SIPMessage::SIP2_0;	// we only generate this
}


// virtual
const char*
ViaHeader::doParseValue() throw (ParseException)
{
	const char *i = skipWS(valuestart);	// needed for value after ','
	const char *transportStart;

	// Shortcut common case: "SIP/2.0/xxP "
	if ( i[10]=='P' ) {

		// protocol.set1( i, 7 );	assume this
		transportStart = i+8;
		i += 11;
	} else {
		while ( Scan::isTokenchar[ (u8) *++i ] );	// skips first character, assuming at least 1 tokenchar
		while (Scan::isLWS[ (u8) *i] ) ++i;
		if ( *i!='/' ) throw ParseException( "Invalid VIA syntax (protocol)" );

		while (Scan::isLWS[ (u8) *++i]);
		while (Scan::isNumchar[ (u8) *++i]);	// assumes at least 1
		if ( *i=='.' ) {
			while (Scan::isNumchar[ (u8) *++i]);
			// protocol.set2( valuestart, i );
			while (Scan::isLWS[ (u8) *i ]) ++i;
			if (*i!='/') throw ParseException( 
				"Invalid VIA syntax (missing transport)" );
		} else throw ParseException( "Invalid VIA syntax (version)" );

		while (Scan::isLWS[ (u8) *++i]); // skip over '/' first
		transportStart = i;
		while (Scan::isTokenchar[ (u8) *i]) ++i;
	}

	// XX Officially, should be able to represent unknown transports...
	this->transport = Transport::fromString( 
		string( transportStart, i - transportStart ) );

	// Skip white space, one or more
	while (Scan::isLWS[ (u8) *++i ]);

	const char* hostStart = i;

	// Check for IPv6 address too
	if ( *i=='[' ) {
		i = Scan::parseIPv6( i );
	} else {
		// continue scanning the host part. (allowed: alphanum / '.' / '-')
		while ( Scan::isHostchar[ (u8) *i ]) ++i;

		if (hostStart==i) {
			throw ParseException( "Invalid Via hostname" );
		}
	}
	host.set2( hostStart, i );
	while (Scan::isLWS[ (u8) *i ]) ++i;
	if ( *i==':') {
		// Scan the optional port part.		
		while (Scan::isLWS[ (u8) *++i ]);	// skip ':' first
		char d;
		int pt = 0;
		while ( Scan::isNumchar[ (u8) (d = *i) ] ) {
			pt = pt * 10 + (d-'0');
			++i;
		}
		if RARELY(pt<0 || pt>65535) {
			throw ParseException( "Via port out of range" );
		}
		this->port = pt;
		while (Scan::isLWS[ (u8) *i ]) ++i;
	} else {
		this->port = -1;	// not present (XX URI returns 0 when not present, make same?)
	}
	if (i<serialized.end()) {
		// dont call this one
		// checkParamStart(i);
		if ( *i==';' ) {
			nextValue = Scan::findComma( i+1, serialized.end() );
		} else if ( *i==',' ) {
			nextValue = i;
		}
		this->params.set2( i, nextValue ? nextValue : serialized.end() );
	}

	// RFC2543 allowed Via headers to contain a comment ('(' ... ')') after any parameters, 
	// that is ignored here

	return i;
}

// virtual 
unsigned 
ViaHeader::writeModified( char to[], int limit ) const 
	throw (NeedMoreBufferException)
{	
	int n = this->getProtocol().getAsCStr( to, limit );	// adds '0', overwritten
	to[n++] = '/';
	n += Transport::toString( transport ).getAsCStr( &to[n], limit-n );
	to[n++] = ' ';
	n += this->host.getAsCStr( &to[n], limit-n );
	if (port>0) {
		if ((limit-n)<=6) throw NeedMoreBufferException();
		to[n++] = ':';
		n += Scan::utoa( port, &to[n] );
		// TraceEx( "Last 10 characters added to Via: %s", &to[n-10] );
	}
	return n + HeaderWithParams::writeParams( &to[n], limit-n );
}

}}	// namespace

#include "StdAfx.h"
#include "ResponseLine.h"
#include "../transport/RxContext.h"
#include "../transport/TxContext.h"	// UDPTXLIMIT
#include "SIPMessage.h"
#include "Scan.h"

namespace SIP {

extern const char* const reasonPhrases[];

// e.g. "SIP/2.0 200 OK"
ResponseLine::ResponseLine( RxContext &m, const char* eol )
: Header( M_RESPONSE, eol, m ), sizeEstimate( m.used )
{
	// Detect too long response lines
	if (serialized.getLength() > UDPTXLIMIT) {
		throw BadResponse( "Response line > 1300 bytes" );
	}

	const char *p = m.parsedUntil;	// points after '/' in SIP/2.0
	while ( *p>='0'&&*p<='9' ) ++p;
	if ( *p++ != '.' ) throw BadResponse( "Missing '.' in SIP version" );
	while ( *p>='0'&&*p<='9' ) ++p;
	if ( *p++ != ' ' ) throw BadResponse( "Missing ' ' after SIP version" );
	this->valuestart = p;			// initialize, just in case
	this->sipVersion.set2( m.startOfMessage(), p-1 );

	// parse code (not checking if they are digits)
	this->code = (ResponseCode) ((p[0] - '0') * 100
			   + (p[1] - '0') * 10
			   + (p[2] - '0'));

	if ( (code < 100) || (code > 699) ) {
		throw BadResponse( "Status code out of range 100-699" );
	}

	this->reasonPhrase.set2( &p[4], serialized.end() );

	// update(!) parsed until, assumes CRLF (2 chars)
	m.parsedUntil = reasonPhrase.end() + 2;
}

ResponseLine::ResponseLine( ResponseCode c, unsigned size )
: Header( M_RESPONSE ), sipVersion( SIPMessage::SIP2_0 ), code(c), sizeEstimate(size)
{
	// TODO: Could add <code><space> to these strings...

	if (c>=100 && c<=699) {
		const char* reason = reasonPhrases[c-100];
		if (!reason) {
			reason = "TODO";
			assert(0);
		}
		this->reasonPhrase = string( reason );
	} else {
		this->reasonPhrase = string( "Invalid reason code" );
	}
}

// virtual 
unsigned 
ResponseLine::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	assert( limit >= 20 );	// Should be well over

	// SIP/2.0 already written
	impl::Scan::utoa( code, to );
	unsigned n = 3;
	to[n++] = ' ';
	return n + reasonPhrase.getAsCStr( &to[n], limit );
}

}	// namespace

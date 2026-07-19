#include "StdAfx.h"

#include "SIPParser.h"	// ParseException
#include "RFC4474_Headers.h"
#include "Address.h"

namespace SIP {
namespace RFC4474 {

using impl::Scan;

// virtual 
const char*
IdentityHeader::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	if ( *p == '"' ) {
		// ABNF says "32LHEX", but that's wrong - it's base64 encoded data
		p = Scan::findEndQuote( p+1, serialized.end() );
	} else throw ParseException( "Missing start quote" );

	this->value.set2( valuestart+1, p );
	// checkParamStart(p); no params!
	return p;
}

// virtual 
unsigned 
IdentityHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	if (limit>=34) {
		unsigned n=0;
		to[n++] = '"';
		n += value.getAsCStr( &to[n], limit-n );
		to[n++] = '"';
		return n;
	}
	throw NeedMoreBufferException();	// could indicate how much
}

}}	// namespace

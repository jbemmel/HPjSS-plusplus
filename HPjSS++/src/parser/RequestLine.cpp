#include "StdAfx.h"
#include "RequestLine.h"
#include "../transport/RxContext.h"
#include "../transport/TxContext.h"	// UDPTXLIMIT
#include "SIPMessage.h"
#include "SIPParser.h"

namespace SIP { 

RequestLine::RequestLine( RxContext &m, TOKEN t, const char* eol ) throw (BadRequest)
: Header(t,eol,m)
, method( m.startOfMessage(), m.parsedUntil-1 )
, uri( string(m.parsedUntil, serialized.end() - 8) )
, sipVersion( serialized.end() - 7, 7 ) // XX hardcoded assumes SIP/2.0
{
	// Detect too long URIs (or method names)
	if (serialized.getLength() <= UDPTXLIMIT) {
		this->valuestart = m.parsedUntil;

		// !! Update parsedUntil
		m.parsedUntil = eol + 1;

		// support unknown methods
		if ( t == M_UNKNOWN_METHOD ) {
			this->serialized = this->method;
			this->flags = (FLAGS) (flags | ADDED);	// trigger call to writeAdditional
		}
	} else {
		LOG( E_LEVEL_WARNING, E_MESSAGE, "Abnormal long requestline" );
		throw BadRequest( REQUEST_URI_TOO_LONG, "Request URI > 1300 bytes" );
	}
}

RequestLine::RequestLine( TOKEN t, const URI& u )
: Header(t), method( impl::SIPParser::getMethodString(t) )
, uri(u), sipVersion( SIPMessage::SIP2_0 )
{
	this->uri.removeHeaders();
}

RequestLine::RequestLine( const RequestLine& rx )
: Header( rx ), method( rx.method )
, uri(rx.uri), sipVersion(rx.sipVersion)
{
	// share the list of headers!
	this->next = rx.next;
}

void 
RequestLine::setMethod( const string& m )
{
	this->method = m;
	this->serialized = m;	// extra space is written below
	this->flags = (FLAGS) (this->flags | ADDED);

	const char* met = m.getChars();
	this->htype = impl::SIPParser::parseMethodNoWS( &met );
}

// virtual, needed to support unknown methods
unsigned 
RequestLine::writeAdditional( char to[], int limit ) const
	throw (NeedMoreBufferException,ParseException)
{
	return this->writeModified( to, limit );
}

// virtual 
unsigned 
RequestLine::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	// Method already written, space usually except for non-supported methods
	// unsigned n = method.getAsCStr( to, limit );
	unsigned n=0;
	if (this->flags & ADDED) to[n++] = ' ';
	n += uri.serialize( &to[n], limit );
	to[n++] = ' ';
	return n + sipVersion.getAsCStr( &to[n], limit-n );
}

}	// namespace

/*
 * Inline routines
 */
#ifndef RFC3261_HEADERS_IMPL_H
#define RFC3261_HEADERS_IMPL_H

#include "RFC3261_Headers.h"

#include "SIPRequest.h"
#include "../transport/RxContext.h"

namespace SIP {	
namespace RFC3261 {

inline CallIDHeader::CallIDHeader( RxContext &m, const char* hname ) 
	throw (BadRequest,ParseException)
	: TokenHeader( H_CALL_ID, m, hname ) 
{
	if ( m.msg->callID == 0 ) {
		m.msg->callID = this;
	} else {
		throw BadRequest( BAD_REQUEST, "Multiple Call-ID headers" );
	}
	
}

inline ContentLengthHeader::ContentLengthHeader( RxContext &m, const char* hname ) 
	throw (BadRequest,ParseException)
	: NumberHeader( H_CONTENT_LENGTH, m, hname ) 
{
	if ( m.msg->contentLength == 0 ) {
		m.msg->contentLength = this;	
	} else {
		throw BadRequest( BAD_REQUEST, "Multiple Content-Length headers" );
	}	
}


inline CSeqHeader::CSeqHeader( RxContext &m, const char* hname ) 
	throw (BadRequest,ParseException)
	: Header( H_CSEQ, m, hname ) 
{
	if ( m.msg->cseq == 0 ) {
		m.msg->cseq = this;
	} else {
		throw BadRequest( BAD_REQUEST, "Multiple CSeq headers" );
	}	
}

inline FromHeader::FromHeader( RxContext &m, const char* hname ) 
	throw (BadRequest, ParseException)
	: NameAddressHeader( H_FROM, m, hname ) 
{
	if ( m.msg->from == 0 ) {
		m.msg->from = this; 
	} else { 
		throw BadRequest( BAD_REQUEST, "Multiple From headers" );
	}	
}

inline MaxForwardsHeader::MaxForwardsHeader( RxContext &m, const char* hname ) 
	throw (BadRequest,BadResponse,ParseException)
	: NumberHeader( H_MAX_FORWARDS, m, hname ) 
{
	// check it's a request
	if ( m.msg->isRequest() ) {
		SIPRequest *req = (SIPRequest*) m.msg;
		if ( req->maxfwd == 0 ) {
			req->maxfwd = this;
		} else {
			throw BadRequest( BAD_REQUEST, "Multiple Max-Forwards headers in request" );
		}		
	} else {
		// Ignore it
		LOG( E_LEVEL_WARNING, E_MESSAGE, "Ignoring invalid header in response: Max-Forwards" );
		// throw BadResponse( "Max-Forwards header not allowed in response" );
	}
}

inline RouteHeader::RouteHeader( RxContext &m, const char* hname ) 
	throw (BadResponse,ParseException)
	: MultiNameAddressHeader( H_ROUTE, m, hname )
{
	if ( m.msg->isRequest() ) {
		SIPRequest *req = (SIPRequest*) m.msg;
		if (!req->firstRoute) {
			req->firstRoute = this;
		}
	} else {
		// better to ignore it then!
		// throw BadResponse( "Route not allowed in response" );
		LOG( E_LEVEL_WARNING, E_MESSAGE, "Ignoring invalid header in response: Route" );
	}
}

inline ToHeader::ToHeader( RxContext &m, const char* hname ) 
	throw (BadRequest,ParseException)
	: NameAddressHeader( H_TO, m, hname ) 
{ 
	if ( m.msg->to == 0 ) {
		m.msg->to = this; 
	} else {
		throw BadRequest( BAD_REQUEST, "Multiple To headers" );
	}
	
}


inline ViaHeader::ViaHeader( RxContext &m, const char* hname ) 
	throw (ParseException)
	: HeaderWithParams( H_VIA, m, hname ), port(-2), nextValue(0)
{
	if (!m.msg->firstVia) {
		m.msg->firstVia = this;
	}
}

inline ViaHeader::ViaHeader( ViaHeader &first, const char* comma )
	: HeaderWithParams( first, comma ), port(-2), nextValue(0)
{

}

}}	// namespace

#endif

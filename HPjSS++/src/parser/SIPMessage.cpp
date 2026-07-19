#include "StdAfx.h"
#include "SIPMessage.h"
#include "Header.h"
#include "RFC3261_Headers.h"
#include "SIPRequest.h"

#include "../parser/SIPParser.h"
#include "../parser/HeaderParser.h"
#include "../transport/RxContext.h"
#include "../util/zlib.h"

namespace SIP {

using impl::TxContext;

/// The default SIP version: 2.0
const string SIPMessage::SIP2_0( "SIP/2.0" );

// static
SIPMessage::TYPE
SIPMessage::convert( TOKEN t )
{
	// common case: INVITE
	// if (t == M_INVITE) return SIPMessage::INVITE;

	switch (t)
	{
	case M_RESPONSE:
		return SIPMessage::RESPONSE;

	case M_ACK:
		return SIPMessage::ACK;

	case M_BYE:
		return SIPMessage::BYE;

	case M_CANCEL:
		return SIPMessage::CANCEL;

	case M_INFO:
		return SIPMessage::INFO;

	case M_INVITE:
		return SIPMessage::INVITE;

	case M_MESSAGE:
		return SIPMessage::MESSAGE;

	case M_NOTIFY:
		return SIPMessage::NOTIFY;

	case M_OPTIONS:
		return SIPMessage::OPTIONS;

	case M_PRACK:
		return SIPMessage::PRACK;

	case M_PUBLISH:
		return SIPMessage::PUBLISH;

	case M_REFER:
		return SIPMessage::REFER;

	case M_REGISTER:
		return SIPMessage::REGISTER;

	case M_SUBSCRIBE:
		return SIPMessage::SUBSCRIBE;

	case M_UPDATE:
		return SIPMessage::UPDATE;

	case M_UNKNOWN_METHOD:
		return SIPMessage::UNKNOWN_METHOD;

	default:
		TraceEx( "Unknown token in convert(): %d", t );
		assert(0);
		return SIPMessage::UNKNOWN_METHOD;
	}
}

// For locally generated messages
SIPMessage::SIPMessage( Header &firstLineH )
: rx(0), firstLine( &firstLineH ), tail_hdrs( &firstLineH )
, body( "",(size_t)0 )	// !! Important! Body should not be an invalid string
{
	memset( &this->to, 0, 6 * sizeof(Header*) );
}

// For incoming messages (to be parsed)
SIPMessage::SIPMessage( RxContext& ctxt, Header &firstLineH )
: rx(&ctxt), firstLine( &firstLineH ), tail_hdrs( &firstLineH )
{
	memset( &this->to, 0, 6 * sizeof(Header*) );
}


Header*
SIPMessage::getFirstHeader( TOKEN t ) const throw (ParseException)
{
	switch (t)
	{
	case H_CALL_ID:
		if (callID) return callID;
		break;

	case H_CONTENT_LENGTH:
		if (contentLength) return contentLength;
		break;

	case H_CSEQ:
		if (cseq) return cseq;
		break;

	case H_FROM:
		if (from) return from;
		break;

	case H_MAX_FORWARDS:
		if (((SIPRequest*)this)->maxfwd) {
			return ((SIPRequest*)this)->maxfwd;
		}
		break;

	case H_TO:
		if (to) return to;
		break;

	case H_VIA:
		if (firstVia) return firstVia;
		break;

	case END_OF_HEADERS:	// used to trigger a full parse
		break;

	default:
		for (Header* h = firstLine; h!=0; h = h->getNext() ) {
			if (h->getType()==t) return h;
		}
	}

	// Then trigger parse if we have a rx context
#if !defined(USE_SSE2) && !defined(USE_SSE4)
	if (rx) {
		// For multi-headers this returns the first one
		return rx->parseUntil( t );
	}
#endif
	return 0;
}

Header* 
SIPMessage::getFirstHeader( const string& headername ) const 
	throw (ParseException)
{
	// Parser routines need ':' following headername
	char* hname = (char*) ::alloca( headername.getLength() + 2 );
	unsigned l = headername.getAsCStr( hname, headername.getLength()+2 );
	hname[l] = ':';
	hname[l+1] = 0;
	TOKEN t = GETHTYPE( (const char**) &hname );
	if (t == T_UNKNOWN) {
		for (Header* h = firstLine; h!=0; h = h->getNext() ) {
			if (h->hasName(headername)) return h;
		}

		// Then trigger parse if we have a rx context
#if !defined(USE_SSE2) && !defined(USE_SSE4)
		if (rx) {
			// For multi-headers this returns the first one
			return rx->parseUntil( headername );
		}
#endif
		return 0;
	} else {
		TraceEx( "Efficiency warning: better use getFirstHeader( %d ) directly", t );
		return this->getFirstHeader( t );
	}
}

void
SIPMessage::prependHeader( Header &h, bool autoRemove )
{
	assert( h.msg == 0 );
	assert( /*h.prev == 0 &&*/ h.next == 0 );

	if ( Header *first = firstLine->next ) {
		h.next = first;
		// first->prev = &h;
	}
	// h.prev = firstLine;
	if (autoRemove) h.msg = this;
	firstLine->next = &h;
	if (tail_hdrs==firstLine) tail_hdrs = &h;

	switch (h.getType())
	{
	case H_CONTENT_LENGTH:
		assert( contentLength == 0 );
		contentLength = (RFC3261::ContentLengthHeader*) &h;
		break;

	case H_ROUTE:
		if LIKELY( this->isRequest() ) {
			((SIPRequest*) this)->firstRoute = (RFC3261::RouteHeader*) &h;
		} else {
			assert(0);
		}
		break;

	case H_VIA:
		firstVia = (RFC3261::ViaHeader*) &h;
		break;

	default:
		;	// nothing special
	}
}

void
SIPMessage::appendHeader( Header &h, bool autoRemove )	// also allows a list of headers
{
	assert( h.msg == 0 );
	// assert( /*h.prev == 0 &&*/ h.next == 0 );

	switch (h.getType())
	{
	case H_CONTENT_LENGTH:	// or disallow?
		this->contentLength = (RFC3261::ContentLengthHeader*) &h;
		break;

	case H_VIA:
	// case H_ROUTE:	// is allowed
	case H_FROM:
	case H_TO:
	case H_CALL_ID:
	case H_CSEQ:
	case H_MAX_FORWARDS:
		throw ProtocolException( SERVER_INTERNAL_ERROR, 
			"appendHeader not allowed for this type of header" );

	case H_ROUTE:
		if LIKELY( this->isRequest() ) {
			if ( ((SIPRequest*)this)->firstRoute==0 ) {
				((SIPRequest*)this)->firstRoute = (RFC3261::RouteHeader*) &h;
			}
		} else {
			throw ProtocolException( INVALID, "Route header not allowed in response" );
		}
		break;

	default:
		; // nothing
	}

	// h.prev = tail_hdrs;
	if (autoRemove) {
		h.msg = this;
	}
	tail_hdrs->next = &h;
	tail_hdrs = &h;
	while ( tail_hdrs->next ) {
		tail_hdrs = tail_hdrs->next;	// in case of list
	}
}

/* virtual
bool
SIPMessage::serialize( TxContext& to, const Header *startFrom ) const 
	throw (IOException,NeedMoreBufferException)
{
#ifdef USE_ZLIB
	// New feature: auto-zip. TODO: only iff other side supports it
	int len;
	if (!rx && (len=body.getLength()) >= 50 && !startFrom) {	// minimum size

		// Mark content-length, overwrite later
		contentLength->setValue(99999);	// enough space
	}
#endif

	unsigned nbytes = 0;
	const Header* h = startFrom ? startFrom : firstLine;
	try {
		for (; h; h = h->getNext()) {
			unsigned n = h->serialize( &to.msgbytes[ nbytes ], TXBUFSIZE - nbytes );
			if (n!=0) {
				nbytes += n;
			} else {
				// TODO: else h was modified
				TraceEx( "TODO: h was modified!" );
			}
		}
	} catch (NeedMoreBufferException &nmb) {
		to.msgsize = nbytes;
		nmb.setFailedHeader( h );
		throw nmb;
	}

	// append unparsed parts, if any
	util::string rest;
	if (this->rx) {
		rest = rx->getUnparsedPart();
	} else {
#ifdef USE_ZLIB
		// New feature: auto-zip of body (if big enough)
		// TODO: only iff other party supports it!
		if (len >= 50) {
			// Add Content-Encoding header
			::memcpy( &to.msgbytes[nbytes], "\r\ne:gzip", TXBUFSIZE - nbytes );
			nbytes += 8;
		}
#endif

		// TODO: if it fails here, how to continue?
		if ( (TXBUFSIZE - nbytes) < 4 ) {
			assert(0);
			throw NeedMoreBufferException();
		}

		// write end-of-headers
		::memcpy( &to.msgbytes[nbytes], "\r\n\r\n", 4 );
		nbytes += 4;

#ifdef USE_ZLIB
		if (len >= 50) {
			// 1
			// len = util::compressNative( body, &to.msgbytes[nbytes], TXBUFSIZE - nbytes );

			// 2
			// util::LZWContext lzw( body );
			// len = lzw.compress( &to.msgbytes[nbytes], TXBUFSIZE - nbytes );

			// 3: no gain at all
			//BYTE *dest = (BYTE*) &to.msgbytes[nbytes];
			//len = TXBUFSIZE - nbytes;
			//BOOL b = util::CompressHuffman( (BYTE*) body.getChars(), body.getLength(),
			//	dest, len );

			// 4: ZLib: 695 -> 333
			z_stream zipstream;
			::ZeroMemory( &zipstream, sizeof(zipstream) );
			zipstream.next_in = (Bytef*) body.getChars();
			zipstream.avail_in = len;
			zipstream.next_out = (Bytef*) &to.msgbytes[nbytes];
			zipstream.avail_out = TXBUFSIZE - nbytes;

			// Use deflateInit2 to get gzip output instead of zlib, for Java
			int err = deflateInit2( &zipstream, Z_BEST_COMPRESSION,
				Z_DEFLATED, 15+16, 8, Z_DEFAULT_STRATEGY );
			err = deflate( &zipstream, Z_FINISH );
			err = deflateEnd( &zipstream );
			len = zipstream.total_out;

			// see http://www.jcraft.com/jzlib/ and RFC1950 / RFC1951
			// Now using "gzip" per RFC1950

			// patch Content-Length
			char *cl = ::strstr( to.msgbytes, "\r\nl:99999" );
			assert(cl);
			_snprintf( cl+4, 5, "%05d", len );	// dont zero-terminate
			nbytes += len;

			TraceEx( "GZIP: compressed %d bytes to %d (and added ~10 bytes overhead in headers)",
				body.getLength(), len );

		} else {
			rest = body;
		}
#else
		rest = body;
#endif
	}
	to.msgsize = nbytes;

	// See if we need to switch to TCP
	int limit = TXBUFSIZE - nbytes;
	if (rest.getLength() <= limit) {
		to.msgsize += rest.getAsCStr( &to.msgbytes[nbytes], limit );
		return true;	// fits
	} else {
		assert( getToken() != M_RESPONSE );		// should not switch for responses!
		to.excess = rest.getIndependentCopy();
		return false;	// oversize
	}
}
*/

// TODO return Header*, for multi-headers of which first value is removed
void
SIPMessage::removeHeader( Header& h ) throw (ParseException)
{
	// assert( h.msg == this ); not necessarily, e.g. copy in proxy
	// assert( h.prev );

	// watch for special header types
	switch (h.getType())
	{
	case H_CALL_ID:
		this->callID = 0;
		break;

	case H_CONTENT_LENGTH:
		this->contentLength = 0;
		break;

	case H_CSEQ:
		this->cseq = 0;
		break;

	case H_FROM:
		this->from = 0;
		break;

	case H_MAX_FORWARDS:
		if LIKELY( this->isRequest() ) {
			((SIPRequest*)this)->maxfwd = 0;
		} else {
			LOG( E_LEVEL_WARNING, E_MESSAGE, "Ignoring invalid header in response: Max-Forwards" );
		}
		break;

	case H_TO:
		this->to = 0;
		break;

	case H_VIA:
		if (this->firstVia == &h) {
			// If h is followed by ',', this might return &h
			this->firstVia = (RFC3261::ViaHeader*) h.getNextSame( false );
		}
		break;

	case H_ROUTE: // XXX Fix multi-header ',' processing
		if LIKELY( this->isRequest() ) {
			if ( ((SIPRequest*)this)->firstRoute == &h) {
				((SIPRequest*)this)->firstRoute = (RFC3261::RouteHeader*) h.getNextSame( false );
			}
		} else {
			LOG( E_LEVEL_WARNING, E_MESSAGE, "Ignoring invalid header in response: Route" );
		}
		break;

	default:
		; // nothing special
	}

	// h.prev can be this->firstLine, this call iterates(!)
	Header *prev = h.getPrev();
	if (prev) {	// can be 0 iff h.msg == 0, which may happen for locally added headers
		prev->next = h.next;
		if (this->tail_hdrs == &h) {	// implies h.next = 0
			this->tail_hdrs = prev;
		} else {
			// h.next->prev = h.prev;
			// multi-header ',' processing
			if (h.next->flags & Header::STARTS_WITH_COMMA) {
				// TraceEx( "Removing first value of multi-value header..." );
				h.next->setFirstMulti();
			}
			h.next = 0;
		}

		// clear pointers (cleanup)
		// h.prev = 0;
		h.msg = 0;	// to avoid duplicate remove
	}
}

Header*
SIPMessage::removeHeaders( TOKEN headerType ) throw (ParseException) 
{
	// TODO: make more efficient (i.e. avoid fullparse)
	Header* result = getFirstHeader( headerType ), *prev=result;
	// XXX Fix multi-header ',' processing
	for (Header *h = result; h; prev = h, h = h->getNextSame( true )) {
		this->removeHeader( *h );
		if ( h->isSingleton()) break;	// optimization: look no further
		prev->setNext( h );				// Note: not setting prev...
	}
	return result;
}

const string&
SIPMessage::getBody() const throw (ParseException) 
{
	if ( rx ) {
		// TODO: Support auto-gunzip here
		body = rx->getBody();
	}
	return body;
}

bool 
SIPMessage::comesFromNetwork() const {
	// for generated responses, rx is set to the RxContext of the received request
	return rx!=0 && (rx->msg == this);
}

int
SIPMessage::getReceivedFrom( char buf[64] ) const
{
	if (rx) {
		return rx->addr.toString( buf );
	} else return -1;
}

unsigned
SIPMessage::getMessageSize() const
{
	return comesFromNetwork() ? rx->used : 0;
}

void
SIPMessage::setBody( RFC3261::ContentLengthHeader &len, const util::string &body )
{
	assert( (int) len.getValue() == body.getLength() );

	this->appendHeader( len );	// for TCP best at front, but done in TCP transport
	this->body = body;			// TODO: Support auto-gzip here? will need a Content-Encoding header
}

bool 
SIPMessage::hasToken( TOKEN headerType, const string& extToken ) const throw (ParseException) 
{
	TokenListHeader *tl = (TokenListHeader*) this->getFirstHeader( headerType );
	while (tl) {
		if (tl->hasToken(extToken)) return true;
		tl = (TokenListHeader*) tl->getNextSame( true );
	}
	return false;	
}

bool
SIPMessage::print( FILE *toFile )
{
	if (comesFromNetwork()) {
#ifdef _WIN32_WCE
		SYSTEMTIME now;
		::GetLocalTime( &now );
		::fprintf( toFile, "\n[%02d:%02d:%02d.%03d] %.*s",
			now.wHour, now.wMinute, now.wSecond, now.wMilliseconds,
			rx->used, rx->msgbytes
		);
#else
		// use clock ticks, could also use RDTSC
		clock_t now = ::clock();
		char ip[64];
		int len = rx->addr.toString( ip );
		fprintf( toFile, "\n[%lu] from %.*s:\n%.*s", now, len, ip, rx->used, rx->msgbytes );
#endif
		return true;
	} 
	return false;
}

int
SIPMessage::printModified( FILE* toFile )
	throw (NeedMoreBufferException,ParseException)
{
	TOKEN prevType = END_OF_HEADERS;
	char buf[ 2000 ];
	unsigned l = 0;
	for ( Header* h = this->firstLine; h; h = h->getNext() ) {
		unsigned len = h->serialize( &buf[l], sizeof(buf)-l, prevType );
		prevType = h->getType();
		l += len;
	}
	l += this->getBody().getAsCStr( &buf[l], sizeof(buf)-l );
	buf[l] = 0;
	return fprintf( toFile, "%s", buf );
}

}

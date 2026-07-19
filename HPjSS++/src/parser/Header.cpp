#include "StdAfx.h"
#include "Header.h"
#include "SIPMessage_inline.h"
#include "SIPParser.h"
#include "Scan.h"

#include "../transport/RxContext.h"
#include "../transport/TxContext.h"	// UDPTXLIMIT

namespace SIP {

using impl::Scan;

// Constructor for multi-value headers like Via, Route, etc.
Header::Header( Header& first, const char* comma )
	: next( first.next ), serialized(comma,first.serialized.end())
	, valuestart( comma+1 ), msg(first.msg)
	, htype(first.htype), flags( (FLAGS) (STARTS_WITH_COMMA|DONT_SERIALIZE) )
{
	// Insert right after 'first'
	first.next = this;
	if ( msg->tail_hdrs == &first ) {
		msg->tail_hdrs = this;
	}

	if ( valuestart>=serialized.end() ) {
		TraceEx( "ERR: comma=%.10s end=%.10s first.len=%u",
				comma, serialized.end(), first.serialized.getLength() );
	}
	assert( valuestart<serialized.end() );
}

const char* 
Header::findEOL( const char msg[] )
{	
	const char* p = msg;
	char c;
	do {
		p = Scan::findEOL( p );
	} while RARELY( (c=*++p)==' ' || c=='\t' );		// continuations, rare
	return p;		// one past '\n'
}

// static, filters LWS including continuations 
const char* 
Header::skipWS( const char p[] )
{
	// TraceEx( "skipWS p=%p", p );
	do {
		char c = *p;
		switch (c)
		{ 
		case ' ':
		case '\t':
			++p;
			break;

		case '\r':
			if (*++p != '\n' ) continue;
			// no break
		case '\n':
			if ((c=p[1]==' ') || (c=='\t')) {
				p += 2;
				break;
			} else return p-1;	// point at '\r'
			
		default:
			return p;
		}
	} while (1);
}

// used for request / response line
Header::Header( TOKEN t, const char* eol, RxContext &c )
: next(0), serialized( (char*) c.startOfMessage(), eol-1 ),
  valuestart(0), msg( c.msg ), htype(t), flags(NONE)
{
	// Dont allow longer than UDP packet size. This would cause an infinite
	// loop in the serialization routines
	//
	// Checked in subclass
}

Header::Header( TOKEN t, RxContext &c, const char* hname ) 
	throw (ParseException)
: next(0), serialized( hname-2, (size_t) 0 ) // include CRLF before serialized
, valuestart(0), msg(c.msg), htype(t), flags(NONE)
{
	msg->addHeaderInternal( *this, false );
}

/// Used for generated header specified with complete value.
/// (everything including name ':' value )
Header::Header( TOKEN t, const string& ser ) throw()		// parsed again!
	: next(0), serialized(ser), valuestart(0), msg(0)
	, htype(t), flags(NONE)
{
	// TraceEx( "Header::Header string=%.*s", ser.getLength(), ser.getChars() );

	// point after colon
	if (ser.getLength() > 0) {
		const char* v;
		if ( ser.charAt(0)==',' ) {
			v = ser.getChars() + 1;
			this->setFirstMulti();
		} else {
			v = ::strchr( ser.getChars(), ':' ) + 1;				
		}
		this->valuestart = skipWS( v ); // set valuestart, skipping any LWS
	} else {
		// assert(0);	// doParseValue needs 'valuestart' to be set!			
		flags = PARSED;
	}
}

void
Header::removeFromMessage()
{
	if (msg) {
		msg->removeHeader( *this );	// clears this->msg
	}
}

Header::~Header()
{
	this->removeFromMessage();	
}

void*
Header::operator new( size_t s, SIPMessage &m ) throw (InsufficientMemoryException)
{
	assert( m.rx );
	return m.rx->alloc( s );
}

//
// Pre: start just after ':'
//
Header*
Header::init( RxContext &msg, const char* eol )
{
	register const char* p = msg.parsedUntil;
	this->valuestart = skipWS( p );	// move after colon, strip any LWS

	// CRLF is not included in serialized -> -1
	if RARELY(this->serialized.setLength2( eol-1 ) > UDPTXLIMIT) {
		throw ParseException( "Header > 1300 bytes" );
	}
	msg.parsedUntil = eol + 1;
	return this;
}

/*
 * Parses headers that may consist of multiple ',' separated headers
 * @param pmsg: points after ':' or ','
 */
bool
Header::initMulti( RxContext &rx, const char* eol ) throw (ParseException)
{
	// TraceEx( "initMulti eol=%.30s", eol );
	register const char* msg = skipWS( rx.parsedUntil );
	this->valuestart = msg;

	// TODO: Avoid looking for ',' altogether, SIP processing typically
	// only needs the first header in the set. Only Record-Route headers
	// need to be copied in reverse order, in some cases

	// minor optimization possible to not look for ',' at all.
	// Only helps when there are more than 2 combined hdrs
#if 1
	if RARELY(this->serialized.setLength2( eol-1 ) > UDPTXLIMIT) {
		throw ParseException( "Header > 1300 bytes" );
	}
	rx.parsedUntil = eol + 1;
	return false;
#else
	// fix start of serialized if not first header
	if ( *rx.parsedUntil == ',' ) {
		this->serialized = serialized.substring(1);
	}

	// look for alignment, start negative, iterate to 0
	intptr_t ni = (((intptr_t)msg)&(sizeof(intptr_t)-1)) - (int) sizeof(intptr_t);
	msg = (char*) (((uintptr_t) msg) | (sizeof(intptr_t)-1)) + 1;		// advance, align
	if RARELY(ni==0) goto align_ok;
	do {
		do {
			register char b = msg[ni++];
	
inspect:	switch ( b )
			{
			case ',':
				if RARELY(this->serialized.setLength2( &msg[ni] - 1 ) > UDPTXLIMIT) {
					throw ParseException( "Header > 1300 bytes" );
				}
				this->flags = (FLAGS) (flags|NEXT_HAS_COMMA);
				rx.parsedUntil = &msg[ni];	// update, point *after* ','
				return true;				// multi-header, more follow

			case '"':	// !! Skip over ',' in quoted strings !!
			{
				// must skip quoted strings, they may contain ','
				const char *endq = Scan::findEndQuote( &msg[ni], rx.endOfMessage() ) + 1;
				// recalculate start
				ni = (((intptr_t)endq)&(sizeof(intptr_t)-1)) - (int) sizeof(intptr_t);
				msg = (char*) (((uintptr_t) endq) | (sizeof(intptr_t)-1)) + 1;	// advance, align
				break;
			}

			case '\r':
				b = msg[ni++];
				if RARELY(b!='\n') goto inspect;
				// no break
			case '\n':
				if ( (b=msg[ni]) != ' ' && b != '\t' ) {
					if RARELY(this->serialized.setLength2( &msg[ni-2] ) > UDPTXLIMIT) {
						throw ParseException( "Header > 1300 bytes" );
					}
					rx.parsedUntil = &msg[ni];	// update
					return 0;
				}
				break;
			}
		} while (ni!=0);

		// alignment OK here
align_ok:
		register intptr_t chk;
		do {
			chk = *((intptr_t*)msg);
			msg += sizeof(intptr_t);
		
			// check for possibility of ',' presence
			// subtract ','+1(0x2D), check for sign bits 
			// finds ('\t', '\n', ' ', '"' ',' and chars > (0x80+0x2D) (rare)
		} while ( ((chk-MASK64(0x2D))&MASK64(0x80)) == 0 );		// no check for end-of-buffer...

		ni = - (int) sizeof(intptr_t);
	} while (true);
#endif
}

/** 
 * Default implementation, subclasses can provide more efficient alternative
 */
Header* 
Header::getNextSame( bool parse ) throw (ParseException)
{
	assert( !isSingleton() );

	for (Header* n = next; n!=0; n=n->next) {
		if (n->htype == htype) {
			if RARELY(htype == T_UNKNOWN) {
				// XX Assumes LWS before ':' is same in both cases
				unsigned hnamelen = this->serialized.indexOf( ':' );
				if (!n->serialized.equalsIgnoreCaseN( this->serialized, hnamelen )) continue;
			}
			return n;
		}
	}
	// Could optimize: only parse iff htype is a header thay may appear more than once
	// (subclasses can do this too, i.e. return null, provided this method is made virtual)
#if !defined(USE_SSE2) && !defined(USE_SSE4)
	if (parse && msg) {
		if ( htype != T_UNKNOWN ) {
			return msg->parseNext( htype );
		} else {
			// skip CRLF at start. There cannot be a ',' here
			const string hname = serialized.substring(2,serialized.indexOf( ':' ));
			return msg->parseNext( hname );	
		}
	}
#endif
	return 0;
}

/**
 * Serializes this header
 *
 * @throw ParseException: when writeAdditional() throws it
 */
unsigned
Header::serialize( char to[], size_t limit, TOKEN prevType ) const 
	throw (NeedMoreBufferException,ParseException)
{
	assert( limit > 0 );

	int n = 0;
	if RARELY(flags & (NEEDS_HNAME|DONT_SERIALIZE)) {
		if ( flags & NEEDS_HNAME ) {
			n = impl::SIPParser::writeHeaderNameChars( htype, to, limit );
		} else {
			return 0;	// used for HiddenRouteHeader and multi-value hdrs
		}
	}

	// Note: Here, could write ',' when prev is same type.
	// Already doing that for Vias and Rec-Routes now (in responses)
	// to[n++] = '{';
	unsigned m = this->serialized.getAsCStr( &to[n], limit-n );
	// to[n++] = '}';
	if LIKELY(m>0) {
		n += m;
		if LIKELY((flags & ADDED)==0) {
			return n;	// common path
		} else {
			return n + this->writeAdditional( &to[n], limit-n );
		}
	} else {	// 0 implies modified (invalidated)
		if ( (prevType==this->getType()) && (prevType!=T_UNKNOWN) ) {
			to[n++] = ',';	// getAsCStr found at least 1 position, else -1
		} else if ((flags & NEEDS_HNAME)==0) {
			// Check is not the same as above!
			n = impl::SIPParser::writeHeaderNameChars( htype, to, limit );
		}
		return n + this->writeModified( &to[n], limit-n );
	}
}

// virtual 
const char*
Header::doParseValue() throw (ParseException,BadRequest)
{
	// what ?
	assert( 0 );
	return 0;
}

// virtual 
unsigned 
Header::writeAdditional( char to[], int limit ) const
	throw (NeedMoreBufferException,ParseException)
{
	assert( false );
	return 0;
}

Header* 
Header::getPrev() const { 

	//
	// Instead of explicit representation, calculate it. This gets called 15 times in
	// a stateful proxy SIPStone 200 OK scenario
	//
	// return prev; 
	if (msg) {
		Header *h = msg->firstLine;
		if ( this == h ) return 0;
		do {
			if (h->next == this) return h;
		} while ( (h = h->next) );

		assert( 0 );	// error: should have prev!
	}
	return 0;
}

} // namespace

#include "StdAfx.h"
#include "RxContext.h"
#include "TxContext.h"
#include "SIPMessage.h"
#include "IOPoint.h"
#include "../parser/SIPParser.h"

#ifdef LINUX
#include <arpa/inet.h>		// inet_addr
#endif

namespace SIP { namespace impl {

RxContext::RxContext( IOPoint &iop, unsigned u, const SocketAddress &to ) throw()
: Context( S_DONE_RX, &iop, to ), parsedUntil( (char*) &msgbuf ), msg(0),
  extraMem(0), cur(mem), used(u), msgbytes( (char*) &msgbuf )
{
	assert( u <= 65536 );

#ifndef NDEBUG
	this->msgbuf = 0;	// to keep valgrind from complaining
#endif

	// put end marker at msgbuf, to avoid buffer overrun	
	// (alignment OK for Win CE), also put a 0!
	*(unsigned *) ( &msgbytes[(u+3)&~3] ) = htonl(0x0D0A0D00);
}

// Used for parsing back a sent request (and not for socket)
RxContext::RxContext( const TxContext &original ) throw()
: Context( S_DONE_RX, original.iopoint ),
  parsedUntil( (char*) original.startOfMessage() ), msg(0),
  extraMem(0), cur(mem), used( original.msgsize ),
  msgbytes( (char*) original.startOfMessage() )
{
	// Instead of memcpy, use a pointer (unless there is excess data!)
	if ( original.excess.isValid() ) {
		this->used += original.excess.getLength();
		// Allow memory access beyond buffer, for SSE2; compensate for align
		this->msgbytes = (char*) this->alloc( this->used + 12 );

		// Could align it e.g. for SSE2!
		// int misaligned = ((int)msgbytes)&15;
		// if ( misaligned ) msgbytes += ( 16 - misaligned );

		::memcpy( this->msgbytes, this->parsedUntil, original.msgsize );
		original.excess.getAsCStr( &this->msgbytes[ original.msgsize ], this->used + 4 - original.msgsize );
		this->parsedUntil = this->msgbytes;
	}

#ifndef NDEBUG
	this->msgbuf = 0;	// to keep valgrind from complaining
#endif

	// put CRLFCRLF end marker at msgbuf, to avoid buffer overrun	
	// (alignment OK for Win CE), also put some 00's!
	msgbytes[used+0] = '\r';
	msgbytes[used+1] = '\n';
	msgbytes[used+2] = '\r';
	msgbytes[used+3] = '\n';

	// note: original.body is not copied
	// @todo if original.excess contains more than body, need to include that too!
}

RxContext::RxContext( const string& urihdrs )  throw()
: Context( S_DONE_RX, 0 ), parsedUntil( urihdrs.getChars() + 2 ), msg(0),
  extraMem(0), cur(mem), used( urihdrs.getLength() ),
  msgbytes( (char*) urihdrs.getChars() )
{
	assert( urihdrs.isValid() );

#ifndef NDEBUG
	this->msgbuf = 0;	// to keep valgrind from complaining
#endif
}

RxContext::~RxContext() throw()
{
	assert( state != S_DELETED );

	if (extraMem) {
		::free( extraMem );
		extraMem = 0;
	}
	state = S_DELETED;
}

Header*
RxContext::parseUntil( TOKEN t ) throw (ParseException)
{
	assert( state == S_DONE_RX || state == S_RX_TRANS || state == S_POOLED );

	// Check if not at start of body (second CR of CRLFCRLF), also stop at 0
	if ( Scan::isTokenchar[ (u8) *parsedUntil ] ) {
		Header *h;
		do {
			h = SIPParser::parseHeader( *this );	// returns 0 when end-of-headers seen
		} while (h && h->getType() != t);
		return h;
	}
	return 0;
}

Header*
RxContext::parseUntil( const string& headername ) throw (ParseException)
{
	assert( state == S_DONE_RX || state == S_RX_TRANS || state == S_POOLED );

	// Check if not at start of body (second CR of CRLFCRLF)
	if ( Scan::isTokenchar[ (u8) *parsedUntil ] ) {
		Header *h;
		do {
			h = SIPParser::parseHeader( *this );	// returns 0 when end-of-headers seen
		} while (h && !h->hasName( headername ) );
		return h;
	}
	return 0;
}

bool 
RxContext::receivedFromIP( const string& ip ) const
{
	assert( ip.isValid() );
	SocketAddress sa( ip );
	return sa.sameIP( this->addr );
}

bool
RxContext::append( RxContext &nextPart, unsigned sizeofthis )
	throw (NeedMoreBufferException)
{
	if (( this->used + nextPart.used ) <= sizeofthis ) {
		::memcpy( (void*) &this->startOfMessage()[ this->used ], 
			nextPart.startOfMessage(), nextPart.used );
		this->used += nextPart.used;
	} else throw NeedMoreBufferException();
	return false;
}

}}	// namespace

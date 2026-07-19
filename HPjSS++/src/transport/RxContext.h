#ifndef MSGCONTEXT_H
#define MSGCONTEXT_H

#include "exceptions.h"
#include "mystring.h"
#include "Context.h"
#include "Header.h"

namespace SIP { namespace impl {

class ListeningPoint;
class TxContext;

/**
 * A RX context is assigned when a message is received, and stays with the
 * message until it has been processed. It contains the memory resources 
 * associated with the message, as well as other data such as the address of 
 * the remote entity from which it was received
 */
class RxContext : public Context
{
	typedef unsigned char byte;

public:	
// Header memory buffer size (headers are easily 100 bytes, 
// twice the size on 64-bit)
#define HBUFSIZE (405*sizeof(void*))

// Excess memory buffer size, allocated dynamically and freed upon reuse
#define HBUFEXTRA (2048*sizeof(void*))

	const char* parsedUntil;	//< Point until where msgbuf has been parsed
	SIPMessage* msg;			//< Internal message structure

	byte *extraMem;				//< Memory allocated when 'mem' is insufficient
	byte *cur;					//< Dynamic memory, starts @mem	
	byte mem[ HBUFSIZE ];

	unsigned used;		//< Amount of valid bytes stored in msgbuf
	char* msgbytes;		//< Points at the msg bytes, usually &msgbuf

private:
	// Start of raw bytes memory, aligned by 32 bytes for SSE2
	uintptr_t msgbuf;

public:

	inline static void* operator new( size_t s, unsigned msgbytes ) throw() {	// XX throw() true?
		// add some space for an end-of-message marker, and to avoid
		// SSE routines reading invalid memory
		// Note that 'msgbuf' already gives us 4 or 8 bytes more than msgbytes
		// void *p = ::_aligned_malloc( s+msgbytes+16-sizeof(uintptr_t), 16 );
		void *p = 0;
		int err = ::posix_memalign( &p, 16, s+msgbytes+16-sizeof(uintptr_t) );
		assert( err==0 );
		assert( ((reinterpret_cast<uintptr_t>(p)) & 15) == 0 );
		return p;
	}

	inline static void operator delete( void* p /*, unsigned */ ) throw() {
		// ::_aligned_free( p );
		::free( p );	// posix_memalign
	}

	inline void correct( unsigned pktsize ) throw() {
		this->used = pktsize;
		/// @todo: could also not do this. Assuming this does not ~move~, since we shrink
		// seems to fail!
		// ::_aligned_realloc( this, sizeof(RxContext)+pktsize+16-sizeof(uintptr_t), 32 );
	}

	inline const char* startOfMessage() const {
		return msgbytes;
	}

	inline const char* endOfMessage() const {
		return startOfMessage() + used;
	}

	inline bool inMsgBuf( const char* p ) const {
		return (p>=startOfMessage()) && (p<endOfMessage());
	}

	inline string asString() const {
		return string( msgbytes, used );
	}

	RxContext( IOPoint &lp, unsigned used, const SocketAddress &to ) throw();
	
	// Used to re-parse transmitted requests, e.g. for ACK to non-2xx
	RxContext( const TxContext &original ) throw();
	
	// Used to parse URI headers
	RxContext( const string& data )  throw();

	~RxContext() throw();

	inline void dump() const {
		for ( unsigned i=0; i<used+4; ++i ) {
			fprintf( stderr, "%02x,", (char) msgbytes[i] );
		}
	}

	// Called when stored as perThreadRxContext
	inline void reuse() {
		if (extraMem) {
			::free( extraMem );
			extraMem = 0;
		}
		cur = mem;
		msg = 0;
	}

	// Called when perThreadRxContext is reused
	inline void reinitialize( unsigned newSize ) {
		assert( newSize <= used );
		used = newSize;
		parsedUntil = msgbytes = (char*) &msgbuf;
		// addrSize = sizeof( addr );		
		state = S_DONE_RX;
	}

	bool append( RxContext &nextPart, unsigned sizeofthis )
		throw (NeedMoreBufferException);

	/**
	 * Dynamically allocates memory from the internal buffer
	 * Not thread-safe
	 */
	inline void* alloc( size_t size ) throw (InsufficientMemoryException) {
		// TraceEx( "alloc(%p): %d", this, size );
		if RARELY(( cur += size ) > (mem+HBUFSIZE)) {
			if (extraMem==0) {
				LOG( E_LEVEL_WARNING, E_MESSAGE | E_PERFORMANCE, 
					"Warning: allocating excess header memory" );
				extraMem = (byte*) ::malloc( HBUFEXTRA );
			}

			// return a pointer into extraMem
			byte *ret = cur - size + (extraMem - mem);

			// Check that it remains within the array
			if ( (ret+size) >= &extraMem[HBUFEXTRA] ) {
				// assert(0);
				LOG( E_LEVEL_ERROR, E_MESSAGE, 
					"Error: insufficient memory block for processing message" );
				throw InsufficientMemoryException();
			}
			return ret;
		}
		return cur - size;
	}

	// Allocates room for a copy of the given string
	inline util::string allocString( const util::string &s ) {
		size_t len = s.getLength() + 1;	// also zero-terminate
		char* buf = (char*) this->alloc( len );		
		return util::string( buf, s.getAsCStr( buf, len ) );
	}


	bool receivedFromIP( const string& ip ) const;

	Header* parseUntil( TOKEN t ) throw (ParseException);
	Header* parseUntil( const string& headername ) throw (ParseException);
	
	inline util::string getUnparsedPart( ) const {
		// include CRLF at start; CRLFCRLF if body is only part left
		return util::string( parsedUntil-2, 2 + used - (parsedUntil-startOfMessage()) );
	}

	inline const util::string getBody() throw (ParseException) {
#if !defined(USE_SSE2) && !defined(USE_SSE4)
		this->parseUntil( END_OF_HEADERS );
#endif
		// parsedUntil points at CRLF before start of body
		return util::string( parsedUntil+2, 
			used - (parsedUntil+2-startOfMessage()) );
	}

	/*
	inline char* allocBody( unsigned contentLength ) {
		char* b = (char*) this->alloc(contentLength);
		this->body.set1( b, contentLength );
		return b;
	}*/

	inline unsigned short getRPort() const {
		return addr.getPort();
	}

};

}}

/*
 * for users of this class, declared outside namespace
 *
 * :( does not work under Win CE compiler
inline void* operator new( size_t s, SIP::impl::RxContext &rx ) {
	return rx.alloc(s);
}

// for users of this class, declared outside namespace
inline void* operator new[]( size_t s, SIP::impl::RxContext &rx ) {
	return rx.alloc(s);
}

// to keep compiler happy
inline void operator delete( void*, SIP::impl::RxContext &rx ) {}
*/

#endif

#include "StdAfx.h"
#include "mystring.h"
#include "Scan.h"

namespace util {

// static instance
const string string::INVALID = string();

using SIP::impl::Scan;

/**
 * Only used for URI encoding
 */
unsigned 
string::getAsEncodedCStr( char buf[], int limit, bool allowed[256] ) const
	throw (NeedMoreBufferException)
{
	if (isValid()) {

		// check if there is at least enough room (more can be needed)
		if ( limit < (this->length+1) ) throw NeedMoreBufferException();

		int d = 0, encoded=0;
		--limit;	// make room for 0 termination		
		for (int s=0; s<length; ++s) {
			unsigned char c = str[s];
			// also allow IPv6 addresses? no, not needed in URI
			if ( allowed[ c ] 
				/* || (c=='[' && s==0) || (c==']' && s==(length-1)) */ ) {
				buf[d++] = c;
			} else {
				buf[d++] = '%';
				// when encoding, re-check limit
				if ( limit < (this->length+2*(++encoded)) ) throw NeedMoreBufferException();
				buf[d++] = Scan::hexDigit[ c>>4  ];
				buf[d++] = Scan::hexDigit[ c&0xF ];
			}
		}
		buf[d] = 0;
		return d;
	} else {
		return 0;
	}
}

unsigned 
string::decode( char buf[], int limit ) const
{
	if (isValid()) {
		int d = 0;
		--limit;	// make room for 0 termination
		for ( int s=0; s<length && d<limit; ++s) {
			char c = str[s];
			
			// Note: not particularly efficient...
			if ( c == '%' ) {
				unsigned c1 = Scan::fromHex( str[++s] );
				unsigned c2 = Scan::fromHex( str[++s] );
				c = (char) ((c1<<4) | c2);
			}
			buf[d++] = c;
		}
		buf[d] = 0;
		return d;
	} else {
		return 0;
	}
}

unsigned 
string::decodeHeaders( char buf[], int limit ) const
{
	if (isValid()) {
		int d = 0;
		--limit; // make room for 0 termination

		// start with CRLF
		buf[d++] = '\r';
		buf[d++] = '\n';
		for ( int s=0; s<length && d<limit; ++s) {
			char c = str[s];
			
			// Note: not particularly efficient...
			switch ( c )
			{
			case '%':
			{
				unsigned h1 = Scan::fromHex( str[++s] );
				unsigned h2 = Scan::fromHex( str[++s] );
				buf[d++] = (char) ((h1 << 4) | h2);
				break;
			}

			case '=':
				buf[d++] = ':';		// for easy parsing
				break;

			case '&':
				buf[d++] = '\r';
				buf[d++] = '\n';	// may get overwritten by '0' below, no harm 
				break;

			default:
				buf[d++] = c;
			}
		}

		// End with end-of-headers
		if ( (d+4)<limit ) {
			buf[d++] = '\r';
			buf[d++] = '\n';
			buf[d++] = '\r';
			buf[d++] = '\n';
		} else assert(0);
		buf[d] = 0;
		return d;
	} else {
		return 0;
	}
}

// inspired by http://www.isthe.com/chongo/src/fnv/hash_32.c
unsigned 
string::hash( unsigned skip ) const {
	if (isValid()) {
		register unsigned char *bp = (unsigned char*) str + skip;
		register unsigned char *be = (unsigned char*) str + length;

		// Measured: hashtable occupancy about the same with FNV and the alternative
		// below, chain length also ( 72-75% free (IST) versus 68% (NIST), max chains 4/5)
#ifdef USE_FNV1
		// magic FNV-1 value, "" strings give this
		unsigned h = 0x811c9dc5;

		/*
		* FNV-1 hash each octet in the buffer
		*/
		while (bp < be) {

			// multiply by the 32 bit FNV magic prime mod 2^32
			h *= 0x01000193;
			//
			// Compiler can probably optimize this, if better
			//
			// hval += (hval<<1) + (hval<<4) + (hval<<7) 
			//		+ (hval<<8) + (hval<<24);

			// xor the bottom with the current octet
			h ^= (unsigned) *bp++;
		}
#elif defined(USE_SSE4)
		unsigned h = 0x811c9dc5;	// any init value will do

		if (RARELY((be-bp)<4)) {
			for (int l=0; l<(be-bp); ++l) {
				h = _mm_crc32_u8( h, bp[l] | 0x20 );
			}
		} else {
			// Note: result must be independent of argument alignment!
			switch (((int)bp)&3)
			{
			case 1: h = _mm_crc32_u8( h, *bp ); ++bp; // no break
			case 2: h = _mm_crc32_u16( h, *((unsigned short*)bp) ); bp += 2; break;
			case 3: h = _mm_crc32_u8( h, *bp ); ++bp; break;
			}

			// Must iterate in memory order
			int count = (bp-be);	// negative
			unsigned *p = (unsigned*) (bp-count);
			for (; count<0; count += 4) {
				h = _mm_crc32_u32( h, p[count] );
			}

			// be points past last char; cases are adjusted! bp>be
			switch (((int)be)&3)
			{
				case 3: h = _mm_crc32_u8( h, bp[-3] ); --bp; // no break
				case 2: h = _mm_crc32_u16( h, ((unsigned short*)bp)[-1] ); break;
				case 1: h = _mm_crc32_u8( h, bp[-3] ); break;
			}
		}
#else
		// see http://www.cse.yorku.ca/~oz/hash.html
        unsigned h = 5381;
		while (bp < be) {
            h = ((h << 5) + h) + *bp++; /* hash * 33 + c */
		}
#endif
        return h;
	} else {
		return 0;
	}		
}

unsigned 
string::hash( const string& salt ) const {
	if (isValid() && salt.getLength() > 0) {
		register unsigned char *bp = (unsigned char*) str;
		register unsigned char *be = (unsigned char*) str + length;

		register unsigned char *s = (unsigned char*) salt.getChars();
		register unsigned char *e = (unsigned char*) salt.end();

		// see http://www.cse.yorku.ca/~oz/hash.html
        unsigned long hash = 5381;
		while (bp < be) {
            hash = ((hash << 5) + hash) + (*bp++ ^ *s++); /* hash * 33 + c */
			if (s==e) s = (unsigned char*) salt.getChars();
		}
        return (unsigned) hash;
	}
	return 0;
}

unsigned 
string::hash_caseinsensitive( unsigned skip ) const {
	if (isValid()) {
		register unsigned char *bp = (unsigned char*) str + skip;
		register unsigned char *be = (unsigned char*) str + length;

#ifdef USE_FNV1
		// magic FNV-1 value, "" strings give this
		unsigned hash = 0x811c9dc5;

		/*
		* FNV-1 hash each octet in the buffer
		*/
		while (bp < be) {

			// multiply by the 32 bit FNV magic prime mod 2^32
			hash *= 0x01000193;
			//
			// Compiler can probably optimize this, if better
			//
			// hval += (hval<<1) + (hval<<4) + (hval<<7) 
			//		+ (hval<<8) + (hval<<24);

			// xor the bottom with the current octet
			hash ^= (unsigned) ((*bp++)|0x20);
		}
#elif defined(USE_SSE4)
		unsigned hash = 0x811c9dc5;	// any init value will do

		if (RARELY((be-bp)<4)) {
			for (int l=0; l<(be-bp); ++l) {
				hash = _mm_crc32_u8( hash, bp[l] | 0x20 );
			}
		} else {

			// Note: result must be independent of argument alignment!
			switch (((int)bp)&3)
			{
			case 1: hash = _mm_crc32_u8( hash, *bp | 0x20 ); ++bp; // no break
			case 2: hash = _mm_crc32_u16( hash, *((unsigned short*)bp) | 0x2020 ); bp += 2; break;
			case 3: hash = _mm_crc32_u8( hash, *bp | 0x20 ); ++bp; break;
			}

			int count = (bp-be);	// negative
			unsigned *p = (unsigned*) (bp-count);
			for (; count<0; count += 4) {
				hash = _mm_crc32_u32( hash, p[count] | 0x20202020 );
			}

			// be points past last char; cases are adjusted! bp>be
			switch (((int)be)&3)
			{
				case 3: hash = _mm_crc32_u8( hash, bp[-3] | 0x20 ); --bp; // no break
				case 2: hash = _mm_crc32_u16( hash, ((unsigned short*)bp)[-1] | 0x2020 ); break;
				case 1: hash = _mm_crc32_u8( hash, bp[-3] | 0x20 ); break;
			}
		}
#else
		// see http://www.cse.yorku.ca/~oz/hash.html
        unsigned hash = 5381;
		while (bp < be) {
            hash = ((hash << 5) + hash) + ((*bp++)|0x20); /* hash * 33 + c */
		}
#endif
		return hash;
	} else {
		return 0;
	}
}


}	// namespace

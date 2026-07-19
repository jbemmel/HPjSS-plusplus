#ifndef _HEADERPARSER_H_
#define _HEADERPARSER_H_

#include "SIPParser.h"

namespace SIP { namespace impl {

/**
 * Fast but memory-intensive implementation of header token recognition
 *
 * For slow-but-efficient, use SIPParser::getHeaderType instead
 */
class HeaderParser {

	// Using array of 256 pointers
	typedef void** array_t;

	static array_t newTable( unsigned &m );
	static array_t startTable;		// Indexed by first char, gives start table

	static array_t unknownHeader;	// Table to match an unknown, valid headername

#ifdef USE_SSE2
	static struct HDATA {
		__m128 tailmask, tailtest;
	} *headerdata;
#endif

	// disallow instantiation
    HeaderParser() {}

	// recursively deletes the given array
	static void deleteArray( array_t t );

public:
	static unsigned initialize();
	static void deinitialize();

	static unsigned put( const string& hname, TOKEN token );
    static unsigned put( const string& hname, TOKEN token, const char *nexth );

    /** 
     * Determines the type constant for a given header name (which can then be used as index
     * into parsemethod table)
     * 
     * @param pmsg - pointer to pointer to message bytes
     * @return type code for the given headername, UNRECOGNIZED if not found
	 *
	 * @note worth inlining this: code size is only 32 asm instructions
	 *
	 * 31-12-2011 TODO: This code pollutes the caches, instead of creating mostly empty
	 * tables, stop when prefix matches only 1 known header type and strncmpi with that
	 * header to verify
     */
#ifdef USE_SSE2
    static TOKEN getHeaderType( const char** pmsg ) throw();
#else
	inline static TOKEN getHeaderType( const char** pmsg ) throw() {

		// TODO: use _mm_loadu_ps to read 16 chars, shift them out - faster?

		// Needs to be unsigned!
		register const unsigned char* buf = (unsigned char*) (*pmsg);	
		register array_t next = (array_t) startTable[ *buf ];

		if LIKELY( ((uintptr_t) next) > END_OF_HEADERS ) {	// while valid pointer
			do {
				// tested unrolling: worse
				unsigned char c = *++buf;
				next = (array_t) next[ c ];
			} while LIKELY( ((uintptr_t) next) > END_OF_HEADERS );

			*pmsg = (char*) ++buf;	// update caller, point after next char (':' or ' ')
		} // else do not advance *pmsg! to avoid parsing beyond invalid hdrs
		return (TOKEN) ((uintptr_t) next);
	}
#endif
	
};

}}	// namespace

#endif /*_HEADERPARSER_H_*/

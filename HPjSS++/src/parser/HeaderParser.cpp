#include "StdAfx.h"
#include "HeaderParser.h"

namespace SIP { namespace impl {

/**
 * Statics
 **/
HeaderParser::array_t HeaderParser::startTable = 0;
HeaderParser::array_t HeaderParser::unknownHeader = 0;

#ifdef USE_SSE2
HeaderParser::HDATA * HeaderParser::headerdata = 0;
#endif

/**
 * Length of tail for each header type, to advance buf ptr
 */
static unsigned char taillength[ END_OF_HEADERS + 1 ] = { 0, };

unsigned
HeaderParser::initialize() {

	assert( startTable == 0 );

	unsigned s = 0;
	unknownHeader = newTable(s);

	for ( int i=0; i<256; ++i ) {
		if ( Scan::isTokenchar[i] || i==' ' || i=='\t' ) {
			unknownHeader[i] = unknownHeader;	// loop on valid chars
		}
	}
	unknownHeader[':'] = (array_t) T_UNKNOWN;	// stop at colon

	startTable = newTable(s);	// after unknownHeader is set
#ifdef USE_SSE2
	int err = ::posix_memalign( (void**) &headerdata, 32, sizeof(HDATA)*(END_OF_HEADERS+1) );
	assert( err==0 );
	s += sizeof(HDATA)*(END_OF_HEADERS+1);
#endif
	return s;
}

// static
void 
HeaderParser::deleteArray( array_t t )
{
	// could limit iteration to valid ASCII chars
	for (int i=0; i<256; ++i) {
		void* a = t[i];

		// don't delete twice! Table contains self references for SIP/2.0 digits
		if ( (((intptr_t)a)>END_OF_HEADERS) && a!=t && a!=unknownHeader) {

			// avoid double deletion for case-insensitive entries
			if ( t[ i ^ 0x20 ] == a ) {
				t[ i ^ 0x20 ] = 0;
			} 
			
			if ( i=='0' ) {

		// be careful! The custom entries for SIP/2.0 must not be freed twice,
		// in particular the digits
				for (int j = '1'; j<='9'; ++j) {
					if (t[j]==a) t[j]=0;
				}
			}

			deleteArray( (array_t) a );	// recursive
		}
	}
	::free( t );	// posix_memalign uses regular free
}

void
HeaderParser::deinitialize()
{
	deleteArray( startTable );
	::free( unknownHeader );	// dont use deleteArray

	startTable = 0;
	unknownHeader = 0;

#ifdef USE_SSE2
	::free( headerdata );
	headerdata = 0;
#endif
}

// private
HeaderParser::array_t
HeaderParser::newTable( unsigned &mem )
{
	// Allocate tables on page boundaries
	void *p = 0;
	int err = ::posix_memalign( &p, 0x1000, sizeof(void*[256]) );
	assert( err==0 );
	array_t nt = (array_t) p;
	memset( nt, 0, sizeof(void*[256]) );

	// Let valid token chars be recognised; can be overridden later
	for ( int i=0; i<256; ++i ) {
		if ( Scan::isTokenchar[i] ) {
			nt[i] = unknownHeader;	// loop on valid chars
		}
	}

	mem += sizeof( void*[256] );
	return nt;
}

// private, static (old code)
unsigned
HeaderParser::put( const string &s, TOKEN token ) {
    // printf( "\nHeaderParser::put name=%s token=%d", s, token );

	unsigned mem = 0;

	array_t t = startTable;
	array_t newT;

	//
	// For some obscure reason, the release build causes the length in "NOTIFY"
	// to be modified with "cc" as second byte, causing overflow (?!) 13/12/2005
	//
	unsigned char c;
	for (int i=0; i< (s.getLength()&0xFF); ++i) {
		c = s[i];
		newT = (array_t) t[c];
		if (newT == 0 || newT == unknownHeader) {

            if (c != '-') {  							// '-'(0x2D) would become 0xD
				// ~0x20 turns lower into upper case
				unsigned char uc = (c & ((unsigned char) ~0x20));
            	if ( t[uc] == 0 || t[uc] == unknownHeader ) {
					t[uc] = newT = newTable(mem);
				} else {
					newT = (array_t) t[uc];	// use existing, eg. PRACK -> Proxy-.. at 'r'
				}
			} else {
				newT = newTable(mem);
			}

			// Lower case not allowed for  EoH
			if ( token != END_OF_HEADERS ) {
  				// |0x20 turns upper into lower case
				assert( t[c | 0x20] == unknownHeader );
				t[c | 0x20] = newT;
			}

        } else if ( (token != END_OF_HEADERS) && t[c^0x20]==0 && ((c>='A'&&c<='Z')||(c>='a'&&c<='z'))) {

			// Prefix match between case-sensitive token registered before, and the current one
			//
			// This means e.g. inVITE will currently be allowed, because in-reply-to has same prefix

			t[c^0x20] = newT = newTable(mem);
		}
		t = (array_t) newT;
    }

	// For regular headers, continue parsing until ':'
	switch (token)
	{
		// Methods are currently never inserted
		case M_ACK:
		case M_BYE:
		case M_CANCEL:
		case M_INFO:
		case M_INVITE:
		case M_MESSAGE:
		case M_NOTIFY:
		case M_OPTIONS:
		case M_PRACK:
		case M_PUBLISH:
		case M_REFER:
		case M_REGISTER:
		case M_SUBSCRIBE:
		case M_UPDATE:
			assert( 0 );	// not used
			t[' '] = (array_t) token;	// stopper for method name
			t['\r'] = (array_t) token;	// also, for method in CSeq
			t['\n'] = (array_t) token;	// (downside: allowed in req line)

			t['\t'] = t[','] = (array_t) token;	// for method in Allow header (downside too)
			break;

		case M_RESPONSE:
			// parse SIP/xxx.xxx here ! Whitespace allowed after "SIP", but not after '/' or '.'
			t[' '] = t['\t'] = t;
			t['/'] = newT = newTable(mem);
			t = newT;
			newT = newTable(mem);
			for (c='0';c<='9';++c) {	// 1*DIGIT
				t[c] = newT;
			}
			t = newT;
			newT = newTable(mem);
			for (c='0';c<='9';++c) {
				t[c] = t;
			}
			t['.'] = newT;
			t = newT;
			newT = newTable(mem);
			for (c='0';c<='9';++c) {	// 1*DIGIT
				t[c] = newT;
			}
			t = newT;
			for (c='0';c<='9';++c) {
				t[c] = t;
			}
			t[' '] = (array_t) token;
			break;

		case END_OF_HEADERS:
			t['\n']  = (array_t) token;	// stopper for CRLF (end of headers)
			break;

		default:
			// For regular headers, continue until ':'
			t[' ']  = t;
			t['\t'] = t;
			t[':']  = (array_t) token;	// stopper
	}
	return mem;	// size of memory used
}

#ifdef USE_SSE2
/**
 * New approach: create tables only for prefix matching, not full header names.
 * Saves memory ( 120K instead of 745K for parser tables) and is much faster
 * ( more than 30% reduced per message parsed, ~9000 cycles versus ~6200 )
 * possibly due to better cache usage
 */
unsigned 
HeaderParser::put( const string &s, TOKEN token, const char* nexth ) {
    // fprintf( stderr, "\nHeaderParser::put name=%.20s token=%d", s.getChars(), token );

	unsigned mem = 0;

	array_t t = startTable;
	array_t newT;

	unsigned char c = s[0];
	int i = 0;
	int taillen = s.getLength();	// include ':', exclude ' '
	assert( taillen>0 && taillen<32 );

	//
	// Use tables *only* to disambiguate headers with equal prefixes.
	// Because 'nexth' is alphabetically sorted, it is sufficient to compare
	// only against the next header, while checking for previous insertions
	//
	do {
		newT = (array_t) t[c];
		if (newT == unknownHeader || newT == 0) {	// == 0 for EoH
			// For now, assume only case insensitive tokens
			t[c] = newT = newTable(mem);
            if ( (c>='a' && c<='z') || (c>='A'&&c<='Z') ) {
				// ^ 0x20 turns lower into upper case and vice versa
				unsigned char uc = (c ^ 0x20);
				t[uc] = newT;
			}
        }
		t = (array_t) newT;
		--taillen;
		if ( ++i >= s.getLength() ) break;
		c = s[i];
		// fprintf( stderr, "\nNext char '%c'", c );
		//
		// Continue while there are multiple potential matching headers,
		// or there are more remaining tail characters than fit in an xmm reg
		// or a previous entry has inserted a table
		//
    } while ( nexth && ((((c|0x20) == (*++nexth|0x20))) || (taillen>16) || t[c]!=unknownHeader) );

	// For e.g. "Accept", matching stops at ':'
	// fprintf( stderr, "\nHeaderParser::put name=%.20s tail=%d", s.getChars(), taillen );
	if ( taillen==0 ) c = ':';

	// For regular headers, continue parsing until ':'
	switch (token)
	{
		// Methods are currently never inserted
		case M_ACK:
		case M_BYE:
		case M_CANCEL:
		case M_INFO:
		case M_INVITE:
		case M_MESSAGE:
		case M_NOTIFY:
		case M_OPTIONS:
		case M_PRACK:
		case M_PUBLISH:
		case M_REFER:
		case M_REGISTER:
		case M_SUBSCRIBE:
		case M_UPDATE:
			t[' '] = (array_t) token;	// stopper for method name
			t['\r'] = (array_t) token;	// also, for method in CSeq
			t['\n'] = (array_t) token;	// (downside: allowed in req line)

			t['\t'] = t[','] = (array_t) token;	// for method in Allow header (downside too)
			break;

		case M_RESPONSE:
			// parse SIP/xxx.xxx here ! Whitespace allowed after "SIP", but not after '/' or '.'
			t[' '] = t['\t'] = t;
			t['/'] = newT = newTable(mem);
			t = newT;
			newT = newTable(mem);
			for (c='0';c<='9';++c) {	// 1*DIGIT
				t[c] = newT;
			}
			t = newT;
			newT = newTable(mem);
			for (c='0';c<='9';++c) {
				t[c] = t;
			}
			t['.'] = newT;
			t = newT;
			newT = newTable(mem);
			for (c='0';c<='9';++c) {	// 1*DIGIT
				t[c] = newT;
			}
			t = newT;
			for (c='0';c<='9';++c) {
				t[c] = t;
			}
			t[' '] = (array_t) token;
			break;

		case END_OF_HEADERS:
			t['\n']  = (array_t) token;	// stopper for CRLF (end of headers)
			break;

		default:
			// for short headers, nexth==0 and c==0
			if ( nexth==0 ) {
				t[':']  = (array_t) token;	// stopper
				t[' ']  = t;	// loop
				t['\t'] = t;	// loop
			} else {
				t[ c ] = (array_t) token;	// stopper
				if ( (c>='a' && c<='z') || (c>='A'&&c<='Z') ) {
					// ^ 0x20 turns lower into upper case and vice versa
					unsigned char uc = (c ^ 0x20);
					t[uc] = (array_t) token;	// stopper
				}

				// For headers with taillen==0, LWS is a stopper too
				if ( taillen==0 ) {
					t[' '] = t['\t'] = (array_t) token;	// stopper
				}

				// keep tail length
				taillength[ token ] = (unsigned char) taillen;

				// Calculate tailmask and tailtest
				const char* p = s.getChars() + s.getLength() - taillen;
				// __m128 tailmask = _mm_set1_ps( 0xffffffff ); SSE version
				__m128i tailmask = _mm_set1_epi8( (char) 0xff );
				while (taillen-- >= 0) {
					tailmask = _mm_slli_si128 ( tailmask, 1 );
				}
				// tailmask = _mm_or_ps( tailmask, _mm_set1_epi8( 0x20 ) );
				tailmask = _mm_or_si128( tailmask, _mm_set1_epi8( 0x20 ) );
				headerdata[ (unsigned) token ].tailmask = (__m128) tailmask;
				__m128 tailtest = _mm_loadu_ps( (float *) p);
				tailtest = _mm_or_ps( tailtest, (__m128) tailmask );
				headerdata[ (unsigned) token ].tailtest = tailtest;
			}
	}
	return mem;	// size of memory used
}

TOKEN
HeaderParser::getHeaderType( const char** pmsg ) throw() {
	// Needs to be unsigned!
	const unsigned char* buf = (unsigned char*) (*pmsg);
#if 0
	// Tested: actually slower ( about 4% )

	array_t next = startTable;
	__m128i hdr = (__m128i) _mm_loadu_ps( (float*) buf );
	//fprintf( stderr, "\nHdr:%.16s_ %x %x %x %x", (const char*) &hdr,
	//	((unsigned*) &hdr)[0], ((unsigned*) &hdr)[1],
	//	((unsigned*) &hdr)[2], ((unsigned*) &hdr)[3] );
	unsigned char c;
	/*
	for ( int i=4; i>0; --i ) {
		unsigned c4 = _mm_cvtsi128_si32( hdr );
		next = (array_t) next[ c = (c4>>24) ];
		if RARELY( ((uintptr_t) next) <= END_OF_HEADERS ) {	buf+=0+4*(i-4); break; }
		next = (array_t) next[ c = ((c4>>16) & 0xff) ];
		if RARELY( ((uintptr_t) next) <= END_OF_HEADERS ) {	buf+=1+4*(i-4); break; }
		next = (array_t) next[ c = ((c4>>8) & 0xff) ];
		if RARELY( ((uintptr_t) next) <= END_OF_HEADERS ) {	buf+=2+4*(i-4); break; }
		next = (array_t) next[ c = (c4 & 0xff) ];
		if RARELY( ((uintptr_t) next) <= END_OF_HEADERS ) {	buf+=3+4*(i-4); break; }
		hdr = _mm_srli_si128( hdr, 4 );

	}*/
	unsigned c2;

#define CHKWORD(n) \
	c2 = _mm_extract_epi16 ( hdr, n ); \
	c = (c2&0xff); next = (array_t) next[ c ]; \
	if RARELY( ((uintptr_t) next) <= END_OF_HEADERS ) {	buf+=2*n; goto found; } \
	c = (c2>>8); next = (array_t) next[ c ]; \
	if RARELY( ((uintptr_t) next) <= END_OF_HEADERS ) {	buf+=2*n+1; goto found; }

	CHKWORD(0)
	CHKWORD(1)
	CHKWORD(2)
	CHKWORD(3)
	CHKWORD(4)
	CHKWORD(5)	// Only arrives here for unknown headers, longest prefix != 16
	CHKWORD(6)
	CHKWORD(7)

	// Only unknown headers longer than 15 bytes come here
	LOG( E_LEVEL_TRACE, E_MESSAGE, "Unknown header >15 bytes: %.30s", buf );
	buf += 16;
	do {
		next = (array_t) next[ c = *++buf ];
	} while LIKELY( ((uintptr_t) next) > END_OF_HEADERS );

	if (1) {
found:
#else
	array_t next = (array_t) startTable[ *buf ];
	// fprintf( stderr, "\nHeaderParser::getHeaderType %.20s next=%p", buf, next );
	if LIKELY( ((uintptr_t) next) > END_OF_HEADERS ) {	// while valid pointer
		unsigned char c;
		do {
			// tested unrolling: worse
			next = (array_t) next[ c = *++buf ];
		} while LIKELY( ((uintptr_t) next) > END_OF_HEADERS );
#endif
		// fprintf( stderr, "\nafter loop: next=%u c=%c", next, c );

		// Check for full match (e.g. short header or "Accept:")
		if LIKELY( c!=':' ) {
			// Load next 16 bytes, unaligned
			// or _mm_loadu_si128 (SSE2), MOVUPS is 2 bytes shorter
			__m128 tail = _mm_loadu_ps( (float*) buf );
			//fprintf( stderr, "\nTail:%.16s_ %x %x %x %x", (const char*) &tail,
			//		((unsigned*) &tail)[0], ((unsigned*) &tail)[1],
			//		((unsigned*) &tail)[2], ((unsigned*) &tail)[3] );
			// Convert to lower case (keep '-' unchanged), filter out irrelevants
			tail = _mm_or_ps( tail, headerdata[ (uintptr_t) next].tailmask );
			//fprintf( stderr, "\nTail after or  %.16s_ %x %x %x %x", (const char*) &tail,
			//		((unsigned*) &tail)[0], ((unsigned*) &tail)[1],
			//		((unsigned*) &tail)[2], ((unsigned*) &tail)[3] );
			__m128 tailtest = headerdata[ (uintptr_t) next].tailtest;
			//fprintf( stderr, "\nTailtest       %.16s_ %x %x %x %x",
			//					(const char*) &(tailtest),
			//					((unsigned*) &tailtest)[0], ((unsigned*) &tailtest)[1],
			//					((unsigned*) &tailtest)[2], ((unsigned*) &tailtest)[3] );
			// issue with NaN? returns false when byte values are identical
			// tail = _mm_cmpeq_ps( tail, tailtest );
			// use xxepi32 to make sure sign bits are set/cleared correctly
			__m128i cmp = _mm_cmpeq_epi8( (__m128i) tail, (__m128i) tailtest );
			//fprintf( stderr, "\nTail after cmp %.16s_ %x %x %x %x", (const char*) &tail,
			//					((unsigned*) &tail)[0], ((unsigned*) &tail)[1],
			//					((unsigned*) &tail)[2], ((unsigned*) &tail)[3] );
			unsigned mask = _mm_movemask_epi8(cmp);
			if LIKELY( mask==0xffff ) {
				buf += taillength[ (uintptr_t) next ];	// advance ptr
			} else {
				// 3 possible cases, in order of likelihood:
				// - unknown header with same prefix as known header
				// - known header with whitespace before ':'
				// - misspelled header with different char in tail (valid/invalid token)
				c = buf[ taillength[ (uintptr_t) next ] ];
				LOG( E_LEVEL_TRACE, E_MESSAGE, "Tail mismatch; scanning again...c='%c'", c );
				if ( Scan::isTokenchar[ c ] || c==':' ) {  // more token chars following?
					// fprintf( stderr, "\nCustom header or misspelled?" );
					next = (array_t) T_UNKNOWN;
				} else if ( c==' ' || c=='\t' ){ // LWS before ':'?
					// fprintf( stderr, "\nLWS? next=%d *buf='%c'", next, *buf );
				} else return T_INVALID;

				do {
					c=*++buf;
				} while ( Scan::isTokenchar[ c ] );
				while ( c==' ' || c=='\t' ) c=*++buf;
				if ( c!=':' ) {
					LOG( E_LEVEL_WARNING, E_MESSAGE, "Invalid header: next char='%c'", c );
					return T_INVALID;
				}
			}
		}
//		TraceEx( "\nFound header: %.*s token=%u",
//				((char*)buf)-*pmsg, *pmsg, (TOKEN) ((uintptr_t) next) );
		*pmsg = (char*) ++buf;	// update caller, point after next char (':' or ' ')
	} // else do not advance *pmsg! to avoid parsing beyond invalid hdrs
	return (TOKEN) ((uintptr_t) next);
}
#endif	// USE_SSE2

/**
 * 
 *
 * @return Appropriate token, pointer updated
 * @note This code is a critical hotspot!
 *
 * @note worth inlining this: code size is only 32 asm instructions
 *
TOKEN
HeaderParser::getHeaderType( const char** pmsg ) {

	// Needs to be unsigned!
	register const unsigned char* buf = (unsigned char*) (*pmsg);	
	register array_t next = (array_t) startTable[ *buf ];

	while ( ((uintptr_t) next) > END_OF_HEADERS ) {	// while valid pointer
		// TODO: check if unrolling helps?
		next = (array_t) next[ *++buf ];
	} 
	*pmsg = (char*) ++buf;	// update caller, point after next char (':' or ' ')
	return (TOKEN) ((uintptr_t) next);

//	Initial gprof shows worse performance (0.43 versus 0.30 for the above), @todo optimize
	// read chars per 4 or per 8, aligned
	const char* msg = *pmsg;
	register const uintptr_t *aligned_ptr = (uintptr_t*) (((uintptr_t)msg)&(~(sizeof(uintptr_t)-1)));
	register uintptr_t chars = *aligned_ptr;

	// shift out bad ones
	uintptr_t misaligned = ((uintptr_t)msg)&(sizeof(uintptr_t)-1);
	register int count = sizeof(uintptr_t) - misaligned;
	chars >>= 8 * misaligned;

	register array_t next = (array_t) startTable[ chars & 0xFF ];
	for ( ; ((uintptr_t) next) > END_OF_HEADERS;
		  next = (array_t) next[ chars & 0xFF ])
	{
		if ( --count != 0 ) {
			chars >>= 8;
		} else {
			chars = *++aligned_ptr;
			count = sizeof(uintptr_t);
		}
	}
	// update caller, point after next char (':' or ' ')
	*pmsg = ((char*) aligned_ptr) + ( sizeof(uintptr_t) - count ) + 1;	
	return (TOKEN) ((uintptr_t) next);
*/
//}
    		
}}	// namespace

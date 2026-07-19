#include "StdAfx.h"
#include "Scan.h"

#ifdef USE_SSE
#include <emmintrin.h>
#endif

namespace SIP { namespace impl {

// One dummy instance, to force early initialization
Scan Scan::instance;

#ifdef _WIN32_WCE
#define AL1(x)	// JB: __declspec(align) not supported in WinCE
#define AL2(x)
#elif defined(WINDOWS)
#define AL1(x) __declspec(align(x))
#define AL2(x)
#else	// assume LINUX
#define AL1(x)
#define AL2(x) __attribute__((aligned(x)))
#endif

// static tables, could use bits instead to save space (but takes performance hit)
// need 256 entries to avoid out-of-buffer reads
bool AL1(32) Scan::isHostchar[ 256 ]			AL2(32) = { 0, };
bool AL1(32) Scan::isNumchar[ 256 ]				AL2(32) = { 0, };
bool AL1(32) Scan::isHexchar[ 256 ]				AL2(32) = { 0, };
bool AL1(32) Scan::isLWS[ 256 ]					AL2(32) = { 0, };
bool AL1(32) Scan::isTokenchar[ 256 ]		  	AL2(32) = { 0, };
bool AL1(32) Scan::isWordchar[ 256 ]		  	AL2(32) = { 0, };
bool AL1(32) Scan::isURIPnamevaluechar[ 256 ] 	AL2(32) = { 0, };
bool AL1(32) Scan::isURIHnamevaluechar[ 256 ] 	AL2(32) = { 0, };
bool AL1(32) Scan::isURIchar[ 256 ]				AL2(32) = { 0, };
bool AL1(32) Scan::isAlphaNumchar[ 256 ]	  	AL2(32) = { 0, };
bool AL1(32) Scan::isURISchemechar[ 256 ]	  	AL2(32) = { 0, };
bool AL1(32) Scan::isUserchar[ 256 ]		  	AL2(32) = { 0, };
bool AL1(32) Scan::isPasswordchar[ 256 ]	  	AL2(32) = { 0, };
bool AL1(32) Scan::isPhoneDigitHex[ 256 ]	  	AL2(32) = { 0, };

/**
 * to hex converter
 */
const char AL1(16) Scan::hexDigit[16] AL2(16) = {
	'0', '1', '2', '3', '4', '5', '6', '7', 
	'8', '9', 'a', 'b', 'c', 'd', 'e', 'f' 
};

/**
 * UTF-8 extra characters table:
 * encodes number of characters following [c]
 */
const char AL1(32) Scan::utf8len[256] AL2(32) = {
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
// chars 0x80 - 0xff
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
   1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,	// 0xc0-0xdf: 1 extra
   1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
   2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, // 0xe0-0xef: 2 extra
   3,3,3,3,3,3,3,3,4,4,4,4,5,5,0,0
};

// static const __m128i newlines = 0x0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0Ai128;
// "i128" suffix not supported by VC 2003 or gcc 4.0
#ifdef USE_SSE
AL1(16) static const unsigned newlines[4] AL2(16)
= {	0x0A0A0A0A, 0x0A0A0A0A, 0x0A0A0A0A, 0x0A0A0A0A }; // '\n' char, 16 times

#define NEWLINES *((__m128i*) newlines)

/**
 * Lookup table for 'bsf' (bit scan first)
 * The asm instruction is horribly inefficient
 *
 * 30-12-2011 No longer true for current CPUs
 *
#ifdef WINDOWS
__declspec(align(0x1000)) 
#endif
static unsigned char first_bit_set[0x10000] 
#ifdef LINUX
__attribute__((aligned(0x1000)))
#endif
= { 0, };
*/

#endif // USE_SSE

Scan::Scan()
{
	isLWS[' '] = true; isLWS['\t'] = true;

	// CRLF is only allowed in combination, we don't check that
	isLWS['\r'] = true; isLWS['\n'] = true;

	for (char c='0'; c<='9'; ++c) {
		isNumchar[(u8)c] = true;
		isHexchar[(u8)c] = true;
	}

	for (char c2='A'; c2<='F'; ++c2) {
		isHexchar[(u8)c2] = true;
		isHexchar[(u8)(c2|0x20)] = true;
	}

	setAlphaNumeric( isAlphaNumchar );
	setAlphaNumeric( isHostchar ); isHostchar['.']=true; isHostchar['-']=true;

	setToken( isTokenchar );
	setWord( isWordchar );

	setURIPNameValuechar( isURIPnamevaluechar );
	setURIHNameValuechar( isURIHnamevaluechar );
	setURIchar( isURIchar );
	setURISchemechar( isURISchemechar );
	setUser( isUserchar );
	setPassword( isPasswordchar );
	setPhoneDigitHex( isPhoneDigitHex );

/*
#ifdef USE_SSE
	// Initialize bsf table
	for (int b=1; b<16; ++b) {
		int val = 1 << b;
		for (int i=val; i<0x10000; i += val) {
			first_bit_set[i] = b;
		}
	}
#endif
*/
}

// static 
void Scan::setAlphaNumeric( bool table[] )
{
	int c;
	for (c='a'; c<='z'; ++c) {
		table[c] = true;
	}
	for (c='A'; c<='Z'; ++c) {
		table[c] = true;
	}
	for (c='0'; c<='9'; ++c) {
		table[c] = true;
	}

}

// static 
void Scan::setUnreserved(bool c[]) {
	setAlphaNumeric(c);
	setMark(c);
}

// static 
void Scan::setReserved(bool c[]) {
	c[';'] = true;
	c['/'] = true;
	c['?'] = true;
	c[':'] = true;
	c['@'] = true;
	c['&'] = true;
	c['='] = true;
	c['+'] = true;
	c['$'] = true;
	c[','] = true;
}

/**
 * Characters allowed in an URI: "uric = reserved / unreserved / escaped"
 */
// static
void Scan::setURIchar( bool c[]) {
	setReserved(c);
	setUnreserved(c);
	c['%'] = true;		// escaped
}

/**
 * Characters allowed in URI schemes: ALPHA *( ALPHA / DIGIT / "+" / "-" /
 * "." )
 *
 * RFC2396: Scheme SHOULD be lower case, but uppercase should be accepted too
 */
// static 
void Scan::setURISchemechar(bool c[]) {
	setAlphaNumeric(c);
	c['+'] = true;
	c['-'] = true;
	c['.'] = true;
}

/**
 * Characters allowed in URI parameters (name+value)
	paramchar         =  param-unreserved / unreserved / escaped
	param-unreserved  =  "[" / "]" / "/" / ":" / "&" / "+" / "$"
 */
// static
void Scan::setURIPNameValuechar( bool c[]) {
	setUnreserved(c);
	c['%'] = true;		// escaped
	c['['] = true;		// this allows IPv6 addresses too
	c[']'] = true;
	c['/'] = true;
	c[':'] = true;
	c['&'] = true;
	c['+'] = true;
	c['$'] = true;
}

/**
 * Characters allowed in URI headers (name+value)
	headers         =  "?" header *( "&" header )
	header          =  hname "=" hvalue
	hname           =  1*( hnv-unreserved / unreserved / escaped )
	hvalue          =  *( hnv-unreserved / unreserved / escaped )
	hnv-unreserved  =  "[" / "]" / "/" / "?" / ":" / "+" / "$" */
// static
void Scan::setURIHNameValuechar( bool c[]) {
	setUnreserved(c);
	c['%'] = true;		// escaped
	c['['] = true;		// this allows IPv6 addresses too
	c[']'] = true;
	c['/'] = true;
	c['?'] = true;
	c[':'] = true;
	c['+'] = true;
	c['$'] = true;
}


// static 
void Scan::setToken(bool c[]) {
	setAlphaNumeric(c);
	c['-'] = true;
	c['.'] = true;
	c['!'] = true;
	c['%'] = true;
	c['*'] = true;
	c['_'] = true;
	c['+'] = true;
	c['`'] = true;		// < different from pnameValue
	c['\''] = true;
	c['~'] = true;
}

/* static
word        =  1*(alphanum / "-" / "." / "!" / "%" / "*" /
				"_" / "+" / "`" / "'" / "~" /
                "(" / ")" / "<" / ">" /
                ":" / "\" / DQUOTE /
                "/" / "[" / "]" / "?" /
                "{" / "}" )
*/
void Scan::setWord(bool c[]) 
{
	setToken(c);
	c['('] = true;
	c[')'] = true;
	c['<'] = true;
	c['>'] = true;
	c[':'] = true;
	c['\\'] = true;
	c['"'] = true;
	c['/'] = true;
	c['['] = true;
	c[']'] = true;
	c['?'] = true;
	c['{'] = true;
	c['}'] = true;
}

// static 
void Scan::setMark(bool c[]) {
	c['-'] = true;
	c['_'] = true;
	c['.'] = true;
	c['!'] = true;
	c['~'] = true;
	c['*'] = true;
	c['\''] = true;
	c['('] = true;
	c[')'] = true;

	// Compared to token, '(' and ')' are added but '`','+','%' are out
}

/**
 * User unreserved: "&" / "=" / "+" / "$" / "," / ";" / "?" / "/"
 */
// static 
void Scan::setUser(bool c[]) {
	setUnreserved(c);
	// escaped
	c['%'] = true;
	// user unreserved
	c['&'] = true;
	c['='] = true;
	c['+'] = true;
	c['$'] = true;
	c[','] = true;
	c[';'] = true; // this means no distinction between (hostname with parameters) and username
				   // can be made until '@' is encountered. Solved in URI.cpp
	c['?'] = true;
	c['/'] = true;

	// see RFC2806: dtmf-digit = "*" / "#" / "A" / "B" / "C" / "D"
	// However, it also says section 19.1.2 "[...] Any characters occurring in a 
	// telephone-subscriber that do not appear in an expansion of the BNF for the 
	// user rule MUST be escaped.
	// c['#'] = true;
}

/**
 *	password         =  *( unreserved / escaped / "&" / "=" / "+" / "$" / "," )
 */
void Scan::setPassword(bool c[]) 
{
	setUnreserved(c);
	c['%'] = true;
	c['&'] = true;
	c['='] = true;
	c['+'] = true;
	c['$'] = true;
	c[','] = true;
	
	// basically all of user except '?' and '/'
}

void Scan::setPhoneDigitHex( bool table[] )
{
	// see RFC2234: HEXDIG =  DIGIT / "A" / "B" / "C" / "D" / "E" / "F"
	int c;
	for (c='A'; c<='F'; ++c) {
		table[c] = true;
	}
	for (c='a'; c<='f'; ++c) {		// allow lowercase too, just in case
		table[c] = true;
	}
	for (c='0'; c<='9'; ++c) {
		table[c] = true;
	}
	table[ '*' ] = true;
	table[ '#' ] = true;

	// Visual separators
	table[ '-' ] = true;
	table[ '.' ] = true;
	table[ '(' ] = true;
	table[ ')' ] = true;
}

// static 
const char* 
Scan::parseTextUTF8( const char* start, const char* end ) throw (ParseException)
{
	unsigned char* s = (unsigned char*) start;
	unsigned char* e = (unsigned char*) end;
	for (unsigned char c = *s; s<e ; c = *++s) {
		int rest = utf8len[c];
/*
		if ( c >= 0x21 && c <= 0x7e ) {
			// rest = 0;
			continue;
		} else if ( isLWS[c] ) {
			continue;
		} else if ( c >= 0xc0 && c <= 0xdf) {	// 1 chars
			rest = 1;
		} else if ( c >= 0xe0 && c <= 0xef) {	// 2 chars
			rest = 2;
		} else if ( c >= 0xf0 && c <= 0xf7) {	// 3 chars
			rest = 3;
		} else if ( c >= 0xf8 && c <= 0xfb) {	// 4 chars
			rest = 4;
		} else if ( c == 0xfc || c == 0xfd) {	// 5 chars
			rest = 5;
		}
*/
		while ( rest-- ) {
			if ( (*++s < 0x80) || (*s > 0xbf) ) {
				throw ParseException( "Invalid UTF-8 content", (const char*) s );
			}
		}
	}
	return (const char*) s;
}

// static
bool Scan::isIPAddress( const string &s )
{
	// check for a minimal length ([::]==4) too, to avoid IOB
	if (s.getLength() >= 4) { 
		register unsigned char c = s[0];
		return (isNumchar[ c ] && s.getLength()<16) || c=='[';	// '[' for IPv6
	}
	return false;	// can never be valid
}

// static
const char* 
Scan::parseIPv6( const char* brOpen ) throw (ParseException)
{
	assert( *brOpen == '[' );

	// this allows a little more than strictly admissable
	char c;
	while ( isAlphaNumchar[ (u8) (c = *++brOpen) ] || c == ':' || c == '.' );	// '.' for IPv4 in IPv6
	if ( c == ']' ) return ++brOpen;
	else throw ParseException( "Illegal characters in IPv6, or no closing ']'" );
}

// Attempt to explain to the compiler that alignment can be only 4 or 8 values
enum E_ALIGN {
	_E0 = 0,
	_E1 = 1,
	_E2 = 2,
	_E3 = 3,
#ifdef __LP64__
	_E4 = 4,
	_E5 = 5,
	_E6 = 6,
	_E7 = 7,
#endif
};

// static 
const char* 
Scan::findEOL( const char* msg ) throw()
{
/**
 * Note: on Linux, initial profiling showed that the non-SSE variant was actually faster
 * On Windows, RDTSC confirms this (~10% faster). Not sure why... YES: 'bsf' costs too much!
 *
 * With the lookup table above, SSE is about 25% faster on Windows, but seems slower on Linux/X86-64
 * Update: on Linux, non-SSE is faster for aligned strings, but SSE is faster for non-aligned
 * Using a mix of 12.5% aligned, rest unaligned, SSE is much faster
 *
 * Especially with -funroll-all-loops, it unrolls quite nicely!
 * ...but : in a proxy-200 scenario, non-SSE works far better for some reason!
 */
 #ifdef USE_SSE
	const uintptr_t alignmask = ((~0)<<4);	// 16-byte aligned
	__m128i* RESTRICT p = (__m128i*) (((uintptr_t)msg)&alignmask);	// align, may point before msg 
	__m128i r = _mm_cmpeq_epi8( *p, NEWLINES );
	
	// only lower 16 bits, rest 0
	unsigned foundbits = _mm_movemask_epi8(r);
	foundbits &= (0xFFFFFFFF) << (((uintptr_t)msg)&0xF);	// mask out hits before *msg
	while ( foundbits == 0 ) 
	{
		// manual unroll by 3 : almost twice as fast!
		__m128i r1 = _mm_cmpeq_epi8( p[1], NEWLINES );
		foundbits = _mm_movemask_epi8(r1);
		if RARELY( foundbits!=0 ) { ++p; break; }
		__m128i r2 = _mm_cmpeq_epi8( p[2], NEWLINES );
		foundbits = _mm_movemask_epi8(r2);
		if RARELY( foundbits!=0 ) { p+=2; break; }
		__m128i r3 = _mm_cmpeq_epi8( p[3], NEWLINES );
		foundbits = _mm_movemask_epi8(r3);
		p += 3;
	}

	//
	// At this point, foundbits has 1 or more of the lower 16 set
	// Find the lowest one
	//
	// "bsf eax, foundbits" performs terribly
	//
	// return points at the '\n' char
	// return ((const char*) p) + first_bit_set[ foundbits ];
	return ((const char*) p) + bsf( foundbits );
#else

/*
 * Profiling on Linux: with this added, performance is worse	

	// First time, instead of jumping into the alignment-bumps:
	uintptr_t misal = ((uintptr_t)msg) & (sizeof(uintptr_t)-1);
	uintptr_t *chk1 = (uintptr_t*) (((uintptr_t)msg) & ~(sizeof(uintptr_t)-1));
	if ( (*chk1 - (MASK64(0x11)<<(8*misal)) & MASK64(0x80)) == 0 ) {
		msg = (const char*) (chk1+1);	// now aligned
		goto aligned_loop;
	}
*/

	// Check for 4 or 8 byte align
	switch ( (E_ALIGN) ((uintptr_t) msg ) & (sizeof(uintptr_t)-1) )
	{
finelook:
	case _E1: if (*msg != '\n') ++msg; else break;	// fall through
	case _E2: if (*msg != '\n') ++msg; else break;	// fall through
	case _E3: if (*msg != '\n') ++msg; else break;	// fall through
#ifdef __LP64__
	case _E4: if (*msg != '\n') ++msg; else break;	// fall through
	case _E5: if (*msg != '\n') ++msg; else break;	// fall through
	case _E6: if (*msg != '\n') ++msg; else break;	// fall through
	case _E7: if (*msg != '\n') ++msg; else break;	// fall through
#endif

	case _E0:
		if (*msg != '\n') {
// aligned_loop:
			do {
				register uintptr_t chk = *((uintptr_t*)msg);
				if ( ((chk-MASK64(0x11))&MASK64(0x80)) == 0 ) {	
					msg += sizeof(uintptr_t);
				} else if (*msg!='\n') {
					++msg;
					goto finelook;
				} else return msg;	// point at '\n'
			} while (1);
		} else break;
	}
	return msg;	// point at '\n'
#endif
}

/**
 * Optimized search for ';' (0x3B), scans per 4 bytes
 *
 * @todo Should ignore ';' between quotes (" ... ")
 *
 * static
 */
const char* 
Scan::findSemicolon( const char* msg, const char* end ) throw() 
{
	// Check for 4 or 8 byte align
	switch ( (E_ALIGN) ((uintptr_t) msg ) & (sizeof(uintptr_t)-1) )
	{
finelook:
	case _E1: if (*msg != ';') ++msg; else break;	// fall through
	case _E2: if (*msg != ';') ++msg; else break;	// fall through
	case _E3: if (*msg != ';') ++msg; else break;	// fall through
#ifdef __LP64__
	case _E4: if (*msg != ';') ++msg; else break;	// fall through
	case _E5: if (*msg != ';') ++msg; else break;	// fall through
	case _E6: if (*msg != ';') ++msg; else break;	// fall through
	case _E7: if (*msg != ';') ++msg; else break;	// fall through
#endif

	case _E0:
		if (*msg != ';') {
			do {
				register uintptr_t chk = *((uintptr_t*)msg);
				if ( ((chk-MASK64(0x3C))&MASK64(0x80)) == 0 ) {	
					msg += sizeof(uintptr_t);
				} else {
					if (*msg!=';') {	// can also be '0'..'9' :(
						++msg;
						goto finelook;	// always 1 after aligned ptr
					} else {
						return msg;
					}
				}
			} while ( msg < end );
			return 0;	// not found
		} else break;
	}
	return msg;	// at ';'
}

// static
const char* 
Scan::findEndQuote( const char msg[], const char* end ) throw (ParseException)
{
finelook:
	// Check for 4 or 8 byte align
	switch ( (E_ALIGN) ((uintptr_t) msg ) & (sizeof(uintptr_t)-1) )
	{
	case _E1: if (*msg != '"') ++msg; else break;	// fall through
	case _E2: if (*msg != '"') ++msg; else break;	// fall through
	case _E3: if (*msg != '"') ++msg; else break;	// fall through
#ifdef __LP64__
	case _E4: if (*msg != '"') ++msg; else break;	// fall through
	case _E5: if (*msg != '"') ++msg; else break;	// fall through
	case _E6: if (*msg != '"') ++msg; else break;	// fall through
	case _E7: if (*msg != '"') ++msg; else break;	// fall through
#endif

	case _E0:
		if (*msg != '"') {
			do {
				register uintptr_t chk = *((uintptr_t*)msg);
				if ( ((chk-MASK64(0x23))&MASK64(0x80)) == 0 ) {	
					msg += sizeof(uintptr_t);
				} else if (*msg!='"') {
					if (++msg >= end) break;
					goto finelook;
				} else goto check_bs;
			} while ( msg < end );
			throw ParseException( "Missing ending '\"'" );
		} else break;
	}

	// Check that there is an *even* number of '\' before it, possibly 0
check_bs:
	int bs = -1;
	while ( msg[bs] == '\\' ) --bs;

	// started at -1, so check for odd (negative is OK)
	if (bs&1) return msg;	// at '"'
	++msg;	// skip over escaped "
	goto finelook;
}

// static
const char* 
Scan::findEndComment( const char msg[], const char* end ) throw (ParseException)
{
	assert( *msg=='(' );	// must point at start

	int count = 1;	// handle nested comments too
	do {
		switch (*++msg)
		{
		case ')':	
			if (--count==0) return msg;
			break;

		case '\\':
			++msg;	// skip over next char
			break;

		case '(':
			++count;	// nested comment
			break;
		}
	} while ( msg<end );
	throw ParseException( "Missing ending ')'", msg );
}

// static
const char*
Scan::findComma( const char msg[], const char* end ) throw (ParseException)
{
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
				return &msg[ni-1];

			case '"':	// !! Skip over ',' in quoted strings !!
			{
				// must skip quoted strings, they may contain ','
				const char *endq = Scan::findEndQuote( &msg[ni], end ) + 1;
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
}

}}	// namespace

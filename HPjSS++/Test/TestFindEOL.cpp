#include "stdafx.h"

// For SSE
#include <emmintrin.h>
#ifdef LINUX
#include <stdint.h>
#endif
#include <stdio.h>

#include "../src/defs.h"

// typedef unsigned uintptr_t;
// #define WINDOWS
// #define LINUX
#define MASK(c) ((c<<24)|(c<<16)|(c<<8)|(c))

//#ifdef __LP64__
#define _MASK64(c) ((c<<56)|(c<<48)|(c<<40)|(c<<32)|(c<<24)|(c<<16)|(c<<8)|(c))
#define MASK64(c) ((unsigned long) _MASK64((unsigned long)c))
//#else
//#define MASK64 MASK
//#endif

static void initBSF();
static const char* findEOL_plain( const char msg[] );
static const char* findEOL_SSE( const char msg[] );
static const char* findEOL_SSE2_32( const char msg[] );

const char* testString = "lkjahfdslkjhasfdlkjhsadflkjhasfduiysaldkjhlsadfkjhlkasjdfhlkasiuy\r\nlkjsdflk";

int main( int argc, char* argv[] )
{
	fprintf( stderr, "\nStarting test sequence...\n" );
	initBSF();
#ifdef LINUX
	// Call each function once to avoid false comparisons
	const char* eol1 = findEOL_plain(testString);
	const char* eol2 = findEOL_SSE(testString);
	const char* eol3 = findEOL_SSE2_32(testString);
	if ( *eol1=='\n' && (eol1 == eol2) && (eol2 == eol3) ) {
		fprintf( stderr, "Functions seem correct" );
	} else {
		fprintf( stderr, "Errors in functions! %c %p %p %p", *eol1, eol1, eol2, eol3 );
		exit(-1);
	}

	const int COUNT = 10000000;
	ts_t startPlain = rdtsc();	
	for (int n=0; n<COUNT; ++n) {
		for (int a=0; a<8; ++a)
			findEOL_plain( &testString[a] );
	}
	ts_t stopPlain = rdtsc();	

	ts_t startSSE = rdtsc();	
	for (int m=0; m<COUNT; ++m) {
		for (int a=0; a<8; ++a)
			findEOL_SSE( &testString[a] );
	}
	ts_t stopSSE = rdtsc();

	ts_t startSSE2 = rdtsc();
	for (int m=0; m<COUNT; ++m) {
		for (int a=0; a<8; ++a)
			findEOL_SSE2_32( &testString[a] );
	}
	ts_t stopSSE2 = rdtsc();

	fprintf( stderr, "\nPlain  : %llu \nSSE    : %llu\nSSE2-32: %llu\n",
			stopPlain-startPlain, stopSSE-startSSE, stopSSE2-startSSE2 );

	int c1 = (stopPlain-startPlain)/(COUNT*8);
	int c2 = (stopSSE-startSSE)/(COUNT*8);
	int c3 = (stopSSE2-startSSE2)/(COUNT*8);
	fprintf( stderr, "\nPer call: Plain  : %u \nSSE    : %u\nSSE2-32: %u\n",
		c1, c2, c3 );
#endif
	return 0;
}



// static const __m128i newlines = 0x0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0Ai128;
// "i128" suffix not supported by VC 2003 or gcc 4.0
#ifdef WINDOWS
__declspec(align(16)) 
#endif
static const unsigned newlines[4] 
#ifdef LINUX
__attribute__((aligned(16)))
#endif
= {	0x0A0A0A0A, 0x0A0A0A0A, 0x0A0A0A0A, 0x0A0A0A0A }; // '\n' char, 16 times

#define NEWLINES *((__m128i*) newlines)

static const char* findEOL_plain( const char msg[] )
{
	/* First time, instead of jumping into the alignment-bumps:
	uintptr_t misal = ((uintptr_t)msg) & (sizeof(uintptr_t)-1);
	uintptr_t *chk1 = (uintptr_t*) (((uintptr_t)msg) & ~(sizeof(uintptr_t)-1));
	if ( (*chk1 - (MASK64(0x11)<<(8*misal)) & MASK64(0x80)) == 0 ) {
		msg = (const char*) (chk1+1);	// now aligned
		goto aligned_loop;
	}*/

	//static const void* labels[8] = { &&L0, &&L1, &&L2, &&L3
	// , &&L4, &&L5, &&L6, &&L7 
	//};

// #define L(n) __asm__ __volatile__( ".align 16\n" ); L##n
#define L(n) case n

	do {
		// Check for 4 or 8 byte align
	finelook:
		switch( ((uintptr_t)msg) & (sizeof(uintptr_t)-1) ) 
		// goto *labels[ ((uintptr_t)msg) & /* (sizeof(uintptr_t)-1)*/ 7 ];
		{
		L(1): if (*msg != '\n') ++msg; else break;	// fall through
		L(2): if (*msg != '\n') ++msg; else break;	// fall through
		L(3): if (*msg != '\n') ++msg; else break;	// fall through
	#ifdef __LP64__
		L(4): if (*msg != '\n') ++msg; else break;	// fall through
		L(5): if (*msg != '\n') ++msg; else break;	// fall through
		L(6): if (*msg != '\n') ++msg; else break;	// fall through
		L(7): if (*msg != '\n') ++msg; else break;	// fall through
	#endif

		L(0): if (*msg != '\n') {
				do {
					register uintptr_t chk = *((uintptr_t*)msg);
					if ( ((chk-0x1111111111111111)&0x8080808080808080) == 0 ) {	
						msg += 8;
					} else if (*msg!='\n') {
						++msg;
						goto finelook;
					} else break;
				} while (1);
			} else break;
		}
	} while ( *++msg==' ' || *msg == '\t' );
	return msg-1;

// if 'msg' starts aligned, we get 8 loops to begin with. But avoiding that requires
// a conditional jump which is not predictable ( ~12.5% taken )

/*
	This performs worse (~800000000 versus ~500000000 for the above)

=======
/*
>>>>>>> 1.6
finelook:
	// XX By iterating from the rear, this may not find the proper EOL
	// But in SIP, the way this function is used, that case should not occur?
	
	unsigned c = sizeof(uintptr_t) - (((uintptr_t) msg ) & (sizeof(uintptr_t)-1));
<<<<<<< TestFindEOL.cpp
	
	// forward iteration: slightly better, but still worse than above
	// for ( unsigned n = 0; n<c; ++n ) {
	for ( unsigned n = c; n!=0; --n ) {
=======
	for ( unsigned n = 0; n<c; ++n ) {
>>>>>>> 1.6
		if ( msg[n] == '\n' ) {
			if ( msg[n+1]!=' ' && msg[n+1]!='\t' ) return msg;
		}
	}
	msg += c;	
	do {
		register uintptr_t chk = *((uintptr_t*)msg);
		if ( ((chk-MASK64(0x11))&MASK64(0x80)) == 0 ) {	
			msg += sizeof(uintptr_t);
		} else goto finelook;
	} while (1);
<<<<<<< TestFindEOL.cpp
*/
}

/**
 * Lookup table for 'bsf' (bit scan first)
 * The asm instruction is horribly inefficient
 */
#ifdef WINDOWS
__declspec(align(0x1000)) 
#endif
static unsigned char first_bit_set[0x10000] 
#ifdef LINUX
__attribute__((aligned(0x1000)))
#endif
= { 0, };

static void initBSF() {
	for (int b=1; b<16; ++b) {
		int val = 1 << b;
		for (int i=val; i<0x10000; i += val) {
			first_bit_set[i] = b;
		}
	}
}


static const char* findEOL_SSE( const char msg[] )
{
	const uintptr_t alignmask = ((-1L)<<4);	// 16-byte aligned
	char c;
	do {
		__m128i *p = (__m128i*) (((uintptr_t)msg)&alignmask);	// align, may point before msg 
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
		// At this point, foundbits has 1 of the lower 16 set
		//
/*
	#ifdef WINDOWS
		__asm {
			bsf eax, word ptr foundbits		; // bit-scan-forward: check which bit is set
			mov foundbits, eax
		}
	#elif defined(LINUX)
		__asm__ (
			"bsfw %0,%0"
			: "=r"(foundbits)
			: "0"(foundbits) );
	#endif
*/
		// Profiling shows that without bsf, this code runs 3% faster
		msg = ((const char*) p) + first_bit_set[ foundbits ];
		// msg = ((const char*) p) + bsf( foundbits );
	} while ( (c=*msg++)==' ' || c=='\t' );	// check for continuations
	
	// LOG( E_LEVEL_TRACE, E_MESSAGE, "findEOL returning %.*s", 20, msg-10 );
	return msg-1;		// pointing at the '\n' char
}

static const char* findEOL_SSE2_32( const char msg[] )
{
	const uintptr_t alignmask = ((-1L)<<4);	// 16-byte aligned
	char c;
	do {
		__m128i *p = (__m128i*) (((uintptr_t)msg)&alignmask);	// align, may point before msg
		__m128i r = _mm_cmpeq_epi8( *p, NEWLINES );

		// only lower 16 bits, rest 0
		unsigned foundbits = _mm_movemask_epi8(r);
		foundbits &= (0xFFFFFFFF) << (((uintptr_t)msg)&0xF);	// mask out hits before *msg
		while ( foundbits == 0 )
		{
			// Manual unroll by 2: 40% faster
			__m128i m1 = _mm_cmpeq_epi8( p[1], NEWLINES );
			__m128i m2 = _mm_cmpeq_epi8( p[2], NEWLINES );
			foundbits = _mm_movemask_epi8(m1) | (_mm_movemask_epi8(m2) << 16);
			if RARELY(foundbits!=0) { p+=2; break; }
			__m128i m3 = _mm_cmpeq_epi8( p[3], NEWLINES );
			__m128i m4 = _mm_cmpeq_epi8( p[4], NEWLINES );
			foundbits = _mm_movemask_epi8(m3) | (_mm_movemask_epi8(m4) << 16);
			p += 4;
		}

		//
		// At this point, foundbits has 1 of the 32 set
		//
		msg = ((const char*) (p-1)) + bsf( foundbits );
		/*
		if ( foundbits & 0xffff ) {
			msg = ((const char*) (p-1)) + first_bit_set[ foundbits & 0xffff ];
		} else {
			msg = ((const char*) (p-1)) + first_bit_set[ foundbits>>16 ] + 16;
		}
		*/
	} while ( (c=*msg++)==' ' || c=='\t' );	// check for continuations

	// LOG( E_LEVEL_TRACE, E_MESSAGE, "findEOL returning %.*s", 20, msg-10 );
	return msg-1;		// pointing at the '\n' char
}





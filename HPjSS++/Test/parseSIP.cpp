/*
	fast SIP parsing using SSE2 for gcc 4.x / Visual Studio 2008(32bit/64bit)

	Copyright (C) 2011-2012 Jeroen van Bemmel

	How to compile this file
	g++ parseSIP.cpp -O3 -fomit-frame-pointer -msse4
*/

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <memory.h>
#include <vector>

#ifdef _WIN32
	#include <intrin.h>
	#define ALIGN(x) __declspec(align(x))
	#define bsf(x) (_BitScanForward(&x, x), x)
	#define bsr(x) (_BitScanReverse(&x, x), x)
#else
	#include <xmmintrin.h>
	// SSE4
	#include <nmmintrin.h>
	#define ALIGN(x) __attribute__((aligned(x)))
	#define bsf(x) __builtin_ctz(x)
	#define likely(x)       __builtin_expect((x),1)
	#define unlikely(x)     __builtin_expect((x),0)
#endif

void parseSIPSSE2( const char* m )
{
   assert((reinterpret_cast<size_t>(m) & 31) == 0);
   const char* prevhdr = 0;
   __m128i c16 = _mm_set1_epi8('\n');   // look for newline character
   for (;;) {
      __m128i x = *(const __m128i*)&m[0];
      __m128i y = *(const __m128i*)&m[16];
      __m128i a = _mm_cmpeq_epi8(x, c16);
      __m128i b = _mm_cmpeq_epi8(y, c16);
      unsigned long mask = (_mm_movemask_epi8(b) << 16) | _mm_movemask_epi8(a);
      const char* hdr = m;
      while ( unlikely(mask) ) {
         unsigned int index = bsf(mask);
         hdr += index + 1;      // skip '\n' character
         if ( likely(prevhdr!=0) ) switch (*hdr) {
            case '\r': return;    // end-of-headers, double CRLF
            case '\t': case ' ':  // continuation
	      hdr = prevhdr;
	      break;
            default:
              fprintf( stderr, "\nHeader: %.*s", hdr - prevhdr - 2, prevhdr );
         }
         prevhdr = hdr;
         mask >>= index;  // dont do >> (index+1), fails if index==31
	 mask >>= 1;
      }
      m += 32;
   }
}

// Better version: no alignment restrictions, higher performance
void parseSIPSSE2_2( const char* m ) {
	const uintptr_t alignmask = ((-1L)<<4);	// 16-byte aligned
	__m128i *p = (__m128i*) (((uintptr_t)m)&alignmask);	// align, may point before msg
	__m128i eols = _mm_set1_epi8('\n');   // look for newline character
	__m128i r = _mm_cmpeq_epi8( *p, eols );

	// only lower 16 bits, rest 0
	unsigned foundbits = _mm_movemask_epi8(r);
	foundbits &= (0xFFFFFFFF) << (((uintptr_t)m)&0xF);	// mask out hits before *msg

	while ( foundbits == 0 )
	{
		r = _mm_cmpeq_epi8( p[1], eols );
		foundbits = _mm_movemask_epi8(r);
		++p;
	}

	unsigned int index = bsf(foundbits);	// 0..15
	const char* eol = ((const char*)p) + index;

	const char* hdrstart = eol + 1;

	// Deal with any headers < 16 bytes right after first line!
	foundbits >>= (index+1);
	if RARELY( foundbits ) goto check_bits;

	for (;;) {
		do {
			r = _mm_cmpeq_epi8( p[1], eols );
			foundbits = _mm_movemask_epi8(r);
			if ( foundbits!=0 ) { p+=1; break; }
			r = _mm_cmpeq_epi8( p[2], eols );
			foundbits = _mm_movemask_epi8(r);
			if ( foundbits!=0 ) { p+=2; break; }
			r = _mm_cmpeq_epi8( p[3], eols );
			foundbits = _mm_movemask_epi8(r);
			p += 3;
		} while ( foundbits==0 );
		eol = (const char*) p;
check_bits:
		do {
		   index = bsf(foundbits);
		   eol += index + 1;	// point after '\n' character
		   if LIKELY(*eol!=' '&&*eol!='\t') {	// skip continuations
		      fprintf( stderr, "\nHeader: %.*s", eol - hdrstart - 2, hdrstart );
		      if RARELY( *eol == '\r' ) { // end-of-headers, double CRLF
		         // ctxt.parsedUntil = eol;
		         return;
		      }
		      hdrstart = eol;	// move to next hdr
		   }
		   foundbits >>= (index+1);	// shift by 1..16
	   	} while ( foundbits );
	}
}

void parseSIPSSE4( const char* m )
{
   const char* prevhdr = 0;
   const __m128i newline = _mm_set_epi8( 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, '\n' );
   const int mode = _SIDD_UBYTE_OPS | _SIDD_CMP_EQUAL_ANY | _SIDD_LEAST_SIGNIFICANT;
   for (;;) {
      unsigned int index = _mm_cmpistri( newline, * reinterpret_cast<const __m128i *>(m), mode );
      if ( unlikely(index<16) ) {
         m += index + 1;        // skip '\n' character
         const char* hdr = m;
         if ( likely(prevhdr!=0) ) switch (*m) {
            case '\r': return;    // end-of-headers, double CRLF
            case '\t': case ' ':  // continuation
              continue;
            default:
              fprintf( stderr, "\nHeader: %.*s", hdr - prevhdr - 2, prevhdr );
         }
         prevhdr = hdr;
      } else m += 16;
   }
}


int main()
{
	const char* testSIP = "INVITE sip:bob@biloxi.com SIP/2.0\r\n"
"Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n"
"Max-Forwards: 70\r\n"
"To: Bob <sip:bob@biloxi.com>\r\n"
"From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n"
"Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n"
"CSeq: 314159 INVITE\r\n"
"Contact: <sip:alice@pc33.atlanta.com>\r\n"
"s:\r\n"
"s:\r\n"
"WWW-Authenticate: Digest\r\n"
" username=\"xyz\"\r\n"
"Content-Type: application/sdp\r\n"
"Content-Length: 5\r\n"
"\r\n"
"12345";
	
	char* buf = (char*) malloc( 512 );
	buf = (char*) (((int)buf)&~31); 	// assumption: aligned by 32 bytes
	strcpy( buf, testSIP );
            fprintf( stderr, "\nLength of SIP message: %d", strlen(buf) );
	parseSIPSSE2( buf );
	parseSIPSSE4( buf );
	return 0;
}
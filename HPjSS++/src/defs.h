#ifndef DEFS_H
#define DEFS_H

// some types
typedef unsigned char u8;

// Note: little-endian
#define U2(c1,c2) ((unsigned short)((c2)<<8)|(c1))
#define U4(c1,c2,c3,c4) ((unsigned)(((c4)<<24)|(c3)<<16)|((c2)<<8)|(c1))
#define U8(c1,c2,c3,c4,c5,c6,c7,c8) ((long)((((long)U4(c5,c6,c7,c8))<<32)|(long)U4(c1,c2,c3,c4)))

#define EQ2(p,c1,c2) ((*(unsigned short*)(p))==U2(c1,c2))
#define EQ3(p,c1,c2,c3) (((*(unsigned*)(p))&0x00FFFFFF)==U4(c1,c2,c3,0))
#define EQ4(p,c1,c2,c3,c4) ((*(unsigned*)(p))==U4(c1,c2,c3,c4))
#define EQ4I(p,c1,c2,c3,c4) (((*(unsigned*)(p))|0x20202020)==U4(c1|0x20,c2|0x20,c3|0x20,c4|0x20))
#define U4c(p)(*(unsigned*)(p))
#define EQ3I(p,c1,c2,c3) (((*(unsigned*)(p))&0x00DFDFDF)==U4(c1&~0x20,c2&~0x20,c3&~0x20,0))

#ifdef __LP64__
// works best if p is aligned...
#define EQ5(p,c1,c2,c3,c4,c5)			(((*(long*)(p))&0x000000ffffffffffL)==U8(c1,c2,c3,c4,c5,0,0,0))
#define EQ6(p,c1,c2,c3,c4,c5,c6)		(((*(long*)(p))&0x0000ffffffffffffL)==U8(c1,c2,c3,c4,c5,c6,0,0))
#define EQ7(p,c1,c2,c3,c4,c5,c6,c7)		(((*(long*)(p))&0x00ffffffffffffffL)==U8(c1,c2,c3,c4,c5,c6,c7,0))
#define EQ8(p,c1,c2,c3,c4,c5,c6,c7,c8)	((*(long*)(p))==U8(c1,c2,c3,c4,c5,c6,c7,c8))
#else
#define EQ5(p,c1,c2,c3,c4,c5)			(EQ4(p,c1,c2,c3,c4) && (*((p)+4)==c5))
#define EQ6(p,c1,c2,c3,c4,c5,c6)		(EQ4(p,c1,c2,c3,c4) && EQ2(p+4,c5,c6))
#define EQ7(p,c1,c2,c3,c4,c5,c6,c7)		(EQ4(p,c1,c2,c3,c4) && EQ3(p+4,c5,c6,c7))
#define EQ8(p,c1,c2,c3,c4,c5,c6,c7,c8)	(EQ4(p,c1,c2,c3,c4) && EQ4(p+4,c5,c6,c7,c8))
#endif

#define LINUX

#include <stdint.h>
#include <unistd.h>

// Siptrans uses this value, 144 when 'PSOS' is defined
#define DEFAULT_THREAD_PRIORITY 33

typedef unsigned long long ts_t;

#ifndef __SYMBIAN32__
static inline ts_t rdtsc(void)
{
	ts_t x;

#ifdef __LP64__
	// on 64-bit, this uses just %rax. "kA" might also work
	__asm__ __volatile__( "rdtsc" : "=a" (x) : : "edx" );
#else
	__asm__ __volatile__( "rdtsc" : "=A" (x) );
#endif
	return x;
}
#endif

extern long yieldCount;

#define STRNICMP strncasecmp
#define SNPRINTF snprintf
#define SLEEP(ms) usleep( ms*1000 )
#define YIELD() do { ++yieldCount; sched_yield(); } while (0)
#define bsf(x) __builtin_ctz(x)

#ifndef FASTCALL
#define FASTCALL
#endif
#ifndef CALLBACK
#define CALLBACK
#endif
#define REGPARM(x) __attribute__((regparm(x)))
#define RARELY(x) (__builtin_expect(x,0))
#define LIKELY(x) (__builtin_expect(x,1))
#define PER_THREAD __thread
#define ABSTRACT

#define RESTRICT __restrict

/*
#define VOID void
#define PVOID void*
#define LONG long
#define SOCKET int
*/

#define INVALID_SOCKET (-1)
#define SOCKET_ERROR   (-1)
#define ERRNO errno
#define CLOSE_SOCKET ::close


#define MASK(c) ((c<<24)|(c<<16)|(c<<8)|(c))

#ifdef __LP64__
#define _MASK64(c) ((c<<56)|(c<<48)|(c<<40)|(c<<32)|(c<<24)|(c<<16)|(c<<8)|(c))
#define MASK64(c) ((unsigned long) _MASK64((unsigned long)c))
#else
#define MASK64 MASK
#endif

#endif

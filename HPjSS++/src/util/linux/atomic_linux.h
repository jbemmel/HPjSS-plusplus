#ifndef ATOMIC_LINUX_H
#define ATOMIC_LINUX_H

#ifndef ASM_NO_LOCK
#define LOCK "lock ; "
#else
#define LOCK ""
#endif

#define __xg(x) ((volatile long*)(x))

static inline unsigned CMPXCHG( volatile void* dest, 
	unsigned newValue, unsigned comp ) {

	// adapted from Linux 2.6 kernel asm-i386/system.h
	unsigned prev;

	__asm__ __volatile__(
		LOCK "cmpxchgl %k1,%2"	// %k1 (probably) means: use 32-bit variant of 64-bit reg
		: "=a"(prev)
		: "r"(newValue), "m"(*__xg(dest)), "0"(comp)
		: "memory");

	return prev;
}


static inline void* CMPXCHG_PTR( void* volatile * dest, 
								void* newValue, void* comp ) {

	void* prev;

	__asm__ __volatile__(
#ifdef __LP64__
		LOCK "cmpxchgq %1,%2"	// changed from 'cmpxchgl', .s looks ok
#else
		LOCK "cmpxchgl %1,%2"
#endif
		: "=a"(prev)
		: "r"(newValue), "m"(*__xg(dest)), "0"(comp)
		: "memory");

	return prev;
}

/**
 * Atomically replaces a 32-bit value with another value
 * @param ptr - pointer to value to replace
 * @param x   - new value
 * @return original value of *ptr
 */
static inline unsigned XCHG( volatile void* ptr, unsigned x ) {

	/* works, this is what Windows InterlockedExchange does
	unsigned long prev;
	__asm__ __volatile__(
		"\n1:\t"
		"movl (%3), %%eax\n\t"
		LOCK "cmpxchg %2,(%3)\n"
		"jnz 1b\n"
		: "=a"(prev), "=r"(ptr)
		: "r"(x), "1"(ptr)
		: "memory" );
	return prev;
	*/

	// taken from asm-x86_64/system.h
	__asm__ __volatile__(
		"xchgl %k0,%1"				// "implicitly behaves as "LOCK"
		: "=r"(x)
		: "m"(*__xg(ptr)), "0"(x)
		: "memory");
	return x;
}

/**
 * Atomically replaces a pointer with another pointer
 * @param dest - pointer to the pointer to be replaced
 * @param src  - pointer value to replace it with
 * @return initial value at *dest
 */
static inline void* XCHG_PTR( void* volatile * ptr, void* x ) {
	// taken from asm-x86_64/system.h
	__asm__ __volatile__(
#ifdef __LP64__
		"xchgq %0,%1"			// "implicitly behaves as "LOCK"
#else
		"xchgl %0,%1"			// "implicitly behaves as "LOCK"
#endif
		: "=r"(x)
		: "m"(*__xg(ptr)), "0"(x)
		: "memory");
	return x;
}

static inline int ATOMIC_INC( volatile int* i ) {
	int tmp = 1;
	__asm__ __volatile__(
LOCK	"xaddl %k0,%1"
		: "=r"(tmp)
		: "m"(*i), "0"(tmp)
		: "memory");
	return tmp+1;
}

static inline int ATOMIC_DEC( volatile int* i ) {
	int tmp = -1;
	__asm__ __volatile__(
LOCK	"xaddl %k0,%1"
		: "=r"(tmp)
		: "m"(*i),"0"(tmp)
		: "memory");
	return tmp-1;
}

static inline void ATOMIC_INC_NORET( volatile int* i ) {
	__asm__ __volatile__(
 		LOCK "incl (%0)"
 		:
 		: "r"(i) );	// "memory" clobbered? linux doesn't add this
}

static inline void ATOMIC_DEC_NORET( volatile int* i ) {
	__asm__ __volatile__(
 		LOCK "decl (%0)"
 		:
 		: "r"(i) );	// "memory" clobbered? linux doesn't add this
}

#endif

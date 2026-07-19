#ifndef ATOMICSTACK_H
#define ATOMICSTACK_H

#include "atomic.h"
#include "crit_section.h"

// XXX Needed - on Linux threads hang in pop()!
#define SAFE
// #define HAVE_WINXP

/**
 * Namespace for utility classes and functions
 */
namespace util {

/// Represents an item on the stack. Used by derivation
struct StackItem {
	StackItem* volatile next;

	inline StackItem() : next(0) {}
};

/**
 * An utility class that provides a non-blocking atomic stack
 *
 * Note: the way this data structure is used in this implementation,
 * it is not necessary to always return the top item; it is sufficient to
 * return *an* item. So concurrency could be improved by eg having N
 * stacks, or in some other way select a random item
 */
class AtomicStack
{
#ifndef HAVE_WINXP
	union {
		StackItem *top;
		void* volatile v_top;
	};

	// XX Not sure if impl is correct, safe impl
#ifdef SAFE
	CrititalSection crit;
#endif

#else
	SLIST_HEADER top;
#endif
	volatile int nItems;

public:
	inline AtomicStack() : nItems(0) {
#ifdef HAVE_WINXP
		::InitializeSListHead( &top );
#else
		top = 0;
#endif
	}

#ifndef HAVE_WINXP
	inline ~AtomicStack() {
#ifdef SAFE
		crit.enter();
#endif
		// assert( !top );
		top = 0;
#ifdef SAFE
		crit.leave();
#endif
	}
#endif

	inline void push( StackItem *i ) {
		
		assert( i->next == 0 );

#ifdef HAVE_WINXP
		// Only available on Win XP
		InterlockedPushEntrySList( &top, (PSLIST_ENTRY) i );
#else
#ifdef SAFE
		crit.enter();
		i->next = top;
		top = (StackItem*) i;
		crit.leave();
#else
		StackItem *curTop;
		do {
			curTop = top;
			i->next = (StackItem*) ((uintptr_t) curTop & ~3);
		} while RARELY( CMPXCHG_PTR( &v_top, i, curTop ) != curTop );
#endif
#endif

#if 1
		ATOMIC_INC_NORET( &nItems );	// expensive, 'lock'
#else
		++nItems;	// not synced, 
#endif
	}

	/*
	 * Note: The "ABA" problem may arise here. Reduce likeliness by adding
	 * 2-bit counter in lowest 2 bits (assuming pointers are 4-byte aligned)
	 */
	inline StackItem* pop() {

#ifdef HAVE_WINXP
		StackItem* oldTop = (StackItem*) ::InterlockedPopEntrySList( &top );
		if (oldTop==0) return 0;
#else
#ifdef SAFE
		crit.enter();
		StackItem* oldTop = top;
		top = oldTop ? (StackItem*) oldTop->next : 0;
		crit.leave();
		if (oldTop==0) return 0;
#else
		StackItem *oldTop;
		StackItem *newTop;
		do {
			oldTop = (StackItem*) ((uintptr_t)top & ~3);
			if (oldTop!=0) {
				// XX not safe when stackitems are deleted after 
				// being popped, and subject to ABA problem!
				newTop = oldTop->next;
			} else return 0;	// empty stack
		} while RARELY( CMPXCHG_PTR( &v_top, 
			(void*) ((uintptr_t) newTop | (nItems&3)), oldTop ) != oldTop );
#endif
#endif
		// cleanup
		oldTop->next = 0;
		
#if 1
		ATOMIC_DEC_NORET( &nItems );	// expensive, 'lock'
#else
		--nItems;
#endif
		return oldTop;
	}

	/**
	 * Returns the "approximate" number of items on the stack.
	 * Approximate, because the snapshot may not be accurate due 
	 * to parallel updates
	 */
	inline unsigned getApproximateSize() const { return nItems; }
};

}	// namespace

#endif

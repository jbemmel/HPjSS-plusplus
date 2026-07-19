#ifndef FIFOQUEUE_H
#define FIFOQUEUE_H

#include "defs.h"
#include "atomic.h"
#include "sync_event.h"

namespace util {

struct QueueItem {
	QueueItem* volatile next;

	inline QueueItem() : next(0) {}
};

/**
 * A 2-thread safe FIFO Queue, ie 1 thread adds, another thread removes
 */
class FIFOQueue
{
	QueueItem dummy;	// head
	union {
		QueueItem* tail;
		void* volatile v_tail;
	};
	SyncEvent notEmpty;

public:
	inline FIFOQueue() : tail(&dummy) 
	{
		dummy.next = &dummy;
		notEmpty.init();
	}

	// Adds an item at the tail. Can be used by several thread concurrently
	inline void add( QueueItem &i ) {
		i.next = &dummy;
		
		QueueItem * volatile t;
		do {
			t = (QueueItem *) v_tail;
			t->next = &i;
		} while (CMPXCHG_PTR( &v_tail, &i, t ) != t);	// if tail==t, set tail=&i

		notEmpty.signal();
	}

	// Removes a queue item from the head. Only safe when used by a single thread(!)
	inline QueueItem* remove() {
		QueueItem * volatile i;		
		
		do {
			i = dummy.next;
			if ( i == &dummy || (i==0) ) {	// i==0 occurrs!
				notEmpty.wait();
			} else break;
		} while (1);

		// Cannot occur concurrently with add() even when v_tail == &dummy (ie empty list)
		// 
		dummy.next = i->next;

		i->next = 0;
		CMPXCHG_PTR( &v_tail, &dummy, i );	// if tail==i, set tail=&dummy
		assert( i != &dummy );
		return (QueueItem*) i;
	}

};


}

#endif

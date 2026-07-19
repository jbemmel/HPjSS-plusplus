#line 1 "TimerFactory.cpp"

#include "StdAfx.h"
#include "TimerFactory.h"
#include "exceptions.h"

namespace util {

using namespace SIP;

TimerFactory::~TimerFactory(void)
{
	assert( !hTimer );
}

static volatile int parallelRuns = 0;

void
TimerFactory::onTimer()
{

	// LOG( E_LEVEL_TRACE, E_GENERAL, "onTimer clock()=%d", clock() );

	// Avoid parallel timer runs, cannot happen on Linux
#ifndef LINUX
	if ( ATOMIC_INC( &parallelRuns ) > 1 ) {
		TraceEx( "Parallel timer run detected, skipping interval... (means timer processing >200ms)" );
		return;
	}
#endif

	m_crit.enter();

// again:
	curTick = (curTick+1) % MAX_INTERVALS;
	TimerListEntry head( timers[ curTick ] );
	timers[ curTick ].clearListHead();	

	while (Timer *next = (Timer*) head.next)
	{
		if ((head.next = next->next)) {
			head.next->prev = &head;
		}
		next->clear();
		// TraceEx( "fire timer: %p", next );

		if ((--next->longIntervals > 0) && (hTimer)) {				
			timers[ curTick ].addTimer( *next );
		} else {
			m_crit.leave();
			try {
				// LOG( E_LEVEL_TRACE, E_GENERAL, "executeTimer(%p)", next );
				next->execute();
			} catch (std::runtime_error &r) {	// also catch structured exceptions here, need /EHa ? does not seem like it
				TraceEx( "Uncaught exception: %s", r.what() );
			} catch (...) {
				TraceEx( "Uncaught exception" );
			}
			m_crit.enter();
		}		
	}
	
#ifndef LINUX
	//
	// Don't do this! Can lead to all sorts of RACE conditions, timers firing
	// quickly in succession causing back-2-back retransmissions
	//
	// Better to skip
	XCHG( (volatile unsigned*) &parallelRuns, 0 );

	//
	//if (--parallelRuns > 0) {
	//	TraceEx( "Catching up with parallel timer run..." );
	//	goto again;
	//}
#endif
	m_crit.leave();
}

/**
 * Adds timers in LIFO order. FIFO might be slightly better, but 
 * then Cancel is more complicated (it needs a tail ptr that must
 * be updated in Cancel)
 *
 * Timers are added just after the head of the appropriate interval chain
 */
void
TimerFactory::setTimer( Timer &t, unsigned ms )
{
	assert( ms >= TIMER_INTERVAL_MS );	// smaller intervals wont work
	assert( ms < 24*60*60*1000 );
	assert( t.isStopped() );

	// LOG( E_LEVEL_TRACE, E_GENERAL, "setTimer(%p) to %u", &t, ms );

	// Check if stopped, if so fire it now?
	if (hTimer==0) {
		TraceEx( "Not accepting new timer..." );
		// t.execute();
		return;
	}

	// LOG( E_LEVEL_TRACE, E_GENERAL, "setTimer: %p ms=%d", &t, ms );
	t.longIntervals = 1 + (ms/(TIMER_INTERVAL_MS*(MAX_INTERVALS+1)));
	m_crit.enter();

	//
	// 500 ms -> 3*200
	// 1 sec  -> 5
	// 2 sec  -> 10
	// 4 sec  -> 20
	unsigned index = (curTick + (ms+TIMER_INTERVAL_MS/2)/TIMER_INTERVAL_MS ) % MAX_INTERVALS;
	TimerListEntry *head = &timers[index];
	head->addTimer( t );		
	m_crit.leave();
}

void
TimerFactory::cancelTimer( Timer &t )
{
	
	// LOG( E_LEVEL_TRACE, E_GENERAL, "cancelTimer(%p)", &t );

	// must not be called for head of list
	assert( t.prev != &t );

	// TraceEx( "cancelTimer: %p", &t );
	m_crit.enter();

	// TODO: to avoid RACE with timer thread, could set prev atomically, 
	// and abort when 0
	if (t.prev) {
		if ((t.prev->next = t.next)) {
			t.next->prev = t.prev;
			t.next = 0;
		}
		t.prev = 0;
	} else {
		assert( t.next == 0 );
	}
	m_crit.leave();
}

}	// namespace

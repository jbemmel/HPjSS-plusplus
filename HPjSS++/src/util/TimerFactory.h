#ifndef TIMERFACTORY_H
#define TIMERFACTORY_H

#include "crit_section.h"
#include "defs.h"

#ifdef LINUX
#include <time.h>
#include <signal.h>
#endif

// Using this in initializer
#ifdef WINDOWS
#pragma warning(disable:4355)
#endif

namespace util {

typedef void (CALLBACK *timerFunc) ( void* _this );

class TimerListEntry
{
	friend class TimerFactory;

	TimerListEntry *next, *prev;

	inline TimerListEntry( const TimerListEntry& e )
		: next(e.next), prev(this) {}

protected:
	inline TimerListEntry() : next(0), prev(this) {}

	inline void clear() {
		next=0;
		prev=0;
	}

	inline void clearListHead() {
		next=0;
		assert( prev==this );
	}

	inline void addTimer( TimerListEntry& t ) {

		// only called for head of list
		assert( this->prev == this );

		// add LIFO, for more efficient cancel
		if ( (t.next = this->next) ) {
			this->next->prev = &t;
		}
		t.prev = this;
		this->next = &t;
	}

public:
	inline bool isStopped() const {
		return next==0 && (prev==0||prev==this);
	}
};

class Timer : public TimerListEntry
{
	friend class TimerFactory;

	timerFunc callback;
	void* data;
	int longIntervals;	// for long timers

	inline void execute() {
		callback( data );
	}

public:
	inline Timer( timerFunc cb, void *d ) : callback(cb), data(d) {
		clear();	// override list head setting
	}

#ifdef _DEBUG
	inline ~Timer() {
#ifndef FIX_CRASH_AT_SHUTDOWN
		assert( isStopped() );
#endif
	}
#endif

	// allow reuse of timers
	inline void setCallback( timerFunc f ) {
		this->callback = f;
	}

	inline timerFunc getCallback() const { return callback; }
};

/**
 * A specialized timer facility for SIP transaction timers
 *
 * I tried using Windows' 'CreateTimerQueueTimer' and friends, which are supposedly
 * the most scalable timers available, but it failed hopelessly. At one point 50% CPU
 * was spent looping to insert timers, not a pretty sight
 *
 * SIP timers come in fixed intervals, 500ms being the smallest (when following RFC3261)
 */
class TimerFactory
{
// Timer period in ms
#define TIMER_INTERVAL_MS 200

// Max. number of intervals, 32 seconds = 32*(1000/200)=160
#define MAX_INTERVALS 160

	/**
	 * Using [maxIntervals] entries, advancing the clock each [timerIntervalMs]
	 */
	TimerListEntry timers[ MAX_INTERVALS ];

	/**
	 * (for now) critical section to protect insertions
	 */
	util::CrititalSection m_crit;

	/**
	 * Current time, 0..NTIMERS-1, incremented each TIMER_INTERVAL_MS
	 */
	unsigned curTick;

#ifdef WINDOWS

	/**
	 * Handle of timer or thread(on WinCE)
	 */
	void* hTimer;

#ifdef _WIN32_WCE
	static DWORD WINAPI ThreadProc( LPVOID _this );
#else
	static VOID CALLBACK onTimer( PVOID _this, BOOLEAN );
#endif
#endif

#ifdef LINUX
	pthread_t hTimer;
	bool running;

	static void* timerThread( void* thisPtr );
	static void notifyFunction( sigval_t val );
#endif

	void onTimer();

public:
	TimerFactory();

	// Stops all timers (call before shutdown)
	void stop();

	~TimerFactory(void);

	void setTimer( Timer& t, unsigned ms );
	void cancelTimer( Timer& t );
};

}	// namespace

#endif

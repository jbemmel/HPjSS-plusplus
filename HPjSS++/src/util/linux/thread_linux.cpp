#include "StdAfx.h"
#include <pthread.h>
#include "thread_linux.h"

namespace util {

#define CHECK_ERR(s) if (err!=0) LOG( E_LEVEL_CRITICAL, E_GENERAL, "Error: %d in " s, err )

pthread_t 
createThread( void *(*start_routine)(void*), void* arg, int priority ) throw (SIP::IOException)
{

	//
	// Create a new thread using the given attributes. Signal mask is inherited from this
	// thread
	//
	pthread_attr_t atts;
	int err = pthread_attr_init( &atts );	// default valuesA
	CHECK_ERR("pthread_attr_init");

	// stop needs join
	// err = pthread_attr_setdetachstate(&atts, PTHREAD_CREATE_JOINABLE);
	// CHECK_ERR;

	// Linux does not support anything else, but some platforms do
	err = pthread_attr_setscope( &atts, PTHREAD_SCOPE_SYSTEM);
	CHECK_ERR("pthread_attr_setscope");

	// we need a large stack, TODO larger?
	err = pthread_attr_setstacksize(&atts, 0x8000);	
	CHECK_ERR("pthread_attr_setstacksize");

#ifdef SET_THREAD_PRIORITY
	// using this, pthread_create() returns EPERM when not running as root
	err = pthread_attr_setinheritsched( &atts, PTHREAD_EXPLICIT_SCHED );
	CHECK_ERR("pthread_attr_setinheritsched");

	// real-time, round-robin, only allowed for su
	// pthread_attr_setschedpolicy(&atts,SCHED_RR); 

	struct sched_param sp;
	memset( &sp, 0, sizeof(sp) );
	err = pthread_attr_getschedparam(&atts, &sp);
	CHECK_ERR("pthread_attr_getschedparam");

	// Set priority higher than app threads, but lower than IO threads?
	// Or perhaps better higher (+2)
	sp.sched_priority = priority;

/* #ifdef _POSIX_THREAD_SPORADIC_SERVER
#ifdef SCHED_SPORADIC
	sp.sched_ss_low_priority = DEFAULT_THREAD_PRIORITY - 4;
	sp.sched_ss_init_budget.tv_nsec = TIMER_INTERVAL_MS * 1000000;	// ns 
	sp.sched_ss_repl_period.tv_nsec = TIMER_INTERVAL_MS * 1000000;	// ns 
	
	// not sure how this works...
	sp.sched_ss_max_repl = 1;

	err = pthread_attr_setschedpolicy( &atts,  SCHED_SPORADIC);
	CHECK_ERR;
#else
*/
	err = pthread_attr_setschedpolicy( &atts,  SCHED_FIFO );
	CHECK_ERR("pthread_attr_setschedpolicy");

	err = pthread_attr_setschedparam(&atts, &sp);
	CHECK_ERR("pthread_attr_setschedparam");
#endif	// SET_THREAD_PRIORITY

	pthread_t newThread;
	err = pthread_create( &newThread, &atts, start_routine, arg );
	if (err!=0) {
	  LOG( E_LEVEL_WARNING, E_GENERAL, 
		  "Unable to create FIFO thread (need to be root): %d", err );
	  LOG( E_LEVEL_WARNING, E_TRANSPORT, 
		  "Switching to regular priority for timerthread", err );
	  err = pthread_attr_setinheritsched( &atts, PTHREAD_INHERIT_SCHED );
	  CHECK_ERR("pthread_attr_setinheritsched");
	  err = pthread_create( &newThread, &atts, start_routine, arg );
	  CHECK_ERR("pthread_create");
	}
	pthread_attr_destroy( &atts );
	if (err==0) {
		assert(newThread);
		return newThread;
	} else {
		throw SIP::IOException( "Unable to create thread" );
	}
}

}	// namespace

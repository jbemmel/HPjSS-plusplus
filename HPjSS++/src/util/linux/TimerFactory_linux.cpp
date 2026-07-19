#include "StdAfx.h"
#include "../TimerFactory.h"
#include "exceptions.h"

#include <errno.h>
#include <signal.h>
#include <sys/unistd.h>		// cygwin

#include "transport/RxContext.h"
#include "transport/TxContext.h"

#ifndef CYGWIN
namespace SIP {
  namespace impl {
    class RxContext;
	class TxContext;
    extern __thread RxContext* perThreadRxContext;
    extern __thread TxContext* perThreadTxContext;
  }
}
#endif

namespace util {

using SIP::IOException;		// is actually in the wrong namespace

// static int TIMER_SIGNAL;

#define CHECK_ERR if (err!=0) LOG( E_LEVEL_CRITICAL, E_TRANSPORT, "Error: %d", err )

TimerFactory::TimerFactory(  ) 
: curTick(0), running(true)
{
	// TIMER_SIGNAL = SIGRTMIN;	// may vary depending on when called!
	// TIMER_SIGNAL = SIGALRM;	// default, but cumbersome

//
	// Create a new thread using the given attributes. Signal mask is inherited from this
	// thread, but specifically set below
	//
	pthread_attr_t atts;
	int err = pthread_attr_init( &atts );	// default valuesA
	CHECK_ERR;

	// stop needs join
	err = pthread_attr_setdetachstate(&atts, PTHREAD_CREATE_JOINABLE);
	CHECK_ERR;

	// Linux does not support anything else, but some platforms do
	err = pthread_attr_setscope( &atts, PTHREAD_SCOPE_SYSTEM);
	CHECK_ERR;

	// we need a large stack, TODO larger?
	err = pthread_attr_setstacksize(&atts, 0x8000);	
	CHECK_ERR;

#ifdef SET_THREAD_PRIORITY
	// using this, pthread_create() returns EPERM when not running as root
	err = pthread_attr_setinheritsched( &atts, PTHREAD_EXPLICIT_SCHED );
	CHECK_ERR;

	// real-time, round-robin, only allowed for su
	// pthread_attr_setschedpolicy(&atts,SCHED_RR); 

	struct sched_param sp;
	memset( &sp, 0, sizeof(sp) );
	err = pthread_attr_getschedparam(&atts, &sp);
	CHECK_ERR;

	// Set priority higher than app threads, but lower than IO threads?
	// Or perhaps better higher (+2)
	sp.sched_priority = DEFAULT_THREAD_PRIORITY + 2;

// #ifdef _POSIX_THREAD_SPORADIC_SERVER
#ifdef SCHED_SPORADIC
	sp.sched_ss_low_priority = DEFAULT_THREAD_PRIORITY - 4;
	sp.sched_ss_init_budget.tv_nsec = TIMER_INTERVAL_MS * 1000000;	// ns 
	sp.sched_ss_repl_period.tv_nsec = TIMER_INTERVAL_MS * 1000000;	// ns 
	
	// not sure how this works...
	sp.sched_ss_max_repl = 1;

	err = pthread_attr_setschedpolicy( &atts,  SCHED_SPORADIC);
	CHECK_ERR;
#else
	err = pthread_attr_setschedpolicy( &atts,  SCHED_FIFO);
	CHECK_ERR;
#endif

	err = pthread_attr_setschedparam(&atts, &sp);
	CHECK_ERR;
#endif	// SET_THREAD_PRIORITY

	// create 1(more?) separate thread to wait for time signals
	err = pthread_create( &hTimer, &atts, timerThread, this );
	if (err!=0) {
	  LOG( E_LEVEL_WARNING, E_GENERAL, 
		  "Unable to create FIFO thread (need to be root): %d", err );
	  LOG( E_LEVEL_WARNING, E_TRANSPORT, 
		  "Switching to regular priority for timerthread", err );
	  err = pthread_attr_setinheritsched( &atts, PTHREAD_INHERIT_SCHED );
	  CHECK_ERR;
	  err = pthread_create( &hTimer, &atts, timerThread, this /* argument */ );
	  CHECK_ERR;
	  if (err!=0) {
		  pthread_attr_destroy( &atts );
		  throw IOException( "Unable to create timer thread" );
	  }
	}
	pthread_attr_destroy( &atts );

	pthread_attr_destroy( &atts );
	LOG( E_LEVEL_INFO, E_TRANSPORT, "Timer pthread_create: %d", err );
	assert(hTimer);

	// Dont use these POSIX functions, they add overhead and are cumbersome
/*
	// see http://developers.sun.com/solaris/articles/solaris_linux_app.html#timers for example too

	// Set up timer, using thread-based (not signal based!) notify
	struct sigevent se;
    memset(&se, 0, sizeof(se));
    //
	// problem: need to control signal mask of created threads!
	// Solution: in SIPStackImpl, block all signals for the entire
	// process, before creating any timers or threads!
	//
	// Alas, problem persists. Moving to signals + waiting thread
	//
	// se.sigev_notify = SIGEV_THREAD;
	//
	// pthread uses a global thread for delivering signals
	//
	se.sigev_notify = SIGEV_THREAD;	// SIGEV_THREAD_ID not supported
    // se.sigev_signo = TIMER_SIGNAL;	// default is SIGALRM
    se.sigev_notify_function = notifyFunction;	// doesnt get called
	// se._sigev_un._tid = thread;
    se.sigev_value.sival_ptr = this;	// val

	// TODO: set se.sigev_notify_attributes, perhaps block RT signal?
	//
	// POSIX says: new thread's signalmask is implementation dependent
	// So perhaps should move to a signal-based solution here; can't have 
	// threads that are open to SIGRTMIN
	//
	// Debugging: read the signal mask of the thread in the timer 
	// notifyFunction

    int res = timer_create(CLOCK_REALTIME, &se, &hTimer);
	TraceEx( "timer_create:%d errno=%d", res, errno );
	if (res!=0) throw IOException( "Unable to create timer" );

	// need to start it
	struct itimerspec value;
	memset(&value, 0, sizeof(value));
	value.it_value.tv_nsec = TIMER_INTERVAL_MS * 1000000;	// ns 
	value.it_interval.tv_nsec = TIMER_INTERVAL_MS * 1000000;

	res = timer_settime( hTimer, 0, &value, NULL );
	TraceEx( "timer_settime:%d errno=%d", res, errno );
	if (res!=0) throw IOException( "Unable to start timer" );
*/
}

// static
void* 
TimerFactory::timerThread( void* thisPtr )
{
	TimerFactory* _this = (TimerFactory*) thisPtr;

	// Block all signals except SIGALRM and SIGSEV
	sigset_t sigset;
	sigfillset(&sigset);
	sigdelset(&sigset, SIGALRM );
	sigdelset(&sigset, SIGSEGV );

	int err = pthread_sigmask( SIG_SETMASK, &sigset, NULL );
	assert( err==0 );
	do {
		/*
		int signal = sigwaitinfo( &sigset, &info );	// no timeout
		if (signal == TIMER_SIGNAL) {
			_this->onTimer();
		} else {
			LOG( E_LEVEL_WARNING, E_TRANSPORT | E_LOG_DEBUG, 
				"timer sigwaitinfo error: %d", errno );			
		}
		*/
		// PoSIX says CLOCKS_PER_SEC == 1000000
		clock_t interval = TIMER_INTERVAL_MS * 1000;		
sleepmore:
		clock_t startOfSleep = clock();
		int err = usleep( interval );		// keep it simple!
		if (err!=0) {
			LOG( E_LEVEL_TRACE, E_GENERAL, "TimerThread interrupted" );
			// possibly interrupted, sleep on
			clock_t endOfSleep = clock();
			if ( (endOfSleep - startOfSleep) < interval ) {
				interval -= (endOfSleep - startOfSleep);
				assert( interval < (TIMER_INTERVAL_MS * 1000) );
				goto sleepmore;
			}
		}
		_this->onTimer();
	} while ( _this->running );

	TraceEx( "Timer thread(%x) exiting...", pthread_self() );

	// There is a RxContext here too..
#ifndef CYGWIN
	delete SIP::impl::perThreadRxContext;	// or stack.release, for counting it
	delete SIP::impl::perThreadTxContext;
#endif
	return 0;
}

/* static 
void 
TimerFactory::notifyFunction( sigval_t val )
{

	// Yes, this failed, because blocking of all signals for the 
	// process MUST be done before anything else (and was not)
#if 0
	// check if SIGRTMIN is properly blocked?
	sigset_t mask;
	sigemptyset(&mask);				
	sigaddset(&mask, SIGRTMIN);		// Note: when >1 UDP is used, +1,+2 etc too!
	sigaddset(&mask, SIGIO);		// need this one to detect queue overflow
	pthread_sigmask(SIG_BLOCK, NULL, &mask);
	assert( sigismember(&mask,SIGRTMIN) );
#endif

	// TraceEx( "signalHandler _this=%p", info->si_value.sival_ptr );
	((TimerFactory*)val.sival_ptr)->onTimer();
}
*/

void
TimerFactory::stop()
{
/*
	m_crit.enter();
	// TIMER_SIGNAL = 0;	// this stops the timer thread
	if (hTimer) {
		// could also first stop the timer using timer_settime(0)
		timer_delete( hTimer );
		hTimer = 0;
	}
	m_crit.leave();
*/
	running = false;
	pthread_join( hTimer, NULL );
	// pthread_destroy( hTimer );	does not exist
	hTimer = 0;

	// Fire all timers, don't accept new ones
	TraceEx( "Firing all remaining timers..." );
	for (int t=0; t<MAX_INTERVALS; ++t) {
		this->onTimer();
	}
}

}	// namespace

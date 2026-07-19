#ifndef CRIT_SECTION_LINUX_H
#define CRIT_SECTION_LINUX_H

#include <pthread.h>

// cygwin
#ifndef PTHREAD_MUTEX_FAST_NP
#define PTHREAD_MUTEX_FAST_NP PTHREAD_MUTEX_NORMAL
#endif

namespace util {

/**
 * Portable critical section object
 */
class CrititalSection
{
	pthread_mutex_t mutex;

public:
	inline CrititalSection() {
		pthread_mutexattr_t mutexattr;   // Mutex attribute variable

		pthread_mutexattr_init( &mutexattr );

		// Set the mutex as a recursive mutex
#ifdef DEBUG_MUTEX
		pthread_mutexattr_settype(&mutexattr, PTHREAD_MUTEX_RECURSIVE_NP);
#else
		// not PTHREAD_MUTEX_RECURSIVE_NP
		pthread_mutexattr_settype(&mutexattr, PTHREAD_MUTEX_FAST_NP);
#endif

		// create the mutex with the attributes set
		pthread_mutex_init(&mutex, &mutexattr);

		//After initializing the mutex, the thread attribute can be destroyed
		pthread_mutexattr_destroy(&mutexattr);
	}

	/**
	 * Note: see http://www2.yo-linux.com/cgi-bin/man.cgi?section=all&topic=pthread_mutex_lock
	   The mutex functions are not async-signal safe. What this means is  that
       they should not be called from a signal handler. In particular, calling
       pthread_mutex_lock or pthread_mutex_unlock from a  signal  handler  may
       deadlock the calling thread.
	 */
	inline void enter() {
		int err = pthread_mutex_lock(&mutex);
		assert( err == 0 );
	}

	inline void leave() {
		int err = pthread_mutex_unlock(&mutex);
		assert( err == 0 );
	}

	inline ~CrititalSection() {
		int err = pthread_mutex_destroy (&mutex);
		assert( err == 0 );
	}
};

}

#endif

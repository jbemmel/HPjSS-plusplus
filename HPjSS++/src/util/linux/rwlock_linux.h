#ifndef RWLOCK_LINUX_H
#define RWLOCK_LINUX_H

#include <pthread.h>

namespace util {

/**
 * Portable Read-Write lock object
 *
 * @note Posix defines these function calls as implicit memory barriers, no additional
 * magic should be needed for them to work under SMP like our Dual Cores
 */
class RWLock
{
	pthread_rwlock_t rwlock;

public:
	inline RWLock() throw() {
		// default: PTHREAD_PROCESS_PRIVATE
		pthread_rwlock_init( &rwlock, NULL );	// default atts
	}

	inline void lock_for_read() throw() {
		int err = pthread_rwlock_rdlock(&rwlock);
		assert( err == 0 );
	}

	inline void lock_for_write() throw() {
		int err = pthread_rwlock_wrlock(&rwlock);
		assert( err == 0 );
	}

	inline void unlock() throw() {
		int err = pthread_rwlock_unlock(&rwlock);
		assert( err == 0 );
	}

	inline ~RWLock() throw() {
		int err = pthread_rwlock_destroy(&rwlock);
		assert( err == 0 );
	}
};

}

#endif

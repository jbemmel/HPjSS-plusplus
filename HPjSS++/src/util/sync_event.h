#ifndef SYNC_EVENT_H
#define SYNC_EVENT_H

#include "defs.h"

#ifdef LINUX
#include <semaphore.h>
#include <pthread.h>    // cygwin
#endif

namespace util {

/**
 * Portable synchronization event object, with delayed initialization
 *
 * @see http://www-128.ibm.com/developerworks/library/l-ipc2lin2.html for info
 */
class SyncEvent
{
#ifdef WINDOWS
	HANDLE hEvent;
#endif
#ifdef LINUX
	mutable sem_t sem;	// alt: use condition variables, semaphores are signal-safe
#ifdef DEBUG
   bool initialized;
#endif	
#endif

public:

	inline SyncEvent() {
#ifdef WINDOWS
		hEvent = INVALID_HANDLE_VALUE;
#endif

#ifdef LINUX
#ifdef DEBUG
      initialized = false;
#endif 
#endif
	}

	inline void init() {
#ifdef WINDOWS
		assert( hEvent == INVALID_HANDLE_VALUE );
		hEvent = ::CreateEvent( NULL, false, false, NULL );
#endif	// WINDOWS

#ifdef LINUX
		int err = sem_init( &sem,		// handle to the event semaphore
                PTHREAD_PROCESS_PRIVATE,     // not shared
                 0);    // initially set to non signaled state
      assert( err==0 );          
#ifdef DEBUG
	  assert( !initialized );
      initialized = 1;
#endif 
      
#endif
	}

	inline bool isInitialized() const {
#ifdef WINDOWS
		return ( hEvent != INVALID_HANDLE_VALUE );
#endif

#ifdef LINUX
#ifdef DEBUG
      // cannot easily detect this otherwise
		// return sem.__align != 0;
		return initialized;
#else
		return true;
#endif		
#endif
	}

	inline void wait() {
	#ifdef WINDOWS
			assert( hEvent != INVALID_HANDLE_VALUE );
			::WaitForSingleObject( hEvent, INFINITE );
	#endif
	
	#ifdef LINUX
			assert( isInitialized() );
			sem_wait(&sem);
	#endif
	}

	inline void wait( unsigned maxWaitMs ) {
#ifdef WINDOWS
		assert( hEvent != INVALID_HANDLE_VALUE );
		assert( maxWaitMs != INFINITE );
		::WaitForSingleObject( hEvent, maxWaitMs );
#endif

#ifdef LINUX
		assert( isInitialized() );
		struct timespec tv;
		tv.tv_sec  = maxWaitMs / 1000;
		tv.tv_nsec = (maxWaitMs - 1000 * tv.tv_sec) * 1000;
		sem_timedwait(&sem,&tv);
#endif
	}

	inline void signal() {
#ifdef WINDOWS
		assert( hEvent != INVALID_HANDLE_VALUE );
		::SetEvent( hEvent );
#endif

#ifdef LINUX
		sem_post(&sem); 
#endif
	}

	inline void close() {
#ifdef WINDOWS
		if ( hEvent != INVALID_HANDLE_VALUE ) {
			::CloseHandle( hEvent );
			hEvent = INVALID_HANDLE_VALUE;
		}
#endif
#ifdef LINUX
		sem_destroy(&sem);	// harmless, no-op
#endif
	}


	inline ~SyncEvent() {
		this->close();
	}

#ifdef WINDOWS
	inline HANDLE getHandle() const { return hEvent; }
	inline HANDLE* getHandlePtr() { return &hEvent; }
#endif

};


}

#endif

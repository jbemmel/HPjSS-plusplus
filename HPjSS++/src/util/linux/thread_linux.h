#ifndef THREAD_LINUX_H
#define THREAD_LINUX_H

#include "exceptions.h"

namespace util {

pthread_t createThread( void *(*start_routine)(void*), void* arg, int priority )
	throw (SIP::IOException);
}

#endif

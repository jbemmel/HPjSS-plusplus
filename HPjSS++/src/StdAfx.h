#ifndef STDAFX_H
#define STDAFX_H

#ifdef USE_SSE2
#include <xmmintrin.h>
#endif

#ifdef USE_SSE4
#include <nmmintrin.h>
#endif

#include <assert.h>
#include <stdarg.h>
#include <time.h>		// used for clock()

inline static long getMilliSeconds(void)
{
	return clock();
}

#include "defs.h"
#include "MyTrace.h"		// TODO: merge with below
#include "util/Logger.h"

using namespace util;		// import all constants

#include "exceptions.h"
#include "SIPStack.h"

#include "parser/Scan.h"
#include "util/atomic.h"

#endif

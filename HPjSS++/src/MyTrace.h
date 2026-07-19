/*
	Trace.h
*/

#ifndef __TRACE_H__
#define __TRACE_H__

#if (defined(_DEBUG) || defined(DEBUG)) && !defined(__SYMBIAN32__)

#if !defined(_WIN32_WCE) && defined(_MSC_VER) && (_MSC_VER >= 1300)
#include <crtdbg.h>
#endif
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#ifdef _MSC_VER
#define TRACEMAXSTRING	2048

#ifndef _RPT0
 #ifdef _WIN32_WCE
  #define _RPT0(c,b)	::fprintf(stdout, b)
 #else
  #define _RPT0(c,b)
 #endif
#endif

static char szBuffer[TRACEMAXSTRING];

static void Trace(const char* format,...)
{
 va_list args;
 va_start(args,format);
 int nBuf;
 char locBuffer[TRACEMAXSTRING];
 nBuf = _vsnprintf(locBuffer,
                   TRACEMAXSTRING,
                   format,
                   args);
 va_end(args);
 _RPT0(_CRT_WARN,locBuffer);
}
#endif

#if _MSC_VER >= 1400
#define TraceEx _snprintf_s(szBuffer,TRACEMAXSTRING,"\n%s(%d): ", \
                          &strrchr(__FILE__,'\\')[1],__LINE__); \
_RPT0(_CRT_WARN,szBuffer); \
Trace
#elif defined(_MSC_VER)
#define TraceEx _snprintf(szBuffer,TRACEMAXSTRING,"\n%s(%d): ", \
                          &strrchr(__FILE__,'\\')[1],__LINE__); \
_RPT0(_CRT_WARN,szBuffer); \
Trace
#else	// Linux

inline static void TraceEx(const char* format,...) {
	va_list args;

	fprintf(stderr,"\n");
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
}

#endif

#else	// !DEBUG
 inline void Trace( const char* s, ... ) {}
 inline void TraceEx( const char* s, ... ) {}
#endif


#endif // __TRACE_H__

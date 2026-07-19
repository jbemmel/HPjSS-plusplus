#ifndef LOGGER_H
#define LOGGER_H

#ifdef __SYMBIAN32__
typedef int FILE;
#include "defs.h"
#else
#include <stdio.h>
#include "defs.h"
#endif

namespace util {

enum E_LOG_LEVEL {
	E_LEVEL_CRITICAL	= 0,
	E_LEVEL_INFO		= 1,
	E_LEVEL_ERROR		= 2,
	E_LEVEL_WARNING		= 3,
	E_LEVEL_FINE		= 4,
	E_LEVEL_FINER		= 5,
	E_LEVEL_FINEST		= 6,
	E_LEVEL_TRACE		= 7,
};

/**
 * Use a commandline -DMIN_LOG_LEVEL to override this
 */
#ifndef MIN_LOG_LEVEL
#define MIN_LOG_LEVEL E_LEVEL_TRACE
#endif

enum E_LOG_CLASS {
	E_GENERAL		= 0x0001,
	E_TRANSPORT		= 0x0002,
	E_MESSAGE		= 0x0004,
	E_TRANSACTION	= 0x0008,
	E_DIALOG		= 0x0010,
	E_REGISTRATION	= 0x0020,
	E_PERFORMANCE	= 0x0040,

	E_LOG_STACKTRACE = 0x4000,	//< Generate stack trace?
	E_LOG_DEBUG		 = 0x8000	//< Can OR this one with all others
};

class Logger
{
	static unsigned classmask;
	static E_LOG_LEVEL level;

public:
	/**
	 * Sets the file to which logging is sent. Default = stderr
	 */
	static void setFile( FILE *fd );

	/**
	 * Sets the logging level, and the classes of entries that are reported
	 */
	static void setLogLevel( E_LOG_LEVEL l, unsigned classmask );

	static void log( unsigned lineno, const char* func, // const char* fileline,
		E_LOG_LEVEL level, unsigned clazz, const char* format, ... );

#ifdef WINDOWS
	static void winlog( E_LOG_LEVEL level, unsigned clazz, const char* format, ... );
#endif

	inline static bool isLoggable( E_LOG_LEVEL l, unsigned clazz ) {
		return (level >= l) && ((classmask&clazz)!=0);
	}

	/**
	 * Utility function: generate a stack trace
	 * @note You need to set the name of the program (from main args) for this to work...
	 */
	static void printStackTrace( FILE *f );

	/**
	 * Set this to get readable stack traces
	 */
	static char* programName;
};

// tricky to convert __LINE__ to string
#define LINESTR_2(lineno)   #lineno
#define LINESTR_1(lineno)   LINESTR_2(lineno)
#define LINESTR           LINESTR_1(__LINE__)

#define FILELINE          ("\n" __FILE__ "(" LINESTR ") : " )

#ifdef _WIN32_WCE
#ifndef _RPT0
#define _RPT0(c,b)		::fprintf(stderr, b)
#endif
#define _RPT2(c,b,f,l)	::fprintf(stderr, b,f,l)
#endif

#if defined(DEBUG) || defined(_DEBUG)
 #if defined(LINUX) || defined(CYGWIN)
 #define LOG(l,cl,f,...) do { if (l<=MIN_LOG_LEVEL) util::Logger::log(__LINE__,__PRETTY_FUNCTION__,l,cl,f,##__VA_ARGS__); } while (0);
 #elif defined(__SYMBIAN32__)
 #define LOG(l,cl,f,...)
 #else

 // Only from Visual studio 2005 is __VA_ARGS__ supported
 #define LOG _RPT2(_CRT_WARN,"\n%s(%d): ",__FILE__,__LINE__); util::Logger::winlog
 #endif	// LINUX

#else
 #if defined(LINUX) || defined(CYGWIN)
 #define LOG(l,cl,f,...) do { if ( (l<=MIN_LOG_LEVEL) && ((cl)&E_LOG_DEBUG)==0 && Logger::isLoggable(l,cl) ) \
	util::Logger::log(__LINE__,__PRETTY_FUNCTION__,l,cl,f,##__VA_ARGS__); } while (0);
 #elif defined(__SYMBIAN32__)
 #define LOG(l,cl,f,...)
 #else
 #ifdef NO_LOG
 #define LOG
 #else
 #define LOG util::Logger::winlog
 #endif  // NO_LOG
 #endif	// LINUX
#endif

}	// namespace

#endif

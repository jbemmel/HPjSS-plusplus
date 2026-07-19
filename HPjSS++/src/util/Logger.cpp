#include "StdAfx.h"
#include "Logger.h"

#include <time.h>

#include <execinfo.h>
#include <pthread.h>

namespace util {

static FILE *logfile_fd = stderr;

// statics
unsigned Logger::classmask = 0xffffffff;	// all
E_LOG_LEVEL Logger::level = E_LEVEL_TRACE;
char* Logger::programName = 0;

// static 
void 
Logger::setFile( FILE *fd )
{
	logfile_fd = fd;	// app must close
}

// static 
void 
Logger::setLogLevel( E_LOG_LEVEL l, unsigned mask )
{
	classmask = mask;
	level = l;
}

// static 
void 
Logger::log( unsigned line /* const char* fileline, */, const char* func,
		E_LOG_LEVEL level, unsigned clazz, const char* format, ... )
{
	va_list args;

	// get timestamp
	struct timespec timestamp;
	int err = clock_gettime( CLOCK_THREAD_CPUTIME_ID, &timestamp );
	assert( err==0 );
	assert( format );
	char logbuf[200];

	va_start(args,format);
	int n = vsnprintf( logbuf, sizeof(logbuf), format, args );
	va_end(args);

	fprintf( logfile_fd, "\n%p:[%lu.%.0lu] %s line %u\n %s",
			(void*) pthread_self(), timestamp.tv_sec, timestamp.tv_nsec/1000,
			func, line, logbuf );

	if ( clazz & E_LOG_STACKTRACE ) {
		printStackTrace( logfile_fd );
	}
}

// static 
void 
Logger::printStackTrace( FILE *f )
{
	void * array[25];
	int nSize = backtrace(array, sizeof(array)/sizeof(void*) );
	char ** symbols = backtrace_symbols(array, nSize);
	
	FILE *pipe = 0;
	if (programName) {
		// Pass through 'addr2line' for more info
		char commandLine[1024];
		SNPRINTF( commandLine, sizeof(commandLine), "/usr/bin/addr2line -e %s -i -f -C", programName );
		// Skip first entry: printStackTrace itself. log() is often second
		for ( int i=1; i<nSize; ++i) {
			size_t bufleft = sizeof(commandLine) - strlen(commandLine);
			strncat( commandLine, " ", bufleft );
			strncat( commandLine, strchr(symbols[i],'[')+1, bufleft-1 );
			char *endbracket = strrchr( commandLine, ']' );
			if (endbracket) *endbracket = '\0';
		}
		pipe = popen( commandLine, "r");
		if (pipe) {
			char line_func[1024];
			while (fgets( line_func, sizeof(line_func), pipe )) {
				fprintf( f, "%s", line_func );
			}
			pclose( pipe );
		} else {
			fprintf( f, "\nError: could not open '/usr/bin/addr2line' for stacktrace" );
		}
	} else {
		fprintf( f, "\nStacktrace: [set Logger::programName for more readable output]\n" );
		for (int i = 0; i < nSize; i++)
		{
			// this prints [0xaddress]
			fprintf( f, "%s ", symbols[i] );
		}
	}
	
	free(symbols);
}

}	// namespace

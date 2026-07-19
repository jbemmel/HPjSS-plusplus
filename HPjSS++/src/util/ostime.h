#ifndef OS_TIME_H
#define OS_TIME_H

#include <time.h>

// WinCE does not have time()
static inline unsigned ostime() {
#ifdef _WIN32_WCE
	SYSTEMTIME curtime;
	GetSystemTime( &curtime );
	FILETIME filetime;
	if (::SystemTimeToFileTime( &curtime, &filetime )) {
		// 100-nanosecond intervals since January 1, 1601
		// see http://msdn.microsoft.com/library/default.asp?url=/library/en-us/sysinfo/base/converting_a_time_t_value_to_a_file_time.asp
		return ((Int64ShllMod32(filetime.dwHighDateTime,32) + filetime.dwLowDateTime) - 116444736000000000)
			/ 10000000;
	} else return 0;

	// return ((curtime.wHour * 60) + curtime.wMinute) * 60 + curtime.wSecond; // * 1000 
		// + curtime.wMilliseconds;
#else
	return (unsigned) time( NULL );
#endif
}

#endif

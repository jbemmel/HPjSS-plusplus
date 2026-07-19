#ifndef TIMING_H
#define TIMING_H

#include "defs.h"	// RDTSC
#include "StdAfx.h"	// getMilliSeconds

namespace util {

/**
 * Utility class to measure a timestamp using RDTSC
 * (assembly instruction on Pentiums)
 */
class TimePoint
{
	unsigned minTime, maxTime, sumTime, count;

public:
	inline TimePoint() : minTime(0xffffffff), 
		maxTime(0), sumTime(0), count(0) {
	}

#ifdef WINDOWS
	inline void start( unsigned __int64 &lastStart ) {
		lastStart = _RDTSC();
	}

	inline void end( unsigned __int64 lastStart ) {
		unsigned delta = (unsigned) (_RDTSC() - lastStart);
		if ( delta < minTime ) minTime = delta;
		if ( delta > maxTime ) maxTime = delta;
		sumTime += delta;
		++count;
	}
#endif

	inline void print( FILE *f ) const {
		::fprintf( f, "Min=%08d Max=%08d Avg=%08d Count=%d",
			minTime, maxTime, count ? sumTime/count : 0, count );
	}
};

}

#endif

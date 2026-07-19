#ifndef SIPMESSAGE_INL_H
#define SIPMESSAGE_INL_H

#include "SIPMessage.h"
#include "../transport/TxContext.h"
#include "../transport/RxContext.h"

namespace SIP {

#if !defined(USE_SSE2) && !defined(USE_SSE4)
inline Header*
SIPMessage::parseNext( TOKEN htype ) const throw (ParseException)
{
	return rx ? rx->parseUntil( htype ) : 0;
}

inline Header*
SIPMessage::parseNext( const string& hname ) const throw (ParseException)
{
	return rx ? rx->parseUntil( hname ) : 0;
}
#endif

}	// namespace

#endif

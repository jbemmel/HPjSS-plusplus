#ifndef RFC4028_HEADERS_H
#define RFC4028_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 4028 - 
 * Session Timers in the Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc4028.html
 */
namespace RFC4028 {

using util::string;

/**
 * The "Session-Expires" header indicates the session expiration interval
 */
class SIPDLL_API SessionExpiresHeader : public NumberHeaderWithParams
{
public:
	inline SessionExpiresHeader( unsigned e ) 
		: NumberHeaderWithParams( H_SESSION_EXPIRES, e, NULL )
	{	
	}

	inline bool isRefresherUAC() const {
		util::string refresher = this->getParameter("refresher");
		return refresher.equalsIgnoreCase("uac");
	}

private:
	friend class impl::SIPParser;
	inline SessionExpiresHeader( RxContext& m, const char* hname )
		: NumberHeaderWithParams( H_SESSION_EXPIRES, m, hname )
	{}
};

/**
 * The "Min-SE" header indicates the minimum session expiration interval allowed
 */
class SIPDLL_API MinSEHeader : public NumberHeaderWithParams
{
public:
	inline MinSEHeader( unsigned e ) 
		: NumberHeaderWithParams( H_MIN_SE, e, NULL )
	{
		assert( e >= 90 );	// MUST NOT be smaller than 90 secs
	}

private:
	friend class impl::SIPParser;
	inline MinSEHeader( RxContext& m, const char* hname )
		: NumberHeaderWithParams( H_MIN_SE, m, hname )
	{}
};

}}	// namespace

#endif

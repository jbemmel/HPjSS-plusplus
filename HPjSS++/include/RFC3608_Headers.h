#ifndef RFC3608_HEADERS_H
#define RFC3608_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3608 - Session Initiation Protocol (SIP) 
 * Extension Header Field for Service Route Discovery During Registration
 *
 * @see http://www.faqs.org/rfcs/rfc3608.html
 */
namespace RFC3608 {

using util::string;

class SIPDLL_API ServiceRouteHeader : public URIHeaderBase
{
public:
	inline ServiceRouteHeader( const URI &u, Param *ps = 0 ) 
		: URIHeaderBase( H_SERVICE_ROUTE, u, ps )
	{	
	}

private:
	friend class impl::SIPParser;
	inline ServiceRouteHeader( RxContext& m, const char* hname )
		: URIHeaderBase( H_SERVICE_ROUTE, m, hname )
	{
	}

};

}}	// namespace

#endif

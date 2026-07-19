#ifndef RFC3515_HEADERS_H
#define RFC3515_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3515 - 
 * The Session Initiation Protocol (SIP) Refer Method
 *
 * @see http://www.faqs.org/rfcs/rfc3515.html
 */
namespace RFC3515 {

using util::string;

class SIPDLL_API ReferToHeader : public NameAddressHeader
{
public:
	inline ReferToHeader( const URI &u, Param *ps = 0 ) 
		: NameAddressHeader( H_REFER_TO, string::INVALID, u, ps )
	{	
	}

	inline ReferToHeader( RxContext& m, const char* hname )
		: NameAddressHeader( H_REFER_TO, m, hname )
	{
	}
};

}}	// namespace

#endif

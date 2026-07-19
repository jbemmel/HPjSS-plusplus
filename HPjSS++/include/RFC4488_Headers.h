#ifndef RFC4488_HEADERS_H
#define RFC4488_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for the Refer-Sub header defined in RFC 4488 - 
 * Suppression of Session Initiation Protocol (SIP)
   REFER Method Implicit Subscription
 *
 * @see http://www.faqs.org/rfcs/RFC4488.html
 */
namespace RFC4488 {

using util::string;

/**
 * The Refer-Sub header field is used in REFER requests to suppress the implicit subscription
 *
\verbatim
Refer-Sub           = "Refer-Sub" HCOLON refer-sub-value *(SEMI exten)
    refer-sub-value = "true" / "false"
    exten           = generic-param
\endverbatim
 *
 * @note an option tag "norefersub" is also defined in this RFC
 */
class SIPDLL_API ReferSubHeader : public TokenHeaderWithParams
{
	friend class impl::SIPParser;
	inline ReferSubHeader( RxContext& m, const char* hname )
		: TokenHeaderWithParams( H_REFER_SUB, m, hname ) {}

public:
	/**
	 * Creates a new Refer-Sub header
	 * @param create - whether to create a REFER subscription, default false
	 */
	inline ReferSubHeader( bool create = false )
		: TokenHeaderWithParams( H_REFER_SUB, create ? "true" : "false", 0 ) {}

	/**
	 * Returns true if an implicit REFER subscription should be created
	 * @return bool
	 */
	inline bool getCreateSubscription() const {
		return this->hasParameter( "true" );
	}
};

}}	// namespace

#endif

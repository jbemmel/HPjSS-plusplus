#ifndef RFC3327_HEADERS_H
#define RFC3327_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3327 - 
 * Session Initiation Protocol (SIP) Extension Header Field
 * for Registering Non-Adjacent Contacts
 *
 * @see http://www.faqs.org/rfcs/rfc3327.html
 */
namespace RFC3327 {

using util::string;

/**
 * The Path header field is used by edge proxies to get into the path of 
 * inbound requests
\verbatim
Path = "Path" HCOLON path-value *( COMMA path-value )
path-value = name-addr *( SEMI rr-param )
\endverbatim
 */
class SIPDLL_API PathHeader : public NameAddressHeader
{
	friend class impl::SIPParser;
	inline PathHeader( RxContext& m, const char* hname )
		: NameAddressHeader( H_PATH, m, hname ) {}

public:
	inline PathHeader( const URI& u, Param *ps = 0 ) 
		: NameAddressHeader( H_PATH, string::INVALID, u, ps ) {}

	inline PathHeader( const util::string &ser ) 
		: NameAddressHeader( H_PATH, ser ) {}

};

}}	// namespace

#endif

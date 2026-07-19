#ifndef RFC3892_HEADERS_H
#define RFC3892_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3892 - 
 * The Session Initiation Protocol (SIP) Referred-By Mechanism
 *
 * @see http://www.faqs.org/rfcs/rfc3892.html
 */
namespace RFC3892 {

using util::string;

class SIPDLL_API ReferredByHeader : public NameAddressHeader
{
public:
	/**
	 * Constructs a new Referred-By header with the given URI.
	 * @param u - URI to use
	 * @param cid - [optional] cid parameter (should be quoted)
	 */
	inline ReferredByHeader( const URI &u, Param *cid = 0 ) 
		: NameAddressHeader( H_REFERRED_BY, string::INVALID, u, cid )
	{	
	}

	/**
	 * Returns the value of the 'cid' parameter, if present
	 * @note Any quotes will be stripped
	 */
	inline util::string getCid() const {
		return this->getParameter("cid");
	}

private:
	friend class impl::SIPParser;
	inline ReferredByHeader( RxContext& m, const char* hname )
		: NameAddressHeader( H_REFERRED_BY, m, hname )
	{
	}

};

}}	// namespace

#endif

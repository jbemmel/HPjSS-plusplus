#ifndef RFC3903_HEADERS_H
#define RFC3903_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3903 - Session Initiation Protocol (SIP) 
 * Extension for Event State Publication
 *
 * @see http://www.faqs.org/rfcs/rfc3903.html
 */
namespace RFC3903 {

using util::string;

/**
 * The SIP-ETag header is returned in the 2xx response to PUBLISH. It can be used to refer
 * to the published state in subsequent refreshes or removes
 */
class SIPDLL_API SIPETagHeader : public TokenHeader
{
	friend class impl::SIPParser;
	inline SIPETagHeader( RxContext& m, const char* hname )
		: TokenHeader( H_SIP_ETAG, m, hname )
	{
	}

public:
	inline SIPETagHeader( const string &tag ) 
		: TokenHeader( H_SIP_ETAG, tag )
	{	
	}

	/**
	 * Returns the value of the entity tag.
	 */
	inline const string& getTag() const {
		return this->getValue();
	}
};

/**
 * The SIP-If-Match header is used in a PUBLISH request. It refers to a previous publication, and
 * is used to modify, refresh or remove that publication.
 *
 * Note that if the tag contained in this header does not refer to an existing publication,
 * the PUBLISH request will fail
 */
class SIPDLL_API SIPIfMatchHeader : public TokenHeader
{
	friend class impl::SIPParser;
	inline SIPIfMatchHeader( RxContext& m, const char* hname )
		: TokenHeader( H_SIP_IF_MATCH, m, hname )
	{
	}

public:
	inline SIPIfMatchHeader( const string &tag ) 
		: TokenHeader( H_SIP_IF_MATCH, tag )
	{	
	}

	/**
	 * Returns the value of the entity tag.
	 */
	inline const string& getTag() const {
		return this->getValue();
	}
};

}}	// namespace

#endif

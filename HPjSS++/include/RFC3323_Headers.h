#ifndef RFC3323_HEADERS_H
#define RFC3323_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for the Privacy header defined in RFC 3323 - 
 * A Privacy Mechanism for the Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc3323.html
 */
namespace RFC3323 {

using util::string;

/**
 * The "Privacy" header can be used to specify privacy handling for requests and responses.
\verbatim
   Privacy-hdr  =  "Privacy" HCOLON priv-value *(";" priv-value)
   priv-value   =   "header" / "session" / "user" / "none" / "critical" / token
\endverbatim
   User agents SHOULD include a Privacy header when network-provided
   privacy is required.
 */
class SIPDLL_API PrivacyHeader : public TokenListHeader
{
public:

	/**
	 * Defined privacy functions
	 */
	enum E_PRIVACY_FUNCTIONS {
		E_NONE		= 0,
		E_USER		= 1,
		E_SESSION	= 2,
		E_HEADER	= 4,
		E_ID		= 8,	//< Defined in RFC3323 for P-Asserted-Identity

		E_CRITICAL	= 16,	//< Not a function but a flag
	};

	/**
	 * Constructs a new Privacy header
	 * @param privacy - "none" or one or more of "header", "session", "user", "id" 
	 *					(separated by ';') optionally followed by ";critical"
	 */
	inline PrivacyHeader( const util::string &privacy ) 
		: TokenListHeader( H_PRIVACY, privacy )
	{	
	}

	/**
	 * Returns whether this header contains the 'critical' flag
	 */
	inline bool isCritical() const throw (ParseException) {
		return this->hasToken( "critical" );
	}

	/**
	 * Returns a bitmask of E_PRIVACY_FUNCTIONS representing the requested functions
	 */
	inline unsigned getFunctions() const throw (ParseException) {		
		if ( this->hasToken( "none" ) ) return E_NONE;
		else {
			// not most efficient way, but likely only called once for short list
			unsigned mask = 0;
			if ( this->hasToken( "user" ) ) mask |= E_USER;
			if ( this->hasToken( "session" ) ) mask |= E_SESSION;
			if ( this->hasToken( "header" ) ) mask |= E_HEADER;
			if ( this->hasToken( "id" ) ) mask |= E_ID;
			if ( this->isCritical() ) mask |= E_CRITICAL;
			return mask;
		}
	}
	

private:
	friend class impl::SIPParser;
	inline PrivacyHeader( RxContext& m, const char* hname )
		: TokenListHeader( H_PRIVACY, m, hname )
	{}
};

}}	// namespace

#endif

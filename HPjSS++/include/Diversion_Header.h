#ifndef DIVERSION_HEADER_H
#define DIVERSION_HEADER_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for header defined in the Diversion draft
 *
 * @see http://tools.ietf.org/id/draft-levy-sip-diversion-08.txt
 */
namespace draft_Diversion {

using util::string;

/**
 * Represents the Diversion header, which is used in call forwarding
 * scenarios
 */
class SIPDLL_API DiversionHeader : public NameAddressHeader
{
public:
	/**
	 * Constructs a new Diversion header with the given URI.
	 * @param u - URI to use
	 * @param reason - reason for the diversion
	 */
	inline DiversionHeader( const URI &u, Param &reason ) 
		: NameAddressHeader( H_DIVERSION, string::INVALID, u, &reason )
	{	
	}

	/**
	 * Returns the value of the 'reason' parameter, if present
	 * @return string, string::INVALID if not present
	 */
	inline util::string getReason() const {
		return this->getParameter("reason");
	}

	/**
	 * Returns the value of the 'counter' parameter, if present
	 * @return int 'counter', -1 if not present
	 */
	inline int getCounter() const {
		return this->getIntParameter("counter");
	}

	/**
	 * Returns the value of the 'limit' parameter, if present
	 * @return int 'limit', -1 if not present
	 */
	inline int getLimit() const {
		return this->getIntParameter("limit");
	}


private:
	friend class impl::SIPParser;
	inline DiversionHeader( RxContext& m, const char* hname )
		: NameAddressHeader( H_DIVERSION, m, hname )
	{
	}

};

}}	// namespace

#endif

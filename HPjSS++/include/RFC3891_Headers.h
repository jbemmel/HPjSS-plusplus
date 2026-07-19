#ifndef RFC3891_HEADERS_H
#define RFC3891_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3891 - 
 * The Session Initiation Protocol (SIP) "Replaces" Header
 *
 * @see http://www.faqs.org/rfcs/rfc3891.html
 */
namespace RFC3891 {

using util::string;

class SIPDLL_API ReplacesHeader : public WordHeaderWithParams
{
public:
	/**
	 * Constructs a new ReplacesHeader header with the given URI.
	 * @param callid       - URI to use
	 * @param from_to_tags - list of at least two Param instances ("from-tag" and "to-tag"),
	 *					          may include "early-only" flag
	 */
	inline ReplacesHeader( const string &callid, Param &from_to_tags ) 
		: WordHeaderWithParams( H_REPLACES, callid, &from_to_tags )
	{	
	}

	/**
	 * Returns the value of the 'from-tag' parameter, if present
	 */
	inline util::string getFromTag() const {
		return this->getParameter("from-tag");
	}

	/**
	 * Returns the value of the 'from-tag' parameter, if present
	 */
	inline util::string getToTag() const {
		return this->getParameter("to-tag");
	}

	/**
	 * Returns true iff the 'early-only' flag is present
	 */
	inline bool earlyOnly() const {
		return this->hasParameter("early-only");
	}

private:
	friend class impl::SIPParser;
	inline ReplacesHeader( RxContext& m, const char* hname )
		: WordHeaderWithParams( H_REPLACES, m, hname )
	{
	}

};

}}	// namespace

#endif

#ifndef RFC3911_HEADERS_H
#define RFC3911_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for the Join header defined in RFC 3911 - 
 * The Session Initiation Protocol (SIP) "Join" Header
 *
 * @see http://www.faqs.org/rfcs/rfc3911.html
 */
namespace RFC3911 {

using util::string;

class SIPDLL_API JoinHeader : public WordHeaderWithParams
{
public:
	/**
	 * Constructs a new Join header with the given call-id.
	 * @param callid   - URI to use
	 * @param tag_pair - list of at least two Param instances 
	                    ("from-tag" and "to-tag")
	 *
	 */
	inline JoinHeader( const string &callid, Param &tag_pair ) 
		: WordHeaderWithParams( H_JOIN, callid, &tag_pair )
	{	
	}

	/**
	 * Returns the Call-ID value of this Join header
	 */
	inline util::string getCallID() const throw (ParseException) {
		return this->getValue();
	}

	/**
	 * Returns the value of the 'from-tag' parameter, if present
	 */
	inline util::string getFromTag() const throw (ParseException) {
		return this->getParameter("from-tag");
	}

	/**
	 * Returns the value of the 'to-tag' parameter, if present
	 */
	inline util::string getToTag() const throw (ParseException) {
		return this->getParameter("to-tag");
	}

private:
	friend class impl::SIPParser;
	inline JoinHeader( RxContext& m, const char* hname )
		: WordHeaderWithParams( H_JOIN, m, hname )
	{
	}

};

}}	// namespace

#endif

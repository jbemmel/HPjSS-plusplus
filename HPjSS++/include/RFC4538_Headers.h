#ifndef RFC4538_HEADERS_H
#define RFC4538_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 4538 - 
 * Request Authorization through Dialog Identification
 *  in the Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc4538.html
 */
namespace RFC4538 {

using util::string;

class SIPDLL_API TargetDialogHeader : public WordHeaderWithParams
{
public:
	/**
	 * Constructs a new TargetDialogHeader header with the given call-id.
	 * @param callid   - URI to use
	 * @param tag_pair - list of at least two Param instances 
	                    ("local-tag" and "remote-tag")
	 *
	 */
	inline TargetDialogHeader( const string &callid, Param &tag_pair ) 
		: WordHeaderWithParams( H_TARGET_DIALOG, callid, &tag_pair )
	{	
	}

	/**
	 * Returns the value of the 'local-tag' parameter, if present
	 * (local from perspective of recipient of the request, i.e. from tag)
	 */
	inline util::string getLocalTag() const {
		return this->getParameter("local-tag");
	}

	/**
	 * Returns the value of the 'remote-tag' parameter, if present
	 * (remote from perspective of recipient of the request, i.e. to tag)
	 */
	inline util::string getRemoteTag() const {
		return this->getParameter("remote-tag");
	}

private:
	friend class impl::SIPParser;
	inline TargetDialogHeader( RxContext& m, const char* hname )
		: WordHeaderWithParams( H_TARGET_DIALOG, m, hname )
	{
	}

};

}}	// namespace

#endif

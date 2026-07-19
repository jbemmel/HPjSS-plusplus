#ifndef RFC3841_HEADERS_H
#define RFC3841_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3841 - 
 * Caller Preferences for the Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc3841.html
 */
namespace RFC3841 {

using util::string;

/**
 * The "Request-Disposition" header indicates the UAC preferences
 * regarding the treatment of the request by proxies
 */
class SIPDLL_API RequestDispositionHeader : public TokenListHeader
{
public:
	inline RequestDispositionHeader( const util::string &displist ) 
		: TokenListHeader( H_REQUEST_DISPOSITION, displist )
	{	
	}

	inline bool mayFork() const {
		return !this->hasToken( "no-fork" );
	}

	inline bool mayCancel() const {
		return !this->hasToken( "no-cancel" );
	}

	inline bool mayRecurse() const {
		return !this->hasToken( "no-recurse" );
	}

	inline bool mayQueue() const {
		return !this->hasToken( "no-queue" );
	}

	inline bool shouldQueue() const {
		return this->hasToken( "queue" );
	}

	/**
	 * Returns true iff the 'redirect' disposition is present. 
	 * @note opposite is 'proxy', @see hasProxy
	 */
	inline bool hasRedirect() const {
		return this->hasToken( "redirect" );
	}

	/**
	 * Returns true iff the 'proxy' disposition is present. 
	 * @note opposite is 'redirect', @see hasRedirect
	 *
	 */
	inline bool hasProxy() const {
		return this->hasToken( "proxy" );
	}

	inline bool hasParallel() const {
		return this->hasToken( "parallel" );
	}

	inline bool hasSequential() const {
		return this->hasToken( "sequential" );
	}

private:
	friend class impl::SIPParser;
	inline RequestDispositionHeader( RxContext& m, const char* hname )
		: TokenListHeader( H_REQUEST_DISPOSITION, m, hname )
	{}
};

/**
 * The "Accept-Contact" header indicates caller preferences
 */
class SIPDLL_API AcceptContactHeader : public TokenHeaderWithParams
{
public:
	inline AcceptContactHeader( Param *p ) 
		: TokenHeaderWithParams( H_ACCEPT_CONTACT, "*", p )
	{	
	}

	inline bool isRequired() const {
		return this->hasParameter("require");
	}

	inline bool isExplicit() const {
		return this->hasParameter("explicit");
	}

private:
	friend class impl::SIPParser;
	inline AcceptContactHeader( RxContext& m, const char* hname )
		: TokenHeaderWithParams( H_ACCEPT_CONTACT, m, hname )
	{}

	virtual const char* doParseValue() throw (ParseException) {
		const char* end = TokenHeaderWithParams::doParseValue();
		if ( !this->value.equals("*") ) {
			throw ParseException( "Invalid Accept-Contact" );
		}
		return end;
	}
};

/**
 * The "Reject-Contact" header indicates negative caller preferences
 */
class SIPDLL_API RejectContactHeader : public TokenHeaderWithParams
{
public:
	inline RejectContactHeader( Param &p ) 
		: TokenHeaderWithParams( H_REJECT_CONTACT, "*", &p )
	{	
	}

private:
	friend class impl::SIPParser;
	inline RejectContactHeader( RxContext& m, const char* hname )
		: TokenHeaderWithParams( H_REJECT_CONTACT, m, hname )
	{}

	virtual const char* doParseValue() throw (ParseException) {
		const char* end = TokenHeaderWithParams::doParseValue();
		if ( !this->value.equals("*") ) {
			throw ParseException( "Invalid Reject-Contact" );
		}
		return end;
	}
};

}}	// namespace

#endif

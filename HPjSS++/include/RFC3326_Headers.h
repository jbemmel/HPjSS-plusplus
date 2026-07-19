#ifndef RFC3326_HEADERS_H
#define RFC3326_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3326 - 
 * The Reason Header Field for the Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc3326.html
 * @see http://www.faqs.org/rfcs/rfc4411.html
 */
namespace RFC3326 {

using util::string;

/**
 * The Reason header field is used to convey information about why a request
 * was sent.
\verbatim
Reason            =  "Reason" HCOLON reason-value *(COMMA reason-value)
reason-value      =  protocol *(SEMI reason-params)
protocol          =  "SIP" / "Q.850" / token
reason-params     =  protocol-cause / reason-text
                      / reason-extension
protocol-cause    =  "cause" EQUAL cause
cause             =  1*DIGIT
reason-text       =  "text" EQUAL quoted-string
reason-extension  =  generic-param
\endverbatim
 */
class SIPDLL_API ReasonHeader : public TokenHeaderWithParams
{
	friend class impl::SIPParser;
	inline ReasonHeader( RxContext& m, const char* hname )
		: TokenHeaderWithParams( H_REASON, m, hname ) {}

public:
	inline ReasonHeader( Param &text, const string& protocol = "SIP" )
		: TokenHeaderWithParams( H_REASON, protocol, &text ) {}

	/**
	 * Returns the 'cause' parameter
	 * @return 'cause' parameter, 0 if parse error, -1 if not present
	 */
	inline int getCause() const {
		return this->getIntParameter( "cause" );
	}

	/** 
	 * Returns the 'text' parameter, if any
	 * @return contents of 'text' parameter, quotes stripped
	 */
	inline util::string getText() const {
		return this->getParameter( "text" );
	}

	/**
	 * Sets the 'cause' parameter
	 */
	inline void setCause( Param &cause ) {
		this->addParameter( cause );
	}

	/** 
	 * Sets the 'text' parameter
	 */
	inline void setText( Param &text ) {
		this->addParameter( text );
	}

};

}}	// namespace

#endif

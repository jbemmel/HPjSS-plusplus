#ifndef RFC4474_HEADERS_H
#define RFC4474_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 4474 - Enhancements for Authenticated 
 * Identity Management in the Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc4474.html
 */
namespace RFC4474 {

using util::string;

/**
\verbatim
Identity = "Identity" HCOLON signed-identity-digest
signed-identity-digest = LDQUOT 32LHEX RDQUOT

JvB: Note that there is an error in this ABNF, the value is base64 encoded 
     data of arbitrary length

\endverbatim
 */
class SIPDLL_API IdentityHeader : public TokenHeader
{
	// Override: need to enforce quotes around lhex string
	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);


protected:

	inline IdentityHeader( TOKEN t, RxContext &m, const char* hname )
		: TokenHeader( t, m, hname ) {}

	friend class impl::SIPParser;
	inline IdentityHeader( RxContext &m, const char* hname ) 
		throw (BadRequest,ParseException)
		: TokenHeader( H_IDENTITY, m, hname )
	{

	}

public:
	/**
	 * Constructs a new IdentityHeader
	 */
	inline IdentityHeader( const util::string &signedDigest ) 
		: TokenHeader( H_IDENTITY, signedDigest ) {}

	/**
	 * Returns the digest value (base64 encoded string of data)
	 */
	inline const string& getSignedDigest() const {
		return this->getValue();
	}

};
 
/**
\verbatim
Identity-Info = "Identity-Info" HCOLON ident-info
                    *( SEMI ident-info-params )
   ident-info = LAQUOT absoluteURI RAQUOT
   ident-info-params = ident-info-alg / ident-info-extension
   ident-info-alg = "alg" EQUAL token
   ident-info-extension = generic-param
\endverbatim
 */
class SIPDLL_API IdentityInfoHeader : public URIHeaderBase
{
public:
	inline IdentityInfoHeader( const URI &u, Param *ps = 0 ) 
		: URIHeaderBase( H_IDENTITY_INFO, u, ps )
	{	
	}

	inline string getAlgorithm() const { 
		return this->getParameter(string("alg",3)); 
	}
  

private:
	friend class impl::SIPParser;
	inline IdentityInfoHeader( RxContext& m, const char* hname )
		: URIHeaderBase( H_IDENTITY_INFO, m, hname )
	{
	}

};

}}	// namespace

#endif

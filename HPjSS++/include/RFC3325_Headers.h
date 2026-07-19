#ifndef RFC3325_HEADERS_H
#define RFC3325_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Base class for P-identity headers.
 */
class SIPDLL_API IdentityHeaderBase : public Header
{
	util::string displayname;
	mutable URI uri;

	virtual const char* doParseValue() throw (ParseException);

	virtual unsigned writeModified( char to[], int limit ) const 
		throw (NeedMoreBufferException);

protected:
	inline IdentityHeaderBase( TOKEN t, const string& dn, const URI &aid )
		: Header( t, PARSED ), displayname(dn), uri(aid) {}
	inline IdentityHeaderBase( TOKEN t, RxContext& m, const char* hname )
		: Header( t, m, hname ) {}

public:
	/**
	 * Returns a reference to the URI part of this header
	 * @param invalidate - flag to invalidate this header's serialized form
	 *					   Use this when changes are made to the URI
	 */
	URI& getURI( bool invalidate=false );
	
	inline const URI& getURI( bool invalidate=false ) const {
		return const_cast<IdentityHeaderBase*>(this)->getURI(invalidate);
	}

	/**
	 * @return The displayname of this address header (without '"' if any)
	 *         invalid string if not present
	 * @todo unescape
	 */
	inline const string& getDisplayName() const {
		parseValue();
		return displayname;
	}

	inline void setDisplayName( const string& s ) throw (ParseException) {
		parseValue();
		this->displayname = s;
	}
};

/**
 * Namespace for headers defined in RFC 3325 - Private Extensions to the Session 
 * Initiation Protocol (SIP) for Asserted Identity within Trusted Networks
 *
 * @see http://www.faqs.org/rfcs/rfc3325.html
 */
namespace RFC3325 {

using util::string;

/**
 * The P-Asserted-Identity header field is used among trusted SIP
 * entities (typically intermediaries) to carry the identity of the user
 * sending a SIP message as it was verified by authentication.
\verbatim
PAssertedID = "P-Asserted-Identity" HCOLON PAssertedID-value
			  *(COMMA PAssertedID-value)
PAssertedID-value = name-addr / addr-spec
\endverbatim
 */
class SIPDLL_API P_AssertedIdentityHeader : public IdentityHeaderBase
{
	friend class impl::SIPParser;
	inline P_AssertedIdentityHeader( RxContext& m, const char* hname )
		: IdentityHeaderBase( H_PASSERTEDIDENTITY, m, hname ) {}

public:
	inline P_AssertedIdentityHeader( const string& displayname, const URI &aid )
		: IdentityHeaderBase( H_PASSERTEDIDENTITY, displayname, aid ) {}
};

/**
 * The P-Preferred-Identity header field is used from a user agent to a
 * trusted proxy to carry the identity the user sending the SIP message
 * wishes to be used for the P-Asserted-Header field value that the
 * trusted element will insert.
\verbatim
PPreferredID = "P-Preferred-Identity" HCOLON PPreferredID-value
			   *(COMMA PPreferredID-value)
PPreferredID-value = name-addr / addr-spec
\endverbatim
 */
class SIPDLL_API P_PreferredIdentityHeader : public IdentityHeaderBase
{
	friend class impl::SIPParser;
	inline P_PreferredIdentityHeader( RxContext& m, const char* hname )
		: IdentityHeaderBase( H_PPREFERREDIDENTITY, m, hname ) {}

public:
	inline P_PreferredIdentityHeader( const string& displayname, const URI &aid )
		: IdentityHeaderBase( H_PPREFERREDIDENTITY, displayname, aid ) {}
};

}}	// namespace

#endif

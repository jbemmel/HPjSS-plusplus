/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file RFC3261_Headers.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 *
 */
#ifndef RFC3261_HEADERS_H
#define RFC3261_HEADERS_H

#include "Header.h"
#include "SIPMessage.h"
#include "URI.h"
#include "exceptions.h"
#include "mystring.h"
#include "Transport.h"
#include "Dialog.h"
#include "Authentication.h"

// defined by ANSI-C
struct tm;

namespace SIP {
namespace impl { class SIPParser; class PublicationImpl; }

inline HeaderWithParams::HeaderWithParams(
	TOKEN t, RxContext &c, const char* hname )
: Header(t,c,hname), added(0)
{
}

inline bool Header::isSingleton() const
{
	switch (htype)	// TODO: better define a bool[] table for this
	{
	case H_CALL_ID:
	case H_CSEQ:
	case H_FROM:
	case H_TO:
	case H_EVENT:
	case H_TIMESTAMP:
	case H_MAX_FORWARDS:

	// all entity headers are singletons
	// case H_ACCEPT_ENCODING:
	// case H_ACCEPT_LANGUAGE:
	case H_CONTENT_LANGUAGE:
	case H_CONTENT_TYPE:
	case H_CONTENT_LENGTH:
	case H_CONTENT_DISPOSITION:
	case H_CONTENT_ENCODING:

	case H_AUTHENTICATION_INFO:

		/// @todo more
		// TraceEx( "isSingleton %d:true", htype );
		return true;

	default:
		return false;
	}
}

// helper class for headers that consist of 1 number only
class SIPDLL_API NumberHeader : public Header
{
protected:
	virtual const char* doParseValue() throw (ParseException,BadRequest);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	inline unsigned setValue( unsigned n ) {
		parseValue();
		this->value = n;
		this->setModified();
		return n;
	}

	inline unsigned getValue() const {
		parseValue();
		return value;
	}

protected:
	inline NumberHeader( TOKEN t, unsigned n )
		: Header( t, PARSED ), value(n) {}

	inline NumberHeader( TOKEN t, RxContext &m, const char* hname )
		: Header( t, m, hname ), value(0) {}

	unsigned value;
};

// helper class for headers that consist of 1 string(token) only
class TokenHeader : public Header
{
	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:

	/**
	 * Sets the token value of this header.
	 * @param v - the new value to set
	 */
	inline void setValue( const util::string& v ) {
		parseValue();
		this->value = v;
		this->serialized.invalidate();
	}

	/**
	 * Returns the token value of this header.
	 * @return token value (only valid in the context of
	 *  {@link SIPTransactionUser#processRequest} or other callbacks)
	 *
	 * @note Overrides Header#getValue
	 */
	inline const util::string& getValue() const {
		parseValue();
		return value;
	}

protected:
	inline TokenHeader( TOKEN t, const util::string& s )
		: Header( t, PARSED ), value(s) {}

	inline TokenHeader( TOKEN t, RxContext &m, const char* hname )
		: Header( t, m, hname ), value() {}

	util::string value;
};

// helper class for headers that consist of 1 string(token) with parameters
class TokenHeaderWithParams : public HeaderWithParams
{
public:
	/**
	 * Sets the token value of this header.
	 * @param v - the new value to set
	 */
	inline void setValue( const util::string& v ) {
		parseValue();
		this->value = v;
		this->serialized.invalidate();
	}

	/**
	 * Returns the token value of this header.
	 * @return token value (only valid in the context of
	 *  {@link SIPTransactionUser#processRequest} or other callbacks)
	 */
	inline const util::string& getValue() const {
		parseValue();
		return value;
	}

	/**
	 * Returns whether the value of this token is the wildcard '*' character
	 */
	inline bool isWildcard() const {
		return getValue().equals( string("*",1) );
	}

protected:
	inline TokenHeaderWithParams( TOKEN t, const util::string& s, Param *p )
		: HeaderWithParams( t, (FLAGS)(PARSED|NEEDS_HNAME), p ), value(s)
	{
	}

	inline TokenHeaderWithParams( TOKEN t, RxContext &m, const char* hname )
		: HeaderWithParams( t, m, hname ), value() {}

	inline TokenHeaderWithParams( TOKEN t, const string& ser ) throw()
		: HeaderWithParams( t, ser )
	{
	}

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	util::string value;	//< Token value of this header
};

// helper class for headers that consist of 1 string(word) with parameters
class SIPDLL_API WordHeaderWithParams : public TokenHeaderWithParams
{
protected:
	inline WordHeaderWithParams( TOKEN t, const util::string& s, Param *p )
		: TokenHeaderWithParams( t, s, p )
	{
	}

	inline WordHeaderWithParams( TOKEN t, RxContext &m, const char* hname )
		: TokenHeaderWithParams( t, m, hname ) {}

	inline WordHeaderWithParams( TOKEN t, const string& ser )
		: TokenHeaderWithParams( t, ser )
	{
	}

	// override to parse word (which may contain more chars than token)
	virtual const char* doParseValue() throw (ParseException);
};

// helper class for headers that consist of 1 number with parameters
class SIPDLL_API NumberHeaderWithParams : public HeaderWithParams
{
	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Sets the number value of this header.
	 * @param n - the new value to set
	 */
	inline void setValue( unsigned n ) {
		parseValue();
		this->value = n;
		this->serialized.invalidate();
	}

	/**
	 * Returns the token value of this header.
	 * @return token value (only valid in the context of
	 *  {@link SIPTransactionUser#processRequest} or other callbacks)
	 */
	inline unsigned getValue() const {
		parseValue();
		return value;
	}

protected:
	inline NumberHeaderWithParams( TOKEN t, unsigned n, Param *p )
		: HeaderWithParams( t, PARSED, p ), value(n)
	{
	}

	inline NumberHeaderWithParams( TOKEN t, RxContext &m, const char* hname )
		: HeaderWithParams( t, m, hname ), value(0) {}

	inline NumberHeaderWithParams( TOKEN t, const string& ser )
		: HeaderWithParams( t, ser )
	{
	}

	unsigned value;	//< Number value of this header (e.g. delta seconds)
};


// helper class for headers that consist of a list of tokens (separated by ',') all parsed each time)
class SIPDLL_API TokenListHeader : public Header
{
	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Checks if the given case-insensitive token appears in the value
	 * of this header.
	 *
	 * @param t - token to look for, case-insensitive
	 * @return true iff found
	 */
	bool hasToken( const string& t ) const;

	/**
	 * Returns the first token not found in the given list of case-insensitive tokens.
	 *
	 * @param list - tokens to look for, case-insensitive, ending with invalid token
	 * @return first token without a match, string::INVALID if all matching
	 */
	util::string firstNotIn( const string list[] ) const;


protected:
	inline TokenListHeader( TOKEN t, const util::string& list )
		: Header( t, PARSED ), tokenlist(list) {}

	inline TokenListHeader( TOKEN t, RxContext &m, const char* hname )
		: Header( t, m, hname ), tokenlist() {}

	string tokenlist;	//< List of tokens in this header, separated by ','
};

/* helper class for headers that consist of a list of media types
// (all parsed each time)
class MediaTypeListHeader : public Header
{
	virtual const char* doParseValue() throw (ParseException);

public:
	 **
	 * Checks if the given case-insensitive token appears in the value
	 * of this header.
	 *
	 * @param type - type to match, case insensitive (can be '*')
	 * @param subtype - subtype to match, case insensitive (can be '*')
	 * @return true iff found
	 *
	bool matches( const string& type, const string& subtype ) const;

protected:
	inline MediaTypeListHeader( TOKEN t, const util::string& value )
		: Header( t, (FLAGS) (PARSED | NEEDS_HNAME), value ) {}

	inline MediaTypeListHeader( TOKEN t, RxContext &m, const char* hname )
		: Header( t, m, hname ) {}
};
*/

/**
 * Base class for headers containing an URI value
 */
class URIHeaderBase : public HeaderWithParams
{
	virtual const char* doParseValue() throw (ParseException);

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Returns a reference to the URI part of this header
	 * @param invalidate - flag to invalidate this header's serialized form
	 *					   Use this when changes are made to the URI
	 */
	URI& getURI( bool invalidate=false );

	inline const URI& getURI( bool invalidate=false ) const {
		return const_cast<URIHeaderBase*>(this)->getURI(invalidate);
	}

	inline void setURI( const URI& u ) throw (ParseException) {

		// avoid invalidating other components, e.g. header params or display name
		this->parseValue();
		serialized.invalidate();
		address = u;
	}

	inline void setLr( Param &lr ) {
		address.addParameter( lr, false );
	}

	bool isThisElement( const URI &txPointURI ) const;

protected:
	inline URIHeaderBase( TOKEN r, const URI& u, Param* ps )
		: HeaderWithParams( r, (FLAGS)(PARSED|NEEDS_HNAME), ps ), address(u) {}

	inline URIHeaderBase( TOKEN r, RxContext &m, const char* hname )
		: HeaderWithParams( r, m, hname ) {}

	inline URIHeaderBase( TOKEN t, const string& ser )
		: HeaderWithParams( t, ser ) {}

	inline URIHeaderBase( URIHeaderBase &first, const char* comma )
		: HeaderWithParams( first, comma ) {}

	mutable URI address;
};

/// helper class for headers that consist of a display name + address
/// (e.g. From, To, Contact)
class SIPDLL_API NameAddressHeader : public URIHeaderBase
{
protected:
	virtual const char* doParseValue() throw (ParseException);

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * @return The displayname of this address header (without '"' if any)
	 *         invalid string if not present
	 * @todo unescape
	 */
	inline const string& getDisplayName() const throw (ParseException) {
		parseValue();
		return displayname;
	}

  /**
   * Sets the Displayname of this header
   * @todo escape '"' and '\\'
   */
	inline void setDisplayName( const string& s ) throw (ParseException) {
		parseValue();
		this->displayname = s;
	}

protected:
	inline NameAddressHeader( TOKEN t, const string& dn, const URI& u, Param *params = 0 )
		: URIHeaderBase( t, u, params ), displayname(dn) {}

	inline NameAddressHeader( TOKEN t, RxContext &c, const char* hname )
		: URIHeaderBase( t, c, hname ) {}

	inline NameAddressHeader( TOKEN t, const string& ser )
		: URIHeaderBase( t, ser ) {}

	inline NameAddressHeader( NameAddressHeader &first, const char* comma )
		: URIHeaderBase( first, comma ) {}

protected:
	string displayname;		//< optional, can be absent
};

/**
 * Base class for NameAddressHeader headers that can be present as
 * multiple values separated by ','
 */
class SIPDLL_API MultiNameAddressHeader : public NameAddressHeader
{
	const char* nextValue;	//< Start of next header on same line, if any

public:
	virtual Header* getNextSame( bool parseIfNotFound = true )
		throw (ParseException);

protected:
	inline MultiNameAddressHeader( NameAddressHeader& first, const char* comma )
		: NameAddressHeader( first, comma ), nextValue(0) {}

	inline MultiNameAddressHeader( TOKEN t, const string& dn, const URI& u, Param *params = 0 )
		: NameAddressHeader( t, dn, u, params ), nextValue(0) {}

	inline MultiNameAddressHeader( TOKEN t, RxContext &c, const char* hname )
		: NameAddressHeader( t, c, hname ), nextValue(0) {}

	inline MultiNameAddressHeader( TOKEN t, const string& ser )
		: NameAddressHeader( t, ser ), nextValue(0) {}

	// @override
	virtual const char* doParseValue() throw (ParseException);

	// @override
	virtual void updateParamInternal( const Param &exist );
};

/*
 * Base class for 'Server' and 'User-Agent' headers
 */
class SIPDLL_API ProductBase : public Header
{
	string product;		//< captured as a single string, app can disect if needed

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

protected:
	inline ProductBase( TOKEN t, const string& p )
		: Header( t, (FLAGS)(PARSED|NEEDS_HNAME) ), product(p) {}

	inline ProductBase( TOKEN t, RxContext &c, const char* hname )
		: Header( t, c, hname ) {}

public:
	/**
	 * Returns the value of this header as a single line
	 */
	const string& getProduct() const {
		parseValue();
		return product;
	}
};

/**
 * Base class for Subject and Organization headers
 */
class SIPDLL_API TextBase : public Header
{
	string text;

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

protected:
	inline TextBase( TOKEN t, const string &txt ) : Header( t ), text(txt) {}

	inline TextBase( TOKEN t, RxContext &m, const char* hname )
		: Header( t, m, hname ) {}

public:
	/**
	 * Returns the UTF-8 text value of this header, as a single line
	 * @note any embedded continuations are \em not removed
	 */
	inline const string& getText() const throw (ParseException) {
		parseValue(); return text;
	}
};


/**
 * Namespace for headers and methods defined in RFC 3261
 * @ingroup Syntax
 */
//@{
namespace RFC3261 {

/**
 * Base class for WWW-Authenticate and Proxy-Authenticate headers
 * These headers have parameters, but separated by ','
 */
class SIPDLL_API AuthenticationHeaderBase : public Header
{
public:
	/**
	 * Parses this header, returning all recognised parameters
	 * @param data [out] - structure to receive the parsed parameters
	 * @return true iff succesful
	 */
	bool parse( Challenge &data ) const;

	/// Allows instantiation of this class too, used internally
	inline AuthenticationHeaderBase( TOKEN t, const Challenge &ch )
		: Header( t, PARSED ), challenge(&ch) {}

protected:
	inline AuthenticationHeaderBase( TOKEN t, RxContext &c, const char* hname )
		: Header( t, c, hname ), challenge(0) {}

	inline AuthenticationHeaderBase( TOKEN t, const string& ser )
		: Header( t,ser ), challenge(0) {}

private:
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	const Challenge* challenge;	 //< only used for generated responses
};

/**
 * Declares the media types that are accepted.
 *
\verbatim
Accept         =  "Accept" HCOLON
                   [ accept-range *(COMMA accept-range) ]
accept-range   =  media-range *(SEMI accept-param)
media-range    =  ( "* / *" {without spaces}
                  / ( m-type SLASH "*" )
                  / ( m-type SLASH m-subtype )
                  ) *( SEMI m-parameter )
accept-param   =  ("q" EQUAL qvalue) / generic-param
qvalue         =  ( "0" [ "." 0*3DIGIT ] )
                  / ( "1" [ "." 0*3("0") ] )
\endverbatim
 */
class SIPDLL_API AcceptHeader : public HeaderWithParams	/// @todo MediaTypeListHeader with params!
{
	friend class impl::SIPParser;
	inline AcceptHeader( RxContext& m, const char* hname )
		: HeaderWithParams( H_ACCEPT, m, hname )
	{
		setFlag( MAY_BE_MULTI );
	}

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Constructs a new Accept header
	 * @param tokenlist - list of accepted media types (including parameters)
	 */
	inline AcceptHeader( const string &tokenlist )
		: HeaderWithParams( H_ACCEPT,  (FLAGS) (PARSED|NEEDS_HNAME|MAY_BE_MULTI), 0 )
	{
		// bit hacked...works?
		this->serialized = tokenlist;
	}

	/**
	 * Returns the list of media ranges present in this Accept header
	 */
	inline util::string getMediaRanges() const throw (ParseException)
	{
		return this->getValue();
	}
};

/**
 * Class representing Accept-Encoding headers
\verbatim
 Accept-Encoding  =  "Accept-Encoding" HCOLON [ encoding *(COMMA encoding) ]
 encoding         =  codings *(SEMI accept-param)
 codings          =  content-coding / "*"
 content-coding   =  token
\endverbatim
 *
 * @note Each comma-separated Accept-Encoding header is represented as 1 header object
 * @todo TokenListHeaderWithParams
 */
class SIPDLL_API AcceptEncodingHeader : public TokenHeaderWithParams
{
	friend class impl::SIPParser;
	inline AcceptEncodingHeader( RxContext &m, const char* hname )
		: TokenHeaderWithParams( H_ACCEPT_ENCODING, m, hname )
	{
		setFlag( MAY_BE_MULTI );
	}

public:
	/**
	 * Constructs a new Accept-Encoding header to be added to a
	 * request or response.
	 *
	 * @note Use stack-based allocation for efficiency, beware that
	 * the object does not go out of scope until after transmission
	 */
	inline AcceptEncodingHeader( const string& encoding )
		: TokenHeaderWithParams( H_ACCEPT_ENCODING, encoding, 0 )
	{
		setFlag( MAY_BE_MULTI );
	}
};

/**
 * Declares the accepted languages, with optional preference order ('q')
 *
\verbatim
Accept-Language  =  "Accept-Language" HCOLON
                     [ language *(COMMA language) ]
language         =  language-range *(SEMI accept-param)
language-range   =  ( ( 1*8ALPHA *( "-" 1*8ALPHA ) ) / "*" )
\endverbatim
 *
 * @note Each comma-separated Accept-Language header is represented as 1 header object
 * @todo TokenListHeaderWithParams
 */
class SIPDLL_API AcceptLanguageHeader : public TokenHeaderWithParams
{
	friend class impl::SIPParser;
	inline AcceptLanguageHeader( RxContext &m, const char* hname )
		: TokenHeaderWithParams( H_ACCEPT_LANGUAGE, m, hname )
	{
		setFlag(MAY_BE_MULTI);
	}

public:
	/**
	 * Constructs a new Accept-Language header
	 * @param lang - the accepted language, e.g. "en-us"
	 */
	inline AcceptLanguageHeader( const string& lang )
		: TokenHeaderWithParams( H_ACCEPT_LANGUAGE, lang, 0 )
	{
		setFlag(MAY_BE_MULTI);
	}
};

/**
 * Specifies an URI to an alternative ringtone
 * (for the UAS in INVITE, UAC in 180). Typically inserted by proxies
 *
\verbatim
Alert-Info: LAQUOT absoluteURI RAQUOT *( SEMI generic-param )
\endverbatim
 */
class SIPDLL_API AlertInfoHeader : public URIHeaderBase
{
	friend class impl::SIPParser;
	inline AlertInfoHeader( RxContext &m, const char* hname )
		: URIHeaderBase( H_ALERT_INFO, m, hname )
	{
		setFlag(MAY_BE_MULTI);
	}

public:
	/**
	 * Constructs a new Alert-Info header
	 * @param u - URI pointing to the ringtone to use
	 */
	inline AlertInfoHeader( const URI& u )
		: URIHeaderBase( H_ALERT_INFO, u, 0 )
	{
		setFlag(MAY_BE_MULTI);
	}
};

/**
 * Declares which SIP methods the UA allows
\verbatim
Allow  =  "Allow" HCOLON [Method *(COMMA Method)]
\endverbatim
 *
 * @note This is officially a multi-header (i.e. there can be
 * multiple separated by ',') but we recognise them as one header,
 * and provide convenience methods for checking if a particular method
 * is allowed. This avoids allocation of N-1 header objects
 */
class SIPDLL_API AllowHeader : public TokenListHeader
{
	friend class impl::SIPParser;
	inline AllowHeader( RxContext &m, const char* hname )
		: TokenListHeader( H_ALLOW, m, hname ) {}

public:
	/**
	 * Constructs a new Allow-Header
	 * @param methodlist - list of allowed methods, separated by ','
	 */
	inline AllowHeader( const string& methodlist )
		: TokenListHeader( H_ALLOW, methodlist ) {}

	/**
	 * Parses a list of methods, and returns a bitmask representing those methods
	 */
	static unsigned getAllowedMethods( const string& methodlist ) throw (ParseException);

	/**
	 * Returns the set of allowed methods
	 * @return bitmask of {@link SIPMessage::TYPE} representing
	 *   all methods present in this header.
	 *
	 * @note There can be more Allow headers in the message
	 */
	inline unsigned getAllowedMethods() const throw (ParseException) {
		return getAllowedMethods( string(valuestart,serialized.end()) );
	}
};

/**
 * Inserted by the UAS after authentication, provides mutual authentication
 *
\verbatim
Authentication-Info  =  "Authentication-Info" HCOLON ainfo
                        *(COMMA ainfo)
ainfo                =  nextnonce / message-qop
                         / response-auth / cnonce
                         / nonce-count
nextnonce            =  "nextnonce" EQUAL nonce-value
response-auth        =  "rspauth" EQUAL response-digest
response-digest      =  LDQUOT *LHEX RDQUOT
\endverbatim
 *
 * @note Does not allow arbitrary parameters
 */
class SIPDLL_API AuthenticationInfoHeader : public Header
{
	const AuthInfoData *value;

	friend class impl::SIPParser;
	inline AuthenticationInfoHeader( RxContext &m, const char* hname )
		: Header( H_AUTHENTICATION_INFO, m, hname ) {}

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Constructs a new Authentication-Info header
	 * @param d [in] - structure containing the parameters to add
	 */
	inline AuthenticationInfoHeader( const AuthInfoData &d )
		: Header( H_AUTHENTICATION_INFO ), value(&d) {}

	/**
	 * Parses this Authentication-Info header, and returns the parameters
	 * @param data [out] - structure to receive the parsed parameters
	 * @return true iff succeeded
	 */
	bool parse( AuthInfoData &data ) const;
};

/**
 * Used by UAC in request, contains response to a 401 challenge
 * (@see {@link SIP::RFC3261::WWWAuthenticateHeader})
 *
\verbatim
Authorization     =  "Authorization" HCOLON credentials
credentials       =  ("Digest" LWS digest-response)
                     / other-response
digest-response   =  dig-resp *(COMMA dig-resp)
dig-resp          =  username / realm / nonce / digest-uri
                      / dresponse / algorithm / cnonce
                      / opaque / message-qop
                      / nonce-count / auth-param
username          =  "username" EQUAL username-value
username-value    =  quoted-string
digest-uri        =  "uri" EQUAL LDQUOT digest-uri-value RDQUOT
digest-uri-value  =  rquest-uri ; Equal to request-uri as specified
                     by HTTP/1.1
message-qop       =  "qop" EQUAL qop-value

cnonce            =  "cnonce" EQUAL cnonce-value
cnonce-value      =  nonce-value
nonce-count       =  "nc" EQUAL nc-value
nc-value          =  8LHEX
dresponse         =  "response" EQUAL request-digest
request-digest    =  LDQUOT 32LHEX RDQUOT
auth-param        =  auth-param-name EQUAL
                     ( token / quoted-string )
auth-param-name   =  token
other-response    =  auth-scheme LWS auth-param
                     *(COMMA auth-param)
auth-scheme       =  token
\endverbatim
 */
class SIPDLL_API AuthorizationHeader : public Header
{
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	friend class impl::SIPParser;
	inline AuthorizationHeader( RxContext &m, const char* hname )
		: Header( H_AUTHORIZATION, m, hname ), data(0) {}

	friend class impl::DialogImpl;
	friend class impl::PublicationImpl;
	inline AuthorizationHeader( const string& serialized )
		: Header( H_AUTHORIZATION, serialized ), data(0) {}

protected:
	inline AuthorizationHeader( TOKEN proxy, AuthData &c )
		: Header( proxy ), data(&c) {}

	inline AuthorizationHeader( TOKEN proxy, RxContext &m, const char* hname )
		: Header( proxy, m, hname ), data(0) {}

public:
	/**
	 * Constructs a new Authorization header
	 * @param d [in] - parameters to add
	 */
	inline AuthorizationHeader( const AuthData &d )
		: Header( H_AUTHORIZATION ), data(&d) {}

	/**
	 * Parses the received data, looking for the following fields:
	 * username, realm, nonce, uri (put in domain field), response,
	 * algorithm, cnonce, opaque, qop, nc
	 *
	 * Other fields (eg domain, stale, etc) will NOT be set
	 *
	 * @return true if all required parameters are parsed succesfully
	 */
	bool parse( AuthData &d ) const;

private:
	mutable const AuthData *data;
};

/**
 * Mandatory header providing the Call-ID of the message
 *
\verbatim
Call-ID  =  ( "Call-ID" / "i" ) HCOLON callid
callid   =  word [ "@" word ]
\endverbatim
 *
 * @note Applications don't need to create instances of this header
 */
class SIPDLL_API CallIDHeader : public TokenHeader
{
	// Override: need to allow '@' in value, and 'word' chars
	virtual const char* doParseValue() throw (ParseException);

protected:
	// Used by In-Reply-To
	inline CallIDHeader( TOKEN t, const util::string &callid )
		: TokenHeader( t, callid ) {}

	inline CallIDHeader( TOKEN t, RxContext &m, const char* hname )
		: TokenHeader( t, m, hname ) {}

	friend class impl::SIPParser;
	inline CallIDHeader( RxContext &m, const char* hname )
		throw (BadRequest,ParseException);

public:
	/**
	 * Constructs a new Call-ID header
	 * @note Applications shouldn't use this
	 */
	inline CallIDHeader( const util::string &callid )
		: TokenHeader( H_CALL_ID, callid ) {}

	/**
	 * Compares this Call-ID header with another one
	 *
	 * @note RFC3261 section 8.1.1.4: call-ids are case sensitive,
	 *		 and are compared byte-by-byte
	 */
	inline bool equals( const CallIDHeader &h ) const {
		return this->getValue().equals( h.getValue() );
	}

	/**
	 * Returns a hash value for this Call-ID header
	 */
	inline unsigned hash() const {
		return this->getValue().hash();
	}

};

/**
 * Class representing the Call-Info header
\verbatim
Call-Info   =  "Call-Info" HCOLON info *(COMMA info)
info        =  LAQUOT absoluteURI RAQUOT *( SEMI info-param)
info-param  =  ( "purpose" EQUAL ( "icon" / "info"
               / "card" / token ) ) / generic-param
\endverbatim
*/
class SIPDLL_API CallInfoHeader : public URIHeaderBase
{
	friend class impl::SIPParser;
	inline CallInfoHeader( RxContext &m, const char* hname )
		: URIHeaderBase( H_CALL_INFO, m, hname )
	{
		setFlag(MAY_BE_MULTI);
	}

public:
	inline CallInfoHeader( const URI &u )
		: URIHeaderBase( H_CALL_INFO, u, 0 )
	{
		setFlag(MAY_BE_MULTI);
	}

	/**
	 * Returns the 'purpose' parameter of this header
	 * @return purpose, e.g. "icon", "info", "card" or other
	 */
	inline string getPurpose() const {
		return this->getParameter(string("purpose",7));
	}
};

/**
 * Provides a Contact address, to be used as remote target (in dialogs)
 * or forwarding address (in registrations)
\verbatim
Contact        =  ("Contact" / "m" ) HCOLON
                  ( STAR / (contact-param *(COMMA contact-param)))
contact-param  =  (name-addr / addr-spec) *(SEMI contact-params)
name-addr      =  [ display-name ] LAQUOT addr-spec RAQUOT
addr-spec      =  SIP-URI / SIPS-URI / absoluteURI
display-name   =  *(token LWS)/ quoted-string

contact-params     =  c-p-q / c-p-expires
                      / contact-extension
c-p-q              =  "q" EQUAL qvalue
c-p-expires        =  "expires" EQUAL delta-seconds
contact-extension  =  generic-param
delta-seconds      =  1*DIGIT
\endverbatim
 */
class SIPDLL_API ContactHeader : public MultiNameAddressHeader
{
	friend class impl::SIPParser;
	friend class MultiNameAddressHeader;

	inline ContactHeader( RxContext &m, const char* hname )
		: MultiNameAddressHeader( H_CONTACT, m, hname ) {}

	// override to detect '*'
	virtual const char* doParseValue() throw (ParseException);

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	inline ContactHeader( MultiNameAddressHeader &first, const char* comma )
		: MultiNameAddressHeader( first, comma ) {}

public:
	/**
	 * Constructs a wildcard Contact header, to be used in REGISTER
	 */
	inline ContactHeader()
		: MultiNameAddressHeader( H_CONTACT, string::INVALID, URI(), 0 )
	{
		address.setWildCard();
	}

	/**
	 * Constructs a new Contact header, optionally with parameters
	 * @param displayname - displayname to use, can be string()
	 * @param uri - URI to use
	 * @param params - optional Contact parameters, default 0
	 *
	 * @note Applications usually don't need to use this constructor,
	 *       the stack manages the Contact header within dialogs
	 */
	inline ContactHeader( const string& displayname, const URI& uri,
		Param *params = 0 )
		: MultiNameAddressHeader( H_CONTACT, displayname, uri, params )
	{
	}

	/**
	 * \internal Constructs a Contact header based on a serialized string
	 * ('\\r\\nContact/m: <...>')
	 *
	 * @note Used internally only
	 */
	inline ContactHeader( const string& ser )
		: MultiNameAddressHeader( H_CONTACT, ser )
	{
	}

	/**
	 * Returns whether this Contact is a wildcard ('*') address
	 */
	inline bool isWildCard() const {
		return this->getURI().isWildCard();
	}

	/**
	 * Returns the value of the 'expires' parameter, 0 upon parse error, -1 if not found
	 */
	inline int getExpires() const {
		return this->getIntParameter("expires");
	}
};

/**
 * Declares the nature of the message content
 *
\verbatim
Content-Disposition   =  "Content-Disposition" HCOLON
                         disp-type *( SEMI disp-param )
disp-type             =  "render" / "session" / "icon" / "alert"
                         / disp-extension-token
\endverbatim
 */
class SIPDLL_API ContentDispositionHeader : public TokenHeader
{
	friend class impl::SIPParser;
	inline ContentDispositionHeader( RxContext &m, const char* hname )
		: TokenHeader( H_CONTENT_DISPOSITION, m, hname ) {}

public:
	/**
	 * Constructs a new Content-Disposition header
	 * @param d - disposition value, e.g. "icon"
	 */
	inline ContentDispositionHeader( const string& d )
		: TokenHeader( H_CONTENT_DISPOSITION, d ) {}
};

/**
 * Defines the encoding of the message body
 * Note: If multiple encodings have been applied to an entity-body, the
 * content codings MUST be listed in the order in which they were
 * applied.
 *
\verbatim
Content-Encoding  =  ( "Content-Encoding" / "e" ) HCOLON
                     content-coding *(COMMA content-coding)
content-coding    =  token
\endverbatim
 */
class SIPDLL_API ContentEncodingHeader : public TokenListHeader
{
	friend class impl::SIPParser;
	inline ContentEncodingHeader( RxContext &m, const char* hname )
		: TokenListHeader( H_CONTENT_ENCODING, m, hname )
	{
		setFlag(MAY_BE_MULTI);
	}

public:
	inline ContentEncodingHeader( const string &encoding )
		: TokenListHeader( H_CONTENT_ENCODING, encoding )
	{
		setFlag(MAY_BE_MULTI);
	}
};

/**
 * The Content-Language entity-header field describes the natural
 * language(s) (plural!) of the intended audience for the enclosed entity.
 *
\verbatim
Content-Language  =  "Content-Language" HCOLON language-tag *(COMMA language-tag)
language-tag      =  primary-tag *( "-" subtag )
primary-tag       =  1*8ALPHA
subtag            =  1*8ALPHA
\endverbatim
 */
class SIPDLL_API ContentLanguageHeader : public TokenListHeader
{
	friend class impl::SIPParser;
	inline ContentLanguageHeader( RxContext &m, const char* hname )
		: TokenListHeader( H_CONTENT_LANGUAGE, m, hname )
	{
		setFlag(MAY_BE_MULTI);
	}

public:
	inline ContentLanguageHeader( const string& lang )
		: TokenListHeader( H_CONTENT_LANGUAGE, lang )
	{
		setFlag(MAY_BE_MULTI);
	}
};

/**
 * Class representing the Content-Length header.
 *
 */
class SIPDLL_API ContentLengthHeader : public NumberHeader
{
	friend class impl::SIPParser;
	inline ContentLengthHeader( RxContext &m, const char* hname )
		throw (BadRequest,ParseException);

public:
	/**
	 * Constructs a new Content-Length header
	 * @param l - size of the content in bytes
	 */
	inline ContentLengthHeader( unsigned l )
		: NumberHeader( H_CONTENT_LENGTH, l ) {}
};

/**
 * Class representing a Content-Type header.
 * The content type indicates the syntax used for the body
 *
 \verbatim
Content-Type     =  ( "Content-Type" / "c" ) HCOLON media-type
media-type       =  m-type SLASH m-subtype *(SEMI m-parameter)
m-type           =  discrete-type / composite-type
discrete-type    =  "text" / "image" / "audio" / "video"
                    / "application" / extension-token
composite-type   =  "message" / "multipart" / extension-token
extension-token  =  ietf-token / x-token
ietf-token       =  token
x-token          =  "x-" token
m-subtype        =  extension-token / iana-token
iana-token       =  token
m-parameter      =  m-attribute EQUAL m-value
m-attribute      =  token
m-value          =  token / quoted-string
\endverbatim
 */
class SIPDLL_API ContentTypeHeader : public HeaderWithParams
{
	string type_subtype;	// e.g. "application/sdp"

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	friend class impl::SIPParser;
	inline ContentTypeHeader( RxContext &m, const char* hname )
		: HeaderWithParams( H_CONTENT_TYPE, m, hname ) {}

public:
	/**
	 * Constructs a new Content-Type header
	 * @param type_and_subtype - media type+subtype, e.g. "application/sdp"
	 */
	inline ContentTypeHeader( const util::string& type_and_subtype )
		: HeaderWithParams( H_CONTENT_TYPE, PARSED, 0 ), type_subtype(type_and_subtype) {}

	/**
	 * Returns the media type and sub type (e.g. application/sdp)
	 * @return single string representing type/subtype
	 */
	inline util::string getContentType() const throw (ParseException) {
		parseValue();
		return type_subtype;
	}

	/**
	 * Returns the media type (e.g. "application")
	 */
	inline util::string getMediaType() const throw (ParseException) {
		parseValue();
		int slash = type_subtype.indexOf('/');
		return type_subtype.substring( 0, slash );
	}

	/**
	 * Returns the media sub type (e.g. "sdp")
	 */
	inline util::string getMediaSubType() const throw (ParseException) {
		parseValue();
		int slash = type_subtype.indexOf('/');
		return type_subtype.substring( slash+1 );
	}


	inline bool equals( const string& _type, const string& _stype ) const {
		util::string t = this->getMediaType();
		util::string s = this->getMediaSubType();
		return t.equalsIgnoreCase(_type) && s.equalsIgnoreCase(_stype);
	}

	inline bool matches( const string& _type, const string& _stype ) const {
		return this->equals( _type, _stype )
			|| (_stype.equals("*")
				&& ( _type.equals("*") || getMediaType().equalsIgnoreCase(_type)));
	}

	inline void setContentType( const string& type_and_subtype ) {

		parseValue();
		this->type_subtype = type_and_subtype;
	}
};


/**
 * Used for sequencing requests within a dialog, mandatory header.
 *
\verbatim
CSeq  =  "CSeq" HCOLON 1*DIGIT LWS Method
\endverbatim
 *
 * @note CSeq : 0 is valid
 */
class SIPDLL_API CSeqHeader : public Header
{
	string method;	//< Method, case sensitive
	unsigned seq;	//< Sequence number, 0..2^32-1 (dont start > 2^31-1)

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	friend class impl::SIPParser;
	inline CSeqHeader( RxContext &m, const char* hname )
		throw (BadRequest,ParseException);

public:
	/**
	 * Constructs a new CSeq header
	 * @param cseq - sequence number, should be < 2^31
	 * @param met  - method (capitals)
	 *
	 * @note Applications should not create this header directly,
	 *       it is managed by the stack
	 */
	inline CSeqHeader( unsigned cseq, const string& met ) throw (ProtocolException)
		: Header( H_CSEQ, (FLAGS)(PARSED|NEEDS_HNAME) ), method(met), seq(cseq)
	{
		if ( cseq >= (unsigned) (1<<31) ) {
			throw ProtocolException( BAD_REQUEST, "CSeq out of range" );
		}
	}

	/**
	 * Returns the method part of this header
	 * @return The method part of this CSeq header, e.g. "INVITE"
	 *
	 * @note use {@link #getMethodToken} instead, unless the
	 *        method is non-standard
	 */
	inline const string& getMethod() const throw (ParseException) {
		parseValue();
		return method;
	}

	/**
	 * Sets the method part of this header. Used for unsupported methods
	 */
	inline void setMethod( const string& m ) throw (ParseException) {
		parseValue();
		this->method = m;
		this->setModified();
	}

	/**
	 * Returns the method part of this header as a {@link SIP::TOKEN} (M_*)
	 */
	TOKEN getMethodToken() const throw (ParseException);

	/**
	 * Returns the sequence number in this CSeq header
	 * @return sequence number, range [0..2^32-1]
	 */
	inline unsigned getSequenceNumber() const throw (ParseException) {
		parseValue();
		return seq;
	}

	/**
	 * Determines if this CSeq header equals another CSeq header
	 * @return seq==c.seq && method==c.method
	 */
	inline bool equals( const CSeqHeader &c ) const throw (ParseException) {
		return getSequenceNumber() == c.getSequenceNumber()
			&& getMethod().equals( c.getMethod() );
	}

	/**
	 * Sets the sequence number in this CSeq header
	 *
	 * @note Applications should not need to use this
	 */
	inline void setSequenceNumber( unsigned n ) throw (ParseException) {
		parseValue();
		this->seq = n;
		this->setModified();
	}

	/**
	 * Increments this CSeq number by 1 (used for re-sending request upon challenge)
	 */
	inline void increment() throw (ParseException) {
		parseValue();
		++this->seq;
		this->setModified();
	}
};

/**
 * Represents the time at which a message was sent
 *
\verbatim
Date          =  "Date" HCOLON SIP-date
SIP-date      =  rfc1123-date
rfc1123-date  =  wkday "," SP date1 SP time SP "GMT"
date1         =  2DIGIT SP month SP 4DIGIT
                 ; day month year (e.g., 02 Jun 1982)
time          =  2DIGIT ":" 2DIGIT ":" 2DIGIT
                 ; 00:00:00 - 23:59:59
wkday         =  "Mon" / "Tue" / "Wed"
                 / "Thu" / "Fri" / "Sat" / "Sun"
month         =  "Jan" / "Feb" / "Mar" / "Apr"
                 / "May" / "Jun" / "Jul" / "Aug"
                 / "Sep" / "Oct" / "Nov" / "Dec"
\endverbatim

 * Example: Date: Sat, 13 Nov 2010 23:29:00 GMT
 */
class SIPDLL_API DateHeader : public Header
{
	friend class impl::SIPParser;
	inline DateHeader( RxContext &m, const char* hname )
		: Header( H_DATE, m, hname ) {}

	// read-only, so dont need this
	virtual unsigned writeModified( char[] /* buf */, int /* limit */ ) const
		throw (NeedMoreBufferException) { return 0; }

public:
	/**
	 * Constructs a new Date header, using the current time as value
	 * @param buf - buffer to construct the date value, must remain valid
	 */
	DateHeader( char buf[32] );

	/**
	 * Retrieves the value of this header as a ANSI-C 'tm' structure
	 * @param time [out] - time structure to receive the parsed date info
	 *
	 * @return true iff parsed succesfully
	 */
	bool getValue( tm& time ) const;

	/**
	 * Returns the value of this Date header, as it was received
	 * @return string value of this header (leading whitespace removed)
	 */
	inline const string getValueAsString() const {
		return util::string( valuestart, serialized.end() );
	}
};

/**
 * Provides additional error information, in 3xx-6xx responses
 *
\verbatim
Error-Info  =  "Error-Info" HCOLON error-uri *(COMMA error-uri)
error-uri   =  LAQUOT absoluteURI RAQUOT *( SEMI generic-param )
\endverbatim
 *
 * Only allowed in 3xx-6xx responses, can be added by proxies
 */
class SIPDLL_API ErrorInfoHeader : public URIHeaderBase
{
	friend class impl::SIPParser;
	inline ErrorInfoHeader( RxContext &m, const char* hname )
		: URIHeaderBase( H_ERROR_INFO, m, hname )
	{
		setFlag(MAY_BE_MULTI);
	}

public:
	/**
	 * Constructs a new Error-Info header
	 * @param u - the URI to use
	 */
	inline ErrorInfoHeader( const URI& u )
		: URIHeaderBase( H_ERROR_INFO, u, 0 )
	{
		setFlag(MAY_BE_MULTI);
	}
};

/**
 * Represents the Expires header.
 *
 * The Expires header is used in requests/responses to provide an expiration time (in seconds)
\verbatim
Expires			=  "Expires" HCOLON delta-seconds
delta-seconds   =  1*DIGIT
\endverbatim
 */
class SIPDLL_API ExpiresHeader : public NumberHeader
{
	friend class impl::SIPParser;
	inline ExpiresHeader( RxContext &m, const char* hname )
		: NumberHeader( H_EXPIRES, m, hname ) {}

public:
	inline ExpiresHeader( unsigned n )
		: NumberHeader( H_EXPIRES, n ) {}

};

/**
 * Represents the From header
 */
class SIPDLL_API FromHeader : public NameAddressHeader
{
	friend class impl::SIPParser;
	inline FromHeader( RxContext &m, const char* hname )
		throw (BadRequest,ParseException);

public:
	/**
	 * Constructs a new from header
	 * @param displayname - optional displayname
	 * @param u - URI
	 *
	 * @note this method will remove any disallowed components in the URI
	 */
	inline FromHeader( const string& displayname, const URI& u ) throw (ParseException)
		: NameAddressHeader( H_FROM, displayname, u )
	{
		this->address.removePort();
		this->address.removeHeaders();
	}

	/**
	 * Constructs a From header based on a To header, not including the tag
	 */
	explicit inline FromHeader( const ToHeader &to ) throw (ParseException);
	// implementation below

	inline const string getTag() const {
		return this->getParameter("tag");
	}

	inline void setTag( Param &t ) {
		this->addParameter(t);
	}

};

/**
 * Represents the In-Reply-To header.
\verbatim
In-Reply-To  =  "In-Reply-To" HCOLON callid *(COMMA callid)
\endverbatim
 */
class SIPDLL_API InReplyToHeader : public CallIDHeader
{
	friend class impl::SIPParser;
	inline InReplyToHeader( RxContext &m, const char* hname )
		: CallIDHeader( H_IN_REPLY_TO, m, hname )
	{
		setFlag(MAY_BE_MULTI);
	}

public:

	/**
	 * Constructs a new In-Reply-To header with the given list of call-ids
	 * @param callIdList - comma-separated list of Call-ID values
	 */
	inline InReplyToHeader( const util::string& callIdList )
		: CallIDHeader( H_IN_REPLY_TO, callIdList )
	{
		setFlag(MAY_BE_MULTI);
	}
};

/**
 * Max-Forwards serves to limit the number of hops a request can make on
 * the way to its destination.  It consists of an integer that is
 * decremented by one at each hop.
 */
class SIPDLL_API MaxForwardsHeader : public NumberHeader
{
	friend class impl::SIPParser;
	inline MaxForwardsHeader( RxContext &m, const char* hname )
		throw (BadRequest,BadResponse,ParseException);

	// Override to check for value range
	virtual const char* doParseValue() throw (ParseException,BadRequest);

public:
	/**
	 * Constructs a new Max-Forwards header
	 * @param n - maximum number of hops to traverse, range [0..255]
	 */
	inline MaxForwardsHeader( unsigned n ) throw (InvalidArgumentException)
		: NumberHeader( H_MAX_FORWARDS, n )
	{
		if (n>255) {
			throw InvalidArgumentException(
				"MaxForwards > 255 not allowed" );
		}
	}

	/**
	 * Attempts to decrement Max-Forwards,
	 * @return true iff succeeded, false if request should not be forwarded
	 * @throw BadRequest iff Max-Forwards out of range (>255)
	 */
	inline bool decrement() throw (BadRequest,ParseException) {
		if (getValue()>0) {
			this->setModified();
			--value;
			return true;	// OK
		} else {
			return false;
		}
	}
};

/**
 * Represents the Min-Expires header
\verbatim
Min-Expires  =  "Min-Expires" HCOLON delta-seconds
\endverbatim
 */
class SIPDLL_API MinExpiresHeader : public NumberHeader
{
	friend class impl::SIPParser;
	inline MinExpiresHeader( RxContext &m, const char* hname )
		: NumberHeader( H_MIN_EXPIRES, m, hname ) {}

public:
	/**
	 * Constructs a new Min-Expires header
	 * @param n - minimum expiration value (in seconds)
	 */
	inline MinExpiresHeader( unsigned n )
		: NumberHeader( H_MIN_EXPIRES, n ) {}
};

/**
 * Rarely used
 *
\verbatim
MIME-Version  =  "MIME-Version" HCOLON 1*DIGIT "." 1*DIGIT
\endverbatim
 *
 * Note: parsed as token header, no check on correctness of syntax
 */
class SIPDLL_API MIMEVersionHeader : public TokenHeader
{
	friend class impl::SIPParser;
	inline MIMEVersionHeader( RxContext &m, const char* hname )
		: TokenHeader( H_MIME_VERSION, m, hname ) {}

public:
	inline MIMEVersionHeader( const string& v )
		: TokenHeader( H_MIME_VERSION, v ) {}
};

/**
 * Represents the Organization header
 */
class SIPDLL_API OrganizationHeader : public TextBase
{
	friend class impl::SIPParser;
	inline OrganizationHeader( RxContext &m, const char* hname )
		: TextBase( H_ORGANIZATION, m, hname ) {}

public:
	/**
	 * Constructs a new Organization header
	 * @param utf8 - UTF8 description of the organization
	 */
	inline OrganizationHeader( const string& utf8 )
		: TextBase( H_ORGANIZATION, utf8 ) {}
};

/**
 * Indicates the priority (urgency) of an INVITE request, as perceived by the caller
 */
class SIPDLL_API PriorityHeader : public TokenHeader
{
	friend class impl::SIPParser;
	inline PriorityHeader( RxContext &m, const char* hname )
		: TokenHeader( H_PRIORITY, m, hname ) {}

public:
	/**
	 * Constructs a new Priority header
	 * @param p - priority value (e.g. "urgent")
	 */
	inline PriorityHeader( const string& p )
		: TokenHeader( H_PRIORITY, p ) {}

	/**
	 * Returns the priority value (one of "non-urgent", "normal", "urgent", and "emergency",
	 * or other)
	 */
	inline const string& getPriority() const throw (ParseException) {
		return this->getValue();
	}
};

/**
 * Represents the Proxy-Authenticate header
 *
 * This header is used by a proxy to challenge a UAC
 * This header is processed by SIPDialogLayer#handleChallenge (or Publication#handleChallenge)
 *
\verbatim
Proxy-Authenticate  =  "Proxy-Authenticate" HCOLON challenge
challenge           =  ("Digest" LWS digest-cln *(COMMA digest-cln))
                       / other-challenge
other-challenge     =  auth-scheme LWS auth-param
                       *(COMMA auth-param)
digest-cln          =  realm / domain / nonce
                        / opaque / stale / algorithm
                        / qop-options / auth-param
realm               =  "realm" EQUAL realm-value
realm-value         =  quoted-string
domain              =  "domain" EQUAL LDQUOT URI
                       *( 1*SP URI ) RDQUOT
URI                 =  absoluteURI / abs-path
nonce               =  "nonce" EQUAL nonce-value
nonce-value         =  quoted-string
opaque              =  "opaque" EQUAL quoted-string
stale               =  "stale" EQUAL ( "true" / "false" )
algorithm           =  "algorithm" EQUAL ( "MD5" / "MD5-sess"
                       / token )
qop-options         =  "qop" EQUAL LDQUOT qop-value
                       *("," qop-value) RDQUOT
qop-value           =  "auth" / "auth-int" / token
\endverbatim
 *
 *
 */
class SIPDLL_API ProxyAuthenticateHeader : public AuthenticationHeaderBase
{
	friend class impl::SIPParser;
	inline ProxyAuthenticateHeader( RxContext &m, const char* hname )
		: AuthenticationHeaderBase( H_PROXY_AUTHENTICATE, m, hname ) {}

public:
	/**
	 * Constructs a new Proxy-Authenticate header
	 * @param ch - parameters to use for this header
	 */
	inline ProxyAuthenticateHeader( const Challenge &ch )
		: AuthenticationHeaderBase( H_PROXY_AUTHENTICATE, ch ) {}
};

/**
 * Represents the Proxy-Authorization header
\verbatim
Proxy-Authorization  =  "Proxy-Authorization" HCOLON credentials
\endverbatim
 *
 * This header is used by a UAC to respond to a challenge by a proxy.
 * This header is added by SIPDialogLayer#handleChallenge (or Publication#handleChallenge)
 */
class SIPDLL_API ProxyAuthorizationHeader : public AuthorizationHeader
{
	friend class impl::SIPParser;
	inline ProxyAuthorizationHeader( RxContext &m, const char* hname )
		: AuthorizationHeader( H_PROXY_AUTHORIZATION, m, hname ) {}

public:
	/**
	 * Constructs a new Proxy-Authorization header
	 * @param d - parameters to use
	 */
	inline ProxyAuthorizationHeader( AuthData &d )
		: AuthorizationHeader( H_PROXY_AUTHORIZATION, d ) {}

};

/**
 * Represents the Proxy-Require header
 *
 * The Proxy-Require header field is used by the UAC to indicate proxy-sensitive
 * features that must be supported by the proxy.
 */
class SIPDLL_API ProxyRequireHeader : public TokenListHeader
{
	friend class impl::SIPParser;
	inline ProxyRequireHeader( RxContext &m, const char* hname )
		: TokenListHeader( H_PROXY_REQUIRE, m, hname ) {}

public:
	/**
	 * Constructs a new Proxy-Require header
	 * @param tokenlist - list of required features
	 */
	inline ProxyRequireHeader( const string& tokenlist )
		: TokenListHeader( H_PROXY_REQUIRE, tokenlist ) {}
};

/**
 * Represents a Record-Route header
 *
 * Record-Route headers are inserted by proxies to stay in the path for mid-dialog requests.
 * @note use Util::Proxy::RECORDROUTE
 */
class SIPDLL_API RecordRouteHeader : public MultiNameAddressHeader
{
	friend class impl::SIPParser;
	friend class MultiNameAddressHeader;

	inline RecordRouteHeader( RxContext &m, const char* hname )
		: MultiNameAddressHeader( H_RECORD_ROUTE, m, hname ) {}

	inline RecordRouteHeader( MultiNameAddressHeader &first, const char* comma )
		: MultiNameAddressHeader( first, comma ) {}

public:
	/**
	 * Constructs a new Record-Route header
	 * @param u  - URI to use
	 * @param ps - [optional] list of header parameters
	 */
	inline RecordRouteHeader( const URI& u, Param *ps = 0 )
		: MultiNameAddressHeader( H_RECORD_ROUTE, string::INVALID, u, ps ) {}
};

/**
 * Represents the Reply-To header.
 *
 */
class SIPDLL_API ReplyToHeader : public NameAddressHeader
{
	friend class impl::SIPParser;
	inline ReplyToHeader( RxContext &m, const char* hname )
		: NameAddressHeader( H_REPLY_TO, m, hname ) {}

public:
	inline ReplyToHeader( const string &displayName, const URI& u )
		: NameAddressHeader( H_REPLY_TO, displayName, u ) {}
};

/**
 * Represents the Require header
 *
 * The Require header field is used by the UAC to indicate
 * features that must be supported by the UAS.
 */
class SIPDLL_API RequireHeader : public TokenListHeader
{
	friend class impl::SIPParser;
	inline RequireHeader( RxContext &m, const char* hname )
		: TokenListHeader( H_REQUIRE, m, hname ) {}

public:
	/**
	 * Constructs a new Require header
	 * @param tokenlist - list of feature tokens
	 */
	inline RequireHeader( const string& tokenlist )
		: TokenListHeader( H_REQUIRE, tokenlist ) {}
};

/**
 * Represents the Retry-After header
\verbatim
Retry-After  =  "Retry-After" HCOLON delta-seconds
                [ comment ] *( SEMI retry-param )
retry-param  =  ("duration" EQUAL delta-seconds) / generic-param
\endverbatim
 *
 * May only appear in error responses. One of the few headers that may contain
 * a 'comment', current implementation ignores it
 */
class SIPDLL_API RetryAfterHeader : public HeaderWithParams
{
	unsigned value;

	friend class impl::SIPParser;
	inline RetryAfterHeader( RxContext &m, const char* hname )
		: HeaderWithParams( H_RETRY_AFTER, m, hname ), value(0) {}

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Constructs a new Retry-After header
	 * @param n - number of seconds to wait before retrying
	 * @param duration - optional "duration" parameter, indicates how long the caller
	 *					 will be reachable
	 */
	inline RetryAfterHeader( unsigned n, Param *duration = 0 )
		: HeaderWithParams( H_RETRY_AFTER, PARSED, duration ), value(n) {}

	/**
	 * Returns the delta-seconds part of this Retry-After header
	 * @return unsigned representing the number of seconds to wait before retrying
	 */
	inline unsigned getRetryAfter() const {
		parseValue();
		return value;
	}

	/**
	 * Returns the value of the 'duration' parameter, -1 if not present
	 * @return Value of the "duration" parameter, -1 if not present
	 */
	inline int getDuration() const {
		return this->getIntParameter( string("duration",8) );
	}
};

/**
 * Class representing "Route" headers.
 */
class SIPDLL_API RouteHeader : public MultiNameAddressHeader
{
	friend class impl::SIPParser;
	friend class MultiNameAddressHeader;

	// ParseException: when header is > 1300 bytes
	inline RouteHeader( RxContext &m, const char* hname )
		throw (BadResponse,ParseException);

	inline RouteHeader( MultiNameAddressHeader &first, const char* comma )
		: MultiNameAddressHeader( first, comma ) {}

public:
	/**
	 * Constructs a new Route header
	 * @param u  - URI to use (should normally include the 'lr' parameter)
	 * @param ps - [optional] header parameters
	 *
	 * @note Use {@link LooseRouteHeader} instead
	 */
	inline RouteHeader( const URI& u, Param *ps = 0 )
		: MultiNameAddressHeader( H_ROUTE, string::INVALID, u, ps ) {}

	/**
	 * Constructs a Route header using a serialized string
	 * @param ser : serialized string, \\r\\nRoute: <sip:x>, <sip:y>, ...
	 */
	inline RouteHeader( const util::string &ser )
		: MultiNameAddressHeader( H_ROUTE, ser ) {}
};


/**
 * The Server header field contains information about the software used
 * by the UAS to handle the request.
 *
 * @note HPjSS++ automatically inserts a Server header in 100 Trying
 *       responses (which are automatically generated)
 *
\verbatim
Server           =  "Server" HCOLON server-val *(LWS server-val)
server-val       =  product / comment
product          =  token [SLASH product-version]
product-version  =  token
\endverbatim
 */
class SIPDLL_API ServerHeader : public ProductBase
{
	friend class impl::SIPParser;
	inline ServerHeader( RxContext &m, const char* hname )
		: ProductBase( H_SERVER, m, hname ) {}

public:
	inline ServerHeader( const string& prod )
		: ProductBase( H_SERVER, prod ) {}
};

/**
 * Class representing the Subject header, used (only) in INVITE requests
 * @note Can be empty
 */
class SIPDLL_API SubjectHeader : public TextBase
{
	friend class impl::SIPParser;
	inline SubjectHeader( RxContext &m, const char* hname )
		: TextBase( H_SUBJECT, m, hname ) {}

public:
	/**
	 * Constructs a new Subject header
	 * @param s - UTF-8 encoded text representing the subject of the INVITE request
	 */
	inline SubjectHeader( const string& s )
		: TextBase( H_SUBJECT, s ) {}
};

/**
 * Represents the Supported header
 * @note Can be empty
 */
class SIPDLL_API SupportedHeader : public TokenListHeader
{
	friend class impl::SIPParser;
	inline SupportedHeader( RxContext &m, const char* hname )
		: TokenListHeader( H_SUPPORTED, m, hname ) {}

public:
	inline SupportedHeader( const string& t )
		: TokenListHeader( H_SUPPORTED, t ) {}
};

/**
 * Timestamp header.
 * Official syntax:
 *	Timestamp  =  "Timestamp" HCOLON 1*(DIGIT) [ "." *(DIGIT) ] [ LWS delay ]
 *	delay      =  *(DIGIT) [ "." *(DIGIT) ]
 *
 * We only use an integer number of ms
 *
 * The problem with Timestamp headers is that peers often don't copy them
 * (except for 100 Trying)
 */
class SIPDLL_API TimestampHeader : public NumberHeader
{
	friend class impl::SIPParser;
	inline TimestampHeader( RxContext &m, const char* hname )
		: NumberHeader( H_TIMESTAMP, m, hname ) {}

public:
	// Records the current time (at creation time, in ms)
	TimestampHeader(  );

	/**
	 * Returns the number of ms between now and the time the timestamp was originally created
	 */
	unsigned getMeasuredMs() const;
};

/**
 * Mandatory header, defines the intended recipient AoR
 */
class SIPDLL_API ToHeader : public NameAddressHeader
{
	friend class impl::SIPParser;
	inline ToHeader( RxContext &m, const char* hname )
		throw (BadRequest,ParseException);

public:
	/**
	 * Constructs a new to header
	 * @param displayName - optional displayname
	 * @param u - URI
	 *
	 * @note this method will remove any disallowed componentes from the URI
	 */
	inline ToHeader( const string& displayName, const URI& u )
		: NameAddressHeader( H_TO, displayName, u )
	{
		this->address.removePort();
		this->address.removeHeaders();
		// XX 'method' also not allowed
	}

	/**
	 * Constructs a To header based on a From header (not copying the tag)
	 */
	explicit inline ToHeader( const FromHeader &from ) throw (ParseException)
		: NameAddressHeader( H_TO, from.getDisplayName(), from.getURI() )
	{

	}

	/**
	 * Returns the 'tag' parameter value.
	 * @note Applications need not bother with this
	 */
	inline const string getTag() const {
		return this->getParameter( "tag" );
	}

	/**
	 * Returns whether this To header has a 'tag' parameter
	 */
	inline bool hasTag() const {
		return this->getTag().isValid();
	}

	/**
	 * Sets the 'tag' parameter for this To header
	 * @param tag - new tag Param (must have name "tag")
	 * @param replaceIfExists - [optional] if true, any existing tag is replaced (default)
	 */
	inline void setTag( Param& tag, bool replaceIfExists = true ) {
		this->addParameter( tag, replaceIfExists );
	}
};

/**
 * Represents the Unsupported header
 *
 * Used by a UAS in a 420 error response to list unsupported features
 */
class SIPDLL_API UnsupportedHeader : public TokenListHeader
{
	friend class impl::SIPParser;

	inline UnsupportedHeader( RxContext &m, const char* hname )
		: TokenListHeader( H_UNSUPPORTED, m, hname ) {}

public:
	/**
	 * Constructs a new Unsupported header
	 * @param tokenlist - list of unsupported features
	 */
	inline UnsupportedHeader( const string& tokenlist )
		: TokenListHeader( H_UNSUPPORTED, tokenlist ) {}
};

/**
 * Represents the User-Agent header
\verbatim
User-Agent  =  "User-Agent" HCOLON server-val *(LWS server-val)
\endverbatim
 */
class SIPDLL_API UserAgentHeader : public ProductBase
{
	friend class impl::SIPParser;
	inline UserAgentHeader( RxContext &m, const char* hname )
		: ProductBase( H_USER_AGENT, m, hname ) {}

public:
	/**
	 * Constructs a new User-Agent header
	 * @param value - contents of the header
	 */
	inline UserAgentHeader( const string& value  )
		: ProductBase( H_USER_AGENT, value ) {}
};

/**
 * Represents a 'Via' header
 * Example: Via: SIP/2.0/UDP 135.85.71.5:5081:5060;branch=z9hG4bK-123
 */
class SIPDLL_API ViaHeader : public HeaderWithParams
{
	friend class impl::SIPParser;
	inline ViaHeader( RxContext &m, const char* hname ) throw (ParseException);

	inline ViaHeader( ViaHeader &first, const char* comma );

	// string protocol;		// e.g. SIP/2.0, mandatory, dont keep this though (not used much)
	string host;			// mandatory
	int    port;			// optional, -1 is not present, -2 is not parsed
	const char* nextValue;	// optional next value (after ',')
	Transport::TRANSPORT transport;	// e.g. 'UDP', mandatory

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);
	virtual void updateParamInternal( const Param &exist );

public:
	// Used for locally generated Via header, default proto=SIP/2.0
	ViaHeader( const string& sentBy, int port, Transport::TRANSPORT t,
			Param& branch );

	// @override to process multi-value headers
	virtual Header* getNextSame( bool parseIfNotFound = true )
		throw (ParseException);

	const string getProtocol() const throw (ParseException);

	/**
	 * Returns the transport of this Via header
	 */
	inline Transport::TRANSPORT getTransport() const throw (ParseException) {
		parseValue();
		return transport;
	}

	/**
	 * Checks whether the transport is reliable (anything except UDP)
	 */
	inline bool isReliableTransport() const throw (ParseException) {
		return this->getTransport() != Transport::UDP;
	}

	/**
	 * Returns the host part of this Via header
	 * @throws ParseException
	 */
	inline const string& getHost() const throw (ParseException)	{
		parseValue();
		return host;
	}

	/**
	 * Returns the port value found in this Via header
	 * @return port if present, else default for the given transport if not present
	 */
	inline unsigned short getPort() const throw (ParseException) {
		parseValue();
		return port > 0 ? (unsigned short) port
						: Transport::getDefaultPort( this->transport );
	}

	/**
	 * Returns the value of the 'branch' parameter
	 */
	inline string getBranch() const	throw (ParseException) {
		return getParameter(string("branch",6));
	}

	/**
	 * Returns the value of the 'received' parameter.
	 * @note if it is an IPv6 address, any '[' ']' brackets are removed
	 */
	inline string getReceived() const throw (ParseException) {
		string s = getParameter( string("received",8) );
		if (s.getLength()>=2 && s.charAt(0)=='[') {
			return s.mid(1,1);
		} else {
			return s;
		}
	}

	/**
	 * Sets the 'received' parameter (used by stack internally)
	 *
	 * @note allocate memory for this parameter in the rx context, it
	 * is needed to send an error response, e.g. timeout
	 */
	inline void setReceived( Param& received ) throw (ParseException) {
		addParameter( received );
	}

	/**
	 * Returns the 'rport' parameter (RFC3581)
	 * @return value of 'rport' parameter, -1 if not present
	 *
	 * @throw ParseException if parsed value is out of range [-1..65535]
	 */
	inline int getRPort() const throw (ParseException) {
		int rport = this->getIntParameter( string("rport",5) );
		if ( (rport >= -1) && (rport<65536) ) {
			return rport;
		}
		throw ParseException( "rport out of range" );
	}

};

/**
 * Indicates reason for possible issues
 *
\verbatim
Warning        =  "Warning" HCOLON warning-value *(COMMA warning-value)
warning-value  =  warn-code SP warn-agent SP warn-text
warn-code      =  3DIGIT
warn-agent     =  hostport / pseudonym
                  ;  the name or pseudonym of the server adding
                  ;  the Warning header, for use in debugging
warn-text      =  quoted-string
pseudonym      =  token
\endverbatim
 */
class SIPDLL_API WarningHeader : public Header
{
	string hostport;	//< host:port or token
	string text;		//< quoted string, quotes removed
	unsigned code;		//< 3-digit code

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	/// only used by parser
	friend class impl::SIPParser;
	inline WarningHeader( RxContext &m, const char* hname )
		: Header( H_WARNING, m, hname ), code(0)
	{
		setFlag(MAY_BE_MULTI);
	}

public:
	/**
	 * Constructs a new Warning header
	 * @param c    - 3 digit warning code, 100 <= c <= 999
	 * @param host - host:port or pseudonym for the host generating the warning
	 * @param txt  - *un*quoted text
	 */
	inline WarningHeader( unsigned c, const string& host, const string& txt )
		: Header( H_WARNING ), hostport(host), text(txt), code(c)
	{
		setFlag(MAY_BE_MULTI);
	}

	inline unsigned getCode() const { parseValue(); return code; }
	inline const string& getHost() const { parseValue(); return hostport; }
	inline const string& getText() const { parseValue(); return text; }
};

/**
 * Used by UAS in 401 response to challenge the UAC
 *
\verbatim
WWW-Authenticate  =  "WWW-Authenticate" HCOLON challenge
\endverbatim
 */
class SIPDLL_API WWWAuthenticateHeader : public AuthenticationHeaderBase
{
	friend class impl::SIPParser;

	inline WWWAuthenticateHeader( RxContext &m, const char* hname )
		: AuthenticationHeaderBase( H_WWW_AUTHENTICATE, m, hname ) {}

public:
	inline WWWAuthenticateHeader( const Challenge &ch )
		: AuthenticationHeaderBase( H_WWW_AUTHENTICATE, ch ) {}
};

/*
 * Implementation for FromHeader constructor
 */
inline FromHeader::FromHeader( const ToHeader &to ) throw (ParseException)
	: NameAddressHeader( H_FROM, to.getDisplayName(), to.getURI() )
{

}

}	// namespace RFC3261
//@}

/**
 * Convenience class to construct a Route header which is used for routing but not
 * serialized to the SIP request message. Used for implementation of outbound flows
 */
class SIPDLL_API HiddenRouteHeader : public RFC3261::RouteHeader
{
public:
	inline HiddenRouteHeader( const util::string& uri )
		: RouteHeader( URI(uri) )
	{
		this->setSerialize( false );
	}

	inline void setURI( const URI& u ) {
		RouteHeader::setURI( u );
	}
};

/**
 * Convenience class to construct a Route header with a 'lr' parameter and optionally
 * a specific 'transport'.
 */
class SIPDLL_API LooseRouteHeader : public RFC3261::RouteHeader
{
public:
	inline explicit LooseRouteHeader( const URI& u, Transport::TRANSPORT trans = Transport::UNKNOWN )
		: RouteHeader(u), lr(string("lr",2)), transport(string("transport",9))
	{
		this->setLr( lr );
		if ( trans != Transport::UNKNOWN ) {
			transport.setValue( Transport::toString( trans ) );
			this->getURI().setTransportParam( transport );
		}
	}

	inline void setURI( const URI& u ) {
		RouteHeader::setURI( u );
		this->setLr( lr );
	}

private:
	Param lr;
	Param transport;
};

}	// namespace SIP

#endif

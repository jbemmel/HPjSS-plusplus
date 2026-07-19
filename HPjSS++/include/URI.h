#ifndef URI_H
#define URI_H

#include "mystring.h"
#include "exceptions.h"
#include "Transport.h"
#include "Header.h"
#include "SIPMessage.h"

namespace SIP {

using util::string;
class Param;
class SIPTxPoint;

namespace impl { struct Address; }

/**
 * This class represents all URI schemes. The vast majority of URIs will be SIP URIs, but 
 * for parsing it is easier to combine all in 1 class
 */
class SIPDLL_API URI
{
public:
	static const URI invalid;	//< Global instance representing an invalid URI

	/**
	 * Enum constant representing the scheme
	 */
	enum SCHEME {
		UNPARSED,	///< Internal value, used for unparsed URIs
		SIP,		///< Used for "sip:" URIs
		SIPS,		///< Used for "sips:" URIs
		TEL,		///< Used for "tel:" URIs
		SMS,		///< Used for "sms:" URIs
		OTHER,		///< Used for unrecognized URI schemes
		WILDCARD,	///< Used for Contact: * (wildcard) in REGISTER only
		INVALID		///< Used for invalidating a URI
	};

	/**
	 * Flags for equality testing
	 */
	enum EQUALS_FLAGS {
		E_NONE = 0,
		E_MATCH_LOCALHOST		= 0x0001, //< Consider equal also if host part == localhost
		E_IGNORE_USER			= 0x0002, //< Ignore the user part in comparison
		E_MATCH_DEFAULT_PORT	= 0x0004, //< Let no port match default port
	};

	/**
	 * Initializes a URI as invalid
	 */
	inline URI() : added(0), schemeType(INVALID), port(0) {}

	/**
	 * Constructs an unparsed URI
	 * @param s - string to parse
	 */
	explicit inline URI( const string& s ) 
		: serialized(s), added(0), schemeType(UNPARSED), port(0) {}

	/**
	 * Constructs a new SIP URI
	 * @param s    - scheme part, typically SIP
	 * @param user - user part, util::string::INVALID for non-SIP URIs
	 * @param host - host part, also uri value for non-SIP URIs
	 * @param port - port part, default 0 (none)
	 *
	 * @throw ParseException - when host contains invalid characters
	 */
	URI( SCHEME s, const util::string& user, const util::string& host, 
	     unsigned short port = 0 ) 
		throw (ParseException);

	/**
	 * Copy constructor
	 * @param u - URI to copy
	 */
	URI( const URI& u );

	/**
	 * Determines URI equality based on RFC3261 URI comparison rules.
	 * @param u - the URI to compare with
	 * @param flags - [optional] flags to control the comparison, see EQUALS_FLAGS
	 */
	bool equals( const URI& u, unsigned flags = E_NONE ) const;

	/**
	 * Invalidates this URI
	 */
	inline void invalidate() {
		schemeType = INVALID;
		serialized.invalidate();
		
		scheme.invalidate();
		user.invalidate();
		host.invalidate();
		port = 0;
		params.invalidate();
	}

	/**
	 * Marks this URI as being a wildcard (*) address.
	 * We represent it as this.getHost()=='*' (no username part)
	 */
	inline void setWildCard() {
		this->schemeType = WILDCARD;
		this->host.set("*");
		this->serialized = this->host;
	}

	/**
	 * Checks whether this URI represents the wildcard URI ("*")
	 */
	inline bool isWildCard() const { 
		lazyparse();
		return this->schemeType == WILDCARD; 
	}

	/**
	 * Checks whether this URI refers to localhost
	 *
	 * Localhost is any one of "localhost", "127.0.0.1", "[::1]"
	 * and variations thereof
	 */
	bool isLocalhost() const;

	/**
	 * Returns a hash value calculated over the serialized form 
	 * of this URI.
	 */
	inline unsigned hash() const {
		return serialized.hash();
	}

	/**
	 * Returns a hash value calculated over the host:port part of this URI
	 */
	inline unsigned hashHostPort() const {
		return this->getHost().hash() ^ this->getPort();
	}

	/**
	 * Removes all parameters from this URI.
	 */
	inline const char* removeParams() throw (ParseException) {
		lazyparse();
		added = 0;
		if (params.getLength() > 0) {
			const char* p = params.getChars();
			params.invalidate();
			serialized.setLength2(p);		// remove from here too
			return p;						// original value
		}
		return 0;
	}

	/**
	 * Removes any headers (ie part after '?', including)
	 */
	inline const char* removeHeaders() throw (ParseException) {
		lazyparse();
		int q = params.indexOf('?');
		if ( q >= 0 ) {
			params.setLength1( q );
			if (serialized.includes(params)) {
				serialized.setLength2( params.end() );
			}
		}
		return 0;	// none present
	}

	/**
	 * Checks if this URI is valid (ie has not been invalidated).
	 */
	inline bool isValid() const {
		// return serialized.isValid();	wrong, not all URIs have serialized set
		return this->schemeType != INVALID;
	}

	/**
	 * Checks if this URI is a GRUU, i.e. has a 'gr' parameter
	 */
	inline bool isGRUU() const {
		return this->hasParameter("gr");
	}

	/**
	 * Returns the serialized form of this URI, if available.
	 */
	inline const string& asString() const { return serialized; }

	/**
	 * Returns the normalized, canonical form of this URI.
	 * @see RFC3261 section 10.3 step 5
	 * @note Typically used by registrar
	 *
	 * The implementation also normalizes sips: to sip:
	 */
	string canonicalForm( char workbuf[], unsigned limit ) const;

	/**
	 * Returns the buffersize needed to serialize this URI
	 */
	inline unsigned getBufferSize() const {
		return serialized.getLength() + params.getLength();
	}

	/**
	 * Checks whether this URI has been parsed.
	 */
	inline bool isUnparsed() const { return schemeType == UNPARSED; }

	/**
	 * Converts the given scheme enum constant to a string
	 * @param scheme - SCHEME constant to convert
	 */
	static const string& schemeToString( SCHEME scheme );

	static const string S_SIP;
	static const string S_SIPS;
	static const string S_TEL;
	static const string S_SMS;

	/**
	 * Convenience method to construct a "tel:" URI
	 */
	inline static URI telURI( const string& telno ) {
		return URI( TEL, string::INVALID, telno );
	}

	/**
	 * Convenience method to construct a "tel:" URI from the user part of a "sip:" URI
	 * (presumed with 'user=phone')
	 *
	 * The domain and any parameters are ignored
	 */
	inline static URI sip2telURI( const URI& sipURI ) {
		return URI( TEL, string::INVALID, sipURI.getUser() );
	}


	/**
	 * Convenience method to construct an "sms:" URI
	 * @see http://www.ietf.org/internet-drafts/draft-wilde-sms-uri-11.txt
	 */
	inline static URI smsURI( const string& telno ) {
		return URI( SMS, string::INVALID, telno );
	}

	/**
	 * Helper class to add all headers found in a URI to a request
	 */
	class SIPDLL_API Headers
	{
		impl::RxContext *rxbuf;

		friend class URI;
		
		Headers( const string& ser );

	public:
		~Headers();

		/**
		 * Adds all URI headers to the given message
		 * @todo check for illegal headers
		 */
		void append( SIPMessage &to );
	};

	/**
	 * Retrieves the header parameters of this URI.
	 * @param workbuf - working buffer (size ~ this->getLength()) for decoding characters
	 * @param limit   - size of temp buffer 
	 *
	 * @return Headers containing the headers in this URI (part after '?'), 
	 *  invalid if not present
	 *  '=' is replaced with ':' and '&' with CRLF
	 */
	Headers getHeaders( char workbuf[], unsigned limit ) const;


	/// Checks whether this URI uses the "sip:" or "sips:" scheme
	inline bool isSIP_URI() const throw (ParseException) { 
		lazyparse(); 
		return schemeType == SIP || schemeType == SIPS; 
	}
	
	/// Checks whether this URI uses the "tel:" scheme
	inline bool isTEL_URI() const throw (ParseException) { 
		lazyparse(); 
		return schemeType == TEL; 
	}
	
	/// Checks whether this URI uses the "sips:" scheme
	inline bool isSecure() const throw (ParseException) { 
		lazyparse(); 
		return schemeType == SIPS; 
	}

	inline const string& getScheme() const throw (ParseException) {
		lazyparse(); 
		return scheme; 
	}
	
	inline SCHEME getSchemeType() const throw (ParseException) {
		lazyparse(); 
		return schemeType; 
	}

	inline void setScheme( SCHEME s ) throw (ParseException) {
		lazyparse(); 
		this->schemeType = s;
		this->scheme = schemeToString( s );
		serialized.invalidate();
	}

	/**
	 * Returns the (encoded) user part of this URI.
	 * May trigger parsing
	 *
	 * @note for tel: URIs this returns the phonenumber
	 * @note to decode special characters, use util::string#decode
	 */
	inline const string& getUser() const throw (ParseException) { 
		lazyparse(); 
		return user; 
	}

	/**
	 * Returns the phone number for this tel: URI
	 *
	 * @throw InvalidArgumentException when this is not a tel: URI
	 */
	inline const string& getPhoneNumber() const 
		throw (InvalidArgumentException,ParseException) { 

		if ( this->isTEL_URI() ) {
			return this->getUser();
		}
		throw InvalidArgumentException( "Not a tel: URI" );
	}

	/**
	 * Returns the password contained in this URI (second part of user:password).
	 */
	// inline const string& getPassword() const { lazyparse(); return password; }

	/**
	 * Returns the host part of this URI.
	 * @return host part (for sip(s): URIs), other schemes (e.g. http) everything after ':'
	 */
	inline const string& getHost() const throw (ParseException) { 
		lazyparse(); 
		return host; 
	}
	
	/**
	 * Returns the port component of this URI
	 * @return port (0<port<65536), 0 when not present
	 */
	inline unsigned short getPort() const throw (ParseException) {
		lazyparse(); 
		return port; 
	}

	/**
	 * Sets the user part of this URI to the given value.
	 * TODO: Encode special characters using %xx
	 */
	inline void setUser( const string& u ) throw (ParseException) {
		lazyparse();
		this->user = u;
		serialized.invalidate();
	}

	/**
	 * Sets the host portion of this URI to the given value.
	 * @param host - hostname to set, not all characters allowed
	 */
	inline void setHost( const string& host ) throw (ParseException) {
		lazyparse();
		this->host = host;
		serialized.invalidate();
	}

	/**
	 * Sets the port component of this URI to the given value
	 * @param port - new port value, 0 <= port < 65536
	 */
	inline void setPort( unsigned short port ) throw (ParseException) {
		lazyparse();
		this->port = port;
		serialized.invalidate();
	}

	/**
	 * Removes the port component from this URI.
	 */
	inline void removePort() throw (ParseException) {
		this->setPort(0);
	}

	/**
	 * Checks if this URI contains a value for the given parameter
	 * @param name - case-insensitive name of the parameter
	 */
	inline bool hasParameter( const string& name ) const {
		return getParameter(name).isValid();
	}
	
	/**
	 * Checks if this URI contains a 'lr' parameter
	 */
	inline bool hasLR() const {
		return hasParameter( string("lr",2) );
	}


	/**
	 * Returns the value of the URI parameter with the given name.
	 * @param name - case-insensitive name of the parameter
	 */
	string getParameter( const string& name ) const throw (ParseException);
	
	/**
	 * Adds the given parameter to this URI
	 * @param p - Param to add
	 * @param replaceIfExists - [optional] if existing value should be replaced, 
	 *  default true
	 *
	 * @todo add buffer for replacing received values (cannot modify in-memory)
	 */
	void addParameter( Param& p, bool replaceIfExists=true ) throw (ParseException);

	/**
	 * Removes the first parameter with the given name from this URI.
	 * @param name - name of the parameter to remove (case-insensitive)
	 * @param buf  - work buffer with length == this->length
	 * @param bufsize - size of work buffer
	 *
	 * @return string value if removed, invalid if not found
	 *
	 * @throw InsufficientMemoryException when bufsize is not enough
	 *
	 * @note Alternative would be to use a SIPMessage parameter for allocation context
	 */
	string removeParameter( const string& name, char buf[], unsigned bufsize )
		throw (NeedMoreBufferException,ParseException);

	/**
	 * Serializes this URI to the given buffer.
	 * @param to    - char[] buffer
	 * @param limit - size of buffer
	 *
	 * @return number of characters written
	 * @throw NeedMoreBufferException in case of insufficient buffer space
	 */
	unsigned serialize( char to[], size_t limit ) const
		throw (NeedMoreBufferException);

	/**
	 * Adds the given 'transport' parameter to this URI
	 */
	inline void setTransportParam( Param& t ) {
		this->addParameter(t);
	}

	/**
	 * Returns the value of the 'transport' parameter
	 */
	inline string getTransportParam() const {
		return this->getParameter( string("transport",9) );
	}

	inline Transport::TRANSPORT getTransport() const {
		return Transport::fromString( this->getTransportParam() );
	}

	/**
	 * Convenience method to retrieve the 'method' parameter.
	 * Application should assume 'INVITE' if not present
	 */
	inline string getMethodParam() const {
		return this->getParameter( string("method",6) );
	}


private:
	friend struct impl::Address;
	const char* parse2( const util::string& u ) throw (ParseException);

	inline const char* parse( const util::string& u ) throw (ParseException)
	{
		this->serialized = u;
		return this->parse2( u );
	}

	string getRxParameter( const string& name, 
		const char** nameStart = 0 ) const throw (ParseException);

	const char* parseSIP( const char uri[] );
	const char* parseTEL( const char uri[] );
	const char* parseHostPort( const char host[] ) throw (ParseException);

	inline void lazyparse() const throw (ParseException) {
		if (schemeType==UNPARSED) {
			// assert( serialized.isValid() );
			if (serialized.isValid()) {
				const_cast<URI*>(this)->parse2( serialized );	
			} else {
				throw ParseException( "Unable to parse URI" );
			}
		}
	}

	string serialized;	///< If valid, represents the serialized form of this URI	
	string scheme;
	string user;
	// string password; // removed as optimization; very uncommon
	string host;	
	string params;	// end == serialized.end(), but serialized may be invalidated

	Param *added;

	SCHEME schemeType : 16;	
	unsigned short port;		// 0 -> not set	
};

/*
inline std::ostream& operator <<( std::ostream& os, const URI& u ) {
	os << "URI scheme=" << u.getScheme() << " user=" << u.getUser() << " host=" << u.getHost() << " port=" << u.getPort();
	return os;
}
*/


}

#endif

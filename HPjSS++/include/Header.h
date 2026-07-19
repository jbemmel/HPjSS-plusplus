/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file Header.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef HEADER_H
#define HEADER_H

#include <stdlib.h>   // atoi

#include "mystring.h"
#include "token.h"
#include "Param.h"
#include "exceptions.h"

namespace SIP {

using util::string;

namespace impl {
	class RxContext;
	class DialogImpl;
	class SIPParser;
}

class SIPMessage;

using impl::RxContext;

/// Base class for all headers
class SIPDLL_API Header
{
protected:
	Header( Header& first, const char* comma );

	static const char* findEOL( const char msg[] );
	static const char* skipWS( const char msg[] );

	// Initial parsing functions
	friend class impl::SIPParser;
	bool initMulti( RxContext &msg, const char* eol ) throw (ParseException);
	Header* init( RxContext &msg, const char* eol );

public:
	/**
	 * Returns the next header in this message
	 * @return next header, 0, when none
	 */
	inline Header* getNext() const { return next; }

	/**
	 * Sets(overwrites) the next header in this message
	 */
	inline void setNext( Header* h ) { this->next = h; }
	
	/**
	 * Returns the previous header in this message
	 * @return previous header, 0, when none
	 */
	Header* getPrev() const;

	/**
	 * Removes this header from the associated message, if any
	 */
	void removeFromMessage();

	/**
	 * Returns the next header of the same type, <code>null</code> if none.
	 * @param parseIfNotFound - if true [default], trigger parsing if not already done
	 */
	virtual Header* getNextSame( bool parseIfNotFound = true ) throw (ParseException);
	
	/**
	 * Returns the value of this header (ie everything after ':', whitespace stripped)
	 * @return string representing the value of this header
	 */
	inline const string getValue() const {
		// CRLF already stripped
		return string( valuestart, serialized.end() ); 
	}

	/**
	 * Returns the "raw bytes" of this header, starting with \\r\\n
	 */
	inline const string& getBytes() const {
		return serialized;
	}

	/**
	 * Calculates a hash over the value of this header. Everything (including whitespace)
	 * is included
	 * @note this function only works well for parsed headers, not locally generated
	 *
	 * @return hash value for this header
	 */
	inline unsigned hash() const {
		return getValue().hash();
	}

	/**
	 * Returns the type of this header, as a TOKEN
	 * @return headertype
	 */
	inline TOKEN getType() const { return htype; }

	/**
	 * Returns whether this header may appear only once in a message
	 * @return true iff header is a singleton
	 */
	inline bool isSingleton() const;

	/**
	 * Serializes this header to the given buffer
	 * @return number of bytes written
	 * @throw NeedMoreBufferException when there is insufficient buffer space
	 * @throw ParseException when parsing of received message fails
	 */
	unsigned serialize( char to[], size_t limit, TOKEN prevType = END_OF_HEADERS ) const 
		throw (NeedMoreBufferException,ParseException);

	/**
	 * Returns true iff this header is part of a message
	 */
	inline bool isAdded() const { return msg!=0; }

	/**
	 * Returns whether this header was modified after reception
	 */
	inline bool isModified() const { return (flags&ADDED)!=0; }

	/**
	 * Returns whether this header has the given name
	 * @todo Does not yet work for multi-line headers (eg Via)
	 */
	inline bool hasName( const string& name ) const {
		return serialized.startsWithIgnoreCase( name, 2 );	// skip crlf
	}

	/**
	 * Dynamic allocation in the context of a received message
	 *
	 * Normally stack-based allocation should be used. If this is not
	 * possible, use the placement new syntax to allocate it, as follows:
	 *
	 * <code>
	 * Header *h = new (msg) Header( parameters );
	 * msg.appendHeader( *h );
	 * </code>
	 *
	 * Note that deletion happens automatically when the message is freed
	 */
	void* operator new( size_t s, SIPMessage &msg ) throw (InsufficientMemoryException);
	
	// To keep the compiler happy
	inline void operator delete( void*, SIPMessage & ) throw() {}

	/**
	 * Placement new: allows to declare a buffer on the stack,
	 * then construct the header there conditionally
	 */
	inline void* operator new( size_t , void *buf ) throw() { return buf; }

	/**
	 * Deletion is not needed, the memory is automatically freed
	 * when the SIPMessage disappears
	 */
	inline void operator delete( void*, void* ) throw() {}

	/**
	 * Checks whether this header was locally generated (as opposed to received)
	 */
	inline bool isLocallyGenerated() const { 
		return valuestart == 0; 
	}

	/**
	 * Controls serialization of this Header. Can be used to suppress
	 * sending of a header without completely removing it (for request copies in proxies)
	 */
	inline void setSerialize( bool ser ) {
		this->flags = ser ? (FLAGS) (flags & ~DONT_SERIALIZE) : (FLAGS) (flags | DONT_SERIALIZE);
	}

protected:
	inline void setModified()  {
		this->serialized.invalidate();
	}

	friend class SIPMessage;
	friend class G_SIPRequest;
	friend class impl::DialogImpl;
	// friend class G_SIPResponse;
	
	enum FLAGS { 
		NONE			= 0x00, 
		PARSED			= 0x01,
		ADDED			= 0x02,
		DONT_SERIALIZE	= 0x04,	//< Used for HiddenRouteHeader & temporary removal
		STARTS_WITH_COMMA	= 0x08, //< This header starts with ','
		NEEDS_HNAME		= 0x10, //< Need to re-generate header name
		NEEDS_PARAMS	= 0x20, //< Need to serialize params too
		MAY_BE_MULTI	= 0x40, //< Flag for multi-value headers treated as single
	};

	Header( TOKEN t, RxContext &m, const char* hname )
		throw (ParseException);
	
	// Used for request / response line
	Header( TOKEN t, const char* eol, RxContext &m );

	/// Used for locally generated headers
	explicit inline Header( TOKEN t, FLAGS f = (FLAGS) (PARSED|NEEDS_HNAME) ) throw()
		: next(0), serialized(), valuestart(0), msg(0),
		  htype(t), flags(f) {}

	/// Used for generated header specified with complete value.
	/// (everything including name ':' value )
	Header( TOKEN t, const string& ser ) throw();

	// copy constructor
	inline Header( const Header& other )
		: next(0), serialized(other.serialized)
		, valuestart(other.valuestart), msg(0)	// don't (!) copy message
		, htype(other.htype), flags(other.flags) 
	{}

	/**
	 * Destructor (!) to remove this header from the request again. Needed
	 * because it goes out of scope, causing crashes e.g. when a timeout response
	 * is generated
	 *
	 * GCC complains about this destructor not being virtual, but requires 
	 * delete when it is declared
	 */
	/* virtual */ ~Header();

	inline void setFlag( FLAGS f ) {
		this->flags = (FLAGS) (this->flags | f);
	}
	inline void clearFlag( FLAGS f ) {
		this->flags = (FLAGS) (this->flags & ~f);
	}
	inline bool checkFlag( FLAGS f ) const {
		return (this->flags & f);
	}

	inline bool isParsed() const { return flags & PARSED; }

	 // Note on const: parsing does not change this object
	inline void parseValue() const throw (ParseException) {
		if (!isParsed()) {
			const_cast<Header*>(this)->doParseValue();
			flags = (FLAGS) ( flags | PARSED );
		}
	}

	virtual const char* doParseValue() throw (ParseException,BadRequest);

	virtual unsigned writeModified( char to[], int limit ) const 
		throw (NeedMoreBufferException) = 0;

	virtual unsigned writeAdditional( char to[], int limit ) const 
		throw (NeedMoreBufferException,ParseException);
	
	/**
	 * Writes only the value of this header, so everything after ':'
	 * (whitespace is stripped)
	 */
	inline int writeValue( char to[], unsigned limit ) const throw (NeedMoreBufferException) {
		return serialized.substr( valuestart ).getAsCStr(to,limit);
	}

	/**
	 * Called when this header becomes first in a series of multiple (using ',')
	 */
	inline void setFirstMulti() {
		this->flags = (FLAGS) ((flags | NEEDS_HNAME ) & ~DONT_SERIALIZE);
		if (this->serialized.isValid()) {
			this->serialized = string( valuestart, serialized.end() );  // remove ','
		}
	}

	Header *next;	//< Headers form a single linked list

	/**
	 * For received messages: serialized form of this header 
	 * (\\r\\n + name + ": " + value)
	 */
	string serialized;

	/// Start of the value (whitespace stripped) of this header in rx buffer
	mutable const char* valuestart;

	// Keep ptr to the received message too (if present), to remove in destructor
	SIPMessage *msg;

	TOKEN htype			: 16;	
	mutable FLAGS flags : 16;
};

/// Header that allows some parameters (typical syntax: ';name=value')
class SIPDLL_API HeaderWithParams : public Header
{
protected:
	string params;	/// Serialized form of parameters received

	/// Linked list of parameters added by the local application
	/// Anything in here overrides parameters received
	Param* added;

public:
	/**
	 * Returns the value of a parameter, invalid string when not found
	 * This triggers a parse if not already done
	 */
	string getParameter( const string& name ) const throw (ParseException);

	/**
	 * Returns the parsed name+value of a ~received~ parameter (ie not locally added)
	 * @return Param structure describing a received parameter
	 */
	Param getRxParameter( const string& name ) throw (ParseException);

	/**
	 * Returns the value of a number parameter
	 * @return integer value, 0 if not parseable, -1 if not found, -2 if negative
	 *
	 * @throws ParseException - when something is wrong with the parameters section
	 * @note Does *not* throw ParseException when the value cannot be parsed
	 */
	inline int getIntParameter( const string& name ) const throw (ParseException) {
		string val = this->getParameter( name );
		if (val.isValid()) {
			// Note: max. 31 bits
			int v = ::atoi( val.getChars() );	// stops reading at first non-digit, e.g. '\r' 
			return (v>=0) ? v : -2;				// don't allow '-'
		}
		return -1;
	}

	/// Returns true iff a given parameter is present
	inline bool hasParameter( const string& name ) const throw (ParseException) {
		return this->getParameter(name).isValid();
	}

	/**
	 * Adds (overwrites) a given parameter to this header. 
	 * The parameter may be allocated on the stack, in which case it 
	 * is removed when the stack is unwound
	 * @param p  				- the parameter to add (may be a list, but then
	 *                            it is assumed none of the additional params in 
	 *							  the list exist)
	 * @param replaceIfExisting - if true (default), replace any existing value
	 */
	void addParameter( Param& p, bool replaceIfExisting = true )
		throw (ParseException);

	/**
	 * Updates a parameter previously retrieved using 
	 * getRxParameter( const util::string& )
	 *
	 * @note use this instead of #addParameter when possible, more efficient
	 */
	void updateParameter( const Param &p, const string& newValue );

	/**
	 * Removes the parameter by the given name from this header
	 *
	 * @param name - name of the parameter to remove, case insensitive
	 *
	 * @throw InsufficientMemoryException - when there is insufficient internal memory
	 * @throw ParseException - upon error during parameter parsing
	 */
	Param removeParameter( const string& name ) 
		throw (ParseException,InsufficientMemoryException);

protected:
	inline HeaderWithParams( TOKEN t, RxContext &c, const char* hname );
	inline HeaderWithParams( TOKEN t, FLAGS f, Param *params ) 
		: Header(t,f), added(params) {}

	// Re-parses 'ser', @todo change
	inline HeaderWithParams( TOKEN t, const string& ser ) 
		: Header(t,ser), added(0) {}

	// Constructor for multi-value headers like Via, Route, etc.
	inline HeaderWithParams( HeaderWithParams& first, const char* comma )
		: Header( first, comma ), added(0) {}

	~HeaderWithParams();

	unsigned writeParams( char to[], unsigned limit ) const;

	const char* checkParamStart( const char* p ) throw (ParseException);

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException) = 0;
	
	virtual unsigned writeAdditional( char to[], int limit ) const
		throw (NeedMoreBufferException,ParseException);

	virtual void updateParamInternal( const Param &exist );
};

/**
 * Implementation in RFC3261Headers
 */

}	// namespace

#endif

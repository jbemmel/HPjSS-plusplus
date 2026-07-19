/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file Param.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef PARAM_H
#define PARAM_H

#include "mystring.h"
#include "exceptions.h"

#include <stdint.h>

namespace SIP {

using util::string;

/**
 * Defines a parameter (name,value) pair, for use in headers and URIs
 */
class SIPDLL_API Param 
{
	static inline Param* encode_ptr( Param* p, intptr_t isQuoted ) {
		return (Param*) ((intptr_t)p|(isQuoted&3));
	}

	static inline Param* decode_ptr( Param* p ) {
		return (Param*) (((intptr_t)p)&(~3L));
	}


public:

	enum E_FLAGS {
		E_NONE   = 0,
		E_QUOTED = 1,
	};

	/**
	 * Constructs a new Param (can be used on the stack)
	 * @param n - name for the parameter
	 * @param v - value for the parameter
	 * @param quoted - flag indicating whether the value should be quoted, default without quotes
	 * @param nxt - next parameter (for forming linked list), default NULL
	 */
	inline Param( const string& n, const string& v, E_FLAGS quoted=E_NONE, Param* nxt=0 ) 
		: name(n), value(v), next( encode_ptr(nxt,quoted) ) {}

	/**
	 * Constructs a flag parameter, i.e. a parameter without a value
	 * @param flagname - name for the parameter
	 * @param nxt - next parameter (for forming linked list), default NULL
	 */
	inline Param( const string& flagname, Param* nxt=0 ) 
		: name(flagname), value(), next(nxt) {}

	/*
	inline ~Param() {
		TraceEx( "Destroying param %.*s", name.getLength(), name.getChars() );
		next = (Param*) 0xdeadbeef;
	}
	*/
	
	/**
	 * Checks if this parameter is quoted
	 * @return true iff quoted
	 */
	inline E_FLAGS isQuoted() const {
		return (E_FLAGS) (((intptr_t)next)&1);
	}

	/**
	 * Returns true iff this Param is a URI header element
	 */
	inline bool isHeader() const {
		return (((intptr_t)next)&2)!=0;
	}

	/**
	 * Returns the name of this parameter
	 * @return name of this parameter
	 */
	inline const string& getName() const { return name; }

	/**
	 * Checks if this parameter's name matches the given name
	 * @param n - name to check (case insensitive)
	 * @return true iff match (case insensitive)
	 */
	inline bool nameMatches( const char* n ) const {
		return name.equalsIgnoreCase(n);
	}

	/**
	 * Checks if this parameter's name matches the given name
	 * @param p - Param with name to check (case insensitive)
	 * @return true iff match (case insensitive)
	 */
	inline bool nameMatches( const Param& p ) const {
		return name.equalsIgnoreCase( p.getName() );
	}

	/**
	 * Compares the value of this parameter with the given string.
	 * The comparison is case insensitive, unless this parameter is quoted
	 *
	 * @param v - value to compare
	 * @return true iff the values match
	 */
	inline bool valueMatches( const string& v ) const {
		return isQuoted() ? value.equals(v) : value.equalsIgnoreCase(v);
	}

	/**
	 * Marks this parameter as a quoted("") value
	 * @param q - whether to quote this parameter
	 */
	inline void setIsQuoted( bool q ) { 
		next = encode_ptr( decode_ptr(next), q?1:0 ); 
	}

	/**
	 * Marks this parameter as a URI header parameter
	 * @param h - whether this is a URI header parameter (after '?')
	 */
	inline void setIsHeader( bool h ) { 
		next = encode_ptr( decode_ptr(next), h?2:0 ); 
	}

	/**
	 * Returns the value of this parameter
	 * @return value
	 */
	inline const string& getValue() const   { return value; }
	
	/**
	 * Sets (overrides) the value of this parameter
	 * @param v - new value
	 */
	inline void setValue( const string& v ) { value=v; }

	/**
	 * Returns the next parameter in the list
	 * @return next Param, NULL if none
	 */
	inline Param* getNext() const   { 
		return decode_ptr(next); 
	}
	
	/**
	 * Sets the next parameter in the list, using this Param as the current element
	 * @param p - next parameter in list
	 */
	inline void setNext( Param* p ) { 
		next = encode_ptr( p, (((intptr_t)next)&3) ); 
	}

	/** 
	 * Checks whether this Param object is valid
	 * @return true iff valid
	 *
	 * @note Methods returning a Param object may return an invalid parameter if not found
	 */
	inline bool isValid() const { return name.isValid(); }

	/**
	 * Interprets this Param as a unsigned hex value
	 */
	inline unsigned asUnsignedHex() const {
		unsigned retval = 0;
		if ( isValid() && (::sscanf( getValue().getChars(), "%8x", &retval ) == 1) ) {
			return retval;
		}
		return 0;
	}

/**
 * Implementation
 */
private:
	string name, value;
	Param* next;	// bit0 used for 'isQuoted', bit1 for 'isHeader' in URIs

	friend class HeaderWithParams;
	friend class URI;

	Param* find( const string& name ) const;
	Param* remove( const string& name, Param* &found );

	// Serializes this ~list~ of params
	unsigned serializeURI( char to[], size_t limit ) const
		throw (NeedMoreBufferException);

	unsigned serializeURIHeaders( char to[], size_t limit ) const
		throw (NeedMoreBufferException);

	unsigned serializeHeader( char to[], size_t limit ) const
		throw (NeedMoreBufferException);
};

}	// namespace

#endif

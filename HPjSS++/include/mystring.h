/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file mystring.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef MYSTRING_H
#define MYSTRING_H

#define SIPDLL_API

#include <assert.h>
#include <stdexcept>
#include <cstring>
#include <malloc.h>
#include <stdio.h> // sscanf

#include <strings.h>	// strncasecmp
#define STRNICMP strncasecmp

namespace util {

/**
 * Thrown when an index is out of bounds
 */
class SIPDLL_API IndexOutOfBoundsException
  : public std::runtime_error {

	unsigned index;

public:
  // =0: sometimes the actual index is not available
  explicit IndexOutOfBoundsException( unsigned i = 0 )
    : std::runtime_error( "index out of bounds" ), index(i) {}

  virtual const char *what() const throw () { 
	  return runtime_error::what(); 
  }
};

class SIPDLL_API NeedMoreBufferException
  : public std::runtime_error {

public:
	inline NeedMoreBufferException( )
		: std::runtime_error( "Insufficient buffer space" )
	{}

	virtual const char *what() const throw () { 
		return runtime_error::what(); 
	}

};

/**
 * Custom utility class that points to an array of chars and its length.
 * This is done to avoid modifying the data itself (eg for c-str one would 
 * need a terminating 0)
 *
 * Note: use <code>printf( "%.*s", str.len, str.str )</code> to print these strings
 */
class SIPDLL_API string
{
public:

	// static invalid string, avoids construction cost
	static const string INVALID;

	/**
	 * Invalid string
	 */
	inline string() : str(0), length(-1) {}

	/* explicit ? */
	inline string( const char *s ) : str(s), length( s ? (int) strlen(s) : -1 ) {}

	inline string( const char* s, size_t len ) : str(s), length( (int) len ) {}
	inline string( const char* s, const char* end ) : str(s), length( (int)(end-s) ) {}
	inline string( const string& s ) : str(s.str), length(s.length)  {}

	/**
	 * Set (typically called when parsing lazily
	 */
	inline void set1( const char* n, int l ) {
		
		assert( l >= -1 );

		this->length = l;
		this->str = n;
	}

	/**
	 * Sets both the start and length of this string, based on 2 pointers.
	 * Typically called when parsing lazily.
	 *
	 * @param n - start of this string
	 * @param e - end of this string
	 * 
	 * @pre n >= e
	 */
	inline void set2( const char* n, const char* e ) {
		this->length = (int) (e-n);
		this->str = n;

		assert( this->length >= 0 );
	}

	/**
	 * Sets both the start and length of this string, based on strlen(n)
	 * @param n - 0-terminated char array to be referenced by this string
	 */
	inline void set( const char* n ) {
		this->length = (int) ::strlen(n);
		this->str = n;
	}

	/**
	 * Update str only
	 * @param s - new start of this string
	 */
	inline void setStr( const char* s ) { this->str = s; }

	/**
	 * Update length only
	 * @param l - new length (also allow -1 to invalidate)
	 */
	inline void setLength1( int l ) { 
		assert( l>=-1 ); 
		this->length = l; 
	}

	/**
	 * Update length only, based on end pointer
	 * @param end - pointer indicating the end of this string, one past last character
	 */
	inline int setLength2( const char *end ) {
		assert( end >= this->str );
		// assert( this->isValid() ); sometimes string is built incrementally
		return this->length = (int) (end - this->str);
	}

	/**
	 * (Use with caution) Provides direct access to the underlying char buffer.
	 * @note the returned string may not be 0-terminated!
	 * @return const char* pointer to the contents of this string
	 */
	inline const char* getChars() const { return str; }

	/**
	 * Returns the length of this string, 0 if invalid
	 */
	inline int getLength() const { return length>0 ? (int) length : 0; }

	inline bool isValid() const { return length>=0; }

	inline void invalidate() { length = -1; }

	inline bool equals( const char* s ) const {
		return ((unsigned)length)==strlen(s) 
			&& ::strncmp(str,s,length)==0;
	}

	inline bool equals( const string& s ) const {
		return length==s.length && (length==-1 || ::strncmp(str,s.str,length)==0);
	}

	inline bool equalsIgnoreCase( const char* s ) const {
		return (length==(int)strlen(s)) && STRNICMP(str,s,length)==0;
	}

	/**
	 * Compares this string with the given array of characters, case-insensitive
	 * pre: strlen(s) >= this->length (not checked)
	 */
	inline bool equalsIgnoreCaseN( const char* s ) const {
		return length>0 && STRNICMP(str,s,length)==0;
	}

	inline bool equalsIgnoreCaseN( const char* s, size_t maxlen ) const {
		return length>0 && (length<=(int)maxlen) && STRNICMP(str,s,length)==0;
	}

	inline bool equalsIgnoreCaseN( const string &s, size_t maxlen ) const {
		return (length>0) && (length<=(int)maxlen)
			&& (s.length>0) && (s.length<=(int)maxlen)
			&& STRNICMP(str,s.str,length)==0;
	}

	inline bool equalsIgnoreCase( const string& s, bool invalidMatches = false ) const {
		if (length==s.length) {
			 return (length==-1) || STRNICMP(str,s.str,length)==0;
		} else {
			return invalidMatches && (length==-1 || s.length==-1);
		}
	}

	inline bool lessThanIgnoreCase( const string& s ) const {
		if (length!=s.length) {
			return length < s.length;	// both invalid -> false
		}
		return (length==-1 || STRNICMP(str,s.str,length)<0);
	}

	inline bool startsWithIgnoreCase( const string& prefix, short offset = 0 ) const {
		return (length-offset)>=prefix.length
			&& (length==-1 || STRNICMP(str+offset,prefix.str,prefix.length)==0);
	}



	inline char operator[]( unsigned i ) const throw (IndexOutOfBoundsException) {
		if ((int)i<length) {
			return str[i];
		} else throw IndexOutOfBoundsException( i );
	}

	inline char charAt( unsigned i ) const throw (IndexOutOfBoundsException) {
		if ((int)i<length) {
			return str[i];
		} else throw IndexOutOfBoundsException( i );
	}

	inline int indexOf( char c ) const {
		// cannot use strchr: no max. number of chars
		for (int i=0; i<length; ++i) {
			if ( str[i]==c ) return i;
		}
		return -1;
	}

	/**
	 * Returns whether a given string s is included in this string, ie
	 * s.begin() >= this.begin && s.end() <= this.end()
	 */
	inline bool includes( const string& s ) const {
		if (isValid()) {
			return (s.str >= this->str) && (s.end() <= this->end());
		}
		return false;
	}

	/**
	 * Copies this string's content to a (typically stack allocated) buffer
	 * (which should be >= this.getLength + 1)
	 *
	 * @return number of copied bytes if valid, 0 if invalid, -1 if insufficient space
	 */
	inline int getAsCStr( string& buf ) const throw (NeedMoreBufferException) {
		if (isValid()) {
			if (buf.getLength() > this->length) {
				::memcpy( (char*) buf.str, str, length );
				((char*)buf.str)[length] = 0;
				return length;
			} else {
				throw NeedMoreBufferException();
			}
		} else {
			return 0;
		}
	}

	/**
	 * Copies this string's content to a (typically stack allocated) buffer
	 * (which should be >= this.getLength + 1)
	 *
	 * @return number of copied bytes if valid, 0 if none or invalid string
	 * @throw NeedMoreBufferException when buffer too small (len>=limit)
	 */
	inline unsigned getAsCStr( char buf[], size_t limit ) const 
		throw (NeedMoreBufferException)
	{
		if (isValid()) {
			if ( limit > (size_t) length ) {
				::memcpy( buf, str, length );
				buf[length] = 0;
				return length;
			} else {
				throw NeedMoreBufferException();
			}
		} else {
			return 0;
		}
	}

	/**
	 * Allocates a new buffer, and copies the contents of this buffer (zero-terminated)
	 *
	 * @return string with newly allocated buffer of size (length+1), 0 terminated
	 */
	inline string getIndependentCopy( ) const {
		if (isValid()) {
			char* buf = new char[ length + 1 ];
			::memcpy( buf, str, length );
			buf[length] = 0;
			return string( buf, length );
		}
		return string::INVALID;
	}

	/**
	 * Frees a previous independent copy, and invalidates it
	 */
	inline void freeIndependentCopy() {
		if (isValid()) {
			delete [] (char*) str;
			str = 0;
			invalidate();
		}
	}

	/**
	 * Like getAsCStr, but encodes disallowed characters as '%nn'
	 * where nn is the hex value of the character
	 * The buffer is 0 terminated; the result is truncated if limit exceeded
	 *
	 * @param buf     - buffer to use for storing characters
	 * @param limit   - size of buf
	 * @param allowed - bool array indicating allowed characters (others are encoded)
	 *
	 * @return number of copied bytes if valid, 0 if none or invalid
	 */
	unsigned getAsEncodedCStr( char buf[], int limit, bool allowed[256] ) const 
		throw (NeedMoreBufferException);

	/**
	 * Decodes hex-encoded characters in this string into the given buffer
	 * The buffer is 0 terminated; the result is truncated if limit exceeded
	 *
	 * @param tobuf - buffer to receive decoded chars
	 * @param limit - size of buffer
	 *
	 * @return number of bytes written, <= this.getLength() 
	 */
	unsigned decode( char tobuf[], int limit ) const;

	/**
	 * Decodes hex-encoded characters in this string, replacing '=' with ':' and '&' with '\n'
	 * The buffer is 0 terminated; the result is truncated if limit exceeded
	 *
	 * @return number of bytes written, <= this.getLength()
	 */
	unsigned decodeHeaders( char tobuf[], int limit ) const;

	/**
	 * Returns the end of this string, 0 if invalid
	 */
	inline const char* end() const {
		return isValid() ? (str + length) : 0;
	}

	/**
	 * Linear hash function over this string
	 */
	unsigned hash( unsigned skip=0 ) const;

	/**
	 * Linear hash function over this string, including some additional salt
	 */
	unsigned hash( const string& salt ) const;

	unsigned hash_caseinsensitive( unsigned skip=0 ) const;

	inline string substring( unsigned fromIndex ) const {
		return string( str+fromIndex, length-fromIndex );
	}

	inline string substr( const char* fromIndex ) const {
		if (isValid()) {
			assert( fromIndex >= str && (fromIndex <= str+length) );
			return string( fromIndex, length -  (int) (fromIndex-str) );
		} else {
			return *this;
		}
	}

	inline string substring( unsigned fromIndex, unsigned toIndex ) const {
		return string( str+fromIndex, toIndex-fromIndex );
	}

	/**
	 * Removes n chars from the end of this string
	 */
	inline void shrink( unsigned nchars ) {
		length -= nchars;
	}

	inline string mid( unsigned fromIndex, unsigned removeFromTail ) const {
		// note: not checking bounds here...
		// assert( (int) fromIndex < length );
		return string( str+fromIndex, (int) (length-(fromIndex+removeFromTail)) );
	}

/**
 * Implementation
 */
private:
	const char* str;
	int length;			// must be signed, not 'short' (>32K strings in CERT test)
};

/**
 * Output operator for use with std iostreams
 *
inline std::ostream& operator <<( std::ostream& os, const string& s ) {

	if (s.isValid()) {
		char *buf = (char*) ::alloca(  s.getLength() + 1 );
		strncpy( buf, s.getChars(), s.getLength() );
		buf[ s.getLength() ] = '\0';
		return (os << buf);
	} else {
		return (os << "<invalid>");
	}
}
*/

}	// namespace

#endif

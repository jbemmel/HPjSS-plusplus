#ifndef SCAN_H
#define SCAN_H

#include "defs.h"
#include "mystring.h"
#include "exceptions.h"

namespace SIP { namespace impl {

using util::string;

class Scan
{
	Scan();

	static const char utf8len[];

public:
	static bool isLWS[];
	static bool isHostchar[];
	static bool isNumchar[];
	static bool isHexchar[];
	static bool isAlphaNumchar[];
	static bool isTokenchar[];
	static bool isWordchar[];
	static bool isURIPnamevaluechar[];
	static bool isURIHnamevaluechar[];
	static bool isURISchemechar[];
	static bool isURIchar[];
	static bool isUserchar[];
	static bool isPasswordchar[];
	static bool isPhoneDigitHex[];

	static const char hexDigit[16];

	static bool isIPAddress( const string &s );
	
	/**
	 * Looks for '\n'
	 * @return pointer to '\n'
	 */
	static const char* findEOL( const char* in ) throw() ;

	/**
	 * Looks for ';'
	 * @return pointer to ';', 0 if not found
	 */
	static const char* findSemicolon( const char* in, const char* end ) throw() ;

	static const char* findEndQuote( const char msg[], const char* end ) throw (ParseException);

	static const char* findEndComment( const char msg[], const char* end ) throw (ParseException);

	static const char* findComma( const char msg[], const char* end ) throw (ParseException);

	/**
	 *
	 * Parses an IPv6 address reference: 
	 * IPv6reference  =  "[" IPv6address "]"
	 * IPv6address    =  hexpart [ ":" IPv4address ]
	 * hexpart        =  hexseq / hexseq "::" [ hexseq ] / "::" [ hexseq ]
	 * hexseq         =  hex4 *( ":" hex4)
	 *
	 * @return pointer one past the closing ']'
	 * @throw ParseException when illegal characters or no closing ']' is found
	 */
	static const char* parseIPv6( const char* brOpen ) throw (ParseException);

	static const char* parseTextUTF8( const char* s, const char* e ) 
		throw (ParseException);

	static inline unsigned fromHex( char c ) {
		if (c>='0'&& c<='9') {
			return (c-'0');
		} else {
			c |= 0x20;	// turn to lower case
			if ( c>='a' && c<='f' ) {
				return (c-'a'+10);
			}
		}
		return 0;	// could throw ParseException instead
	}

	/**
	 * @return number of digits written
	 */
	static inline unsigned utoa( unsigned number, char ibuf[12] ) {
		char buf[12];	// to support up to 32 bits
		buf[11] = 0;	// zero-terminate
		int i = 11;
		do {
			buf[--i] = (char) ((number%10) + '0');	// convert every bit to ASCII
			number /= 10;
		} while (number>0);
		::memcpy( ibuf, &buf[i], sizeof(buf) - i );
		return (unsigned) (sizeof(buf) - i - 1);	// excl 0
	}

	static inline unsigned utoa_hex( unsigned number, char ibuf[12] ) {
		char buf[12];	// to support up to 32 bits
		buf[11] = 0;	// zero-terminate
		int i = 11;
		do {
			buf[--i] = hexDigit[ number&0xF ];	// convert every bit to ASCII
			number >>= 4;
		} while (number>0);
		::memcpy( ibuf, &buf[i], sizeof(buf) - i );
		return (unsigned) (sizeof(buf) - i - 1);	// excl 0
	}

	static inline void u2ascii( unsigned *buf, unsigned n ) {
		buf[0] = (n & MASK(0x0F)) | MASK(0x60);
		buf[1] = ((n>>4) & MASK(0x0F)) | MASK(0x60);
	}

	/**
	 * @param buf [in/out]
	 * @return parsed unsigned integer
	 */
	static inline unsigned atou( const char* &buf ) {
		unsigned n = 0;
		const char* p = buf;
		for (char d = *p;Scan::isNumchar[(u8)d];d = *++p) {
			n = (n * 10) + d - '0';
		}
		buf = p;	// update caller
		return n;
	}

	static inline int ptr2ascii( intptr_t *buf, void *p ) {
#ifdef __LP64__
		// note: be sure that buf is large enough!
		buf[0] = (((long)p) & MASK64(0x0F)) | MASK64(0x60);
		buf[1] = ((((long)p)>>4) & MASK64(0x0F)) | MASK64(0x60);
		return 16;
#else
		u2ascii( (unsigned*) buf, (unsigned) p );
		return 8;
#endif
	}

	static inline unsigned ascii2u( unsigned *buf ) {
		return ((buf[0]&~MASK(0x60)) | ((buf[1]&~MASK(0x60))<<4));
	}

	static inline void* ascii2ptr( intptr_t *buf ) {
	#ifdef __LP64__
		return (void*) ((buf[0]&~MASK64(0x60)) | ((buf[1]&~MASK64(0x60))<<4));
	#else
		return (void*) ascii2u( (unsigned*) buf );
	#endif
	}

private:
	static void setAlphaNumeric( bool table[] );
	static void setURISchemechar( bool table[] );
	static void setURIchar( bool table[] );
	static void setURIPNameValuechar( bool table[] );
	static void setURIHNameValuechar( bool table[] );
	static void setReserved( bool table[] );
	static void setUnreserved( bool table[] );
	static void setToken( bool table[] );
	static void setWord( bool table[] );
	static void setUser( bool table[] );
	static void setPassword( bool table[] );
	static void setMark( bool table[] );
	static void setPhoneDigitHex( bool table[] );
	static void setTextUTF8( bool table[] );

	// Global instance, used for initialization
	static Scan instance;
};

}}	// namespace

#endif

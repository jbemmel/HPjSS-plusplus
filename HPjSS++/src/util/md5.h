/* MD5.H - header file for MD5C.C
 */

//See internet RFC 1321, "The MD5 Message-Digest Algorithm"

/* Copyright (C) 1991-2, RSA Data Security, Inc. Created 1991. All
rights reserved.

License to copy and use this software is granted provided that it
is identified as the "RSA Data Security, Inc. MD5 Message-Digest
Algorithm" in all material mentioning or referencing this software
or this function.

License is also granted to make and use derivative works provided
that such works are identified as "derived from the RSA Data
Security, Inc. MD5 Message-Digest Algorithm" in all material
mentioning or referencing the derived work.

RSA Data Security, Inc. makes no representations concerning either
the merchantability of this software or the suitability of this
software for any particular purpose. It is provided "as is"
without express or implied warranty of any kind.

These notices must be retained in any copies of any part of this
documentation and/or software.
 */

/* MD5 context. */

#ifndef _MD5CONTEXT_H
#define _MD5CONTEXT_H

#include "mystring.h"

namespace util {
namespace md5 {

/* POINTER defines a generic pointer type */
typedef unsigned char *POINTER;

/* UINT2 defines a two byte word */
typedef unsigned short UINT2;

/* UINT4 defines a four byte word */
typedef unsigned UINT4;

/**
 * Calculated digest values are 16 bytes
 */
typedef unsigned char digest_t[16];

/**
 * MD5 Context structure, to be allocated on stack
 */
class MD5_CTX {
	UINT4 state[4];				// state (ABCD)
	UINT4 count[2];				// number of bits, modulo 2^64 (lsb first)
	unsigned char buffer[64];   // input buffer

public:
	MD5_CTX();
	void update( const unsigned char *data, unsigned int datalen );

	inline void update( const util::string& s ) {
		assert( s.isValid() );
		this->update( (unsigned char*) s.getChars(), s.getLength() );
	}

	void getDigest( digest_t digest );

private:
	inline void* operator new( size_t, void* p ) throw() { return p; }
};

}}	// namespace

#endif

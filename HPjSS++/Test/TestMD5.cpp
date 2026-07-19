#include "stdafx.h"

#include "../src/util/md5.h"

/**
 * Append an array of bytes as an hexadecimal string
 */
static inline void appendHexString( char hex[], unsigned char bin[], unsigned len ) {
    for (unsigned i=0; i<len; i++) {
		unsigned char c = bin[i];
		*hex++ = "0123456789abcdef"[ (c >> 4) ];
        *hex++ = "0123456789abcdef"[ c & 0x0F ];
    }
}

int main( int argc, char* argv )
{
	MD5_CTX md5;
	md5.update( (unsigned char*) "", 0 );	// empty string
	
	unsigned char digest[16];
	md5.getDigest( digest );

	char hexstring[32];
	appendHexString( hexstring, digest, 16 );
	::fprintf( stderr, "Result of MD5(\"\"): %.*s", 32, hexstring );
	return 0;
}
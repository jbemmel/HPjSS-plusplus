#include "StdAfx.h"
#include "DialogImpl.h"
#include "../parser/Scan.h"
#include "../util/md5.h"
#include "../util/ostime.h"
#include "../SIPStackImpl.h"

#ifdef WINDOWS
#define SECURITY_WIN32
#include <Security.h>
#include <WinCrypt.h>
#else
typedef int CredHandle;
typedef int TimeStamp;
#endif

namespace SIP { namespace impl {

using namespace RFC3261;
using namespace util::md5;

//#define DEBUG_AUTH

#ifdef DEBUG_AUTH
 #define TraceAuth TraceEx
#else
 static void TraceAuth( const char* s, ... ) {}
#endif

/**
 * Append an array of bytes as an hexadecimal string
 */
static inline void appendHexString( char hex[], unsigned char bin[], unsigned len ) {
    for (unsigned i=0; i<len; i++) {
		unsigned char c = bin[i];
		*hex++ = Scan::hexDigit[ (c >> 4) ];
        *hex++ = Scan::hexDigit[ c & 0x0F ];
    }
}

unsigned char*
calcHA1( unsigned char buf[16], const string& user, const string& realm, const string& password )
{
	// username ':' realm ':' password
	char A[ 80 ];
	int n = user.getAsCStr( A, sizeof(A) );	
	A[n++] = ':';
	n += realm.getAsCStr( &A[n], sizeof(A)-n );
	A[n++] = ':';
	n += password.getAsCStr( &A[n], sizeof(A)-n );

	TraceAuth( "\nA1=%s| n=%d", A, n );

	MD5_CTX md5;
	md5.update( (unsigned char*) A, n );
	md5.getDigest( buf );	// 16 bytes

	return buf;	// for MD5-sess this would come from an auth. server
}


/**
 * Calculates the proper authentication response based on lots of input parameters.
 * Can be used to either generate or validate
 *
 * @see RFC2617 http://www.faqs.org/rfcs/rfc2617.html
 */
bool calcAuthResponse( digest_t HA1, 
	const string& nonce, const string& qop, unsigned nonceCount, const string& cnonce,
	const string& method, const URI &uri, const string& body, char result[32], bool verify )
{
	unsigned char digest[16];
	MD5_CTX md5;

	char KD[200];	// cnonce can get quite long...opaque too (IMS)
	appendHexString( KD, HA1, 16 );
	KD[32]=':';
	unsigned n3 = 33 + nonce.getAsCStr( &KD[33], sizeof(KD)-33 );

	// UAS side: dont have qop_options set, assuming we sent it
	if ( qop.startsWithIgnoreCase( "auth" ) ) {
		
		// RFC2617: cnonce & nc MUST be specified if qop is sent. Else client is in error
		assert( nonceCount );
		assert( cnonce.isValid() );
		
		int l = SNPRINTF( &KD[n3], sizeof(KD)-n3, ":%08x:%.*s:%.*s", 
			nonceCount, 
			cnonce.getLength(), cnonce.getChars(),
			qop.getLength(), qop.getChars() );
		if (l<0) throw NeedMoreBufferException();
		n3 += l;

		if ( (n3+33) >= sizeof(KD) ) {
			TraceEx( "Nonce too long" );
			throw NeedMoreBufferException();
		}
	}
	KD[n3++] = ':';

	// method ':' uri [ ':' digest if qop==auth-int ]
	char A2[ 80 ];
	unsigned n = method.getAsCStr( A2, sizeof(A2) );
	A2[n++] = ':';
	n += uri.serialize( &A2[n], sizeof(A2) - n );
	
	// UAS side: dont have qop_options set, assuming we sent it
	if ( /*d.ch.qop_options.isValid() && */ qop.equalsIgnoreCase( "auth-int" )) {
		A2[n++] = ':';
		md5.update( body );
		md5.getDigest( digest );
		appendHexString( &A2[n], digest, 16 );
		n += 32;
	}
	TraceAuth( "\nA2=%.*s| n=%d body.len=%d", n, A2, n, body.getLength() );

	md5.update( (unsigned char*) A2, n );
	md5.getDigest( digest );	// 16 bytes
	appendHexString( &KD[n3], digest, 16 );
	n3 += 32;
	TraceAuth( "\nHA1=%.*s", n3, KD );

	md5.update( (unsigned char*) KD, n3 );
	md5.getDigest( digest );	// result (16 bytes) -> to hex chars = 32 chars

	// Check if we need to verify or generate
	if (verify) {
		char verifybuf[32];	// could also convert his to binary..
		appendHexString( verifybuf, digest, 16 );
		TraceAuth( "He: %.*s We: %.*s", 32, result, 32, verifybuf );
		return ::memcmp( verifybuf, result, sizeof(verifybuf) ) == 0;
	} else {
		appendHexString( result, digest, 16 );
		TraceAuth( "Result: %.*s", 32, result );
		return true;
	}
}

/**
 * Generates a 64-bit nonce consisting of a 
 * <random> | curtime (in seconds sinds 1-1-1970)
 */
string generateNonce( unsigned noncebuf[4] ) 
{
	// @note see http://www.softarmor.com/wgdb/docs/draft-smith-sip-auth-examples-00.txt
	// recommended not to base this on the received request (e.g. Call-ID)

	// Generate a nice, random nonce with 64 bits of salt
	unsigned ran = SIPStackImpl::nextRandom();
	impl::Scan::u2ascii( noncebuf, ran );
	
	unsigned now = ostime() ^ ran;
	impl::Scan::u2ascii( &noncebuf[2], now );
	return string( (char*) noncebuf, sizeof(unsigned[4]) );	
}

bool checkNonce( const string& nonce, unsigned maxSecsValid )
{
	if ( nonce.getLength() == sizeof(unsigned[4]) ) {
		unsigned *noncebuf = (unsigned*) nonce.getChars();
		unsigned ran = impl::Scan::ascii2u( noncebuf );
		return (ostime() - (impl::Scan::ascii2u( &noncebuf[2] ) ^ ran) <= maxSecsValid);
	}
	return false;
}

}	// namespace impl

util::string 
ChallengeResponse::createMD5SessionKey( const util::string &HA1, const Challenge &ch,
									   unsigned char buf[16] ) const
	throw (NeedMoreBufferException)
{
	char KD[200];	// HA1 : nonce-value : cnonce-value

	if (buf==0) buf = this->sessionKey;

	int len = HA1.getAsCStr( KD, sizeof(KD) );
	assert( len==16 );
	KD[len++] = ':';
	len += ch.nonce.getAsCStr( &KD[len], sizeof(KD) - len );
	KD[len++] = ':';
	len += this->cnonce.getAsCStr( &KD[len], sizeof(KD) - len );

	util::md5::MD5_CTX md5;
	md5.update( (unsigned char*) KD, len );
	md5.getDigest( buf );		// 16 bytes
		
	return this->password = util::string( (char*) buf, 16 );	// keep it in password
}

#ifdef WINDOWS
#ifndef _WIN32_WCE
/**
 * RFC4474 Identity support
 *
 * @see http://msdn2.microsoft.com/en-us/library/aa382367.aspx
 */
bool createIdentityHash( SIPRequest &req, unsigned char buf[32] )
{
	HCERTSTORE certStore = INVALID_HANDLE_VALUE;
	PCCERT_CONTEXT cert = NULL;

	// Get certificate, extract key, sign & hash (SHA1-RSA), base64-encode
	// @todo do not find certificate each time, read once and cache
	if ( certStore = ::CertOpenSystemStore( 0, TEXT("MY") ) ) {
		if ( cert = ::CertFindCertificateInStore(
			certStore,
			PKCS_7_ASN_ENCODING | X509_ASN_ENCODING,
			0, CERT_FIND_ANY, // CERT_FIND_SUBJECT_STR, // NAME, 
			NULL, NULL)) {	// NULL for the first call to the function

			TCHAR nameBuf[100];

			// len includes terminating '\0'
			DWORD len = ::CertGetNameString( cert, 
				CERT_NAME_DNS_TYPE,	// gives us Subject Alt name, or Subject if none
				0, NULL, nameBuf, sizeof(nameBuf) / sizeof(TCHAR) );
			TraceEx( "Certificate subject: %s", nameBuf );

			DWORD dwKeySpec = 0;
			HCRYPTPROV hCryptProv = NULL;
			BOOL callerFree = FALSE;
			if( CryptAcquireCertificatePrivateKey(
				cert,
				CRYPT_ACQUIRE_CACHE_FLAG|CRYPT_ACQUIRE_SILENT_FLAG,
				NULL,
				&hCryptProv,
				&dwKeySpec,
				&callerFree) )
			{
				/*
				CRYPT_KEY_SIGN_MESSAGE_PARA params = { 0, };
				params.cbSize = sizeof(CRYPT_KEY_SIGN_MESSAGE_PARA);
				params.hCryptProv = hCryptProv;
				params.HashAlgorithm.pszObjId = szOID_OIWSEC_sha1RSASign;	// ??
				params.PubKeyAlgorithm.pszObjId = szOID_OIWSEC_sha1RSASign;	// ??
				params.dwKeySpec = AT_SIGNATURE;
				*/
				const char *test = "Message in";
				DWORD inBytes = (DWORD) strlen(test);
				BYTE out[256];
				DWORD outBytes = sizeof(out);
				/*
				if (CryptSignMessageWithKey( &params, test, sizeof(test), out, &outBytes )) {
					TraceEx( "Result: size=%d", outBytes );
				}
				*/
				CRYPT_SIGN_MESSAGE_PARA params = { 0, };
				params.cbSize = sizeof(CRYPT_SIGN_MESSAGE_PARA);
				params.cMsgCert = 1;
				params.pSigningCert = cert;
				params.HashAlgorithm.pszObjId = szOID_RSA_SHA1RSA;	// matches RFC3370
				params.rgpMsgCert = &cert;
				params.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;

				// create only signature
				if (::CryptSignMessage( &params, TRUE, 1, (const BYTE**) &test, &inBytes, out, &outBytes )) {
					TraceEx( "Result: size=%d", outBytes );
				}
				if (callerFree) ::CryptReleaseContext( hCryptProv, 0 );
			} else TraceEx( "CryptAcquireCertificatePrivateKey failed" );
		}
		::CertFreeCertificateContext( cert );
		::CertCloseStore( certStore, 0 );
	}
	return false;
}
#endif
#endif	// WINDOWS

}	// namespace

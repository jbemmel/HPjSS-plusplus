#ifndef UASUTIL_H
#define UASUTIL_H

#include "mystring.h"
#include "SIPRequest.h"
#include "SIPResponse.h"
#include "SIPTxPoint.h"
#include <assert.h>

/**
 * Functionality relevant for UAS applications
 * @defgroup UAS User Agent Server
 */

namespace SIP { namespace Util {

/**
 * Contains convenience classes for commonly used UAS constructs / functionality
 * @ingroup UAS
 */
namespace UAS {

using util::string;

/**
 * Flags to be used for CHALLENGE#isAuthorized
 */
enum E_isAuthorized_FLAGS {
	E_CALC_AUTHINFO = 0x02,	//< Calculate the response to be included in Auth-Info (2xx response)
	E_USE_MD5_SESS	= 0x08, //< Whether MD5-sess should be used as algorithm
};

/**
 * Convenience class to challenge a request. It inspects the request
 * for any credentials provided, and sends a challenge response
 * if none / no valid ones are found (except for ACK or CANCEL)
 *
 * This should be done *before* requesting a new ServerTransaction.
 */
class CHALLENGE {
	Challenge ch;
	
	AuthInfoDataExt data;	// Auth-Info parameters to send
	RFC3261::AuthenticationInfoHeader authInfo;		// for 2xx

public:
	inline CHALLENGE( const string& realm, const string& opaque = string::INVALID  ) 
		: ch( realm, string::INVALID, opaque ), authInfo(data)	// nonce set later
	{
	}

	inline void setQopOptions( const string &qoplist ) {
		ch.qop_options = qoplist;
	}

	/**
	 * Method to be called for authorizing the request
	 *
	 * @param req  - request to challenge
	 * @param tx - SIP Tx point to use for sending challenge response
	 * @param h - callback to obtain credentials
	 * @param flags - bitmask of E_isAuthorized_FLAGS
	 *
	 * @return true when OK, false when challenge response was sent
	 *
	 * @note ACK is checked for credentials but not challenged,
	 *       CANCEL is always authorized
	 */
	bool isAuthorized( SIPRequest &req, SIPTxPoint *tx, AuthHandler &h, unsigned flags = 0 );

	/**
	 * Method to be called when sending a 2xx response, to add
	 * Authorization-Info for mutual authentication
	 *
	 * @param body - body to be included, for hashing (use string("") for empty body)
	 * @param nextNonce - [optional] 'nextnonce' parameter value
	 */
	RFC3261::AuthenticationInfoHeader& createAuthorizationInfo( 
		const util::string &body, 
		const string &nextNonce = string::INVALID );
};

/**
 * Convenience class to check if a request requires any extensions the
 * UA does not support
 *
 * Instantiate this class once, then reuse for each request
 */
class REQUIRE_CHECK
{
	// disallow dynamic allocation
	void* operator new( size_t );
	void operator delete( void* );

	// Could sort these, or put in hashmap
	const string* supportedFeatures;

public:
	inline REQUIRE_CHECK( const string features[] ) 
		: supportedFeatures(features) {}

	void checkRequire( SIPMessage &req, SIPTxPoint &p ) 
		throw ( UnsupportedExtensionException, ParseException );
};

}}}	// namespace

#endif

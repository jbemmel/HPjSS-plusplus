#include "StdAfx.h"
#include "UASUtil.h"
#include "SIPStackImpl.h"	// calcAuthResponse
#include "Util.h"

namespace SIP { namespace Util { namespace UAS {

bool
CHALLENGE::isAuthorized( SIPRequest &req, SIPTxPoint *tx, 
						AuthHandler &h, unsigned flags )
{
	// Filter CANCEL early. It is likely sent by some proxy, which cannot insert
	// proper credentials
	if ( req.getMethodToken() == M_CANCEL ) {
		TraceEx( "Info: not checking CANCEL for authorization" );
		return true;
	} else {
		// only allow 2 flags
		return Util::isAuthorized( req, tx, ch, h, &data, 
			flags&(Util::E_USE_MD5_SESS|Util::E_CALC_AUTH_INFO) );
	}
}

/**
 * Method to be called when sending a 2xx response, to add
 * Authorization-Info for mutual authentication
 */
RFC3261::AuthenticationInfoHeader& 
CHALLENGE::createAuthorizationInfo( 
	const string& body, const string &nextNonce ) {

	data.nextNonce = nextNonce;

	// need to calculate response digest here, unless MD5-sess is used
	if ( !ch.isMD5Session() ) {
		impl::calcHA1( data.sessionKey, data.username, ch.realm, data.password );
	}
	if (impl::calcAuthResponse( data.sessionKey, ch.nonce, data.qop, 
		data.nonceCount, data.cnonce,
		// std could have protected response code here too...
		string(""), URI(ch.domain), body, data.responseAuth, false )) {
	}
	return authInfo;
}

void
REQUIRE_CHECK::checkRequire( SIPMessage &req, SIPTxPoint &p )
	throw (UnsupportedExtensionException,ParseException)
{
	using RFC3261::RequireHeader;
	for (RequireHeader *rh = (RequireHeader*) 
		req.getFirstHeader( H_REQUIRE ); rh; 
		rh = (RequireHeader*) rh->getNextSame(true) ) {

		util::string unsupported = rh->firstNotIn( supportedFeatures );
		if ( unsupported.isValid() ) {
			throw UnsupportedExtensionException( unsupported );
		}
	}
}

}}}	// namespace

#include "StdAfx.h"
#include "Util.h"
#include "SIPStackImpl.h"	// calcAuthResponse and generateNonce
#include "util/md5.h"

namespace SIP { 	
namespace Util {

bool
isAuthorized( SIPRequest &req, SIPTxPoint *tx, Challenge &ch, 
			 AuthHandler &h, AuthInfoDataExt *authInfo, unsigned flags )
{
	// Locate Proxy-Authorization for the given realm, if any
	using RFC3261::AuthorizationHeader;
	AuthorizationHeader *pah = (AuthorizationHeader*)
		req.getFirstHeader( flags & E_AS_PROXY ? H_PROXY_AUTHORIZATION : H_AUTHORIZATION );
	
	bool foundPAH = (pah!=0);
	while ( pah )
	{
		AuthData d;	// re-init each time
		if ( pah->parse( d ) && d.ch.realm.equals( ch.realm )) {
			// callback to obtain user's password, app may refuse
			d.cr.password = h.onChallengeResponse( d.ch, d.cr );
			
			// 'uri' is placed in domain field
			URI uri( d.ch.domain );
			TOKEN m = req.getMethodToken();
			// For ACK, use "INVITE" ? no, only ACK to 2xx comes here, and body/uri are different
			
			md5::digest_t HA1;
			unsigned char *buf;
			if ( !d.ch.isMD5Session() ) {
				impl::calcHA1( HA1, d.cr.user, d.ch.realm, d.cr.password );
				buf = HA1;
			} else {
				// assume app set MD5-sess key, copy it to authInfo if needed
				assert( d.cr.password.getLength() == 16 );
				buf = (unsigned char*) d.cr.password.getChars();
				if (authInfo) {					
					::memcpy( authInfo->sessionKey, d.cr.password.getChars(), 16 );
				}
			}
			if (impl::calcAuthResponse( buf, d.ch.nonce, d.cr.qop, 
				d.cr.nonceCount, d.cr.cnonce, req.getMethod(), 
				uri, req.getBody(), d.cr.response, true )) {
				
				// Also validate nonce, allow 10 minutes (@todo param for app)
				if ( impl::checkNonce( d.ch.nonce, 10*60 ) ) {
						
					if (flags & E_REMOVE_HEADER) req.removeHeader( *pah );
					
					// For UAS, may calc Auth-Info too (no point for ACK)
					// ... but we need the *response* body for auth-int !!
					// So postpone the heavy work
					if (authInfo && m != M_ACK) {
						authInfo->cnonce = d.cr.cnonce;
						authInfo->qop = d.cr.qop;
						authInfo->nonceCount = d.cr.nonceCount;
						authInfo->username = d.cr.user;
						authInfo->password = d.cr.password;
						ch.domain = d.ch.domain;	// for the URI
						ch.nonce = d.ch.nonce;		// sent by client, should be copy from ours
						ch.algorithm = d.ch.algorithm;
					}
					return true;
				} else {
					TraceEx( "Nonce check failed, too old or invalid call-id" );
				}
			} else {
				TraceEx( "(P)AH found, but invalid credentials (used secret=%.*s)", 
					d.cr.password.getLength(), d.cr.password.getChars() );
			}
		}

		// continue looking for any other PA headers
		pah = (AuthorizationHeader*) pah->getNextSame();
	}

	// Dont send challenge for ACK or CANCEL
	if (req.getType() & (SIPMessage::ACK|SIPMessage::CANCEL)) {
		TraceEx( "Warning: not challenging %.*s", 
			req.getMethod().getLength(), req.getMethod().getChars() );
		
		// Filter ACKs following authentication here
		return (req.getMethodToken() == M_CANCEL || !req.getToHeader().getTag().equals("auth"));
	} else if (tx) {

		// Generate a nonce with a call-id-hash and current timestamp
		unsigned noncebuf[4];
		ch.nonce = impl::generateNonce( noncebuf );
		if ( flags & E_USE_MD5_SESS ) {
			ch.algorithm = "MD5-sess";
		}
		ch.stale = foundPAH;
		tx->sendChallenge( req, ch, (flags & E_AS_PROXY)!=0 );		
	}
	return false;
}

}}	// namespace

#ifndef SIPUTIL_H
#define SIPUTIL_H

#include "mystring.h"

namespace SIP { 	

class SIPTxPoint;
class SIPRequest;

struct Challenge;
struct AuthInfoData;
struct AuthInfoDataExt;
class AuthHandler;

namespace Util {

enum E_isAuthorized_FLAGS {
	E_REMOVE_HEADER  = 0x01,	//< Whether after succesful authentication the header should be removed
	E_CALC_AUTH_INFO = 0x02,
	E_AS_PROXY		 = 0x04,	//< Implies: dont calculate authInfo
	E_USE_MD5_SESS	 = 0x08,	//< Use "MD5-sess" as algorithm instead of "MD5"
};

/**
 * Checks a given authentication reply, may generate a nonce and send a challenge
 *
 * @param flags - bitmask of E_isAuthorized_FLAGS
 *
 * @return true iff authorized
 */
bool isAuthorized( SIPRequest &req, SIPTxPoint *tx, 
				  Challenge& ch, AuthHandler &h, AuthInfoDataExt *d, unsigned flags );

}}	// namespace

#endif

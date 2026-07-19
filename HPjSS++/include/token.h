#ifndef TOKEN_H
#define TOKEN_H

namespace SIP {

/**
 * Tokens recognised when parsing
 */
enum TOKEN {
	T_INVALID=0,	//< Represents an invalid header name (e.g. illegal char)
	T_UNKNOWN=1,	//< Represents a valid but unrecognised headername

	H_ACCEPT, H_ACCEPT_CONTACT,
	H_ACCEPT_ENCODING, H_ACCEPT_LANGUAGE, H_ACCEPT_RESOURCE_PRIORITY,
	H_ALERT_INFO, H_ALLOW, H_ALLOW_EVENTS, 
	
	// RFCxxx
	H_ANSWER_MODE,
	
	H_AUTHENTICATION_INFO, H_AUTHORIZATION,
	H_CALL_ID, H_CALL_INFO, 
	H_CONTACT, H_CONTENT_DISPOSITION, H_CONTENT_ENCODING, H_CONTENT_LANGUAGE, 
	H_CONTENT_LENGTH, H_CONTENT_TYPE, H_CSEQ, 
	H_DATE,
	H_DIVERSION,
	H_ERROR_INFO, H_EVENT, H_EXPIRES,
	H_FROM,
	H_HISTORY_INFO,	// RFC4244
	H_IDENTITY, H_IDENTITY_INFO, H_IN_REPLY_TO,
	H_JOIN,	// RFC3911
	H_MAX_FORWARDS, 
	H_MIN_EXPIRES, H_MIN_SE, H_MIME_VERSION,
	H_ORGANIZATION,

	/* IMS headers */
	H_PACCESSNETWORKINFO,
	H_PASSERTEDIDENTITY,
	H_PASSOCIATEDURI,
	H_PCALLEDPARTYID,
	H_PCHARGINGFUNCTIONADDRESSES,
	H_PCHARGINGVECTOR,
	H_PPREFERREDIDENTITY,
	H_PVISITEDNETWORKID,
	/* end P-headers */

	H_PATH,

	H_PRIORITY, 
	
	H_PRIV_ANSWER_MODE,	// RFCxxx

	H_PRIVACY, H_PROXY_AUTHENTICATE, H_PROXY_AUTHORIZATION, H_PROXY_REQUIRE,
	H_RACK,   // RFC3262
	H_REASON, // RFC3326
	H_RECORD_ROUTE, 

	H_REFER_SUB,	// RFC4488
	H_REFER_TO,		// RFC3515

	H_REFERRED_BY,	// RFC3892

	H_REJECT_CONTACT,

	// RFC3891
	H_REPLACES,

	H_REPLY_TO, 
	H_REQUEST_DISPOSITION,
	H_REQUIRE, H_RESOURCE_PRIORITY, H_RETRY_AFTER, H_ROUTE, H_RSEQ,
	H_SERVER, 
	H_SERVICE_ROUTE,

	// RFC4028
	H_SESSION_EXPIRES, 

	H_SIP_ETAG,
	H_SIP_IF_MATCH,
	H_SUBJECT,		
	H_SUBSCRIPTION_STATE, H_SUPPORTED,
	H_TARGET_DIALOG,
	H_TIMESTAMP, H_TO,	// Could reorder here to have To first, more common
	H_UNSUPPORTED, 
	H_USER_AGENT, 
	H_VIA,
	H_WARNING, H_WWW_AUTHENTICATE,

	END_OF_HEADERS,	//< must be last

/**
 * Tokens representing SIP request methods
 */
	START_OF_METHODS = 99,

	M_RESPONSE,		//< "SIP/2.0" in a response
	M_ACK,	
	M_BYE,
	M_CANCEL,
	M_INFO,
	M_INVITE,
	M_MESSAGE,
	M_NOTIFY, 
	M_OPTIONS,
	M_PRACK,
	M_PUBLISH,
	M_REFER, 
	M_REGISTER,
	M_SUBSCRIBE,
	M_UPDATE,

	M_UNKNOWN_METHOD,	//< Represents an unknown method

	END_OF_METHODS	//< must be last
};

static inline bool isMultiHeader( TOKEN t ) {
	switch (t)
	{
	case H_ALLOW:
	case H_VIA:
	case H_ROUTE:
	case H_RECORD_ROUTE:
	case H_SUPPORTED:
	case H_PROXY_REQUIRE:
	case H_REQUIRE:

	case H_ERROR_INFO:
	case H_IN_REPLY_TO:
	case H_ACCEPT:
	case H_ACCEPT_ENCODING:
	case H_ACCEPT_LANGUAGE:
	case H_ALERT_INFO:
	case H_CALL_INFO:
	case H_CONTACT:		// only in REGISTER

	case H_DIVERSION:
	case H_PASSOCIATEDURI:
	// and more...
		return true;

	default:
		return false;
	}
}

}	// namespace

#endif

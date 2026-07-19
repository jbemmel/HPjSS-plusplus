/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file ResponseCodes.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef RESPONSE_CODES_H
#define RESPONSE_CODES_H

namespace SIP {

/**
 * Response codes used in SIP
 * @todo Could make this a namespace
*/
enum ResponseCode {
	INVALID		= 0,

	// Provisional responses
	TRYING		= 100,
	RINGING		= 180,
	CALL_BEING_FORWARDED = 181,
	QUEUED		= 182,
	SESSION_PROGRESS = 183,


	// 2xx Success responses
	OK			= 200,
	ACCEPTED	= 202,

	MULTIPLE_CHOICES  = 300,
	MOVED_PERMANENTLY = 301,
	MOVED_TEMPORARILY = 302,

	USE_PROXY		  = 305,

	ALTERNATIVE_SERVICE = 380,

	BAD_REQUEST			= 400,
	UNAUTHORIZED		= 401,
	PAYMENT_REQUIRED	= 402,
	FORBIDDEN			= 403,
	NOT_FOUND			= 404,
	METHOD_NOT_ALLOWED	= 405,
	NOT_ACCEPTABLE		= 406,
	PROXY_AUTHENTICATION_REQUIRED = 407,

	REQUEST_TIMEOUT = 408,
	GONE = 410,
	CONDITIONAL_REQUEST_FAILED	= 412,
	REQUEST_ENTITY_TOO_LARGE	= 413,
	REQUEST_URI_TOO_LONG		= 414,
	UNSUPPORTED_MEDIA_TYPE		= 415,
	UNSUPPORTED_URI_SCHEME		= 416,
	UNKNOWN_RESOURCE_PRIORITY	= 417,
	BAD_EXTENSION = 420,
	EXTENSION_REQUIRED			= 421,
	SESSION_INTERVAL_TOO_SMALL	= 422,
	INTERVAL_TOO_BRIEF = 423,

	USE_IDENTITY_HEADER	= 428,
	PROVIDE_REFERRER_IDENTITY = 429,	//< RFC3892
	BAD_IDENTITY_INFO	= 436,
	UNSUPPORTED_CERTIFICATE = 437,
	INVALID_IDENTITY_HEADER = 438,

	TEMPORARILY_UNAVAILABLE = 480,
	CALL_OR_TRANSACTION_DOES_NOT_EXIST = 481,
	LOOP_DETECTED = 482,
	TOO_MANY_HOPS = 483,
	ADDRESS_INCOMPLETE = 484,
	AMBIGUOUS = 485,
	BUSY_HERE = 486,
	REQUEST_TERMINATED  = 487,
	NOT_ACCEPTABLE_HERE = 488,
	BAD_EVENT = 489,
	REQUEST_PENDING = 491,
	UNDECIPHERABLE = 492,
	SEC_AGREEMENT_REQUIRED = 494,

	SERVER_INTERNAL_ERROR = 500,
	NOT_IMPLEMENTED = 501,			//< e.g. unrecognised method
	BAD_GATEWAY = 502,
	SERVICE_UNAVAILABLE = 503,
	SERVER_TIMEOUT = 504,
	VERSION_NOT_SUPPORTED = 505,
	MESSAGE_TOO_LARGE	= 513,

	BUSY_EVERYWHERE = 600,
	DECLINE = 603,
	DOES_NOT_EXIST_ANYWHERE = 604,
	SESSION_NOT_ACCEPTABLE	= 606,
};

/**
 * Returns true iff the given response code is provisional (i.e. 100 >= c < 200)
 */
inline bool IS_PROVISIONAL( ResponseCode r ) {
	return r>=TRYING && r<OK;
}

/**
 * Returns true iff the given response code is success (i.e. 200 >= c < 300)
 */
inline bool IS_SUCCESS( ResponseCode r ) {
	return r==OK || (r>=OK && r<MULTIPLE_CHOICES);
}

inline bool IS_CHALLENGE( ResponseCode r ) {
	return r==UNAUTHORIZED || r==PROXY_AUTHENTICATION_REQUIRED;
}


/**
 * Returns 100 < c < 300, only valid if there is also a dialog
 */
inline bool IS_DIALOG_CREATING( ResponseCode r ) {
	return r>TRYING && r<MULTIPLE_CHOICES;
}

inline bool IS_FINAL( ResponseCode r ) {
	return r>=OK;
}

inline bool IS_OK( ResponseCode r ) {
	return r>=OK && r<MULTIPLE_CHOICES;
}

inline bool IS_FINAL_ERROR( ResponseCode r ) {
	return r>=MULTIPLE_CHOICES;
}

/**
 * Error codes used in callbacks
 */
enum E_ERROR {
	E_CT_TIMEOUT,		//< Data is the corresponding ClientTransaction
	E_CT_ABORTED,		//< Data is the corresponding ClientTransaction
	E_IST_ACK_TIMEOUT,	//< Data is the corresponding INVITE ServerTransaction
	E_CT_TX_ERROR,	//< Retransmit error, data is the corresponding ClientTransaction
	E_ST_TX_ERROR,	//< Retransmit error, data is the corresponding ServerTransaction
	E_ST_ABORTED,	//< ServerTransaction aborted (e.g. because no response could be formulated)
};

}	// namespace

#endif

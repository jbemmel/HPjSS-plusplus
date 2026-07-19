/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file Dialog.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef DIALOG_H
#define DIALOG_H

#include "mystring.h"
#include "RFC3261_Headers.h"
#include "Authentication.h"

namespace SIP {

class ClientTransaction;
class ServerTransaction;
class SIPRequest;
class SIPResponse;
class Subscription;
class Notification;
class SubscriberHandler;
class NotifierHandler;
class Header;
class Dialog;
class URI;
class SIPTxPoint;

namespace RFC3265 {
	class EventHeader;
}

namespace RFC3892 {
	class ReferredByHeader;
}

using util::string;

/** \page forking  Notes about forking
 * \section intro Introduction
 * Forking is the process of sending a request to more than one destination. This can be
 * done either serially or in parallel, and is typically performed by a proxy application.<br/>
 * As a consequence of forking, an application may receive multiple (final and provisional) 
 * responses to a request.
 *
 * \section uac Forking as experienced by UAC applications
 * Responses from different targets carry unique "tag" parameters in the To header, 
 * which in turn create multiple Dialog instances. Provisional responses create 
 * so-called "early dialogs". The UAC application receives the created Dialog 
 * objects in a parameter of SIPDialogUser#processResponse.
 * The application creates an initial Dialog before sending the INVITE request 
 * (using SIPDialogLayer#getNewDialog). In most cases this is the same object 
 * as returned in SIPDialogUser#processResponse, but in case of forking this may differ.
 * The stack will automatically terminate all early dialogs (using BYE) that have 
 * not received a final response within 64*T1 of receiving the first final response.
 *
 * \section proxy Forking as experienced by proxy applications
 * Proxy applications can support <i>serial</i> forking using ClientTransaction#fork. For parallel forking,
 * simply create a copy of the request (preferrably on the stack) for each new branch, and set the
 * request URI (or topmost Route header) to a new target.
 */

/**
 * This module contains all dialog handling related classes
 * @defgroup Dialog Dialog Handling
 */

/**
 * Represents a SIP dialog, which is a "peer-to-peer SIP relationship between two 
 * user agents that persists for some time" (RFC3261)
 *
 * A Dialog is created in 4 situations, of which 2 are application initiated:
 * 1. When a UAC application sends a dialog-creating request (see {@link SIP::SIPMessage#DIALOG_CREATING})
 * 2. When a UAS application receives a dialog-creating request
 * 3. When a 1xx/2xx response to a forked INVITE is received (internally by the stack)
 * 4. When a NOTIFY to a forked SUBSCRIBE is received (internally by the stack)
 *
 * @ingroup Dialog UAC UAS B2BUA
 */
class Dialog
{
public:
	/**
	 * Flags to use with Dialog#sendRequest()
	 */
	enum E_SEND_REQUEST_FLAGS {
		E_NONE				   = 0x00,

		/**
		 * If set, use a ClientTransaction (i.e. be transaction stateful)
		 */
		E_TRANSACTION_STATEFUL = 0x01,

		/**
		 * If set, use this request to estimate round trip time.
		 * This flag implies E_TRANSACTION_STATEFUL
		 */
		E_MEASURE_RTT		   = 0x02,
	};

	/**
	 * Sends an initial request for this dialog
	 *
	 * @param ct - client transaction handling the request
	 * @param contactParam - any parameters to add to the contact header
	 * @param sessionRefresh - support for RFC 4028 (session timer mechanism), default disabled(0)
	 * @param useOutbound - [optional] whether this session should use outbound, default true
	 *
	 * @return number of bytes sent
	 *
	 * @note This will add a Contact header
	 */
	virtual unsigned sendInitialRequest( ClientTransaction &ct, 
		Param *contactParam = 0, unsigned sessionRefresh = 0, bool useOutbound = true ) 
		throw (IOException,NeedMoreBufferException) = 0;

	/**
	 * Sends a request in the context of this dialog (mid-dialog).
	 * Request-URI, From, To, Call-ID, CSeq, Contact [if needed], 
	 * and any Route headers are all filled in by the stack.
	 *
	 * @param method - request method, MUST NOT be M_ACK  
	 * @param flags - flags controlling the behavior, see E_SEND_REQUEST_FLAGS
	 * @param additionalHeaders - any additional headers, default none
	 * @param body - body for the request, default empty
	 *			     If provided, Content-Length is filled in;
	 *				 application should provide Content-Type header
	 * @param b2bua_st - [optional] ServerTransaction used for B2BUA applications
	 * @param ct - [out,optional] Pointer to receive reference to the created CT
	 *
	 * @return size of sent request, in bytes
	 */
	virtual unsigned sendRequest( TOKEN method, 
		unsigned flags=E_TRANSACTION_STATEFUL, 
		Header *additionalHeaders = 0, 
		const util::string & body = string(""), ServerTransaction *b2bua_st = 0,
		ClientTransaction** ct = 0 ) 
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException)	= 0;

	/**
	 * Sends a response in the context of this dialog.
	 * Request-URI, From, To, Call-ID, CSeq, Contact [if needed], 
	 * Record-Route and any Route headers are all filled in by the stack.
	 *
	 * @param code - response code, e.g. SIP::OK
	 * @param req - request being responded to (MUST NOT be ACK)
	 * @param st - ServerTransaction created by the application
	 * @param additionalHeaders - any additional headers, default none
	 * @param body - body for the request, default empty
	 *			     If provided, Content-Length is filled in;
	 *				 application should provide Content-Type header
	 * @param rel100 - whether RFC 3262 100rel should be used, subject
	 *                 to Supported: 100rel in the request
	 *
	 * @note This method is used by UAS applications, instead of 
	 *       ServerTransaction#sendResponse
	 *
	 * @note To support session timers (RFC4028), the application should
	 *       add a Session-Expires header as part of additionalHeaders
	 *
	 * @return size of sent response, in bytes
	 * 
	 * @ingroup UAS
	 *
	 * @todo split in sendProvisional and sendFinal
	 * @todo add Contact Param here too? add session-expires for final
	 */
	virtual unsigned sendResponse( ResponseCode code, 
		SIPRequest &req,
		ServerTransaction *st, 
		Header *additionalHeaders = 0, 
		const util::string & body = string(""), bool rel100 = false ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException) = 0;

	/**
	 * Sends an ACK request for this dialog (responding to a 2xx response)
	 * @param cseq - CSeq to be used (from OK response or from INVITE that was sent)
	 * @param contentType - Content-Type to use (if body is valid)
	 * @param body - body for the ACK, typically SDP or empty 
	 *					  (do not use invalid string)
	 *
	 * @return size of sent ACK, in bytes
	 * @note the dialog will handle retransmission of the ACK when a
	 *        retransmitted 2xx response is received
	 *
	 * @todo Privacy and perhaps Required / Supported headers could be added
	 *
	 * @ingroup UAC
	 */
	virtual unsigned sendACK( unsigned cseq, 
		const string& contentType = string::INVALID, 
		const string& body = string("") ) 
		throw (IOException,NeedMoreBufferException,
				ProtocolException, InvalidArgumentException) = 0;

	/**
	 * Sends a PRACK request for this dialog (responding to a 1xx response)
	 * @param rel100Response - 1xx response received (with require 100rel)
	 *
	 * @return size of sent PRACK, in bytes
	 *
	 * @ingroup UAC
	 */
	virtual unsigned sendPRACK( const SIPResponse &rel100Response ) 
		throw (IOException,NeedMoreBufferException,
				ProtocolException, InvalidArgumentException,
				InsufficientMemoryException ) = 0;

	/**
	 * Ends this dialog, sending an appropriate SIP message (BYE or NOTIFY)
	 * if needed
	 *
	 * @param waitMs - milliseconds to wait for answer (currently not used)
	 * @param reason - 'text' to add to a Reason header in BYE
	 * @return true iff BYE/NOTIFY was sent
	 */
	virtual bool end( unsigned waitMs, const util::string &reason = util::string::INVALID ) 
		throw (IOException,NeedMoreBufferException,
				InsufficientMemoryException,InvalidArgumentException)	= 0;

	/**
	 * Sends a SUBSCRIBE for the given event package
	 * @param sub   - ClientTransaction containing the SUBSCRIBE request
	 * @param event - Event header (is added to the request by the stack)
	 * @param h     - application callback interface
	 *
	 * @return Subscription for the given event
	 *
	 * @ingroup Subscribe_Notify
	 */
	virtual Subscription& subscribe( 
		ClientTransaction &sub,
		RFC3265::EventHeader &event, 
		SubscriberHandler &h ) throw (IOException,NeedMoreBufferException) = 0;

	/**
	 * Sends a SUBSCRIBE 200 OK response for the given SUBSCRIBE request, 
	 * and creates a Notification
	 *
	 * @param sub      - received SUBSCRIBE request
	 * @param h		   - application callback interface
	 * @param duration - expiration time for the subscription (e.g. taken from Expires header)
	 * @param r202	   - [optional] whether a 202 should be sent, default false = 200 OK
	 *
	 * @return Notification (application should call 
	 *  Notification#sendNotify() soon after this)
	 *
	 * @note Be aware that the RX buffer for the request is \em released 
	 * when sending a final response; the SUBSCRIBE request becomes invalid 
	 * after this method is called
	 *
	 * @ingroup Subscribe_Notify
	 */
	virtual Notification& acceptSubscribe( ServerTransaction &sub, 
		NotifierHandler &h, unsigned duration, bool r202 = false ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException) = 0;

	/**
	 * Sends a REFER request and creates a Subscription
	 * @param ref      - ClientTransaction containing the REFER request
	 * @param refer_to - Refer-To URI
	 * @param h        - application callback interface
	 * @param useReferSub - [optional] whether Refer-Sub extension 
	 *		should be used (with 'false'), default false, see RFC4488
	 *
	 * @return Subscription for the refer event
	 *
	 * @note caller may add Referred-By header, see RFC3892
	 */
	virtual Subscription& refer( ClientTransaction &ref, const URI &refer_to,
		SubscriberHandler &h, bool useReferSub = false ) 
		throw (IOException,NeedMoreBufferException) = 0;

	/**
	 * Sends a REFER 202 Accepted response for the given REFER request, 
	 * and creates a Notification
	 *
	 * @param refer      - received REFER request
	 * @param h		     - application callback interface
	 * @param duration   - expiration time for the subscription
	 * @param norefersub - [optional] whether Refer-Sub should be honored, default true
	 *                     see RFC4488
	 *
	 * @return Notification (application should call 
	 *  Notification#sendNotify() soon after this), <code>null</code> if Refer-Sub was used
	 *
	 * @note this checks for presence of Refer-To, and sends 400 if not found or >1
	 * then throws a ProtocolException 
	 */
	virtual Notification* acceptRefer( ServerTransaction &refer, 
		NotifierHandler &h, unsigned duration, bool norefersub = true ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException ) = 0;

	/**
	 * @return true iff this dialog is active (i.e. not terminated)
	 */
	virtual bool isActive() const throw() = 0;

	/**
	 * Returns the current subscription associated with this dialog, 0 if none
	 * @return associated Subscription
	 */
	virtual Subscription* getSubscription() const throw() = 0;

	/**
	 * Returns the current notification associated with this dialog, 0 if none
	 * @return associated Notification
	 */
	virtual Notification* getNotification() const throw() = 0;

	/**
	 * Verifies the server-provided challenge response for mutual authentication.
	 * @param ok_res - received 2xx response (see note)
	 * @return true iff valid, or if no Authorization-Info present
	 *
	 * @throw SIPException when not an 2xx response
	 *
	 * @note should not be called for BYE or CANCEL responses, 
	 * or unSUBSCRIBE / NOTIFY w/Expires=0
	 */
	virtual bool verifyAuthenticationInfo( const SIPResponse &ok_res )
		throw (ProtocolException) = 0;

	/**
	 * Sets application specific data to associate with this Dialog
	 * @param v - data to set
	 */
	inline void setApplicationData( void *v ) { this->appData = v; }

	/**
	 * Returns (and optionally clears) the application provided data associated 
	 * with this Dialog
	 * @param clear - [optional] whether data should be reset
	 * @return application data
	 */
	inline void* getApplicationData( bool clear = false ) { 
		if (clear) {
			/// @todo atomic?
			void *v = this->appData;
			this->appData = 0;
			return v;
		} else {
			return appData; 
		}
	}

	/**
	 * Returns the remote Contact URI for this Dialog
	 *
	 * @return remote Contact URI for this Dialog
	 */
	virtual const URI& getRemoteURI() const = 0;

protected:
	inline Dialog( ) : appData(0) {}

	// disallow delete, virtual needed for WinCE
	virtual ~Dialog() {}

	void *appData;
};

}	// namespace SIP

#endif

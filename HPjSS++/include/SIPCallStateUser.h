#ifndef SIPCALLSTATEUSER_H
#define SIPCALLSTATEUSER_H

#include "ResponseCodes.h"	// for E_ERROR

namespace SIP {

class SIPRequest;
class SIPResponse;
class SIPTxPoint;
class ServerTransaction;
class ClientTransaction;
class CallState;

/**
 * Interface to be implemented by the application
 *
 * Note on threading: This interface contains callback functions. The
 * application should return promptly from them, and not perform
 * actions that might result in deadlocks (such as creating windows)
 *
 * @ingroup Proxy
 */
class SIPDLL_API SIPCallStateUser {

public:
	/**
	 * Callback to determine the priority of an incoming request. Can be overridden
	 * by the application.
	 * The default implementation returns 0 (highest priority)
	 *
	 * @param req - request for which priority is to be determined
	 * @param state - existing call state, if any
	 * @return assigned priority (0=highest)
	 */
	virtual unsigned determinePriority( SIPRequest& req, CallState *state ) {
		return 0;
	}

	/**
	 * Called when an incoming SIP request is received (except CANCEL that 
	 * matches a ST, non-matching comes here too and MUST be forwarded
	 * by proxies) 
	 *
	 * @param req - the received request
	 * @param rx  - the SIPTxPoint on which the request was received
	 *              any response should be sent via this SIPTxPoint
	 * 
	 * @todo could add param transport on which the request arrived?
	 */
	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx ) = 0;

	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx, CallState &state
		, bool sentByAParty ) = 0;

	/**
	 * Called when a CANCEL request is received that matches a ST
	 *
	 * @param inviteSt - the corresponding ServerTransaction being canceled
	 * @param rx  - the SIPTxPoint on which the INVITE was received
	 *              any response should be sent via this SIPTxPoint	
	 * @param state - call state associated with the INVITE
	 *
	 * Note that the stack has already sent 200 OK for the CANCEL
	 */
	virtual void processCancel( ServerTransaction &inviteSt, SIPTxPoint& rx, CallState *state ) = 0;

	/**
	 * Called when an incoming SIP response is received
	 * @param res - the received response
	 * @param rx - TxPoint on which the response was received
	 * @param ct - the matching ClientTransaction, <code>null</code> if none
	 * @param state - call state associated with the response
	 */
	virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, CallState *state ) = 0;

	/**
	 * Callback function for asynchronous errors
	 *
	 * Note that errors are reported synchronously when possible (e.g. using
	 * an exception)
	 */
	virtual void processError( E_ERROR e, void *data ) = 0;

};
	
}	// namespace

#endif

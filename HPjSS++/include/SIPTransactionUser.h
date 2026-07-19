#ifndef SIPTU_H
#define SIPTU_H

#include "ResponseCodes.h"	// for E_ERROR

namespace SIP {

class SIPRequest;
class SIPResponse;
class SIPTxPoint;
class ServerTransaction;
class ClientTransaction;

/**
 * Interface to be implemented by the application
 *
 * Note on threading: This interface contains callback functions. The
 * application should return promptly from them, and not perform
 * actions that might result in deadlocks (such as creating windows)
 *
 * @ingroup Transaction
 */
class SIPDLL_API SIPTransactionUser {

public:
	/**
	 * Callback to determine the priority of an incoming request. Can be overridden
	 * by the application.
	 * The default implementation returns 0 (highest priority)
	 *
	 * @param req - request for which priority is to be determined
	 * @return assigned priority (0=highest)
	 */
	virtual unsigned determinePriority( SIPRequest& req ) {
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
	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx 
		/* Transport::TRANSPORT t */ ) = 0;

	/**
	 * Called when a CANCEL request is received that matches a ST
	 *
	 * @param inviteSt - the corresponding ServerTransaction being canceled
	 * @param rx  - the SIPTxPoint on which the INVITE was received
	 *              any response should be sent via this SIPTxPoint	
	 *
	 * Note that the stack has already sent 200 OK for the CANCEL
	 */
	virtual void processCancel( ServerTransaction &inviteSt, SIPTxPoint& rx ) = 0;

	/**
	 * Called when an incoming SIP response is received
	 * @param res - the received response
	 * @param rx - TxPoint on which the response was received
	 * @param ct - the matching ClientTransaction, <code>null</code> if none
	 */
	virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct ) = 0;

	/**
	 * Callback function for asynchronous errors
	 *
	 * Note that errors are reported synchronously when possible (e.g. using
	 * an exception)
	 */
	virtual void processError( E_ERROR e, void *data ) = 0;

	/**
	 * Callback twice upon shutdown.
	 * @param deleteNow : false on first call, true on second
	 * @note Default implementation does nothing, applications can override
	 *
	 * @return grace period in seconds, 0 means none
	 */
	virtual unsigned onShutdown( bool deleteNow ) { return 0; }

	/**
	 * Callback upon change of local IP address.
	 * @param t - TxPoint for which the IP address changed
	 * @param oldIP - old IP address
	 * @param newIP - new IP address
	 *
	 * @note Default implementation does nothing, applications can override
	 */
	virtual void onAddressChange( const SIPTxPoint& t, const char* oldIP, 
		const char* newIP ) {}

	/**
	 * Called when transmission of a request to the primary (resolved) address
	 * fails
	 *
	 * @param msg  - type of message for which a backup is requested
	 * @param addr - points to a socket address structure (internal)
	 *
	 * @return true when address replaced with backup
	 * @note Default implementation does nothing, applications can override
	 */
	virtual bool getBackupAddress( SIPMessage::TYPE msg, void *addr ) const {
		return false;
	}

	/**
	 * Called when a public IP+port mapping is discovered (e.g. through STUN)
	 */
	virtual void onPublicAddressDiscovered( const char* ip, unsigned port ) {

	}

};
	
}	// namespace

#endif

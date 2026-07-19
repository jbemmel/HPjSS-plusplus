#ifndef SIPDU_H
#define SIPDU_H

#include "ResponseCodes.h"	// for E_ERROR

namespace SIP {

/**
 * Interface to be implemented by the application
 *
 * Note on threading: This interface contains callback functions. The
 * application should return promptly from them, and not perform
 * actions that might result in deadlocks (such as creating windows)
 * or cause the thread to block (such as calling sleep())
 */
class SIPDialogUser {

public:
	/**
	 * Called when an incoming SIP request is received, with no matching dialog
	 *
	 * @param req - the received request
	 * @param rx  - transceiver on which the request was received
	 *
	 * @note CANCEL is handled by the SIPDialogLayer; the application will
	 *       only receive a notification through #onDialogEnded
	 */
	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx ) = 0;

	/**
	 * Called when a mid-dialog SIP request is received
	 *
	 * @param req - Incoming request (application should normally create ST, except when challenging)
	 * @param rx  - transceiver on which the request was received
	 * @param d   - Dialog on which the request was received
	 *
	 * @note CANCEL is handled by the SIPDialogLayer; the application will
	 *       only receive a notification through #onDialogEnded
	 * @note ACK is handled through #processACK
	 */
	virtual void processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, Dialog &d ) = 0;

	/**
	 * UAS: Called when an ACK request is received (in response to a 2xx we sent for INVITE)
	 * @param ack - the received ACK
	 * @param rx  - SIPTxPoint on which the ACK was received, should be our Contact
	 * @param d   - Dialog to which the ACK belongs
	 *
	 * @note ACK is singled out, since there is no response and no ServerTransaction created
	 */
	virtual void processACK( SIPRequest& ack, SIPTxPoint& rx, Dialog &d ) = 0;


	/**
	 * Called when an incoming SIP response is received
	 * @param res - the received response
	 * @param rx  - transceiver on which the response was received
	 * @param ct  - the matching ClientTransaction, <code>null</code> if none
	 * @param d   - the matching dialog, if any. May not be equal to 
	 *              ct.getDialog, in case of forking
	 *
	 * @note retransmitted 2xx responses are automatically ACKed, and won't be
	 *       passed to the application again
	 *
	 * @note per RFC3261 an INVITE ClientTransaction is destroyed upon receiving a 2xx response,
	 *       but this happens _after_ this method returns.
	 */
	virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, Dialog *d ) = 0;

	/**
	 * Called when a challenge is received for a request (401/407 response),
	 * after the application called SIPDialogLayer#handleChallenge
	 *
	 * @param challenge - parameters received from server (UAS or proxy)
	 * @param res		- response parameters to be provided by application
	 *
	 * @return true if res filled in
	 */
	virtual bool onChallenge( const struct Challenge& challenge, 
		ChallengeResponse &res ) = 0;

	/**
	 * Callback function for asynchronous errors
	 *
	 * Note that errors are reported synchronously when possible (using
	 * an exception)
	 *
	 * @param e - asynchronous E_ERROR that occurred
	 * @param data - data associated with the error, e.g. a transaction object
	 */
	virtual void processError( E_ERROR e, void *data ) = 0;

	/**
	 * Called when a dialog has ended
	 *
	 * The application may optionally implement this method to e.g. release resources
	 * associated with the Dialog object
	 *
	 * @param ended - Dialog object that was ended (can also be an early dialog)
	 * @return true if dialog can now be reused
	 */
	virtual bool onDialogEnded( Dialog &ended ) { return true; }

	/**
	 * Called when registration status changes (i.e. succesful registration or upon timeout/error)
	 * The stack automatically refreshes a succesful registration, each periodic refresh
	 * triggers a call to this method too
	 *
	 * @param reg - Registration that changed status
	 * @param registered - current registration state
	 */
	virtual void onRegistrationStatusChange( 
		Registration& reg, bool registered ) {}
};
	
}	// namespace

#endif

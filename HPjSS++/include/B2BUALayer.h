#ifndef B2BUALAYER_H
#define B2BUALAYER_H

#include "SIPDialogLayer.h"
#include "mystring.h"
#include "exceptions.h"

/** \page b2bua Notes about B2BUA applications
 * \section b2bua_intro Introduction
 * A B2BUA application is any application that acts as a Proxy application (i.e. 
 * receives a request and passes it on) but breaks one or more rules for proxies
 * as defined in RFC 3261. Some of these rules are:
 * - proxies cannot modify request or response bodies
 * - proxies cannot modify certain headers such as Contact, CSeq, Call-ID headers
 *   (or any headers related to the body)
 * - proxies cannot remove certain headers
 * - proxies MUST pass unknown headers
 *
 * And yet, there exist legitimate use cases for B2BUA applications:
 * - support for NAT traversal
 * - codec transcoding
 * - privacy functions
 * - regulatory functions
 * - topology hiding
 *
 * See also http://www.ietf.org/internet-drafts/draft-ietf-sipping-sbc-funcs-04.txt
 *
 * \section b2bua_forking B2BUA applications and forking
 * Besides the B2BUA application itself (uncommon), a proxy application 
 * further downstream might fork a request, potentially resulting in multiple 
 * final responses for a single request. The B2BUA application MUST process these
 * responses in the context of different, unique Dialog objects, since the
 * route sets (including Contact) and CSeq sequencing for each are different.
 * Consequently, each "B side" Dialog must be linked to a unique "A side" Dialog;
 * the B2BUA application effectively passes on forked responses "transparently"
 *
 * \section transparency B2BUA applications and 'transparency'
 * B2BUA applications are supposedly 'transparent' to SIP signaling features other
 * than those they are designed to prevent or adjust, but it is impossible to be
 * transparent for SIP extensions that are yet to be defined. Therefore, B2BUA
 * applications by nature impose a restriction on future developments for the
 * environment in which they are deployed, and typically need to be upgraded
 * regularly.
 */

/**
 * Functionality relevant for B2BUA applications
 * @defgroup B2BUA Back-to-Back User Agent
 */
namespace SIP {

class SIPStack;

/**
 * Represents the back-2-back relationship between 2 Dialogs
 * @ingroup B2BUA
 */
class B2BDialog
{
	Dialog &m_hDialogA;
	Dialog &m_hDialogB;
	void* m_pAppData;

	volatile int ended;	//< Count of #dialogs that ended, 0, 1 or 2

public:
	/**
	 * Constructor, not intended to be used by application directly
	 * @param a - A-side Dialog
	 * @param b - B-side Dialog
	 */
	inline B2BDialog( Dialog &a, Dialog &b ) throw()
		: m_hDialogA(a), m_hDialogB(b), m_pAppData(0), ended(0) 
		
	{}

	/**
	 * Returns the A-side Dialog (first Dialog created as UAS)
	 * @return Dialog
	 */
	inline Dialog& getDialogA() const throw() { return m_hDialogA; }

	/**
	 * Returns the B-side Dialog (second Dialog created as UAC)
	 * @return Dialog
	 */
	inline Dialog& getDialogB() const throw() { return m_hDialogB; }

	inline Dialog& getOtherSide( Dialog &d ) const /*throw (InvalidDialogException)*/ { 
		Dialog &result = &d==&m_hDialogB ? m_hDialogA : m_hDialogB;

		/* Consistency check: dialog may have been reused
		void *app = result.getApplicationData();
		if (app!=0 && app!=this) {
			throw InvalidDialogException();
		}*/
		return result;
	}

	/**
	 * Returns the application data
	 * @return application data set by #setApplicationData()
	 */
	inline void* getApplicationData() const throw() { return m_pAppData; }

	/**
	 * Sets the application data
	 * @param a - application data to set
	 */
	inline void setApplicationData( void* a ) throw() { this->m_pAppData = a; }

	/**
	 * Atomically reports the given dialog as ended
	 * @return true if both dialogs have now ended
	 */
	bool setEnded( Dialog &d ) throw();
};

/**
 * B2BUA Application callback API
 * @ingroup B2BUA
 */
class B2BUAUser {
public:
	/**
	 * Called when an incoming SIP request is received, with no matching dialog
	 *
	 * @param req - the received request
	 * @param rx  - transceiver on which the request was received
	 *
	 * @note CANCEL is handled by the SIPDialogLayer; the application will
	 *       only receive a notification through #onB2BDialogEnded
	 */
	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx ) = 0;

	/**
	 * Called when a mid-dialog SIP request is received
	 *
	 * @param req - Incoming request (application should normally create ST, except when challenging)
	 * @param rx  - transceiver on which the request was received
	 * @param b2b - B2BDialog on which the request was received
	 * @param d   - Dialog on which the request was received
	 *
	 * @note CANCEL is handled by the SIPDialogLayer; the application will
	 *       only receive a notification through #onB2BDialogEnded
	 * @note ACK is handled through #processACK
	 */
	virtual void processInDialogRequest( SIPRequest& req, 
		SIPTxPoint& rx, B2BDialog &b2b, Dialog &d ) = 0;

	/**
	 * Called when an ACK request is received (in response to a 2xx we sent for INVITE)
	 * @param ack - the received ACK
	 * @param rx  - SIPTxPoint on which the ACK was received, should be our Contact
	 * @param b2b - B2BDialog to which the ACK belongs
	 * @param d   - Dialog on which the ACK was received
	 *
	 * @note ACK is singled out, since there is no response and no ServerTransaction created
	 */
	virtual void processACK( SIPRequest& ack, SIPTxPoint& rx, 
		B2BDialog &b2b, Dialog &d ) = 0;

	/**
	 * Called when an incoming SIP response is received
	 * @param res - the received response
	 * @param rx  - transceiver on which the response was received
	 * @param ct  - the matching ClientTransaction, <code>null</code> if none
	 * @param b2b - B2BDialog for the response, if any
	 * @param d   - the matching B2BDialog, if any. May not be equal to 
	 *              ct.getDialog, in case of forking
	 *
	 * @note retransmitted 2xx responses are automatically ACKed, and won't be
	 *       passed to the application again
	 *
	 * @note per RFC3261 an INVITE ClientTransaction is destroyed upon receiving a 2xx response,
	 *       but this happens _after_ this method returns.
	 */
	virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, B2BDialog *b2b, Dialog *d ) = 0;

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
	 * The application may optionally implement this method to e.g. 
	 * release resources associated with the B2BDialog object
	 *
	 * @param ended - B2BDialog object that has ended
	 */
	virtual void onB2BDialogEnded( B2BDialog &ended ) {}

};


/**
 * (optional) B2BUA layer
 *
 * This layer is a SIPDialogUser which a B2BUA application can 
 * instantiate to perform back-2-back processing. It manages the 
 * relationship between 2 Dialog instances
 *
 * @ingroup B2BUA
 */
class SIPDLL_API B2BUALayer : public SIPDialogUser
{
public:
	/**
	 * Factory function
	 * @param user - application callback
	 * @param maxParallelDialogs - maximum number of dialogs to support
	 * @param logicalSeparation - [optional] whether 2 sides are logically
	 *                            separated, requires 2 Tx points
	 */
	static B2BUALayer& createInstance( B2BUAUser &user,
		unsigned maxParallelDialogs, bool logicalSeparation=true );

	/**
	 * Returns the A-side SIPDialogLayer
	 * @return SIPDialogLayer to use for SIPStack#addTransceiverPoint
	 */
	virtual SIPDialogLayer& getASide() const = 0;

	/**
	 * Returns the B-side SIPDialogLayer
	 * @return SIPDialogLayer to use for SIPStack#addTransceiverPoint
	 *
	 * @note use only when logicalSeparation=true in #createInstance
	 */
	virtual SIPDialogLayer& getBSide() const = 0;

	/** 
	 * Creates a new B2BDialog for the given A-side Dialog, and
	 * sends out the INVITE on the B-side (creating a b-side Dialog) 
	 *
	 * @param nextHop - next hop to send the INVITE to
	 * @param ist - INVITE ServerTransaction
	 * @param tx - SIPTxPoint to use for sending the request
	 * @param extra - extra Headers to add
	 * @param t - transport to use for forwarding the request
	 *
	 * @return new B2BDialog
	 *
	 * @note The implementation uses the same CSeq number, and a Max-Forwards of 70
	 */
	virtual B2BDialog& startNewB2BDialog( const URI &nextHop, ServerTransaction &ist,
		SIPTxPoint &tx,	Header *extra, Transport::TRANSPORT t = Transport::UDP ) 
		throw (InvalidArgumentException,InsufficientMemoryException) = 0;

	/**
	 * Sends an in-dialog request (not ACK or BYE)
	 * @param st - ServerTransaction for the received request
	 * @param tx - SIPTxPoint to use for sending
	 * @param b2b - B2BDialog context on which the request was received
	 * @param target - target Dialog on which to send the request
	 * @param extra - [optional] extra Header values to add, default none
	 *
	 * @note The implementation uses the same CSeq number, and a Max-Forwards of 70
	 */
	virtual void sendInDialogRequest( ServerTransaction& st, SIPTxPoint& tx, 
		B2BDialog &b2b, Dialog &target, Header *extra = 0 ) 
		throw (IOException) = 0;

	/**
	 * Shuts down the given stack
	 * @param stack - stack to shutdown
	 *
	 * @note call this instead of SIPStack#shutdown
	 */
	virtual void shutdown( SIPStack &stack ) = 0;

	virtual unsigned printResources( FILE *f, bool showDialogs ) const = 0;

protected:
	// block access to SIPDialogUser API functions
	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx ) = 0;
	virtual void processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, Dialog &d ) = 0;
	virtual void processACK( SIPRequest& ack, SIPTxPoint& rx, Dialog &d ) = 0;
	virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, Dialog *d ) = 0;
	virtual bool onChallenge( const struct Challenge& challenge, 
		ChallengeResponse &res ) = 0;
	virtual void processError( E_ERROR e, void *data ) = 0;
	
	virtual bool onDialogEnded( Dialog &ended ) = 0;
	virtual void onRegistrationStatusChange( 
		Registration& reg, bool registered ) {}
};
	
}	// namespace

#endif

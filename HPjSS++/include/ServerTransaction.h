#ifndef SERVERTRANSACTION_H
#define SERVERTRANSACTION_H

#include "exceptions.h"

#ifndef CALLBACK
#define CALLBACK
#endif

namespace SIP {

// Forward decl
class SIPRequest;
class SIPResponse;
class ClientTransaction;

/**
 * Application API towards a ServerTransaction in the stack
 *
 * Note that applications MUST NOT store references to ServerTransactions, as they become
 * invalid (their lifetime is managed by the stack). References are only valid within the
 * context of the point at which they are created (i.e. through 
 * {@link SIPTxPoint#getNewServerTransaction}), and in callback methods when provided as parameter
 *
 * @ingroup Transaction
 * @ingroup UAS Proxy B2BUA
 */
class SIPDLL_API ServerTransaction
{
public:
	/**
	 * Sends a response for this ServerTransaction
	 * @param res - response to send
	 * @return number of bytes sent 
	 *
	 * @note After sending a final (2xx-6xx) response, the application MUST
	 * consider the underlying request to be released. Any references to
	 * this request (e.g. through pointers in copied headers) become invalid
	 */
	virtual unsigned sendResponse( SIPResponse& res ) 
		throw (IOException,BadRequest,BadResponse,ProtocolException,ParseException) = 0;

	/**
	 * For proxies: applies RFC3261 best response selection, retaining the best response 
	 * until the last branch finishes.
	 *
	 * @param res - 3xx-6xx response
	 * @param branch - branch on which the response was received
	 * @return true iff the response is the best response so far
	 *
	 * @note For 6xx responses this method will cancel remaining branches
	 * @note This method will send the best response if the last branch is now finished
	 */
	virtual bool updateBestErrorResponse( SIPResponse& res, const ClientTransaction &branch ) 
		throw (ProtocolException,IOException) = 0;

	/**
	 * Returns the request that created this transaction
	 * @return SIPRequest
	 *
	 * @throw ProtocolException - if the request is no longer available (eg after final response was sent)
	 */
	virtual SIPRequest& getRequest() const 
	  throw (ProtocolException) = 0;

	/**
	 * Returns the dialog to which this ST belongs, 0 if none
	 */
	// virtual Dialog* getDialog() const = 0;

	/**
	 * Returns the first of all client transactions associated with this ST
	 * @return first CT, null if none
	 */
	virtual ClientTransaction* getCTs() const = 0;

	/**
	 * Utility function to build a UAS that waits a while before sending 2xx
	 */
	typedef void (CALLBACK *timerFunction)( ServerTransaction &st, Dialog *d );

	/**
	 * Starts a timer for this ServerTransaction, and notifies the
	 * application when it expires.
	 *
	 * @note Only usable for INVITE ST, while no final response has been sent
	 */
	virtual bool setTimer( unsigned ms, timerFunction callback ) = 0;

	/**
	 * Returns true iff a final response was already sent via this ServerTransaction
	 *
	 * @note Can still send 2xx responses to INVITE via this ST
	 */
	virtual bool finalResponseSent() const throw() = 0;

protected:
	inline ServerTransaction() {}

	// To disallow delete
	virtual ~ServerTransaction() {}
};

}

#endif

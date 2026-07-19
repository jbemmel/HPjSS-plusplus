/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file ClientTransaction.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef CLIENTTRANSACTION_H
#define CLIENTTRANSACTION_H

#include "ResponseLine.h"
#include "SIPMessage.h"
#include "Authentication.h"

namespace SIP {

// Forward declaration
class ServerTransaction;
class Dialog;
class SIPResponse;
class ChallengeResponse;

/**
 * Application API towards a ClientTransaction in the stack
 *
 * Note that applications MUST NOT store references to ClientTransaction, as they become
 * invalid (their lifetime is managed by the stack). References are only valid within the
 * context of the point at which they are created (i.e. through getNewClientTransaction),
 * and in callback methods when provided as parameter
 *
 * @ingroup Transaction
 * @ingroup UAC
 * @ingroup Proxy
 */
class ClientTransaction
{
public:
	/**
	 * Returns the type of request being transmitted.
	 * @return one of SIPMessage::TYPE (but never ACK)
	 */
	virtual SIPMessage::TYPE getRequestType() const = 0;

	/**
	 * Sends the request associated with this transaction, statefully
	 *
	 * @param viaParams  - additional Via parameters, default none
	 * @param measureRTT - estimate T1 using this CT (default false)
	 * @return number of bytes sent
	 *
	 * Note that 8*T1 is used for T2
	 */
	virtual unsigned sendRequest( Param *viaParams = 0,	bool measureRTT = false ) 
		throw (IOException,	NeedMoreBufferException,
				ParseException, InvalidArgumentException) = 0;

	/**
	 * Cancels this transaction. For INVITE a CANCEL request is sent 
	 * when appropriate, non-INVITE transactions are simply abandoned
	 *
	 * Note that this may result in a call to processError( E_CT_ABORTED ) when
	 * this CT is not in the right state to send CANCEL
	 *
	 * @throw InsufficientMemoryException when no CT could be allocated
	 */
	virtual void cancel() 
		throw (IOException,InsufficientMemoryException,ParseException) = 0;

	/**
	 * Returns the dialog to which this transaction belongs
	 * @return The corresponding dialog, <code>NULL</code> if none
	 */
	// virtual Dialog* getDialog() const = 0;

	/**
	 * Creates a copy of a sent request and sends it, returning a new CT.
	 * Use for _serial_ forking (i.e. after a response is received, call this from 
	 * within SIPTransactionUser#processResponse)
	 *
	 * The created request is identical to the original except for the
	 * following:
	 * - CSeq increased by one
	 * - Max-Forwards decreased by one (not added if not present)
	 * - New top Via header with new branch
	 * - New request URI (or top Route header) pointing to the target
	 *
	 * @param target    - target URI to use
	 * @param extraHdrs - [optional] extra headers to add (e.g. draft_Diversion::DiversionHeader)
	 * @param useRoute  - whether to use a RFC3261::RouteHeader or request URI [default]
	 *
	 * @throws SIPException - when this CT is in an invalid state
	 *						  (i.e. no request available for copying)
	 * 
	 * @return the new CT that was used to send the request (linked to this ClientTransaction)
	 *
	 * @note Some typical use cases: try different transport, try alternate host
	 * @ingroup Proxy
	 */
	virtual ClientTransaction& fork( const URI &target, Header *extraHdrs = 0, bool useRoute = false ) 
		throw (SIPException,ParseException) = 0;

	/**
	 * Returns the ServerTransaction associated with this CT, may be <code>NULL</code>
	 * @return the ServerTransaction associated with this CT, <code>NULL</code> if none
	 */
	inline ServerTransaction* getAssociatedServerTransaction() const { 
		return st; 
	}

	/**
	 * Returns the next ClientTransaction associated with the same ST, may be <code>NULL</code>
	 * @return next ClientTransaction associated with the same ST, <code>NULL</code> if none
	 *
	 * @note #fork() automatically associates the CT with the same ServerTransaction
	 */
	inline ClientTransaction* getNextCT() const { 
		return nextCT; 
	}

	// Implementation stuff
protected:
	inline ClientTransaction() : st(0), nextCT(0) {}
	
	// disallow delete
	virtual ~ClientTransaction() {}

	ServerTransaction *st;		//< ST that this CT belongs to, only valid for proxies
	ClientTransaction *nextCT;	//< Next CT that belongs to the same ServerTransaction (forked)
};

}

#endif

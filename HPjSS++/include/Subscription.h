#ifndef SUBSCRIPTION_H
#define SUBSCRIPTION_H

#include "mystring.h"

/**
 * @defgroup Subscribe_Notify Subscription and Notification
 * @ingroup  Dialog UAC UAS
 * 
 * Contains support functionality for subscribing/notifying event state information
 */

namespace SIP {

class Dialog;
class Header;
class SIPRequest;
class Subscription;
class SIPTxPoint;

using util::string;

/**
 * Application notification interface for Subscriber-side callbacks
 *
 * @ingroup Subscribe_Notify UAC
 */
class SubscriberHandler
{
public:

	/**
	 * Called when a notification is received for this subscription
	 *
	 * @param s  - Subscription for which the NOTIFY was received
	 * @param st - ServerTransaction created by the stack , to send the response
	 * @param p  - SIPTxPoint on which the NOTIFY was received
	 *
	 * @note Application should call Subscription#confirmNotify
	 *
	 * @todo Could let app create the ST, to allow a challenge
	 */
	virtual void onNotify( Subscription& s, ServerTransaction &st, SIPTxPoint &p ) = 0;

	/**
	 * Called when the given subscription is about to expire (~10 seconds before)
	 * The application may refresh it
	 */
	virtual void onPreExpire( Subscription& s ) = 0;

	/**
	 * Called when the given subscription is terminated (e.g. when the stack 
	 * ends it internally upon shutdown)
	 *
	 * After this call, the subscription handle becomes invalid
	 */
	virtual void onTerminated( Subscription& s ) = 0;
};

/**
 * Represents a subscription to an event package (i.e. a SUBSCRIBE dialog usage)
 *
 * @ingroup Subscribe_Notify UAC
 */
class SIPDLL_API Subscription
{
public:

	/**
	 * Returns a string representing the state, i.e. "pending", "active" or "terminated"
	 */
	virtual string getState() const throw() = 0;

	/**
	 * Sends an OK response to a received NOTIFY
	 */
	virtual void confirmNotify( ServerTransaction &notify ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException) = 0;

	/**
	 * Subscriber side: refreshes this subscription by sending a new SUBSCRIBE.
	 * The SUBSCRIBE is sent in the same dialog and has the same Event ID
	 *
	 * @param additionalHeaders - optional additional headers such as Content-Type
	 * @param body - optional body, default none
	 */
	virtual void refresh( Header *additionalHeaders = 0, 
		const string & body = string("") ) 
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException) = 0;

	/**
	 * Ends this subscription, sending an appropriate SIP message (SUBSCRIBE,expires=0)
	 * if needed
	 */
	virtual void end() 
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException) = 0;

	/**
	 * Returns a reference to the dialog to which this subscription belongs
	 */
	virtual Dialog& getDialog() const throw() = 0;

	/**
	 * Returns size (in bytes) of last message sent
	 */
	inline unsigned getLastMessageSize() const throw() { return lastMsgSize; }

	inline void* getApplicationData() const throw() { return appdata; }
	inline void setApplicationData( void* d ) throw() { appdata = d; }

protected:
	inline Subscription( ) : appdata(0), lastMsgSize(0) {}
	inline ~Subscription() throw() {}

	void* appdata;
	unsigned lastMsgSize;
};

}

#endif

/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file Notification.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef NOTIFICATION_H
#define NOTIFICATION_H

#include "RFC3261_Headers.h"

namespace SIP {

class Dialog;
class Notification;
class SIPTxPoint;

/**
 * Application notification interface for Notifier-side callbacks
 *
 * @ingroup Subscribe_Notify UAS
 */
class NotifierHandler
{
public:

	/**
	 * Called for mid-dialog SUBSCRIBE requests (with Expires!=0).
	 * @param n - associated Notification
	 * @param subscribe - the received SUBSCRIBE request
	 * @param p - TxPoint on which the SUBSCRIBE was received
	 *
	 * @note the application should normally create a ServerTransaction and 
	 * call @{link acceptRefresh()} or challenge the SUBSCRIBE request
	 */
	virtual void onRefresh( Notification& n, 
		SIPRequest &subscribe, SIPTxPoint &p ) = 0;

	/**
	 * Called for mid-dialog unSUBSCRIBE requests (with Expires==0). 
	 *
	 * @param n - Notification for which the unSUBSCRIBE was received
	 * @param subscribe - received SUBSCRIBE request
	 * @param p - SIPTxPoint on which the request was received
	 *
	 * @note the application should normally create a ServerTransaction and 
	 * call @{link acceptUnsubscribe()} or challenge the SUBSCRIBE request
	 */
	virtual void onUnsubscribe( Notification& n, 
		SIPRequest &subscribe, SIPTxPoint &p ) = 0;

	/**
	 * Reason why a Notification ended, used in NotifierHandler#onEnded
	 */
	enum E_END_REASON {
		E_NOT_INTERNAL,			//< Ended internally, e.g. stack shutdown -> app should call terminate()
		E_NOT_TX_ERROR,			//< Error transmitting the NOTIFY
		E_NOT_TIMEOUT,			//< Timer expired
		E_NOT_ERROR_RESPONSE,	//< Error response received, e.g. 481
		E_NOT_UNSUBSCRIBE		//< Unsubscribe received
	};

	/**
	 * Called when the given Notification is expired or ended due to an error response.
	 * @param n - Notification that has ended
	 * @param reason - reason why the Notification ended
	 */
	virtual void onEnded( Notification& n, E_END_REASON reason ) = 0;

	/**
	 * Called when the local IP address changed, the application
	 * should send a NOTIFY with an updated Contact address
	 */
	virtual void onLocalIPChanged( Notification& s ) = 0;
};


/**
 * Represents a subscription (notifier side) for an event package 
 * (i.e. a NOTIFY dialog usage)
 *
 * @ingroup Subscribe_Notify UAS
 */
class SIPDLL_API Notification
{
public:

	/**
	 * Returns a string representing the state, i.e. "active" or "terminated"
	 */
	virtual string getState() const throw() = 0;

	/**
	 * Sends a NOTIFY request to the subscriber
	 *
	 * @param contentType - [optional] Content-Type, MUST be provided if a body is provided
	 * @param body        - body for the NOTIFY
	 * @param shorten     - Shorten lifetime of this subscription (in secs), default 0 = unchanged
	 * @param termReason  - reason for termination, default none
	 */
	virtual void notify( RFC3261::ContentTypeHeader *contentType, 
		const util::string &body, 
		unsigned shorten = 0,
		const string& termReason = string::INVALID ) 
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException) = 0;

	/** 
	 * Sends a NOTIFY with state=terminated and no body
	 */
	virtual void terminate() 
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException) = 0;

	/**
	 * Confirms a refresh (mid-dialog SUBSCRIBE w/Expires != 0), sends 200 OK
	 *
	 * @param sub - ServerTransaction associated with the SUBSCRIBE
	 * @param expires - selected expiration for the refreshed subscription
	 */
	virtual void acceptRefresh( ServerTransaction &sub, unsigned expires ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException) = 0;

	/**
	 * Confirms an unsubscribe (SUBSCRIBE w/Expires=0), sends 200 OK and NOTIFY
	 *
	 * @param unsub - reference to the ServerTransaction for the SUBSCRIBE request received
	 */
	virtual void acceptUnsubscribe( ServerTransaction &unsub ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException) = 0;

	/**
	 * Returns a reference to the dialog to which this subscription belongs
	 * @return Dialog
	 */
	virtual Dialog& getDialog() const throw() = 0;

	/**
	 * Returns the Event (including any parameters) that was received in the SUBSCRIBE
	 * @note Constructed on the stack
	 */
	virtual RFC3265::EventHeader getEvent() const throw() = 0;

	/**
	 * Returns size (in bytes) of last message sent
	 */
	inline unsigned getLastMessageSize() const { return lastMsgSize; }

	/**
	 * Returns the application data associated with this Notification
	 * @param clear - [optional] whether data should be cleared, default false
	 */
	inline void* getApplicationData( bool clear = false ) throw() { 
		void *a = this->appdata;
		if (clear) this->appdata = 0;
		return a; 
	}
	
	/*
	 * Sets the application data associated with this Notification
	 * @param d - data to set
	 */
	inline void setApplicationData( void* d ) throw() { appdata = d; }

protected:
	inline Notification( ) : appdata(0), lastMsgSize(0) {}
	inline ~Notification() throw() {}

	void* appdata;
	unsigned lastMsgSize;
};

}

#endif

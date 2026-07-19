#ifndef NOTIFICATION_IMPL_H
#define NOTIFICATION_IMPL_H

#include "Notification.h"
#include "mystring.h"
#include "../util/TimerFactory.h"
#include "RFC3265_Headers.h"
#include "DialogImpl.h"

namespace SIP {

class SIPResponse;

namespace impl {

class NotificationImpl : public Notification /* util::StackItem ?*/
{
public:
	virtual string getState() const throw();

	virtual Dialog& getDialog() const throw() { return dialog; }

	virtual RFC3265::EventHeader getEvent() const throw();

	virtual void notify( RFC3261::ContentTypeHeader *contentType, 
		const util::string &body, unsigned shorten, const string& termReason )
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException);

	// Sends a NOTIFY with state=terminated and no body
	virtual void terminate() 
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException);

	virtual void acceptUnsubscribe( ServerTransaction &unsub ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException);
	
	virtual void acceptRefresh( ServerTransaction &sub, unsigned expires ) 
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException);

	void internalTerminate();

	void onSubscribe( SIPRequest &sub, SIPTxPoint &p );
	void onIPAddressChange();

private:
	friend class DialogImpl;
	NotificationImpl( SIPRequest &sub, DialogImpl& d, NotifierHandler &h, unsigned exp );
	~NotificationImpl();

	static void CALLBACK onTimer( void *_this );

	/**
	 * Called for NOTIFY response
	 */
	bool onResponse( const SIPResponse& response );

	/**
	 * Called when transmission of a NOTIFY fails
	 */
	void onCTError( const ClientTransactionBase &notCt );


	enum E_NOTSTATE {
		E_NOT_UNKNOWN,
		E_NOT_ACTIVE,
		E_NOT_TERMINATED,
	};

	/**
	 * Change the state atomically, if it is equal to the given current value
	 */
	inline E_NOTSTATE changeStateAtomic( E_NOTSTATE oldstate, E_NOTSTATE newstate ) {
		return (E_NOTSTATE) CMPXCHG( &v_state, newstate, oldstate );
	}

private:
	DialogImpl &dialog;
	NotifierHandler &notapp;

	char eventmem[64];
	string eventvalue;

	util::Timer timer;
	int expiresAt;		// absolute time this subscription expires (since process start), in seconds
	union {
		E_NOTSTATE state;
		volatile unsigned v_state;
	};
};

}}

#endif

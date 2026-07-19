#ifndef SUBSCRIPTION_IMPL_H
#define SUBSCRIPTION_IMPL_H

#include "Subscription.h"
#include "mystring.h"
#include "../util/TimerFactory.h"
#include "RFC3265_Headers.h"
#include "DialogImpl.h"

namespace SIP {

class SIPResponse;

namespace impl {

class SubscriptionImpl : public Subscription /* util::StackItem ?*/
{
public:
	SubscriptionImpl( DialogImpl& d, SubscriberHandler &h, RFC3265::EventHeader &eh );
	SubscriptionImpl( DialogImpl& d, SubscriptionImpl &forked );

	inline void addRef() throw() {
		ATOMIC_INC_NORET( &refcount );
	}

	inline void decRef() throw() {
		if (ATOMIC_DEC( &refcount )==0) {
			delete this;
		}
	}

	Subscription& subscribe( ClientTransaction &sub );

	virtual Dialog& getDialog() const throw() { return dialog; }
	virtual string getState() const throw();
	virtual void confirmNotify( ServerTransaction &notify )
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException);
	
	virtual void refresh( Header *additionalHeaders, const util::string & body )
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException);
	
	virtual void end() 
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException);

	// Called by DialogImpl
	void onIPAddressChange();

	/**
	 * Returns true when terminated
	 */
	bool onNotify( SIPRequest& notify, SIPTxPoint &p );

	/**
	 * Called for SUBSCRIBE or REFER response
	 */
	bool onResponse( const SIPResponse& response /* , const ClientTransactionBase &ct */ );

	/**
	 * Called when transmission of a SUBSCRIBE fails
	 */
	void onCTError( const ClientTransactionBase &subCt ) throw();

private:
	~SubscriptionImpl();

	static void CALLBACK onTimer( void *_this );

	void end( bool internal ) 
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException);

	enum E_SUBSTATE {
		E_SUB_UNKNOWN,
		E_SUB_PENDING,
		E_SUB_ACTIVE,
		E_SUB_TERMINATING,	// internal state, set after Expires=0 is sent
		E_SUB_TERMINATED,
	};

	/**
	 * Change the state atomically, if it is equal to the given current value
	 */
	inline E_SUBSTATE changeStateAtomic( E_SUBSTATE oldstate, E_SUBSTATE newstate ) {
		return (E_SUBSTATE) CMPXCHG( &v_state, newstate, oldstate );
	}

	static E_SUBSTATE convert( const util::string& st );

private:
	DialogImpl &dialog;
	SubscriberHandler &subapp;
	char eventmem[64];
	string eventvalue;

	util::Timer timer;

	union {
		E_SUBSTATE state;
		volatile unsigned v_state;
	};

	volatile int refcount;
};

}}

#endif

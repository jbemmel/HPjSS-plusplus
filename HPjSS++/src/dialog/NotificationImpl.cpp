#include "StdAfx.h"
#include "NotificationImpl.h"
#include "RFC3265_Headers.h"
#include "SIPRequest.h"
#include "../SIPStackImpl.h"
#include "../parser/Scan.h"
#include "../transaction/ClientTransactionBase.h"

namespace SIP { namespace impl {

using namespace RFC3265;

/**
 * A Notification gets created upon receiving SUBSCRIBE, and is destroyed when sending
 * a NOTIFY with state==terminated
 */
NotificationImpl::NotificationImpl( SIPRequest &sub, DialogImpl& d, 
								   NotifierHandler &h, unsigned duration ) 
: Notification(), dialog(d), notapp(h), eventvalue(eventmem, (size_t) 0)
, timer( onTimer, this ), state(E_NOT_ACTIVE)
{
	// copy all, including any params
	RFC3265::EventHeader *eh = (RFC3265::EventHeader*) sub.getFirstHeader( H_EVENT );
	if (eh) {
		this->eventvalue.setLength1( eh->serialize( eventmem, sizeof(eventmem) ) );
	} else if ( sub.getMethodToken() == M_REFER ) {
		char idbuf[12];
		int len = Scan::utoa( sub.getCSeqHeader().getSequenceNumber(), idbuf );
		Param id("id",util::string(idbuf,len));
		RFC3265::EventHeader ehh("refer",&id);
		this->eventvalue.setLength1( ehh.serialize( eventmem, sizeof(eventmem) ) );
	} else throw BadRequest( BAD_REQUEST, "Missing Event header" );

	// SUBSCRIBE may contain Expires=0
	RFC3261::ExpiresHeader *exh = (RFC3261::ExpiresHeader*) sub.getFirstHeader( H_EXPIRES );
	if (exh && exh->getValue()==0) {
		this->state = E_NOT_TERMINATED;	// or throw exception?
		duration = 0;
	}
	// Fill in inital value
	this->expiresAt = (getMilliSeconds() / 1000) + duration;
}

NotificationImpl::~NotificationImpl()
{
	TraceEx( "~NotificationImpl(%p)", this );

	// Needed when onCTError is called, extra can't hurt
	SIPStackImpl::instance->cancelTimer( timer );

	// assert( appdata == 0 );			// Application should not need to reference this
}

// virtual 
string 
NotificationImpl::getState() const throw()
{
	switch (state)
	{
	case E_NOT_TERMINATED:
		return "terminated";

	case E_NOT_ACTIVE:
		return "active";

	case E_NOT_UNKNOWN:
	default:
		return "unknown";
	}
}

// virtual 
RFC3265::EventHeader 
NotificationImpl::getEvent() const throw()
{
	return RFC3265::EventHeader( eventvalue );
}

// virtual 
void 
NotificationImpl::notify( RFC3261::ContentTypeHeader *contentType, 
	const util::string &body, unsigned shorten, const string& termReason )
	throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException)
{
	SIPStackImpl::instance->cancelTimer( timer );

	int now = getMilliSeconds() / 1000;	// seconds since process start

	string reason = termReason;
	if (reason.isValid()) {
		this->state = E_NOT_TERMINATED;
	} else {
		this->expiresAt -= shorten;		
		if ( this->expiresAt > now ) {
			SIPStackImpl::instance->setTimer( timer, 
				1000 * (this->expiresAt - now)  );
		} else {
			this->state = E_NOT_TERMINATED;
		}
		if (this->state == E_NOT_TERMINATED) {
			reason = "deactivated";
		}
	}

	const util::string s( (termReason.isValid() || this->state == E_NOT_TERMINATED) 
							? "terminated" : "active" );
	char expires[12];
	Scan::utoa( expiresAt - now, expires );
	Param p( reason.isValid() ? Param( "reason", reason ) : Param( "expires", expires ) );
	RFC3265::SubscriptionStateHeader state( s, p );
	RFC3265::EventHeader event( eventvalue );
	state.setNext( &event );

	// TODO New feature: auto-zip body

	if (reason.isValid()) {
		// Send it statelessly?
		lastMsgSize = dialog.sendFinalRequest( M_NOTIFY, Dialog::E_TRANSACTION_STATEFUL, 
			contentType ? (Header*) (contentType->setNext( &state ), contentType) : &state, body );
		// dialog.removeUsage();	// wait for response or timeout
	} else {
		//
		// XX Danger: CT is associated with the dialog, then dialog
		// reused, then response comes and is forwarded to the
		// then-reused dialog
		//
		// Now keeping reference count in dialog
		// for outstanding transactions
		//
		lastMsgSize = dialog.sendRequest( M_NOTIFY, Dialog::E_TRANSACTION_STATEFUL, 
			contentType ? (Header*) (contentType->setNext( &state ), contentType) : &state, body );
	}
	// Wait for the response before doing this, else it hits a different dialog!
	//if (termReason.isValid()) {
	//	dialog.removeUsage();
	//}
}

//
// Typically called by app to send final NOTIFY
// State==E_NOT_TERMINATED, set in onSubscribe
//
void 
NotificationImpl::terminate()
	throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException)
{
	E_NOTSTATE old = this->changeStateAtomic( state, E_NOT_TERMINATED );

	// Allow app to send NOTIFY also in E_NOT_TERMINATED state
	Param p( "reason", old == E_NOT_ACTIVE ? "noresource" : "deactivated" );
	RFC3265::SubscriptionStateHeader state( "terminated", p );
	RFC3265::EventHeader event( eventvalue );		
	state.setNext( &event );
	lastMsgSize = dialog.sendFinalRequest( M_NOTIFY, Dialog::E_TRANSACTION_STATEFUL, &state, 
		string::INVALID );
	if (old == E_NOT_ACTIVE) {
		SIPStackImpl::instance->cancelTimer( timer );
	}

	// wait for response (or timeout)
	// dialog.removeUsage();
}

void 
NotificationImpl::internalTerminate()
{
	// Called from dialog::end()
	notapp.onEnded( *this, NotifierHandler::E_NOT_INTERNAL );	// app should call terminate
}

void
NotificationImpl::onSubscribe( SIPRequest &sub, SIPTxPoint &p )
{
	// Refresh or unsubscribe
	RFC3261::ExpiresHeader *eh = (RFC3261::ExpiresHeader*) sub.getFirstHeader( H_EXPIRES );
	if (eh && eh->getValue()==0) {
		notapp.onUnsubscribe( *this, sub, p );
	} else {
		notapp.onRefresh( *this, sub, p );
	}

	// Dont kill dialog yet upon return, 
	// wait for app to send final NOTIFY
}

// virtual 
void 
NotificationImpl::acceptRefresh( ServerTransaction &sub, unsigned expires )
	throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException)
{
	assert( expires>0 );

	this->expiresAt = getMilliSeconds() / 1000 + expires;

	RFC3261::ExpiresHeader hExpires( expires );	// MUST add Expires to 2xx
	dialog.sendResponse( SIP::OK, sub.getRequest(), &sub, &hExpires, string("") );
}

void
NotificationImpl::acceptUnsubscribe( ServerTransaction &st )
	throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException)
{
	RFC3261::ExpiresHeader expires(0);	// MUST add Expires to 2xx
	dialog.sendResponse( SIP::OK, st.getRequest(), &st, &expires, string("") );
	this->notify( NULL, string(""), 0, "deactivated" );
}

bool
NotificationImpl::onResponse( const SIPResponse &res )	// NOTIFY response
{
	// TraceEx( "NotificationImpl::onResponse state=%d", state );

	//
	// Can happen when other side restarted
	//
	ResponseCode r = res.getStatusCode();
	/// @todo Most error responses should end this notification
	if (r == CALL_OR_TRANSACTION_DOES_NOT_EXIST	|| r == REQUEST_TIMEOUT ) {
		E_NOTSTATE curState = state;
		E_NOTSTATE oldState = this->changeStateAtomic( curState, E_NOT_TERMINATED );
		if (oldState == curState) {
			SIPStackImpl::instance->cancelTimer( timer );
			notapp.onEnded( *this, NotifierHandler::E_NOT_ERROR_RESPONSE );	// could return false -> retry
		}
	} 

	// now cleanup dialog if needed
	return ( state == E_NOT_TERMINATED );
}

void 
NotificationImpl::onCTError( const ClientTransactionBase &notCt )
{
	// treat as 503
	E_NOTSTATE curState = state;
	E_NOTSTATE oldState = this->changeStateAtomic( curState, E_NOT_TERMINATED );
	if (oldState == curState) {
		SIPStackImpl::instance->cancelTimer( timer );
		try {
			notapp.onEnded( *this, NotifierHandler::E_NOT_TX_ERROR );
		} catch (...) {
			TraceEx( "exception in onExpired" );
		}
		// "onEnded" with cause would be better (cause = tx_error, timeout, ...)
	}
}

void
NotificationImpl::onTimer( void *_this )
{
	NotificationImpl *s = (NotificationImpl*) _this;
	TraceEx( "NotificationImpl(%p)::onTimer", s );
	s->notapp.onEnded( *s, NotifierHandler::E_NOT_TIMEOUT );

	// dont set state=E_NOT_TERMINATED until app sends NOTIFY
}

void
NotificationImpl::onIPAddressChange()
{
	if (state == E_NOT_ACTIVE) {
		// Timer is re-set in notify()
		SIPStackImpl::instance->cancelTimer( timer );
		notapp.onLocalIPChanged( *this );
	}
}

}}	// namespace

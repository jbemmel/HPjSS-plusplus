#include "StdAfx.h"
#include "SubscriptionImpl.h"
#include "RFC3265_Headers.h"
#include "SIPRequest.h"
#include "../SIPStackImpl.h"

namespace SIP { namespace impl {

using namespace RFC3265;

// static 
SubscriptionImpl::E_SUBSTATE 
SubscriptionImpl::convert( const util::string& st )
{
	switch (st[0])
	{
	case 'a': case 'A':
		if (st.equalsIgnoreCase("active")) return E_SUB_ACTIVE;
		break;
	case 't': case 'T':
		if (st.equalsIgnoreCase("terminated")) return E_SUB_TERMINATED;
		break;
	case 'p': case 'P':
		if (st.equalsIgnoreCase("pending")) return E_SUB_PENDING;
		break;
	}		
	return E_SUB_UNKNOWN;
}

SubscriptionImpl::SubscriptionImpl( DialogImpl& d, SubscriberHandler &h, RFC3265::EventHeader &eh ) 
: Subscription(), dialog(d), subapp(h)
, eventvalue(eventmem,eh.serialize( eventmem, sizeof(eventmem) ) )
, timer( onTimer, this ), state(E_SUB_UNKNOWN), refcount(1)
{
}

// Used for forked NOTIFYs
SubscriptionImpl::SubscriptionImpl( DialogImpl& d, SubscriptionImpl &forked )
: Subscription(), dialog(d), subapp( forked.subapp ),
  eventvalue(forked.eventvalue),
  timer( onTimer, this ), state( forked.state ), refcount(1)
{
	this->eventvalue.getAsCStr( eventmem, sizeof(eventmem) );
	this->eventvalue.setStr( eventmem );	
}

SubscriptionImpl::~SubscriptionImpl()
{
	TraceEx( "~SubscriptionImpl(%p)", this );

	this->end( true );
	assert( timer.isStopped() );
	assert( refcount == 0 );
	// assert( appdata == 0 );			// Application should not need to reference this
}

Subscription& 
SubscriptionImpl::subscribe( ClientTransaction &sub )
{
	if ( this->changeStateAtomic( E_SUB_UNKNOWN, E_SUB_PENDING ) == E_SUB_UNKNOWN ) {
		// XX assume it is the initial request...
		this->lastMsgSize = this->dialog.sendInitialRequest( sub );
	}
	return *this;
}

// virtual 
void 
SubscriptionImpl::confirmNotify( ServerTransaction &notify ) 
	throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException)
{
	dialog.sendResponse( OK, notify.getRequest(), &notify, NULL, string(""), false );
}

// virtual 
string 
SubscriptionImpl::getState() const throw()
{
	switch (state)
	{
	case E_SUB_PENDING:
		return "pending";
	
	case E_SUB_ACTIVE:
	case E_SUB_TERMINATING:		// officially, still active
		return "active";

	case E_SUB_TERMINATED:
		return "terminated";

	case E_SUB_UNKNOWN:
	default:
		return "unknown";
	}
}


// virtual 
void 
SubscriptionImpl::refresh( Header *additionalHeaders , const util::string & body )
	throw (IOException,NeedMoreBufferException,InsufficientMemoryException)
{
	RFC3265::EventHeader eventHeader( eventvalue );
	eventHeader.setNext( additionalHeaders );
	try {
		// This may currently result in this being deleted! e.g. when TCP connection fails
		// Therefore, refcount
		this->addRef();
		lastMsgSize = dialog.sendRequest( M_SUBSCRIBE, true, &eventHeader, body, 0 );
	} catch (...) {
		TraceEx( "Refresh failed, assuming terminated" );
		this->state = E_SUB_TERMINATED;
		
		try {
			subapp.onTerminated( *this );
		} catch (...) {

		}
		this->decRef();

		// TODO: dialog.remove(this) ??
		throw;
	}
	this->decRef();
}

void 
SubscriptionImpl::end( bool internal ) 
	throw (IOException,NeedMoreBufferException,InsufficientMemoryException)
{
	TraceEx( "Subscription::end state=%d internal=%d", state, internal );
	switch (state)
	{
	case E_SUB_PENDING:
		if (this->changeStateAtomic( E_SUB_PENDING, E_SUB_TERMINATING ) != E_SUB_PENDING) return;
		break;

	case E_SUB_ACTIVE:
		if (this->changeStateAtomic( E_SUB_ACTIVE, E_SUB_TERMINATING ) != E_SUB_ACTIVE) return;
		break;
	
	default:
		return;
	}

	SIPStackImpl::instance->cancelTimer( timer );
	RFC3265::EventHeader eventHeader( eventvalue );
	RFC3261::ExpiresHeader expires(	0 );
	eventHeader.setNext( &expires );
	lastMsgSize = dialog.sendFinalRequest( M_SUBSCRIBE, Dialog::E_TRANSACTION_STATEFUL, 
		&eventHeader, string("") );
	
	if (internal) subapp.onTerminated( *this );
}

// virtual 
void 
SubscriptionImpl::end() 
	throw (IOException,NeedMoreBufferException,InsufficientMemoryException)
{
	this->end( false );
}

bool
SubscriptionImpl::onNotify( SIPRequest &notify, SIP::SIPTxPoint &p )
{
	// EventHeader *eh = (EventHeader *) notify.getFirstHeader( H_EVENT );
	// if (!eh) throw BadRequest( "Missing Event header in NOTIFY" );

	SubscriptionStateHeader *ss = (SubscriptionStateHeader*) notify.getFirstHeader( H_SUBSCRIPTION_STATE );
	if (!ss) throw BadRequest( BAD_REQUEST, "Missing Subscription-State header in NOTIFY" );

	E_SUBSTATE curState = state;
	if (curState!=E_SUB_TERMINATED) {
		E_SUBSTATE newState = convert( ss->getValue() );

		// XX Note: app cannot challenge NOTIFY like this, perhaps option?
		E_SUBSTATE oldState = this->changeStateAtomic( curState, newState );		
		if (oldState==curState) switch ( newState )
		{
		case E_SUB_TERMINATED:

			// Just in case their clock is faster
			SIPStackImpl::instance->cancelTimer( timer );

			// TODO: interpret reason, retry-after, etc
			// still need to call app, to generate response
			break;

		case E_SUB_PENDING:
		case E_SUB_ACTIVE:
		{
			// set timer based on SUBSCRIBE OK, not NOTIFY
			/// @todo forked SUBSCRIBEs...

			// "Should" include an expires parameter (>0 I presume)
			int expires = ss->getExpires();
			if (expires>0) {

				// use SIPStack long timer; (re)set at t-64*T1
				SIPStackImpl::instance->cancelTimer( timer );
				expires *= 1000;
				if (expires > (int) (64 * p.getT1())) 
					expires -= 64 * p.getT1();
				else
					expires -= 500;
				if (expires>0) {
					SIPStackImpl::instance->setTimer( timer, expires );
				}
			}
			break;
		}

		default:
			TraceEx( "Unknown substate: %d", this->state );
		}

		// New feature: transparently decode gzip
		// For testing: assume zip content
		//if ( RFC3261::ContentEncodingHeader *ceh = (RFC3261::ContentEncodingHeader*) 
		//	notify.getFirstHeader( H_CONTENT_ENCODING )) {
		//	if (ceh->getValue().equals( "gzip" )) {	
/*				
		util::ZipHeader header;
		util::E_RESULT r = header.parse( notify.getBody() );
		if ( r == util::E_OK ) {
			// allocate memory for result
			size_t s = header.getUnzippedSize();
			void* resultmem = ::alloca( s );

			ZipContext zip( header.getData() );
			string result( (const char*) resultmem, s );
			if (zip.inflate( result ) == util::E_OK) {
				RFC3261::ContentLengthHeader *cl = notify.getContentLengthHeader();
				notify.removeHeader( *cl );
				// notify.removeHeader( *ceh );
				cl->setValue( result.getLength() );
				notify.setBody( *cl, result );
			} else {
				TraceEx( "Unzip failed" );	// todo: code
			}
		} else {
			TraceEx( "Unable to parse ZIP header: %x", r );
		}
*/
/*
			} else {
				TraceEx( "Unsupported encoding: %.*s", ceh->getValue().getLength(), ceh->getValue().getChars() );
			}
		} else {
			TraceEx( "No content-encoding" );
		}
*/


		// Pass to application
		subapp.onNotify( *this, p.getNewServerTransaction(notify,&dialog), p );

		//
		// TODO: Due to forking, the first NOTIFY with State=TERMINATED
		// need not terminate the subscription?
		//
		if (state==E_SUB_TERMINATED && oldState!=E_SUB_TERMINATED) {
			subapp.onTerminated( *this );
			return true;
		}
		return false;
	} else {
		TraceEx( "onNotify: already TERMINATED" );
		return true;
	}
}

bool
SubscriptionImpl::onResponse( const SIPResponse &res )	// SUBSCRIBE response
{
	//
	// Can happen when other side restarted
	//
	ResponseCode r = res.getStatusCode();

	/// @todo all non-2xx responses
	if (r == CALL_OR_TRANSACTION_DOES_NOT_EXIST	|| r == REQUEST_TIMEOUT ) {
term:		
		SIPStackImpl::instance->cancelTimer( timer );
		E_SUBSTATE curState = state;
		E_SUBSTATE oldState = this->changeStateAtomic( curState, E_SUB_TERMINATED );
		if (oldState == curState) {
			subapp.onTerminated( *this );	// could return false -> retry
			return true;
		}
	}

	// process REFER responses
	if ( res.getCSeqHeader().getMethodToken() == M_REFER ) {
		Header *refSub = res.getFirstHeader( H_REFER_SUB );
		if ( refSub && !((RFC4488::ReferSubHeader*) refSub)->getCreateSubscription() ) {
			TraceEx( "RFC4488 Refer-Sub no implicit subscription -> terminate Dialog" );
			this->changeStateAtomic( state, E_SUB_TERMINATED );
			return true;	// ended
		}

		// set timer to some future moment, say 10 minutes
		SIPStackImpl::instance->cancelTimer( timer );
		SIPStackImpl::instance->setTimer( timer, 10*60 );
		return false;
	}

	// Set refresh timer based on this, the NOTIFY may take a long time 
	// to arrive when failover occurs
	RFC3261::ExpiresHeader *exp = (RFC3261::ExpiresHeader*) 
		res.getFirstHeader( H_EXPIRES );
	if ( exp ) {
		SIPStackImpl::instance->cancelTimer( timer );
		int e = exp->getValue();
		if ( e > 0 ) {
			// use SIPStack long timer; (re)set at 95% of expiration 
			// (need minimum?)
			// No: use expiry - 64*T1 instead, ignore too small values
			e = e * 1000 - 64 * 500;
			if (e>0) {
				SIPStackImpl::instance->setTimer( timer, e );
			}
			return false;
		} else {
			// wait for NOTIFY before declaring this terminated
			return false;
		}		
	} else {
		// can be 5xx
		TraceEx( "No Expires in SUBSCRIBE response or non-2xx" );
		goto term;	
	}	
}

/**
 * Called when transmission of a SUBSCRIBE fails
 */
void 
SubscriptionImpl::onCTError( const ClientTransactionBase &notCt ) throw()
{
	SIPStackImpl::instance->cancelTimer( timer );

	// treat as 503 response
	E_SUBSTATE curState = state;
	E_SUBSTATE oldState = this->changeStateAtomic( curState, E_SUB_TERMINATED );
	if (oldState == curState) {
		try {
			subapp.onTerminated( *this );	// could return false -> retry
		} catch (...) {
			TraceEx( "Exception in onTerminated" );
		}
	}
}


void
SubscriptionImpl::onTimer( void * _this )
{
	SubscriptionImpl *s = (SubscriptionImpl*) _this;
	TraceEx( "Subscription::onTimer" );
	s->subapp.onPreExpire( *s );
}

void 
SubscriptionImpl::onIPAddressChange()
{
	// Treat this the same as preExpiry, such that application can
	// add a body if it needs to
	if (state == E_SUB_ACTIVE) {
		SIPStackImpl::instance->cancelTimer( timer );
		subapp.onPreExpire( *this );
	} else {
		TraceEx( "onIPAddressChange: IP change but not active(%d)", state );
	}
}

}}	// namespace

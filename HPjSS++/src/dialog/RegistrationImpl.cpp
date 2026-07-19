#include "StdAfx.h"
#include "RegistrationImpl.h"
#include "DialogLayerImpl.h"
#include "SIPRequest.h"
#include "../SIPStackImpl.h"
#include "../transaction/ClientTransactionBase.h"
#include "../parser/SIPParser.h"
#include "../transport/Hop.h"
#include "../transport/IOPoint.h"

namespace SIP { namespace impl {

static const util::string SUPPORTED = "path,sr,gruu,outbound";

/*
 * Registration support
 *
 * State diagram is roughly as follows:            / { OK / notify app}    -> [Registered]
 * [start] -> sendRegistrationRequest() - [pending]
 *                                          |   ^  \ { error / notify app} -> [Failed]
 *                                          v   |
 *                                        [401/407]
 *
 * State values are mapped on Dialog state values: pending==E_EARLY, Registered==E_CONFIRMED, 
 *	Failed==E_NULL
 */

RegistrationImpl::RegistrationImpl( )
: timer( onTimer, this ), keepaliveTimer( onKeepAliveTimer, this ),
  keepaliveTX(0), supportsSTUN(0), pending(0), clientExpires(3600),
  routeLength(-1), obTransport(Transport::UNKNOWN)
{

}

RegistrationImpl::~RegistrationImpl()
{
	// assert( remainingCTs == 0 );

	this->reuse();

	// Should have been done already in dialog.endAll
	// this->end( 5000 );
	assert( timer.isStopped() );
}

unsigned
RegistrationImpl::sendRegistrationRequest(
	const URI& regis,
	const URI& fromAoR,
	const URI& toAoR,
	RFC3261::ContactHeader &contact,
	Header *additional,
	DialogLayerImpl &h,
	SIPTxPoint &tx ) throw (ProtocolException, InsufficientMemoryException,
					IOException, NeedMoreBufferException, ParseException)
{
	LOG( E_LEVEL_TRACE, E_REGISTRATION | E_LOG_DEBUG, "this(%p) state=%d", 
		this, state );

	if (this->isPending()) {
		throw ProtocolException( INVALID, "Registration pending" );
	}
	
	lastCredentialsHash = 0;	// reset

	// Optimization: if already registered (with same registrar)
	// send a refresh if contact is different
	/*if (state == E_CONFIRMED) {
		// To the same registrar? (possibly different transport)
		if (regis.getHost().equals(registrar.getHost()) 
			&& regis.getPort()==registrar.getPort()) {

			// Update registrar to support change of transport
			unsigned len = regis.serialize( regUriBuf, sizeof(regUriBuf) );
			regUriBuf[len] = 0;		// just in case, XXX overflow?
			this->registrar = URI( string( regUriBuf, len ) );

			// Copy current contact
			char oldcontactbuf[ sizeof(localcontactbuf) ];
			::memcpy( oldcontactbuf, localcontactbuf, localContactSize );
			oldcontactbuf[localContactSize] = 0;	// add terminating 0
			RFC3261::ContactHeader oldContact( string(oldcontactbuf,localContactSize) );
			if (!oldContact.getURI().equals( contact.getURI() )) {
				// Update to new contact, expire old
				localContactSize = contact.serialize( localcontactbuf, sizeof(localcontactbuf) );
				Param expired("expires","0");
				oldContact.addParameter( expired );
				return this->sendRefresh( &oldContact );
			} else {
				// could avoid re-register, but application may have reasons
				// to force it. 
			}
		}
	}*/

	// TODO: enforce
	// UAs MUST NOT send a new registration (that is, containing new Contact
    // header field values, as opposed to a retransmission) until they have
    // received a final response from the registrar for the previous one or
    // the previous REGISTER request has timed out.

	unsigned len = regis.serialize( regUriBuf, sizeof(regUriBuf) );
	this->registrar = URI( string( regUriBuf, len ) );

	// Use domain from user id
	URI reqURI( regis.getSchemeType(), string::INVALID, toAoR.getHost() );
	RFC3261::FromHeader from( string::INVALID, fromAoR );
	RFC3261::ToHeader to( string::INVALID, toAoR );

	// SHOULD use same Call-ID towards same registrar -> use hash of its name?
	// But each client should use a unique call-id -> need more
	//
	// Generate random -> registrar interprets as new boot cycle
	//
	unsigned callID[8];	// temp, copied into dialog headers
	G_SIPRequest reg( M_REGISTER, reqURI, from, to,
		h.generateCallID( callID, tx.getIPAddress() ) );

	/// @todo: multiple outbound registrations should use same Call-ID?

	SIP::LooseRouteHeader route( registrar );
	reg.prependHeader( route );

	// see http://tools.ietf.org/wg/sip/draft-rosenberg-sip-route-construct-02.txt
	SupportedHeader supported( SUPPORTED );
	reg.appendHeader( supported );

	// reg.appendHeader( contact, false );	added in DialogImpl, needed for Refresh too
	if (additional) {
		reg.appendHeader( *additional, false );

		for ( Header *h = additional; h; h=h->getNext() ) {
			if (h->getType() == H_EXPIRES) {
				this->clientExpires = ((RFC3261::ExpiresHeader*)h)->getValue();
				break;
			}
		}
	}

	// initialize local contact : done in initUAC
	// ::ZeroMemory( localcontactbuf, sizeof(localcontactbuf) );	// just in case
	// localContactSize = contact.serialize( localcontactbuf, sizeof(localcontactbuf) );

	// initialize remote Contact (using copied URI!), for unregister
	len = reqURI.serialize( contacturibuf, sizeof(contacturibuf) );
	remoteContact = URI( string( contacturibuf, len ) );

	ClientTransactionBase &ct = 
		(ClientTransactionBase &) tx.getNewClientTransaction( reg, 0 );

	// reset state for initUAC -> set to E_NULL
	state = E_POOLED;
	DialogImpl::initUAC( ct, h, contact );	// TODO: use '*this' instead of 'h' here?

	// Add the contact to be registered, lives longer..
	reg.appendHeader( contact, false );

	// onSendingResponse no longer called from ct.doSendRequest
	this->addRef();

	// Using registration CT for timestamping may not be 
	// the best (server takes time to respond)
	// but it's better than nothing. Error responses may be 
	// slightly better...
	state = E_TRYING;
	this->pending = &ct;
	try {
		return ct.sendRequest( NULL, true );	// exception -> onCTError is called
	} catch (...) {
		this->release();
		state = E_CONN_LOST;
		throw;
	}
}

unsigned
RegistrationImpl::sendRefresh( Header* additional, unsigned flags ) 
	throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException)
{
	TraceEx( "RegistrationImpl::sendRefresh state=%d", state );
	assert( state != E_POOLED );

	// TODO: Cache and add credentials

	SupportedHeader supported( SUPPORTED );
	supported.setNext( additional );
	RFC3261::ExpiresHeader expires( clientExpires );
	expires.setNext( clientExpires ? &supported : additional );	// for dereg, dont include supported
	try {
		// could add expire suggestion, can be part of 'additional'
		return DialogImpl::sendRequest( M_REGISTER, flags,
			&expires, util::string::INVALID, 0, &this->pending );
	} catch ( SIPException &ioe ) {
		TraceEx( "Registration refresh failed: %s", ioe.what() );
		switch (state) {
		
			case E_EARLY_CALLER:	// i.e. after onLocalAddressChange, failed again
				changeStateAtomic( E_EARLY_CALLER, E_CONN_LOST );
				break;

			case E_CONFIRMED:
				if (changeStateAtomic( E_CONFIRMED, E_CONN_LOST ) == E_CONFIRMED ) {
					handler->onRegistrationStatusChange( *this, false );
				}
				break;
		}
		throw;	// pass it on to the client!
	}
	return 0;
}

void
RegistrationImpl::onLocalAddressChange( 
	const SIPTxPointImpl &t, const char* oldIP, const char* newIP )
{
	TraceEx( "\nRegistrationImpl::onLocalAddressChange" );

	// Copy current contact
	char oldcontactbuf[ sizeof(localcontactbuf) ];
	::memcpy( oldcontactbuf, localcontactbuf, localContactSize );	
	oldcontactbuf[localContactSize] = 0;	// add terminating 0

	// buf starts with CRLF, OK
	RFC3261::ContactHeader oldContact( string(oldcontactbuf,localContactSize) );

	// Only when oldIP == Contact, in case of multiple interfaces
	if ( oldContact.getURI().getHost().equals( oldIP ) ) {
		SIPStackImpl::instance->cancelTimer( timer );	// if needed
		DialogImpl::onLocalAddressChange(t,newIP);		// updates local contact

		// Unregister the old contact	
		Param expires("expires","0");
		oldContact.addParameter( expires );
		changeStateAtomic( E_CONN_LOST, E_EARLY_CALLER );	// to allow sendRequest again (E_EARLY?)
			
		try {
			sendRefresh( &oldContact, E_TRANSACTION_STATEFUL | E_MEASURE_RTT );	
		} catch (IOException &ioe) {
			TraceEx( "re-register failed: %s", ioe.what() );
		}
	} else {
		TraceEx( "Skipping (oldIP!=this contact)" );
	}
}

// virtual 
void 
RegistrationImpl::onCTError( ClientTransactionBase &cb ) throw()
{
	// cb == REGISTER

	// can be that remainingCTs was never incremented, check for that!
	if ( refcount>0 ) {
		this->release();
	}
	state = E_POOLED;

	// Signal failure of unregistration
	if (m_deregEvent.isInitialized()) {
		m_deregEvent.signal();
	}
}

// virtual
void
RegistrationImpl::refresh() 
	throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException)
{
	SIPStackImpl::instance->cancelTimer( timer );	// if needed
	sendRefresh( 0, E_TRANSACTION_STATEFUL | E_MEASURE_RTT );
}

// virtual
bool
RegistrationImpl::end( unsigned maxWaitMs, const util::string &reason )
	throw (IOException,NeedMoreBufferException,InsufficientMemoryException)
{
	TraceEx( "end() this(%p) maxWait=%d state=%d", this, maxWaitMs, state );
	SIPStackImpl::instance->cancelTimer( timer );
	SIPStackImpl::instance->cancelTimer( keepaliveTimer );
	if (state==E_CONFIRMED) {

		// create Event for synchronization now
		m_deregEvent.init();

		clientExpires = 0;

		/* Also add ';expires=0' to our Contact, some servers need this		
		Param expires("expires","0");
		RFC3261::ContactHeader curContact( string(localcontactbuf,localContactSize) );
		curContact.addParameter( expires );
		localContactSize = curContact.serialize( localcontactbuf, sizeof(localcontactbuf) );
		*/

		sendRefresh( 0, E_TRANSACTION_STATEFUL );
		// state = E_COMPLETED;

		// Wait X milliseconds at most
		m_deregEvent.wait( maxWaitMs );
		m_deregEvent.close();
	} else if ( ClientTransaction *p = pending) {
		if (this->isPending()) {
			p->cancel();
			pending = 0;
		}
	}

	// Not yet: onResponseProcessed will decrement it
	// assert( remainingCTs == 0 );

	return state==E_POOLED;	// success ?
}

// virtual 
void 
RegistrationImpl::deregisterAllContacts()
	throw (IOException,NeedMoreBufferException,InsufficientMemoryException)
{
	RFC3261::ContactHeader all;
	this->localContactSize = all.serialize( this->localcontactbuf, sizeof(localcontactbuf) );
	this->end(0);
}

// virtual 
bool
RegistrationImpl::getServiceRoute( SIP::LooseRouteHeader &lr ) const throw()
{
	if (routeLength > 0) {
		lr.getURI(true).invalidate();	// invalidate it!
		SIPParser::setSerializedValue( lr, util::string(serviceRoute,routeLength) );
		return true;
	} else if (registrar.isValid()) {
		lr.setURI( registrar );
		return true;
	} else {
		return false;
	}
}



// virtual
void
RegistrationImpl::onRequest( SIPRequest &r, SIPTxPoint &p, SIPDialogUser &app )
{
	// Requests within a registration are always invalid? 
	// Could use this dialog for SUBSCRIBE to reg-event, but likely to cause problems
	LOG( E_LEVEL_WARNING, E_REGISTRATION, "Registration dialog got a request??" );
	if ( r.getType() != SIPMessage::ACK ) {
		this->sendResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, r, 0, 0, string("") );
	}
	
	// not to application
}

// virtual
void
RegistrationImpl::onResponse( SIPResponse &r, SIPTxPoint &tx, ClientTransactionBase *ct )
{
	bool nowRegistered = false;
	bool doTerminate = false;

	TOKEN m = r.getCSeqHeader().getMethodToken();
	if (m == M_OPTIONS) return;	// keep-alive
	try {
		assert( m == M_REGISTER );
		using namespace RFC3261;

		// 'false' when called from SIPTxPointImpl line 1067
		// assert( ctDone );	// REGISTER should normally not receive provisional responses
		TraceEx( "RegistrationImpl::onResponse %d state=%d", 
			r.getStatusCode(), state );

		// don't do this: not a real dialog anyway
		// DialogImpl::onResponse(r);

		if ( IS_FINAL(r.getStatusCode()) ) pending = 0;

		// process response (e.g. challenge, expiration timer)
		switch (r.getStatusCode())
		{
		case SIP::OK:
		{
			RFC3261::ContactHeader mine( string(localcontactbuf,localContactSize) );

			// Contact headers in the response are those currently registered
			// Could be from this UA, or others
			ContactHeader *contact = (ContactHeader *) r.getFirstHeader( H_CONTACT );
			URI myURI = mine.getURI();
			while ( contact && !contact->getURI().equals( myURI )) {
				contact = (ContactHeader *) contact->getNextSame( true );
			}
			if (contact) {
				switch (state)
				{
				case E_NULL:
					if (changeStateAtomic(E_NULL,E_CONFIRMED) != E_NULL) return;
					break;

				case E_TRYING:	// ie not authentication required
					if (changeStateAtomic(E_TRYING,E_CONFIRMED) != E_TRYING) return;
					break;

				case E_EARLY_CALLER:
					if (changeStateAtomic(E_EARLY_CALLER,E_CONFIRMED) != E_EARLY_CALLER) return;
					break;

				case E_CHALLENGED:	// only for initial REGISTER, not refresh or dereg
					if (changeStateAtomic(E_CHALLENGED,E_CONFIRMED) != E_CHALLENGED) return;

					// clear credential hash, they're apparently OK so retry them
					lastCredentialsHash = 0;

					// Could only save outbound address after authentication
					/// @todo Should verify Authentication-Info				
					break;

				case E_TERMINATING:
					LOG( E_LEVEL_ERROR, E_REGISTRATION, 
						"RFC3261 violation, Registrar returned my contact while deregistering" );
					this->terminate();
					return;
				}

				// RFC3261: each contact MUST feature an 'expires' parameter
				unsigned expires = contact->getIntParameter( "expires" );
				if (expires == 0xFFFFFFFF) {
					// malformed (or absent): should be treated as 3600
					TraceEx( "Warning: RFC3261 violation, contact has no 'expires'. Assuming 3600" );
					expires = 3600;
				}	

				// Do finish initializing the dialog headers, but strip the to-tag!
				r.getToHeader().removeParameter("tag");

				// save any Service-Route entries
				this->routeLength = headers.initUACRegistered( r, registrar );

				if (expires>0) {
					// use SIPStack long timer; set at 95% of expiration
					TraceEx( "Registration OK, expiry in %d seconds", expires );

					// Determine Service-Route
					char *p = this->serviceRoute, *buflimit = &serviceRoute[sizeof(serviceRoute)];					

					bool hasRouteHeaders = false;
					for (Header *h = r.getFirstHeader(H_SERVICE_ROUTE); h; h = h->getNextSame()) {
						using RFC3608::ServiceRouteHeader;
						ServiceRouteHeader *rr = (ServiceRouteHeader*) h;
						if (!hasRouteHeaders) {							
							if (!rr->getURI().hasLR()) {
								TraceEx( "Warning: Service-Route has no 'lr'" );
								// buflimit -= this->saveStrictRouterURI( rr->getURI() );
								continue;	// then dont write it!
							}
							::memcpy( p, "\r\nRoute: <", 10 );	// only done 1st iteration, so fits in p(==buf[256])
							p += 10;
							hasRouteHeaders = true;
						} else if ( (buflimit - p) > 2 )  {	// ensure enough space
							*p++ = ',';
							*p++ = '<';
						}
						p += rr->getURI().serialize( p, buflimit - p );
						*p++ = '>';
					}
					this->routeLength = (int) (p - serviceRoute);

					// Resolve outbound proxy (likely same as where OK comes from, but...)
					SIP::LooseRouteHeader lr( registrar );
					if (this->getServiceRoute( lr )) {
						Hop obProxy( lr.getURI() );
						obProxy.toSockAddress( outboundProxy );
						this->obTransport = obProxy.getTransport();

						// check if there is NAT
						ViaHeader &via = r.getFirstViaHeader();
						const util::string &viaRx = via.getReceived();
						const util::string &viaH = via.getHost();
						this->m_bNATDetected = !(viaRx.equalsIgnoreCase( viaH, true )
							/*|| viaRx.equals("127.0.0.1")*/); 
						if (this->m_bNATDetected) {
							TraceEx( "NAT detected(%.*s!=%.*s), checking for outbound support...",
									viaRx.getLength(), viaRx.getChars(),
									viaH.getLength(), viaH.getChars() );
							
							// check STUN support in URI parameter 'keepalive'
							supportsSTUN = determineOutboundSupport( r );
							TraceEx( "STUN support: %u", supportsSTUN );
							if (!SIPTxPointImpl::getRXContext(r)->iopoint->enableKeepalive( supportsSTUN )) {
								// for UDP, take an active role
								this->keepaliveTX = &tx;
								this->startKeepAliveTimer(true);
							}
						}
					}

					// timer could have been set, cancel just in case
					SIPStackImpl::instance->cancelTimer( timer );
					SIPStackImpl::instance->setTimer( timer, 950*expires );
					nowRegistered = true;	// postpone callback
				} else {
					// terminated
					LOG( E_LEVEL_ERROR, E_REGISTRATION, "expires=0 in REGISTER response" );
					doTerminate = 1; // this->terminate();
				}
			} else {
				TraceEx( "No matching Contact, assuming registration ended" );
				state = E_NULL;	// not atomic, OK?
				// assume terminated
				doTerminate = 1; // this->terminate();

				// Could be due to REGISTER (Expires=0), but Expires header is no MUST
				// -> Expires header should be ignored
				/*ExpiresHeader *ex = (ExpiresHeader*) r.getFirstHeader( H_EXPIRES );
				if (ex==0 || ex->getValue() != 0) {
					TraceEx( "REGISTER response without our contact?" );
					assert(0);
				}*/
			}

			// Note: UAC MAY use Date header to set internal clock...
			break;
		}

		case USE_PROXY:	// 305
		{
			r.closeConnection();

			// set registrar to Contact, harmless if app decides not to proceed
			RFC3261::ContactHeader *proxy = 
				(RFC3261::ContactHeader*) r.getFirstHeader( H_CONTACT );
			if (proxy) {
				// need to copy! source data becomes invalid...
				int len = proxy->getURI().serialize( regUriBuf, sizeof(regUriBuf) );
				registrar = URI( string(regUriBuf,len) );
			}
			// no break
		}

		case UNAUTHORIZED:
		case PROXY_AUTHENTICATION_REQUIRED:
		{
			// Do finish initializing the dialog headers? No, not the to-tag!
			// headers.initUAC( r );

			// from E_TRYING or E_CONFIRMED, ~not~ E_TERMINATING
			E_STATE cur = state;
			if ( cur == E_TRYING || cur == E_CONFIRMED ) {
				changeStateAtomic( cur, E_CHALLENGED );
			}
			break;	// to app
		}

		default:
			if ( IS_FINAL_ERROR( r.getStatusCode() ) ) {
				TraceEx( "Registration failed" );
				doTerminate = 1; // this->terminate();
			}
		}

		// to app (could call special registration response handling)
		// XX 'this' is not really a Dialog..
		handler->app.processResponse( r, tx, ct, this );
		if ( IS_FINAL( r.getStatusCode() ) ) this->onResponseProcessed();

		// Call this *after* forwarding the response to the app, it may trigger processing
		if (nowRegistered) handler->onRegistrationStatusChange( *this, true );

		if (doTerminate) this->terminate();

	} catch (...) {	// can be ParseException or e.g. auth failure
		TraceEx( "SIP exception during REGISTER response, aborting..." );
		r.closeConnection();
		this->terminate();
		if ( IS_FINAL( r.getStatusCode() ) ) this->onResponseProcessed();
		throw;
	}
}

bool
RegistrationImpl::determineOutboundSupport( SIPResponse &r )
{
	// Either 'ob' in last path header URI, or 'Require: outbound' if no Path headers
	Header *h = r.getLastHeader(H_PATH); 
	if (h) {
		using RFC3327::PathHeader;
		PathHeader *path = (PathHeader*) h;
		return path->getURI().hasParameter("ob");
	} else {
		return r.isRequired( "outbound" );
	}
}

void 
RegistrationImpl::terminate()
{
	if ( this->changeStateAtomic( state, E_TERMINATED ) != E_TERMINATED) {
		handler->onRegistrationStatusChange( *this, false );
		this->reuse();
	}
}

void
RegistrationImpl::onTimer( void *_this )
{
	RegistrationImpl *s = (RegistrationImpl*) _this;
	TraceEx( "RegistrationImpl::onTimer" );

	// XX need to bother app here?
	s->sendRefresh( 0, E_TRANSACTION_STATEFUL | E_MEASURE_RTT );
}

void
RegistrationImpl::onKeepAliveTimer( void * _this )
{
	RegistrationImpl *s = (RegistrationImpl*) _this;
	TraceEx( "RegistrationImpl::onKeepAliveTimer" );

	s->sendKeepAlive();
}

void 
RegistrationImpl::startKeepAliveTimer( bool cancel )
{
	if (cancel) SIPStackImpl::instance->cancelTimer( keepaliveTimer );	// in case it's running

	// Random between 24..29 seconds
	unsigned interval = 24000 + (SIPStackImpl::nextRandom()%5000);
	SIPStackImpl::instance->setTimer( keepaliveTimer, interval );
}

void
RegistrationImpl::sendKeepAlive()
{
	// Abort when no longer registered
	if ( this->state == E_POOLED ) return;

	// @todo properly, create a STUN transaction & retransmit
	if ( this->keepaliveTX ) {
		char buf[64];
		URI uri = outboundProxy.toSIPURI(buf,obTransport==Transport::TLS_TCP);
		if ( supportsSTUN ) {
			this->keepaliveTX->sendSTUN( uri );
		} else {
			/** 
			 * @todo implement OPTIONS? need only to travel until first proxy
			 * Could also set Max-Forwards to 0
			 *
			G_SIPRequest options( M_OPTIONS, uri );
			this->keepaliveTX->sendRequest( options );
			*/
			// this->refresh();

			this->sendRequest( M_OPTIONS, E_TRANSACTION_STATEFUL, 0, string("") );

		}
		this->startKeepAliveTimer(false);
	}
}

// Called upon STUN response
void 
RegistrationImpl::onPublicAddressDiscovered( const char* ip, unsigned port )
{

}


bool 
RegistrationImpl::isBackupRoute( SocketAddress &addr ) const
{
	/// @todo IPV6
	if ( state == E_CONFIRMED && outboundProxy.isValid() ) {
		if ( !addr.equals( outboundProxy ) ) {
			addr = outboundProxy;
			return true;
		}
	}
	return false;
}

void 
RegistrationImpl::onResponseProcessed() throw()
{
	// DialogImpl::onResponseProcessed(ct);	

	// Signal, in case of succesful deregister
	// Also signal in case dereg failed
	if ( state!=E_CHALLENGED && m_deregEvent.isInitialized()) {
		m_deregEvent.signal();
	}

	this->release();
}

// virtual 
void 
RegistrationImpl::reuse( bool initDone )
{
	// Overridden to avoid that this gets pooled with other dialogs
	outboundProxy.invalidate();
	headers.clear();

	new (this) RegistrationImpl();
}

// virtual 
unsigned 
RegistrationImpl::sendACK( unsigned cseq, const string& contentType, const string& body ) 
	throw (IOException,NeedMoreBufferException,ProtocolException)
{
	throw ProtocolException( INVALID, "MUST NOT send ACK for REGISTER" );
}


}}	// namespace

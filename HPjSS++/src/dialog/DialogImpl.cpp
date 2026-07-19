#include "StdAfx.h"
#include "DialogImpl.h"
#include "DialogLayerImpl.h"
#include "SIPResponse.h"
#include "SubscriptionImpl.h"
#include "NotificationImpl.h"
#include "../transaction/ClientTransactionBase.h"
#include "../transaction/ServerTransactionBase.h"
#include "../transaction/INVITESTransaction.h"
#include "../parser/SIPParser.h"
#include "../transport/IOPoint.h"

#include "../util/md5.h"

#include "RFC3261_Headers.h"
#include "RFC3265_Headers.h"

namespace SIP { namespace impl {

using namespace RFC3261;

DialogImpl::RRHeaders::RRHeaders( RecordRouteHeader &f )
: RecordRouteHeader( f ), firstRR(f)
{
	// collect as one in 'serialized', but for Via first one can
	// be modified (and collecting here or writing one by one has
	// similar performance

	// force a call to writeAdditional below
	flags = (FLAGS) (flags | ADDED);
}

// virtual 
unsigned 
DialogImpl::RRHeaders::writeAdditional( char to[], int limit ) const
	throw (NeedMoreBufferException,ParseException)
{
	int n = 0;
	if (added) {	// check for added parameters
		n = RecordRouteHeader::writeAdditional( to, limit );
	}
	//
	// Serialize all Record-Route headers using ','
	//
	for ( Header *h = firstRR.getNextSame(1); h; h = h->getNextSame(1)) {
		to[n] = ',';
		int l = ((RRHeaders*)h)->writeValue( &to[n+1], limit - n - 1 );
		n += l + 1;
	}
	return n;
}

DialogImpl::DialogImpl() 
: state( E_POOLED ), refcount(0), handler(0) // , challengedTX(0)
, id(0), initialCSeq(0)
, inviteST(0), ioACK(0), localCSeq(0), remoteCSeq(0)
, localContactSize(0), subscription(0), notification(0)
, forked(0), original(this), authorization(0)	// dummy values
, lastCredentialsHash(0), peerAllowedMethods(0)
, rseq(0)
, m_sessionTimer(sessionTimer,this), m_uSEinterval(0), m_bWeAreRefresher(0), m_bWasForked(0)
, initialRequest( T_UNKNOWN )
{
	/// @todo rename 'remainingCTs' to refcount, also use for pending IST 
}

DialogImpl::~DialogImpl()
{
	// assert( remainingCTs == 0 );	

	if (refcount!=0) {
		TraceEx( "Dialog(%p) refcount: %d state=%d isOrig=%d", 
			this, refcount, state, this==original );
	}

	assert( this->tx == 0 );

	if (subscription) subscription->decRef();
	delete notification;
	// XX Dangerous to refer to 'forked->' here, may already be deleted
	if (original==this) {
		delete [] authorization;
	}
}

// virtual 
Subscription* 
DialogImpl::getSubscription() const throw() { return subscription; }

// virtual 
Notification* 
DialogImpl::getNotification() const throw() { return notification; }

void 
DialogImpl::initUAC( ClientTransactionBase &ct, DialogLayerImpl &h, 
					ContactHeader &ch )
{
	TraceEx( "DialogImpl::initUAC this=%p state=%d", this, state );
	assert( state == E_POOLED );

	this->handler = &h;
	
	SIPRequest &creator = *ct.getRequest();
	h.generateTag( *this );
	this->initialRequest = creator.getMethodToken();
	localContactSize = ch.serialize( localcontactbuf, sizeof(localcontactbuf) );
	
	remoteCSeq = 0;
	initialCSeq = localCSeq = creator.getCSeqHeader().getSequenceNumber();

	// Set call ID for matching, rest is copied upon response
	headers.initCallId( creator.getCallIDHeader().getValue() );

	ct.setDialog( *this );
	state = E_NULL;		// do this last

	// refcount == 0 here
}

void 
DialogImpl::initUAS( ServerTransactionBase &st, DialogLayerImpl &h, ContactHeader &ch )
{
	TraceEx( "DialogImpl::initUAS this=%p state=%d", this, state );
	assert( state == E_POOLED );

	this->handler = &h;
	
	SIPRequest &creator = st.getRequest();

	// Verify that remote sent a Contact header, if not abort
	// Copy contact, may throw ParseException
	if (!copyContact( creator, true )) {
		throw BadRequest( BAD_REQUEST, "No Contact header" );
	}

	h.generateTag(*this);
	this->initialRequest = creator.getMethodToken();
	
	//
	// needed: in case BYE is received before final response is sent
	//
	if (initialRequest == M_INVITE) {
		this->inviteST = (INVITESTransaction*) &st;
	}

	localContactSize = ch.serialize( localcontactbuf, sizeof(localcontactbuf) );

	initialCSeq = remoteCSeq = creator.getCSeqHeader().getSequenceNumber();
	localCSeq = 0;	// we start at 1, could be random too

	// Copy call ID for matching, and other headers to. 
	Param tag( "tag", string( (char*) tagbuf, sizeof(tagbuf) ) );
	headers.initUAS( creator, tag );

	// Do this after everything else, above might throw exception
	// If dialog is already set, it means this is an UAS-side forked dialog (B2BUA)
	DialogImpl *orig = st.setDialog( *this );
	if (orig) {
		this->original = orig;
		this->forked = orig->forked;
		orig->forked = this;
		orig->m_bWasForked = true;

		// Add a refcount too, this is decremented in reuse()
		orig->addRef();
	} else {
		this->addRef();		// add ref count for the (I)ST
	}

	state = E_NULL;
}

void
DialogImpl::initForked( SIPRequest &notify, DialogImpl &orig )
{
	assert( orig.subscription );
	
	this->initialRequest = orig.initialRequest;		// SUBSCRIBE or REFER
	this->initialCSeq = orig.initialCSeq;
	this->handler = orig.handler;
	this->id = orig.id;	
	this->localContactSize = orig.localContactSize;
	::memcpy( this->localcontactbuf, orig.localcontactbuf, localContactSize );
	::memcpy( tagbuf, orig.tagbuf, sizeof(tagbuf) );

	remoteCSeq = 0;
	localCSeq = orig.localCSeq;		// assuming nothing changed since first request

	// Avoid reuse of the original dialog, it is needed to match&pass requests
	// Call this before any exceptions can occur	
	orig.addRef();
	this->original = orig.original;

	Param tag( "tag", string( (char*) tagbuf, sizeof(tagbuf) ) );
	headers.initUAS( notify, tag );
	assert( headers.getRemoteTag().equals( notify.getFromHeader().getTag() ) );
	this->subscription = new SubscriptionImpl( *this, *orig.subscription );
	this->authorization = orig.authorization;	// only last one should free!
	
	// Also copy app data? No, is confusing
	// this->appData = orig.appData;

	orig.m_bWasForked = true;
	state = orig.state;
}

void
DialogImpl::initForked( const SIPResponse &ok_or_1xx, DialogImpl &orig )
{
	TraceEx( "DialogImpl::initForked(res) this=%p state=%d orig=%p", this, state, &orig );

	this->initialRequest = orig.initialRequest;		// INVITE
	this->initialCSeq = orig.initialCSeq;
	this->handler = orig.handler;
	this->id = orig.id;	
	this->localContactSize = orig.localContactSize;
	::memcpy( this->localcontactbuf, orig.localcontactbuf, localContactSize );
	::memcpy( tagbuf, orig.tagbuf, sizeof(tagbuf) );

	remoteCSeq = 0;
	localCSeq = this->initialCSeq;	// gets incremented

	headers.initCallId( ok_or_1xx.getCallIDHeader().getValue() );
	//
	// This gets called later 
	//
	// headers.initUAC( ok_or_1xx );

	this->refcount = 1;	// gets decremented upon 2xx or error
	this->authorization = orig.authorization;	// shared, original dialog deletes it

	// Also copy app data? No, is confusing
	// this->appData = orig.appData;	// test: B2BUA inconsitencies

	// Avoid reuse of the original dialog, it is needed to match&pass requests
	this->original = &orig;
	orig.addRef();	
	orig.m_bWasForked = true;

	state = E_TRYING;
}

// virtual, called just after getNewDialog(ct)
unsigned 
DialogImpl::sendInitialRequest( ClientTransaction &ct, Param *contactParam,
							   unsigned sessionRefresh, bool useOutbound )
	throw (IOException,NeedMoreBufferException)
{
	assert( state == E_NULL );	// set in initUAC

	if (this->changeStateAtomic( E_NULL, E_TRYING ) == E_NULL ) {
		
		ClientTransactionBase& ctb = (ClientTransactionBase&) ct;
		SIPRequest *req = ctb.getRequest();
		assert( req );

		// Check for SUBSCRIBE? to create a Subscription even if app
		// dont reference it
		// if ( req->getType() == SIPMessage::SUBSCRIBE ) {
		//
		// @todo also support REFER, SUBSCRIBE etc
		
		ContactHeader localContact( string(localcontactbuf,localContactSize) );
		Param ob("ob");	// always request outbound? use bool param, 
						// linked to GUI setting and/or NAT detection
		if (useOutbound) {
			localContact.getURI(true).addParameter( ob );
		}
		if (contactParam) localContact.addParameter( *contactParam );
		req->appendHeader( localContact );
		
		// Set the from-tag too!
		Param tag( "tag", string( (char*) tagbuf, sizeof(tagbuf) ) );
		req->getFromHeader().setTag( tag );
		
		// Support RFC4028 if requested, only for INVITE/UPDATE
		SupportedHeader supTimer("timer,100rel");
		RFC4028::SessionExpiresHeader sessionExpires( sessionRefresh );
		this->m_uSEinterval = sessionRefresh;
		if ( req->getType() & (SIPMessage::INVITE|SIPMessage::UPDATE)) {
			req->appendHeader( supTimer );
			if ( sessionRefresh>0 ) {
				req->appendHeader( sessionExpires );
			}
		}

		this->addRef();
		try {
			return ct.sendRequest();
		} catch (...) {
			this->release();
			throw;
		}
	}
	throw ProtocolException( INVALID, "Invalid dialog state for initial request" );
}

// virtual 
unsigned 
DialogImpl::sendRequest( TOKEN method, unsigned flags, 
	Header *additionalHeaders, const util::string &body, ServerTransaction* b2bua_st,
	ClientTransaction **ct )
	throw (IOException,InvalidArgumentException,NeedMoreBufferException,InsufficientMemoryException)
{
	assert( state != E_POOLED );

	if RARELY(method==M_ACK) {
		throw InvalidArgumentException( "ACK must be sent using sendACK" );
	}

	switch (state)
	{ 
	case E_CONFIRMED:
	case E_CONFIRMED_STABLE:
	case E_EARLY_CALLER:
	case E_EARLY_CALLEE:
	case E_CHALLENGED:

	case E_TERMINATING:
		break;	// OK

/*
	case E_COMPLETED:
		// only BYE or final SUBSCRIBE/NOTIFY allowed
		if ( method == M_BYE || method == M_NOTIFY || method == M_SUBSCRIBE ) break;	
*/

	default:
		TraceEx( "Invalid dialog state for sendRequest: %d", state );
		throw IOException( "Invalid dialog state" );
	}
	assert( remoteContact.getHost().isValid() );

	// don't use G_SIPRequest here
	SIPRequest req( method, headers.firstIsStrictRouter() 
		? headers.getStrictRouterURI()
		: remoteContact, SIPMessage::MID_DIALOG ); 	// used to prevent stripping of Route
	CSeqHeader cseq( ATOMIC_INC( (int*) &localCSeq), 
		SIPParser::getMethodString( method ) );
	req.prependHeader( cseq );

	char crbuf[ sizeof(RFC3261::RouteHeader) ];	// no ;lr needed
	if RARELY( headers.firstIsStrictRouter() ) {
		RouteHeader *contactRoute = new (crbuf) RouteHeader( remoteContact );
		req.prependHeader( *contactRoute );	// last, after DialogHeaders below
	}

	DialogHeaders dhs( headers );
	req.prependHeader( dhs );		// includes route-set

	while (Header *h = additionalHeaders) {
		// added headers live longer than req
		additionalHeaders = h->getNext();
		h->setNext(0);
		req.appendHeader( *h, false );
	}

	RFC3261::ContentLengthHeader cl( body.getLength() );
	if (body.getLength() > 0) {
		req.setBody( cl, body );
	}

	// Support RFC4028 if requested, only for INVITE/UPDATE
	SupportedHeader timer("timer");
	RFC4028::SessionExpiresHeader sessionExpires( this->m_uSEinterval );
	if ((this->m_uSEinterval>0) 
		&& (method==M_INVITE||method==M_UPDATE)) {
		req.appendHeader( timer );
		req.appendHeader( sessionExpires );
	}

	// Contact header is added in onSendingRequest
	return this->doSendRequest( req, flags, b2bua_st, ct );
}

ClientTransactionBase& 
DialogImpl::getCT( SIPRequest &req, ServerTransaction *b2bua_st ) throw (InsufficientMemoryException)
{
	SIPTxPointImpl &stx = SIPStackImpl::instance->getTransceiver(); 
	return (ClientTransactionBase&) stx.getNewClientTransaction( req, b2bua_st );
}

// Only called from sendRequest, could inline it there...
unsigned 
DialogImpl::doSendRequest( SIPRequest &req, unsigned flags, 
						  ServerTransaction *b2bua_st, ClientTransaction **ctref )
	throw (IOException,InsufficientMemoryException,
			ParseException,InvalidArgumentException)
{
	assert( state <= E_TERMINATING && state != E_POOLED );
	assert( req.getType() != SIPMessage::ACK );		// problem: addRef without release()

	// Also added REGISTER here, difficult to add in RegistrationImpl
	ContactHeader contact( string(localcontactbuf,localContactSize) );
	if ( req.getType() & (SIPMessage::TARGET_REFRESH|SIPMessage::REGISTER)) {
		assert( req.getType() == SIPMessage::REGISTER 
				|| req.getFirstHeader( H_CONTACT ) == 0 );
		req.appendHeader( contact );
	}

	if ( flags & (E_TRANSACTION_STATEFUL|E_MEASURE_RTT) ) {
		ClientTransactionBase &ct = getCT( req, b2bua_st );
		
		assert( state != E_POOLED && state != E_TERMINATED );
		ct.setDialog( *this );

		this->addRef();
		try {
			if (ctref) *ctref = &ct;
			return ct.sendRequest( NULL, (flags & E_MEASURE_RTT) != 0 );
		} catch (...) {
			this->release();
			if (ctref) *ctref = 0;
			throw;
		}
	} else {
		if (ctref) *ctref = 0;
		// REGISTER should always be sent with a transaction
		// assert( req.getToken() != M_REGISTER );		

		// May need to add Contact ourselves then
		ContactHeader localContact( string(localcontactbuf,localContactSize) );
		if ( req.getType() & SIPMessage::TARGET_REFRESH) {
			req.addHeaderInternal( localContact );
		}
		return SIPStackImpl::instance->sendRequest( req );
	}
}

// virtual 
unsigned 
DialogImpl::sendResponse( ResponseCode code, 
		SIPRequest &req, ServerTransaction *st,
		Header *additionalHeaders, const util::string & body, bool rel100 )
	throw (IOException,BadRequest,BadResponse,ParseException,
		ProtocolException,util::IndexOutOfBoundsException)
{
	TraceEx( "DialogImpl(%p) sendResponse(%d) state=%d st=%p", 
		this, code, state, st );

	assert( req.getMethodToken() != M_ACK );
	assert( req.comesFromNetwork() );
	assert( state != E_POOLED );
	assert( !rel100 || (st!=0) );

	G_SIPResponse res( code, req );

	// Check if we need to set the to-tag (only needed for responses to 
	// initial request, ie 180, 200 for INVITE or SUBSCRIBE
	//
	// state can be E_TERMINATED when sending 200 for BYE received before final
	// INVITE response was sent
	if ( code > 100 && (this->state < E_CONFIRMED || state==E_TERMINATED) 
		&& req.getMethodToken()==initialRequest ) {
		res.setToTag( string( (char*) tagbuf, sizeof(tagbuf) ) );
	}

	ContactHeader localContact( string(localcontactbuf,localContactSize) );
	char rrbuf[ sizeof(RRHeaders) ];
	if ( (code > 100) && (code < 300) ) {
		if ( req.getType() & SIPMessage::TARGET_REFRESH ) {
			res.addHeaderInternal( localContact );	
		}

		// Copy Rec-Route headers, if needed		
		if ( state < E_CONFIRMED && 
			(req.getType() & SIPMessage::DIALOG_CREATING) ) {

			Header *h = req.getFirstHeader( H_RECORD_ROUTE );
			if (h) {
				RRHeaders *rr = new (rrbuf) RRHeaders( *(RecordRouteHeader*) h );
				res.addHeaderInternal( *rr );
			}
		}
	}

	while (Header *h = additionalHeaders) {
		additionalHeaders = h->getNext();
		h->setNext(0);
		// added headers live longer than res
		res.appendHeader( *h, false );

		// check if app wants to enable session refreshes 
		// (could build this header adding in stack instead?)
		if ( h->getType() == H_SESSION_EXPIRES ) {
			assert( IS_SUCCESS(code) );		// only for 2xx

			RFC4028::SessionExpiresHeader* se = (RFC4028::SessionExpiresHeader*) h;
			this->m_bWeAreRefresher = !se->isRefresherUAC();
			this->m_uSEinterval = se->getValue();
			LOG( E_LEVEL_FINE, E_DIALOG, 
				"Starting session timer interval=%d", this->m_uSEinterval );
			
			// just in case it is still running from last time
			SIPStackImpl::instance->cancelTimer( m_sessionTimer );

			SIPStackImpl::instance->setTimer( m_sessionTimer,
				m_uSEinterval * (m_bWeAreRefresher?500:666) );
		}
	}
	RFC3261::ContentLengthHeader cl( body.getLength() );
	if (body.getLength() > 0) {
		res.setBody( cl, body );
	}

	// update dialog state, could inline here
	this->onSendingResponse( code, req );

	if (st) {
		// apply 100rel when requested
		RFC3262::RSeqHeader rseqHeader( rseq+1 );	/// @todo atomic?
		RequireHeader reqHeader("100rel");
		if ( req.getMethodToken() == M_INVITE ) {
			if ( rel100 && IS_PROVISIONAL(code) 
				&& ( req.isSupported("100rel") || req.isRequired("100rel") )) {
				res.appendHeader( rseqHeader );
				res.appendHeader( reqHeader );
				++rseq;

				// start timer for retransmit responses
				((INVITESTransaction*)st)->start100relTimer();
			} else if ( state == E_TERMINATED ) {

				assert( IS_FINAL(code) );

				// For error responses to the initial INVITE
				// unlink the ST and release this dialog 
				// immediately. No need to wait for ST timeout... 
				// assuming no response was sent yet!
				assert( !st->finalResponseSent() );
				((ServerTransactionBase*)st)->clearDialog();
				this->release();	// counterpart of ServerTransactionBase line 76
			}
		}

		// The ST should have been created long ago, to filter retrans
		return st->sendResponse( res );
	} else {
		// must use same TCP connection! @todo optimize, iopoint == tcp connection
		RxContext *rx = SIPTxPointImpl::getRXContext( req );
		if (rx) {
			return rx->iopoint->getTransceiver().sendResponse( res );
		}

		SIPTxPointImpl &tx = SIPStackImpl::instance->getTransceiver();
		return tx.sendResponse( res );
	}
}


// virtual 
unsigned 
DialogImpl::sendACK( unsigned _cseq, const string& contentType, const string& body ) 
	throw (IOException,NeedMoreBufferException,ProtocolException,InvalidArgumentException)
{
	TraceEx( "Dialog(%p)::sendACK refs=%d", this, this->refcount );
	assert( body.isValid() );	// for digest calculation, dont use invalid string

	switch ( changeStateAtomic( E_EARLY_CALLER, E_CONFIRMED ) )
	{
	case E_EARLY_CALLER:	// OK
	case E_CONFIRMED:		// ACK for reINVITE
	case E_CONFIRMED_STABLE:

	/*
	 This can occur when a retransmitted 2xx is received, while our side has already
	 sent BYE. The application needs to re-create the ACK
	*/
	case E_TERMINATING:
		break;

	/*
	 This can occur if the other side sends 2xx and then BYE, which we OK
	 The application must still send ACK for the 2xx, so allow it (with a warning)
	 */
	case E_TERMINATED:
		LOG( E_LEVEL_WARNING, E_DIALOG, 
			"Dialog(%p)::sendACK() state=E_TERMINATED refs=%d", this, state, refcount );
		break;

	default:
		// can eg be E_POOLED when shutdown has happened
		TraceEx( "Invalid dialog state for sendACK: %d", state );
		throw ProtocolException( INVALID, "Invalid dialog state for ACK" );
	}

	/* RFC3261:
	If the route set is not empty, and its first URI does not contain the
	lr parameter, the UAC MUST place the first URI from the route set
	into the Request-URI, stripping any parameters that are not allowed
	in a Request-URI.  The UAC MUST add a Route header field containing
	the remainder of the route set values in order, including all
	parameters.  The UAC MUST then place the remote target URI into the
	Route header field as the last value.
	*/

	// don't use G_SIPRequest here
	SIPRequest ackReq( M_ACK, headers.firstIsStrictRouter() 
		? headers.getStrictRouterURI()
		: remoteContact );

	// Put CSeq below route headers etc
	CSeqHeader cseq( _cseq, "ACK" );
	ackReq.prependHeader( cseq );

	char crbuf[ sizeof(RFC3261::RouteHeader) ];
	if RARELY( headers.firstIsStrictRouter() ) {
		RouteHeader *contactRoute = new (crbuf) RouteHeader( remoteContact );
		ackReq.prependHeader( *contactRoute );	// last, after DialogHeaders below
	}

	DialogHeaders dhs( headers );
	ackReq.prependHeader( dhs );	// includes route set

	// Need to include the same credentials as in the INVITE
	char ahbuffer[ sizeof(AuthorizationHeader) ];
	AuthData data;
	if (authorization) {

		AuthorizationHeader *ah = new (ahbuffer) AuthorizationHeader(authorization);

		// Note: re-calculate digest? method is now ACK, not INVITE, URI is different,
		// and for auth-int body is different too		
		if (ah->parse( data ) && handler->onChallenge( data.ch, data.cr ) ) {
			unsigned char HA1[16];
			calcHA1( HA1, data.cr.user, data.ch.realm, data.cr.password );
			//
			// For backwards compatibility, should accept clients that copy the credentials
			// from INVITE (as RFC3261 tells them). This breaks integrity protection for the ACK
			//
			// To detect this, could check the 'uri' parameter: if equal to request URI, client is
			// OK.
			//
			if (calcAuthResponse( HA1, data.ch.nonce, data.cr.qop, data.cr.nonceCount, data.cr.cnonce,
				"ACK", ackReq.getRequestURI(), body, data.cr.response, false )) {
				ah->setModified();
				ackReq.appendHeader( *ah );
			}
		}
	}

	RFC3261::ContentLengthHeader cl( body.getLength() );
	RFC3261::ContentTypeHeader ctt( contentType );
	if (body.getLength() > 0) {
		ackReq.appendHeader( ctt );
		ackReq.setBody( cl, body );	// Content-Type is implied "application/sdp"
	}
	
	this->freeTX();	// release any old ACK
	
	// Note: SER uses 'branch=0' for ACK. We could use {VIA-cookie}0 instead
	unsigned id[4];		// only 4 used, also on 64-bit machine
	util::string viaBranch = ClientTransactionBase::generateBranch( 
		SIPStackImpl::instance->nextRandom(), id );
	
	SIPTxPointImpl &stx = SIPStackImpl::instance->getTransceiver();	
	TxContext &sent = stx.sendRequestTX( ackReq, viaBranch, 0, 0 );
	this->ioACK = sent.iopoint;
	this->tx = &sent;	
	
	// Reuse 100rel timer to release ACK after 64*T1. Also ends early dialogs
	// Now using ICT timer
	// SIPStackImpl::instance->setTimer( m_100relTimer, 64 * stx.getT1() );
	
	sent.state = Context::S_ISSUED;
	return sent.msgsize + sent.excess.getLength();
}

// virtual 
unsigned 
DialogImpl::sendPRACK( const SIPResponse &rel100 ) 
	throw (IOException,NeedMoreBufferException,
			ProtocolException, InvalidArgumentException,InsufficientMemoryException)
{
	if ( !IS_PROVISIONAL( rel100.getStatusCode() ) ) {
		throw ProtocolException( INVALID, "Application must not send PRACK for non-1xx response" );
	} else if ( rel100.getCSeqHeader().getMethodToken() != M_INVITE ) {
		throw ProtocolException( INVALID, "Cannot send PRACK for non-INVITE response" );
	}

	// Should already be checked by app
#ifdef _DEBUG
	if (!rel100.isRequired("100rel")) {
		throw ProtocolException( INVALID, "No Require:100rel in response" );
	}
#endif

	RFC3262::RSeqHeader *rseq = (RFC3262::RSeqHeader *) 
		rel100.getFirstHeader( H_RSEQ );
	if (rseq) {
		RFC3262::RAckHeader rack( *rseq, rel100.getCSeqHeader() );
		return this->sendRequest( M_PRACK, E_TRANSACTION_STATEFUL,
			&rack, string("") );
	} else {	// BadResponse
		throw ProtocolException( INVALID, "No RSeq in 100rel response" );		
	}
}

// virtual 
bool
DialogImpl::end( unsigned ms, const util::string& reasonText )
	throw (IOException,NeedMoreBufferException,
			InsufficientMemoryException,InvalidArgumentException)
{
	if (state!=E_POOLED) {
		LOG( E_LEVEL_TRACE, E_DIALOG, 
			"Dialog(%p)::end(ms=%d) state=%d refs=%d", this, ms, state, refcount );
	}
	
	switch ( state ) {
	case E_REUSING:		// XX This means there is a possible RACE!
		TraceEx( "end() returnning false, Dialog state=%u", state );
	case E_POOLED:
		return false;	// ignore

	case E_NULL:
		// XX OK to do this?
		if ( changeStateAtomic( E_NULL, E_TERMINATED ) == E_NULL ) {
			this->reuse();
		}
		break;

	case E_TRYING:
		if ( changeStateAtomic( E_TRYING, E_TERMINATED ) == E_TRYING ) {
			this->reuse();
		}
		break;

	case E_PROCEEDING:
		if ( changeStateAtomic( E_PROCEEDING, E_TERMINATED ) == E_PROCEEDING ) {
			this->reuse();
		}
		break;

	case E_CHALLENGED:
		// XX OK to do this?
		if ( changeStateAtomic( E_CHALLENGED, E_TERMINATED ) == E_CHALLENGED ) {
			this->reuse();
		}
		break;

	/**
	 * RFC3261: caller MAY send BYE, callee MUST NOT
	 */
	case E_EARLY_CALLER:
		assert( subscription==0 );
		assert( notification==0 );
		if ( changeStateAtomic( E_EARLY_CALLER, E_CONFIRMED ) == E_EARLY_CALLER ) {

			// For a forked dialog, this means that endEarlyDialogs() will no longer
			// release it! Do that here
			if ( this->original != this ) {
				this->release();
			}

			// RFC3261: "SHOULD send BYE" (UAS side only, TODO)
			if (remoteContact.isValid()) {
				this->sendFinalRequest( M_BYE, E_TRANSACTION_STATEFUL, 0, string("") );
				// wait for response before reuse
				return true;
			} else {
				if (changeStateAtomic( E_CONFIRMED, E_TERMINATED ) == E_CONFIRMED ) {
					this->reuse();
				}
			}
		}
		break;

	case E_EARLY_CALLEE:
		assert( subscription==0 );
		assert( notification==0 );
		if ( changeStateAtomic( E_EARLY_CALLEE, E_TERMINATED ) == E_EARLY_CALLEE ) {
			this->reuse();
		}
		break;

	case E_CONFIRMED:
	case E_CONFIRMED_STABLE:
		switch (initialRequest)
		{
		case M_SUBSCRIBE:	// both UAC and UAS have this
		case M_REFER:
			if (subscription) {
				SubscriptionImpl *s = (SubscriptionImpl*) XCHG_PTR( &v_subscription, 0 );
				if (s) {
					try { 
						s->end();
					} catch (...) {
						s->decRef();
						throw;
					}
					s->decRef();
					return true;
				}
			} else if (notification) {
				NotificationImpl *n = (NotificationImpl*) XCHG_PTR( &v_notification, 0 );
				if (n) {
					n->internalTerminate();
					delete n;
					return true;
				}
			}
			break;
		
		case M_INVITE:
		{
			// stateful, to get response back to this dialog
			Param text("text", reasonText, Param::E_QUOTED );
			RFC3326::ReasonHeader reason( text );				
			this->sendFinalRequest( M_BYE, E_TRANSACTION_STATEFUL, 
				reasonText.isValid() ? &reason : 0, string("") );
			return true;
		}

			/*
			 * Dont do this: BYE may get challenged, then we need 'authenticated', etc
			 * Better wait for the response (or timeout)
			 *
			if ( changeStateAtomic( E_COMPLETED, E_TERMINATED ) == E_COMPLETED ) {
				this->reuse();
			}
			*/
			// wait for response, then reuse (other cases reuse directly, better?)

		default:
			TraceEx( "Unsupported initial request: %d", initialRequest );
			assert(0);
		}			
		break;

	case E_TERMINATING:
		// dont reuse: BYE response will do that
		break;

	case E_TERMINATED:
		// Can be TERMINATED and then CT fails
		// 20/1 XXX need this? 
		this->reuse();
		break;

	default:
		TraceEx( "TODO" );
		assert(0);
	} 
	return false;
}

// internal, called from end() and Subscription/Notification
unsigned 
DialogImpl::sendFinalRequest( TOKEN method, unsigned flags, 
		Header *additionalHeaders, const util::string &body )
		throw (IOException,NeedMoreBufferException,
				InsufficientMemoryException,InvalidArgumentException)
{
	// onCTError -> dialog::end in NULL sets it to TERMINATED
	// assert( state < E_COMPLETED );

	// restrict allowed states, dont change state yet (?)
	if ( (state >= E_EARLY_CALLER) && (state <= E_CONFIRMED_STABLE)) {

		// For BYE or SUBSCRIBE(0), ensure we dont BYE twice
		if (( method == M_BYE && initialRequest == M_INVITE )
		|| ( method == M_SUBSCRIBE && (initialRequest == M_SUBSCRIBE || initialRequest==M_REFER) )
		|| ( method == M_NOTIFY && 
		((initialRequest == M_SUBSCRIBE)||(initialRequest==M_REFER)))) {
			E_STATE cur = state;
			if ( changeStateAtomic( cur, E_TERMINATING ) != cur ) {
				TraceEx( "Parallel BYE/SUBSCRIBE, aborting..." );
				return 0;
			}
		} else {
			// unexpected final request?
			assert(0);
		}
		try {
			return this->sendRequest( method, flags, additionalHeaders, body );
		} catch (InsufficientMemoryException &) {
			TraceEx( "sendFinalRequest no CT resources, trying statelessly...(refs=%d)", refcount );
			try {
				unsigned n = this->sendRequest( method, 0, additionalHeaders, body );

				// Since there is no final response routed to this Dialog,
				// we may need to do cleanup here
				if ( changeStateAtomic( E_TERMINATING, E_TERMINATED ) == E_TERMINATING ) {
					this->reuse();
				}
				return n;
			} catch (...) {
				if ( changeStateAtomic( E_TERMINATING, E_TERMINATED ) == E_TERMINATING ) {
					this->reuse();
				}
				throw;	// pass on
			}
		} catch (...) {
			// try reuse here, could do this in sendRequest too
			if ( changeStateAtomic( E_TERMINATING, E_TERMINATED ) == E_TERMINATING ) {
				this->reuse();
			}
			throw;	// pass it on
		}
	}
	return 0;
}

// virtual
void
DialogImpl::reuse( bool initDone )
{
	TraceEx( "Dialog::reuse this=%p state=%d initDone=%d", this, state, initDone );
	assert( state == E_TERMINATED || !initDone );

	if ( !initDone ) state = E_TERMINATED;

	assert( refcount >= 0 );	// normally not negative!
	if ( refcount <= 0 ) {
		if ( this->changeStateAtomic( E_TERMINATED, E_REUSING ) != E_TERMINATED ) {
			TraceEx( "Failed to reuse Dialog %p", this );
			return;
		}
	} else {
		// wait for onResponse or CT timeout
		TraceEx( "cannot reuse Dialog(%p), refcount: %d", this, refcount );
		return;
	}

	unregister();

	// TODO: signal app?
	assert( subscription==0 || notification==0 );	// cant have both
	if (subscription) {
		subscription->decRef();
		subscription = 0;
	}
	if (notification) {
		delete notification;
		notification = 0;
	}

	SIPStackImpl::instance->cancelTimer( m_sessionTimer );
	this->freeTX();	// ACK, possibly already released in endEarlyDialogs

	if (authorization) {
		/// @todo should follow chain of all forked
		if (original==this) {
			delete [] authorization;
		}
		authorization = 0;
	}

	// clear 'forked' reference in parent, if any
	for ( DialogImpl *d = original; d; d = d->forked) {
		if ( d->forked == this ) {
			d->forked = this->forked;
			break;
		}
	}

	// Decrease refcount on original dialog
	if ( this != original ) {
		TraceEx( "Forked dialog(%p) decreasing refcount on parent(%p)", this, original );
		original->release();
		original = this;
	}

	// new: call app here, before clearing all state
	if ( !initDone || handler->onReused( *this )) this->finishCleanup();	
}

void 
DialogImpl::finishCleanup()
{
	assert( state == E_REUSING );

	remoteContact.invalidate();
	headers.clear();
	
	DialogLayerImpl* h = handler;
	assert( h );

	new (this) DialogImpl();	// in-place constructor call

	h->release( *this );
}

// virtual
Subscription& 
DialogImpl::subscribe( 
	ClientTransaction &cb,
	RFC3265::EventHeader &event, SubscriberHandler &h )	throw (IOException,NeedMoreBufferException)
{
	assert( subscription == 0 );

	((ClientTransactionBase&)cb).getRequest()->appendHeader( event );
	SubscriptionImpl *s = new SubscriptionImpl( *this, h, event );
	if ( CMPXCHG_PTR( &v_subscription, s, 0 ) == 0) {

		// cb.dialog == this, already set in getNewDialog

		// set to 1 in initUAC
		// InterlockedIncrement( (PLONG) &remainingCTs );
		try {
			return s->subscribe( cb );
		} catch (IOException &ioe) {
			this->release();
			// s->decRef();		dont do this: Dialog::reuse will call decRef
			throw ioe;
		}
	} else {
		s->decRef();
		throw ProtocolException( SERVER_INTERNAL_ERROR, "RACE occurred" );
	}
}

// virtual
Notification&
DialogImpl::acceptSubscribe( ServerTransaction &sub, 
							NotifierHandler &h, unsigned duration, bool r202 )
	throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException)
{
	assert( notification == 0 );

	// already done upon init of dialog
	// this->onRequest( sub );
	notification = new NotificationImpl( sub.getRequest(), *this, h, duration );	

	// Could also return 202 Accepted here, could make that a parameter

	// Expires mandatory in 2xx to SUBSCRIBE
	ExpiresHeader expires( duration );

	// State updated in Dialog::onSendingResponse
	// E_STATE old = this->changeStateAtomic( E_NULL, E_CONFIRMED );
	// assert( old == E_NULL );

	// This frees request buffer
	// notification->lastMsgSize = sub.sendResponse( ok );	// sub.dialog == this	
	this->sendResponse( r202 ? ACCEPTED : OK, sub.getRequest(), 
		&sub, &expires, "" );
	return *notification;
}

// virtual 
Subscription& 
DialogImpl::refer( ClientTransaction &ref, const URI &refer_to,
				  SubscriberHandler &h, bool useReferSub )
	throw (IOException,NeedMoreBufferException)
{
	SIPRequest *refer = ((ClientTransactionBase&)ref).getRequest();

	char idbuf[12];
	int len = Scan::utoa( refer->getCSeqHeader().getSequenceNumber(), idbuf );
	Param id("id",util::string(idbuf,len));

	// not added to REFER request, but used in refresh/terminate
	RFC3265::EventHeader referEvent("refer",&id);	
	SubscriptionImpl *s = new SubscriptionImpl( *this, h, referEvent );
	if ( CMPXCHG_PTR( &v_subscription, s, 0 ) == 0) {
		RFC3515::ReferToHeader referTo( refer_to );
		refer->appendHeader( referTo );

		RFC4488::ReferSubHeader referSub(false);
		if (useReferSub) refer->appendHeader( referSub );	// could also add Supported: norefersub
		
		// cb.dialog == this, already set in getNewDialog

		// set to 1 in initUAC
		// InterlockedIncrement( (PLONG) &remainingCTs );
		try {
			return s->subscribe( ref );
		} catch (IOException &ioe) {
			this->release();
			// s->decRef();		dont do this: Dialog::reuse will call decRef
			throw ioe;
		}
	} else {
		s->decRef();
		throw ProtocolException( SERVER_INTERNAL_ERROR, "RACE occurred" );
	}
}


// virtual
Notification*
DialogImpl::acceptRefer( ServerTransaction &refer, NotifierHandler &h, 
						unsigned duration, bool norefersub ) 
	throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException)
{
	assert( notification == 0 );

	// check for ReferTo
	Header* refTo = refer.getRequest().getFirstHeader( H_REFER_TO );
	if (refTo && refTo->getNextSame(1)==0) {
		Header *refSub = 0;
		// check for Refer-Sub
		if (norefersub && (refSub = refer.getRequest().getFirstHeader( H_REFER_SUB ))
			&& !((RFC4488::ReferSubHeader*)refSub)->getCreateSubscription() ) 
		{
			refSub->removeFromMessage();
			// kill the dialog (via onResponseSent)
			this->state = E_TERMINATED;
		} else {
			refSub = 0;
			notification = new NotificationImpl( refer.getRequest(), *this, h, duration );	
		}

		// Expires not allowed in 2xx to REFER
		this->sendResponse( ACCEPTED, refer.getRequest(), &refer, refSub, "" );
		return notification;
	} else {
		this->sendResponse( BAD_REQUEST, refer.getRequest(), &refer, NULL, "" );
		throw ProtocolException( INVALID, "Missing or multiple Refer-To" );
	}
}

/**
 * @todo in theory it is possible that 2 requests are received in parallel on the same dialog
 * e.g. while processing an UPDATE, it can happen that a BYE is received which terminates the
 * dialog
 */
void
DialogImpl::onRequest( SIPRequest &req, SIPTxPoint &p, 
					  SIPDialogUser &app )
{
	/**
	 * It may happen that a request ends up here while the dialog is
	 * already gone (eg ACK just after BYE)?
	 *
	 * It does happen; state is set to E_POOLED *after* unregister(), 
	 * but apparently due to parallelism the following can take place:
	 * 1. dialog = lookup( req )
	 * 2. dialog.reuse()
	 * 3. dialog.onRequest( req )
	 *
	 * Check for that here, dont pass it to the app.
	 * Note that this is somewhat dangerous: the dialog could get reused
	 * in the mean time, such that the match is false. The assert below detects
	 * that, but technically that check should be done for each request
	 */
	if (state==E_POOLED) {
		LOG( E_LEVEL_FINE, E_DIALOG, 
			"onRequest %.*s in E_POOLED state, ignoring", 
			req.getMethod().getLength(), req.getMethod().getChars() );
		return;
	}
	assert( refcount >= 0 );
	TraceEx( "Dialog(%p)::onRequest %.*s state=%d refs=%d this.remote-tag=%.*s", this,
		req.getMethod().getLength(), req.getMethod().getChars(), state, refcount,
		headers.getRemoteTag().getLength(), headers.getRemoteTag().getChars() );

	assert( state==E_NULL || 
		req.getCallIDHeader().getValue().equals( headers.getCallID() ) );	

	TOKEN method = req.getMethodToken();

	// First see if the From tag matches this dialog, if not it may be a forked NOTIFY
	// headers.getRemoteTag needs to be valid for this
	// It can also be a general mid-dialog request (same call-id)
	if ( (state>=E_EARLY_CALLER) && 
		!req.getFromHeader().getTag().equalsIgnoreCase( headers.getRemoteTag() ) ) {
		TraceEx( "Request on forked dialog(%p)...state=%d forked=%p", this, state, forked );
		if (forked==0) {
			if (method==M_NOTIFY && (state<E_CONFIRMED_STABLE)) {
				forked = &handler->getForked( req, *original );
			} else {
				// other side made a mistake
				TraceEx( "## not NOTIFY or too late, not initiating forked dialog" );
				p.sendErrorResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, string::INVALID, 
					NULL, req, NULL );
				return;
			}
		}
		forked->onRequest( req, p, app );
		return;
	}

	// If we are terminated or before TRYING, treat as no match
	if ( state <= E_TRYING || state >= E_TERMINATING ) {
		TraceEx( "request in >= E_TERMINATING or <= TRYING state" );
		if ( method != M_ACK ) {
			p.sendErrorResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, string::INVALID, 
				NULL, req, NULL );
		}
		return;
	}

	unsigned cseq = req.getCSeqHeader().getSequenceNumber();	

	// Update remote CSeq first (atomically)
	unsigned oldCSeq = XCHG( &remoteCSeq, cseq );

	switch ( method )
	{
	//
	// ACK and CANCEL have same CSeq as request they refer to
	case M_ACK:
		if (cseq > oldCSeq) {
			CMPXCHG( &remoteCSeq, oldCSeq, cseq );	// restore it if unchanged
			TraceEx( "Dialog: ACK CSeq error" );
			return;
		}

	case M_CANCEL:
		if (cseq > oldCSeq) {
			CMPXCHG( &remoteCSeq, oldCSeq, cseq );	// restore it if unchanged
			TraceEx( "Dialog: CANCEL CSeq error, sending 481" );
			p.sendErrorResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, "CSeq mismatch", 0, req, 0 );
			return;
		}
		break;

	// Requests that do not change in any way the state of a dialog may be
    // received within a dialog (for example, an OPTIONS request).  They are
    // processed as if they had been received outside the dialog.
	//
	// JvB: in particular, this means that we should not send 500 if they
	// are out of order
	// case M_PUBLISH: ??
	case M_OPTIONS:
		TraceEx( "Received odd in-dialog request, not checking CSeq" );
		break;

	default:
		if (oldCSeq >= cseq) {
			TraceEx( "Dialog: CSeq error(%d<>%d) (can be retransmission)", cseq, oldCSeq );

			// see 12.2.2 : send 500 error response
            // - do not send 'TRYING' here! (There should be no ST)
            // - do not send if cseq is equal (assumption: retransmission)
            if (oldCSeq>cseq) {
				CMPXCHG( &remoteCSeq, oldCSeq, cseq );	// restore it if unchanged
				G_SIPResponse err( SERVER_INTERNAL_ERROR, req );
				
				// !! Include a Retry-After:0 header !! Strict implementation of e.g. RFC3265
				// will lead to dialogs being terminated
				RetryAfterHeader ra( 0 );
				err.appendHeader( ra );
				p.sendResponse( err );
            }
            return;
		}
	}

	/**
	 * Part is done here, and part in onSendingResponse
	 * TODO: This structure for SUBSCRIBE/NOTIFY does not allow challenges by app
	 */
	switch (method)
	{
	case M_ACK:
		switch ( state ) {
			case E_CONFIRMED:	// 2xx was sent
			{
				INVITESTransaction* st = getClearIST();
				if (st) {
					st->on2xxACK();	/// @todo in case of authorization, app should check it first!
				}
				break;
			}

			// @note ACK for non-2xx is normally filtered by IST (if it is still there)
			case E_TERMINATED:	// e.g. ACK was for non-2xx response or ACK after BYE was sent/received
				this->reuse();	// XXX not sure if this is right
				break;
		}

		// Call app here
		app.processACK( req, p, *this );
		return;

	case M_PRACK:
	{
		// check for match with last sent response
		RFC3262::RAckHeader *rack = (RFC3262::RAckHeader*) 
			req.getFirstHeader( H_RACK );
		if ( rack==0 ) {
			this->sendResponse( BAD_REQUEST, req, 0, 0, string("") );
			return;
		}
		
		/// @todo perhaps should separate sent versus expected RSeq
		if (inviteST && (rack->getRSeq() == this->rseq) 
			&& (rack->getCSeq() == this->initialCSeq)) {
			/// assume method == INVITE, like this only works for initial INVITE!
			inviteST->onPRACK();
		} else {
			TraceEx( "PRACK: RSeq mismatch, we=%d he=%d", this->rseq, rack->getRSeq() );
			this->sendResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, 
				req, 0, 0, string("") );
			return;
		}
		break;
	}

	case M_SUBSCRIBE:
		if (notification) {
			notification->onSubscribe( req, p );
			
			// last one terminated, but wait for NOTIFY response
			// removeUsage();
			return;
		}
		break;

	case M_NOTIFY:
		if (subscription) {

			// SUBSCRIBE response may never arrive, so set Route set here too
			// XXX App may want to challenge the NOTIFY
			if ( this->changeStateAtomic( E_TRYING, E_CONFIRMED ) == E_TRYING ) {
				Param tag( "tag", string( (char*) tagbuf, sizeof(tagbuf) ) );
				headers.initUAS( req, tag );

				lastCredentialsHash = 0;
				/*bool b = */copyContact( req, true );	// mandatory in NOTIFY

				TraceEx( "NOTIFY was faster than SUBSCRIBE ok response; tag=%.*s",
					headers.getRemoteTag().getLength(), 
					headers.getRemoteTag().getChars() );
			}

			try {
				// do this before, else send_complete may happen before state change
				this->changeStateAtomic( E_TERMINATING, E_TERMINATED );
				
				// this calls app and 'onResponseSent'
				if (subscription->onNotify( req, p)) {
					// last one terminated? @todo count
					this->state = E_TERMINATED;
					this->reuse();					
				}
				return;	// onNotify called app already
			} catch (BadRequest &bm) {
				CMPXCHG( &remoteCSeq, oldCSeq, cseq );
				throw bm;
			}
		} else {
			// Else the usage is gone -> error response?
			// No, app may have sent SUBSCRIBE without creating a Subscription?
			// Or force it to always create one?
			// G_SIPResponse err( CALL_OR_TRANSACTION_DOES_NOT_EXIST, req );
			// p.sendResponse( err );
			// return;
			TraceEx( "Warning: NOTIFY does not match any existing Subscription (could send 481)" );
		}
		break;

		case M_INVITE:
		// 14.2: A UAS that receives a second INVITE before it sends the final
		// response to a first INVITE with a lower CSeq sequence number on the
		// same dialog MUST return a 500 (Server Internal Error) response to the
		// second INVITE and MUST include a Retry-After header field with a
		// randomly chosen value of between 0 and 10 seconds.
		{
			INVITESTransaction *ist = this->inviteST;
			if (ist && ist->getState() == TransactionBase::PROCEEDING) {
				CMPXCHG( &remoteCSeq, oldCSeq, cseq );	// restore it if unchanged
				RetryAfterHeader ra( SIPStackImpl::instance->nextRandom() % 10 );				
				p.sendErrorResponse( SERVER_INTERNAL_ERROR, string::INVALID, &ra, req, NULL );
				return; 
			} /// @todo else if waiting for response to INVITE we sent, respond 491 request pending
		}
			// no break

		case M_UPDATE:
			// RFC4028 session timer processing: at least cancel the timer
			// ... not yet! Only upon sending 2xx
			// SIPStackImpl::instance->cancelTimer( m_sessionTimer );
			break;


	default:
		; // nothing special
	}
	
	app.processInDialogRequest( req, p, *this );
}

void
DialogImpl::onSendingResponse( ResponseCode c, const SIPRequest &req )
{
	TOKEN method = req.getMethodToken();
	if ( c > 100 && c <= 299) {

		// Update dialog state
		switch ( method )
		{
		case M_INVITE:
			if (state < E_CONFIRMED) {
				// see RFC4235, to-tag is in the process of being set...
				E_STATE target = (c >= OK) ? E_CONFIRMED : E_EARLY_CALLEE;
					// (res.getToHeader().getTag().isValid() ? E_EARLY_CALLEE : E_PROCEEDING );

				assert( target >= state );
				// changeStateAtomic( state, target );	// should return 'state', not checking...
				state = target;	// could do this atomically...
				TraceEx( "Dialog(%p): state now %d", this, state );
			}
			// no break;
		//case M_UPDATE:
		//	if ( c >= OK ) {
		//		// now cancel the session timer, may get re-set right after this
		//		SIPStackImpl::instance->cancelTimer( m_sessionTimer );
		//	}
			break;

		case M_BYE:
		{
			E_STATE s = state;
			switch ( s )
			{
			case E_EARLY_CALLER:		// UAC
			case E_EARLY_CALLEE:		// UAS
			case E_CONFIRMED:
			case E_CONFIRMED_STABLE:	// UAS
				if ( changeStateAtomic( s, E_TERMINATED ) == s ) {

					// For forked early dialogs that have not yet received a 2xx, release here(!)
					if ( (s==E_EARLY_CALLER) && (this->original != this) ) {
						this->release();
					}
				}
				break;

			case E_TERMINATING:
			case E_TERMINATED:
			default:
				TraceEx( "### invalid state for sending BYE ok: %d", s );
				assert(0);
				return;
			}

			// Stop any 2xx retransmissions, in case ACK not yet received
			INVITESTransaction* st = getClearIST();
			if (st) {
				st->on2xxACK();
			}

			this->reuse(); // used to happen in onResponseSent
			break;
		}

		case M_SUBSCRIBE:
		case M_REFER:
			if (state < E_CONFIRMED) {
				state = E_CONFIRMED;
			} else if ( state == E_TERMINATED ) this->reuse();	// REFER with Refer-Sub = false
			break;

			// TODO: more methods?
		default:
			TraceEx( "DialogImpl::onSendingResponse nothing for method=%x", req.getType() );
		}

		// original INVITE refused? terminate
	} else if ( c >= 300 && (state != E_CONFIRMED) && (method==M_INVITE||method==M_SUBSCRIBE) ) {		
		// Note: also happens for challenge...
		this->state = E_TERMINATED;		// reuse called after response sent
	} else if ( c == 100 && state == E_NULL ) {
		this->state = E_PROCEEDING;		// 181 can also be sent without to-tag...
	}

	// Cannot call reuse yet: need tagbuf to stay valid!
}

bool 
DialogImpl::copyContact( const SIPMessage &m, bool isFirst2xx ) 
	throw (ParseException,InsufficientMemoryException,NeedMoreBufferException)
{
	// Also collect peer allowed methods, if unknown or previous value is from early stage
	if (isFirst2xx) peerAllowedMethods = 0;

	if (peerAllowedMethods==0) {
		// Technically there could be multiple, in practice there's one
		AllowHeader *a = (AllowHeader*) m.getFirstHeader( H_ALLOW );
		while (a) {
			peerAllowedMethods |= a->getAllowedMethods();
			a = (AllowHeader*) a->getNextSame( true );	// this causes full parse
		}
	}

	ContactHeader *c = (ContactHeader *) m.getFirstHeader( H_CONTACT );
	if (c) {
		// This triggers parsing of the contact, can be first time
		int len = c->getURI().serialize( contacturibuf, sizeof(contacturibuf) );
		this->remoteContact = URI( string(contacturibuf,len) );
		return true;
	}
	return false;
}

//
// Since this method calls back into the application, there is no 'throws' 
// (app may cause any exception)
//
// virtual
void
DialogImpl::onResponse( SIPResponse &res, SIPTxPoint &p, ClientTransactionBase *ct )
{
	/// @todo handle 422 Session Interval too short, like challenge

	// Response is matched via the CT, if this dialog got reused in the mean time we're in trouble
	assert( state != E_POOLED );

	TraceEx( "DialogImpl(%p)::onResponse %d refcount=%d state=%d ct=%p", 
		this, res.getStatusCode(), refcount, this->state, ct );

	assert( res.getCallIDHeader().getValue().equals( headers.getCallID() ) 
		|| state == E_TRYING || state == E_EARLY_CALLER || state >= E_TERMINATED
	);

	// Ignore responses without a to-tag. This can e.g. be 181 Call Being Forwarded
	// XX Won't work with pre-RFC3261 peers!
	ResponseCode r = res.getStatusCode();
	util::string toTag = res.getToHeader().getTag();
	TOKEN method = res.getCSeqHeader().getMethodToken();
	if ( /*toTag.isValid()*/ r != SIP::TRYING ) {

		// First, check for forked responses
		if ( method == initialRequest && (res.getCSeqHeader().getSequenceNumber() == initialCSeq) ) {
			if ( r>100 && r<300 && (state>=E_EARLY_CALLER) ) {
				if (!toTag.equalsIgnoreCase(headers.getRemoteTag()) && toTag.isValid() ) {
					//TraceEx( "Forked response our-tag=%.*s to-tag=%.*s",
					//	headers.getRemoteTag().getLength(), headers.getRemoteTag().getChars(),
					//	toTag.getLength(), toTag.getChars() );
					
					if (forked==0) {
						if ( state < E_CONFIRMED_STABLE ) {
							forked = &handler->getForked( res, *original );							
						} else {	// ACK is gone, so nothing to answer with
							TraceEx( "### Too late for forked responses, dropping %d", r );

							// !!! If this is a B2BUA application and r is a final response, there
							// may be an IST hanging! End it now? Perhaps the B2BUA app should do this
							/* so pass the response! But not matching this Dialog
							if ( IS_SUCCESS(r) && ct ) {
								ServerTransactionBase *st = (ServerTransactionBase*) 
									ct->getAssociatedServerTransaction();
								if (st && !st->finalResponseSent()) {
									Dialog *d = st->getDialog();
									if (d) {
										TraceEx( "### Late forked response, terminating upper leg" );
										d->sendResponse( REQUEST_TERMINATED, st->getRequest(), st );
									}
								}
							}*/
							if (handler) handler->app.processResponse( res, p, ct, 0 );
							return;
						}
					}
					forked->onResponse( res, p, ct );
					return;
				} else if ( IS_SUCCESS(r) ) {
					if ( TxContext *t = this->tx ) {
						TraceEx( "Retransmitting ACK for 2xx..." );
						assert( t->iopoint );
						t->iopoint->retransmit( SIPMessage::ACK, *t );
						// no need for onTXComplete, except for changing the state
						t->state = Context::S_ISSUED;
						return;
					} else if ( state == E_CONFIRMED ) {
						// Can happen when retransmitted 2xx is received before
						// app sends ACK
						//
						// state can also be TERMINATED when a BYE was already received;
						// in that case the 2xx must be passed
						//
						TraceEx( "Retransmitted 2xx in E_CONFIRMED but no ACK (yet)!" );
						return;
					}					
				}
			}
		}

		switch (state)
		{
		case E_POOLED:	// Happens upon shutdown?
			TraceEx( "response in E_POOLED state, ignoring..." );
			return;

		case E_TRYING:
		case E_CHALLENGED:
		{
			E_STATE old = state;
			if (r>=101 && r<=199) {		// XX Assuming this response is for our dialog-creating request
				if (changeStateAtomic(old,E_EARLY_CALLER)==old) {
					
					// Contact is optional in 1xx responses, but SHOULD be
					// given if it creates a dialog (i.e. has a to-tag)
					copyContact( res, false );
					headers.initUAC( res );

					// 100rel support: maintain RSeq to filter retransmitted responses
					Header *rseq = res.getFirstHeader( H_RSEQ );
					if (rseq) {
						this->rseq = ((RFC3262::RSeqHeader *)rseq)->getValue();
					}
				} else assert(0);
			} else if (r>=200 && r<=299) {
	retry_after_1xx:
				if (changeStateAtomic(old,E_CONFIRMED)==old) {
					lastCredentialsHash = 0;
					bool b = copyContact( res, true );	// mandatory in 2xx except NOTIFY
					assert( b || method==M_NOTIFY );
					headers.initUAC( res );

					if (method==M_SUBSCRIBE || method == M_REFER) {					
						if ( SubscriptionImpl *s = subscription ) {

							// keep this dialog longer here, to support forking?
							// No, there is no 'end early dialogs' call (yet)
							// if (this==original) ATOMIC_INC_NORET( &remainingCTs );

							if (s->onResponse( res )) {
								// case: REFER with norefersub
								// XX only if there are no other usages!
								if (changeStateAtomic(E_CONFIRMED,E_TERMINATED)==E_CONFIRMED) {
									this->reuse();
								}
							}
						}
					} else if (method==M_NOTIFY) {
						if ( NotificationImpl *n = notification ) 
							n->onResponse( res );
					} else {
						// keep original dialog longer
						if (this==original) this->addRef();
					}

				} else if (state==E_EARLY_CALLER) {
					old = E_EARLY_CALLER;
					goto retry_after_1xx;
				} else {
					// retransmitted response, happens. ignore (TODO return false?)
					// ICT goes to TERMINATED and disappears, so only dialog can filter
					assert(0);
					return;
				}
			} else if (r==UNAUTHORIZED||r==PROXY_AUTHENTICATION_REQUIRED) {
				// app may respond, dont kill dialog yet
				changeStateAtomic(E_NULL,E_CHALLENGED);
			} else if (r!=100) {	// error response -> reuse now?
				E_STATE cur = changeStateAtomic(state,E_TERMINATED);
				if ( cur <= E_CHALLENGED ) {

					if (method==M_SUBSCRIBE) {					
						if (subscription) subscription->onResponse( res );
					} else if (method==M_NOTIFY) {
						if (notification) notification->onResponse( res );
					}

					TraceEx( "DialogImpl::onResponse(%d) calling reuse()", r );
					// reused after app has processed response!
				}
			}

			// TODO: save remote tag
			break;
		}

		case E_EARLY_CALLER:
			// Check that it's not for PRACK, CANCEL oid
			if ( method == initialRequest ) {

				if ( IS_SUCCESS(r) ) {
					if (changeStateAtomic(E_EARLY_CALLER,E_CONFIRMED)==E_EARLY_CALLER) {
						bool b = copyContact( res, true );	// mandatory in 2xx
						assert(b);	// else application should send BYE

						// routeset already copied from 1xx response, can have length=0

						// keep original dialog longer, to support forking
						if (this==original) this->addRef();
					} else assert(0);
				} else if ( IS_FINAL_ERROR(r) ) {
					if (changeStateAtomic(E_EARLY_CALLER,E_TERMINATED)==E_EARLY_CALLER) {

						// see RFC3261 section 12.3: any non-2xx final response terminates *all*
						// early dialogs (sending BYE?)	
						this->endEarlyDialogs(false);
						// this->reuse(); Already done in onResponseProcessed
					}
				} else if (r>100) {	// may happen: multiple 1xx

					// filter retransmitted or out-of-sequence 100rel responses
					Header *rseq = res.getFirstHeader( H_RSEQ );
					if (rseq) {
						unsigned newRSeq = ((RFC3262::RSeqHeader *)rseq)->getValue();
						if ( newRSeq == (this->rseq + 1) ) {
							++this->rseq;	// or atomic
						} else {
							/// @todo A B2BUA application might prefer to have this too
							TraceEx( "Filtering retransmitted / out-of-sequence 100rel response" );
							return;
						}
					}

					// If there is a new contact, update it
					/*bool b = */ copyContact( res, false );
				}
			} 
			/// @todo: else could be PRACK response
			break;

		case E_PROCEEDING:
			assert(0);	// should not occur, only 100 received
			break;

		case E_EARLY_CALLEE:	// e.g. UPDATE response
		{
			SIPMessage::TYPE t = SIPMessage::convert( method );
			if ( t & SIPMessage::TARGET_REFRESH ) {
				if (r>=200 && r<=299) {
					bool b = copyContact( res, false );	// mandatory in target refresh (except in NOTIFY)
					assert( b || t == SIPMessage::NOTIFY );	// else application should send BYE
					lastCredentialsHash = 0;	// clear
				}
			}
			
			//
			// If the response for a request within a dialog is a 481
			// (Call/Transaction Does Not Exist) or a 408 (Request Timeout), the UAC
			// SHOULD terminate the dialog.
			if (r==REQUEST_TIMEOUT || r==CALL_OR_TRANSACTION_DOES_NOT_EXIST) {
				// SUBSCRIBE: only 481 is mentioned, app probably wants to retry
				if (changeStateAtomic(E_EARLY_CALLEE,E_TERMINATED)==E_EARLY_CALLEE) {
					this->reuse();
				}
			} else if (r==UNAUTHORIZED||r==PROXY_AUTHENTICATION_REQUIRED)  {
				// simply pass
			} else if (IS_FINAL_ERROR(r) && ct) {
				if (this->retryUponError( res, *ct )) {
					return;
				}
			}
			break;
		}
		
		case E_CONFIRMED:
		case E_CONFIRMED_STABLE:
		case E_TERMINATING:
		{
			SIPMessage::TYPE t = SIPMessage::convert( method );
			if ( t & SIPMessage::TARGET_REFRESH ) {
				if ( IS_SUCCESS(r) ) {
					bool b = copyContact( res, false );	// mandatory in target refresh (except in NOTIFY)
					assert( b || t == SIPMessage::NOTIFY );	// else application should send BYE
					lastCredentialsHash = 0;	// clear
				}

				switch ( method )
				{
				case M_INVITE:
					if ( r==REQUEST_PENDING ) {
						/// @todo set backoff timer for 491
					}
					break;

				case M_SUBSCRIBE:
				case M_REFER:		// TODO!
					if (subscription && subscription->onResponse( res )) {
						// TODO: usage_count
						E_STATE s = state;
						if ( s == E_CONFIRMED || s == E_CONFIRMED_STABLE || s == E_TERMINATING) {
							if (changeStateAtomic(s,E_TERMINATED)==s) {
								this->reuse();	// only when response was e.g. 481
							}
						}
					}
					break;

				case M_NOTIFY:
					if (notification) {
						if (notification->onResponse( res )) {
							if (changeStateAtomic(E_TERMINATING,E_TERMINATED)==E_TERMINATED) {
								this->reuse();
							}
						}
					}
					break;

				case M_UPDATE:	// response to our session timer

					if (IS_FINAL_ERROR(r) && m_uSEinterval!=0 ) {
						TraceEx( "Error response to session refresh, re-setting timer" );
						// can be temporarily, e.g. 500 internal error

						// Can still be running (happened)
						SIPStackImpl::instance->cancelTimer( m_sessionTimer );

						// recomm: 1/2 interval (in ms), 2/3 if we're not refresher
						SIPStackImpl::instance->setTimer( m_sessionTimer, 
							m_uSEinterval * (m_bWeAreRefresher ? 500 : 666 ) );
					}
					break;

				default:
					; // nothing special
				}			
			} else if ( method == M_BYE && initialRequest == M_INVITE ) {
				if ( r != UNAUTHORIZED && r != PROXY_AUTHENTICATION_REQUIRED ) {
					E_STATE s = state;
					if ( s == E_CONFIRMED || s == E_CONFIRMED_STABLE || s == E_TERMINATING) {
						if (changeStateAtomic(s,E_TERMINATED)==s) {
							this->reuse();
						}
					}
				}
			}

			//
			// If the response for a request within a dialog is a 481
			// (Call/Transaction Does Not Exist) or a 408 (Request Timeout), the UAC
			// SHOULD terminate the dialog (except perhaps for PRACK?)
			if (r==REQUEST_TIMEOUT || (r==CALL_OR_TRANSACTION_DOES_NOT_EXIST /*&& method!=M_PRACK*/)) {
				// SUBSCRIBE: only 481 is mentioned, app probably wants to retry
				
				// RFC4028 says to send BYE, RFC3261 is unclear
				if ( state!=E_TERMINATING ) {
					this->end(0, "Request timeout" );
				} else {					
					E_STATE s = state;
					if ( s == E_CONFIRMED || s == E_CONFIRMED_STABLE || s == E_TERMINATING) {
						if (changeStateAtomic(s,E_TERMINATED)==s) {
							this->reuse();
						}
					}
				}
			} else if (r==UNAUTHORIZED||r==PROXY_AUTHENTICATION_REQUIRED)  {
				// simply pass
			} else if (IS_FINAL_ERROR(r) && ct) {
				if (this->retryUponError( res, *ct )) {
					return;
				}
			}		
			break;
		}

		case E_TERMINATED:
			// can happen (eg unSUBSCRIBE response, late retransmitted 2xx for INVITE)
			// or response to UPDATE we sent, while other side sent BYE in parallel
			TraceEx( "Dialog: response in TERMINATED state" );
			if ( IS_SUCCESS(r) && (method==M_INVITE)) {
				// For 2xx for INVITE, compensate for release() below (!)
				// not always, only for the initial INVITE (!)
				if ( res.getCSeqHeader().getSequenceNumber() == initialCSeq ) {
					if (this==original) {
						TraceEx( "### Preventing release() by stray 2xx" );
						this->addRef();
					}
				}
			}
			break;
		}

		// RFC4028 support, independent of state
		if ( IS_SUCCESS(r) && (method==M_INVITE||method==M_UPDATE) ) {
			this->processSessionTimerResponse( res );
		}
	} else {	// 100 trying
		// if ( method==M_INVITE && IS_SUCCESS(r) && (original==this) ) {
		//	ATOMIC_INC_NORET( &remainingCTs );	// keep dialog longer
		//}
	}
	
	// to app
	try {
		if (handler) handler->app.processResponse( res, p, ct, this );
		if (IS_FINAL(r)) this->release();
	} catch (...) {
		if (IS_FINAL(r)) this->release();
		throw;
	}
}

bool
DialogImpl::retryUponError( SIPResponse &res, ClientTransactionBase &ct )
{
	// to improve robustness: if there is a Retry-After, retry the request (e.g. 500)
	using RFC3261::RetryAfterHeader;
	RetryAfterHeader *retryAfter = (RetryAfterHeader*) res.getFirstHeader( H_RETRY_AFTER );
	if (retryAfter) {
		TxContext *t = ct.getRequestTx();
		if (t) {
			// send it again with a new CSeq, @todo honor Retry-After here (more general?)
			RxContext orig( *t );
			if (SIPParser::parseMessage( orig )) {
				SIPRequest &origReq = * (SIPRequest*) orig.msg;
				origReq.getFirstViaHeader().removeFromMessage();
				origReq.getCSeqHeader().setSequenceNumber( ATOMIC_INC( (int*) &localCSeq ) );
				
				// some copy&paste here...
				try {
					this->addRef();
					ClientTransactionBase &ct = getCT( origReq );
					ct.setDialog( *this );					
					ct.sendRequest( NULL, false );
					return true;
				} catch (...) {
					this->release();
					throw;
				}				

			}
		} else TraceEx( "request no longer available, cannot Retry-After" );
	} else {
		TraceEx( "no Retry-After" );
	}
	return false;
}

void
DialogImpl::processSessionTimerResponse( const SIPResponse &ok )
{
	// (for now) only do this when peer supports UPDATE
	if ((peerAllowedMethods & SIPMessage::UPDATE)==0) {
		TraceEx( "Not performing session timer: peer not allowing UPDATE" );
		return;
	}

	// If we sent an INVITE, the sessiontimer may still be running
	SIPStackImpl::instance->cancelTimer( m_sessionTimer );

	// look for Require: timer? or simply scan for Session-Expires only
	RFC4028::SessionExpiresHeader *sessionExpires = (RFC4028::SessionExpiresHeader*) 
		ok.getFirstHeader( H_SESSION_EXPIRES );

	// Also when UAS does not support it, perform refreshes ourselves
	if ( sessionExpires ) {
		this->m_bWeAreRefresher = sessionExpires->isRefresherUAC();

		// it may have been lowered by proxies
		this->m_uSEinterval = sessionExpires->getValue();
	} else if ( this->m_uSEinterval > 0 ) {
		this->m_bWeAreRefresher = true;
	} else return;
	
	// recomm: 1/2 interval (in ms), 2/3 if we're not refresher
	SIPStackImpl::instance->setTimer( m_sessionTimer, 
		m_uSEinterval * (m_bWeAreRefresher ? 500 : 666 ) );		
}

void
DialogImpl::sessionTimer( void *p )
{
	// Could use dynamic_cast, but that requires RTTI
	DialogImpl* _this = static_cast<DialogImpl*>( p );
	_this->onSessionTimer();
}

void
DialogImpl::onSessionTimer()
{
	TraceEx( "onSessionTimer state=%d", state );

	// for now, only do update (which peer must support)
	// could measure RTT here
	if (state==E_CONFIRMED||state==E_CONFIRMED_STABLE) try {
		TraceEx( "SessionTimer(%p) refs=%d", this, this->refcount );
		if (m_bWeAreRefresher) {
			if (peerAllowedMethods & SIPMessage::UPDATE ) {
				this->sendRequest( M_UPDATE, E_TRANSACTION_STATEFUL, NULL, "" );
			} else {
				TraceEx( "Session timer but UPDATE not supported, @todo reINVITE" );
			}
		} else {
			TraceEx( "No succesful session refresh received, ending session" );
			this->end( 2000, "Session timer expired" );
		}
		// wait for OK to re-set session timer
	} catch (...) {
		this->end(0, "Error in session timer processing" );
	}
}


void 
DialogImpl::endEarlyDialogs( bool is2xx )
{
	switch (state)
	{
	case E_POOLED:
		assert(0);
		return;

	case E_EARLY_CALLER:
		changeStateAtomic(E_EARLY_CALLER,E_TERMINATED);
		break;

	case E_CONFIRMED:
		changeStateAtomic(E_CONFIRMED,E_CONFIRMED_STABLE);
		break;
	}

	this->freeTX();	// release ACK
	ioACK = 0;

	// Typically called on the original dialog, but can be on forked children
	// (when error response is received on them first)
	//
	// The original dialog is terminated/reused by the error response to the ICT
	for ( DialogImpl *d = original; d; d=d->forked ) {	
		// excluding 'this'
		
		if ( d!=this ) {
			// RACE condition with incoming responses
			E_STATE old = d->changeStateAtomic( E_EARLY_CALLER, E_TERMINATED);
			// For received 2xx, only the original dialog refcount is upped
			if ( old == E_EARLY_CALLER /* not: || is2xx */ ) {
				// Very unlikely that the other side still has state; scenario with forking and
				// CANCEL in time, resulting in 487 that is blocked is much more likely
				// So dont send BYE here
				d->release();
			}
		}
	}
}

void
DialogImpl::onLocalAddressChange( const SIPTxPointImpl &t, const char* newIP )
{
	// re-serialize, then update (buf starts with CRLF)
	ContactHeader localContact( string(localcontactbuf,localContactSize) );
	if ( !localContact.getURI().isGRUU() ) {
		localContact.getURI(true).setHost( newIP );	// not when GRUU is used!

		// Dont serialize directly to localcontactbuf; may overwrite URI parameters!
		char tempcontactbuf[ sizeof(localcontactbuf) ];
		localContactSize = localContact.serialize( tempcontactbuf, sizeof(localcontactbuf) );
		// assert( tempcontactbuf[0] != ',' );
		::memcpy( localcontactbuf, tempcontactbuf, localContactSize );
		localContact = ContactHeader( string(localcontactbuf,localContactSize) );
	}

	// TODO: dont sent reINVITE while another one is pending!
	switch (this->initialRequest)
	{
	case M_INVITE:
		if ( peerAllowedMethods & SIPMessage::UPDATE ) {
			this->sendRequest( M_UPDATE, E_TRANSACTION_STATEFUL | E_MEASURE_RTT, 0, string("") );

		// Allow peer to say 'no INVITE' in 1xx response 
		} else if ( peerAllowedMethods & SIPMessage::INVITE ) {	
			TraceEx( "TODO: reINVITE" );
			assert(0);
		} else {
			TraceEx( "Not updating remote peer: no allowed method" );
		}
		break;

	case M_SUBSCRIBE:
		if ( SubscriptionImpl *s = subscription) {
			// we can do : reSUBSCRIBE when appropriate
			// XXX Should go via app, in case of body?
			// s->refresh( 0, string() );
			s->onIPAddressChange();
		}
		break;

	case M_NOTIFY:
		if ( NotificationImpl *n = notification) {
			/// Should go via app, for body & extension time
			n->onIPAddressChange();
		}
		break;

	case M_REGISTER:
		// Happens when called from RegistrationImpl::onLocalAddressChange, ignore
		// reREGISTER is sent there
		break;

	default:
		assert(0);
	}
}

/**
 * Called for UAC to send a new *request* containing the credentials
 */
ClientTransaction&
DialogImpl::sendChallengeResponse( const SIPResponse &challenge, const TxContext &challengedTX ) 
	throw (IOException,ProtocolException,InsufficientMemoryException,InvalidCredentials)
{
	TraceEx( "Dialog(%p) sendChallengeResponse refcount=%d", this, refcount );

	// XXX Only 1 challenge in parallel within dialog, not multiple
	assert( handler );

	if (!handler) throw ProtocolException( SERVER_INTERNAL_ERROR, "Missing handler" );

	// XXX Only takes the top challenge, not supporting multiple (yet)
	TOKEN t = challenge.getStatusCode()==UNAUTHORIZED 
		? H_WWW_AUTHENTICATE : H_PROXY_AUTHENTICATE;
	AuthenticationHeaderBase *auth = (AuthenticationHeaderBase*) 
		challenge.getFirstHeader( t );

	// for IMS, 407 without auth means registration required...
	if ( auth==0 && challenge.getStatusCode() == PROXY_AUTHENTICATION_REQUIRED ) {
		throw IMSNotRegisteredException();
	}

	AuthData d;

	// application may need this?
	// d.ch.uri = &altered->getRequestURI();

	if ( auth && auth->parse( d.ch ) && d.ch.isSupported() 
		&& handler->onChallenge( d.ch, d.cr ) ) {

		// First check for re-tried credentials
		// Alt: maintain hash of credentials + method(!)
		unsigned h = d.cr.password.hash() 
				   + challenge.getCSeqHeader().getMethod().hash();

		// Need to include the realm 
		h += d.ch.realm.hash();

		// Note: This does not distinguish between proxy challenge and 
		// UAS challenge.
		if (lastCredentialsHash == h) {	// could do this atomically
			this->state = E_TERMINATED;
			// this->reuse();	exception caugth in DialogLayer -> onResponseProcessed called
			LOG( E_LEVEL_FINE, E_DIALOG | E_LOG_STACKTRACE,
				"Not retrying failed credentials" );
			throw InvalidCredentials();
		}
		lastCredentialsHash = h;
		
		// Note: quite large object here...
		RxContext original( challengedTX );
		if (SIPParser::parseMessage( original ) == challenge.getCSeqHeader().getMethodToken() ) {
			SIPRequest *altered = (SIPRequest*) original.msg;
			altered->removeHeader( altered->getFirstViaHeader() );

			/* If not within a dialog, create new from tag?
			 * No: RFC... with examples shows this, but is not normative
			 */

			// Generate cnonce *before* calculating response! it's included
			// RFC2617: MUST be specified if client sends 'qop', which
			// MUST be one of the values offered by the server. So if
			// server sends no 'qop', client MUST NOT add 'cnonce'
			unsigned buf[4];
			if (d.ch.qop_options.isValid()) {
				d.cr.cnonce = generateNonce( buf );
			} else {
				// older server: don't add qop either
				d.cr.qop = string::INVALID;
			}

			util::md5::digest_t HA1;
			calcHA1( HA1, d.cr.user, d.ch.realm, d.cr.password );
			if ( d.ch.isMD5Session() ) {
				d.cr.createMD5SessionKey( string((char*)HA1,16), d.ch, HA1 ); 
			}
			
			// need the method + URI for this
			if (calcAuthResponse( HA1, d.ch.nonce, d.cr.qop, d.cr.nonceCount, d.cr.cnonce,
				altered->getMethod(), altered->getRequestURI(), altered->getBody(), 
				d.cr.response, false )) {

				// TODO Currently, supporting only a single challenge. 
				// In theory there could be many, mix of proxy and UAS challenges
				AuthorizationHeader ah( t == H_WWW_AUTHENTICATE
					? H_AUTHORIZATION : H_PROXY_AUTHORIZATION, d );
				altered->appendHeader( ah );

				// For INVITE, need to include same credentials in ACK! Save for later
				enum { AUTH_SIZE = 300 };
				if ( altered->getMethodToken() == M_INVITE ) {
					if (!this->authorization) authorization = new char[AUTH_SIZE];
					int len = ah.serialize( authorization, AUTH_SIZE-1 );
					if (len>=0 && len<AUTH_SIZE) authorization[len] = 0;
				}

				altered->getCSeqHeader().setSequenceNumber( 
					ATOMIC_INC( (int*) &localCSeq ) );

				// !! Update initial CSeq if initial INVITE is challenged
				// Scenario: INVITE -> fork -> challenge -> INVITE -> fork -> 100rel
				// The PRACK of the forked dialog needs to get the right CSeq number!
				if ( this->state < E_CONFIRMED ) {
					this->initialCSeq = localCSeq;
				}

				try {
					this->addRef();
					ClientTransactionBase &ct = getCT( *altered );
					ct.setDialog( *this );					
					ct.sendRequest( NULL, false );
					// SIPStackImpl::instance->onTxComplete( *tx );	// must be after sendRequest!
					return ct;
				} catch (...) {
					this->release();					
					throw;
				}				
			} else {				
				throw ProtocolException( INVALID, "Unsupported challenge scheme/alg" );
			}
		}
	} else {
		TraceEx( "Parse error during authentication, or app provided no credentials" );
	}
	throw ProtocolException( INVALID, "Parse error or no credentials" );
}

bool
DialogImpl::verifyAuthenticationInfo( const SIPResponse &ok_res )	// called by UAC
	throw (ProtocolException)
{
	if (!IS_SUCCESS( ok_res.getStatusCode() )) 
		throw ProtocolException( INVALID, "Not a 2xx response" );

	if (authorization) {

		// Find Auth-Info
		AuthenticationInfoHeader *aih = (AuthenticationInfoHeader *) 
			ok_res.getFirstHeader( H_AUTHENTICATION_INFO );
		if (!aih) return true;

		AuthInfoData his;
		if (!aih->parse( his )) {
			TraceEx( "Failure in parsing Auth-Info" );
			return false;	// or throw ParseException?
		}

		// re-parse our own response, some overhead here. If MD5-sess was used, it is still here
		AuthorizationHeader ah( authorization );
		AuthData my;
		ah.parse( my );

		// Get credentials from app again (could cache these...)
		if (!handler->onChallenge( my.ch, my.cr )) return false;

		// No need to compare cnonce etc, just calc digest
		// Take the qop from the Auth-Info!
		URI uri( my.ch.domain );
		util::md5::digest_t HA1;
		calcHA1( HA1, my.cr.user, my.ch.realm, my.cr.password );
		if ( my.ch.isMD5Session() ) {
			my.cr.createMD5SessionKey( string((char*)HA1,16), my.ch, HA1 );
		}
		return calcAuthResponse( HA1, my.ch.nonce, his.qop, his.nonceCount, his.cnonce, 
			string(""), uri, ok_res.getBody(), his.responseAuth, true );
	}
	TraceEx( "Warning: cannot verify Authorization-Info (authorization==null)" );
	return false;
}

// virtual
bool
DialogImpl::isActive() const throw()
{
	return state==E_CONFIRMED || state==E_TERMINATING || state==E_CONFIRMED_STABLE;
}

// virtual, overridden by RegistrationImpl
// XXX TODO 'cb' parameter not really used, remove it
void 
DialogImpl::onCTError( ClientTransactionBase &cb ) throw()
{
	assert( state != E_POOLED );
	assert( refcount>0 );

	// Treat this as if 503 response was received, ie duplicate onResponse logic

	TraceEx( "Dialog(%p) onCTError %p decrementing %d state=%d...", 
		this, &cb, refcount, state );		

	SIPMessage::TYPE method = cb.getMessageType();
	// response == 503
	switch (state)
	{
	case E_NULL:
	case E_TRYING:
	case E_CHALLENGED:
	{
		// error response -> reuse now?
		E_STATE cur = state;
		if (changeStateAtomic(cur,E_TERMINATED) == cur) {

			if (method==SIPMessage::SUBSCRIBE) {					
				if (subscription) subscription->onCTError( cb );
			} else if (method==SIPMessage::NOTIFY) {
				// could happen when NOTIFY is challenged?
				if (notification) notification->onCTError( cb );
			}
		}
		break;
	}

	case E_EARLY_CALLER:
		// Assume its a timeout, terminate the dialog
		// this->end(0);
		this->endAsync();
		break;

	case E_PROCEEDING:	// i.e. 1xx without to-tag received, should not occur
		assert(0);	
		break;

	case E_EARLY_CALLEE:	// e.g. UPDATE
		// Assume its a timeout
		// this->end(0);
		this->endAsync();
		break;

	case E_CONFIRMED:	
	{
		switch ( method )
		{
		case SIPMessage::SUBSCRIBE:
		case SIPMessage::REFER:		/// @todo handle REFER
			if (subscription) {
				subscription->onCTError(cb);
				changeStateAtomic(E_CONFIRMED,E_TERMINATED);
			}
			break;

		case SIPMessage::NOTIFY:
			if (notification) notification->onCTError(cb);
			// Dont reuse upon NOTIFY response, but upon sending NOTIFY w/terminated
			break;

		case SIPMessage::BYE:
			if (initialRequest == M_INVITE ) {
				changeStateAtomic(E_CONFIRMED,E_TERMINATED);
			}
			break;
		
		default:
			// see RFC3261: upon 408 or no response, UAC will terminate the dialog
			TraceEx( "CT error, assuming timeout/no response -> terminate dialog" );
			// this->end(0);
			this->endAsync();
		}			
		break;
		}	// switch (method )

	case E_CONFIRMED_STABLE:	// only INVITE dialogs
		if ( method == SIPMessage::BYE && initialRequest == M_INVITE ) {
			// Should not occur: when we send BYE, we switch to E_TERMINATING state
			assert(0);
			changeStateAtomic(E_CONFIRMED_STABLE,E_TERMINATED);
		} else if ( (method == SIPMessage::UPDATE) && m_bWeAreRefresher ) {
			TraceEx( "Assuming session-timer timeout, ending dialog(%p)", this );
			this->endAsync();
		}
		break;

	case E_TERMINATING:
		// After a CANCEL (onCancel), method==INVITE
		if ( (method == SIPMessage::BYE || method == SIPMessage::INVITE) 
				&& initialRequest == M_INVITE ) {				
			// Needed for 401/407 responses: dont kill dialog yet
			// otoh: this allows bad peers to keep us from cleaning up!
			changeStateAtomic(E_TERMINATING,E_TERMINATED);
		} else if ( method == SIPMessage::SUBSCRIBE ) {
			if (subscription) {
				subscription->onCTError( cb );
				changeStateAtomic(E_TERMINATING,E_TERMINATED);
			}
		} else if (method == SIPMessage::NOTIFY) {
			if (notification) notification->onCTError( cb );
		}
		break;

	case E_TERMINATED:
		// can happen, ignore?
		TraceEx( "Dialog: error in TERMINATED state, refcount=%d", refcount );
		break;
	}

	this->release();
}

void 
DialogImpl::onSTError( ) throw()
{
	// UAS side: report error to forked dialogs too, if any (only happens for B2BUA applications)
	if ( DialogImpl *f = this->forked) {
		f->onSTError();
	}

	//
	// call this async from some other thread, this may include
	// a DNS lookup which blocks the timer thread!
	//
	// this->end(0);	// may throw IOException! when DNS lookup fails
	if ( state < E_TERMINATING ) {
		// Only do this when needed; the dialog may already be terminated 
		// (eg non-2xx response sent for initial INVITE, and then a timeout occurs on that ST)
		LOG( E_LEVEL_TRACE, E_DIALOG, "ending Dialog(%p) on ST error", this );
		this->endAsync();
	}
}

DialogImpl* 
DialogImpl::getForked( const string& toTag )
{
	for( DialogImpl *f = this; f; f = f->forked ) {
		if ( f->getRemoteTag().equalsIgnoreCase( toTag ) ) {
			return f;
		}
	}
	return this;
}

}}	// namespace

#include "StdAfx.h"
#include "DialogLayerImpl.h"
#include "../transaction/ClientTransactionBase.h"
#include "../transaction/ServerTransactionBase.h"

namespace SIP { 

// static 
SIPDialogLayer& 
SIPDialogLayer::createInstance( SIPDialogUser &user, unsigned maxDialogs )
{
	return * new impl::DialogLayerImpl( user, maxDialogs );
}
	
namespace impl {

DialogLayerImpl::DialogLayerImpl( SIPDialogUser &a, unsigned maxD )
: app(a), maxDialogs(maxD)
{
	/// @todo as tags, could simply use index into this array! Not random, but works
	dialogs = new DialogImpl[ maxD ];

	for (unsigned d=0; d<maxD; ++d) {
		pool.push( &dialogs[d] );
	}
}

DialogLayerImpl::~DialogLayerImpl()
{
	delete [] dialogs;
}

// TODO: do proxy apps also need this? true proxies not....

// virtual 
util::string 
DialogLayerImpl::generateCallID( unsigned buf[8], const string& host ) const
{
	unsigned *u = (unsigned*) buf;
	unsigned hash = SIPStackImpl::instance->nextRandom();
	u[0] = (hash & 0x0F0F0F0F) | 0x60606060;
	u[1] = ((hash>>4) & 0x0F0F0F0F) | 0x60606060;

	char *p = (char*) buf;
	if (host.isValid()) {		
		p[8] = '@';
		unsigned n = host.getAsCStr( &p[9], 32-9 );
		return string( p, 9 + n );
	} else {
		return string( p, 8 );
	}
}

// virtual 
Registration& 
DialogLayerImpl::doRegister( 
	const URI& registrar,
	const URI& fromAoR,
	const URI& toAoR,
	Param *contactParams,
	Header *additionalHeaders,
	SIPTxPoint &tx, const string& contactUser ) 
	throw (IOException,InsufficientMemoryException,ProtocolException)
{
	// Could provide a displayname if needed
	URI u = tx.getURI( registrar.isSecure() );
	u.setUser( contactUser );
	RFC3261::ContactHeader contact( string::INVALID, u );	// transport set to same as registrar below
	
	for (int n=0; n<MAX_REGS; ++n) {
		if (!registrations[n].isActive()) {
	
			// outbound support: add reg-id (@todo only if +sip.instance is provided?)
			char id[2];
			id[0] = (char)(n + '1');	// don't use '0' as reg-id
			id[1] = 0;
			Param regId( "reg-id", id, Param::E_NONE, contactParams );	
			TraceEx( "Selected: %.*s", regId.getValue().getLength(), regId.getValue().getChars() );
			contact.addParameter( regId );			

			// For MS Exchange SIP
			// Param proxy( "proxy", "replace", false, &regId );
			// contact.addParameter( proxy );

			Param tcp( "transport", "tcp" );
			if ( registrar.getTransportParam().equalsIgnoreCase("tcp") ) {				
				// Assumption: want the contact on TCP when registering over TCP
				contact.getURI().setTransportParam( tcp );
			}
			registrations[n].sendRegistrationRequest( registrar, fromAoR, 
				toAoR, contact, additionalHeaders, *this, tx );
			return registrations[n];			
		}
	}	
	throw InsufficientMemoryException( "Max registrations exceeded" );
}

inline DialogImpl& 
DialogLayerImpl::getNewDialog() 
	throw (InsufficientMemoryException)
{
	DialogImpl *d = (DialogImpl*) pool.pop();
	if (d) {
		return *d;
	} else throw InsufficientMemoryException( "Not enough dialog resources" );
}

// virtual
Dialog&
DialogLayerImpl::getNewDialog( ClientTransaction &ct, const URI& localContactURI,
							  Transport::TRANSPORT t )
	throw (InvalidArgumentException,InsufficientMemoryException)
{
	DialogImpl &d = this->getNewDialog();
	try {
		URI u = localContactURI.isValid() 
			? localContactURI	// e.g. GRUU
			: ((ClientTransactionBase&) ct).getTransceiver().getURI( t == Transport::TLS_TCP );

		RFC3261::ContactHeader localContact( string::INVALID, u );
		Param transport( "transport", Transport::toString(t) );
		if (!localContactURI.isGRUU()) switch (t)
		{
		case Transport::TCP:
		case Transport::SCTP:
			localContact.getURI().setTransportParam( transport );
			break;

		case Transport::TLS_TCP:
			localContact.getURI().setScheme( URI::SIPS );
			break;
		}
		d.initUAC( (ClientTransactionBase&) ct, *this, localContact );
		return d;
	} catch (...) {
		d.reuse(false);
		throw;
	}
}

// virtual
Dialog&
DialogLayerImpl::getNewDialog( ServerTransaction &st, 
							  const URI& localContactURI, Transport::TRANSPORT t )
	throw (InvalidArgumentException,InsufficientMemoryException,
			ParseException,BadRequest,NeedMoreBufferException)
{
	DialogImpl &d = this->getNewDialog();
	try {
		URI u = localContactURI.isValid() 
			? localContactURI	// e.g. GRUU
			: ((ServerTransactionBase&)st).getTransceiver().getURI( t == Transport::TLS_TCP );
		RFC3261::ContactHeader localContact( string::INVALID, u );
		Param transport( "transport", Transport::toString(t) );
		if (!localContactURI.isGRUU()) switch (t)
		{
		case Transport::TCP:
		case Transport::SCTP:
			localContact.getURI().setTransportParam( transport );
			break;

		case Transport::TLS_TCP:
			localContact.getURI().setScheme( URI::SIPS );
			break;
		}
		d.initUAS( (ServerTransactionBase&) st, *this, localContact );
	} catch (...) {
		d.reuse(false);
		throw;
	}
	return d;
}

// virtual 
ClientTransaction& 
DialogLayerImpl::handleChallenge( const ClientTransaction &ct, const SIPResponse &res_40x ) 
	throw (IOException,ProtocolException,InsufficientMemoryException,InvalidCredentials)
{
	assert( ct.getRequestType() != SIPMessage::PUBLISH );
	
	ClientTransactionBase &ctb = (ClientTransactionBase&) ct;
	DialogImpl* d = (DialogImpl*) ctb.getDialog();
	if (d) {
		return d->sendChallengeResponse( res_40x, *ctb.getTX() );
	} else throw ProtocolException( SERVER_INTERNAL_ERROR, "No dialog available" );	
}


// virtual 
Publication& 
DialogLayerImpl::publish( const URI& resource, const URI& fromAoR, const URI& toAoR,
		SIP::LooseRouteHeader &serviceRoute, RFC3265::EventHeader &event,
		const util::string& contentType, const util::string &body, PublisherHandler &h,
		SIPTxPoint &tx, unsigned expiration ) 
		throw (IOException,InsufficientMemoryException,ProtocolException)
{
	publication.doInitialPublish( resource, fromAoR, toAoR, serviceRoute, event, contentType,
		body, expiration, h, *this, tx );
	return publication;
}

void
DialogLayerImpl::processRequest( SIPRequest &req, SIPTxPoint &tx )
{
	// Here: do a reasonable syntax check first!

	// check if SIP version OK (case insensitive)
	if (!req.getSIPVersion().equalsIgnoreCase("SIP/2.0")) {
		tx.sendErrorResponse( VERSION_NOT_SUPPORTED, string::INVALID, 0, req, 0 );
		return;
	}

	// reasonable syntax check: let's verify CSeq first (even if one says "ACK")
	if ( !req.getMethod().equals( req.getCSeqHeader().getMethod() ) ) {
		tx.sendErrorResponse( BAD_REQUEST, "CSeq method mismatch", 0, req, 0 );
		return;
	}


	DialogImpl *dialog = this->findByRequest( req );
	if (dialog) {
		// this assigns a new st, RFC3261 states "call stateful 
		// implies trans stateful"?
		dialog->onRequest( req, tx, app );	// this calls app
	} else if ( req.getType() & SIPMessage::IN_DIALOG ) {
		// BYE/NOTIFY/PRACK/UPDATE must be in dialog, CANCEL must match st
		/// @todo: Unsollicited NOTIFY (config option)
		tx.sendErrorResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, string::INVALID, 0, req, 0 );
	} else if ( req.getType() != SIPMessage::ACK ) {

#ifdef CHECK_MERGED_REQUESTS
		// RFC3261 section 8.2.2.2 : check for merged INVITE requests
		if ( req.getType() == SIPMessage::INVITE && !req.getToHeader().hasTag() ) {
			
			RxContext *rx = SIPTxPointImpl::getRXContext( req );
			assert( rx && rx->iopoint );
			
			if ( rx->iopoint->isMergedRequest( req ) ) {
				tx.sendErrorResponse( LOOP_DETECTED, "Merged request", 0, req, 0 );
				return;
			}
		}
#endif

		//
		// Note: INVITE/SUBSCRIBE/REFER w/ to-tag should also match, but application may decide
		// (in case of failover scenarios)
		//
		app.processRequest( req, tx );
	} else {
		LOG( E_LEVEL_WARNING, E_DIALOG, 
			"Dropping out-of-dialog ACK" );
	}
}

/**
 * Response processing
 *
 * This reads the following response parts, in order:
 * 1. top via branch	- findCT
 * 2. CSeq method		- findCT, and later dialog onResponse
 * 3. From tag			- findByResponse [ needed for forked 2xx responses ]
 * 4. Call ID			- findByResponse, idem
 * 5. Status code		- CT onResponse, dialog onResponse
 */
void
DialogLayerImpl::processResponse( SIPResponse &res, SIPTxPoint &tx, 
								 ClientTransaction *ct )
{
	ClientTransactionBase* ctb = (ClientTransactionBase*) ct;


	// Try to find a dialog for responses sent in a dialog but without transaction
	// XXX good idea? duplicate 2xx to INVITE thus end up at the dialog...
	// But they may have different to-tags, and should cause forked instances then!
	// d = this->findByResponse( res );
	if ( ct ) {
		DialogImpl *d = (DialogImpl*) ctb->getDialog();

		// prevent passing upon shutdown
		if ( !SIPStackImpl::isShuttingDown() ) {
			if (d) {
				d->onResponse( res, tx, ctb );
			} else {

				// pass PUBLISH responses to publication
				if ( res.getCSeqHeader().getMethodToken() == M_PUBLISH ) {
					if (publication.onResponse( res, tx, ct )) return;
				}
				app.processResponse( res, tx, ct, 0 );
			}
		} else {
			TraceEx( "SHUTDOWN, not passing response to app" );
		}
	} else {
		TraceEx( "No CT match, ignoring response..." );
	}
}

// virtual 
void 
DialogLayerImpl::processCancel( ServerTransaction &inviteSt, SIPTxPoint& rx )
{
	// 200 OK for CANCEL already sent

	// !!Important: check if there is a dialog!
	Dialog *dialog = ((ServerTransactionBase&)inviteSt).getDialog();
	if (dialog) {
		// Should cause a call to app.onDialogEnded
		dialog->sendResponse( REQUEST_TERMINATED, inviteSt.getRequest(), &inviteSt );
	} else {
		rx.sendErrorResponse( REQUEST_TERMINATED, string::INVALID, 0,
			inviteSt.getRequest(), &inviteSt );
	}
}

// virtual
void
DialogLayerImpl::processError( E_ERROR e, void *data )
{
	// timeout / tx failure of REGISTER is handled in RegistrationImpl

	app.processError( e, data );
}

// virtual
unsigned
DialogLayerImpl::onShutdown( bool deleteNow )
{
	if (deleteNow) {
		delete this;
		return 0;	// dont wait
	} else {

		TraceEx( "### dialogs: endAll" );
		bool byeSent = false;
		try {
			for (unsigned d=0; d<maxDialogs; ++d) {
				byeSent |= dialogs[d].end( 2000 );
			}
		} catch (...) {
			TraceEx( "Exception while ending dialogs" );
		}
		try {
			for (int r=0; r<MAX_REGS; ++r) {
				// need some time here, even more for non-default T1
				byeSent |= registrations[r].end( 32000 );
				// when the above call returns, another thread must cleanup still. So wait 3 secs
			}
		} catch (...) {
			TraceEx( "Exception while ending registrations" );
		}
		return byeSent ? 3000 : 0;	// only wait if BYE / REGISTER was sent
	}	
}

DialogImpl*
DialogLayerImpl::find( const string &callid, const string &tag ) const
{
	// Incoming requests: use to-tag
	// Incoming responses: use from-tag
	//
	// no tag or small tag -> no match (in particular for to.tag)
	unsigned buf[4];	// must match DialogImpl::tagbuf
	if (tag.getLength()==sizeof(buf)) {
		
		// avoid alignment issues on WinCE		
		::memcpy( buf, tag.getChars(), sizeof(buf) );
		unsigned id = Scan::ascii2u( buf );
		unsigned index = Scan::ascii2u( &buf[2] ) ^ id;		// xor to hide regularity
		if (index<maxDialogs) {
			return dialogs[index].checkMatch( callid, id );
		} else {
			TraceEx( "Error: index out of range: %u", index );
		}
	} // tag==0 : retransmitted INVITE could create new dialog, could guard for that here
	return 0;
}

// virtual 
void 
DialogLayerImpl::handleReplaces( ServerTransaction &ist, const RFC3891::ReplacesHeader &replaces ) const
	throw (ProtocolException)
{
	//
	// to-tag is compared with local tag, from-tag with remote
	// Note: can be the first of some forked dialogs
	//
	DialogImpl *d = this->find( replaces.getValue(), replaces.getToTag() );
	
	// Handle forked dialogs
	if (d) d = d->getForked( replaces.getFromTag() );

	/// @todo match 'tag=0' with missing (null) tag for backwards compatibility
	if (d && d->isReplaceable() ) {
		// confirmed or early, initiated by us
		if ( replaces.earlyOnly() ) {
			if ( d->isEarlyUAC() ) {
					/// @todo obtain the first ICT, CANCEL it
					G_SIPResponse ni( NOT_IMPLEMENTED, ist.getRequest() );
					ist.sendResponse( ni );
					throw ProtocolException( INVALID, "@todo CANCEL" );
				} else {
					G_SIPResponse bh( BUSY_HERE, ist.getRequest() );
					ist.sendResponse( bh );
					throw ProtocolException( INVALID, "Not an early dialog" );
				}
			} else {
				// at this point: matching dialog, end it
				// d->end(0);	// put in separate thread
				d->endAsync();
			}
	} else {
		G_SIPResponse ctne( CALL_OR_TRANSACTION_DOES_NOT_EXIST, ist.getRequest() );
		ist.sendResponse( ctne );
		throw ProtocolException( INVALID, "No matching dialog for replaces" );
	}
}

// virtual 
Dialog* 
DialogLayerImpl::findDialogToJoin( const RFC3911::JoinHeader &join ) const
{
	// could put more RFC3911 logic here, e.g. send 481, 603 etc.

	DialogImpl *d = this->find( join.getCallID(), join.getToTag() );
	if (d) {
		d = d->getForked( join.getFromTag() );
		if (d && d->initialRequest == M_INVITE) return d;
	}
	return 0;
}

DialogImpl&
DialogLayerImpl::getForked( SIPRequest &notify, DialogImpl &original )
{
	assert( notify.getType() == SIPMessage::NOTIFY );

	DialogImpl &d = getNewDialog();
	d.initForked( notify, original );
	return d;
}

DialogImpl& 
DialogLayerImpl::getForked( const SIPResponse &ok_or_1xx, DialogImpl &original )
{
	DialogImpl &d = getNewDialog();
	d.initForked( ok_or_1xx, original );
	return d;
}

void 
DialogLayerImpl::release( DialogImpl &d )
{
	assert( d.state == DialogImpl::E_POOLED );
	assert( d.noRefsLeft() );
	pool.push( &d );
}

void 
DialogLayerImpl::onAddressChange( const SIPTxPoint &t, const char* oldIP, const char* newIP )
{
	for (unsigned d=0; d<maxDialogs; ++d) {
		switch (dialogs[d].state) {
			case DialogImpl::E_EARLY_CALLER:			// XX also early ones?
			case DialogImpl::E_EARLY_CALLEE:			// XX also early ones?
			case DialogImpl::E_CONFIRMED:
			case DialogImpl::E_CONFIRMED_STABLE:
				dialogs[d].onLocalAddressChange( (SIPTxPointImpl&) t, newIP);
		}
	}

	for (int r=0; r<MAX_REGS; ++r) {
		if (registrations[r].state == DialogImpl::E_CONFIRMED) {
			registrations[r].onLocalAddressChange( (SIPTxPointImpl&) t, oldIP, newIP);
		}
	}
}

// virtual 
bool 
DialogLayerImpl::getBackupAddress( SIPMessage::TYPE t, void *addr ) const
{	
	assert( t != SIPMessage::RESPONSE );

	SocketAddress *pAddr = (SocketAddress*) addr;

	// For CANCEL : dont do this (ACK to non-2xx : idem, but can't distinguish)
	// For REGISTER : yes (mainly to make unregister work) but check for duplicates afterwards
	if ( t != SIPMessage::CANCEL ) {
		for (int r=0; r<MAX_REGS; ++r) {
			if (registrations[r].isBackupRoute( *pAddr )) {
				LOG( E_LEVEL_INFO, E_DIALOG, "Found backup route for failover" );
				return true;
			}
		}
	}
	LOG( E_LEVEL_INFO, E_DIALOG, "No backup route found" );
	return false;
}

// virtual 
void 
DialogLayerImpl::onPublicAddressDiscovered( const char* ip, unsigned port )
{
	for (int r=0; r<MAX_REGS; ++r) {
		if (registrations[r].state == DialogImpl::E_CONFIRMED) {
			registrations[r].onPublicAddressDiscovered( ip, port );
		}
	}
}

unsigned
DialogLayerImpl::printResources( FILE *f, bool showDialogs )
{
	int used = maxDialogs - pool.getApproximateSize();
	::fprintf( f, " dialogs=%d(%d)", used, maxDialogs );
	used *= sizeof(DialogImpl);	// excl Notification / Subscription

	if ( showDialogs ) {
		for (unsigned d=0; d<maxDialogs; ++d) {
			DialogImpl &di = dialogs[d];
			if (di.state != DialogImpl::E_POOLED) {
				const string &tag = di.getRemoteTag(); 
				::fprintf( f, "\nd=%p remote-tag=%.*s state=%d orig=%d forks=%d wasForked=%d refs=%d", 
					&di, tag.getLength(), tag.getChars(), di.state, di.isOriginal(), 
					di.hasForks(), di.wasForked(), di.refcount );
			}
		}
	}
	return used;
}


}}	// namespace

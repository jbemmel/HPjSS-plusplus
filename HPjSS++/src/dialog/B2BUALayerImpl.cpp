#include "StdAfx.h"
#include "B2BUALayerImpl.h"
#include "../transaction/ClientTransactionBase.h"
#include "../transaction/ServerTransactionBase.h"

namespace SIP { 

// static 
B2BUALayer& 
B2BUALayer::createInstance( B2BUAUser &user, unsigned maxDialogs, bool s )
{
	return * new impl::B2BUALayerImpl( user, maxDialogs, s );
}

bool B2BDialog::setEnded( Dialog & ) throw() {
	// Needs to be atomic, else in rare cases 2 threads could receive 'true' and delete this
	return ATOMIC_INC( &ended ) == 2;
}

namespace impl {

B2BUALayerImpl::B2BUALayerImpl( B2BUAUser &a, unsigned maxD, bool s )
: m_hApp(a)
, m_hASide( SIPDialogLayer::createInstance( *this, s?maxD:maxD*2 ) )
, m_hBSide( s ? SIPDialogLayer::createInstance( *this, maxD ) : m_hASide )
{
	
}

B2BUALayerImpl::~B2BUALayerImpl()
{
	
}

// virtual 
void 
B2BUALayerImpl::shutdown( SIPStack &stack )
{
	class Helper : public SIPTransactionUser
	{
		SIPDialogLayer &m_hASide;
		SIPDialogLayer &m_hBSide;

		virtual void processRequest( SIPRequest& req, SIPTxPoint& rx ) {}
		virtual void processCancel( ServerTransaction &inviteSt, SIPTxPoint& rx ) {}
		virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
			ClientTransaction* ct ) {}
		virtual void processError( E_ERROR e, void *data ) {}

		virtual unsigned onShutdown( bool deleteNow ) { 
			unsigned n = m_hASide.onShutdown( deleteNow );
			if ( &m_hASide != &m_hBSide ) {
				m_hBSide.onShutdown( deleteNow );
			}
			return n;
		}

	public:
		inline Helper( SIPDialogLayer &a, SIPDialogLayer &b ) 
			: m_hASide(a), m_hBSide(b) {}
	} helper( m_hASide, m_hBSide );
	stack.shutdown( &helper );

	// cleanup 
	delete this;
}

// virtual 
unsigned 
B2BUALayerImpl::printResources( FILE *f, bool showDialogs ) const
{
	unsigned n = m_hASide.printResources( f, showDialogs );
	if ( &m_hASide != &m_hBSide ) {
		if (showDialogs) ::fprintf( f, "\n---- UAC side ----" );
		n += m_hBSide.printResources( f, showDialogs );
	}
	return n;
}

static void copyHeaders( const SIPRequest &from, SIPRequest &to ) 
{
	for ( Header *h = from.getHeaders(); h;  ) {
		switch (h->getType())
		{
		case H_FROM:
		case H_TO:
		case H_MAX_FORWARDS:
		case H_CALL_ID:
		case H_CSEQ:
		case H_ALLOW:
		case H_CONTACT:
		case H_CONTENT_LENGTH:
		case H_CONTENT_TYPE:
		case H_VIA:
		case H_ROUTE:
		case H_RECORD_ROUTE:
		case H_PRIVACY:
		case H_SUPPORTED:
		case H_REQUIRE:
		case H_SESSION_EXPIRES:
			h=h->getNext();
			break;

		default:
			Header *next = h->getNext();
			h->removeFromMessage();
			to.appendHeader( *h );

			TraceEx( "Copied header: %.*s", 
							h->getValue().getLength(), h->getValue().getChars() );

			h = next;
		}
	}
}

// virtual 
B2BDialog& 
B2BUALayerImpl::startNewB2BDialog( const URI &nextHop, ServerTransaction &st, 
		SIPTxPoint &tx, Header *extra, Transport::TRANSPORT t ) 
		throw (InvalidArgumentException,InsufficientMemoryException)
{
	SIPRequest &rq = st.getRequest();	// can be INVITE, but also others

	// don't use received From, tag is changed
	RFC3261::FromHeader b2buaFrom( rq.getFromHeader().getDisplayName(), 
		rq.getFromHeader().getURI() );

	Dialog &a = m_hASide.getNewDialog( st );
	unsigned callId[8];
	G_SIPRequest invite( rq.getMethodToken(), rq.getRequestURI(),
		b2buaFrom, rq.getToHeader(), m_hBSide.generateCallID( callId ), 
		rq.getCSeqHeader().getSequenceNumber()	// same CSeq
	);
	// forward body too, if any
	Header *ctt = rq.getFirstHeader( H_CONTENT_TYPE );
	if (ctt) {
		RFC3261::ContentTypeHeader *c = (RFC3261::ContentTypeHeader *) ctt;
		invite.setBody( c->getContentType(), rq.getBody() );
	}

	LooseRouteHeader route( nextHop );
	invite.prependHeader( route );

	// Apply privacy service if requested
	RFC3323::PrivacyHeader *priv = (RFC3323::PrivacyHeader*) rq.getFirstHeader( H_PRIVACY );
	if ( priv && priv->hasToken("header") ) {
		b2buaFrom.setDisplayName( "Anonymous" );
		b2buaFrom.setURI( URI( URI::SIP, "anonymous", "anonymous.invalid" ) );
	}

	RFC3261::AllowHeader allow( "ACK,BYE,CANCEL,INVITE,UPDATE,PRACK" );
	invite.appendHeader( allow );

	RFC4028::SessionExpiresHeader se( 60 );	// low, for testing
	invite.appendHeader( se );

	// More generically: copy all headers except specific ones
	copyHeaders( rq, invite );

	ClientTransaction &ict = tx.getNewClientTransaction( invite, &st );
	Dialog &b = m_hBSide.getNewDialog( ict );
	
	B2BDialog *b2b = new B2BDialog( a, b );
	a.setApplicationData( b2b );
	b.setApplicationData( b2b );

	// !! after setting b2b !!
	b.sendInitialRequest( ict );

	return *b2b;
}

// virtual 
void 
B2BUALayerImpl::sendInDialogRequest( ServerTransaction& st, SIPTxPoint& tx, 
		B2BDialog &b2b, Dialog &target, Header *extra ) 
		throw (IOException) 
{
	assert( target.getApplicationData() == &b2b );
	

	SIPRequest &req = st.getRequest();
	// problem: with BYE, end() cannot associate CT with ST, leaving ST hanging
	assert( req.getMethodToken() != M_BYE );

	// Interwork: copy authentication/authorization headers (anonymous? dont think so...)
	//more generic: copy all headers, except certain ones	
	for ( Header *h = req.getHeaders(); h;  ) {
		switch (h->getType())
		{
		case H_FROM:
		case H_TO:
		case H_MAX_FORWARDS:
		case H_CALL_ID:
		case H_CSEQ:
		case H_ALLOW:
		case H_CONTACT:
		// case H_CONTENT_TYPE: also copy
		case H_CONTENT_LENGTH:
		case H_VIA:
		case H_ROUTE:
		case H_RECORD_ROUTE:
		case H_SUPPORTED:	// ?? and require ??

		case H_SESSION_EXPIRES:	// added in DialogImpl::sendRequest
			h=h->getNext();
			break;

		default:
			Header *next = h->getNext();
			h->removeFromMessage();
			h->setNext( extra );
			extra = h;

			TraceEx( "Copied header: %.*s", 
				h->getValue().getLength(), h->getValue().getChars() );

			h = next;
		}
	}
	
	// @todo check that the dialog pair is there, may have terminated in parallel?
	target.sendRequest( req.getMethodToken(), 
		Dialog::E_TRANSACTION_STATEFUL,
		extra, req.getBody(), &st );	// BYE works ok?	@todo session timer interworking
}

// virtual 
void 
B2BUALayerImpl::processRequest( SIPRequest& req, SIPTxPoint& rx )
{
	m_hApp.processRequest( req, rx );
}

// virtual 
void 
B2BUALayerImpl::processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, Dialog &d )
{
	// Could also create ST here, instead of in B2B app. But app may challenge

	B2BDialog *b2b = (B2BDialog*) d.getApplicationData();
	if (b2b) {
		m_hApp.processInDialogRequest( req, rx, *b2b, d );
	} else {
		// In case req==BYE, could simply return OK
		rx.sendErrorResponse( GONE, "no B2B dialog", NULL, req, 0 );

		// If not BYE, should end the Dialog?
		d.end(0);
	}
}


// virtual 
void 
B2BUALayerImpl::processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, Dialog *d )
{
	if (ct&&d) {
		// get B2B context, may be null still (eg due to forking Dialog, app data not copied)
		B2BDialog *b2b = (B2BDialog*) d->getApplicationData();
		if (!b2b) {
			// Need to create a new A-side Dialog too! Else CSeq ordering fails			
			ServerTransaction *st = ct->getAssociatedServerTransaction();
			if (st) {
				// need to maintain link for eg ACK timeout for forked A-side Dialog
				// B2BDialog *fork = (B2BDialog*) ((ClientTransactionBase*) ct)->getDialog()->getApplicationData();

				// st->getDialog() and d2 are linked in DialogImpl
				Dialog &d2 = m_hASide.getNewDialog( *st );
				d->setApplicationData( b2b = new B2BDialog( d2, *d /*, fork */ ) );
				d2.setApplicationData( b2b );
			}
		}
		m_hApp.processResponse( res, rx, ct, b2b, d );
	} else {
		m_hApp.processResponse( res, rx, ct, 0, 0 );
	}
}

// virtual 
void 
B2BUALayerImpl::processACK( SIPRequest& ack, SIPTxPoint& rx, Dialog &d )
{
	B2BDialog *b2b = (B2BDialog*) d.getApplicationData();
	if (b2b) {
		m_hApp.processACK( ack, rx, *b2b, d );
	} else {
		TraceEx( "?? No b2b for Dialog=%p", &d );
	}
}

// virtual 
bool 
B2BUALayerImpl::onChallenge( const struct Challenge& challenge, ChallengeResponse &res )
{
	return false;
}

// virtual 
void 
B2BUALayerImpl::processError( E_ERROR e, void *data )
{
	if (data) switch (e)
	{
	case E_CT_TIMEOUT:
	case E_CT_ABORTED:
	case E_CT_TX_ERROR:
		{
		ClientTransactionBase *ct = (ClientTransactionBase*) data;
		Dialog *d = ct->getDialog();
		if (d) {
			// ct could be BYE transaction, but Dialog will avoid sending again
			d->end(0, "B2BUA Client transaction error");	
		}
		break;
		}

	/* No need for this: ServerTransactionBase::reportError triggers end
	case E_IST_ACK_TIMEOUT:	
	case E_ST_TX_ERROR:
	case E_ST_ABORTED:
		{
		ServerTransactionBase *st = (ServerTransactionBase*) data;
		Dialog *d = st->getDialog();
		if (d) {
			B2BDialog *b2b = (B2BDialog*) d->getApplicationData();
			// B2BDialog *fork = b2b ? b2b->getFork() : 0;
			d->end(0,"B2BUA Server transaction error" );

			// @todo optimize this
			// if ( fork ) fork->getDialogA().end( 0, "B2BUA Server transaction error (fork)" );
		}
		break;
		}
	*/

	}
	m_hApp.processError(e,data);	// pass on
}

// virtual 
bool 
B2BUALayerImpl::onDialogEnded( Dialog &ended )
{
	B2BDialog *b2b = (B2BDialog*) ended.getApplicationData(true);
	TraceEx( "onDialogEnded ended=%p b2b=%p", &ended, b2b );
	if (b2b) {
		Dialog &other = b2b->getOtherSide(ended);

		if ( b2b->setEnded( ended ) ) {
			m_hApp.onB2BDialogEnded( *b2b );
			((DialogImpl&) other).finishCleanup();
			TraceEx( "Freeing b2b=%p (ended=%p)", b2b, &ended );
			delete b2b;
			return true;
		} else {

			// In case 'ended' was an early Dialog, need this!
			try {
				other.end( 0, "B2BUA other leg ended" );
			} catch (...) {

			}

			return false;	// cleanup done by finishCleanup() above
		}
	} else {
		// return false;	// avoid duplicate cleanup?
		return true;
	}
}

}}	// namespace

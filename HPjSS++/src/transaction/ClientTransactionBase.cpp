#include "StdAfx.h"
#include "ClientTransactionBase.h"
#include "SIPResponse.h"
#include "RFC3261_Headers.h"
#include "SIPStack.h"
#include "../parser/SIPParser.h"
#include "../parser/Scan.h"
#include "ServerTransactionBase.h"
#include "../dialog/DialogImpl.h"

namespace SIP { namespace impl {

ClientTransactionBase::ClientTransactionBase( timerFunc retransCallback )
: TransactionBase( /*s*/ ), retransmissionTimer(retransCallback,this)
, req(0), txPoint(0), id(0), txTime(0)
{
}

/**
 * Called after added to table -> responses may come in now!
 * Perhaps better to do this before adding then?
 *
 * Although we haven't sent anything yet, so responses "should not" come
 */
void
ClientTransactionBase::setRequest( SIPRequest &r, ServerTransactionBase *stb, 
								  SIPTxPointImpl &t )
{
	assert( state == UNDEFINED );
	TraceEx( "re-initializing ct=%p", this );

	this->req = &r;
	this->txPoint = &t;		// needed for transaction timing

	// Keep the message type too
	this->msgtype = r.getType();

	if (stb) {
		this->st = stb;
		
		/// @todo Synchronize!
		stb->addCT( this );

		// TraceEx( "CT(%p): ST set to %x", this, stb );
	}
}

TxContext&
ClientTransactionBase::doSendRequest( Param *viaParams ) 
	throw (IOException,NeedMoreBufferException,
			ParseException,InvalidArgumentException)
{
	assert( req );
	assert( txPoint );

	// At this point: "register" in the state table (generate ID)
	this->registerID();	// XXX Problem for CANCELs: branch must be same as INVITE!

	// Safe a copy, to avoid a RACE with the response (in setting req to 0)
	SIPRequest* r = req;
	req = 0;	// After transmission, the request may become invalid (unless ST holds it)

	// Protection against onTXComplete, no longer needed?
	// addRef();
	
	// Need to prepend Via-cookie to id
	unsigned viaBranch[4+2*(sizeof(void*)/sizeof(unsigned))];
	string branch = this->generateBranch( viaBranch );
		
	try {
		TxContext &txc = getTransceiver().sendRequestTX( *r, branch, viaParams, this );
		this->io = txc.iopoint;
		return txc;
	} catch (...) {
		assert( this->id != 0 );

		this->tx = 0;	// already freed

		// e.g. TX buffer to small or unable to connect (TCP)
		// treat as synchronous transport error, abort

		SIPStackImpl::instance->cancelTimer( retransmissionTimer );
		this->unregister();

		// subclasses are responsible for final cleanup, some overhead in throwing/catching
		throw;
	}
}

void 
ClientTransactionBase::doReuse() {

	// For debugging, keep it
	assert( req==0 );
	assert( id==0 );

	TransactionBase::doReuse();
	if (st) {
		bool ctRemoved = ((ServerTransactionBase*)st)->removeCT(this);
		assert(ctRemoved);
		st = 0;
	}
	nextCT = 0;
	txPoint = 0;

	assert( this->tx == 0 );
}


// virtual 
ClientTransaction& 
ClientTransactionBase::fork( const URI &target, Header *extra, bool useRoute ) 
		throw (SIPException,ParseException)
{
	assert( this->tx );	// XXX this->tx is ACK for ICT

	// For UDP: waits in COMPLETED, for TCP: TERMINATEs immediately
	// this->addRef();	// ??
	if ( TxContext *t = this->tx ) {
		// ICT replaces TX with ACK, and NICT frees TX

		// Note: quite large object here...
		RxContext original( *t );
		/* TOKEN method = */ SIPParser::parseMessage( original );
		SIPRequest *altered = (SIPRequest*) original.msg;
		altered->removeHeader( altered->getFirstViaHeader() );

		// Better to reduce Max-Forwards by one, if present, to avoid infinite loop
		// There should be one, application should have added it if not already present
		MaxForwardsHeader *mfwd = altered->getMaxForwardsHeader();
		assert( mfwd );
		if (mfwd) mfwd->decrement();

		LooseRouteHeader lr( target );
		if (useRoute) {
			altered->prependHeader( lr );
		} else {
			altered->setRequestURI( target );
		}

		/// @todo fixup 'transport' in R-R, problem is: how to recognize if its ours
		// Could build-in mechanism in stack for that, use unique id from txPoint

		// Diversion draft: SHOULD copy any Diversion headers (for INVITE only)
		/*if (method==M_INVITE) for ( Header *h = redirect.getFirstHeader( H_DIVERSION ); 
									h; h = h->getNextSame(true)) {
			h->removeFromMessage();
			altered->appendHeader( *h );
		}*/
		for (Header *h = extra; h; h = h->getNext()) {
			altered->appendHeader( *h );	// XX auto-remove?
		}

		// dont reuse same transaction, needs to wait for retransmitted 3xx (for UDP)
		ClientTransactionBase &ct = (ClientTransactionBase&) 
			txPoint->getNewClientTransaction( *altered, this->st );
		if ( DialogImpl *d = this->dialog ) ct.setDialog( *d );	/// @todo send via dialog? no, Contact already in		
		ct.sendRequest( NULL, 0 );	// must send here, RxContext destroyed!
		return ct;

	} else throw ProtocolException( INVALID, "Unable to fork (no request available)" );
}

void
ClientTransactionBase::onTransportError()
{
	TraceEx( "onTransportError() -> simulating 500 response" );
	if (this->tx) {
		try {
			// XXX issue with misaligned buffer for SSE2?
			RxContext orig( *this->tx );
			SIPParser::parseMessage( orig );
			G_SIPResponse transportError( SERVER_INTERNAL_ERROR, * (SIPRequest*) orig.msg );
			this->onResponse( transportError );
		} catch (...) {
			TraceEx( "Exception in onTransportError" );
		}
	}
}

void 
ClientTransactionBase::reportError( E_ERROR e )
{
	TraceEx( "CT(%p)::reportError(%d) state=%d st=%p dialog=%p", 
		this, e, state, this->st, this->dialog );

	addRef();
	this->unregister();
	state = TERMINATING;
	if ( txPoint ) {		
		this->txPoint->processError( e, this );	// this calls back into app
	}
	state = TERMINATED;

	// After notifying CT error, reuse dialog if any
	if ( DialogImpl *d = this->dialog ) {
		this->dialog = 0;
		d->onCTError( *this );
	}

	// for aborted CT, cleanup ST if any
	if ( e == E_CT_ABORTED && st ) {
		((ServerTransactionBase*)st)->abort();
	}


	if (decRef()) {		
		this->reuse();
	}
}

}}	// namespace

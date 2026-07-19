#include "StdAfx.h"

#include "SIPResponse.h"
#include "SIPRequest.h"
#include "../transport/RxContext.h"
#include "../transport/TxContext.h"
#include "../transport/IOPoint.h"
#include "RFC3261_Headers.h"

namespace SIP { 

// e.g. "SIP/2.0 200 OK"
SIPResponse::SIPResponse( RxContext& ctxt, const char* eol )
: SIPMessage( ctxt, responseLine )
, responseLine( ctxt, eol )
{

}

void
SIPResponse::closeConnection() const
{
	if ( rx ) {
		rx->iopoint->connectionLost(true);
	}
}

G_SIPResponse::ViaHeaders::ViaHeaders( RFC3261::ViaHeader &f )
: ViaHeader( f ), firstVia(f), nextToWrite(0)
{
	// collect as one in 'serialized', but for Via first one can
	// be modified (and collecting here or writing one by one has
	// similar performance

	// need firstVia to make getNextSame work

	// force a call to writeAdditional below
	flags = (FLAGS) (flags | ADDED);
}

// virtual 
unsigned 
G_SIPResponse::ViaHeaders::writeAdditional( char to[], int limit ) const
	throw (NeedMoreBufferException,ParseException)
{
	int n = 0;
	if (nextToWrite==0) {	
		if (firstVia.isModified()) {
			// this has same info as 'firstVia'
			n = ViaHeader::writeAdditional( to, limit );
		}
		nextToWrite = firstVia.getNextSame();
	}
	for ( ; nextToWrite; nextToWrite = nextToWrite->getNextSame(1) ) {
		to[n] = ',';
		// throws exception if limit exceeded
		int l = ((ViaHeaders*)nextToWrite)->writeValue( &to[n+1], limit-n-1 );
		n += 1 + l;		// commit
	}
	return n;
}


//
// Estimated response size == sizeof(request) + a bit : Via 'received' parameter, to-tag
//
G_SIPResponse::G_SIPResponse( ResponseCode r, SIPRequest &req ) 
	throw (BadRequest,ParseException)
	: SIPResponse(r, impl::SIPTxPointImpl::getRXContext(req)->used + 400 )	// estimate response size (incl body)
, m_vialist( req.getFirstViaHeader() )
, m_from( req.getFromHeader() )
, m_to( req.getToHeader() )		// copies to-tag
, m_toTag( "tag", "x" )			// alt: random 8-char string
, m_cseq( req.getCSeqHeader() )
, m_callId( req.getCallIDHeader() )
, m_hReq(req)
{
	assert( req.getType() != SIPMessage::ACK );

	// Set this->rx to req->rx, to estimate size of generated response bytes
	// this->rx = impl::SIPTxPointImpl::getRXContext( req );

	// add in order of buffer? (currently not strictly needed)
	// also add all other vias, need to do this upon serialization
	// because multiple responses may be generated for the same request
	this->firstVia = &m_vialist;

	this->addHeaderInternal( m_vialist, false );
	this->addHeaderInternal( m_cseq, false );
	this->addHeaderInternal( m_from, false );
	this->addHeaderInternal( m_to, false );	
	this->addHeaderInternal( m_callId, false );

	this->to = &m_to;
	this->from = &m_from;
	this->callID = &m_callId;
	this->cseq = &m_cseq;

	// if final response, add to-tag if not already present
	if ( IS_FINAL(r) ) {
		m_to.setTag( m_toTag, false );	// dont overwrite
	}

	// copy timestamp only for 100, rarely present
	if ( r == TRYING ) {
		// typically causes full parse :(
		Header *timestamp = req.removeHeaders( H_TIMESTAMP );	
		if (timestamp) {
			this->addHeaderInternal( *timestamp );
		}
	}

	/// @todo if request contains Supported: histinfo, the UAS SHOULD copy any
	// History-Info headers received in the request into the response
}

G_SIPResponse::~G_SIPResponse()
{
	// calls a lot of destructors of headers
}

RFC3261::ViaHeader&
SIPResponse::removeTopViaHeader() throw (ProtocolException,ParseException)
{
	if (!firstVia && rx) rx->parseUntil( H_VIA );
	if ( RFC3261::ViaHeader* r = firstVia) {
		this->removeHeader( *r );
		return *r;
	}
	throw ProtocolException( INVALID, "No Via header left" );
}

}	// namespace

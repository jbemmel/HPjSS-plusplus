#include "StdAfx.h"
#include "SIPRequest.h"
#include "SIPResponse.h"

#include "../transport/RxContext.h"
#include "../transport/TxContext.h"
#include "../parser/SIPParser.h"
#include "../parser/HeaderParser.h"
#include "../SIPStackImpl.h"
#include "../parser/Scan.h"

namespace SIP { 

using namespace util;

SIPRequest::SIPRequest( TOKEN t, RxContext& ctxt, const char* eol )
  throw (ParseException,BadRequest)
: SIPMessage(ctxt,requestLine)
, requestLine( ctxt, t, eol )
, maxfwd(0), firstRoute(0), eRequestType( convert(t) )
, hashValue(0)
{

}

// Used by proxies
SIPRequest::SIPRequest( const SIPRequest& rx )
: SIPMessage(rx)
, requestLine(rx.requestLine)
, maxfwd(rx.maxfwd), firstRoute(rx.firstRoute), firstViaBranch(rx.firstViaBranch)
, eRequestType( rx.eRequestType)
, hashValue(rx.hashValue)
{
	// For request line, use the one contained in *this object
	this->firstLine = &this->requestLine;

	// Note that nextHeader->prev is pointing to the *original* requestline
	// All headers are shared with the received request, importantly URI rewrite 
	// or Via insertion does not change the received request
}

// static
TOKEN
SIPRequest::methodStringToToken( const util::string &method ) throw (ParseException)
{
	if ( method.isValid() ) {
		const char* p = method.getChars();
		return impl::SIPParser::parseMethodNoWS( &p );
	}
	throw ParseException( "Invalid string" );
}

void
SIPRequest::stealHeaders( SIPRequest &target )
{
	fullParse();	// need full parse to find all
	
	RFC3261::RouteHeader *rh = getFirstRouteHeader();
	target.firstRoute = rh;

	while (rh) 
	{
		RFC3261::RouteHeader *next = (RFC3261::RouteHeader*) rh->getNextSame( false );
		
		// Remove to avoid assertion errors
		this->removeHeader( *rh );
		target.addHeaderInternal( *rh );	// XX end up near end of headers, not pretty
		rh = next;
	}

	// Via branch is copied elsewhere

	// TODO: ACK needs credentials, require, more?
}

G_SIPRequest::G_SIPRequest( 
	TOKEN method, const URI& u, 
	const RFC3261::FromHeader &from,
	const RFC3261::ToHeader &to,
	const util::string& call_id, unsigned cseq, bool setRandomFromTag ) throw (ProtocolException)
: SIPRequest( method, u )
, m_fromTag( string("tag",3), string(tagbuf,sizeof(tagbuf)) )
, m_maxFwd(70)
, m_from( from )
, m_to( to )
, m_cseq( cseq, impl::SIPParser::getMethodString(method) )		// default = 1
, m_callId( call_id )
, m_contentLength(0)
, m_contentType( string::INVALID )
{
	this->addHeaderInternal( m_maxFwd, false );
	this->addHeaderInternal( m_cseq, false );
	this->addHeaderInternal( m_from, false );
	this->addHeaderInternal( m_to, false );
	this->addHeaderInternal( m_callId, false );
	// this->addHeaderInternal( m_contentLength );	only when body is set

	this->maxfwd = &m_maxFwd;
	this->to = &m_to;
	this->from = &m_from;
	this->callID = &m_callId;
	this->cseq = &m_cseq;

	// Generate a unique from-tag, dialog replaces with index in there
	if (setRandomFromTag) {
		unsigned rand = impl::SIPStackImpl::nextRandom();	
		m_fromTag.setValue( string(tagbuf, impl::Scan::utoa_hex(rand,tagbuf)) );
		m_from.setTag( m_fromTag );
	}

	// In case application reused a To-header from a received message? not common
	// m_to.removeParameter( "tag" );
}

/// Used for ACK and CANCEL
/// @see 17.1.1.3 Construction of the ACK Request
/// @see 9.1 for construction of CANCEL
G_SIPRequest::G_SIPRequest( TOKEN method, SIPRequest &orig )
: SIPRequest( method, orig.getRequestURI() )
, m_fromTag( string("tag",3), string::INVALID )	// not used
, m_maxFwd( 70  )
, m_from( orig.getFromHeader() )
, m_to( orig.getToHeader() )
, m_cseq( orig.getCSeqHeader() )	// avoid parse exception on value
, m_callId( orig.getCallIDHeader() )
, m_contentLength(0)
, m_contentType( string::INVALID )
{
	assert( method == M_ACK || method == M_CANCEL );
	m_cseq.setMethod( impl::SIPParser::getMethodString(method) );

	// put Route headers first (only for ACK), Via is prepended
	orig.stealHeaders( *this );

	// Fix Max-Forwards if present in orig
	RFC3261::MaxForwardsHeader *max = orig.getMaxForwardsHeader();
	if (max) this->m_maxFwd.setValue( max->getValue() );

	this->addHeaderInternal( m_maxFwd, false );
	this->addHeaderInternal( m_cseq, false );
	this->addHeaderInternal( m_from, false );
	this->addHeaderInternal( m_to, false );
	this->addHeaderInternal( m_callId, false );
	// this->addHeaderInternal( m_contentLength );	only when body is set

	this->maxfwd = &m_maxFwd;
	this->to = &m_to;
	this->from = &m_from;
	this->callID = &m_callId;
	this->cseq = &m_cseq;
}

void
G_SIPRequest::setBody( const util::string& contentType, const util::string& body )
{
	assert( !m_contentType.isAdded() );

	m_contentLength.setValue( body.getLength() );
	m_contentType.setContentType( contentType );
	this->addHeaderInternal( m_contentType );
	this->appendHeader( m_contentLength );
	this->body = body;
}

RFC3261::MaxForwardsHeader*
SIPRequest::getMaxForwardsHeader() const throw (ParseException)
{
#if !defined(USE_SSE2) && !defined(USE_SSE4)
	if (!maxfwd && rx) {
		maxfwd = (RFC3261::MaxForwardsHeader*) rx->parseUntil( H_MAX_FORWARDS );
	}
#endif
	return maxfwd;	// TODO: Could inline if !SSE2/!SSE4
}

RFC3261::RouteHeader*
SIPRequest::getFirstRouteHeader() const throw (ParseException)
{
#if !defined(USE_SSE2) && !defined(USE_SSE4)
	if (!firstRoute && rx) {
		firstRoute = (RFC3261::RouteHeader*) rx->parseUntil( H_ROUTE );
	}
#endif
	return firstRoute;
}

static const string VIA_COOKIE = string( "z9hG4bK", 7 );

unsigned 
SIPRequest::calculateHash() const throw (BadRequest,ParseException)
{
	assert( this->hashValue == 0 );

	const string &branch = getFirstViaBranch();
	if ( branch.startsWithIgnoreCase( VIA_COOKIE ) ) {

		//
		// TODO: Could protect against DoS attack here by restricting
		// max length of Via branch, to avoid collision attacks
		//

		unsigned h = firstVia->getHost().hash_caseinsensitive() 
			    + firstVia->getPort() 
				+ branch.hash_caseinsensitive(7);	// skip cookie in hash calc

		return (h | 0x80000000);
	}


	// fallback: use call-id + from-tag (if present) + CSeq number for hash
	LOG( E_LEVEL_WARNING, E_MESSAGE | E_PERFORMANCE | E_LOG_DEBUG, 
		"Fallback to non-RFC3261 request hash (branch=%.*s)", 
		branch.getLength(), branch.getChars()
	);

	// This ID is only used internally, as a key into the hashtable. It does not completely
	// follow the RFC recommended hash algorithm (it includes less components)
	unsigned h = branch.hash_caseinsensitive();   // to distinguish ACK for 2xx / non-2xx
	h += getCallIDHeader().hash();
	RFC3261::CSeqHeader &cseq = getCSeqHeader();
	h += 48271 * cseq.getSequenceNumber();
	TOKEN t = cseq.getMethodToken();
	h += ( t == M_ACK ) ? M_INVITE : t;
	h += getFromHeader().getTag().hash_caseinsensitive();

	// Dont take To tag: ACK for non-2xx has tag but must match the INVITE

	// TraceEx( "ST: non-RFC3261 branch, hashed to %x", hash );
	return h & ~0x80000000;
}

}	// namespace

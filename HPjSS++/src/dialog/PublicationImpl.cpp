#include "StdAfx.h"

#include "../util/ostime.h"
#include "../util/md5.h"

#include "PublicationImpl.h"
#include "RFC3265_Headers.h"
#include "SIPRequest.h"
#include "../SIPStackImpl.h"
#include "../parser/Scan.h"
#include "../parser/SIPParser.h"
#include "../transaction/ClientTransactionBase.h"
#include "DialogLayerImpl.h"

namespace SIP { namespace impl {

using namespace RFC3265;

PublicationImpl::PublicationImpl()
: pubapp(0), tx(NULL), cseq(0), timer(onTimer,this), expiresAt(0)
{

}

PublicationImpl::~PublicationImpl()
{
	// dont automatically remove() here
}

unsigned
PublicationImpl::getExpiration()
{
	if (expiresAt>0) {
		time_t now = ostime();
		if ( expiresAt > now ) {
			return (unsigned) (expiresAt - now);
		}
		expiresAt = 0;
	}
	return 0;
}

void
PublicationImpl::doInitialPublish( const URI& resource,
		const URI& fromAoR,
		const URI& toAoR,
		SIP::LooseRouteHeader &serviceRoute,
		RFC3265::EventHeader &event,
		const util::string& contentType,
		const util::string &body, unsigned expiration, PublisherHandler &handler,
		DialogLayerImpl &h, SIPTxPoint &tx )
{
	this->pubapp = &handler;
	this->tx = &tx;

	int len = resource.serialize( this->resourceURIBuf, sizeof(resourceURIBuf) );
	this->resourceURI = URI( util::string( resourceURIBuf, len ) );

	RFC3261::FromHeader from( string::INVALID, fromAoR );
	RFC3261::ToHeader to( string::INVALID, toAoR );

	unsigned callID[8];
	G_SIPRequest publish( M_PUBLISH, resource, from, to,
		h.generateCallID( callID, tx.getIPAddress() ), ++cseq );
	publish.prependHeader( serviceRoute, false );	/// @todo if (valid) ...
	publish.setBody( contentType, body );

	publish.appendHeader( event, false );
	RFC3261::ExpiresHeader expires( expiration );
	if (expiration>0) publish.appendHeader( expires, false );

	this->saveHeaders( publish );
	tx.getNewClientTransaction( publish ).sendRequest();
}

void 
PublicationImpl::saveHeaders( const SIPRequest &publish )
{
	// Save all headers that are needed for refresh and remove, starting with Route
	unsigned n = publish.getFirstHeader( H_ROUTE )->serialize( headers, sizeof(headers) );
	n += publish.getFirstHeader( H_MAX_FORWARDS )->serialize( &headers[n], sizeof(headers)-n );
	n += publish.getFirstHeader( H_CALL_ID )->serialize( &headers[n], sizeof(headers)-n );
	n += publish.getFirstHeader( H_FROM )->serialize( &headers[n], sizeof(headers)-n );
	n += publish.getFirstHeader( H_TO )->serialize( &headers[n], sizeof(headers)-n );
	n += publish.getFirstHeader( H_EVENT )->serialize( &headers[n], sizeof(headers)-n );

	this->sipetagIndex = n;
}

class PublishHeaders : public URIHeaderBase
{
public:
	// header type is type H_ROUTE_HEADER, needed for routing decision!
	inline PublishHeaders( const util::string &bytes ) 
		: URIHeaderBase( H_ROUTE, bytes ) 
	{}

};

void 
PublicationImpl::sendPublish( const util::string &contentType, 
							 const util::string &body, int expiration )
{
	assert( tx );

	// dont use G_SIPRequest here
	SIPRequest publish( M_PUBLISH, resourceURI );
	RFC3261::CSeqHeader cseqHd( ++cseq, "PUBLISH" );	// could also use fixed one each time
	publish.prependHeader( cseqHd );

	PublishHeaders dhs( headers );
	publish.prependHeader( dhs );

	RFC3261::ContentTypeHeader cType( contentType );
	RFC3261::ContentLengthHeader clen( body.getLength() );
	if ( contentType.isValid() ) {
		publish.setBody( clen, body );
	}

	RFC3261::ExpiresHeader expires( expiration );
	if (expiration>=0) publish.appendHeader( expires, false );
	
	/// @todo ensure that response to earlier publish was received
	tx->getNewClientTransaction( publish ).sendRequest();
}

// virtual 
void 
PublicationImpl::modify( const util::string &contentType, const util::string &body, int expires )
	throw (IOException,NeedMoreBufferException)
{
	this->sendPublish( contentType, body, expires );
}

void 
PublicationImpl::remove() throw (IOException,NeedMoreBufferException)
{
	this->sendPublish( string::INVALID, string::INVALID, 0 );
}

bool 
PublicationImpl::onResponse( SIPResponse& response, SIPTxPoint &tx, ClientTransaction *ct )
{
	if (!pubapp) return false;

	ResponseCode rc = response.getStatusCode();
	if (IS_SUCCESS(rc)) {
		RFC3903::SIPETagHeader *etag = (RFC3903::SIPETagHeader*) response.getFirstHeader( H_SIP_ETAG );
		if (etag) {
			// replace/overwrite existing
			RFC3903::SIPIfMatchHeader sim( etag->getTag() );
			int n = sim.serialize( &headers[sipetagIndex], sizeof(headers)-sipetagIndex );
			headers[ sipetagIndex+n ] = 0;
		} else {
			TraceEx( "Bad publish response: no SIP-ETag??" );
		}
	} else if ( rc == CONDITIONAL_REQUEST_FAILED ) {
		// discard ETag
		headers[ sipetagIndex ] = 0;

		/// @todo automatic retry?
	}

	// pass to application
	pubapp->processPublishResponse( response, *this, tx, ct );
	return true;
}

// virtual 
ClientTransaction& 
PublicationImpl::handleChallenge( const ClientTransaction &ct, const SIPResponse &res_40x )
	throw (IOException,ProtocolException,InvalidCredentials)
{
	// very similar to DialogImpl::sendChallengeResponse, @todo refactor

	// XXX Only takes the top challenge, not supporting multiple (yet)
	TOKEN t = res_40x.getStatusCode()==UNAUTHORIZED 
		? H_WWW_AUTHENTICATE : H_PROXY_AUTHENTICATE;
	AuthenticationHeaderBase *auth = (AuthenticationHeaderBase*) 
		res_40x.getFirstHeader( t );

	assert( auth );	// for IMS, 407 without auth means registration required...
	AuthData d;

	// application may need this?
	// d.ch.uri = &altered->getRequestURI();

	if ( auth && auth->parse( d.ch ) && d.ch.isSupported() 
		&& pubapp->onChallenge( d.ch, d.cr ) ) {

		// First check for re-tried credentials
		// Alt: maintain hash of credentials + method(!)
		unsigned h = d.cr.password.hash() 
				   + res_40x.getCSeqHeader().getMethod().hash();

		// Need to include the realm 
		h += d.ch.realm.hash();

		// Note: This does not distinguish between proxy challenge and 
		// UAS challenge.
		if (lastCredentialsHash == h) {	// could do this atomically
			// this->state = E_TERMINATED;
			// this->reuse();	exception caugth in DialogLayer -> onResponseProcessed called
			LOG( E_LEVEL_FINE, E_DIALOG | E_LOG_STACKTRACE,
				"Not retrying failed credentials" );
			throw InvalidCredentials();
		}
		lastCredentialsHash = h;

		TxContext *tx = ((ClientTransactionBase&) res_40x).getTX();
		assert( tx );

		// Note: quite large object here...
		RxContext original( *tx );
		if (SIPParser::parseMessage( original ) == res_40x.getCSeqHeader().getMethodToken() ) {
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

			// need the method + URI for this
			util::md5::digest_t HA1;
			impl::calcHA1( HA1, d.cr.user, d.ch.realm, d.cr.password );
			if (calcAuthResponse( HA1, d.ch.nonce, d.cr.qop, d.cr.nonceCount, d.cr.cnonce,
				altered->getMethod(), altered->getRequestURI(), altered->getBody(), 
				d.cr.response, false )) {

				// TODO Currently, supporting only a single challenge. 
				// In theory there could be many, mix of proxy and UAS challenges
				AuthorizationHeader ah( t == H_WWW_AUTHENTICATE
					? H_AUTHORIZATION : H_PROXY_AUTHORIZATION, d );
				altered->appendHeader( ah );
				altered->getCSeqHeader().increment();

				SIPTxPointImpl &stx = SIPStackImpl::instance->getTransceiver(); 
				ClientTransactionBase &ct = (ClientTransactionBase&) 
					stx.getNewClientTransaction( *altered, 0 );
				ct.sendRequest( NULL, false );
				// SIPStackImpl::instance->onTxComplete( *tx );	// must be after sendRequest!
				return ct;
			} else {
				throw ProtocolException( INVALID, "Unsupported challenge scheme/alg" );
			}
		}
	} else {
		TraceEx( "Parse error during authentication, or app provided no credentials" );		
	}
	throw ProtocolException( INVALID, "Parse error or no credentials" );
}


/// static  timer callback
void 
PublicationImpl::onTimer( void *_this )
{
	PublicationImpl *t = (PublicationImpl*) _this;
	t->onTimer();
}

void PublicationImpl::onTimer()
{
	/// @todo implement
}


}}	// namespace

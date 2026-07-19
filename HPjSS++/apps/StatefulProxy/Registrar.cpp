#include "StdAfx.h"
#include "../src/defs.h"
#include "../src/MyTrace.h"

// policy parameters
const int MIN_EXPIRATION = 60;
const int DEFAULT_EXPIRATION = 3600;

// a single header file to be included by applications
#include "SIPStack.h"
#include "Registrar.h"
#include "Registration.h"

// TODO: move this file into include?
#include "../src/util/Logger.h"

using namespace SIP;

static const string features[4] = { "gruu", "path", "pref", string::INVALID };
Util::UAS::REQUIRE_CHECK require( features );

class AuthHelper : public SIP::AuthHandler
{
	virtual string onChallengeResponse( const struct Challenge& challenge, 
		const ChallengeResponse &res ) 
	{
		return "test123";	// could lookup in database/HSS
	}

} authHandler;

bool Registrar::processRegister( SIPRequest& rq, SIPTxPoint &p ) 
{
	char pathbuf[128]; pathbuf[0] = 0;
	util::string path;

	// 10.3 Processing REGISTER Requests

	// 1. The registrar inspects the Request-URI to determine whether it
    //     has access to bindings for the domain identified in the
    //     Request-URI.  If not, and if the server also acts as a proxy
    //     server, the server SHOULD forward the request to the addressed
    //     domain, following the general behavior for proxying messages
    //     described in Section 16.	
	string sDomain = rq.getRequestURI().getHost();
	// also allow IP address, some clients do that
	if ( !(sDomain.equalsIgnoreCase( domain ) || sDomain.equals( p.getIPAddress() )) ) {
		TraceEx( "Not for my domain" );
		return false;
	}

	// 2. To guarantee that the registrar supports any necessary
    // extensions, the registrar MUST process the Require header field
	// values as described for UASs in Section 8.2.2.
	require.checkRequire( rq, p );

	//3. A registrar SHOULD authenticate the UAC.  Mechanisms for the
    //     authentication of SIP user agents are described in Section 22.
    //     Registration behavior in no way overrides the generic
    //     authentication framework for SIP.  If no authentication
    //     mechanism is available, the registrar MAY take the From address
    //     as the asserted identity of the originator of the request.
	Util::UAS::CHALLENGE ch( domain );

	// work around bug in ALU IMS client, it does not like "auth,auth-int"
	ch.setQopOptions( "auth" );

	if (!ch.isAuthorized( rq, &p, authHandler )) return true;

	// 4. The registrar SHOULD determine if the authenticated user is
    //    authorized to modify registrations for this address-of-record.
	// void

	/*5. The registrar extracts the address-of-record from the To header
         field of the request.  If the address-of-record is not valid
         for the domain in the Request-URI, the registrar MUST send a
         404 (Not Found) response and skip the remaining steps.*/  
	URI &toURI = rq.getToHeader().getURI();
	if (!toURI.getHost().equalsIgnoreCase( domain )) {
		p.sendErrorResponse( NOT_FOUND, "AoR in To header not valid for domain", 0, rq, NULL );
		return true;
	}

	/* The URI MUST then be converted to a canonical form.  To do that, all
         URI parameters MUST be removed (including the user-param), and
         any escaped characters MUST be converted to their unescaped
         form.  The result serves as an index into the list of bindings.

		 JvB note: issue with SIP vs. SIPS URIs, register a sips: URI also
		 under hash of sip: URI?
	*/
	char workbuf[128];
	util::string canonicalURI = toURI.canonicalForm( workbuf, sizeof(workbuf) );
	::Registration *r = state.findRegistration( canonicalURI );
	bool outboundUsed = false;

	/*6. The registrar checks whether the request contains the Contact
         header field.  If not, it skips to the last step.  If the
         Contact header field is present, the registrar checks if there
         is one Contact field value that contains the special value "*"
         and an Expires field.  If the request has additional Contact
         fields or an expiration time other than zero, the request is
         invalid, and the server MUST return a 400 (Invalid Request) and
         skip the remaining steps.  If not, the registrar checks whether
         the Call-ID agrees with the value stored for each binding.  If
         not, it MUST remove the binding.  If it does agree, it MUST
         remove the binding only if the CSeq in the request is higher
         than the value stored for that binding.  Otherwise, the update
         MUST be aborted and the request fails.*/
	RFC3261::ContactHeader *contact = (RFC3261::ContactHeader *) rq.getFirstHeader( H_CONTACT );
	if (contact) {

		util::string callId = rq.getCallIDHeader().getValue();
		unsigned cseq = rq.getCSeqHeader().getSequenceNumber();

		RFC3261::ExpiresHeader *exp = (RFC3261::ExpiresHeader *) rq.getFirstHeader( H_EXPIRES );
		if (contact->isWildCard()) {			
			if ( !exp || contact->getNextSame(true) || exp->getValue() != 0 ) {
				p.sendErrorResponse( BAD_REQUEST, "Invalid request with wildcard Contact", 0, rq, NULL );
				return true;
			}
			if (r) {
				// @todo remove only contacts with mismatching call-id or lower cseq
				state.release( *r );
				r = 0;
			}			
		} else {
			
			// RFC3327 Path processing: collect Path first, need to update each Contact with it
			// Preserve the order			
			char* b = pathbuf;
			for (Header *h = rq.getFirstHeader( H_PATH ); h; h = h->getNextSame() ) {
				RFC3327::PathHeader *path = (RFC3327::PathHeader *) h;
				if ( b == pathbuf ) {
					::strcpy( b, "\r\nRoute: <" );	// only done 1st iteration, so fits in b(==buf[256])
					b += 10;
				} else if ( (&pathbuf[sizeof(pathbuf)] - b) > 2 )  {	// ensure enough space
					*b++ = ',';
					*b++ = '<';
				}
				b += path->getURI().serialize( b, &pathbuf[sizeof(pathbuf)] - b );
				*b++ = '>';
			}
			path = util::string( pathbuf, b );

			do {

				// addition by me: ignore contacts that are not sip: or sips:
				if ( !contact->getURI().isSIP_URI() ) {
					TraceEx( "Ignoring non-sip(s) Contact URI" );
					continue;
				}

	/*7. The registrar now processes each contact address in the Contact
			header field in turn.  For each address, it determines the
			expiration interval as follows:

			-  If the field value has an "expires" parameter, that value
				MUST be taken as the requested expiration.

			-  If there is no such parameter, but the request has an
				Expires header field, that value MUST be taken as the
				requested expiration.

			-  If there is neither, a locally-configured default value MUST
				be taken as the requested expiration.
	*/
				int expiration = contact->getExpires();
				if (expiration<0) {
					expiration = exp ? exp->getValue() : DEFAULT_EXPIRATION;
				}
				if ( (expiration > 0) && (expiration < MIN_EXPIRATION) ) {
					G_SIPResponse tooBrief( INTERVAL_TOO_BRIEF, rq );
					RFC3261::MinExpiresHeader minExp( MIN_EXPIRATION );
					tooBrief.appendHeader( minExp );
					p.sendResponse( tooBrief );
					return true;
				}

				if ( (expiration>0) && !r ) {
					r = &state.getNewRegistration( canonicalURI );
				}

	/*
			For each address, the registrar then searches the list of
			current bindings using the URI comparison rules.  If the
			binding does not exist, it is tentatively added.  If the
			binding does exist, the registrar checks the Call-ID value.  If
			the Call-ID value in the existing binding differs from the
			Call-ID value in the request, the binding MUST be removed if
			the expiration time is zero and updated otherwise.  If they are
			the same, the registrar compares the CSeq value.  If the value
			is higher than that of the existing binding, it MUST update or
			remove the binding as above.  If not, the update MUST be
			aborted and the request fails.*/
				if (r) {
					outboundUsed |= r->updateBinding( *contact, callId, cseq, expiration, path, rq );
				}
			

	/*
			This algorithm ensures that out-of-order requests from the same
			UA are ignored.

			Each binding record records the Call-ID and CSeq values from
			the request.

			The binding updates MUST be committed (that is, made visible to
			the proxy or redirect server) if and only if all binding
			updates and additions succeed.  If any one of them fails (for
			example, because the back-end database commit failed), the
			request MUST fail with a 500 (Server Error) response and all
			tentative binding updates MUST be removed.*/

			} while ( (contact = (RFC3261::ContactHeader*) contact->getNextSame(true)) != 0 );
		}
	}
	
	// last step:
/* 8. The registrar returns a 200 (OK) response.  The response MUST
	contain Contact header field values enumerating all current
    bindings.  Each Contact value MUST feature an "expires"
    parameter indicating its expiration interval chosen by the
    registrar.  The response SHOULD include a Date header field.*/

	::Registration::ResponseData contacts[ MAX_CONTACTS_PER_USER ];
	G_SIPResponse ok( SIP::OK, rq );
	if (r) r->addContacts( ok, contacts, rq.isSupported("gruu") );
	char datebuf[64];
	RFC3261::DateHeader date( datebuf );
	ok.appendHeader( date );

	// change 'Route' back into 'Path'
	RFC3327::PathHeader pathHeader( path.substring(1) );
	if (path.getLength()>0) {
		::memcpy( pathbuf+1, "\r\nPath", 6 );
		ok.prependHeader( pathHeader );
	}

	// outbound: add Supported (XX but only if used, and should be Require then)
	RFC3261::SupportedHeader supported( "outbound" );
	RFC3261::RequireHeader require( "outbound" );

	ok.appendHeader( outboundUsed ? (Header&) require : (Header&) supported );

	RFC3265::AllowEventsHeader allowEvents( "reg" );
	ok.appendHeader( allowEvents );

	/* set body for ContextMonitor call testing
	const char* body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		"<provisioning>"
		"<quickdial>"
		"<entry name=\"test\" uri=\"sip:uas@alcatel-lucent.com;method=INVITE\"/>"
		"</quickdial>"
		"</provisioning>";
	
	RFC3261::ContentTypeHeader ctype( "application/provisioning+xml" );
	ok.appendHeader( ctype );

	RFC3261::ContentLengthHeader cl( ::strlen(body) );	
	ok.setBody( cl, body );*/
	
	p.getNewServerTransaction(rq,NULL).sendResponse( ok );
	if (r) {
		r->generateNOTIFY( ::Registration::E_REGISTER_EVENT );
	}
	return true;	// processed
}

bool 
Registrar::processSubscribe( SIPRequest& rq, SIPTxPoint &p ) 
{
	// for initial SUBSCRIBE, check that request URI is within our domain
	if ( !rq.getToHeader().getTag().isValid() &&
		!rq.getRequestURI().getHost().equalsIgnoreCase( domain )) {
		TraceEx( "initial SUBSCRIBE: not my domain" );
		return false;	
	}

	// check for 'reg' event
	RFC3265::EventHeader *event = (RFC3265::EventHeader*) rq.getFirstHeader( H_EVENT );
	if (event && event->getEvent().equalsIgnoreCase("reg") ) {
		((SIPTransactionUser&) dialogLayer).processRequest( rq, p );
		return true;
	} else {
		return false;	// proxy it, event==0 is probably a Bad Request but...
	}
}

// virtual 
void 
Registrar::processRequest( SIPRequest& req, SIPTxPoint& rx )
{
	ServerTransaction &st = rx.getNewServerTransaction( req, 0 );

	// Lookup/create resource
	util::string resource = req.getRequestURI().asString();
	::Registration *reg = state.findRegistration( resource );
	::Registration::E_NOTIFY_REASON reason = ::Registration::E_WATCHER_REFRESH;
	if (!reg) {
		reg = &state.getNewRegistration( resource );
		reason = ::Registration::E_WATCHER_INIT;
	}

	Dialog &d = dialogLayer.getNewDialog( st );	
	RFC3261::ExpiresHeader *exp = (RFC3261::ExpiresHeader *) req.getFirstHeader( H_EXPIRES );
	int duration = exp ? exp->getValue() : 180;
	Notification &noti = d.acceptSubscribe(st,*this,duration);
    noti.setApplicationData( 0 );	// version

	// associate Notification with ::Registration	
	reg->addWatcher( noti );

	// generate initial NOTIFY
	reg->generateNOTIFY( reason );
}

// virtual 
void 
Registrar::processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, Dialog &d )
{
	assert(0);
}

// virtual 
void 
Registrar::processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, Dialog *d )
{
}

// virtual 
void 
Registrar::onRefresh( Notification& s, SIPRequest &subscribe, SIPTxPoint &rx ) 
{
	ServerTransaction &st = rx.getNewServerTransaction( subscribe, &s.getDialog() );

	// Lookup/create resource
	// assume target is in To header (request URI is our Contact)
	util::string resource = subscribe.getToHeader().getURI().asString();
	::Registration *reg = state.findRegistration( resource );
	::Registration::E_NOTIFY_REASON reason = ::Registration::E_WATCHER_REFRESH;
	if (!reg) {
		reg = &state.getNewRegistration( resource );
		reason = ::Registration::E_WATCHER_INIT;
	}

	RFC3261::ExpiresHeader *exp = (RFC3261::ExpiresHeader *) subscribe.getFirstHeader( H_EXPIRES );
	unsigned duration = exp ? exp->getValue() : 3600;
	s.acceptRefresh( st, duration );

	// generate full state NOTIFY
	reg->generateNOTIFY( reason );
}

// virtual 
void 
Registrar::onUnsubscribe( Notification& s, SIPRequest &subscribe, SIPTxPoint &rx )
{
	ServerTransaction &st = rx.getNewServerTransaction( subscribe, &s.getDialog() );

	// assume target is in To header (request URI is our Contact)
	util::string resource = subscribe.getToHeader().getURI().asString();
	::Registration *reg = state.findRegistration( resource );
	if (reg) {
		reg->removeWatcher( s );
	}
	s.acceptUnsubscribe( st );	// sends empty NOTIFY
}

// virtual 
void 
Registrar::onEnded( Notification& s, E_END_REASON r )
{}

// virtual 
void 
Registrar::onLocalIPChanged( Notification& s )
{}


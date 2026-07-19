#include "StdAfx.h"

#include "Registration.h"
#include "SIPStack.h"
#include "TRUUFactory.h"

#include "../src/defs.h"
#include "../src/MyTrace.h"
#include "../src/parser/Scan.h"

// TODO: move this file into include?
#include "../src/util/Logger.h"

Registration::Registration() : regEventWatcher(0), hash(0), nextInBucket(0)
#ifdef _DEBUG
, unregistered(true)
#endif
{

}

void
Registration::initialize( const util::string &canonicURI )
{
	this->canonicalURI = util::string( this->canonicalURIBuf,
		canonicURI.getAsCStr( this->canonicalURIBuf, sizeof(canonicalURIBuf) ) );

	this->hash = canonicURI.hash();	// XX duplicate

	// @todo collect more
}

void
Registration::generateNOTIFY( E_NOTIFY_REASON reason )
{
	SIP::Notification *w = this->regEventWatcher;
	if (!w) return;
	if (w->getState().equals("terminated")) this->regEventWatcher = 0;

	static const char* xml = "<?xml version=\"1.0\"?>\n"
       "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" xmlns:g=\"urn:ietf:params:xml:ns:gruuinfo\""
	   " version=\"%u\" state=\"%s\">\n"
       "<registration aor=\"%.*s\" id=\"%x\" state=\"%s\">\n";

	static const char* xml_end = "</registration>\n"
								 "</reginfo>";

	unsigned version = static_cast<unsigned>(reinterpret_cast<uintptr_t>(w->getApplicationData()));

	char bodybuf[ 1500 ];
	const util::string &uri = this->getURI();
	int len = SNPRINTF( bodybuf, sizeof(bodybuf), xml, version,
		(reason!=E_REGISTER_EVENT) ? "full" : "partial",
		uri.getLength(), uri.getChars(), uri.hash(), reason==E_WATCHER_INIT ? "init" : "active" );
	if (reason!=E_WATCHER_INIT) {
		len += this->toXML( &bodybuf[len], sizeof(bodybuf) - len, reason!=E_REGISTER_EVENT );
	}
	len += SNPRINTF( &bodybuf[len], sizeof(bodybuf) - len, "%s", xml_end );
	SIP::RFC3261::ContentTypeHeader cType( "application/reginfo+xml" );
	w->setApplicationData( reinterpret_cast<void*>(static_cast<uintptr_t>(version+1)) );
	w->notify( &cType, util::string(bodybuf,len), 0 );
}

int
Registration::toXML( char* buf, int limit, bool isFetch )
{
	time_t now = ::time(0);
	int l = 0;
	for (int c = 0; c<MAX_CONTACTS_PER_USER; ++c) {
		l += contacts[c].toXML( &buf[l], limit - l, this->canonicalURI, now, isFetch );
	}
	return l;
}

int
Registration::ContactBinding::toXML( char* buf, int limit, const util::string& canonURI,
									unsigned now, bool isFetch )
{
/*
	<contact id="76" state="active" event="registered"
            duration-registered="7322"
            q="0.8">
            <uri>sip:user@pc887.example.com</uri>
    </contact>

	@todo event=expired needs a timer per Registration, current policy is to not send such event

*/
	// @todo unknown-param
	// @todo 'q'
	// could add 'callid' and 'cseq'
	static const char* contact_xml = "<contact id=\"%x\" state=\"active\" event=\"%s\""
		" duration-registered=\"%u\" expires=\"%u\">\n"
        "<uri>%.*s</uri>%s</contact>";
	const SIP::URI &uri = this->getURI( now, util::string::INVALID );
	if ( this->event_state != E_INVALID || (isFetch && uri.isValid()) ) {

		// see http://www.ietf.org/internet-drafts/draft-ietf-sipping-gruu-reg-event-08.txt
		char gruu[500] = {0};
		if (this->instanceId[0]) {
			int n = SNPRINTF( gruu, sizeof(gruu), "<g:pub-gruu>" );
			n += canonURI.getAsCStr( &gruu[n], sizeof(gruu)-n );

			//
			// May need to distinguish between multiple different Contact URIs
			// if UAC uses outbound. Fundamental problem, when generating different GRUUs
			// due to different Contact URIs (e.g. userpart, IP address),
			// must still match old registrations --> only use second part as 'preference'
			//
			n += SNPRINTF( &gruu[n], sizeof(gruu)-n,
				";gr=%08x", this->getInstanceId().hash() );
			n += SNPRINTF( &gruu[n], sizeof(gruu)-n, "</g:pub-gruu>\n" );

			n += SNPRINTF( &gruu[n], sizeof(gruu)-n, "<g:temp-gruu>" );
			n += TRUUFactory::generateTRUU( canonURI, *this, &gruu[n], sizeof(gruu)-n );
			n += SNPRINTF( &gruu[n], sizeof(gruu)-n, "</g:temp-gruu>\n" );
		}
		const char* event = "";
		switch (this->event_state)
		{
		case E_REFRESHED: event = "refreshed"; break;
		case E_UNREGISTERED: event = "unregistered"; break;

		case E_INVALID:		// occurs for fetch
		case E_REGISTERED:
			event = "registered"; break;
		}
		// reset event state
		this->event_state = E_INVALID;
		return SNPRINTF( buf, limit, contact_xml, uri.hash(), event,
			now - this->registeredAt, this->expiration - now,
			uri.asString().getLength(), uri.asString().getChars(), gruu
		);
	}
	return 0;
}

bool
Registration::updateBinding( const SIP::RFC3261::ContactHeader &contact,
		const util::string &callId, unsigned cseq, int expiration,
		const util::string &path, const SIP::SIPRequest &reg )
{
	const SIP::URI &contactURI = contact.getURI();
	int regId = contact.getIntParameter( "reg-id" );	// range 1..2^31, -1 if not present
	const util::string instanceId = contact.getParameter( "+sip.instance" );

	// determine methods
	const util::string sMethods = contact.getParameter( "methods" );
	unsigned methods = SIP::RFC3261::AllowHeader::getAllowedMethods( sMethods );

	int availIndex = -1;
	for (int c = 0; c<MAX_CONTACTS_PER_USER; ++c) {
		if ( contacts[c].matches( contactURI, instanceId, regId ) ) {
			if (expiration==0) {
				contacts[c].invalidate();
				contacts[c].event_state = ContactBinding::E_UNREGISTERED;
				return false;	// outbound not used for deregistration
			} else {
				if ( callId.equals( contacts[c].callIdBuf ) ) {
					if ( cseq <= contacts[c].cseq ) {
						// MUST abort, send 500 (@todo add Retry-After)
						throw SIP::BadRequest();
					}
				} else {
					callId.getAsCStr( contacts[c].callIdBuf, sizeof(contacts[c].callIdBuf) );
				}

				// update
				contacts[c].update( contactURI, callId, cseq, expiration,
					path, instanceId, regId, reg, methods );
				contacts[c].event_state = ContactBinding::E_REFRESHED;
				return instanceId.isValid();
			}
		} else if ( availIndex==-1 && !contacts[c].contactURI.isValid() ) {
			availIndex = c;
		}
	}
	if (expiration>0 && (availIndex>=0)) {
		// @todo atomic commit of all contacts at once...
		contacts[availIndex].update( contactURI, callId, cseq, expiration,
			path, instanceId, regId, reg, methods );
	}
	// @todo exception when availIndex==-1

	return instanceId.isValid();
}

void
Registration::addContacts( SIP::SIPResponse &ok, ResponseData hdrs[], bool gruu_supported )
{
	unsigned now = ::time(0);
	for (int c = 0; c<MAX_CONTACTS_PER_USER; ++c) {
		if (contacts[c].getURI(now,util::string::INVALID).isValid()) {
			hdrs[c].contact.setURI( contacts[c].contactURI );	// @todo displayname
			SIP::impl::Scan::utoa( contacts[c].expiration - now, hdrs[c].expBuf );
			hdrs[c].expires.setValue( hdrs[c].expBuf );		// update length
			ok.appendHeader( hdrs[c].contact );

			// GRUU processing
			if ( contacts[c].instanceId[0] ) {
				hdrs[c].instanceID.setValue( contacts[c].instanceId );
				hdrs[c].contact.addParameter( hdrs[c].instanceID );

				if (gruu_supported) {
					// generate a pub GRUU, for now using the hash of the instanceId as 'gr'
					char* buf = hdrs[c].pubGRUUbuf;
					int n = this->canonicalURI.getAsCStr( buf, sizeof(hdrs[c].pubGRUUbuf) );
					n += SNPRINTF( &buf[n], sizeof(hdrs[c].pubGRUUbuf)-n,
						";gr=%08x", hdrs[c].instanceID.getValue().hash() );
					hdrs[c].pubGRUU.setValue( util::string(hdrs[c].pubGRUUbuf,n) );
					hdrs[c].contact.addParameter( hdrs[c].pubGRUU );

					// generate a temp GRUU
					n = TRUUFactory::generateTRUU( this->canonicalURI, contacts[c],
						hdrs[c].tempGRUUbuf, sizeof(hdrs[c].tempGRUUbuf) );
					hdrs[c].tempGRUU.setValue( util::string(hdrs[c].tempGRUUbuf,n) );
					hdrs[c].contact.addParameter( hdrs[c].tempGRUU );
				}

				// outbound: reg-id parameter, @todo reflect *all* header params
				if ( contacts[c].regId > 0 ) {
					unsigned l = SIP::impl::Scan::utoa( contacts[c].regId, hdrs[c].regidbuf );
					hdrs[c].regId.setValue( util::string(hdrs[c].regidbuf,l) );
					hdrs[c].contact.addParameter( hdrs[c].regId );
				}
			}
		}
	}
}

void
Registration::ContactBinding::setFlowToken( const SIP::SIPRequest &reg )
{
	const util::string &t = SIP::Transport::toString( reg.getFirstViaHeader().getTransport() );

	int l = SNPRINTF( this->flowBuf, sizeof(this->flowBuf), "sip:" );
	l += reg.getReceivedFrom( &this->flowBuf[l] );
	l += SNPRINTF( &this->flowBuf[l], sizeof(this->flowBuf)-l, ";transport=%.*s",
		t.getLength(), t.getChars() );
}

void
Registration::ContactBinding::update( const SIP::URI &contactURI,
									 const util::string &callId, unsigned cseq,
									 int expiration, const util::string &path,
									 const util::string &instanceId, int regId,
									 const SIP::SIPRequest &reg, unsigned methods )
{
	assert( expiration>0 );

	this->contactURI = SIP::URI( util::string( this->contactURIBuf,
		contactURI.serialize( this->contactURIBuf, sizeof(contactURIBuf) )));
	if (regId>0) {
		this->regId = regId;
		this->setFlowToken( reg );
	}

	callId.getAsCStr( this->callIdBuf, sizeof(callIdBuf) );
	this->cseq = cseq;
	time_t now = ::time(0);
	this->registeredAt = now;
	this->expiration = now + expiration;

	// GRUU processing
	instanceId.getAsCStr( this->instanceId, sizeof(this->instanceId) );

	// Path processing
	path.getAsCStr( this->pathbuf, sizeof(this->pathbuf) );

	this->event_state = E_REGISTERED;
	this->methods = methods;
}

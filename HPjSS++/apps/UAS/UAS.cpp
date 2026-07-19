#include "stdafx.h"

#ifdef DEBUG_TX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stddef.h>
#include "../src/transport/TxContext.h"
#include "../src/transport/RxContext.h"
#endif

// a single header file to be included by applications
#include "SIPStack.h"
//#include "MyTrace.h"

#include "SDP.h"

#include "../src/util/Logger.h"

using namespace SIP;
using namespace SIP::RFC3261;

#define AUTH
static int endtime = 0x7FFFFFFF;	// unlimited
static int cps = 2000;
static int call_duration = 3;
static int port    = 6060;
static int threads = 5;
static bool auth = false;
static bool trace = false;
static bool rel100 = false;
static bool tempGRUU = false;
static bool sdp = false;
static char domain[ 64 ] = "alcatel-lucent.com";
static char  proxy[ 64 ] = "sip:127.0.0.1";

static const string features[] = { "100rel", "timer", "gruu", string() };
static Util::UAS::REQUIRE_CHECK requireCheck( features );


static bool parseArguments( int argc, char* argv[] )
{
	util::Logger::programName = argv[0];

	for (int n=1; n<argc; ++n) {
		if (::strcmp(argv[n],"-time")==0) {
			endtime = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-duration")==0) {
			call_duration = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-auth")==0) {
			auth = true;
			TraceEx( "Authentication enabled" );
		} else if (::strcmp(argv[n],"-100rel")==0) {
			rel100 = true;
			TraceEx( "100rel enabled" );
		} else if (::strcmp(argv[n],"-trace")==0) {
			trace = true;
			TraceEx( "trace enabled" );
		} else if (::strcmp(argv[n],"-sdp")==0) {
			sdp = true;
			TraceEx( "SDP parsing enabled" );
		} else if (::strcmp(argv[n],"-truu")==0) {
			tempGRUU = true;
			TraceEx( "use of TRUU enabled" );
		} else if (::strcmp(argv[n],"-cps")==0) {
			cps = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-port")==0) {
			port = ::atoi( argv[++n] );
			::fprintf( stderr, "Local port set to %d", port );
		} else if (::strcmp(argv[n],"-threads")==0) {
			threads = ::atoi( argv[++n] );
			::fprintf( stderr, "#threads set to %d", threads);
		} else if (::strcmp(argv[n],"-domain")==0) {
			SNPRINTF( domain, sizeof(domain), "%s", argv[++n] );
			::fprintf( stderr, "Domain set to %s", domain );
		} else if (::strcmp(argv[n],"-proxy")==0) {
			SNPRINTF( proxy, sizeof(proxy), "%s", argv[++n] );
			::fprintf( stderr, "Proxy set to %s", proxy );
		} else {
			::fprintf( stderr, "Unknown argument: %s", argv[n] );

			::fprintf( stderr, "\nUsage: UAS [-time <sss>] [-cps <nnn>] [-duration <dd>]"
				" [-port <nnnn>] [-threads <T>] [-proxy uri] [-domain str] [-auth] [-100rel] [-trace]" );
			::fprintf( stderr, "\n<sss> time is in seconds, when provided proxy exists after that" );
			::fprintf( stderr, "\n<nnn> dialogs is max. number of parallel dialogs to support, used for resource allocation" );
			::fprintf( stderr, "\n<nnnn> port is local port, default %d", port );
			::fprintf( stderr, "\n<T> #threads, default %d", threads );			
			return false;
		}
	}
	return true;
}

namespace SIP { namespace impl {
	unsigned char* calcHA1( unsigned char buf[16], 
		const string& user, const string& realm, const string& password );
}}

static class AuthReply : public AuthHandler
{
	// AuthHandler
	virtual string onChallengeResponse( const struct Challenge& ch, const ChallengeResponse &res ) {
		
		if ( ch.isMD5Session() ) {

			// This would normally be obtained elsewhere
			impl::calcHA1( res.sessionKey, res.user, ch.realm, "test123" );
			return res.createMD5SessionKey( util::string( (char*) res.sessionKey,16 ), ch );
		} else return "test123";
	}
} replyer;

static const util::string MY_SDP = 
	"v=0\r\n"
	"o=user1 53655765 2353687637 IN IP4 127.0.0.1\r\n"
	"s=-\r\n"
	"c=IN IP4 0.0.0.0\r\n"
	"t=0 0\r\n"
	"m=audio 10000 RTP/AVP 0\r\n"
	"a=rtpmap:0 PCMU/8000\r\n";

/**
 * INVITE ST callback function, to introduce delay between 180 and 200
 */
static void CALLBACK onINVITETimer( ServerTransaction &ist, Dialog *d )
{
	// test: no response after first 180, not working because of CANCEL
	// if (ist.getRequest().getRequestURI().getUser().equals("user000")) return;
	
	if (d) {
		//if (d->isActive()) {	// danger (todo:fix) dialog may already have been freed (and then reused...)
			// 2xx SHOULD contain Allow
			RFC3261::AllowHeader allow( "ACK,BYE,CANCEL,INVITE,UPDATE,PRACK" );
			RFC3261::ContentTypeHeader cType( "application/sdp" );
			allow.setNext( &cType );

#ifdef SESSION_TIMER
			// support session timer
			RFC4028::SessionExpiresHeader *se = (RFC4028::SessionExpiresHeader*) 
				ist.getRequest().getFirstHeader( H_SESSION_EXPIRES );
			RFC4028::MinSEHeader *minse = (RFC4028::MinSEHeader*)
				ist.getRequest().getFirstHeader( H_MIN_SE );
			
			RFC4028::SessionExpiresHeader myse( minse ? minse->getValue() : 60 );

			if ( se==0 ) {
				se = &myse;	// UAC supports but did not propose a value
			} else {
				se->removeFromMessage();
			}

			RFC3261::RequireHeader timer("timer");
			if (se) {
				cType.setNext( se );
				Param refresher("refresher", "uas");
				se->addParameter( refresher );	// replaces any existing
				if ( ist.getRequest().isSupported("timer") ) {
					se->setNext( &timer );
				}
			}
#endif

#ifdef AUTH
			// repeat this, to calculate Auth-Info
			Util::UAS::CHALLENGE ch( "example.com" /*, "opaque" */ );
			if (auth) {
				if (!ch.isAuthorized( ist.getRequest(), 0, replyer, 
					Util::UAS::E_CALC_AUTHINFO | Util::UAS::E_USE_MD5_SESS )) {
					d->sendResponse( FORBIDDEN, ist.getRequest(), &ist, NULL );
					return;
				}
				RFC3261::AuthenticationInfoHeader& ah = ch.createAuthorizationInfo( MY_SDP );
#ifdef SESSION_TIMER
				if (se) se->setNext( &ah ); 
				else 
#endif					
				cType.setNext( &ah );
			}
#endif	// AUTH
			
			d->sendResponse( OK, ist.getRequest(), &ist, &allow , MY_SDP );

		//} else {
		//	G_SIPResponse ne( SERVER_INTERNAL_ERROR, ist.getRequest() );
		//	ist.sendResponse( ne );
		//}
	}
}


int main(int argc, char* argv[])
{
	if (!parseArguments(argc,argv)) {
		return -1;
	}

// debug memory allocation
#ifdef _DEBUG
	int flags = ::_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG );
	flags |= _CRTDBG_LEAK_CHECK_DF;
	flags |= _CRTDBG_CHECK_ALWAYS_DF;
	::_CrtSetDbgFlag( flags );

	//::_CrtSetBreakAlloc( 80 );
#endif

	class UAS : public SIPDialogUser
	{
		char gruuBuf[80];
		URI gruu;	// public or temp

	public:
		SIPStack* stack;
		SIPDialogLayer* dialogLayer; 

		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {

			// 13.3.1 : first do 8.2

			// 8.2.0 : authentication
#ifdef AUTH
			Util::UAS::CHALLENGE ch( "example.com" /*, "opaque" */ );
			// XX some overhead: calculating this again before sending 2xx
			if ( auth && !ch.isAuthorized( rq, &p, replyer, Util::UAS::E_USE_MD5_SESS 
				/* | Util::UAS::E_CALC_AUTHINFO */ )) return;			
#endif

			// 8.2.1 : method inspection (could build this into the stack, have app indicate mask)
			switch ( rq.getMethodToken() )
			{
			case M_ACK:		// should come via processACK
				assert(0);
				break;

			case M_BYE:		// should come via processInDialog, no match -> 487 by stack
				assert(0);
				break;

			case M_INVITE:
				break;		// OK

			case M_CANCEL:
				assert(0);	// should come via processCancel
				break;

			case T_UNKNOWN:	// stack does not support this yet, but...
			{
				G_SIPResponse ni( NOT_IMPLEMENTED, rq );
				p.sendResponse( ni );
				return;
			}

			default:
				// generate 405 (method not allowed), MUST add Allow header
				G_SIPResponse na( METHOD_NOT_ALLOWED, rq );
				RFC3261::AllowHeader allowed( "ACK,BYE,CANCEL,INVITE,UPDATE,PRACK" );
				na.appendHeader( allowed );
				p.sendResponse( na );
				return;
			}

			// This UAS does not support failover, so refuse requests that have a to-tag
			// but dont match a dialog
			if (rq.getToHeader().getTag().isValid()) {
				p.sendErrorResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, string::INVALID, 0, rq, NULL );
				return;
			}

			// 8.2.2.1 To and Request-URI
			if ( !rq.getRequestURI().isSIP_URI() ) {				
				p.sendErrorResponse( UNSUPPORTED_URI_SCHEME, string::INVALID, 0, rq, NULL );
				return;
			}

			// 8.2.2.2 Merged request: cannot check for that yet, and expensive!

			// 8.2.2.3 Require check. 
			try {
				requireCheck.checkRequire( rq, p );
			} catch (UnsupportedExtensionException &uee) {
				RFC3261::UnsupportedHeader uh( uee.getExtension() );
				p.sendErrorResponse( BAD_EXTENSION, string::INVALID, &uh, rq, NULL );
				return;
			}

			// RFC is not very explicit about this, but seems to assume 
			// ST is created here
			ServerTransaction &st = p.getNewServerTransaction( rq, NULL );

			// 8.2.3 Content processing
			if ( rq.getMethodToken() == M_INVITE ) {
				ContentTypeHeader *ct = (ContentTypeHeader*) rq.getFirstHeader( H_CONTENT_TYPE );
				static util::string SDP_TYPE = "application/sdp";
				
				// MUST be present if body.length != 0
				if ( ct && !ct->equals( "application", "sdp" ) ) {
					AcceptHeader ah( SDP_TYPE );
					p.sendErrorResponse( UNSUPPORTED_MEDIA_TYPE, string::INVALID, &ah, rq, &st );
					return;
				} else if ( !ct && rq.getBody().getLength() != 0) {
					AcceptHeader ah( SDP_TYPE );
					p.sendErrorResponse( BAD_REQUEST, "Missing Content-Type", &ah, rq, &st );
					return;
				}

				// Test: SDP parsing
				if ( ct && sdp ) {
					try {
						SDP::SessionDescription sd( rq.getBody() );
						
						for (int m = sd.getMediaCount()-1; m>=0; --m) {
							const SDP::MediaDescription &md = sd.getMediaDescription(m);
							for (int a = md.getAttributeCount() - 1; a>=0; --a) {
								md.getAttribute(a).getValue();
							}
						}
					} catch (SDP::ParseException &pe) {
						AcceptHeader ah( SDP_TYPE );
						p.sendErrorResponse( NOT_ACCEPTABLE_HERE, string::INVALID, &ah, rq, &st );
						return;
					}
				}

				// Test: Answermode
				RFCxxxx::AnswerModeHeader *am = (RFCxxxx::AnswerModeHeader *) rq.getFirstHeader( H_ANSWER_MODE );
				if (am) {
					TraceEx( "\nAnswerMode: %.*s", am->getAnswerMode().getLength(), 
						am->getAnswerMode().getChars() );
				}

				/* Test: redirect (already created ST, should not) */
				if ( rq.getCSeqHeader().getSequenceNumber() == 100 && !rq.getRequestURI().hasParameter("redir") ) {
					G_SIPResponse redir( MOVED_TEMPORARILY, rq );
					RFC3261::ContactHeader contact( string::INVALID, p.getURI() );
					Param red("redir");
					/* test TLS server side 
					contact.getURI().setScheme( URI::SIPS );
					contact.getURI().setPort( port+1 );
					* end test */
					contact.getURI().addParameter( red );
					redir.appendHeader( contact );
					st.sendResponse( redir );
					return;
				}


				// at this point: create the dialog

				// Also perform dialog-creation rules: 12.1.1
				try {
					Dialog& d = dialogLayer->getNewDialog( st, this->gruu );

					// 13.3.1 UAS INVITE processing: we simply answer 180, 200
					RFC3261::AllowHeader allow( "ACK,BYE,CANCEL,INVITE,UPDATE,PRACK" );
					RFC3261::ContentTypeHeader cType( "application/sdp" );
					allow.setNext( &cType );

					d.sendResponse( RINGING, rq, &st, &allow, MY_SDP, rel100 );	// may use 100rel

					// Wait .5 secs, client CANCELs
					// SLEEP( 500 );

//#ifdef AUTH
					// XX Cannot set this with timer. Could pre-formulate a response,
					// serialize it, and then delay sending it
//					allow.setNext( &ch.createAuthorizationInfo() );
//#endif
					// d.sendResponse( OK, rq, &st, &allow );
					st.setTimer( 3000, onINVITETimer );
				} catch (InsufficientMemoryException &) {
					p.sendErrorResponse( SERVER_INTERNAL_ERROR, 
						"Insufficient dialog resources", NULL, rq, &st );
				} catch (BadRequest &bm) {
					throw bm;
				} catch (ProtocolException &) {
					// Can be because INVITE was CANCELed, ignore it
				}
			}
		}

		virtual void processACK( SIPRequest &ack, SIPTxPoint &p, Dialog &d )
		{
			// OK, and ignore
/*
			// test: send new INVITE with Replaces (@todo test for support in INVITE)
			unsigned callid[8];
			AllowHeader allow( "ACK,BYE,CANCEL,INVITE,PRACK,UPDATE" );

			// alt: use Contact URI as To header (incl ;gr)
			G_SIPRequest invite( M_INVITE, d.getRemoteURI(), 
				(ack.getToHeader()), (ack.getFromHeader()), 
				dialogLayer->generateCallID(callid,p.getIPAddress() ) );
			invite.appendHeader( allow );
			invite.setBody( "application/sdp", sdp );

			Param from_tag( "from-tag", ack.getToHeader().getTag() );
			Param to_tag( "to-tag", ack.getFromHeader().getTag() );
			from_tag.setNext( &to_tag );			
			RFC3891::ReplacesHeader replaces( ack.getCallIDHeader().getValue(), from_tag );
			invite.appendHeader( replaces );

			ClientTransaction &ct = p.getNewClientTransaction( invite );
			Dialog &d2 = dialogLayer->getNewDialog( ct, URI::invalid );

			d2.sendInitialRequest( ct );
*/
		}

		virtual void processInDialogRequest( SIPRequest &rq, SIPTxPoint &p, Dialog &dialog ) 
		{
			// should be BYE or UPDATE
			assert( rq.getMethodToken() == M_BYE 
				|| rq.getMethodToken() == M_UPDATE || rq.getMethodToken() == M_PRACK );

			// 13.3.1 : first do 8.2

			// 8.2.0 : authentication
#ifdef AUTH
			Util::UAS::CHALLENGE ch( "example.com" /*, "opaque" */ );
			if ( auth && !ch.isAuthorized( rq, &p, replyer, 
				Util::UAS::E_CALC_AUTHINFO | Util::UAS::E_USE_MD5_SESS )) return;
			Header *add = auth ? &ch.createAuthorizationInfo( string("") ) : 0;
#else
			Header *add = 0;
#endif

			// after challenging
			ServerTransaction &st = p.getNewServerTransaction( rq, &dialog );

#ifdef SESSION_TIMER
			// support session timer
			RFC4028::SessionExpiresHeader *se = (RFC4028::SessionExpiresHeader*) 
				rq.getFirstHeader( H_SESSION_EXPIRES );
			RFC3261::RequireHeader timer("timer");
			if (se) {
				if (add) add->setNext(&timer); else add = &timer;
				se->removeFromMessage();
				Param refresher("refresher", 
					rq.getCSeqHeader().getSequenceNumber() % 2 ? "uac" : "uas" );
				se->addParameter( refresher, false );	// do not replace if existing, see RFC4028
				timer.setNext( se );
			}
#endif
			dialog.sendResponse( OK, rq, &st, add );
		}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, 
			ClientTransaction* ct, Dialog *d ) {

			TraceEx( "processResponse %d", res.getStatusCode() );
			
			// for REGISTER
			if (IS_CHALLENGE( res.getStatusCode() ) && ct ) {
				dialogLayer->handleChallenge( *ct, res );
				return;
			}

			switch ( res.getCSeqHeader().getMethodToken() )
			{
			case M_REGISTER:
				if ( IS_SUCCESS( res.getStatusCode() )) {
					RFC3261::ContactHeader *c = (RFC3261::ContactHeader*) res.getFirstHeader( H_CONTACT );
					if (c) {
						util::string pub_gruu = c->getParameter( tempGRUU ? "temp-gruu" : "pub-gruu");
						if (pub_gruu.isValid()) {
							int l = pub_gruu.getAsCStr( this->gruuBuf, sizeof(this->gruuBuf) );
							this->gruu = URI( util::string(this->gruuBuf,l) );
						}
					}
				}
				break;

			case M_INVITE:	// due to INVITE w/Replaces after ACK
				if ( IS_SUCCESS( res.getStatusCode() ) && d ) {
					d->sendACK( res.getCSeqHeader().getSequenceNumber() );
				}
				break;

			}
		}

		virtual void processError( E_ERROR e, void *data) {
			TraceEx( "Ignoring onError(%d)", e );
		}

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res ) 
		{
			res.setResponse( "user", "test123" );
			return true;
		}

		virtual bool onDialogEnded( Dialog &ended )
		{
			return true;
		}

		virtual void onRegistrationStatusChange( Registration&, bool registered )
		{

		}

	} uas;

	SIPDialogLayer &dialogLayer = SIPDialogLayer::createInstance( uas, cps * call_duration );
	SIPStack &stack = SIPStack::createInstance();
	uas.stack = &stack;
	uas.dialogLayer = &dialogLayer;
	SIPTxPoint &tx = stack.addTransceiverPoint( dialogLayer, port, 
		Transport::ALL_SUPPORTED );

	class Tracer : public SIPMessageTracing {
		virtual void onReceivedMessage( const util::string &msg, const util::string &from ) {
			// cannot show more than 1024 bytes like this...
#ifndef NDEBUG
#ifndef TRACEMAXSTRING
#define TRACEMAXSTRING 1024
#endif
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "rx: [bytes=%d] cut\n%.*s", msg.getLength(), 
					TRACEMAXSTRING, msg.getChars() );
			} else {
				TraceEx( "rx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
			}
#endif
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
#ifndef NDEBUG
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "tx: [bytes=%d] cut\n%.*s", msg.getLength(), 
					TRACEMAXSTRING, msg.getChars() );
			} else {
				TraceEx( "tx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
			}
#endif
		}
	} tracer;
	
	if (trace) stack.setTracing( &tracer );

	SIP::TrafficProfile profile( TrafficProfile::E_B2BUA, 3, cps, call_duration );	
	profile.threads = threads;
	stack.startListening( profile );	
	
	// register a bunch of endpoints on the same contact
	for (int r=0; r<1; ++r) {

		char contactName[8];
		SNPRINTF( contactName, sizeof(contactName), "user%03d", r );

		URI user( URI::SIP, "uas", domain );		
		Param instanceId("+sip.instance","<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>",Param::E_QUOTED);
		try {
			dialogLayer.doRegister( URI(proxy), user, user, &instanceId, NULL, tx, contactName );
		} catch (SIP::IOException &ioe) {
			TraceEx( "IOE: %s", ioe.what() );
		}

		// need to wait between attempts
		SLEEP( 1000 );
	

/*		
		RFC3261::FromHeader from( util::string::INVALID, user );
		RFC3261::ToHeader to( util::string::INVALID, user );
		unsigned callid[6];
		G_SIPRequest reg( M_REGISTER, domain, from, to,
			dialogLayer.generateCallID(	callid, tx.getIPAddress() ) );

		// add Contact
		RFC3261::ContactHeader contact( util::string::INVALID, contactURI );
		reg.appendHeader( contact );

		// add Route header to proxy
		RFC3261::LooseRouteHeader rh( URI("sip:127.0.0.1") );
		reg.prependHeader( rh );
		tx.getNewClientTransaction( reg ).sendRequest();
*/
	}

	::fprintf( stdout, "\nUAS waiting indefinitely on UDP+TCP port %d...", port );

	// FILE *out = ::fopen( "resources.txt", "w" );

	// ::fprintf( out, "Time(sec)\trx_buf\trx_buf_pool\ttx_buf\ttx_buf_pool\tcts\ticts_pool\tnicts_pool\tsts\tists_pool\tnists_pool\tmem(KB)" );

	int time=0;
	// SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION info[2];
	do {
		SLEEP( 1000 );
//#ifdef _DEBUG
		stack.printResources( time, stderr );
		dialogLayer.printResources( stderr, time%60==0 );
//#endif

	} while ( ++time < endtime );	// run for X minutes

	::fprintf( stdout, "\nWoke up, waiting 40 seconds" );
	
	// ::fclose( out );

	// Let all transactions expire
	SLEEP( 1000 );
	stack.shutdown(&dialogLayer);
	TraceEx( "main thread returning 0" );
	return 0;
}


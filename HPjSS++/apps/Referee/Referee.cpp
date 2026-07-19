/**
 * Examples UAS application that receives an out-of-dialog REFER and initiates an INVITE to the
 * designated target. It also sends out NOTIFYs for progress
 */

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

#include "../src/util/Logger.h"

using namespace SIP;
using namespace SIP::RFC3261;

// #define AUTH


static int endtime = 0x7FFFFFFF;	// unlimited
static int cps = 2000;
static int call_duration = 3;
static int port    = 7070;
static int threads = 5;

static SIPDialogLayer* dialogLayer;
static SIPTxPoint *tx;

static bool parseArguments( int argc, char* argv[] )
{
	util::Logger::programName = argv[0];

	for (int n=1; n<argc; ++n) {
		if (::strcmp(argv[n],"-time")==0) {
			endtime = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-duration")==0) {
			call_duration = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-cps")==0) {
			cps = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-port")==0) {
			port = ::atoi( argv[++n] );
			::fprintf( stderr, "Local port set to %d", port );
		} else if (::strcmp(argv[n],"-threads")==0) {
			threads = ::atoi( argv[++n] );
			::fprintf( stderr, "#threads set to %d", threads);
		} else {
			::fprintf( stderr, "Unknown argument: %s", argv[n] );

			::fprintf( stderr, "\nUsage: UAS [-time <sss>] [-cps <nnn>] [-duration <dd>] [-port <nnnn>] [-threads <T>]" );
			::fprintf( stderr, "\n<sss> time is in seconds, when provided proxy exists after that" );
			::fprintf( stderr, "\n<nnn> dialogs is max. number of parallel dialogs to support, used for resource allocation" );
			::fprintf( stderr, "\n<nnnn> port is local port, default %d", port );
			::fprintf( stderr, "\n<T> #threads, default %d", threads );
			return false;
		}
	}
	return true;
}

static const util::string sdp = 
	"v=0\r\n"
	"o=user1 53655765 2353687637 IN IP4 127.0.0.1\r\n"
	"s=-\r\n"
	"c=IN IP4 0.0.0.0\r\n"
	"t=0 0\r\n"
	"m=audio 10000 RTP/AVP 0\r\n"
	"a=rtpmap:0 PCMU/8000\r\n";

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

	class Referee : public SIPDialogUser, public AuthHandler, public NotifierHandler
	{
	public:
		SIPStack* stack;

		// AuthHandler
		virtual string onChallengeResponse( const struct Challenge& challenge, 
			const ChallengeResponse &res ) {
			return "secret";
		}

		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {

			// 13.3.1 : first do 8.2

			// 8.2.0 : authentication
#ifdef AUTH
			UASUtil::CHALLENGE ch( "example.com" /*, "opaque" */ );
			if (!ch.isAuthorized( rq, p, *this, UASUtil::E_CALC_AUTHINFO )) return;			
#endif

			// 8.2.1 : method inspection (could build this into the stack, have app indicate mask)
			switch ( rq.getMethodToken() )
			{
			case M_REFER:
				break;		// OK
			
			case T_UNKNOWN:	// stack does not support this yet, but...
			{
				G_SIPResponse ni( NOT_IMPLEMENTED, rq );
				p.sendResponse( ni );
				return;
			}

			default:
				// generate 405 (method not allowed), MUST add Allow header
				G_SIPResponse na( METHOD_NOT_ALLOWED, rq );
				RFC3261::AllowHeader allowed( "REFER" );
				na.appendHeader( allowed );
				p.sendResponse( na );
				return;
			}

			// This UAS does not support failover, so refuse requests that have a to-tag
			// but dont match a dialog
			if (rq.getToHeader().getTag().isValid()) {
				G_SIPResponse noCall( CALL_OR_TRANSACTION_DOES_NOT_EXIST, rq );
				p.sendResponse( noCall );
				return;
			}

			// 8.2.2.1 To and Request-URI
			if ( !rq.getRequestURI().isSIP_URI() ) {
				G_SIPResponse uus( UNSUPPORTED_URI_SCHEME, rq );
				p.sendResponse( uus );
				return;
			}

			// RFC is not very explicit about this, but seems to assume 
			// ST is created here
			ServerTransaction &st = p.getNewServerTransaction( rq, NULL );

			// 8.2.2.2 Merged request: cannot check for that yet, and expensive!

			// 8.2.2.3 Require check. Since we dont support any tags, one or more causes failure
			RequireHeader *require = (RequireHeader *) rq.getFirstHeader( H_REQUIRE ); 
			if (require) {
				RFC3261::UnsupportedHeader uh( require->getValue() );
				p.sendErrorResponse( BAD_EXTENSION, string::INVALID, &uh, rq, &st );
				return;
			}

			// 8.2.3 Content processing
			if ( rq.getMethodToken() == M_REFER ) {
				// at this point: create the dialog

				// Also perform dialog-creation rules: 12.1.1
				try {
					Dialog& d = dialogLayer->getNewDialog( st );
					Notification *not = d.acceptRefer( st, *this, 600, true );	// use Refer-Sub

					RFC3515::ReferToHeader *referTo = rq.getReferTo();
					
					// RFC3892: MUST copy Referred-By if present
					RFC3892::ReferredByHeader *refBy = rq.getReferredBy();
					if (refBy) refBy->removeFromMessage();

					this->referTo( referTo->getURI(), not, refBy );
					// not.sendNotify();


					// Wait .5 secs, client CANCELs
					// SLEEP( 500 );
				} catch (InsufficientMemoryException &im) {
					// XX or 503?
					p.sendErrorResponse( SERVER_INTERNAL_ERROR, im.what(), NULL, rq, &st );					
				} catch (BadRequest &bm) {
					throw bm;
				} catch (ProtocolException &) {
					// Can be because INVITE was CANCELed, ignore it
				}
			}
		}

		void referTo( URI &refTo, Notification *not, RFC3892::ReferredByHeader *refBy )
		{
			// First, strip 'method'
			char buf[80];
			util::string method = refTo.removeParameter( "method", buf, sizeof(buf) );

			FromHeader from( "uac", URI( URI::SIP, "uac", "example.com" ) );
			ToHeader to( "uas", refTo );
			unsigned callid[8];
			AllowHeader allow( "ACK,BYE,CANCEL,INVITE,UPDATE,REFER" );

			G_SIPRequest invite( M_INVITE, refTo, from, to, 
				dialogLayer->generateCallID(callid,tx->getIPAddress() ), 
				1 );

			// Support other methods too
			if (method.isValid()) invite.setMethod( method );

			// Construct these *after* the request!
			char workbuf[256];
			URI::Headers headers = refTo.getHeaders( workbuf, sizeof(workbuf) );
			// refTo.removeHeaders();
			headers.append( invite );

			invite.appendHeader( allow );
			
			if (refBy) invite.appendHeader( *refBy );

			/* send it Via the SFP, and then via the lb proxy
			URI lbProxy( URI::SIP, string(), "135.85.66.90", 5072 );
			Param lr("lr"); lbProxy.addParameter( lr );
			Param lb("lb"); lbProxy.addParameter( lb );
			RouteHeader lbRoute( string(), lbProxy );
			invite.prependHeader( lbRoute );	// prepend better
			*/
			URI sfp( URI::SIP, string(), "127.0.0.1"/*tx->getIPAddress()*/ );
			// URI sfp( URI::SIP, string(), "255.255.255.255", 5060 );
			Param lr("lr");
			sfp.addParameter( lr );
			//Param tcp("transport","tcp");
			//sfp.setTransportParam( tcp );
			RouteHeader sfpRoute( sfp );
			invite.prependHeader( sfpRoute );	// prepend better

			invite.setBody( "application/sdp", sdp );

			ClientTransaction &ct = tx->getNewClientTransaction( invite );
			Dialog &d = dialogLayer->getNewDialog( ct, URI::invalid, Transport::UDP );

			d.setApplicationData( not );

			// test RFC4028, 3 minute session timer
			d.sendInitialRequest( ct, 0, 180 );

			// Wait 1 seconds, then CANCEL
			// ::Sleep( 1000 );
			// ct.cancel();

			// ::Sleep( 5000 );
		}

		virtual void processACK( SIPRequest &ack, SIPTxPoint &p, Dialog &d )
		{
			// OK, and ignore
		}

		virtual void processInDialogRequest( SIPRequest& rq, SIPTxPoint &p, Dialog &dialog ) 
		{
			// should be BYE or UPDATE, can be unSUBSCRIBE for REFER
			assert( rq.getMethodToken() == M_BYE || rq.getMethodToken() == M_UPDATE 
				|| rq.getMethodToken() == M_SUBSCRIBE );

			// 13.3.1 : first do 8.2

			// 8.2.0 : authentication
#ifdef AUTH
			UASUtil::CHALLENGE ch( "example.com" /*, "opaque" */ );
			if (!ch.isAuthorized( rq, p, NULL, *this, UASUtil::E_CALC_AUTHINFO )) return;			
#endif

#ifdef AUTH
			Header *add = &ch.createAuthorizationInfo();
#else
			Header *add = 0;
#endif

			// Create ST *after* challenging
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
				se->addParameter( refresher );	// replaces any existing
				timer.setNext( se );
			}
#endif
			dialog.sendResponse( OK, rq, &st, add );
		}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, 
			ClientTransaction* ct, Dialog *d ) {

			switch( res.getCSeqHeader().getMethodToken() )
			{
			case M_INVITE:

				// report progress
				bool is2xx = IS_SUCCESS( res.getStatusCode() );
				if (d) {
					Notification *not = (Notification*) d->getApplicationData();
					if (not) {
						RFC3261::ContentTypeHeader ctt("message/sipfrag");
						not->notify( &ctt, res.getStatusLine(), 0,
							is2xx ? string("noresource") : string::INVALID );
					}
					if ( is2xx ) {
						d->sendACK( res.getCSeqHeader().getSequenceNumber() );
						d->end(1000);
					}
				}
			}

		}

		virtual void processError( E_ERROR e, void *data) {
			TraceEx( "Ignoring onError(%d)", e );
		}

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res ) 
		{
			res.password = "secret";
			return true;
		}

		virtual bool onDialogEnded( Dialog &ended )
		{
			return true;
		}

		virtual void onRegistrationStatusChange( bool registered )
		{

		}

		/**
		 * Receives reSUBSCRIBE or unSUBSCRIBE from UAC
		 */
		virtual void onRefresh( Notification& n, SIPRequest &subscribe, SIPTxPoint &p ) {
			TraceEx( "onRefresh n=%x", &n );

			ServerTransaction &st = p.getNewServerTransaction( subscribe, &n.getDialog() );

			// Expires & Contact is mandatory in 2xx
			ExpiresHeader expires( 0 );
			n.getDialog().sendResponse( SIP::OK, subscribe, &st, &expires );
			// this frees request buffer

			// First! get Subscription ptr, before dialog is killed
			Subscription *sub = (Subscription*) n.getApplicationData();

			// Assume it contains expires(0) for our scenario
			n.setApplicationData(0);		// clear it, for assert detection
			
			// Clear this before sending NOTIFY with terminate
			if (sub) sub->setApplicationData(0);
			
			n.terminate();					// this deletes the Notify object and the dialog
			if (sub) sub->end();
		}

		virtual void onUnsubscribe( Notification& n, SIPRequest &unsubscribe, SIPTxPoint &p ) {

			Subscription *sub = (Subscription*) n.getApplicationData();
			n.setApplicationData(0);
			if (sub) sub->setApplicationData(0);

			n.acceptUnsubscribe( p.getNewServerTransaction( unsubscribe, &n.getDialog() ) );
			if (sub) sub->end();
		}

		virtual void onEnded( Notification& n, E_END_REASON r ) {
			TraceEx( "onExpired n=%x", &n );

			Subscription *sub = (Subscription*) n.getApplicationData();
			if (sub) {
				n.setApplicationData(0);
				sub->setApplicationData(0);
				sub->end();
			}
			if ( r == E_NOT_INTERNAL || r == E_NOT_TIMEOUT ) {
				n.terminate();
			}
		}

		virtual void onLocalIPChanged( Notification &n ) {
			n.notify( 0, string(), 60, string() );
		}

	} uas;

	dialogLayer = &SIPDialogLayer::createInstance( uas, cps * call_duration );
	SIPStack &stack = SIPStack::createInstance();
	uas.stack = &stack;
	tx = &stack.addTransceiverPoint( *dialogLayer, port );

	class Tracer : public SIPMessageTracing {
		virtual void onReceivedMessage( const util::string &msg, const util::string &from ) {
			// cannot show more than 1024 bytes like this...
#ifndef NDEBUG
#define TRACEMAXSTRING 1024
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "rx: [bytes=%d] cut\n%.*s", msg.getLength(), 
					TRACEMAXSTRING, msg.getChars() );
			} else {
				TraceEx( "rx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
			}
#endif
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
// #ifndef NDEBUG
#if 1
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
#ifndef NDEBUG	
	stack.setTracing( &tracer );
#endif
	SIP::TrafficProfile profile( TrafficProfile::E_UAS, 3, cps, call_duration );	
	profile.threads = threads;
	stack.startListening( profile );	
	
	/* register a bunch of endpoints on the same contact
	URI domain( URI::SIP, util::string::INVALID, "bell-labs.com" );
	for (int r=0; r<1; ++r) {
		char username[20];
		_snprintf( username, sizeof(username), "+31715235%03d", r );
		URI user( URI::SIP, username, domain.getHost() );
		RFC3261::FromHeader from( util::string::INVALID, user );
		RFC3261::ToHeader to( util::string::INVALID, user );
		unsigned callid[6];
		G_SIPRequest reg( M_REGISTER, domain, from, to,
			dialogLayer.generateCallID(	callid ) );

		// add Contact
		RFC3261::ContactHeader contact( util::string::INVALID, tx.getURI() );
		reg.appendHeader( contact );

		// add Route header to proxy
		RFC3261::LooseRouteHeader rh( URI("sip:135.244.64.225") );
		reg.prependHeader( rh );
		tx.getNewClientTransaction( reg ).sendRequest();
	}*/

	::fprintf( stdout, "\nUAS waiting indefinitely on UDP+TCP port %d...", port );

	// FILE *out = ::fopen( "resources.txt", "w" );

	// ::fprintf( out, "Time(sec)\trx_buf\trx_buf_pool\ttx_buf\ttx_buf_pool\tcts\ticts_pool\tnicts_pool\tsts\tists_pool\tnists_pool\tmem(KB)" );

	int time=0;
	// SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION info[2];
	do {
		SLEEP( 1000 );
//#ifdef _DEBUG
		stack.printResources( time, stderr );
		dialogLayer->printResources( stderr, time%60==0 );
//#endif

	} while ( ++time < endtime );	// run for X minutes

	::fprintf( stdout, "\nWoke up, waiting 40 seconds" );
	
	// ::fclose( out );

	// Let all transactions expire
	SLEEP( 1000 );
	stack.shutdown(dialogLayer);
	TraceEx( "main thread returning 0" );
	return 0;
}


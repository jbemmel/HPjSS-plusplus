#include "stdafx.h"

// a single header file to be included by applications
#include "SIPStack.h"
#include "../src/MyTrace.h"
#include "../src/util/Logger.h"

using namespace SIP;
using namespace SIP::RFC3261;

static bool stop = false;

static SIPStack *stack;
static SIPDialogLayer *dialogLayer;
static SIPTxPoint *tx;

static int cseq = 0;
static int endtime = 0x7FFFFFFF;	// unlimited
static int publish_interval = 10;
static int port    = 5040;

static char uri[ 80 ] = "sip:user@example.com";
static char proxy[ 80 ] = "sip:127.0.0.1";

static bool parseArguments( int argc, char* argv[] )
{
	util::Logger::programName = argv[0];

	for (int n=1; n<argc; ++n) {
		if (::strcmp(argv[n],"-time")==0) {
			endtime = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-interval")==0) {
			publish_interval = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-port")==0) {
			port = ::atoi( argv[++n] );
			::fprintf( stderr, "Local port set to %d", port );
		} else if (::strcmp(argv[n],"-user")==0) {
			::strncpy( uri, argv[++n], sizeof(uri) );
			::fprintf( stderr, "User URI set to %s", uri );
		} else if (::strcmp(argv[n],"-proxy")==0) {
			::strncpy( proxy, argv[++n], sizeof(proxy) );
			::fprintf( stderr, "Proxy set to %s", proxy );
		} else {
			::fprintf( stderr, "Unknown argument: %s", argv[n] );

			::fprintf( stderr, "\nUsage: Watcher [-user uri] [-time <sss>] [-interval <dd>]"
				" [-port <nnnn>] [-proxy uri]" );
			::fprintf( stderr, "\n<sss> time is in seconds, when provided program exists after that" );			
			::fprintf( stderr, "\n<nnnn> port is local port, default %d", port );			
			return false;
		}
	}
	return true;
}

static class AuthReply : public AuthHandler
{
	// AuthHandler
	virtual string onChallengeResponse( const struct Challenge& challenge, 
		const ChallengeResponse &res ) {
		return "test123";
	}
} replyer;

int __cdecl main(int argc, char* argv[])
{
// debug memory allocation
#ifdef _DEBUG
	int flags = ::_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG );
	flags |= _CRTDBG_LEAK_CHECK_DF;
	flags |= _CRTDBG_CHECK_ALWAYS_DF;
	::_CrtSetDbgFlag( flags );

	//::_CrtSetBreakAlloc( 80 );
#endif

	if (!parseArguments( argc, argv )) ::exit( -1 );

	/**
	 * Sends a SUBSCRIBE, and waits for NOTIFYs. When NOTIFY (state=active) is received,
	 * sends unSUBSCRIBE. When NOTIFY (terminated) is received, starts from scratch
	 */
	class Watcher : public SIPDialogUser, public SubscriberHandler {

	public:
		void sendSUBSCRIBE( URI &uas )
		{
			FromHeader from( "watcher", URI( URI::SIP, "watcher", "example.com" ) );
			ToHeader to( "apb", uas );
			to.getURI().removePort();

			unsigned callid[8];
			AllowHeader allow( "NOTIFY" );

			G_SIPRequest sub( M_SUBSCRIBE, uas, from, to, 
				dialogLayer->generateCallID(callid,tx->getIPAddress()), ++cseq );
			sub.appendHeader( allow );

			// enable implicit callerprefs by not including
			// RFC3841::AcceptContactHeader ach(0);
			// sub.appendHeader( ach );

			// send it to APB
			URI apb( proxy );
			LooseRouteHeader sfpRoute( apb );
			sub.prependHeader( sfpRoute );	// prepend better

			ClientTransaction &ct = tx->getNewClientTransaction( sub );
			Dialog &d = dialogLayer->getNewDialog( ct );
			Param id("id","1");
			RFC3265::EventHeader event( /*"reg"*/"presence", &id );
			Subscription &s = d.subscribe( ct, event, *this );			
		}


		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {
			TraceEx( "processRequest" );
		}

		virtual void processInDialogRequest( SIP::SIPRequest &rq, SIPTxPoint& rx, Dialog &d ) {

			TraceEx( "processInDialogRequest" );
		}

		virtual void processACK( SIP::SIPRequest& ack, SIP::SIPTxPoint &p, SIP::Dialog &d) {}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, 
			ClientTransaction* ct, Dialog *d ) {
			TraceEx( "\nprocessResponse" );

			if (IS_CHALLENGE( res.getStatusCode() ) && ct ) {
				dialogLayer->handleChallenge( *ct, res );
				return;
			}

			switch (res.getCSeqHeader().getMethodToken())
			{
			case M_SUBSCRIBE:	// perhaps better to receive this along with the Subscription
				ExpiresHeader *eh = (ExpiresHeader*) res.getFirstHeader( H_EXPIRES );
				if (eh) {
					TraceEx( "Expires in %d", eh->getValue() );
				}
				break;
			}
		}

		virtual void processError( E_ERROR e, void *data) {
			TraceEx( "Ignoring onError(%d)", e );
		}

		
		virtual void onNotify( Subscription &s, ServerTransaction &st, SIPTxPoint &p) {
			TraceEx( "onNotify" );

			G_SIPResponse ok( OK, st.getRequest() );
			st.sendResponse( ok );	// Now associated with dialog -> gets Contact

			// First: testing preExpire
			//if (s.getState().equalsIgnoreCase("active")) {
			//	s.end();
			//}
		}
		
		virtual void onPreExpire(Subscription &s) {
			TraceEx( "onPreExpire time=%d", clock() );

			// Let's refresh it; this works fine
			s.refresh();
			// s.end();	// then end it
		}
        
		virtual void onTerminated(SIP::Subscription &) {
			TraceEx( "onTerminated" );
		}

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res ) 
		{
			res.setResponse("user","test123");
			return true;
		}

		virtual bool onDialogEnded( Dialog &ended )
		{
			TraceEx( "onDialogEnded" );
			return true;
		}

		virtual void onRegistrationStatusChange( bool registered )
		{

		}

	} watcher;

	dialogLayer = &SIPDialogLayer::createInstance( watcher, 250 );
	stack = &SIPStack::createInstance();
	tx = &stack->addTransceiverPoint( *dialogLayer, port );

	class Tracer : public SIPMessageTracing {
		virtual void onReceivedMessage( const util::string &msg, const util::string &from ) {
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "rx: [bytes=%d] cut\n%.*s", msg.getLength(), 
					TRACEMAXSTRING, msg.getChars() );
			} else {
				TraceEx( "rx: [bytes=%d time=%d]\n%.*s", msg.getLength(), clock(), 
					msg.getLength(), msg.getChars() );
			}
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "tx: [bytes=%d] cut\n%.*s", msg.getLength(), 
					TRACEMAXSTRING, msg.getChars() );
			} else {
				TraceEx( "tx: [bytes=%d time=%d]\n%.*s", msg.getLength(), clock(),
					msg.getLength(), msg.getChars() );
			}
		}
	} tracer;
	
	stack->setTracing( &tracer );
	TrafficProfile p( TrafficProfile::E_UACUAS, 1, 1, 2, 2 );
	stack->startListening( p );	
	
	::fprintf( stdout, "\nWatcher ready on UDP+TCP port %u...", port );

	// send SUBSCRIBE
	URI watcherURI( uri );
	// PS = 6060, APB == 5062, forker==5065
	//Param transport("transport","tcp");
	//watcherURI.setTransportParam( transport );
	watcher.sendSUBSCRIBE( watcherURI );

	int time=0;
	do {
		int start = cseq;
		::SleepEx( 1000, false );
		stack->printResources( time, stderr );
		fprintf( stderr, "\nSUBSCRIBEs sent: %d", cseq-start );

		// once per second...
		// watcher.sendSUBSCRIBE( watcherURI );
	} while ( ++time < 60 );	// run for 5 minutes

	SLEEP( 10000 );

	stop = true;
	stack->shutdown( dialogLayer );	// need to give BYEs enough time
	TraceEx( "main thread returning 0" );
	return 0;
}


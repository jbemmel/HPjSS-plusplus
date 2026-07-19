#include "stdafx.h"

// a single header file to be included by applications
#include "SIPStack.h"
#include "../../src/MyTrace.h"
#include "../../src/util/Logger.h"

using namespace SIP;
using namespace SIP::RFC3261;

static SIPStack *stack;
static SIPDialogLayer *dialogLayer;
static SIPTxPoint *tx;

static int cseq = 0;
static int endtime = 0x7FFFFFFF;	// unlimited
static int publish_interval = 10;
static int port    = 5050;

static char uri[ 80 ] = "sip:user@example.com";
static char username[ 80 ] = "user";
static char password[ 80 ] = "secret";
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
			::fprintf( stderr, "\nLocal port set to %d", port );
		} else if (::strcmp(argv[n],"-user")==0) {
			::strncpy( uri, argv[++n], sizeof(uri) );
			::fprintf( stderr, "\nUser URI set to %s", uri );
		} else if (::strcmp(argv[n],"-username")==0) {
			::strncpy( username, argv[++n], sizeof(username) );
			::fprintf( stderr, "\nUser private id set to %s", username );
		} else if (::strcmp(argv[n],"-password")==0) {
			::strncpy( password, argv[++n], sizeof(password) );
			::fprintf( stderr, "\nUser password set to %s", password );
		} else if (::strcmp(argv[n],"-proxy")==0) {
			::strncpy( proxy, argv[++n], sizeof(proxy) );
			::fprintf( stderr, "\nProxy set to %s", proxy );
		} else {
			::fprintf( stderr, "\nUnknown argument: %s", argv[n] );

			::fprintf( stderr, "\nUsage: Publisher [-user <uri>] [-time <sss>] [-interval <dd>]"
				" [-port <nnnn>] [-proxy <puri>] [-username <uuu>] [-password <pwd>]" );
			::fprintf( stderr, "\n<uri> is the URI to PUBLISH to, default %s", uri );
			::fprintf( stderr, "\n<sss> time is in seconds, when provided program exists after that" );
			::fprintf( stderr, "\n<dd> interval between PUBLISHes, default %d", publish_interval );
			::fprintf( stderr, "\n<nnnn> port is local port, default %d", port );
			::fprintf( stderr, "\n<puri> is the URI of the proxy (P-CSCF), default %s", proxy );
			::fprintf( stderr, "\n<uuu> is username (private ID) to use in authentication, default %s", username );
			::fprintf( stderr, "\n<pwd> is the password for MD5 authentication, default %s", password );
			return false;
		}
	}
	return true;
}


// see http://www.rfc-archive.org/getrfc.php?rfc=4480
static const char* PIDF_TEMPLATE = 
"<?xml version='1.0' encoding='UTF-8'?>\n"
"<presence"
" xmlns='urn:ietf:params:xml:ns:pidf'"
" xmlns:rp='urn:ietf:params:xml:ns:pidf:rpid'"
" xmlns:dm='urn:ietf:params:xml:ns:pidf:data-model'"
" entity='%s'><dm:person><status><rp:activities>%s</rp:activities></status></dm:person></presence>";

static const char* RPID_ACTIVITIES[2] = { "<rp:away/>", "<rp:busy/>" };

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

	if (!parseArguments(argc,argv)) ::exit(-1);

	/**
	 * Sends a PUBLISH
	 */
	class Publisher : public SIPDialogUser, public PublisherHandler {

		Publication *publication;

	public:
		inline Publisher() : publication(0) {}

		void sendPUBLISH( const URI& resource )
		{
			char entity[80];
			int elen = resource.serialize( entity, sizeof(entity) );
			entity[elen] = 0;

			char body[ 1024 ];
			int len = _snprintf( body, sizeof(body), PIDF_TEMPLATE, entity, 
				RPID_ACTIVITIES[ (cseq/2) % 2 ] );

			switch ( ++cseq % 4 )
			{
			case 1:
			{
				URI esc( proxy );
				LooseRouteHeader route( esc );
				RFC3265::EventHeader event( "presence", NULL );

				publication = &dialogLayer->publish( resource, resource, resource,
					route, event, "application/pidf+xml", util::string(body,len), *this, *tx );
				break;
			}

			case 2:
				publication->refresh();
				break;

			case 3:
				publication->modify( "application/pidf+xml", util::string(body,len) );
				break;

			case 0:
				publication->remove();
				publication = 0;
				break;
			}
		}


		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {
			TraceEx( "processRequest" );
			p.sendErrorResponse( NOT_IMPLEMENTED, "Unexpected request", 0, rq, 0 );
		}

		virtual void processInDialogRequest( SIP::SIPRequest &rq, SIPTxPoint& rx, Dialog &d ) {

			TraceEx( "processInDialogRequest" );
		}

		virtual void processACK( SIP::SIPRequest& ack, SIP::SIPTxPoint &p, SIP::Dialog &d) {}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, 
			ClientTransaction* ct, Dialog *d ) {
			TraceEx( "\nprocessResponse" );

			// for REGISTER
			if (IS_CHALLENGE( res.getStatusCode() ) && ct ) {
				dialogLayer->handleChallenge( *ct, res );
				return;
			}
		}

		virtual void processError( E_ERROR e, void *data) {
			TraceEx( "Ignoring onError(%d)", e );
		}

		// PublisherHandler
		virtual void processPublishResponse( SIPResponse& res, Publication &p, SIPTxPoint& rx, 
			ClientTransaction* ct ) 
		{
			if (IS_CHALLENGE( res.getStatusCode() ) && ct ) {
				dialogLayer->handleChallenge( *ct, res );
				return;
			}

			/*
			switch ( res.getCSeqHeader().getSequenceNumber())
			{
			case 1:
				p.refresh( 180 );	// extend lifetime by 3 minutes
				break;

			case 2:
				p.remove();
				break;
			}*/
		}

		virtual void onPreExpired( Publication &p, unsigned expirySecs ) {

		}
		

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res ) 
		{
			res.setResponse( username, password );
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

	dialogLayer = &SIPDialogLayer::createInstance( watcher, 2 );
	stack = &SIPStack::createInstance();
	tx = &stack->addTransceiverPoint( *dialogLayer, port );

	class Tracer : public SIPMessageTracing {
		virtual void onReceivedMessage( const util::string &msg, const util::string &from ) {
			::fprintf( stderr, "\nrx: [from=%.*s bytes=%d time=%dms]\n%.*s", 
				from.getLength(), from.getChars(),
				msg.getLength(), clock(), 
				msg.getLength(), msg.getChars() );
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
			::fprintf( stderr, "\ntx: [to=%.*s bytes=%d time=%dms]\n%.*s", 
				to.getLength(), to.getChars(),
				msg.getLength(), clock(),
				msg.getLength(), msg.getChars() );
		}
	} tracer;
	
	stack->setTracing( &tracer );
	TrafficProfile p( TrafficProfile::E_UAC, 0, 1, 60, 2 );
	stack->startListening( p );	
	
	::fprintf( stdout, "\nPublisher ready on UDP+TCP port 5050..." );

	// register 
	URI userURI( uri );
	// Param instanceId("+sip.instance","<urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6>",Param::E_QUOTED);
	dialogLayer->doRegister( URI(proxy), userURI, userURI, NULL, NULL, *tx, string::INVALID );

	int time=0;
	do {
		::SleepEx( 1000 * publish_interval, false );
		// stack->printResources( time, stderr );

		watcher.sendPUBLISH( userURI );
	} while ( ++time < endtime );	// run for 5 minutes

	stack->shutdown( dialogLayer );	// need to give BYEs enough time
	TraceEx( "main thread returning 0" );
	return 0;
}


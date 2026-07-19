/**
 * Example UAC application that sends an out-of-dialog REFER to a target UAS
 * and receives NOTIFYs
 */
#include "stdafx.h"

// a single header file to be included by applications
#include "SIPStack.h"

#define ONE

// SLEEP
#include "../src/defs.h"

using namespace SIP;
using namespace SIP::RFC3261;

static bool stop = false;
static int cseq = 0;

static SIPStack* stack;
static SIPDialogLayer* dialogLayer;
static SIPTxPoint *tx;

int main(int argc, char* argv[])
{
// debug memory allocation
#ifdef _DEBUG
	int flags = ::_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG );
	flags |= _CRTDBG_LEAK_CHECK_DF;
	flags |= _CRTDBG_CHECK_ALWAYS_DF;
	::_CrtSetDbgFlag( flags );

	//::_CrtSetBreakAlloc( 80 );
#endif

	class Referer : public SIPDialogUser, public SubscriberHandler
	{
	public:
		void sendREFER( URI uas )
		{
			FromHeader from( "uac", URI( URI::SIP, "uac", "example.com" ) );
			ToHeader to( "uas", uas );
			unsigned callid[8];
			
			AllowHeader allow( "NOTIFY" );
			
			/*
			Param replaces("Replaces","12345%40192.168.118.3%3Bto-tag%3D12345%3Bfrom-tag%3D5FFE-3994");
			replaces.setIsHeader(true);
			referTo.getURI().addParameter( replaces );
			*/

			G_SIPRequest refer( M_REFER, uas, from, to, 
				dialogLayer->generateCallID(callid,tx->getIPAddress() ), 
				cseq+=2 );
			
			refer.appendHeader( allow );

			/* send it Via the SFP, and then via the lb proxy
			URI lbProxy( URI::SIP, string(), "135.85.66.90", 5072 );
			Param lr("lr"); lbProxy.addParameter( lr );
			Param lb("lb"); lbProxy.addParameter( lb );
			RouteHeader lbRoute( string(), lbProxy );
			invite.prependHeader( lbRoute );	// prepend better
			*/
			URI sfp( URI::SIP, string(), "127.0.0.1"/*tx->getIPAddress()*/ );
			LooseRouteHeader sfpRoute( sfp );
			refer.prependHeader( sfpRoute );	// prepend better

			// Add ref-by
			RFC3892::ReferredByHeader refBy( URI( URI::SIP, "uac", "example.com" ) );
			refer.appendHeader( refBy );

			ClientTransaction &ct = tx->getNewClientTransaction( refer );
			Dialog &d = dialogLayer->getNewDialog( ct, URI::invalid, Transport::UDP );
			// Use Refer-Sub
			d.refer( ct, URI("sip:uas@alcatel-lucent.com;method=REFER?Subject=Test"), *this, true );

			// Wait 1 seconds, then CANCEL
			// ::Sleep( 1000 );
			// ct.cancel();
			// ::Sleep( 5000 );
		}


		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {
		
			TraceEx( "UAC: unexpected request %.*s",
				rq.getMethod().getLength(), rq.getMethod().getChars() );

			G_SIPResponse ni( METHOD_NOT_ALLOWED, rq );
			p.sendResponse( ni );
		}

		virtual void processACK( SIPRequest &ack, SIPTxPoint &tx, Dialog &d ) 
		{
			assert(0);
		}

		virtual void processInDialogRequest( SIPRequest &rq, SIPTxPoint &tx, Dialog &d )
		{
			assert( rq.getMethodToken() == M_NOTIFY );

			ServerTransaction &st = tx.getNewServerTransaction(rq,&d);
			d.sendResponse( OK, rq, &st, NULL );
		}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, 
			ClientTransaction* ct, Dialog *d ) {

			if (IS_CHALLENGE( res.getStatusCode() ) && ct ) {
				dialogLayer->handleChallenge( *ct, res );
				return;
			}
		}

		virtual void processError( E_ERROR e, void *data) {
			TraceEx( "Ignoring onError(%d)", e );
		}

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res )
		{
			res.setResponse( "user", "secret", "auth-int" );
			return true;
		}

		virtual bool onDialogEnded( Dialog &ended )
		{
			return true;
		}

		virtual void onRegistrationStatusChange( bool registered )
		{

		}

		virtual void onNotify( Subscription& s, ServerTransaction &st, SIPTxPoint &p )
		{
			s.confirmNotify( st );
		}

		virtual void onPreExpire( Subscription& s ) 
		{

		}

		virtual void onTerminated( Subscription& s )
		{

		}
	} uac;

	dialogLayer = &SIPDialogLayer::createInstance( uac, 100 );
	stack = &SIPStack::createInstance();
	tx = &stack->addTransceiverPoint( *dialogLayer, 5063, 
		Transport::UDP | Transport::TCP | Transport::TLS_TCP );

#ifndef TRACEMAXSTRING		// for linux
#define TRACEMAXSTRING 1024		
#endif

	class Tracer : public SIPMessageTracing {
		virtual void onReceivedMessage( const util::string &msg, const util::string &from ) {
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "rx: [bytes=%d] cut\n%.*s", msg.getLength(),
					TRACEMAXSTRING, msg.getChars() );
			} else {
				// unsigned t = _RDTSC() >> 16;
				TraceEx( "rx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
			}
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "tx: [bytes=%d] cut\n%.*s", msg.getLength(),
					TRACEMAXSTRING, msg.getChars() );
			} else {
				// unsigned t = _RDTSC() >> 16;
				TraceEx( "tx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
			}
		}
	} tracer;

	stack->setTracing( &tracer );

	// When receiving challenges, each CT remains for 32S...
	SIP::TrafficProfile p( TrafficProfile::E_UAC, 3, 100 );	// 100 cps ?
	stack->startListening( p );

	::fprintf( stdout, "\nUAC ready on UDP+TCP port 5060..." );

	// send REFER
	URI uas( URI::SIP, "uas", "127.0.0.1" );
	uas.setPort( 7070 );

	/* TCP test (first time only, then every 3 secs)
	Param trans("transport","tcp");
	uas.setTransportParam( trans );
	*/

	uac.sendREFER( uas );

	int time=0;
#ifdef ONE
	stop = true;	// only once
#endif
	do {
		int start = cseq;
		SLEEP( 1000 );
		stack->printResources( time, stderr );
		fprintf( stderr, "\nINVITEs sent: %d", cseq-start );
	} while ( ++time < 1*20 );	// run for 1/2 minutes

	stop = true;

	// let pending responses come in? alt, set flag and dont pass to app anymore
	SLEEP( 2000 );
	stack->printResources( time, stderr );

	stack->shutdown( dialogLayer );	// need to give BYEs enough time
	TraceEx( "main thread returning 0" );
	return 0;
}


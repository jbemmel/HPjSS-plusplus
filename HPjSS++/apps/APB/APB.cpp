#include "stdafx.h"

// a single header file to be included by applications
#include "SIPStack.h"
#include "../src/MyTrace.h"

using namespace SIP;
using namespace SIP::RFC3261;

static SIPStack* stack;
static SIPDialogLayer *dialogLayer;
static SIPTxPoint* txp;

int __cdecl main(int argc, char* argv[])
{
// debug memory allocation
#ifdef _DEBUG
	int flags = ::_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG );
	flags |= _CRTDBG_LEAK_CHECK_DF;
	flags |= _CRTDBG_CHECK_ALWAYS_DF;
	::_CrtSetDbgFlag( flags );

	// ::_CrtSetBreakAlloc( 508 );
#endif

	class APB : public SIPDialogUser, 
		public SubscriberHandler, public NotifierHandler {

	public:
		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {

			// 13.3.1 : first do 8.2

			// 8.2.0 : authentication, skipped for now
			// 8.2.1 : method inspection (could build this into the stack, have app indicate mask)
			switch ( rq.getMethodToken() )
			{
			case M_NOTIFY:	// should not happen, should come via onNotify or trigger 481
				assert(0);
				return;

			case M_SUBSCRIBE:
				break;	// OK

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
				RFC3261::AllowHeader allowed( "SUBSCRIBE,NOTIFY" );
				na.appendHeader( allowed );
				p.sendResponse( na );
				return;
			}

			// RFC is not very explicit about this, but seems to assume ST is created here
			ServerTransaction &st = p.getNewServerTransaction( rq, false );

			// 8.2.2.1 To and Request-URI
			if (!rq.getRequestURI().isSIP_URI()) {
				G_SIPResponse uus( UNSUPPORTED_URI_SCHEME, rq );
				st.sendResponse( uus );
				return;
			}

			// 8.2.2.2 Merged request: cannot check for that yet, and expensive!

			// 8.2.2.3 Require check. Since we dont support any tags, one or more causes failure
			RequireHeader *require = (RequireHeader *) rq.getFirstHeader( H_REQUIRE ); 
			if (require) {
				G_SIPResponse be( BAD_EXTENSION, rq );
				RFC3261::UnsupportedHeader uh( require->getValue() );
				be.appendHeader( uh );
				st.sendResponse( be );
				return;
			}

			// 8.2.3 Content processing (only new SUBSCRIBE should come here)
			//URI localContactURI( Transport::UDP );
			//ContactHeader localContact( string(), localContactURI );
			Dialog &d = dialogLayer->getNewDialog( st );

/************
 * FIRST: Formulate request upstream!
 ************/

			// B2BUA - formulate new SUBSCRIBE towards PS
			// URI apbFromURI( URI::SIP, "apb", "domain.com" );

			// don't use received From, tag is changed
			FromHeader apbFrom( "apb", rq.getFromHeader().getURI() );	
			unsigned callId[8];
			G_SIPRequest psSubscribe( M_SUBSCRIBE, rq.getRequestURI(),
				apbFrom, rq.getToHeader(), dialogLayer->generateCallID( callId ), 1				
			);

			// Set CSeq to make trace more readable
			psSubscribe.getCSeqHeader().setSequenceNumber(1000);

			URI psURI( URI::SIP, string(), "127.0.0.1" );
			// psURI.setPort( 7070 );
			psURI.setPort( 6060 );
			LooseRouteHeader route( psURI );
			psSubscribe.prependHeader( route );
			
			ClientTransaction &ct = p.getNewClientTransaction( psSubscribe );
			RFC3265::EventHeader eh( * (RFC3265::EventHeader*) rq.getFirstHeader( H_EVENT ) );
			Subscription &sub = dialogLayer->getNewDialog( ct ).subscribe( ct, eh, *this );

/************
 * THEN: answer and send NOTIFY
 ************/

			// This sends 200 OK, 300 second duration
			unsigned duration = 300;
			Notification &not = d.acceptSubscribe( st, *this, duration, true );
			not.notify( 0, string("") );		// this sends empty NOTIFY

			// Link the Subscription and Notification together, both ways
			sub.setApplicationData( &not );
			not.setApplicationData( &sub );
		}

		virtual void processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, 
			Dialog &d )
		{
			TraceEx( "TODO" );
		}

		virtual void processACK( SIP::SIPRequest& ack, SIP::SIPTxPoint &p, SIP::Dialog &d) {}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, ClientTransaction* ct, Dialog * ) {
			TraceEx( "processResponse" );
		}

		virtual void processError( E_ERROR e, void *data) {
			TraceEx( "Ignoring onError(%d)", e );
		}

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res ) 
		{
			return false;
		}

		virtual bool onDialogEnded( Dialog &ended )
		{
			TraceEx( "Ignoring onDialogEnded" );
			return true;
		}

		virtual void onRegistrationStatusChange( bool registered )
		{
			TraceEx( "Ignoring onRegistrationStatusChange(%d)", registered );
		}

		/**
		 * Receives NOTIFY from PS
		 */
		virtual void onNotify( Subscription &s, ServerTransaction &st, SIPTxPoint &p ) {
			TraceEx( "onNotify s=%x", &s );

			SIPRequest &notify = st.getRequest();

			// Locate Notification, forward NOTIFY to app (if it's there)
			Notification *not = (Notification*) s.getApplicationData();
			if (not) {
				ContentTypeHeader *ctt = (ContentTypeHeader*) notify.getFirstHeader( H_CONTENT_TYPE );
				if (ctt) {
					notify.removeHeader( *ctt );	// avoid assertion
				}
				string state = s.getState();
				if (state.equalsIgnoreCase("active")) {
					// TODO: 300 seconds
					not->notify( ctt, notify.getBody() );
				} else {
					// assume terminated
					not->setApplicationData(0);
					s.setApplicationData(0);

					not->terminate();
				}
			}

			// Confirm the NOTIFY, *after* processing above!			
			// st.getDialog()->sendResponse( SIP::ACCEPTED, notify, &st );	accepted?
			s.confirmNotify( st );
		}

		virtual void onPreExpire( Subscription& s ) {
			TraceEx( "onPreExpire" );

			s.refresh();
		}

		virtual void onTerminated( Subscription& s ) {
			TraceEx( "onTerminated" );

			Notification *n = (Notification*) s.getApplicationData();
			if (n) {
				// assert( n->notDeleted() );
				s.setApplicationData(0);
				n->setApplicationData(0);
				n->notify( 0, string(), 0, "noresource" );
			}
		}

		/**
		 * Receives reSUBSCRIBE from UAC
		 */
		virtual void onRefresh( Notification& n, SIPRequest &subscribe, SIPTxPoint &p ) {
			TraceEx( "onRefresh n=%x", &n );

			ServerTransaction &st = p.getNewServerTransaction( subscribe, &n.getDialog() );

			// First! get Subscription ptr, before dialog is killed
			Subscription *sub = (Subscription*) n.getApplicationData( true );
			
			// Clear this before sending NOTIFY with terminate
			if (sub) sub->setApplicationData(0);

			n.acceptUnsubscribe( st );	// accept, and treat as unsubscribe (allowed?) -> kills Dialog
			if (sub) sub->end();
		}

		virtual void onUnsubscribe( Notification& n, SIPRequest &unsubscribe, SIPTxPoint &p ) {

			Subscription *sub = (Subscription*) n.getApplicationData();
			n.setApplicationData(0);
			if (sub) sub->setApplicationData(0);

			n.acceptUnsubscribe( p.getNewServerTransaction( unsubscribe, &n.getDialog() ) );
			if (sub) sub->end();
		}

		virtual void onEnded( Notification& n, E_END_REASON reason ) {
			TraceEx( "onEnded n=%x reason=%d", &n, reason );

			Subscription *sub = (Subscription*) n.getApplicationData();
			if (sub) {
				n.setApplicationData(0);
				sub->setApplicationData(0);
				sub->end();
			}
			if ( reason == E_NOT_INTERNAL || reason == E_NOT_TIMEOUT ) {
				n.terminate();
			}
		}

		virtual void onLocalIPChanged( Notification &n ) {
			n.notify( 0, string(), 60, string() );
		}

	} apb;

	dialogLayer = &SIPDialogLayer::createInstance( apb, 60000 );
	stack = &SIPStack::createInstance();
	txp = &stack->addTransceiverPoint( *dialogLayer, 5062 );

	class Tracer : public SIPMessageTracing {
		virtual void onReceivedMessage( const util::string &msg, const util::string &from ) {
			TraceEx( "rx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "tx: [bytes=%d] cut\n%.*s", msg.getLength(), 
					msg.getLength()-TRACEMAXSTRING, msg.getChars()+TRACEMAXSTRING );
			} else {
				TraceEx( "tx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
			}
		}
	} tracer;
	
	stack->setTracing( &tracer );
	TrafficProfile p( TrafficProfile::E_B2BUA, 0, 100, 60, 5 );
	stack->startListening( p );	// scenario: 9 requests, 100 cps each 300S, 2 dialogs per call
	
	::fprintf( stdout, "\nAPB waiting indefinitely on UDP+TCP port 5062..." );

	// FILE *out = ::fopen( "resources.txt", "w" );

	// ::fprintf( out, "Time(sec)\trx_buf\trx_buf_pool\ttx_buf\ttx_buf_pool\tcts\ticts_pool\tnicts_pool\tsts\tists_pool\tnists_pool\tmem(KB)" );

	int time=0;
	// SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION info[2];
	do {
		::SleepEx( 1000, false );
		stack->printResources( ++time, stderr );
	} while ( time < 10*60 );	// run for 1500 secs minutes

	::fprintf( stdout, "\nWoke up, waiting 40 seconds" );
	
	// ::fclose( out );

	// Let all transactions expire	
	stack->shutdown( dialogLayer );
	::Sleep( 1000 );

	// TraceEx( "main thread returning 0" );
	return 0;
}


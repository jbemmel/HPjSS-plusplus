#include "stdafx.h"

#ifdef WINDOWS
#include <wincrypt.h>
#endif

// a single header file to be included by applications
#include "SIPStack.h"

// #define ONE

// SLEEP
#include "../src/defs.h"
#include "../src/util/Logger.h"

using namespace SIP;
using namespace SIP::RFC3261;

static bool stop = false;
static bool trace = false;

static int cseq = 0;

static URI nexthopURI;
static SIPStack* stack;
static SIPDialogLayer* dialogLayer;
static SIPTxPoint *tx;
static Transport::TRANSPORT transport = Transport::UDP;

static bool parseArguments( int argc, char* argv[] )
{
	util::Logger::programName = argv[0];

	for (int n=1; n<argc; ++n) {
		if (::strcmp(argv[n],"-nexthop")==0) {
			char* nexthop = argv[++n];

			// Careful!! Scan not yet initialized!
			nexthopURI = URI( nexthop );		// parse test
			if (!nexthopURI.isSIP_URI()) {
				::fprintf( stderr, "Nexthop must be a SIP URI (using sip:xxx)" );
				return false;
			} else {
				::fprintf( stderr, "Next hop set to %s", nexthop );
				if (nexthopURI.isSecure()) {
					transport = Transport::TLS_TCP;
				}
			}
		} else if (::strcmp(argv[n],"-tcp")==0) {
			transport = Transport::TCP;
			::fprintf( stderr, "Transport set to TCP" );
		} else if (::strcmp(argv[n],"-trace")==0) {
			trace = true;
			::fprintf( stderr, "Tracing enabled" );
		} else if (::strcmp(argv[n],"-sctp")==0) {
			transport = Transport::SCTP;
			::fprintf( stderr, "Transport set to SCTP" );
		} else {
			::fprintf( stderr, "Unknown argument: %s", argv[n] );
			goto usage;
		}
	}
	if (nexthopURI.isValid()) {
		return true;
	}

usage:
	::fprintf( stderr, "\nUsage: UAC -nexthop <URI> [-tcp | -sctp]" );
	::fprintf( stderr, "\n<URI> must be a valid SIP uri, such as 'sip:127.0.0.1'" );
	::fprintf( stderr, "\n\n" );
	return false;
}

// Generates a public/private key pair, for use with sipsec:
//
// idea: base64-encode and put in CONNECT, then UAS uses the public key to encrypt its Contact URI
//
// see http://www.developer.com/net/article.php/10916_3562346_1
#ifdef WINDOWS
void generateKeypair()
{
	HCRYPTPROV hProv;
	if (::CryptAcquireContext( &hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET | CRYPT_MACHINE_KEYSET )) {
		HCRYPTKEY hKey;
		::CryptGenKey( hProv, CALG_RSA_KEYX, CRYPT_CREATE_SALT, &hKey );
		DWORD dwBlobLen = 0;
		::CryptExportKey( hKey, NULL, PUBLICKEYBLOB, 0, NULL, &dwBlobLen);
		TraceEx( "Key blob bytes: %u", dwBlobLen );	// 148 bytes, * 4/3 ~ 200 bytes data
		BYTE *pbKeyBlob = new BYTE[ dwBlobLen ];
		::CryptExportKey( hKey, NULL, PUBLICKEYBLOB, 0, pbKeyBlob, &dwBlobLen);
		::CryptDestroyKey( hKey );
		::CryptReleaseContext( hProv, 0 );
		
		delete [] pbKeyBlob;
	}	
}
#endif

int main(int argc, char* argv[])
{
	if (!parseArguments(argc,argv)) {
		return -1;
	}

	// generateKeypair();

// debug memory allocation
#ifdef _DEBUG
	int flags = ::_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG );
	flags |= _CRTDBG_LEAK_CHECK_DF;
	flags |= _CRTDBG_CHECK_ALWAYS_DF;
	::_CrtSetDbgFlag( flags );

	//::_CrtSetBreakAlloc( 80 );
#endif

	class UAC : public SIPDialogUser 
	{
	public:
		void sendINVITE( URI uas )
		{
			FromHeader from( "uac", URI( URI::SIP, "uac", "example.com" ) );
			ToHeader to( "uas", uas );
			unsigned callid[8];
			AllowHeader allow( "ACK,BYE,CANCEL,INVITE,PRACK,UPDATE" );

			G_SIPRequest invite( M_INVITE, uas, from, to, 
				dialogLayer->generateCallID(callid,tx->getIPAddress() ), 
				cseq+=3 );
			
			// Test unsupported methods
			// invite.setMethod( "NEW" );

			invite.appendHeader( allow );

			RFC3323::PrivacyHeader privacy( "header" );
			invite.appendHeader( privacy );

			/* send it Via the SFP, and then via the lb proxy
			URI lbProxy( URI::SIP, string(), "135.85.66.90", 5072 );
			Param lr("lr"); lbProxy.addParameter( lr );
			Param lb("lb"); lbProxy.addParameter( lb );
			RouteHeader lbRoute( string(), lbProxy );
			invite.prependHeader( lbRoute );	// prepend better
			*/
			LooseRouteHeader sfpRoute( nexthopURI, transport );
			invite.prependHeader( sfpRoute );	// prepend better

			// test
			RFCxxxx::AnswerModeHeader answerMode( RFCxxxx::AnswerModeHeader::ANSWER_MODE_AUTO );
			invite.appendHeader( answerMode );

			invite.setBody( "application/sdp", "sdp" );

			ClientTransaction &ct = tx->getNewClientTransaction( invite );
			Dialog &d = dialogLayer->getNewDialog( ct, URI::invalid, transport );

			// test RFC4028, 1 minute session timer
			d.sendInitialRequest( ct, 0, 60 );

			// Wait 1 seconds, then CANCEL
			// ::Sleep( 1000 );
			// ct.cancel();

			// ::Sleep( 5000 );
		}


		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {
			switch (rq.getMethodToken())
			{
			case M_BYE:
			{
				p.sendErrorResponse( CALL_OR_TRANSACTION_DOES_NOT_EXIST, 
					string::INVALID, 0, rq, 0 );
				break;
			}

			case M_ACK:
				TraceEx( "Absorbing ACK" );	// due to error response below
				break;

			default:
				TraceEx( "UAC: unexpected request %.*s",
					rq.getMethod().getLength(), rq.getMethod().getChars() );

				p.sendErrorResponse( NOT_IMPLEMENTED, string::INVALID, 0, rq, 0 );
			}
		}

		virtual void processACK( SIPRequest &ack, SIPTxPoint &tx, Dialog &d ) 
		{
			assert(0);
		}

		virtual void processInDialogRequest( SIPRequest &rq, SIPTxPoint &tx, Dialog &d )
		{
			// should be UPDATE
			assert( rq.getMethodToken() == M_UPDATE ||rq.getMethodToken() == M_BYE  );

			ServerTransaction &st = tx.getNewServerTransaction(rq,&d);

			// 13.3.1 : first do 8.2
			Header *add = 0;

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
			d.sendResponse( OK, rq, &st, add );
		}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, 
			ClientTransaction* ct, Dialog *d ) {

			ResponseCode c = res.getStatusCode();
			if (ct) {
				if (IS_CHALLENGE( c )) {
					dialogLayer->handleChallenge( *ct, res );
					return;
				} else if ( c>=300 && c<400) {
					Header *contact = res.getFirstHeader( H_CONTACT );	// use first
					if (contact) {
						ContactHeader *c = (ContactHeader*) contact;
						ct->fork( c->getURI() );
						return;
					}					
				}
			}

			switch (res.getCSeqHeader().getMethodToken())
			{
			case M_INVITE:
				TraceEx( "%d INVITE ct=%x", res.getStatusCode(), ct );
				if ( IS_SUCCESS( res.getStatusCode() ) ) {
					TraceEx( "2xx INVITE dialog=%x", d );
					if (d) {

						// What is wisdom here, if this fails? Abort the dialog (no ACK)?
						if (!d->verifyAuthenticationInfo( res )) {
							TraceEx( "Warning: Auth-Info check ##failed##" );
						}

						d->sendACK( res.getCSeqHeader().getSequenceNumber(), string("") );

						// ::SleepEx( 10000, false );	// major slowdown
						
						d->end(0);		// BYE it immediately
					}
				} else if (res.getStatusCode()==180) {
					// 180, test 14.2
					// d->sendRequest( M_INVITE );

					if ( d && res.isRequired("100rel") ) {
						d->sendPRACK( res );
					}
				} /*else if (res.getStatusCode()==100) {
					ct->cancel();	// testing...
				}*/
				break;

			case M_BYE:

				/// @todo if 2xx, verify Auth-Info

				// Start a new cycle
				URI uas( URI::SIP, "uas", "alcatel-lucent.com" );
				// uas.setPort( 5070 );
				// if (!stop) sendINVITE( uas );
				break;
			}
		}

		virtual void processError( E_ERROR e, void *data) {
			TraceEx( "Ignoring onError(%d)", e );
		}

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res )
		{
			res.setResponse( "user", "test123", "auth-int" );
			return true;
		}

		virtual bool onDialogEnded( Dialog &ended )
		{
			return true;
		}

		virtual void onRegistrationStatusChange( Registration&, bool registered )
		{

		}

	} uac;

	dialogLayer = &SIPDialogLayer::createInstance( uac, 1000 );
	stack = &SIPStack::createInstance();
	unsigned transports = Transport::UDP;
#if defined(LINUX) && !defined(CYGWIN)
	transports |= Transport::TCP | Transport::SCTP;
#endif
#ifdef WINDOWS
	transports |= Transport::TCP | Transport::TLS_TCP;
#endif
	tx = &stack->addTransceiverPoint( *dialogLayer, 5064, transports );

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

	if (trace) stack->setTracing( &tracer );

	// When receiving challenges, each CT remains for 32S...
	SIP::TrafficProfile p( TrafficProfile::E_UAC, 3, 100, 60 );	// 100 cps ?
	stack->startListening( p );

	::fprintf( stdout, "\nUAC ready on UDP+TCP port 5060..." );

	// send INVITE
	URI uas( URI::SIP, "uas", "alcatel-lucent.com"/* "example.com"*/ );
	// uas.setPort( 5070 );

	/* TCP test (first time only, then every 3 secs)
	Param trans("transport","tcp");
	uas.setTransportParam( trans );
	*/

	uac.sendINVITE( uas );

	int time=0;
#ifdef ONE
	stop = true;	// only once
#endif
	do {
		int start = cseq;
		SLEEP( 1000 );
		stack->printResources( time, stderr );
		dialogLayer->printResources( stderr, time%60==0 );
		fprintf( stderr, "\nINVITEs sent: %d", cseq-start );
#ifndef ONE
		if (time>=100) stop = true;
		else if ( time % 5 == 0 ) {
			uac.sendINVITE( uas );
		}
#endif
		

	} while ( ++time < 132 );	// run for 1/2 minutes

	stop = true;

	// let pending responses come in? alt, set flag and dont pass to app anymore
	SLEEP( 2000 );
	stack->printResources( time, stderr );
	dialogLayer->printResources( stderr, true );

	stack->shutdown( dialogLayer );	// need to give BYEs enough time
	TraceEx( "main thread returning 0" );
	return 0;
}


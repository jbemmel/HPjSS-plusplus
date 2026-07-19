#include "stdafx.h"

// a single header file to be included by applications
#include "SIPStack.h"
#include "../src/MyTrace.h"

using namespace SIP;
using namespace SIP::RFC3261;

static SIPStack* stack;
static B2BUALayer *b2buaLayer;
static SIPTxPoint* txp_a, *txp_b;

static const char* ALLOW = "ACK,BYE,CANCEL,INVITE,UPDATE,PRACK";

int __cdecl main(int argc, char* argv[])
{
// debug memory allocation
#ifdef _DEBUG
	int flags = ::_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG );
	flags |= _CRTDBG_LEAK_CHECK_DF;
	flags |= _CRTDBG_CHECK_ALWAYS_DF;
	::_CrtSetDbgFlag( flags );

	// ::_CrtSetBreakAlloc( 118 );
#endif

	class B2BUA_App : public B2BUAUser {

	public:
		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p )  {

			assert( &p == txp_a );

			// 13.3.1 : first do 8.2

			// 8.2.0 : authentication, skipped for now
			// 8.2.1 : method inspection (could build this into the stack, have app indicate mask)
			switch ( rq.getMethodToken() )
			{
			case M_INVITE:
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

			// Test what happens...
			case M_SUBSCRIBE:
				break;

			default:
				// generate 405 (method not allowed), MUST add Allow header
				G_SIPResponse na( METHOD_NOT_ALLOWED, rq );
				RFC3261::AllowHeader allowed( ALLOW );
				na.appendHeader( allowed );
				p.sendResponse( na );
				return;
			}

			// Verify that From and To can be parsed
			rq.getFromHeader().getURI();
			rq.getToHeader().getURI();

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

			URI nextHop( URI::SIP, string::INVALID, "127.0.0.1", 4060 );
			// @todo Max-Forwards remains 70
			B2BDialog &b2b = b2buaLayer->startNewB2BDialog( nextHop, st, *txp_b, 0 );
		}

		// new B2BUA API
		virtual void processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, B2BDialog &b2b, Dialog &d ) {
			
			ServerTransaction &st = rx.getNewServerTransaction(req,&d);

			switch ( req.getMethodToken() )
			{
			case M_PRACK:	// interwork 100rel
				d.sendResponse( OK, req, &st );
				break;

			case M_BYE:		// for BYE, send OK immediately, then do other side
			{
				Dialog &d2 = b2b.getOtherSide(d);
				d.sendResponse( OK, req, &st );
				d2.end(0);
				break;
			}

			default:
				Dialog &d2 = b2b.getOtherSide(d);
				b2buaLayer->sendInDialogRequest( st, &rx==txp_a?*txp_b:*txp_a, b2b, d2, 0 );
			}			
		}

		virtual void processACK( SIP::SIPRequest& ack, SIP::SIPTxPoint &p, 
			SIP::B2BDialog &b2b, Dialog &d ) 
		{
			Dialog &d2 = b2b.getOtherSide(d);
			ContentTypeHeader *ctt = ack.getContentType();

			// If no content-type, assume we've already sent one (generated locally)
			if (ctt) {
				// @todo authentication header interworking!
				d2.sendACK( ack.getCSeqHeader().getSequenceNumber(), 
					ctt->getContentType(), ack.getBody() );
			}
		}

		virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
			ClientTransaction *ct, B2BDialog *b2b, Dialog *d ) {

			// Check: forking
			Trace( "\nB2BUA processResponse: ct=%p d=%p b2b=%p", ct, d, b2b );
			
			// filter 100 trying (B2B layer should do this?)
			if ( res.getStatusCode() == SIP::TRYING ) return;
			
			// filter PRACK responses
			TOKEN method = res.getCSeqHeader().getMethodToken();
			if ( method == M_PRACK ) return;

			if (ct==0) {
				if ( method == M_INVITE && IS_SUCCESS(res.getStatusCode()) ) {
					// generate bogus ACK for stray 2xx responses, to stop retransmissions				
					ContactHeader *c = (ContactHeader*) res.getFirstHeader( H_CONTACT );
					if (c) {
						TraceEx( "Generating bogus ACK" );

						G_SIPRequest ack( M_ACK, c->getURI(), res.getFromHeader(), res.getToHeader(),
							res.getCallIDHeader().getValue(), res.getCSeqHeader().getSequenceNumber(), 0 );
						
						// todo: copy Record-Route headers into Route headers 
						// (though end point is the one retransmitting)
						rx.sendRequest( ack );

						// send BYE too
						G_SIPRequest bye( M_BYE, c->getURI(), res.getFromHeader(), res.getToHeader(),
							res.getCallIDHeader().getValue(), res.getCSeqHeader().getSequenceNumber()+1, 0 );
						
						rx.sendRequest( bye );
					}
				}
			} else if (d&&b2b) {
				Dialog &d2 = b2b->getOtherSide(*d);
				TraceEx( "processResponse: Dialogs UAC=%p UAS=%p", d, &d2 );
				
				ServerTransaction *st = ct->getAssociatedServerTransaction();
				Header *ctt = res.getContentType();
				if (ctt) {
					ctt->removeFromMessage();
				}

				// interwork 100rel
				bool rel100 = res.isRequired("100rel");
				if ( rel100 ) {
					d->sendPRACK( res );
				} else if (st) {

					// In case multiple 2xx responses come back, only send 1? no, fork
					// But filter multiple error responses (eg because we sent one already)
					if ( IS_FINAL_ERROR( res.getStatusCode() ) && st->finalResponseSent()) {
						TraceEx( "ignoring duplicate error response" );
						return;
					}

					// apply interworking procedures
					Header *extra = 0;
					switch ( res.getStatusCode() )
					{
					case OK:
					case ACCEPTED:
						if (method == M_SUBSCRIBE) {
							Header *expires = res.getFirstHeader( H_EXPIRES );
							if (expires) {
								expires->removeFromMessage();
								expires->setNext( extra );
								extra = expires;
							}
						}
						break;


					case UNAUTHORIZED:
					case PROXY_AUTHENTICATION_REQUIRED:
						for ( Header *h = res.getHeaders( ); h; h=h->getNext() ) {

							if ( h->getType() == H_WWW_AUTHENTICATE || h->getType() == H_PROXY_AUTHENTICATE ) { 
								h->removeFromMessage();
								h->setNext( extra );
								extra = h;
							}
						}
						break;

					}

					try {
						// Support session timer						
						if ( (method == M_INVITE||method==M_UPDATE) 
							&& IS_SUCCESS( res.getStatusCode() ) ) {

							SIPRequest &req = st->getRequest();

							RFC4028::SessionExpiresHeader *se = (RFC4028::SessionExpiresHeader*) 
								req.getFirstHeader( H_SESSION_EXPIRES );
							RFC4028::MinSEHeader *minse = (RFC4028::MinSEHeader*)
								req.getFirstHeader( H_MIN_SE );
							
							RFC4028::SessionExpiresHeader myse( minse ? minse->getValue() : 100 );

							if ( se==0 ) {
								se = &myse;	// UAC supports but did not propose a value
							} else {
								se->removeFromMessage();
							}
							
							// XX inconsistent, B2BUALayer adds Allow header for requests but not
							// responses...
							RFC3261::AllowHeader allow( ALLOW );
							allow.setNext( se );

							RFC3261::RequireHeader timer("timer");
							timer.setNext( &allow );							
							if (ctt) {
								se->setNext( ctt );
								ctt->setNext( extra );
							} else {
								se->setNext( extra );
							}
							Param refresher("refresher", "uas");
							se->addParameter( refresher );	// replaces any existing

							// To reduce the chance at a RACE condition, re-query here
							// @todo add mutual refcount to dialogs, such that each is not released
							// until the other side has ended
							d2.sendResponse( res.getStatusCode(), st->getRequest(), 
								st, req.isSupported("timer") ? &timer : (Header*) se, 
								res.getBody(), rel100 );

							// generate ACK locally, but only if the offer-answer cycle is now complete
							// This prevents 2xx retransmissions (in particular when UAC never ACKs)
							if (ctt && (ctt=req.getContentType())) {
								if (((ContentTypeHeader*)ctt)->equals("application","sdp")) {
									d->sendACK( res.getCSeqHeader().getSequenceNumber() ); 
								}
							}

						} else {
							if (ctt) ctt->setNext(extra);
							else ctt = extra;

							d2.sendResponse( res.getStatusCode(), st->getRequest(), 
								st, ctt, res.getBody(), rel100 );
						}
					} catch ( SIPException &e ) {
						(&rx==txp_a?txp_b:txp_a)->sendErrorResponse( SERVER_INTERNAL_ERROR, 
							e.what(), NULL, st->getRequest(), st );
					} catch (... /*InsufficientMemoryException &*/) {
						(&rx==txp_a?txp_b:txp_a)->sendErrorResponse( SERVER_INTERNAL_ERROR, 
							string::INVALID, NULL, st->getRequest(), st );
					}
				} else {	// if (st)
					// can be eg response to BYE we sent
					TraceEx( "## Cannot pass on response, no ST (locally generated request?)" );
				}
			} else {	// (d&&b2b)
				TraceEx( "### No d2/b2b, forked response and/or late 2xx?" );
				ServerTransaction *st = ct->getAssociatedServerTransaction();
				if (st) {
					(&rx==txp_a?txp_b:txp_a)->sendErrorResponse( REQUEST_TERMINATED, 
							string::INVALID, NULL, st->getRequest(), st );
				} else TraceEx( "### No CT/ST" );
			} 
		}

		virtual void processError( E_ERROR e, void *data) {
			// If a provisional response was received, there is no timeout, so no need to CANCEL here
			//
			ClientTransaction *ct = (ClientTransaction *) data;
			ServerTransaction *st = ct->getAssociatedServerTransaction();
			if (st) {
				ResponseCode r;
				switch (e)
				{
				case E_CT_TX_ERROR:
					// r = SERVICE_UNAVAILABLE;
					r = SERVER_INTERNAL_ERROR;	// dont send 503
					break;

				case E_CT_TIMEOUT:
					// RFC4320 says: MUST NOT send 408 for non-INVITE. 
					// Suggested was 480. 
					// Same applies to INVITE, since
					// 408 is reserved for INVITE w/ Expires? No, may also be timer C?
					// Timeout never occurs for timer C, since it triggers a CANCEL
					r = ct->getRequestType() == SIPRequest::INVITE 
						? REQUEST_TIMEOUT 
						: TEMPORARILY_UNAVAILABLE;
					break;

				default:
					TraceEx( "Ignoring error: %d", e );
					return;
				}

				//
				// Here is a use case where the original request is needed!
				//

				// could add retry-after here
				// @todo use tx.sendErrorResponse? not needed, ACK stopped by IST
				G_SIPResponse timeout( r, st->getRequest() );
				st->updateBestErrorResponse( timeout, *ct );
			} else {
				TraceEx( "\nNo (more) associated ST!" );
				// assert(0);
			}
		}

		// DialogHandler
		virtual bool onChallenge( const struct Challenge& challenge, ChallengeResponse &res ) 
		{
			return false;
		}

		virtual void onB2BDialogEnded( B2BDialog &ended )
		{
			TraceEx( "onDialogEnded: %p", &ended );

			/* clear cross links
			Dialog *d2 = (Dialog*) ended.getApplicationData(true);
			if (d2) {
				d2->getApplicationData(true);	// == ended

				// end d2 too, in case e.g. of BYE sent after session timer
				d2->end(0);	// if already ended, no problem

			} else {
				TraceEx( "### warning: could not reset paired dialog state" );
			}*/
		}

		virtual void onRegistrationStatusChange( bool registered )
		{
			TraceEx( "Ignoring onRegistrationStatusChange(%d)", registered );
		}

	} apb;

	b2buaLayer = &B2BUALayer::createInstance( apb, 60000 );
	stack = &SIPStack::createInstance();
	unsigned opts = Transport::ALL_SUPPORTED | SIPStack::E_TX_UDP_CHECK_CONTENTLENGTH;
	txp_a = &stack->addTransceiverPoint( b2buaLayer->getASide(), 5062, opts );
	txp_b = &stack->addTransceiverPoint( b2buaLayer->getBSide(), 5072, opts );

	class Tracer : public SIPMessageTracing {
		virtual void onReceivedMessage( const util::string &msg, const util::string &from ) {
			TraceEx( "rx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
			
			// retransmissions happen on the timer thread, debug-printing them disrupts time accuracy!
			if ( retrans ) {
				// Dont print anything
				// TraceEx( "tx: retransmit %p", msg.getChars() );
				return;
			}
			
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

	TrafficProfile p( TrafficProfile::E_B2BUA, 5, 50, 60, 2 );
	stack->startListening( p );	// scenario: 9 requests, 100 cps each 300S, 2 dialogs per call
	
	::fprintf( stdout, "\nAPB waiting indefinitely on UDP+TCP port 5062..." );

	// FILE *out = ::fopen( "resources.txt", "w" );

	// ::fprintf( out, "Time(sec)\trx_buf\trx_buf_pool\ttx_buf\ttx_buf_pool\tcts\ticts_pool\tnicts_pool\tsts\tists_pool\tnists_pool\tmem(KB)" );

	int time=0;
	// SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION info[2];
	do {
		::SleepEx( 1000, false );
		stack->printResources( ++time, stderr );
		b2buaLayer->printResources( stderr, time%60==0 );

		// like a proxy, also do timer C
		if (time%180==0) {
			stack->processTimerC();
		}

	} while ( time < 100*60 );	// run for 1500 secs minutes

	::fprintf( stdout, "\nWoke up, waiting 40 seconds" );
	
	// ::fclose( out );

	// Let all transactions expire	
	b2buaLayer->shutdown( *stack );
	::Sleep( 40000 );

	// TraceEx( "main thread returning 0" );
	return 0;
}


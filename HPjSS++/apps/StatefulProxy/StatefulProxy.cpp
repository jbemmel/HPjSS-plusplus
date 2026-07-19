#include "StdAfx.h"
#include "../src/defs.h"
#include "build.h"
#include "../src/MyTrace.h"

// a single header file to be included by applications
#include "SIPStack.h"
#include "Registrar.h"
#include "Registration.h"

// TODO: move this file into include?
#include "../src/util/Logger.h"

#ifdef LINUX
#include <sys/time.h>
#include <sys/resource.h>
#include <unistd.h>
#endif	// LINUX

using namespace SIP;
using namespace SIP::RFC3261;

static URI nexthopURI;
static int stateless_messages = SIPMessage::ACK|SIPMessage::CANCEL;
static volatile int endtime = 0x7FFFFFFF;	// unlimited
static int cps = 500;
static int maxRegistrations = 100;
static int port = 5060;
static int threads = 1;
static bool ld = false;
static bool trace = false;
static int upstreamPorts = 1;
static int downstreamPorts = 1;

static char domain[ 64 ] = "alcatel-lucent.com";

/**
 * For load balancing of UDP rx buffers, use N upstream sockets
 */
#define MAX_DOWNSTREAM 4
#define MAX_UPSTREAM 16

static SIPTxPoint* downstream_ports[ MAX_DOWNSTREAM ] = { 0, };
static SIPTxPoint* upstream_ports[ MAX_UPSTREAM ] = { 0, };

// static util::TimePoint timer;

static const string features[4] = { "gruu", "pref", "path", string::INVALID };
static Util::Proxy::PROXY_REQUIRE_CHECK proxyRequire( features );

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
			}
		} else if (::strcmp(argv[n],"-domain")==0) {
			SNPRINTF( domain, sizeof(domain), "%s", argv[++n] );
			::fprintf( stderr, "Domain set to %s", domain );
		} else if (::strcmp(argv[n],"-stateless-bye")==0) {
			stateless_messages |= SIPMessage::BYE;
		} else if (::strcmp(argv[n],"-upstream")==0) {
			upstreamPorts = ::atoi( argv[++n] );
			if ( upstreamPorts > MAX_UPSTREAM ) {
				::fprintf( stderr, "Too many upstream ports (max=%d)", MAX_UPSTREAM );
				return false;
			}
		} else if (::strcmp(argv[n],"-downstream")==0) {
			downstreamPorts = ::atoi( argv[++n] );
			if ( downstreamPorts > MAX_DOWNSTREAM ) {
				::fprintf( stderr, "Too many downstream ports (max=%d)", MAX_DOWNSTREAM );
				return false;
			}
		} else if (::strcmp(argv[n],"-ld")==0) {
			ld = true;
		} else if (::strcmp(argv[n],"-trace")==0) {
			trace = true;
		} else if (::strcmp(argv[n],"-time")==0) {
			endtime = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-cps")==0) {
			cps = ::atoi( argv[++n] );
		} else if (::strcmp(argv[n],"-max_regs")==0) {
			maxRegistrations = ::atoi( argv[++n] );
			::fprintf( stderr, "Max. active registrations set to %d", maxRegistrations );
		} else if (::strcmp(argv[n],"-port")==0) {
			port = ::atoi( argv[++n] );
			::fprintf( stderr, "Local port set to %d", port );
		} else if (::strcmp(argv[n],"-threads")==0) {
			threads = ::atoi( argv[++n] );
			::fprintf( stderr, "#threads set to %d", threads);
		} else {
			::fprintf( stderr, "Unknown argument: %s", argv[n] );
			::fprintf( stderr, "\nUsage: statefulproxy -nexthop <URI> [-stateless-bye] [-time <sss>] [-cps <nnn>] [-port <nnnn>] [-threads <T>] "
				"[-mono-socket] [-upstream <uuu>] [-downstream <ddd>]" );
			::fprintf( stderr, "\n<URI> must be a valid SIP uri, such as 'sip:127.0.0.1'" );
			::fprintf( stderr, "\nstateless-bye causes the proxy to forward BYEs statelessly (observe memory difference)" );
			::fprintf( stderr, "\n<sss> time is in seconds, when provided proxy exists after that" );
			::fprintf( stderr, "\n<nnn> cps is max. number of calls-per-second to support, used for resource allocation" );
			::fprintf( stderr, "\n<nnnn> port is local port, default %d", port );
			::fprintf( stderr, "\n<T> #threads, default %d", threads );
			::fprintf( stderr, "\n-ld enables loop detection" );
			::fprintf( stderr, "\n-mono-socket uses 1 (instead of 2) UDP sockets" );
			::fprintf( stderr, "\n-upstream <uuu> sets the number of upstream ports to use, default %d", upstreamPorts );
			::fprintf( stderr, "\n-downstream <ddd> sets the number of downstream ports to use, default %d", downstreamPorts );
			::fprintf( stderr, "\n-domain <dn> sets the home domain, default %s", domain );
			::fprintf( stderr, "\n-max_regs <rrr> sets the maximum number of active registrations, default %d", maxRegistrations );
			::fprintf( stderr, "\n\n" );
			return false;
		}
	}
	return true;
}

int main( int argc, char* argv[] )
{
	if (!parseArguments(argc,argv)) {
		return -1;
	}

// debug memory allocation
#if 0
	int flags = ::_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG );
	flags |= _CRTDBG_LEAK_CHECK_DF;
	flags |= _CRTDBG_CHECK_ALWAYS_DF;
	::_CrtSetDbgFlag( flags );

	//::_CrtSetBreakAlloc( 476 );
#endif

	// Catch abort() calls
	// ::signal( SIGABRT, abortHandler );

	/* Register for control-breaks and others
	if (::SetConsoleCtrlHandler( (PHANDLER_ROUTINE) CtrlHandler, TRUE ) ) {
#ifndef _WIN32_WCE
		::fprintf( stdout, "\nControl handler installed" );
#endif
	}
	*/

	class StatefulProxy : public SIPTransactionUser, public AuthHandler {

		Registrar m_registrar;

		virtual string onChallengeResponse(
			const struct Challenge& challenge, const ChallengeResponse &res )
		{
			return "test123";
		}

		void sendOptionsResponse( SIPRequest& options, SIPTxPoint &p ) {
			G_SIPResponse ok( OK, options );
			RFC3261::ServerHeader server( SERVER_LINE );
			ok.appendHeader( server );
			RFC3261::SupportedHeader supported( "gruu,pref,path" );	// @todo use 'features' declared above
			ok.appendHeader( supported );
			RFC3265::AllowEventsHeader allowEvents( "reg" );
			ok.appendHeader( allowEvents );
			p.sendResponse( ok );
		}

	public:
		SIPStack* stack;
		// URI txPointURI;

		inline StatefulProxy( unsigned maxRegs ) : m_registrar( domain, maxRegs )
		{
		}

		virtual unsigned determinePriority( SIPRequest &req ) {
			return 0;
		}

		inline bool isForDomain( SIPRequest &rq ) const {
			URI &u = rq.getRequestURI();
			return !u.getUser().isValid() && u.getHost().equalsIgnoreCase(domain);
		}

		virtual void processRequest( SIPRequest& rq, SIPTxPoint &p ) {
			// unsigned _int64 lastStart;
			// timer.start( lastStart );

			// reasonable syntax check: let's verify CSeq first (needed for ST matching)
			if ( !rq.getMethod().equals( rq.getCSeqHeader().getMethod() ) ) {
				p.sendErrorResponse( BAD_REQUEST, "CSeq method mismatch", 0, rq, 0 );
				return;
			}

			// check version too, strange strings get truncated
			if (!rq.getSIPVersion().equalsIgnoreCase("SIP/2.0")) {
				p.sendErrorResponse( VERSION_NOT_SUPPORTED, string::INVALID, 0, rq, 0 );
				return;
			}

			switch ( rq.getMethodToken() ) {

			case M_REGISTER:
				if (m_registrar.processRegister( rq, p )) return;
				// else forward REGISTER based on req URI
				break;

			case M_SUBSCRIBE:
				if (m_registrar.processSubscribe( rq, p )) return;
				break;

			case M_OPTIONS:
				RFC3261::MaxForwardsHeader *mfw = rq.getMaxForwardsHeader();
				// mfw==0 OR targeted at our registrar, ends up below
				if (( mfw && mfw->getValue() == 0 ) || isForDomain(rq)  ) {
					this->sendOptionsResponse( rq, p );
					return;
				}
				break;

			}


			// 0. Check max-forwards, capping at 12 (not 70)
			Util::Proxy::CHECK_MAX_FORWARDS check(rq,p,12);

			/* 1. NEW: challenge
			if (rq.getToken()!=M_NOTIFY) {
				Util::Proxy::CHALLENGE ch( "example.com" );
				if (!ch.isAuthorized( rq, p, *this )) return;
			}
			*/

			// Check if any features are required that we dont support
			try {
				proxyRequire.checkRequire( rq, p );
			} catch (UnsupportedExtensionException &uee) {
				RFC3261::UnsupportedHeader uh( uee.getExtension() );
				G_SIPResponse be( BAD_EXTENSION, rq );
				be.appendHeader( uh );
				p.sendResponse( be );
				return;
			}

			RFC3261::RouteHeader *topRoute = rq.getFirstRouteHeader();

			// 16.4 Route information pre-processing
			const URI txURI = p.getURI( rq.getFirstViaHeader().getTransport()
				== Transport::TLS_TCP );
			// @note This gets updated when changing IP address,
			// old outstanding R-R headers may not match

			URI& reqURI = rq.getRequestURI();

			// Select an upstream port
			unsigned hash = rq.getCallIDHeader().hash();
			SIPTxPoint *upstream = upstream_ports[ hash % upstreamPorts ];

			// Determine if caller needs outbound support
			ContactHeader *con = (ContactHeader*) rq.getFirstHeader( H_CONTACT );
			bool callerOb = con && con->getURI().hasParameter("ob");

			// Check for a strict router upstream
			if ( reqURI.equals( txURI, URI::E_IGNORE_USER ) ) {
				while ( topRoute )
				{
					Header *h = topRoute->getNextSame(1);
					if ( !h ) {
						// or topRoute->removeFromMessage();
						rq.removeHeader( *topRoute );
						rq.setRequestURI( topRoute->getURI() );
						break;
					}
					topRoute = (RFC3261::RouteHeader*) h;
				}

			// Step 16.4 at the end: remove top Route if == this proxy
			// Note: DONT DO THIS after Route information pre-processing!
			} else if (topRoute && topRoute->isThisElement( txURI )) {
				rq.removeHeader( *topRoute );	//@todo extract flow token
				topRoute = rq.getFirstRouteHeader();
			}

			// 16.4 at the end: 'maddr' was previously used as a kind of loose routing
			// mechanism (now deprecated). Check for that
			string maddr = reqURI.getParameter("maddr");
			char uribuf1[64], uribuf2[64];
			if ( maddr.equals( p.getIPAddress() ) ) {
				reqURI.removeParameter("maddr",uribuf1,sizeof(uribuf1));
				reqURI.removeParameter("transport",uribuf2,sizeof(uribuf2));
				reqURI.removePort();
				maddr.invalidate();
			}

			// At this point, create a ST for INVITE if needed (or earlier?)
			ServerTransaction *st = 0;
			if ( rq.getType() == SIPMessage::INVITE ) {
				st = &p.getNewServerTransaction( rq, 0 );
			}

			// 2. Perform loop check, after removing top Route and after creating ST
			// Helps to filter ACKs that result from 482
			Util::Proxy::LOOP_CHECK loopCheck;
			if (ld) loopCheck.detectLoop( rq, *upstream );

			// Create st for non-INVITE after loop detection
			if (( rq.getType() & (stateless_messages|SIPMessage::INVITE) ) == 0) {
				st = &p.getNewServerTransaction( rq, 0 );
			}

			// If we are responsible for the domain, rewrite the request URI
			// !! Also includes mid-dialog requests such as (PR)ACK or BYE sent to GRUU
			if ( reqURI.getHost().equalsIgnoreCase(domain) && !maddr.isValid() ) {

				TRUUFactory::TRUUData data;
				::Registration *r =  m_registrar.lookup( reqURI, data );
				if (r) {
					unsigned now = ::time(0);
					bool atLeastOneValid = false;

					// only fork initial INVITE or SUBSCRIBE, better check for mid-dialog possible
					bool mayFork = (rq.getType() & (SIPMessage::INVITE|SIPMessage::SUBSCRIBE))
						&& !rq.getToHeader().hasTag();

					// if mayFork, check Request-Disposition if any
					if (mayFork) {
						RFC3841::RequestDispositionHeader *rd = (RFC3841::RequestDispositionHeader*)
							rq.getFirstHeader( H_REQUEST_DISPOSITION );
						if ( rd && !rd->mayFork() ) {
							mayFork = false;
						}
					}

					// public GRUU recognition code
					util::string gr = reqURI.getParameter("gr");

					// callerprefs
					RFC3841::AcceptContactHeader *ach = (RFC3841::AcceptContactHeader*)
						rq.getFirstHeader( H_ACCEPT_CONTACT );
					// @todo find RejectContact

					//
					// @todo : last-registered-first order, q order
					//
					for (int b=0; b<MAX_CONTACTS_PER_USER; ++b) {
						const URI& u = r->getContactURI( now, b, gr, data.idHash, data.callIdHash );
						if (u.isValid()) {

							// perform implicit callerprefs processing
							if ( ach==0 && !r->supportsMethod( b, rq.getType() ) ) {
								TraceEx( "Contact excluded due to implicit callerprefs mismatch" );
								continue;
							}

							atLeastOneValid = true;

							bool calleeOb = r->usesOutbound(b);

							// !! Make a copy of the request !! One for each branch!
							// This is needed so the ServerTransaction properly refers to the
							// request before modification of the request URI, and before adding
							// a new top via header
							//
							SIPRequest reqCopy( rq );		// Headers remain part of the old request!
							reqCopy.setRequestURI( u );

							// Need to recognize which flow leads
							// to which Contact address, could maintain that in transport layer too
							SIP::HiddenRouteHeader flow( r->getFlowURI(b) );

							// RFC3327 Path processing : only do this for initial requests
							const util::string path = r->getPath(b);
							RFC3261::RouteHeader pathRoute( path );
							if ( (path.getLength() > 0) && !rq.getToHeader().hasTag() ) {
								reqCopy.prependHeader( pathRoute );
							} else if ( calleeOb ) {
								reqCopy.prependHeader( flow );

								// need to send *from* UDP to which callee registered, for NAT
								upstream = &p;
							}

							this->forwardRequest( rq, reqCopy, p, upstream, st,
								loopCheck.getViaParam(), callerOb, calleeOb, callerOb||calleeOb );

							// only fork initial INVITE or SUBSCRIBE
							if (!mayFork) return;
						}
					}
					if (!atLeastOneValid) {
						m_registrar.release( *r );
						if ( rq.getMethodToken() != M_ACK ) {
							p.sendErrorResponse( TEMPORARILY_UNAVAILABLE,
								"No longer registered or no matching contacts", 0, rq, st );
						}
					}
				} else if ( rq.getMethodToken() != M_ACK ) {
					p.sendErrorResponse( NOT_FOUND, "Not registered", 0, rq, st );
				}
			} else {
				// not in my domain, IP address or FQDN, or 'maddr'.
				// Can be regular BYE,PRACK,ACK or whatever. Simply forward

				// However, may need to Record-Route to support outbound for
				// users in proxy's domain
				this->forwardRequest( rq, rq, p, upstream, st, loopCheck.getViaParam(),
					callerOb, false, callerOb );
			}
		}

		void forwardRequest( SIPRequest &rq, SIPRequest &rqCopy, SIPTxPoint &p,
			SIPTxPoint *upstream, ServerTransaction *st, Param *viaParam, bool callerOb, bool calleeOb,
			bool addRR=1 ) {

			Transport::TRANSPORT tr = Util::Proxy::determineTransport(rqCopy);
			Util::Proxy::RECORD_ROUTE rr( rqCopy, *upstream, tr );
			if ( !addRR ) rr.removeRR();

			Param ob("caller-ob");	// flag to indicate caller is using outbound
			if (callerOb) rr.addHeaderParam(ob);	// @todo if edge proxy in between, dont add this
			Param ob2("callee-ob");
			if (calleeOb) {
				rr.addHeaderParam(ob2);
				// use port over which registration was done, for NAT/TCP
				rr.setPort( tr==Transport::TLS_TCP ? port+1 : port );
			}

			// Support session-timer in case UAS does not
			char sessionExpires[12];
			Param timer("timer",string(sessionExpires,8));
			if ( Header *se = rq.getFirstHeader( H_SESSION_EXPIRES ) ) {
				if ( rq.isSupported("timer") ) {
					sprintf( sessionExpires, "%08x",
						((RFC4028::SessionExpiresHeader*) se)->getValue() );
					rr.addHeaderParam(timer);
				}
			}

			if (rq.getType() & stateless_messages) {
				upstream->sendRequest( rqCopy, viaParam );
			} else {
				// stateful

				// XXX Better to postpone allocation of the ST (in the API)
				// until ct allocation succeeds?
				try {
					ClientTransaction &ct = upstream->getNewClientTransaction( rqCopy, st );
					ct.sendRequest( viaParam, false );
				} catch (NeedMoreBufferException&) {
					// assuming TX buffer too small -> terminate the ST
					TraceEx( "App: sending request too large" );
					G_SIPResponse tooLarge( MESSAGE_TOO_LARGE, rq );
					st->sendResponse( tooLarge );

				} catch (InsufficientMemoryException&) {
					TraceEx( "App: sending 503" );
					//
					// Need to filter the ACK that results from this!
					//
					p.sendErrorResponse( SERVICE_UNAVAILABLE, "Insufficient resources", 0, rq, st );
				} catch (IOException &ioe) {
					TraceEx( "App: sending server internal error (IOEx)" );

					// One may want to do this statelessly, either by not
					// allocating the ST or by killing it here first
					p.sendErrorResponse( SERVER_INTERNAL_ERROR, ioe.what(), 0, rq, st );
				} catch (ProtocolException &pe) {
					TraceEx( "App: sending error (ProtocolEx)" );

					// One may want to do this statelessly, either by not
					// allocating the ST or by killing it here first
					p.sendErrorResponse( pe.getCode(), pe.what(), 0, rq, st );
				} catch (...) {
					TraceEx( "App: sending server internal error (other)" );

					// One may want to do this statelessly, either by not
					// allocating the ST or by killing it here first
					p.sendErrorResponse( SERVER_INTERNAL_ERROR, "Some exception occurred", 0, rq, st );
				}
			}
		}

		virtual void processCancel( ServerTransaction &ist, SIPTxPoint &p ) {

			TraceEx( "processCancel: IST=%p", &ist );
			for (ClientTransaction *ct = ist.getCTs(); ct; ct = ct->getNextCT()) {
				ct->cancel();
			}
		}

		virtual void processResponse( SIPResponse& res, SIPTxPoint &p, ClientTransaction* ct ) {

			//::fprintf( stderr, "\nproxy::processResponse code=%d ct=%p",
			//	res.getStatusCode(), ct );

			// Stateful proxy MUST NOT forward TRYING responses
			SIP::ResponseCode c = res.getStatusCode();
			if (c == TRYING)
				return;

			TOKEN method = res.getCSeqHeader().getMethodToken();

			/* debug retransmissions... OK
			if ( !res.getSIPVersion().equals( "SIP/2.0" ) ) {
				LOG( util::E_LEVEL_TRACE, util::E_TRANSPORT,
					"Got a retransmitted 2xx ct=%p st=%p", ct,
					ct ? ct->getAssociatedServerTransaction() : 0 );
				res.print();
			}
			*/

			// Remove Via header pointing to us
			res.removeTopViaHeader();

			Param trans( "transport", string::INVALID );

			// ct can be null, e.g. when 200 OK is received before 180 RINGING
			// (res being 180 then) -> forward statelessly
			ServerTransaction *st = ct ? ct->getAssociatedServerTransaction() : 0;
			char buf[64];
			if (st) {

				// 1xx-2xx: forward now
				if ( c < 300 ) {
					unsigned sesExp = this->fixRR( res, trans, p.getLogicalID(), buf );

					// Support session timer if UAS does not
					RFC4028::SessionExpiresHeader se( sesExp );
					Param refresher("refresher","uac");
					if ( sesExp && (method == M_INVITE||method==M_UPDATE) && IS_SUCCESS( c ) ) {
						if (!res.getFirstHeader(H_SESSION_EXPIRES)) {
							res.appendHeader( se );
						}
					}

					st->sendResponse(res);

					if ( method == M_INVITE ) {
						if ( IS_SUCCESS( c ) ) {
							RFC3841::RequestDispositionHeader *rd = (RFC3841::RequestDispositionHeader*)
								st->getRequest().getFirstHeader( H_REQUEST_DISPOSITION );
							if ( !rd || rd->mayCancel() ) {
								for (ClientTransaction *ctt = st->getCTs(); ctt; ctt = ctt->getNextCT()) {
									if ( ctt != ct ) {
										ctt->cancel();
									}
								}
							}
						}
					}
				} else if (c < 400) {
					// ignoring no-recurse for now
					// @todo fixup transport in R-R in the INVITE
					Header *contact = res.getFirstHeader( H_CONTACT );	// use first
					if (contact) {
						ContactHeader *c = (ContactHeader*) contact;
						try {
							ct->fork( c->getURI() );
						} catch (...) {
							G_SIPResponse err( SERVER_INTERNAL_ERROR, st->getRequest() );
							st->updateBestErrorResponse( err, *ct );
						}
						return;
					}
				} else {
					st->updateBestErrorResponse( res, *ct );
				}

			// RFC4320: MUST NOT forward late non-INVITE responses without a ST
			} else if ( (method == M_INVITE) && res.hasViaHeaders() ) {
				// Happens often; can mean the response is a retransmission
				//LOG( util::E_LEVEL_TRACE, util::E_MESSAGE | util::E_LOG_DEBUG,
				//	"App: no ST associated with res=%d, forwarding statelessly", res.getStatusCode() );

				// rewrite Record-Route
				if ( c < 300 ) this->fixRR( res, trans, p.getLogicalID(), buf );

				/**
 				* else a stateful proxy MUST forward the response statelessly
				* (RFC section 16.7 point 9)
				*/
				stack->sendResponse(res);
			} else {
				// local processing, perhaps NOTIFY response for registrar
				// or non-INVITE response without matching ST
				TraceEx( "\nNon-INVITE response not forwarded 1=%d 2=%d",
					method == M_INVITE, res.hasViaHeaders() );
			}
		}

		/**
		 * Fixes the transport + port in the Record-Route header we added
		 * Does not combine nicely with Service-Route (double R-R better for that)
		 */
		unsigned fixRR( SIPResponse& res, Param &trans, const string& txId, char buf[64] ) const {

			// Determine transport towards next hop, for use in R-R
			Transport::TRANSPORT transport = res.hasViaHeaders()
				? res.getFirstViaHeader().getTransport() : Transport::UNKNOWN;
			if ( transport != Transport::UNKNOWN ) {
				trans.setValue( Transport::toString( transport ) );
			}

			RFC3261::RecordRouteHeader *rr;
			for ( rr = (RFC3261::RecordRouteHeader*) res.getFirstHeader( H_RECORD_ROUTE ); rr;
				rr = (RFC3261::RecordRouteHeader*) rr->getNextSame(true) ) {
				Param id = rr->removeParameter("id");
				if ( id.getValue().equals(txId) ) {

					URI &uri = rr->getURI(true);
					if ( transport == Transport::TLS_TCP ) {
						uri.setPort( port+1 );			// downstream secure port
						uri.setScheme( URI::SIPS );
					} else {
						uri.setPort( port );			// downstream port
						uri.setScheme( URI::SIP );
					}
					uri.setTransportParam( trans );

					bool callerOb = rr->removeParameter("caller-ob").isValid();
					bool calleeOb = rr->removeParameter("callee-ob").isValid();

					// fix flow token too! XX not needed if caller is using GRUU
					if ( calleeOb ) {	// callee needs outbound?
						int len = res.getReceivedFrom( buf );
						uri.setUser( util::string(buf,len) );
					}
					Param timer = rr->removeParameter("timer");
					return timer.asUnsignedHex();
				}
			}
			return 0;
		}

		virtual void processError( E_ERROR e, void *data ) {

			// If a provisional response was received, there is no timeout, so no need to CANCEL here
			//
			ClientTransaction *ct=0;
			ServerTransaction *st=0;

			switch (e)
			{
			case E_CT_TIMEOUT:
			case E_CT_ABORTED:
			case E_CT_TX_ERROR:
				ct = (ClientTransaction *) data;
				st = ct->getAssociatedServerTransaction();
				break;

			default:	// other cases
				st = (ServerTransaction *) data;
			}

			if (st) {
				ResponseCode r;
				switch (e)
				{
				case E_CT_TX_ERROR:
					// r = SERVICE_UNAVAILABLE;
					// r = SERVER_INTERNAL_ERROR;	// dont send 503

					// Scenario: session timer UPDATE, UAS gone -> best result with 408
					// since RFC4028 says that should terminate the Dialog
					r = REQUEST_TIMEOUT;	// even if RFC4320 says not to do this for non-INVITE,
											// in this scenario there is no timeout at the UAC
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

				case E_CT_ABORTED:	// e.g. CANCEL 64*T1 timeout
					return;			// stack handles abortion of ST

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

	} proxy( maxRegistrations );

	// XXX When also acting as registrar, need to parse UAS headers!!
	SIPStack &stack = SIPStack::createInstance(/*true*/ false);
	proxy.stack = &stack;

	char lid[10];
	int len = SNPRINTF( lid, sizeof(lid), "%08x", (rand() << 16) | port );
	for (int n=0; n<downstreamPorts; ++n) {
		downstream_ports[n] = &stack.addTransceiverPoint( proxy, port+n,
			Transport::ALL_SUPPORTED, string::INVALID, string(lid,len) );
	}

	// let system choose ports for upstream
	for (int n=0; n<upstreamPorts; ++n) {
		upstream_ports[n] = &stack.addTransceiverPoint( proxy, 0,
			Transport::ALL_SUPPORTED, string::INVALID, string(lid,len) );
	}

	if (upstreamPorts==0) {
		upstream_ports[0] = downstream_ports[0];
		upstreamPorts = 1;
	}

	// @todo threads per TxPoint

	SIP::TrafficProfile p( TrafficProfile::E_STATEFUL_PROXY, 3, cps );
	p.threads = threads;
	if (stateless_messages & SIPMessage::BYE) {
		p.avgNonInviteRequestsPerCall = 0;
	}
	stack.startListening( p );

#if defined(DEBUG) || defined(_DEBUG)

#ifdef LINUX
#define TRACEMAXSTRING 10000
#endif

class Tracer : public SIPMessageTracing {

	FILE *out;

	public:
		Tracer() {
			out = ::fopen( "sip-messages.txt", "wb" );	// not wt for CRLF
		}

		~Tracer() {
			::fclose( out );
		}

		virtual void onReceivedMessage( const util::string &msg, const util::string &from  ) {
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "proxy rx: [bytes=%d] cut\n%.*s", msg.getLength(),
					TRACEMAXSTRING, msg.getChars() );
			} else {
				TraceEx( "proxy rx: [bytes=%d]\n%.*s", msg.getLength(), msg.getLength(), msg.getChars() );
			}
			::fprintf( out, "proxy rx: [from %.*s bytes=%d]\n%.*s\n", from.getLength(), from.getChars(),
				msg.getLength(), msg.getLength(), msg.getChars() );
		}

		virtual void onSendingMessage( const util::string &msg, const util::string &to, bool retrans ) {
			// cannot show more than 1024 bytes like this...
			if (msg.getLength() >= TRACEMAXSTRING) {
				TraceEx( "tx: [bytes=%d] cut\n%.*s<end>", msg.getLength(),
					TRACEMAXSTRING, msg.getChars() );
			} else {
				TraceEx( "tx: [bytes=%d]\n%.*s<end>", msg.getLength(), msg.getLength(), msg.getChars() );
			}
			::fprintf( out, "proxy tx: [to %.*s bytes=%d]\n%.*s\n", to.getLength(), to.getChars(),
				msg.getLength(), msg.getLength(), msg.getChars() );
		}
	} tracer;

	if (trace) stack.setTracing( &tracer );
#endif

#ifndef _WIN32_WCE
	::fprintf( stderr, "\nWaiting indefinitely on UDP port %d", port );
#endif
	//FILE *out = ::fopen( "resources.txt", "w" );
	//::fprintf( out, "Time(sec)\trx_buf\trx_buf_pool\ttx_buf\ttx_buf_pool\ticts\tnicts\ticts_pool\tnicts_pool\tists\tnists\tists_pool\tnists_pool\tmem(KB)" );

	int time=0;
	// SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION info[2];
	do {
#ifdef WINDOWS
		::SleepEx( 1000, false );
#else
		clock_t interval = CLOCKS_PER_SEC;

#ifdef CYGWIN
		interval *= 1000;
#endif

		int err;
		do {
			clock_t startSleep = clock();
			err = usleep( interval );
			if (err!=0) {
			   // fprintf( stderr, "\nWarning: main thread sleep interrupted" );
			   interval -= ( clock() - startSleep );
			} else break;
		} while ( interval > 0 );
#endif
		++time;

		stack.printResources( time, stdout );
		// fprintf( stdout, " getprevs=%d", getPrevs );

/*
#ifdef LINUX
		struct rusage u;
		err = getrusage( RUSAGE_SELF, &u );
		fprintf( stdout, "\nResources: %ld %ld %ld %ld %ld %ld %ld %ld %ld snd=%ld rcv=%ld sig=%ld vcsw=%ld icsw=%ld",
			u.ru_maxrss,        // maximum resident set size
			u.ru_ixrss,			// integral shared memory size *
			u.ru_idrss,         // integral unshared data size *
			u.ru_isrss,         // integral unshared stack size *
			u.ru_minflt,        // page reclaims *
			u.ru_majflt,        // page faults *
			u.ru_nswap,         // swaps *
			u.ru_inblock,       // block input operations *
			u.ru_oublock,       // block output operations *
			u.ru_msgsnd,        // messages sent *
			u.ru_msgrcv,        // messages received *
			u.ru_nsignals,      // signals received *
			u.ru_nvcsw,         // voluntary context switches *
			u.ru_nivcsw         // involuntary context switches *
		);
#endif
*/

		// Give them 4 minutes to disappear, if not shout
		//if (time%240==0) {
		//	ServerTransaction::markSweep();
		//}

		// Note: officially >= 3 minutes, but for testing >= 32 seconds
		// Every 3 minutes, do proxy timer C processing
		if (time%180==0) {
			// debug; removing doesn't solve peak
			stack.processTimerC();
		}
/*
 * need to link dynamically
		::NtQuerySystemInformation(
			SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
			&info,
			sizeof( info ),
			0
		);
		fprintf( stderr, "
*/
		/* Add a simple command interface
		fd_set rfds;
		FD_ZERO(&rfds);
		FD_SET(0,&rfds);	// stdin
		timeval t = { 0, 0 };
		if ( select( 1, &rfds, NULL, NULL, &t ) == 1 ) {
			switch ( getc( stdin ) ) {
				case 'c':
					LOG( util::E_LEVEL_INFO, util::E_GENERAL, "Forcing timer C..." );
					stack.processTimerC();
					break;

				case 'q':
					LOG( util::E_LEVEL_INFO, util::E_GENERAL, "Quitting..." );
					endtime = 0;
					break;

				default:
					LOG( util::E_LEVEL_INFO, util::E_GENERAL, "Unknown command" );
			}
		} */
	} while ( time < endtime );	// run for X minutes

#ifndef _WIN32_WCE
	::fprintf( stderr, "\nWoke up, waiting 10 seconds" );
#endif
	// ::fclose( out );

	// timer.print( stdout );

	// Let all transactions expire
	SLEEP( 10000 );
	stack.shutdown(0);

	// TraceEx( "main thread returning 0" );
	return 0;
}

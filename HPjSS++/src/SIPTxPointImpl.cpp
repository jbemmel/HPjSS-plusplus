#include "StdAfx.h"

#include "SIPTxPointImpl.h"
#include "SIPStackImpl.h"
#include "parser/Scan.h"
#include "transport/IOPoint.h"
#include "transport/Hop.h"

#include "transaction/ClientTransactionBase.h"
#include "transaction/INVITESTransaction.h"

#include "transport/UDPTransport.h"

#include "transport/TCPTransport.h"
#ifdef WINDOWS
#include "transport/TLSTransport.h"
#endif

#include "util/FIFOQueue.h"
#include "util/thread.h"

#ifdef LINUX
#include <arpa/inet.h>		// inet_ntoa
#include <errno.h>
#include <netdb.h>			// addrinfo
#include <sys/utsname.h>	// utsname
#endif


#define NUM_PRIORITIES 2

// detect too many yields
long yieldCount = 0;

extern int waitCount;

namespace SIP { namespace impl {

#ifdef MEASURE_TIME
ts_t avgReqProcessingTime = 0, avgResProcessingTime = 0;
#endif

/**
 * Undefine this to use '&' instead of '%' for hash table indexing
 */
// #define HASH_USE_MODULO

// shared amongst all instances, such that IP update propagates
char SIPTxPointImpl::sentby[INET6_ADDRSTRLEN] = { 0, };
string SIPTxPointImpl::ip( sentby, INET6_ADDRSTRLEN );	// length is updated

struct ThreadData {
	SIPTxPointImpl &tx;
	FIFOQueue &queue;

	inline ThreadData( SIPTxPointImpl &t, FIFOQueue &q ) : tx(t), queue(q) {}
};

SIPTxPointImpl::SIPTxPointImpl( SIPTransactionUser& _app, const string& _ip,
							   unsigned short localport, unsigned _flags,
							   SIPTxPointImpl *n, const string& lid )
		throw (IOException)
	: SIPTxPoint(lid), app(_app), next(n), options(_flags)
	, udp(0), tcp(0), tls_tcp(0), sctp(0), addr(_ip,localport)
{
	// Create a unique tag, random
	int hash = SIPStackImpl::instance->nextRandom() + lid.hash();
	Scan::utoa_hex( 0x10000000 | hash, uniqueTag );

	/* if localport==0, choose *same* port for UDP and TCP
	if (localport==0 && n &&
		t==Transport::UDP && n->getTransport()==Transport::TCP) {
		localport = n->getPort();
	}
	*/

	if ( options & Transport::UDP ) {
		this->udp = new UDPTransport( *this );
	}

	try {
		if ( options & Transport::TCP ) {
			this->tcp = new TCPTransport( *this, Transport::TCP );
		}

		if ( options & Transport::SCTP ) {
#ifdef LINUX
			this->sctp = new TCPTransport( *this, Transport::SCTP );
#endif
		}


		if ( options & Transport::TLS_TCP ) {
#ifdef WINDOWS
			this->tls_tcp = new TLSTransport( *this );
#endif
		}
	} catch ( IOException &ioe ) {
		if (udp) {
			udp->close();
			udp = 0;
		}
		if (tcp) {
			tcp->close();
			tcp = 0;
		}
		if (sctp) {
			sctp->close();
			sctp = 0;
		}
		throw ioe;
	}

	// If ip is invalid, get a valid local hostname's IP address
	if (_ip.isValid()) {
		ip.setLength1( _ip.getAsCStr( sentby, sizeof(sentby) ) );
	} else {
		this->updateIPAddress();	// read from socket, only once during startup
	}

	// Set default transaction timers
	T1 = 500;
	// T2 = 4000;
	T4 = 5000;

/*
	/// @todo make #priorities configurable
	queues = new FIFOQueue[ NUM_PRIORITIES - 1 ];

#ifdef WINDOWS
	HANDLE qr = util::createThread( queueReader, new ThreadData(*this,queues[0]), THREAD_PRIORITY_ABOVE_NORMAL );
	::CloseHandle( qr );
#endif
*/
	queues = 0;

/*
#ifdef LINUX
	// Lower than UDP priority
	util::createThread( queueReader, new ThreadData(*this,queues[0]), DEFAULT_THREAD_PRIORITY - 1 );
#endif
*/
}

#ifdef WINDOWS
// static
DWORD
SIPTxPointImpl::queueReader( LPVOID tdata )
#endif

#ifdef LINUX
// static
void*
SIPTxPointImpl::queueReader( void* tdata )
#endif
{
	ThreadData *d = (ThreadData*) tdata;
	SIPTxPointImpl &tx = d->tx;
	FIFOQueue &queue   = d->queue;
	delete d;

	do {
		RxContext *rx = (RxContext*) queue.remove();
		TraceEx( "Queuereader: got %p", rx );
		SIPRequest *req = (SIPRequest*) rx->msg;
		assert( req );
		rx->state = Context::S_DONE_RX;		// reset
		try {
			tx.app.processRequest( *req, tx /*, rx->iopoint->getTransport()*/ );
		} catch (...) {
			/// @todo handle exceptions here too
		}

		Context::STATE old = rx->swapStateAtomic( Context::S_POOLED );
		if ( old != Context::S_RX_TRANS ) {
			SIPStackImpl::instance->releaseMsgContext( *rx );
		}
	} while ( 1 );	/// @todo exit this thread
	return 0;
}

void
SIPTxPointImpl::startListening( const TrafficProfile &p ) throw (IOException)
{
	if (udp) udp->startListening(p);
	if (tcp) tcp->startListening(p);

	if (sctp) sctp->startListening(p);
#ifdef WINDOWS
	if (tls_tcp) tls_tcp->startListening(p);
#endif
}

// virtual
void
SIPTxPointImpl::setTransactionTimers( unsigned t1, unsigned t4 )
	throw (InvalidArgumentException)
{
	if (t1<300||t1>5000) throw InvalidArgumentException( "T1 out of range 300..5000" );
	// if (t2<1000||t2>20000) throw InvalidArgumentException( "T2 out of range 1000..20000" );
	if (t4<1000||t4>30000) throw InvalidArgumentException( "T4 out of range 1000..30000" );

	this->T1 = t1;
	// this->T2 = t2;
	this->T4 = t4;
}

SIPTxPointImpl::~SIPTxPointImpl()
{
	assert( udp==0 );
	assert( tcp==0 );

	delete [] queues;
}

// virtual
void
SIPTxPointImpl::destroy() throw (IOException)
{
	// First, close all transports

#ifdef WINDOWS
	if (tls_tcp) {
		tls_tcp->close();
		tls_tcp = 0;
	}
#endif

	// delete is called from rx thread
	if (sctp) {
		sctp->close();
		sctp = 0;
	}

	// delete is called from rx thread
	if (tcp) {
		tcp->close();
		tcp = 0;
	}

	if (udp) {
		udp->close();
		udp = 0;
	}

	/// @todo Kill all active STs ?

	// remove this from stack
	SIPStackImpl::instance->deleteTransceiver( *this );
}

bool
SIPTxPointImpl::openConnection( const URI& target, ConnectionHandler &h,
							   Transport::TRANSPORT t ) throw (IOException)
{
	switch (t)
	{
	case Transport::UDP:
		return false;

	case Transport::TCP:
		if (tcp) {
			return tcp->openConnection( target, h );
		}
		break;

	case Transport::SCTP:
		if (sctp) {
			return sctp->openConnection( target, h );
		}
		break;

	case Transport::TLS_TCP:
#ifdef WINDOWS
		if (tls_tcp) {
			return tls_tcp->openConnection( target, h );
		}
#endif
		break;
	}
	throw IOException( "openConnection: Unsupported transport" );
}

// virtual
unsigned
SIPTxPointImpl::sendRequest( SIPRequest& req, Param *viaParams )
	throw (IOException,InvalidArgumentException,NeedMoreBufferException,ParseException)
{
	// see http://bugs.sipit.net/show_bug.cgi?id=755 : copy top via branch if available
	// Don't use 'getFirstViaHeader' here, request may have none yet!
	RFC3261::ViaHeader *via = (RFC3261::ViaHeader*) req.getFirstHeader( H_VIA );
	unsigned id[4];		// only 4 used, also on 64-bit platforms
	util::string viaBranch = via	// may be invalid for older clients
		? req.getFirstViaBranch()	// -> copy anyway
		: ClientTransactionBase::generateBranch(
			SIPStackImpl::instance->nextRandom(), id );

	TxContext& tx = this->sendRequestTX( req, viaBranch, viaParams, 0 );
	unsigned n = tx.msgsize + tx.excess.getLength();
	tx.state = Context::S_ISSUED;	// prevent assert()
	tx.release();
	return n;
}

TxContext&
SIPTxPointImpl::sendRequestTX( SIPRequest& req, const string& viaBranch, Param *viaParams,
							  ClientTransactionBase *ctb )
	throw (IOException,NeedMoreBufferException,ParseException,InvalidArgumentException)
{
	assert( SIPStackImpl::instance );

	// Determine next hop & transport
	RFC3261::RouteHeader *route = req.getFirstRouteHeader();
	const Hop to( route ? route->getURI() : req.getRequestURI() );

	// Get a TX context, this determines transport + port
	RxContext *rx = getRXContext( req );
	TxContext &tx = SIPStackImpl::instance->getTxContext( to, rx ? rx->used + 750 : TXBUFSIZE );
	try {
		Transport::TRANSPORT t = to.getTransport();

		// Remove Route for IMS interop, if requested
	#ifdef IMS_VERSION
		if ( route && !req.isMidDialog() ) {
			req.removeHeader( *route );
		} else if ( rx ) {

			// For challenge responses, make sure same transport is used
			if (rx->iopoint) {
				t = rx->iopoint->getTransport();
			}
		}
	#endif

		// Prepend a Via header
		Param branch( string("branch",6), viaBranch, Param::E_NONE, viaParams );
		RFC3261::ViaHeader via( ip, addr.getPort(), t, branch );
		req.prependHeader( via );

		this->doSendReq( req, tx, ctb );
		return tx;
	} catch (...) {
		tx.state = Context::S_ISSUED;	// prevent assert()
		tx.release();
		throw;
	}
}

unsigned
SIPTxPointImpl::doSendReq( SIPRequest& req, TxContext &tx, ClientTransactionBase *ctb )
	throw (IOException,NeedMoreBufferException,UnsupportedTransportException)
{
	util::Timer *retrans = 0;

	// dont retransmit ACK, ctb==NULL in that case
	if (ctb) {
		ctb->txTime = getMilliSeconds();
		retrans = &ctb->retransmissionTimer;

		//
		// Need to set this! Else response may be received before onTXComplete,
		// and eg challenge response for REGISTER cannot be constructed
		//
		// XXX RACE: have seen a parallel de-allocation of this TxContext (for a BYE),
		// suspect this reference is the cause of that! Specifically, UDP transmission
		// succeeded but then tracing towards the application passed a de-allocated tx context.
		// Probably due to a RACE condition with timer E or F (or a response)
		//
		// FIXME: set state to Context::S_TXING earlier than in UDPTransceiver_win32 line 149?
		//
		ctb->tx = &tx;
	}
	Transport::TRANSPORT t = req.getFirstViaHeader().getTransport();
	switch ( t )
	{
	case Transport::UDP:
		assert( udp );
		return udp->doSendReq( req, tx, retrans, getT1() );	// this sets tx.iopoint

	case Transport::TCP:
		assert( tcp );
		return tcp->doSendReq( req, tx );	// this sets tx.iopoint

	case Transport::SCTP:
		assert( sctp );
		return sctp->doSendReq( req, tx );	// this sets tx.iopoint

	case Transport::TLS_TCP:
#ifdef WINDOWS
		assert( tls_tcp );
		if (tls_tcp) return tls_tcp->doSendReq( req, tx );	// this sets tx.iopoint
#endif
		break;
	}
	TraceEx( "Unsupported transport in doSendReq: %s",
			Transport::toString(t).getChars() );
	throw UnsupportedTransportException( t );
}

// virtual, SIPTxPoint API
/// @todo remove it there, Transport for response should be taken from
// the request!
unsigned
SIPTxPointImpl::sendResponse( SIPResponse& res )
	throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException)
{
	TxContext &tx = this->sendResponseTX( res );
	unsigned n = tx.msgsize;
	tx.state = Context::S_ISSUED;	// mimmick what transactions do in ontxcomplete, for assert()
	tx.release();
	return n;
}

TxContext&
SIPTxPointImpl::sendResponseTX( SIPResponse& res )
	throw (IOException,BadRequest,BadResponse,ParseException)
{
	assert( SIPStackImpl::instance );

	Hop to( res.getFirstViaHeader() );
	TxContext &tx = SIPStackImpl::instance->getTxContext( to, res.getSizeEstimate() );

	try {
		switch ( to.getTransport() )
		{
		case Transport::UDP:
			assert( udp );
			// For responses, transport is already known -> handled in transaction
			// if (stb) stb->setRetransTimer( this->getT1() );
			udp->doSendRes( res, tx );
			return tx;

		case Transport::TCP:
			assert( tcp );
			tcp->doSendRes( res, tx );
			return tx;	// this is only the first part, there may be more!

		case Transport::SCTP:
			assert( sctp );
			sctp->doSendRes( res, tx );
			return tx;

	#ifdef WINDOWS
		case Transport::TLS_TCP:
			assert( tls_tcp );
			tls_tcp->doSendRes( res, tx );
			return tx;
	#endif
		}
	} catch (...) {
		tx.release();
		throw;
	}
	tx.release();
	throw IOException( "sendResponseTX: Unsupported transport" );
}

void
SIPTxPointImpl::updateIPAddress() throw (IOException)
{
	char oldIP[INET6_ADDRSTRLEN];
	::strncpy( oldIP, sentby, INET6_ADDRSTRLEN );

#ifdef WINDOWS
	struct MY_LIST {
		int iAddressCount;
		SOCKET_ADDRESS Address[5];	// Note: max. 5 for now
		SocketAddress data[5];		// need room for data too. XXX IPV6 ??
	} list;
	memset( &list, 0, sizeof(list) );
	DWORD nBytes = 0;

	// read new IP address(es)
	assert( udp || tcp );
	int s = udp ? udp->m_socket : tcp->m_socket;
	int e = ::WSAIoctl( s, SIO_ADDRESS_LIST_QUERY, 0, 0,
		&list, sizeof(list),&nBytes,0,0 );
	if (e!=SOCKET_ERROR) {

// see http://lists.apple.com/archives/rendezvous-dev/2004/Jul/msg00150.html, several bugs
#ifdef _WIN32_WCE
		if ( list.iAddressCount == 0 ) {
			list.iAddressCount = ( nBytes - offsetof( SOCKET_ADDRESS_LIST, Address ) ) /
				( sizeof( SOCKET_ADDRESS ) + sizeof( struct sockaddr ) );
			TraceEx( "WinCE fix: count now %d", list.iAddressCount );
		}
#endif

		if ( list.iAddressCount == 0 ) {
			TraceEx( "\nIP connectivity lost" );
			// to force newIP upon restore
			::strcpy( sentby, "127.0.0.1" );
			this->ip.setLength1( 9 );

			/***
			 * TODO: Upon restore with the same IP address as before, UDP
			 * registrations need not be repeated, and TCP connections may
			 * have survived (provided we dont close them ourselves)
			 *
			 * -> distinguish between IP lost and IP change?
			 */

		} else for (int i=0; i<list.iAddressCount; ++i) {

			// TODO: could filter out private addresses here 192.168.* and 10.* and 127.*

			SocketAddress *a = (SocketAddress*) list.Address[i].lpSockaddr;
			assert(a);

			// WinCE: dont choose 127.0.0.1
			assert(!a->isLoopback());

			char newIP[INET6_ADDRSTRLEN];
			int len = a->toString( newIP );
			TraceEx( "IP[%d]: %s", i, newIP );
			// MessageBoxA( NULL, newIP, ("IP"), MB_OK );

			// Update if different, using last IP only.
			if ( i==(list.iAddressCount-1) && !ip.equals( newIP )) {

				// Update *before*, change will trigger transmissions
				::strncpy( sentby, newIP, sizeof(sentby) );
				this->ip.setLength1( len );

				this->addr.setAddress( *a );
			}
		}
	} else {
		// can mean: buffer too small, i.e. >3 addresses
		TraceEx( "Error in SIO_ADDRESS_LIST_QUERY: %d", ::WSAGetLastError() );
		throw IOException( "SIO_ADDRESS_LIST_QUERY failed" );
	}
#endif

	// Perhaps should also use this for windows: getaddrinfo
	// Also reads configured DNS name, if any
#ifdef LINUX
#ifndef AI_ADDRCONFIG
#define AI_ADDRCONFIG 0
#endif

	addrinfo *AI = 0;
	addrinfo hints;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;	// or AF_INET6
	// hints.ai_socktype = getTransport() == Transport::UDP ? SOCK_DGRAM : SOCK_STREAM;
    hints.ai_flags = AI_CANONNAME | AI_ADDRCONFIG;

	// can use 2*NULL? no. Dont set AI_NUMERIC either, that fails too
	// and using "" works on Windows, but not linux

	struct utsname   n;
	memset( &n, 0, sizeof(utsname) );

	// uname returns the "node" name of the host
	if (uname(&n) == -1) {
       TraceEx( "uname() call failed" );
	   throw IOException( "uname() failed; could not get hostname" );
	}

	int err = ::getaddrinfo( n.nodename, NULL, &hints, &AI);
	if ( err!= 0 ) {
		TraceEx( "Unable to get address info: %d", err );
		throw IOException( "getaddrinfo() failed; could not get hostname" );
	} else {
		TraceEx( "Hostname: %s", AI->ai_canonname );

		int i = 0;
		for ( addrinfo *a = AI; a; a = a->ai_next) {
			char ipAddress[ INET6_ADDRSTRLEN ];
			const char* ret = NULL;
			if (a->ai_family == AF_INET) {
				ret = inet_ntop(AF_INET,
					&((struct sockaddr_in *)a->ai_addr)->sin_addr,
                    ipAddress,
                    sizeof(ipAddress) );
			} else if (a->ai_family == AF_INET6) {
				ret = inet_ntop(AF_INET6,
					&((struct sockaddr_in6 *)a->ai_addr)->sin6_addr,
                    ipAddress,
					sizeof(ipAddress) );
			} else {
				TraceEx( "Unknown address family" );
			}
			if (ret) {
				TraceEx( "IP[%d]: %s", i++, ipAddress );
				::strncpy( sentby, ipAddress, sizeof(sentby) );	// take last one
				this->ip.setLength1( ::strlen(sentby) );

				this->addr.setAddress( * (SocketAddress*) a );
			}
		}
		::freeaddrinfo( AI );
	}
#endif

	// signal all dialogs/registrations to update Contact
	TraceEx( "=> Selected IP %s", sentby );
	app.onAddressChange( *this, oldIP, sentby );
}



unsigned
SIPTxPointImpl::sendChallenge( SIPRequest &req, const Challenge& ch, bool asProxy )
	throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException)
{
	// Dont challenge ACK or CANCEL
	assert( (req.getType() & (SIPMessage::ACK | SIPMessage::CANCEL)) == 0 );

	G_SIPResponse r( asProxy ? PROXY_AUTHENTICATION_REQUIRED : UNAUTHORIZED, req );
	RFC3261::AuthenticationHeaderBase auth( asProxy ? H_PROXY_AUTHENTICATE : H_WWW_AUTHENTICATE, ch );
	r.appendHeader( auth );
	return this->sendResponse( r );
}

// virtual
ClientTransaction&
SIPTxPointImpl::getNewClientTransaction( SIPRequest &req, ServerTransaction* st )
	throw (InvalidArgumentException,InsufficientMemoryException)
{
	if (req.getMethodToken() == M_ACK) {
		throw InvalidArgumentException( "Cannot create CT for ACK" );
	}
	// these are not maintained per Tx point
	return TransactionState::getNewClientTransaction( req, *this, st );
}

// virtual
ServerTransaction&
SIPTxPointImpl::getNewServerTransaction( SIPRequest &req, Dialog *d )
	throw (TransactionExistsException, InvalidArgumentException,
		InsufficientMemoryException)
{
	// Already checked in TransactionState
	//if (req.getMethodToken() == M_ACK) {
	//	throw InvalidArgumentException( "Cannot create ST for ACK" );
	//}

	// use the reference to the IOPoint on which it was received
	assert( req.rx->iopoint );
	return req.rx->iopoint->getNewServerTransaction( req, d );
}

void
SIPTxPointImpl::reportMeasurement( unsigned txTimeMs )
{
	unsigned rtt = getMilliSeconds() - txTimeMs;
	TraceEx( "RTT measured: %d ms (start: %d ms) [accepting 400..3000 only]",
		rtt, txTimeMs );

	// Note that timers have 200ms accuracy, maybe 400ms is better here?
	if (rtt <= 400) {
		T1 = 400;
	} else if (rtt <= 3000) {	// for now: simply accept if reasonable
		T1 = (T1 + 3 * rtt) / 4;
	}
}

// virtual
URI
SIPTxPointImpl::getURI( bool secure ) const
{
	/// @todo little bit big value
	return URI( secure ? URI::SIPS : URI::SIP, string::INVALID, sentby,
		(unsigned short) (this->getPort() + secure) );	// secure: port+1
}

/**********************************
 * Incoming request/response processing
 **********************************/

/// \callgraph
void
SIPTxPointImpl::onMessage( RxContext& context, TOKEN m )
{
	assert( context.state == Context::S_DONE_RX );
	assert( SIPStackImpl::instance );

	try {

		// Trace before parsing further
#ifdef SIP_TRACING
		SIPStackImpl::instance->traceIncoming( context );
#endif

#ifdef MEASURE_TIME
		ts_t start = rdtsc();
#endif
		if ( m == SIP::M_RESPONSE) {
			this->onResponse( context );
#ifdef MEASURE_TIME
			ts_t diff = rdtsc() - start;
			avgResProcessingTime = (avgResProcessingTime*15+diff)/16;
			if ( diff >= (4*avgResProcessingTime) && (avgResProcessingTime>0)) {
				LOG( E_LEVEL_WARNING, E_MESSAGE|E_LOG_DEBUG,
					"Response took 4* or more as long as average:%llu",
					diff / avgResProcessingTime );
			}
#endif
		} else {
			this->onRequest( context );
#ifdef MEASURE_TIME
			ts_t diff = rdtsc() - start;
			avgReqProcessingTime = (avgReqProcessingTime*15+diff)/16;
			if ( diff >= (4*avgReqProcessingTime) && (avgReqProcessingTime>0)) {
				LOG( E_LEVEL_WARNING, E_MESSAGE|E_LOG_DEBUG,
					"Request took 4* or more as long as average:%llu",
					diff / avgReqProcessingTime );
			}
#endif
		}
	} catch (BadRequest &bm) {
		TraceEx( "Detected bad request (e.g. loop) or response: %s", bm.what() );
		if (m!=M_RESPONSE && m!=M_ACK) {
			this->sendBadRequest( context, bm.what(), bm.getCode() );
		}
	} catch (ParseException &pe) {
		LOG( E_LEVEL_WARNING, E_MESSAGE, "Parse error: %s;culprit (%d bytes):\n%.*s",
			pe.what(),
			context.used, context.used, context.startOfMessage() );
		if (m!=M_RESPONSE && m!=M_ACK) {
			this->sendBadRequest( context, pe.what() );
		}
	} catch (UnsupportedExtensionException &uee) {
		if (m!=M_RESPONSE && m!=M_ACK) {
			ResponseCode r = uee.getCode();
			if ( r!=INVALID ) {
				RFC3261::UnsupportedHeader unsupported( uee.getExtension() );
				this->sendBadRequest( context, uee.what(), r, &unsupported );
			}
		}
	} catch (ProtocolException &pre) {
		TraceEx( "Protocol error: %s", pre.what() );
		// it can be a local error (e.g. sendResponse(ok) after CANCEL)
		if (m!=M_RESPONSE && m!=M_ACK) {
			ResponseCode r = pre.getCode();
			if ( r!=INVALID ) {
				this->sendBadRequest( context, pre.what(), r );
			}
		}
	} catch (TransactionExistsException &pre) {
		string id = pre.getRequest().getFirstViaBranch();
		TraceEx( "Transaction exists: %.*s", id.getLength(), id.getChars() );

		// dont send bad message, it's a local error
		// Happens when app takes long before calling getNewST, and a
		// retransmission occurs

		// feed it to the ST? It may re-generate a response, if available
		// Note that the application may have modified the request already
		((ServerTransactionBase&) pre.getExistingST()).onRequest( pre.getRequest() );
	} catch (SIPException &se) {
		TraceEx( "SIPException: %s", se.what() );
		if (m!=M_RESPONSE && m!=M_ACK) {
			this->sendBadRequest( context, se.what(), SERVER_INTERNAL_ERROR );
		}
	} catch (NeedMoreBufferException &) {
		TraceEx( "NeedMoreBufferException" );
		if (m!=M_RESPONSE && m!=M_ACK) {
			// Likely due to an implementation limitation, e.g. buffersize
			this->sendBadRequest( context, "Insufficient buffers", SERVER_INTERNAL_ERROR );
		}
	} catch ( std::runtime_error &e ) {		// need to use /EHa for this to catch async exceptions
		TraceEx( "Caught some non-SIP runtime_error: %s", e.what() );
		assert(0);
	} catch (...) {
		TraceEx( "Caught some non-SIP exception" );
		assert(0);
	}

	// avoid RACE with ST. !!! DANGER !!! Tricky atomic magic here
	Context::STATE old = context.swapStateAtomic( Context::S_POOLED );
	// old == S_DONE_RX or S_POOLED when ST seazed and released it
	if ( old != Context::S_RX_TRANS ) {
		SIPStackImpl::instance->releaseMsgContext( context );
	}
}

void
SIPTxPointImpl::onRequest( RxContext& context )
{
	// trace( "\nonRequest" );
	register SIPRequest* m = (SIPRequest*) context.msg;
	assert( m && context.iopoint );

	// No point to do all the below for ACK: there is no response, so
	// 'received' and 'rport' are not needed
	if (m->getMethodToken() != M_ACK) {
		RFC3261::ViaHeader &via = m->getFirstViaHeader();

		// RFC 3261: If the host portion of the "sent-by" parameter
		// contains a domain name, or if it contains an IP address that differs
		// from the packet source address, the server MUST add a "received"
		// parameter to that Via header field value
		Param rport = via.getRxParameter("rport");

		const string viaHost = via.getHost();

		//
		// RFC3581 says "MUST insert 'received' when 'rport' is present,
		// even if value is the same
		// That makes little sense but clutters our Vias, so we don't do that
		//
		if ( /*useRPort ||*/ !Scan::isIPAddress( viaHost ) || !context.receivedFromIP( viaHost )) {
			char *ip = new ( context.alloc(64*sizeof(char)) ) char[64];
			int len = context.addr.toIPString( ip );
			Param *received = new ( context.alloc(sizeof(Param)))
				Param( string("received",8), string( ip, len ) );
			via.setReceived( *received );
		}

		// set 'rport' if needed. Note that we should *not* do it
		// if via port is different from the sent port; the sender
		// apparently wants to receive it on the via port
		//
		// for TCP/TLS, fill it in anyway, since response must be routed
		// over the same connection
		//
		if ( rport.isValid() || (context.iopoint->getTransport() != Transport::UDP)
			/*|| context.getRPort() != via.getPort()*/ ) {
			char *rpbuf = new (context.alloc(8*sizeof(char))) char[8]; // short can be at most 5 digits
			unsigned len = Scan::utoa( context.getRPort(), rpbuf );	   // make sure +
			if (rport.isValid()) {
				via.updateParameter( rport, string( rpbuf,len ) );
			} else {
				TraceEx( "Adding rport=%.*s len=%d", len, rpbuf, len );
				Param *rport2 = new ( context.alloc(sizeof(Param)))
					Param( string("rport",5), string( rpbuf, len ) );
				via.addParameter( *rport2, false );
			}
		}
	} else {
		// For ACKs to stateless error responses, may need to filter
		util::string tag = m->getToHeader().getTag();
		if ( tag.startsWithIgnoreCase("bad-") ) {
			// Could generate once, and cache
			if ( tag.mid( 4, 0 ).equals( uniqueTag ) ) {
				TraceEx( "Filtering ACK to our bad- response" );
				return;
			}
		}
	}

	// Upon shutdown, don't process (but do determine via received param above)
	if ( SIPStackImpl::instance->state >= SIPStackImpl::SHUTTING_DOWN_1) {
		if (m->getMethodToken() != M_ACK) {
			G_SIPResponse unavail( SERVICE_UNAVAILABLE, *m );
			this->sendResponse( unavail );
		}
		return;
	}
	/// @todo could pass ServerTransactionBase* as parameter
	ServerTransactionBase *st = context.iopoint->findST( *m );
	if ( !st ) {

		/**
		 * At this point, ask the application to determine request priority
		 * Priority 0 is processed by this thread, lower priorities are
		 * delegated to lower priority threads
		 */
		unsigned prio = app.determinePriority( *m );
		if ( prio==0 ) {
			app.processRequest( *m, *this /*, context.iopoint->getTransport()*/ );
		} else {
			if (prio>(NUM_PRIORITIES-1)) prio = NUM_PRIORITIES-1;
			TraceEx( "Enqueueing %p prio=%d", &context, prio );
			context.state = Context::S_RX_TRANS;	// avoid reuse
			queues[ prio-1 ].add( context );
		}
	} else {
		st->onRequest( *m );	// may call app.processCancel
	}
}

/**
 * Response processing
 *
 * This reads the following response parts, in order:
 * 1. top via branch	- findCT
 * 2. CSeq method		- findCT, and later dialog onResponse
 * 3. From tag			- findByResponse [ needed for forked 2xx responses ]
 * 4. Call ID			- findByResponse, idem
 * 5. Status code		- CT onResponse, dialog onResponse
 */
void
SIPTxPointImpl::onResponse( RxContext& context )
{
	// trace( "\nonResponse" );

	/*
	if ( SIPStackImpl::instance->state >= SIPStackImpl::SHUTTING_DOWN_2 ) {
		TraceEx( "Shutting down, ignoring response..." );
		return;	// ignore
	}
	*/

	// TraceEx( "stack::onResponse cSeq.method=%c", res->getCSeqHeader().getMethod().getChars()[0] );

	// TODO: Should verify that it matches the LP
	register SIPResponse *res = (SIPResponse*) context.msg;
	register ClientTransactionBase *ct = context.iopoint->findCT( *res );

	if (ct) {
	//
	// onResponse may change the CT state to TERMINATED (e.g. 2xx for INVITE)
	// and then onTxComplete for ACK might reuse it. To avoid that, we lock it
	//
	// TODO: The application will also be able to lock it, it will have
	// to release it later. Should pass CT (instead of ST) in processResponse
	// in case app wants to associate state with the CT
	//
	// Also need this to avoid duplicate reuse below (e.g. timerD)
	//
	// XXX Retransmitted 2xx response could reuse the CT while we
	// are exactly at this point. Assertion in addRef to check for
	// that, but CT could be in use for a different request now!
	// Perhaps should repeat the match after addRef()
	//
	// ct->addRef(); moved
		ct->onResponse( *res );	// gets reused when false is returned
	} else {
		assert( SIPStackImpl::instance );
		if (!SIPStackImpl::isShuttingDown()) {
			app.processResponse( *res, *this, 0 );
		}
	}
}

void
SIPTxPointImpl::sendBadRequest( RxContext &reqContext,
	const string& reason, ResponseCode r, Header *hs  ) throw()
{
	//
	// XXX Problem! If the request is bad, we may have trouble formulating
	// a good response... (e.g. Via header can be missing)
	//

	SIPRequest &req = *(SIPRequest*) reqContext.msg;

	// Check if the application created an ST, if so use that.
	// Getting the Via header may fail
	ServerTransactionBase *st = 0;
	try {
		st = reqContext.iopoint->findST( req );
	} catch (...) {
		TraceEx( "Failed to retrieve ST, assuming none" );
	}
	this->sendErrorResponse( r, reason, hs, req, st );
}

// virtual
unsigned
SIPTxPointImpl::sendErrorResponse(
	ResponseCode err, const util::string& reason, Header *headers,
	SIPRequest& req, ServerTransaction *st ) throw()
{
	try {
		LOG( E_LEVEL_WARNING, E_MESSAGE,
				"Stack: sending error response (%d) st=%p", err, st );
		if ( st ) {

			// if already sent, dont try again (RACE condition?)
			// Also because dialog may already be reused
			if (st->finalResponseSent()) {
				LOG( E_LEVEL_WARNING, E_TRANSACTION, "Not sending: final response already sent", err );
				return 0;
			}

			// Remove link with any CTs, else other (error or 1xx/2xx) responses might
			// come in and try to send via the same ST (some would fail, but still)
			//
			// @todo Should CANCEL all ICTs here?
			for (ClientTransaction *ct = st->getCTs(); ct; ct = ct->getNextCT()) {
				// ((ClientTransactionBase*)ct)->clearST(); wrong
				// ((ServerTransactionBase*)st)->removeCT( (ClientTransactionBase*) ct ); wrong
				try {
					ct->cancel();
				} catch (...) {
					LOG( E_LEVEL_WARNING, E_TRANSACTION, "Exception in cancel()" );
				}
			}

			Dialog *d = ((ServerTransactionBase*)st)->getDialog();
			if (d) {
				try {
					// reason (if any) is lost here
					return d->sendResponse( err, req, st, headers );
				} catch ( std::runtime_error& se ) {	// catch this: the ST is already cleaned up here
					TraceEx( "Error sending error response via dialog: %s", se.what() );
				}
			}
		}

		G_SIPResponse errorRes( err, req );
		if (reason.isValid()) errorRes.setReason( reason );
		if (headers) errorRes.appendHeader( *headers, false );
		if (st) {
			try {
				return st->sendResponse( errorRes );
			} catch ( std::runtime_error& se ) {	// catch this: the ST is already cleaned up here
				TraceEx( "Error sending error response via ST: %s", se.what() );
			}
		} else {
			// !! Need to catch & filter any ACK that comes out of this!
			// Add a unique tag for that (unique for this Tx point)
			char tagbuf[16];
			memcpy( tagbuf, "bad-", 4 );
			strncpy( &tagbuf[4], uniqueTag, sizeof(tagbuf)-4 );
			util::string tagValue( tagbuf );
			Param toTag( "tag", tagValue );
			errorRes.getToHeader().setTag( toTag, false );	// cannot replace
			return this->sendResponse( errorRes );
		}
	} catch (IOException &ioe) {	// error sending response
		LOG( E_LEVEL_WARNING, E_MESSAGE,
			"Could not send error response (IOException: %s)", ioe.what() );
	} catch (SIPException& se) {
		LOG( E_LEVEL_WARNING, E_MESSAGE,
			"Could not formulate error response (SIPException: %s)", se.what() );
		if (st) {
			((ServerTransactionBase *)st)->abort();
		}
	} catch (...) {
		LOG( E_LEVEL_WARNING, E_MESSAGE, "Caught an unknown exception" );
	}
	return 0;
}

unsigned
SIPTxPointImpl::switchToTCP( TxContext &tx )
{
	if (tcp) {
		// need to adjust top Via
		char* viaproto = ::strstr( tx.startOfMessage(), "SIP/2.0/UDP" );
		assert( viaproto );
		viaproto[8]='T';
		viaproto[9]='C';
		return tcp->sendTwoParts( tx );		// this sets tx.iopoint
	}
	return 0;
}

unsigned
SIPTxPointImpl::switchToTCP( SIPRequest &req, Header *next, TxContext &tx,
							TOKEN prevType )
{
	if (tcp) {
		// need to adjust top Via
		char* viaproto = ::strstr( tx.startOfMessage(), "SIP/2.0/UDP" );
		assert( viaproto );
		viaproto[8]='T';
		viaproto[9]='C';
		return tcp->switchToTCP( req, next, tx, prevType );	// this sets tx.iopoint
	}
	return 0;
}

// virtual
bool
SIPTxPointImpl::sendSTUN( const URI &targetHost )
{
	SocketAddress to;
	Hop obProxy( targetHost );		// bit cumbersome, but Hop performs DNS resolution
	obProxy.toSockAddress( to );	// uses DNS if needed

	switch ( obProxy.getTransport() )
	{
	case Transport::UNKNOWN:	// when no 'transport' parameter is present
	case Transport::UDP:
		if (udp) return udp->sendSTUN(to);
		break;

	//case Transport::TCP:	@todo either add this, or always do UDP
	//	if (tcp) return tcp->sendSTUN(to);
	//	break;

	}
	return false;
}

}}	// namespace

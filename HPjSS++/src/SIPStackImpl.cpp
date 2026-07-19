#include "StdAfx.h"
#include "defs.h"
#include "SIPStackImpl.h"

#include "parser/SIPParser.h"
#include "parser/Scan.h"
#include "transport/TCPConnTable.h"
#include "transport/Hop.h"
#include "transaction/ServerTransactionBase.h"
#include "dialog/DialogImpl.h"
#include "dialog/RegistrationImpl.h"
#include "util/ostime.h"
#include "util/thread.h"

#ifdef LINUX
#include <sys/resource.h>
#include <sys/unistd.h>	// cygwin
#endif

#ifdef CYGWIN
#include <process.h>	// cygwin
#endif

namespace SIP {

// pure virtual, but need to declare it
SIPStack::~SIPStack()
{
}

/// Factory function
SIPStack&
SIPStack::createInstance( bool asProxy )
{
	//fprintf( stderr, "sizeof(RxContext)=%d", sizeof(RxContext) );

	if (impl::SIPStackImpl::instance==0) {

#ifdef LINUX
	/**
	 * Assign a high priority to the process as well. Priority range is -20..19, default is 0
	 * (lower is higher priority)
	 */
	int err = setpriority( PRIO_PROCESS, getpid(), -20 );
	if (err) TraceEx( "##Warning: setpriority failed: %d", err );

	/* see http://www2.yo-linux.com/cgi-bin/man.cgi?section=all&topic=pthread_sigmask:
	For sigwait to work reliably, the signals  being  waited  for  must  be
    blocked in all threads, not only in the calling thread, since otherwise
    the POSIX semantics for signal delivery do not guarantee that it's  the
    thread doing the sigwait that will receive the signal.  The best way to
    achieve this is block those signals before any threads are created, and
    never unblock them in the program other than by calling sigwait.
	*/
#ifdef UDP_USE_SIGNALS
		sigset_t sigset;
		// sigfillset(&sigset);	// simply block all? no, not CTRL_break
		sigemptyset(&sigset);
		for (int s = SIGRTMIN; s<=SIGRTMAX; ++s) {
			sigaddset(&sigset, s );
		}

		err = sigprocmask(SIG_SETMASK, &sigset, NULL);

		// Also set it so for the main thread
		err = pthread_sigmask( SIG_SETMASK, &sigset, NULL );
#endif
#endif

#ifdef WINDOWS
#ifndef _WIN32_WCE
		/**
		 * On Windows, thread priority also depends on process priority. Make it high
		 */
		::SetPriorityClass( ::GetCurrentProcess(), REALTIME_PRIORITY_CLASS );
#endif
#endif
		impl::SIPStackImpl::instance = new impl::SIPStackImpl( asProxy );
	}
	return *impl::SIPStackImpl::instance;
}

/* For SEH handling
void
SE_Exception::trans_func( unsigned int u, EXCEPTION_POINTERS* pExp )
{
	throw SE_Exception(u);	// XXX could pass exception_pointers too
}
*/

namespace impl {

unsigned SIPStackImpl::randomState;
SIPStackImpl* SIPStackImpl::instance = 0;

// virtual
void
SIPStackImpl::setTracing( SIPMessageTracing *t )
{
	this->tracing = t;
}

// virtual
unsigned
SIPStackImpl::sendResponse( SIPResponse &res ) const 
	throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException)
{
	// select right LP
	// Hop to( res.getFirstViaHeader() );
	// return getTransmissionPoint( to.getTransport() ).sendResponse( res );

	// Select first one, @todo this should not be used
	return lps->sendResponse( res );
}

/*****
 * Implementation
 ****/
SIPStackImpl::SIPStackImpl( bool asProxy )
: tracing(0), lps(0), state(INITIALIZED), txInUse(0), rxInUse(0)
{
	TraceEx( "Initializing SIPStack..." );

	// setup SEH catching?
	// ::_set_se_translator( SE_Exception::trans_func );

	// TODO: instantiate right type of parser: performance versus memory
	unsigned mem = SIPParser::initialize(asProxy);
	TraceEx( "\nParser initialized: memory taken = %d", mem );

	/* Seed the random-number generator with current time so that
     * the numbers will be different every time we run.
	 *
	 * Note: Dont use getMilliSeconds() here! It uses clock(), which returns seconds 
	 * since process start!
     */
	::srand( ostime() );
	randomState = rand() | (rand()<<15);	// max is 0x7fff! this gives 30 bits

	/***
	 * Initialize WSA here
	 **/
#ifdef WINDOWS
	WORD version = MAKEWORD(2,2);
	WSADATA data;
	int err = ::WSAStartup(version, &data);
	if (err!=0) {
		::exit( err );
	}
#endif

	if (!asProxy) {
#ifdef WINDOWS
		HANDLE qr = util::createThread( queueReader, &dialogsToEnd, 
			THREAD_PRIORITY_BELOW_NORMAL );
		::CloseHandle( qr );
#else
		util::createThread( queueReader, &dialogsToEnd, 
			DEFAULT_THREAD_PRIORITY-2 );
#endif
	}
}

SIPStackImpl::~SIPStackImpl()
{
	// just in case
	this->shutdown(0);

	SIPParser::deinitialize();

	// clear static ptr
	instance = 0;
	TraceEx( "SIPStack shutdown completed" );
}

SIPTxPoint&
SIPStackImpl::addTransceiverPoint( 
 SIPTransactionUser& app, unsigned short port,
 unsigned flags, const util::string& ip, const util::string& logId )
		throw (UnsupportedTransportException,IOException)
{
	assert( state == INITIALIZED || state == LP_ADDED );

	if ( state == INITIALIZED || state == LP_ADDED ) {
		SIPTxPointImpl *lp = new SIPTxPointImpl( app, ip, port, 
								flags, lps, logId );
		lps = lp;
		this->state = LP_ADDED;
		return *lp;
	}
	throw IOException( "Invalid stack state" );		// saw this happen after DNS failure
}

void 
SIPStackImpl::deleteTransceiver( SIPTxPointImpl &closedTx )
{
	if (lps==&closedTx) {
		lps = closedTx.next;
	} else for ( SIPTxPointImpl *prev = lps, *t = lps->next; t; prev=t,t=t->next ) {
		if ( t==&closedTx ) {
			prev->next = t->next;
			break;
		}
	}
	delete &closedTx;	// XX have seen a deadlock here
}

// virtual
void
SIPStackImpl::startListening( const TrafficProfile &p )
{
	assert( state == LP_ADDED );

	if ( p.isStateful() ) {
		TransactionState::initState( p );
	}

	// Initialize connection table, for now fixed size (64)
	ConnectionTable::initialize( 6 );

	this->state = LISTENING;

	// Start at least 2 parallel receives for each lp
	for (SIPTxPointImpl *lp = lps; lp; lp=lp->next) {
		lp->startListening( p );
	}	
}

void
SIPStackImpl::shutdown( SIPTransactionUser* callback )
{
	if ( state <= LISTENING ) {
//		::EnterCriticalSection( &critSect );
		TraceEx( "SIPStack: shutting down..." );

		state = SHUTTING_DOWN_1;	// stop accepting new requests

		// First, kill all active dialogs. They may send BYEs etc
		unsigned gracePeriodMs = callback ? callback->onShutdown( false ) : 0;

		// Stop callbacks! Else deadlocks may occur
		tracing = 0;

		// Give remote endpoints a chance to respond
		if (gracePeriodMs>0) SLEEP( gracePeriodMs );

		// Abort (CANCEL) transactions, accept responses still
		TraceEx( "### abort transactions" );
		TransactionState::abortTransactions();

		// give responses a little time? there are no CANCELs
		// TraceEx( "### sleep2" );
		// SLEEP( 2 * (lps ? lps->getT1() : 500) );

		// Then stop all timers (after sleeping, before gives deadlocks)
		TraceEx( "### stop timers" );
		timerQueue.stop();

		// Set state to SHUTTING_DOWN, *after* sending BYEs etc and grace period
		state = SHUTTING_DOWN_2;

		// Then free all global transaction state (sends CANCEL
		// which needs lps)
		TraceEx( "### free global transaction state" );
		TransactionState::freeState();

		// Delete dialogs *after* transactions
		if (callback) callback->onShutdown( true );

		// Close all connections first
		ConnectionTable::deinitialize();

		// Then, close & delete all lps
		TraceEx( "### close transceivers" );
		for (SIPTxPointImpl *lp = lps; lp; ) {
			SIPTxPointImpl *next = lp->next;
			lp->destroy();
			lp = next;
		}

		// Give transport threads a chance to exit?
		// SLEEP( 200 );

		TraceEx( "Tx/Rx in use: %d/%d", txInUse, rxInUse );

#ifdef WINDOWS
		::WSACleanup();		// better: cancel all outstanding IO events now
#endif

		lps = 0;
		// instance = 0;

		state = SHUTDOWN;
		assert( instance );
		delete instance;
//		::LeaveCriticalSection( &critSect );
	}
}

void
SIPStackImpl::onError( RxContext& m, unsigned err )
{
	assert( m.state == Context::S_DONE_RX || m.state == Context::S_RX_TRANS );

	if (instance==0) {
		RxContext *p = &m;
		delete p;
		return;
	}

	// trace( "\nRX error", err );

	// RACE? old state can be both
	switch (m.state)
	{
	case Context::S_DONE_RX:
		if (m.tryChangeState( Context::S_DONE_RX, Context::S_POOLED )) {
			this->releaseMsgContext( m );
		}
		break;

	case Context::S_RX_TRANS:
		if (m.tryChangeState( Context::S_RX_TRANS, Context::S_POOLED )) {
			this->releaseMsgContext( m );
		}
		break;

	default:
		assert(0);
	}
}

// Currently does not work for (big) Windows: threadpool managed by OS
#if defined(LINUX) && !defined(CYGWIN)
extern PER_THREAD RxContext* perThreadRxContext;
extern PER_THREAD TxContext* perThreadTxContext;
#endif

void
SIPStackImpl::releaseMsgContext( RxContext &m )
{
	// TraceEx( "### releaseRx rx=%p", &m );

	// Caller must ensure this, setting it atomically
	assert( m.state == Context::S_POOLED );		// todo removed this, unneeded

	// can still use perThreadRxContext !
#if defined(LINUX) && !defined(CYGWIN)
	if ( perThreadRxContext == 0 && (m.used >= 600) ) {		// dont take too small one
		m.reuse();
		perThreadRxContext = &m;
	} else 
#endif	
	{
		RxContext *p = &m;
		delete p;

		// --rxInUse;
		ATOMIC_DEC_NORET( (int*) &rxInUse );
	}
}

unsigned
SIPStackImpl::sendRequest( SIPRequest& req, Param *viaParams /*=0*/ ) const
	throw (IOException,InvalidArgumentException)
{
	assert( state == LISTENING || state == SHUTTING_DOWN_1 );

	// Simply take the first one
	return lps->sendRequest( req, viaParams );
}

TxContext&
SIPStackImpl::getTxContext( const Hop& nextHop, unsigned bufsize ) 
	throw (IOException,ParseException)	// only called from Transceiver.cpp
{
	TxContext *tx;

	SocketAddress addr;
	nextHop.toSockAddress( addr );

#if defined(LINUX) && !defined(CYGWIN)
	// 1 TxContext per thread too
	if ( (tx = perThreadTxContext) && (tx->bufsize >= bufsize)) {	// bufsize may not match!
		perThreadTxContext = 0;
		tx->state = Context::S_ISSUED;
		tx->addr = addr;
	} else
#endif
	tx = new (bufsize) TxContext( Context::S_ISSUED, addr );
	tx->bufsize = bufsize;
	ATOMIC_INC_NORET( (int*) &txInUse );
	// TraceEx( "### getTxContext tx=%p", tx );
	return *tx;
}

void
SIPStackImpl::onTxComplete( TxContext &tx )
{
	assert( state >= LISTENING );

/* May not be true: have seen S_TXING_TRANS for INVITE, perhaps due 
   to retransmitting
#ifdef _DEBUG
	Context::STATE s = tx.state;
	assert( s == Context::S_ISSUED );
#endif
*/
	// TraceEx( "### onTxComplete tx=%p", &tx );

	/**
	 * Allow for a later call to onTxComplete, to avoid a RACE condition
	 * between freeTX and onIOComplete
	 *
	 * It may be that tx was never sent (eg due to an exception). Then its
	 * state is still 'ISSUED'
	 */
	if LIKELY( tx.isDone() ) {

#if defined(LINUX) && !defined(CYGWIN)
		// 1 TxContext per thread too
		if ( perThreadTxContext == 0 ) {
			tx.reuse();
			perThreadTxContext = &tx;
		} else
#endif
		{
			TxContext *t = &tx;
			delete t;	// XXX delete &tx breaks!
		}
		ATOMIC_DEC_NORET( (int*) &txInUse );
	} else {
		TraceEx( "Warning: cannot delete tx yet!" );
	}
}

void
SIPStackImpl::logError( const char* err ) const
{
	::fprintf( stderr, "%s", err );
}

void
SIPStackImpl::processTimerC() const
{
	LOG( E_LEVEL_INFO, E_TRANSACTION | E_LOG_DEBUG, "Processing timer C" );
	TransactionState::processTimerC();	// could do this per TxPoint too...
}


// static
unsigned
SIPStackImpl::nextRandom() {

	static const int A = 48271;
	static const int M = 2147483647;
	static const int Q = M/A;
	static const int R = M%A;

	register int tmpState = A * ( randomState % Q ) - R * ( randomState / Q );
	if (tmpState<=0) tmpState += M;
	randomState = tmpState;
	return tmpState;	// dont allow 0
}

// virtual, for testing
void
SIPStackImpl::printResources( int time, FILE *file )
{
	// Count both pooled and issued
	::fprintf( file, "\nT=%04d RX=%04d TX=%04d ", time, rxInUse, txInUse );
	TransactionState::printResources( file );
	// if (dialogs) memsize += dialogs->printResources( file );

	// lps->printHashTable( file );
}

#ifdef WINDOWS
// static 
DWORD 
SIPStackImpl::queueReader( LPVOID tdata )
#endif

#ifdef LINUX
// static 
void* 
SIPStackImpl::queueReader( void* tdata )
#endif
{
	FIFOQueue *queue   = ((FIFOQueue*) tdata);
	do {
		DialogImpl *d = (DialogImpl*) queue->remove();
		TraceEx( "Queuereader: got %p", d );
		try {
			d->end(0);
		} catch (...) {
			/// @todo handle exceptions here too
			TraceEx( "exception in dialog ending thread, ignoring" );
		}
	} while ( 1 );	/// @todo exit this thread
	return 0;
}

}}	// namespace

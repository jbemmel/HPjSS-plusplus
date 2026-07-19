/*
 * This is the *linux* version
 *
 * @see libevent for example code too
 * @see http://www.kegel.com/c10k.html
 */
#include "StdAfx.h"

#ifndef LINUX
#error Linux code compiled for non-linux build
#endif

#ifndef CYGWIN
// #include <stropts.h>
#include <linux/sockios.h>	// Linux specific stuff
#include <aio.h>
#include <arpa/nameser.h>
#include <resolv.h>
#endif

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/fcntl.h>		// cygwin
#include <sys/unistd.h>		// cygwin
#include <errno.h>
#include <signal.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <arpa/inet.h>		// inet_ntoa
#include <pthread.h>

// for res_ninit
#include <sys/types.h>

#include "../UDPTransport.h"
#include "../../SIPStackImpl.h"
#include "../RxContext.h"
#include "../TxContext.h"
#include "../../transaction/TransactionBase.h"
#include "../../parser/SIPParser.h"
#include "../../util/thread.h"

namespace SIP { namespace impl {

#ifndef NDEBUG
#define CHECK_ERR(s) if (err!=0) LOG( E_LEVEL_CRITICAL, E_TRANSPORT, "Error: %d in " s, err )
#else
#define CHECK_ERR(s) do {} while(0)
#endif

/**
 * Use a 1-entry Rx/TxContext pool per thread
 */
extern PER_THREAD RxContext* perThreadRxContext;
extern PER_THREAD TxContext* perThreadTxContext;

UDPTransport::UDPTransport( SIPTxPointImpl &t ) throw (IOException)
	: IOPoint( t, Transport::UDP )
	, nThreads(0), multithread(0), closing(0)
{
	unsigned short port = t.getPort();
	m_socket = IOPoint::createListeningSocket( Transport::UDP, port );
	t.setSelectedPort( port );

	int bufSize = 1<<17;	// 64KB TX buffer

	// Linux assumes that half of the send/receive buffer is used
	// for internal kernel structures; thus the sysctls are twice
	// what can be observed on the wire.
	//
	// SO_SNDBUF is limited by [min..max], enforced
	// min = 2048, max = /proc/sys/net/core/wmem_max == 131071 (1<<17-1)
	// (default on our system)
	//
	if (::setsockopt( m_socket, SOL_SOCKET, SO_SNDBUF,
		(const char*) &bufSize, sizeof(bufSize) )) {
		this->closeWithError( "Unable to set tx buf" );
	}

	// From http://www.29west.com/docs/THPM/udp-buffer-sizing.html:
	// Buffer Size = Max Latency * Average Rate
	//
	// So optimum really depends on deployment, in C++ Linux we can have
	// - very low max_latency (order of ms)
	// - assume 400 bytes/packet, @1000cps and 3 packets per call
	//   we get 1000*400*3 = 120.000 bytes per second average rate
	//
	// => even with 10ms latency need not be larger than 1200 bytes!
	//    (except then we cannot receive packets larger than that)
	//
	// So use 65K, or perhaps 128K. Linux adds *2 overhead
	//
	// Note: for TCP, linux performs auto-tuning. Setting the buffersize
	// manually disables that, which is bad
	//
	// Now also on Windows (with 0 receiving fails)
	//
	bufSize = 1<<18;	// On Linux, size==0 blocks all traffic! 256K here

	if (::setsockopt( m_socket, SOL_SOCKET, SO_RCVBUF,
		(const char*) &bufSize, sizeof(bufSize) )) {
		this->closeWithError( "Unable to set rx buf to size 0 for direct IO" );
	} else {
		LOG( E_LEVEL_INFO, E_TRANSPORT,
			"UDP rx buffer set to %d (if /proc/sys/net/core/rmem_max allows it...)", bufSize );
	}

#ifdef UDP_USE_SIGNALS
	// For each UDP socket: separate signal
	static int nextSignal = SIGRTMIN;
	fcntl(m_socket, F_SETOWN, (int) getpid() );
	fcntl(m_socket, F_SETSIG, mySignal = nextSignal++ );

 	// Allow only one signal per socket fd (patch to prevent
 	// queue overflow)
 	// since linux 2.4.13; siginfo_t will have ORed events
#ifdef O_ONESIGFD
 	fcntl(m_socket, F_SETAUXFL, O_ONESIGFD);
#endif
#endif	// UDP_USE_SIGNALS

	int flags = fcntl(m_socket, F_GETFL);

#ifdef UDP_USE_SIGNALS
	// O_ASYNC causes a signal to be generated when data is available
	// tx is completed (sometimes)
	// O_NONBLOCK causes sendto / recvfrom to return EAGAIN instead of blocking.
	// the latter we actually *do not* want: sendto must block, else we
	// dont know which buffer to release! (and there is little gain from
	// an async notify
	// just to release the buffer; we currently dont have a queue of
	// packets to send) (the latter may change when doing priority queueing)
	flags |= /* O_NONBLOCK | */ O_ASYNC;
#else
	flags |= O_NONBLOCK;
#endif

	int err = fcntl(m_socket, F_SETFL, flags);
	CHECK_ERR("fcntl");

	/// @todo IP_RECVTOS : receive TOS bits on incoming packet

	/** @todo Enable error receiving on unconnected sockets
    IP_RECVERR -> then use recvmsg with MSG_ERRQUEUE
	int rxErr = 1;
	if( setsockopt( m_socket, SOL_IP, IP_RECVERR,
		(void*) &rxErr, sizeof(rxErr) ) ) {
		LOG( E_LEVEL_WARNING, E_TRANSPORT, "Unable to receive UDP errors" );
	}
	*/

	// Solaris has an option to enable passing of ICMP error upon
	// next call to sendto()
	// Not sure if this works on linux, probably not
#ifdef SO_DGRAM_ERRIND
	int enable = 1;
	err = ::setsockopt( m_socket, SOL_SOCKET, SO_DGRAM_ERRIND,
		(const char*) &enable, sizeof(enable) );
	CHECK_ERR("setsockopt");
#endif
}

// virtual
void
UDPTransport::close() throw (IOException)
{
	if ( this->m_socket != INVALID_SOCKET && !closing ) {

		this->closing = true;

		// On WinCE we use a separate thread for UDP,
		// better if that does the close?
		//
		// This terminates all calls to recvmsg()
		unsigned result = ::close( m_socket );
		assert( result==0 );
		this->m_socket = INVALID_SOCKET;

		// wake all threads
#ifdef UDP_USE_SIGNALS
 		union sigval val;
 		val.sival_ptr = 0;
 		pid_t pid = getpid();
 		int max = this->nThreads;
 		for (int n=0; n<max; ++n) {
 			// XX Impossible to target individual threads like this!
 			sigqueue( pid, this->mySignal-n, val );
 		}
#endif

		// All threads need to have exitted before deleting *this...
 		TraceEx( "Waiting for %d threads...", nThreads );
		while ( this->nThreads > 0 ) YIELD();
	}
}

// XXX right place?
#ifndef CYGWIN
PER_THREAD struct __res_state dns_context;
#endif

/**
 * Some history on this code:
 * I experimented with various ways to do UDP receive on Linux: Using Posix RT signals,
 * blocking on sigwait_info (doesn't work: all threads awakened) and later sigwait() in
 * combination with a socket IO call (SIOCINQ) to determine the right buffer size.
 * However, that does not work since parallelism may cause the result to become invalid
 * (ie some other thread steals the packet) resulting in clipped datagrams.
 *
 * The current approach is both simple and elegant: simply do a blocking recvmsg using
 * scatter/gather IO to avoid allocating a 65K receive buffer for each packet.
 *
 * Update: the signal+SIOCINQ-based approach performs significantly better at high call
 * rates! Therefore, reverting back, adding synchronization to avoid clipping
 */
void*
UDPTransport::receiveLoop()
{
	SocketAddress dummy;
	ATOMIC_INC_NORET( &nThreads );
	if ( nThreads>1 ) this->multithread = 1;

	// pre-allocate per thread Rx/TxContext
#ifndef CYGWIN
	perThreadRxContext = SIPStackImpl::instance->getRxContext( *this, 800, dummy );	// some useful size
	// perThreadTxContext = 0

	// XXX right place?
	dns_context.options &= ~RES_INIT;
	res_ninit( &dns_context );
	dns_context.options |= RES_STAYOPEN;	// dont close UDP socket for each DNS query
#endif

#ifdef UDP_USE_SIGNALS
	sigset_t waitset;
	sigemptyset(&waitset);
	sigaddset(&waitset, mySignal );
	sigaddset(&waitset, SIGIO );		// detect queue overflow(?)
#endif

	LOG( E_LEVEL_TRACE, E_TRANSPORT, "\nUDP rx thread entering loop..." );
	do {
/*
 * The code below works ok, but at callrates ~1600 cps the first retransmissions start
 * Previous code, using signals+SIOCINQ, works up to 2000cps without any issues
 *
		// Put the msghdr on the stack; doing blocking receive anyway!
		struct msghdr msgHeader;
		memset( &msgHeader, 0, sizeof(msgHeader) );		// need to clear control (for now)
		msgHeader.msg_name = &rx->addr;
		msgHeader.msg_namelen = sizeof( rx->addr );

		// setup Scatter/Gather IO using 3 buffers, same as for Windows
		struct iovec buffers[3];
		buffers[0].iov_base = rx->buf;
		buffers[0].iov_len  = RXBUFSIZE;
		buffers[1].iov_base = (char*)largeBuf + RXBUFSIZE;
		buffers[1].iov_len  = RXBUFLARGE - RXBUFSIZE;
		buffers[2].iov_base = (char*)hugeBuf + RXBUFLARGE;
		buffers[2].iov_len  = RXBUFMAX - RXBUFLARGE;

		msgHeader.msg_iov = buffers;
		msgHeader.msg_iovlen = 3;

		...
		//
		// Looking at linux kernel sourcecode, MSG_ERRQUEUE seems mutually exclusive with
		// receiving normal data. So dont set that flag
		//
		ssize_t nbytes = recvmsg( m_socket, &msgHeader, MSG_WAITALL // todo: | MSG_ERRQUEUE  );

		Note: SER does a plain blocking recvfrom() call, with either a stack
		allocated or dynamically allocated buffer
*/
#ifdef UDP_USE_SIGNALS
		int signal = -1;
		int err = sigwait( &waitset, &signal );
		CHECK_ERR("sigwait");
		assert( signal == mySignal );
#else

		//
		// XXX According to http://www.atnf.csiro.au/people/rgooch/linux/docs/io-events.html
		// select() waks up *all* threads blocked here
		//
		// Yes, it's called "wake-all semantics" and all *nix suffers from it.
		// Then again, 1 thread reading UDP doesn't perform that bad...
		//
		// Temporary workaround : while we dont have other queues in the path,
		// serialize calls to select() (and subsequent read) here such that
		// applications (UAS) can still benefit from multiple threads
		//
		// Unfortunately, this does not give us LIFO (which has cache benefits)
		//
		if (multithread) {
			rxLock.enter();
			if ( closing ) { rxLock.leave(); break; }
		}

again:
		fd_set rfds;
		FD_ZERO(&rfds);
		FD_SET(m_socket,&rfds);

		struct timeval timeout;
		timeout.tv_sec = 5;
		timeout.tv_usec = 0;

		//
		// Need a non-0 timeout, else select() waits indefinitely even when
		// the socket is closed
		//
		int err = select( m_socket+1, &rfds, NULL, NULL, &timeout );	// or (e)poll?
		if RARELY( err <= 0 ) {
			if ( err==0 ) {		// timeout, check if closing
				if ( closing ) {
					if (multithread) rxLock.leave();
					break;
				}
			} else {
				LOG( E_LEVEL_WARNING, E_TRANSPORT,
					"select() returned %d errno=%d", err, errno );
			}
			goto again;
		}
#endif

		// Need to prevent other threads from stealing "our" packet!
	    // Alternative: 1 dedicated reader
#ifdef UDP_USE_SIGNALS
		if (multithread) rxLock.enter();
#endif

#ifndef CYGWIN
        int nbytes = 0;
        int ioctlErr = ioctl( m_socket, SIOCINQ, &nbytes);   // or &rx.used
        (void) ioctlErr;
        if LIKELY( nbytes > 0 ) {
			RxContext *rx = perThreadRxContext;
			if ( rx && ( (int) rx->used >= nbytes ) ) {
				// re-initialize it
				perThreadRxContext = 0;
				rx->reinitialize( nbytes );
			} else {
				rx = SIPStackImpl::instance->getRxContext( *this, nbytes, dummy );
			}
#else
		// int nbytes = 1500;
		int nbytes = 65535;		// always max size, sub optimal
		if ( true ) {
			RxContext *rx = SIPStackImpl::instance->getRxContext( *this, nbytes, dummy );
#endif

			socklen_t addrSize = sizeof(SocketAddress);
			int nbytes2 = recvfrom( m_socket , (void*) rx->startOfMessage(), nbytes, 0,
 					(struct sockaddr*) &rx->addr, &addrSize );
			if (multithread) rxLock.leave();		// for select() this wakes the next thread
			if ( nbytes2!=-1 ) {
#ifdef CYGWIN
			rx->correct( nbytes2 );
			if ( nbytes==nbytes2 ) {
				TraceEx( "###Warning: likely truncated message!" );
				// rx->dump();
			}
#else
			assert( nbytes == nbytes2 );
#endif
				this->onMessage( *rx );
			} else {
				// Can be 104, which means ICMP port unreachable on a tx
				if (errno==ECONNRESET) {
					char buf[64];
					/* int len = */ rx->addr.toString( buf );
					LOG( E_LEVEL_WARNING, E_TRANSPORT, "ICMP port unreachable for target %s", buf );
					icmpError = rx->addr;
				} else {
					LOG( E_LEVEL_WARNING, E_TRANSPORT, "recvfrom error: %d %s",
						errno, strerror(errno) );
				}
				rx->state = Context::S_POOLED;
				SIPStackImpl::instance->releaseMsgContext( *rx );
			}
		} else {
			if (multithread) rxLock.leave();
			if ( closing ) break;
		}
	} while ( !closing );

	LOG( E_LEVEL_TRACE, E_TRANSPORT,
			"UDP rx thread %x cleaning up...", pthread_self() );

	// cleanup
#ifndef CYGWIN
	delete perThreadRxContext;
	delete perThreadTxContext;
#endif

	if (ATOMIC_DEC( &nThreads )==0) {
		delete this;	// last thread deletes
	}
	return 0;	// exit code
}

// non-virtual
unsigned
UDPTransport::send( TxContext& tx ) throw (IOException)
{
	assert( !tx.excess.isValid() );

	// Not always, see below
	// assert( tx.state == Context::S_ISSUED );

	// Block direct loops to localhost and same port
	if ( tx.addr.isLoopback() && ( tx.addr.getPort() == txPoint.getPort() ) ) {
		TraceEx( "UDP: blocking loop to localhost+port" );
		throw IOException( "Localhost loop detected" );
	}

	// For retransmissions, check if we received an ICMP error
	// TODO: Keep track of time, and clear the error!
	if ( tx.flags & Context::F_RETRANS ) {
		if ( icmpError.equals(tx.addr) ) {
			icmpError.invalidate();
			throw IOException( "ICMP port unreachable error" );
		}
	}

	// Can happen when IST: timerG || response from TU
	if (!tx.tryChangeState( Context::S_ISSUED, Context::S_TXING )) {
		LOG( E_LEVEL_WARNING, E_TRANSPORT, "Tx in progress or pooled, not sending twice" );
		assert( tx.state != Context::S_POOLED );	// big trouble if this is the case!
		// Dont throw, else tx gets freed twice
		// throw IOException( "Parallel TX" );
		return 0;
	}
	tx.iopoint = this;

#ifdef NDEBUG
	if ( tx.flags & Context::F_RETRANS )	// only show retransmissions
#endif
	{
		char to[64];
		tx.addr.toString( to );
		LOG( E_LEVEL_TRACE, E_TRANSPORT, "UDP:send tx=%p to=%s retrans=%d bytes=%.30s", &tx,
			to, (tx.flags & Context::F_RETRANS)!=0, tx.startOfMessage() );
	}

	int nbytes = sendto( m_socket, tx.startOfMessage(), tx.msgsize,
		(tx.flags & Context::F_MSG_CONFIRM) /*| MSG_DONTWAIT */,	// blocking, else Tx signal
		(struct sockaddr*) &tx.addr, sizeof(tx.addr) );

	// #bytes sent, or -1
	if (nbytes!=-1) {
		// trace after sending
		SIPStackImpl::instance->traceOutgoing( tx.startOfMessage(), nbytes, tx.addr,
			(tx.flags & Context::F_RETRANS) != 0 );
	} else {
		if (errno != EWOULDBLOCK) {
			// TODO: handle this better
			LOG( E_LEVEL_WARNING, E_TRANSPORT, "sendto() failed, errno=%d, throwing IOE", errno );
			throw IOException( "UDP sendto failed" );
		} else {
			LOG( E_LEVEL_INFO, E_TRANSPORT, "sendto() returned EWOULDBLOCK" );
			return 0;	// trouble ?
		}
	}
	return nbytes;	// !not! tx.msgsize;
}

void
UDPTransport::startListening( const TrafficProfile &p )
	throw (IOException)
{
	transactionState.allocSTs(p.role);
	for (unsigned n=0; n<p.threads; ++n) {
		/// @todo PTHREAD_CREATE_DETACHED
		util::createThread( listenerProc, this, DEFAULT_THREAD_PRIORITY );
	}
}

// static
void*
UDPTransport::listenerProc( void* _this )
{
	UDPTransport* tx = (UDPTransport*) _this;
	return tx->receiveLoop();
}

}}	// namespace

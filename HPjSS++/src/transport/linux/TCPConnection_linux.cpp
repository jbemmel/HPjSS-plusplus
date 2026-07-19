#include "StdAfx.h"

#include "../TCPConnection.h"
#include "../TCPTransport.h"
#include "../TxContext.h"
#include "../../parser/SIPParser.h"
#include "../../transaction/TransactionBase.h"
#include "../../SIPStackImpl.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <unistd.h> // close

#ifdef HAVE_SCTP
#include <netinet/sctp.h>
#endif

namespace SIP { namespace impl {

// Used for active connections
TCPConnection::TCPConnection( TCPTransport &t,
	const SocketAddress &remote, ConnectionHandler *h,
	Transport::TRANSPORT trans ) throw (IOException)
: IOPoint( t.txPoint, trans ), transceiver(t), nextInBucket(0)
, peer(remote), partial(0)
, handler(h), connected(false)
#ifdef TCP_USE_STUN
, keepAliveTimer( onKeepAliveTimer, this ), alive(false), kaIntervalMs(0)
#endif
{
	switch (trans)
	{
	case Transport::TCP:
	case Transport::TLS_TCP:
		this->m_socket = ::socket( remote.getAddressFamily(), SOCK_STREAM, IPPROTO_TCP );
		break;

#ifdef HAVE_SCTP
	case Transport::SCTP:	// preserve message boundaries
		this->m_socket = ::socket( remote.getAddressFamily(), SOCK_SEQPACKET, IPPROTO_SCTP );
		break;
#endif

	default:
		throw IOException( "Unsupported CO transport" );
	}

	if ( m_socket == INVALID_SOCKET ) {
		throw IOException( "Unable to create TCP socket" );
	}

	// non-blocking (connect), may already be set before connect
	// works for SCTP?
	int flags = ::fcntl(m_socket, F_GETFL);
	int err = ::fcntl(m_socket, F_SETFL, flags | O_NONBLOCK );

	transceiver.addConnection( *this );

	// Set some socket options
	if ( trans != Transport::SCTP ) {
		struct linger value = { false, 0 };
		err = ::setsockopt( m_socket, SOL_SOCKET, SO_LINGER,
			(const char*) &value, sizeof(value) );

		int val = 1;
		err = ::setsockopt( m_socket, IPPROTO_TCP, TCP_NODELAY,
			(const char*) &val, sizeof(val) );

	} else {
#ifdef HAVE_SCTP
		struct sctp_initmsg initmsg;
		memset( &initmsg, 0, sizeof(initmsg) );
		initmsg.sinit_num_ostreams = 1;
		initmsg.sinit_max_instreams = 1;
		initmsg.sinit_max_attempts = 4;
		err = ::setsockopt( m_socket, IPPROTO_SCTP, SCTP_INITMSG,
			&initmsg, sizeof(initmsg) );
		TraceEx( "SCTP init: result=%d errno=%d", err, errno );

		int val = 1;
		err = ::setsockopt( m_socket, IPPROTO_SCTP, SCTP_NODELAY,
			(const char*) &val, sizeof(val) );

		/// @todo: SCTP_AUTOCLOSE for automatic shutdown after X idle seconds
#endif
	}

	transactionState.allocSTs( TrafficProfile::E_UAS );	/// @todo move to constructor
	hEvent.init();

	this->m_uBufsize = 2500;	// @todo make configurable param
	this->partial = SIPStackImpl::instance->getRxContext( *this, 2500, peer );
	this->m_uNextIndex = this->m_uScannedUntil = 0;
	this->m_iBodyMissing = this->m_uBodyStart = 0;

	// For SCTP, use implicit association (more efficient).
	// Can also work for TCP??
	if ( trans != Transport::SCTP ) {
		this->doConnect();
	}
}

void
TCPConnection::doConnect()
{
	char to[64];
	int len = peer.toString( to );
	TraceEx( "TCP: connecting to %.*s", len, to );

	int err = ::connect( m_socket, (struct sockaddr *) &peer,
		sizeof(struct sockaddr) );
	if (err) {
		TraceEx( "connect: err=%d errno=%d", err, errno );
		if ( errno!=EINPROGRESS ) {
			// exception from constructor -> calls delete?
			throw IOException( "TCP connect failed", errno );
		} else if (handler==0) {
			TraceEx( "connect==EINPROGRESS  but handler==0, waiting synchronously (err=%d)...", err );
			waitForConnect();
		}
	} else {
		TraceEx( "...connected" );
		connected = true;
		if (handler) signalConnectionChange(true);
	}
}

// Used for passive connections
TCPConnection::TCPConnection( TCPTransport &t,
	const SocketAddress &remote, int accepted, Transport::TRANSPORT tr ) throw (IOException)
: IOPoint( t.txPoint, tr ), transceiver(t), nextInBucket(0)
, peer(remote), partial(0)
, handler(0), connected(true)
#ifdef TCP_USE_STUN
, keepAliveTimer( onKeepAliveTimer, this ), alive(false), kaIntervalMs(0)
#endif
{
	TraceEx( "Created incoming TCP connection" );

	m_socket = accepted;	// XX pass to IOPoint constructor?

	/* todo
	int keepidle = 900;	/// @todo random
	err = ::setsockopt( m_socket, SOL_TCP, TCP_KEEPIDLE,
		(void *) &keepidle, sizeof(keepidle));
	err = ::setsockopt( m_socket, SOL_TCP, TCP_KEEPCNT,
		(void *) &keepidle, sizeof(keepidle));
	err = ::setsockopt( m_socket, SOL_TCP, TCP_KEEPINTV,
		(void *) &keepidle, sizeof(keepidle));
		*/

	// Set some socket options
	if (tr != Transport::SCTP) {

		struct linger value = { false, 0 };
		int err = ::setsockopt( m_socket, SOL_SOCKET, SO_LINGER,
			(const char*) &value, sizeof(value) );

		int val = 1;
		err = ::setsockopt( m_socket, IPPROTO_TCP, TCP_NODELAY,
			(const char*) &val, sizeof(val) );

	}
	int val = 1;	// works for SCTP too, sends HEARTBEAT
	int err = ::setsockopt( m_socket, SOL_SOCKET, SO_KEEPALIVE,
			(const char*) &val, sizeof(val) );

	// non-blocking
	int flags = ::fcntl(m_socket, F_GETFL);
	err = ::fcntl(m_socket, F_SETFL, flags | O_NONBLOCK );

	hEvent.init();
	transactionState.allocSTs( TrafficProfile::E_UAS );

	this->m_uBufsize = 2500;	// @todo make configurable param
	this->partial = SIPStackImpl::instance->getRxContext( *this, 2500, peer );
	this->m_uNextIndex = this->m_uScannedUntil = 0;
	this->m_iBodyMissing = this->m_uBodyStart = 0;
}

void
TCPConnection::close()
{
	/// @todo: linger while there are transactions referring to this
	// connection. Need to keep refcount!

	TraceEx( "TCPConnection(%p)::close()", this );

	if (m_socket!=INVALID_SOCKET) {

		int copy = m_socket;
		m_socket = INVALID_SOCKET;

		// XXX better before close? this may get deleted -> transceiver handle gone
		transceiver.onConnectionClosed( *this );

		::close( copy );
	}
}


int
TCPConnection::waitForConnect()	throw (IOException) // only called for actively opened connections
{
	transceiver.waitForConnect( *this );
	return 0;	// success
}

// private, internal
void
TCPConnection::handleTxError( unsigned err ) const throw (IOException)
{
	TraceEx( "\nTCP handleTxError: err=%d", err );

	// Dont call txDone here, the exception will cause that
	switch (err)
	{
/*
	case WSAENOTSOCK:	// ie was already closed, can be logic error too
		delete this;
		throw IOException( "TCP connection was already closed", err );

	case WSAECONNRESET:
		delete this;	// XX ok ?
		throw IOException( "TCP connection closed by remote", err );
*/
	default:
		// close ?
		LOG( E_LEVEL_ERROR, E_TRANSPORT /*| E_LOG_STACKTRACE*/,
			"TCP send error" );
		throw IOException( "TCP send error", err );
	}
}

// virtual
unsigned
TCPConnection::send( TxContext &tx ) throw (IOException)
{
	TraceEx( "\nTCP::send tx=%p", &tx );

	this->prepareTxForSending( tx );

	/// @todo combine in 1 syscall? how?
	int nbytes = ::send( m_socket, tx.startOfMessage(), tx.msgsize, MSG_NOSIGNAL );
	if ( nbytes>0 && tx.excess.isValid() ) {
		int b2 = ::send( m_socket, tx.excess.getChars(),
			tx.excess.getLength(), MSG_NOSIGNAL );
		if (b2>=0) nbytes += b2;
		else nbytes = -1;
	}

	if ( nbytes < 0 ) {
		TraceEx( "TCP: send error(%d)", errno );
		if (errno!=EINPROGRESS) {
			this->handleTxError(errno);
			return 0;
		}
	}

#ifdef TCP_USE_STUN
	alive = true;
#endif

	// SIPTxPointImpl::txDone( tx );	called by transactions themselves
	return nbytes;
}

// virtual
bool
TCPConnection::enableKeepalive( bool STUNSupported )
{
	TraceEx( "TCP/TLS enable keep-alive STUN=%d", STUNSupported );

	// On Linux, always use TCP Keep-Alive
	int val = 1;
	int err = ::setsockopt( m_socket, SOL_SOCKET, SO_KEEPALIVE,
		(const char*) &val, sizeof(val) );

	// Also set per-connection keep-alive interval!
	// Only do this for actively opened connections (wait until connect succeeds?)

#ifndef CYGWIN
	// every X ms, outbound: random between 95..120 secs
	unsigned kaInterval = 95000 +
		(SIPStackImpl::instance->nextRandom() % 25000);

	// the number of seconds before TCP will send the initial keepalive probe
	err = ::setsockopt( m_socket, SOL_TCP, TCP_KEEPIDLE,
		(void *) &kaInterval, sizeof(kaInterval));
	if (err) return false;

	// the number of seconds to wait between keepalive probes
	err = ::setsockopt( m_socket, SOL_TCP, TCP_KEEPINTVL,
		(void *) &kaInterval, sizeof(kaInterval));
	if (err) return false;

	val = 3;	// maximum number of keepalive probes to be sent
	err = ::setsockopt( m_socket, SOL_TCP, TCP_KEEPCNT,
		(void *) &val, sizeof(val));
#endif

	return err==0;
}

}}	// namespace

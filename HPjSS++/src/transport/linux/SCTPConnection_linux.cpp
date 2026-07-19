/**
 * @see http://www.openss7.org/man2html?7+sctp
 * @see http://www.ietf.org/rfc/rfc4168.txt
 */

#include "StdAfx.h"

#include "../SCTPConnection.h"
#include "../TCPTransport.h"
#include "../../parser/SIPParser.h"
#include "../../SIPStackImpl.h"
#include "../TxContext.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>

#ifdef HAVE_SCTP
#include <netinet/sctp.h>
#endif

#ifdef CYGWIN
#define MSG_MORE 0
#endif

namespace SIP { namespace impl {

enum {
	E_RX_BUF = 5000	// on PDA, bytes accumulate easily!
};

#ifndef NDEBUG
#define CHECK_ERR if (err!=0) LOG( E_LEVEL_CRITICAL, E_TRANSPORT, "Error: %d", err )
#else
#define CHECK_ERR do {} while(0)
#endif


// Used for active connections
SCTPConnection::SCTPConnection( TCPTransport &t,
	const SocketAddress &remote, ConnectionHandler *h) throw (IOException)
	: TCPConnection( t, remote, h, Transport::SCTP )
{
	TraceEx( "Created outgoing SCTP connection" );

	// this comes after connect:
	int flags = ::fcntl(m_socket, F_GETFL);
	int err = ::fcntl(m_socket, F_SETFL, flags | O_NONBLOCK );
	CHECK_ERR;

	// receive unordered data inline
	int oobinline = 1;
	err = ::setsockopt( m_socket, SOL_SOCKET, SO_OOBINLINE,
			(const char*) &oobinline, sizeof(oobinline) );
	CHECK_ERR;

	// SIP SCTP mapping: use stream 0
	//int stream = 0;
	//err = ::setsockopt( m_socket, SOL_SCTP, SCTP_SID,
	//		(const char*) &stream, sizeof(stream) );
}

// Used for passive connections
SCTPConnection::SCTPConnection( TCPTransport &t,
	const SocketAddress &remote, int accepted ) throw (IOException)
: TCPConnection( t, remote, accepted, Transport::SCTP )
{
	TraceEx( "Created incoming SCTP connection" );

	// SIP SCTP mapping: use stream 0
	//int stream = 0;
	//int err = ::setsockopt( m_socket, SOL_SCTP, SCTP_SID,
	//		(const char*) &stream, sizeof(stream) );

	// receive unordered data inline
	int oobinline = 1;
	int err = ::setsockopt( m_socket, SOL_SOCKET, SO_OOBINLINE,
			(const char*) &oobinline, sizeof(oobinline) );
	CHECK_ERR;
}

SCTPConnection::~SCTPConnection()
{

}

// virtual
void
SCTPConnection::doConnect()
{
	char to[64];
	int len = peer.toString( to );
	TraceEx( "SCTP: connecting to %.*s", len, to );

	// TODO use sctp_connectx, see http://linux.die.net/man/3/sctp_connectx
	// This will allow connection to secondary IP addresses too
	int err = ::connect( m_socket, (struct sockaddr *) &peer,
		sizeof(struct sockaddr) );
	if (err) {
		TraceEx( "connect: err=%d errno=%d", err, errno );
		if ( errno!=EINPROGRESS ) {
			// exception from constructor -> calls delete?
			throw IOException( "SCTP connect failed", errno );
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

// virtual
unsigned
SCTPConnection::send( TxContext &tx ) throw (IOException)
{
	TraceEx( "\nSCTP::send tx=%p", &tx );

	this->prepareTxForSending( tx );

	// int nbytes = ::sctp_sendmsg( m_socket, (void *)tx.msgbytes, tx.msgsize,
    //                     NULL, 0, 0, 0, STREAM0, 0, 0 );

	int flags = MSG_NOSIGNAL | MSG_OOB;	// MSG_OOB: flag as unordered
	if ( tx.excess.isValid() ) flags |= MSG_MORE;	// send as 1 SCTP packet

	/// @todo use sctp_sendmsg with SCTP_UNORDERED here instead?
	int nbytes = ::sendto( m_socket, tx.startOfMessage(), tx.msgsize, flags,
		(const sockaddr*) &peer, sizeof(peer) );
	if ( nbytes>0 && tx.excess.isValid() ) {
		//int b2 = ::sctp_sendmsg( m_socket, (void *) tx.excess.getChars(), tx.excess.getLength(),
        //                 NULL, 0, 0, 0, STREAM0, 0, 0 );
		int b2 = ::sendto( m_socket, (void *) tx.excess.getChars(),
			tx.excess.getLength(), MSG_NOSIGNAL, (const sockaddr*) &peer, sizeof(peer) );
		if (b2>=0) nbytes += b2;
		else nbytes = -1;
	}

	if ( nbytes < 0 ) {
		TraceEx( "SCTP: send error(%d)", errno );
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

// override virtual, to perform SCTP specific processing
bool
SCTPConnection::readData()
{
#ifdef HAVE_SCTP
	//
	// For TCP, we cannot tell how much data will come, until we see Content-Length
	// Take a peek (MSG_PEEK)? Or simply make an educated guess, and reallocate when wrong
	//
	RxContext *rx = SIPStackImpl::instance->getRxContext( *this, E_RX_BUF, peer );
	// only read in max buf/2 bytes at a time to avoid overflow
	socklen_t addrlen = sizeof(rx->addr);
	struct sctp_sndrcvinfo info;
	int flags = 0;
	memset( &info, 0, sizeof(info) );
	int msgsize = ::sctp_recvmsg( m_socket, rx->msgbytes, E_RX_BUF/2,
		(struct sockaddr *) &rx->addr, &addrlen, &info, &flags );
	if (msgsize>0) {

		// debug
		TraceEx("SCTP sctp_recvmsg str:%d seq:%d (assoc:0x%x) -> flags=%x",
			info.sinfo_stream,info.sinfo_ssn, (u_int)info.sinfo_assoc_id, flags  );

		if RARELY( flags & MSG_NOTIFICATION ) {
			// e.g. association closed, @todo
			union sctp_notification *snp = (union sctp_notification *) rx->msgbytes;
			TraceEx( "SCTP NOTIFICATION, type=%d", snp->sn_header.sn_type );
		} else {
			assert( flags & MSG_EOR );	// i.e. complete message received

			rx->used = msgsize;
			this->onIncomingData( *rx );
		}
	} else {
		TraceEx( "STCP::sctp_recvmsg error: %d (%d)", msgsize, ERRNO );
		rx->state = Context::S_POOLED;
		SIPStackImpl::instance->releaseMsgContext( *rx );

		// signal the ongoing transaction(s) here. There can be 1 per connection? or more?
		/// @todo better set a timer to call this from timer thread, this blocks TCP processor thread
		transactionState.reportConnectionError( *this );

		// can happen e.g. when a RST is received from the other side, when it closed and
		// we sent it more data (due to large round trip delays)
		this->connectionLost( true );
		return true;
	}
#endif
	return false;
}

// virtual
void
SCTPConnection::onIncomingData( RxContext &rx )
	throw (IOException,NeedMoreBufferException,ParseException)
{
	// Note: for TCP we may want to re-submit this rx
	// "used" should not be cleared in receive above
	TraceEx( "SCTP: got data rx=%p size=%d", &rx, rx.used );

#ifdef TCP_USE_STUN
	alive = true;
#endif

	/// @todo message can still be partial, need to pass MSG_EOM flag!
	/// @todo When connection is closed, also SCTP data ends up here (20 bytes)
	TOKEN m = SIPParser::parseMessage( rx );
	if (rx.msg) {
		// this releases rx
		transceiver.txPoint.onMessage( rx, m );
	} else {
		rx.state = Context::S_POOLED;
		SIPStackImpl::instance->releaseMsgContext( rx );
		this->close();
		throw IOException( "Parse error in SCTP message" );
	}
}

}}	// namespace

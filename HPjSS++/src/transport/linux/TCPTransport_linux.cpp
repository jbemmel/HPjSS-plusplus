#include "StdAfx.h"
#include "../TCPTransport.h"
#include "../TCPConnection.h"
#include "../SCTPConnection.h"
#include "../TCPConnTable.h"
#include "../TxContext.h"
#include "../RxContext.h"
#include "../../SIPStackImpl.h"
#include "util/thread.h"

#ifndef CYGWIN
#include <sys/epoll.h>
#endif

#include <errno.h>
#include <unistd.h> // close

#ifdef HAVE_SCTP
#include <netinet/sctp.h>
#endif

namespace SIP { namespace impl {

void
TCPTransport::closeWithError( const char* err ) throw (IOException)
{
	// dont make virtual call here! called from constructor
	// close();
	::close( m_socket );
	m_socket = INVALID_SOCKET;
	throw IOException( err, errno );
}

TCPTransport::TCPTransport( SIPTxPointImpl &p, Transport::TRANSPORT t )
	throw (IOException)
	: txPoint(p), trans(t), epoll_fd(0), m_socket(INVALID_SOCKET), closing(false)
{
	unsigned short port = p.getPort();
	if ( t == Transport::TLS_TCP ) ++port;
	this->m_socket = IOPoint::createListeningSocket( t, port );

	if (t!=Transport::TLS_TCP) p.setSelectedPort( port );

	// Set some socket options? QoS?
	if ( t != Transport::SCTP ) {
		struct linger value = { false, 0 };
		::setsockopt( m_socket, SOL_SOCKET, SO_LINGER,
			(const char*) &value, sizeof(value) );
	} else {
#ifdef HAVE_SCTP
		struct sctp_initmsg initmsg;
		memset( &initmsg, 0, sizeof(initmsg) );
		initmsg.sinit_num_ostreams = 1;
		initmsg.sinit_max_instreams = 1;
		initmsg.sinit_max_attempts = 4;
		int err = ::setsockopt( m_socket, IPPROTO_SCTP, SCTP_INITMSG,
			&initmsg, sizeof(initmsg) );
		TraceEx( "SCTP init: result=%d errno=%d", err, errno );

		/*
		* Turn on association events
		*/
		struct sctp_event_subscribe ses;
		bzero(&ses, sizeof(ses) );
		ses.sctp_data_io_event = 1;		// to get info below
		ses.sctp_association_event = 1;
		err = ::setsockopt(m_socket, IPPROTO_SCTP, SCTP_EVENTS, &ses, sizeof(ses) );
#endif
	}
}

TCPTransport::~TCPTransport(void)
{
	this->close();

	// clear for next restart
	isFirst = false;
}

void
TCPTransport::startListening( const TrafficProfile &p ) throw (IOException)
{
#ifdef CYGWIN
    throw IOException( "Cygwin unimplemented: TCP (no EPoll)" );
#else
	// Does this trigger calls to onIOComplete for connect? nope
	int err = ::listen( m_socket, SOMAXCONN );
	if (err<0) {
		TraceEx( "Error in ::listen()" );
		throw IOException( "Unable to listen", errno );
	}

	this->epoll_fd = epoll_create(20);	// size is just a hint, @todo better

	// add it with data of '0'
	struct epoll_event ev;
	ev.events = EPOLLIN | EPOLLHUP | EPOLLET;
	//
	// Apparently edge-triggered mode does not work well for SCTP
	//
	ev.data.ptr = NULL;
	if (epoll_ctl( this->epoll_fd, EPOLL_CTL_ADD, m_socket, &ev) < 0) {
		this->close();
		throw IOException( "Error in epoll_ctl" );
	}

	/*pthread_t thread = */ util::createThread( doAccept,
		(void*) this, DEFAULT_THREAD_PRIORITY );
	/// @todo: disassociate?
#endif
}


// virtual
void
TCPTransport::close() throw (IOException)
{
	if ( m_socket != INVALID_SOCKET && !closing ) {

		// close socket here
		::close( m_socket );
		m_socket = INVALID_SOCKET;

		// closing=true -> this gets deleted
		this->closing = true;

		::close( epoll_fd ); // signal epoll thread
	}
}

// static thread routine
void*
TCPTransport::doAccept( void *_this )
{
	TCPTransport *t = (TCPTransport*) _this;

#ifndef CYGWIN
	const int maxevents = 20;
	struct epoll_event events[ maxevents ];
	do {
		int nfds = epoll_wait( t->epoll_fd, events, maxevents, -1);
		if (!t->closing) {
			for(int n = 0; n < nfds; ++n) {
				TCPConnection *c = (TCPConnection*) events[n].data.ptr;
				TraceEx( "epoll event(s) for %p: %x", c, events[n].events );
				try {
					if (c == NULL) {
						t->acceptClient();
					} else if RARELY( events[n].events & EPOLLOUT ) {
						TraceEx( "EPOLLOUT event for %p", c );
						c->hEvent.signal();
					} else {
						c->readData();	// Note: can also be EPOLLHUP, test events[n].events
					}
				} catch (...) {
					TraceEx( "Exception in processing" );
				}
			}
		}
	} while ( !t->closing );
#endif
	// socket closed elsewhere

	delete t;
	return 0;
}

void
TCPTransport::acceptClient()
{
#ifdef CYGWIN

#else
	SocketAddress addr;
	socklen_t addrSize = sizeof(addr);
	/// @todo this fails on SCTP one-2-many sockets, use recvfrom instead for those
	// and then sctp_peeloff to create a socket
	int client = INVALID_SOCKET;
	if ( trans != Transport::SCTP ) {
		client = ::accept( this->m_socket, (struct sockaddr *) &addr, &addrSize );
	} else {
#ifdef HAVE_SCTP
		//
		/// @todo see http://www.cs.odu.edu/~cs779/spring07/lectures/sctp.html for examples
		//
		char msg[64];
		sctp_sndrcvinfo info;
		::memset( &info, 0, sizeof(info) );
		int flags;
		do {
			flags = MSG_NOTIFICATION | MSG_DONTWAIT;
			ssize_t nbytes = ::sctp_recvmsg( this->m_socket, (void*) msg, sizeof(msg),
				(struct sockaddr *) &addr, &addrSize, &info, &flags );
			TraceEx( "sctp_recvmsg: %d flags=%x assoc=%d", nbytes, flags, info.sinfo_assoc_id );
		} while ( (flags & MSG_NOTIFICATION) == 0 );

		struct sctp_assoc_change *sac = (struct sctp_assoc_change *) msg;
		TraceEx( "sac state=%d id=%d", sac->sac_state, sac->sac_assoc_id );

		client = ::sctp_peeloff( this->m_socket, sac->sac_assoc_id );
#endif
	}
	if (client!=INVALID_SOCKET) {

		TraceEx( "accepting new client, transport=%d", this->trans );

		// create new passive connection, this makes socket non-blocking
		TCPConnection *c = this->trans == Transport::SCTP
			? new SCTPConnection( *this, addr, client )
			: new TCPConnection( *this, addr, client, this->trans );

		// note: upon close, the fd is automatically removed from the epoll set
		struct epoll_event ev;
        ev.events = EPOLLIN | EPOLLHUP | EPOLLET;
        ev.data.ptr = c;
		if (epoll_ctl( this->epoll_fd, EPOLL_CTL_ADD, client, &ev) < 0) {
			fprintf(stderr, "epoll set insertion error: fd=%d", client);
			c->close();
		} else {
			ConnectionTable::addPassive( *c );
		}
	} else {
		TraceEx( "accept() failed: %d", errno );
	}
#endif
}

void
TCPTransport::addConnection( TCPConnection &c ) throw (IOException)
{
#ifdef CYGWIN
    throw IOException( "TCP not implemented on Cygwin" );
#else
	// for connect(), wait until the connection is writable.
	// now: no longer using connect for SCTP, implicit
	struct epoll_event ev;
    ev.events = EPOLLIN | /*EPOLLOUT |*/ EPOLLHUP | EPOLLET;
	if ( this->trans != Transport::SCTP) ev.events |= EPOLLOUT;
    ev.data.ptr = &c;
	if (epoll_ctl( this->epoll_fd, EPOLL_CTL_ADD, c.m_socket, &ev) < 0) {
		TraceEx( "epoll set insertion error" );
		c.close();	// XX OK? called from constructor
		throw IOException( "epoll EPOLL_CTL_ADD error" );
	}
#endif
}

void
TCPTransport::waitForConnect( TCPConnection &c ) throw (IOException)
{
#ifdef CYGWIN
    throw IOException( "TCP not implemented on Cygwin" );
#else
	// wait until the connection is writable (already added)
	c.hEvent.wait( 0 );		// time is ignored on linux

	if ( this->trans != Transport::SCTP) {
		struct epoll_event ev;
		ev.events = EPOLLIN | EPOLLHUP | EPOLLET;	// remove EPOLLOUT
		ev.data.ptr = &c;
		int err = epoll_ctl( this->epoll_fd, EPOLL_CTL_MOD, c.m_socket, &ev);
		if (err < 0) {
			TraceEx( "epoll EPOLL_CTL_MOD error: %d", err );
			c.close();
			throw IOException( "epoll EPOLL_CTL_MOD error", err );
		}
	}
#endif
}


}}	// namespace

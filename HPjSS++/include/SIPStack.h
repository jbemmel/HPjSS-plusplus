/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file SIPStack.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Alcatel-Lucent
 */

/*! \mainpage HPjSS++ Main Index Page
 *
 * \section intro_sec Introduction
 *
 * HPjSS++ is a C++ implementation of the High Performance Java SIP Stack (HPJSS).
 * It follows many of the same principles and the API resembles that of 
 * JAIN (JSR-32). HPjSS++ is a highly efficient RFC3261-compliant SIP stack, designed
 * for performance. It uses no dynamic memory allocation in common critical paths, 
 * non-blocking synchronization based on hardware primitives, and little memory 
 * per call-per-second (measured: 200MB @ 2000cps on a 64-bit Linux platform, for a stateful
 * proxy). As a principle, resources are pre-allocated based on the required number of
 * calls / transactions per second to be supported.
 *
 * \section quick_start Quick Start
 *
 * Create an instance of the {@link SIP::SIPStack} using {@link SIP::SIPStack#createInstance}, add
 * a transceiver using {@link SIP::SIPStack#addTransceiverPoint}, then call {@link SIP::SIPStack#startListening}.
 * Proxy applications should implement {@link SIP::SIPTransactionUser}, UA applications
 * should use {@link SIP::SIPDialogLayer#createInstance} and implement {@link SIP::SIPDialogUser}
 *
 * \section install_sec Packaging and OS support
 *
 * HPjSS++ is distributed as a static library for Linux.
 *
 * \section Features
 * - Full RFC3261 compliancy
 * - UDP, TCP and SCTP transports, IPv4/IPv6
 * - API support for registration, authentication, redirection, forking, cancel, events
 * - Complementary SDP support
 * - sample code (e.g. stateful registrar/proxy with forking, GRUU, outbound & regevent support)
 * - outbound / high-availability support 
 */

/*
* This is the main API headerfile for the BellLabs C++ SIPStack
*
* Applications need only include this single header
*/
#ifndef SIPSTACK_H
#define SIPSTACK_H

#define SIPDLL_API

#include "exceptions.h"
#include "SIPRequest.h"
#include "SIPResponse.h"
#include "SIPTxPoint.h"
#include "SIPTransactionUser.h"
#include "SIPDialogUser.h"
#include "RFC3262_Headers.h"
#include "RFC3265_Headers.h"
#include "RFC3323_Headers.h"
#include "RFC3325_Headers.h"
#include "RFC3326_Headers.h"
#include "RFC3327_Headers.h"
/// @todo RFC3329 Security-* headers
#include "RFC3455_Headers.h"
#include "RFC3515_Headers.h"
#include "RFC3608_Headers.h"
#include "RFC3841_Headers.h"
#include "RFC3891_Headers.h"
#include "RFC3892_Headers.h"
#include "RFC3903_Headers.h"
#include "RFC3911_Headers.h"
#include "RFC4028_Headers.h"
#include "RFC4244_Headers.h"
#include "RFC4412_Headers.h"
#include "RFC4474_Headers.h"
#include "RFC4488_Headers.h"
#include "RFC4538_Headers.h"

#include "Diversion_Header.h"
#include "AnswerMode_Headers.h"

#include "ClientTransaction.h"
#include "ServerTransaction.h"
#include "Dialog.h"
#include "Subscription.h"
#include "Notification.h"
#include "Registration.h"
#include "Publication.h"

#include "Param.h"
#include "Transport.h"
#include "Tracing.h"
#include "TrafficProfile.h"

#include "SIPDialogLayer.h"
#include "SIPDialogUser.h"
#include "SIPTransactionUser.h"

#include "ProxyUtil.h"	// some convenience classes
#include "UASUtil.h"
#include "B2BUALayer.h"

#include "SIPCallStateLayer.h"
#include "SIPCallStateUser.h"
#include "CallState.h"

/**
 * @defgroup Transaction Transaction layer related functionality
 */

/// API namespace, contains all SIP related classes
namespace SIP {

/**
 * \interface SIPStack
 * The SIPStack object serves as the application's main point of contact.
 * It is an aggregation of transceivers; each such SIPTxPoint forms a 
 * routing option. The stack is in charge of resources such as tx/rx 
 * buffers, transactions, etc
 */
class SIPDLL_API SIPStack
{
protected:
	/**
	 * Application MUST NOT call delete on the SIPStack
	 */
	virtual ~SIPStack() = 0;

public:
	/**
	 * Factory method giving access to a SIPStack implementation. 
	 * @param asProxy - when true, certain headers that are not needed for proxies are
	 *					parsed as general headers (for efficiency)
	 */
	static SIPStack& createInstance( bool asProxy = false );
	
	/**
	 * Option flags per TxPoint, for use in addTransceiverPoint
	 */
	enum E_TX_OPTIONS {
		E_TX_UDP		= Transport::UDP,
		E_TX_TCP		= Transport::TCP,
		E_TX_SCTP		= Transport::SCTP,
		E_TX_TLS_TCP	= Transport::TLS_TCP,
		E_TX_TLS_SCTP	= Transport::TLS_SCTP,
		E_TX_ALL_SUPPORTED = Transport::ALL_SUPPORTED,

		/**
		 * E_TX_UDP_CHECK_CONTENTLENGTH : Check Content-Length for UDP
		 *
		 * Implies a full first parse, which is overhead especially for responses.
		 * Typically only needed for robust proxies
		 */
		E_TX_UDP_CHECK_CONTENTLENGTH = (1<<6),	

	};

	/**
	 * Adds a transceiver to this stack. The transceiver is created on all
	 * network interfaces unless a specific IP address is specified
	 *
	 * @param h - application callback interface or instance of SIPDialogUser
	 * @param port - local port(s) to listen on
	 * @param options - Flags E_TX_OPTIONS like transports to support, default UDP+TCP
	 * @param ip - IP address to bind, default 0.0.0.0 = all interfaces
	 * @param logicalId - logical identifier, to group related Tx points
	 *					  (used eg in loop detection)
	 *
	 * @todo put TrafficProfile here, per tx and instead of in startListening
	 */
	virtual SIPTxPoint& addTransceiverPoint( 
		SIPTransactionUser& h, unsigned short port,
		unsigned options = E_TX_UDP | E_TX_TCP,
		const util::string &ip = util::string(),
		const util::string &logicalId = util::string() ) 
		throw (UnsupportedTransportException,IOException) = 0;
	
	/**
	 * When all listeningpoints have been added, call this method to 
	 * allocate resources and initiate operation
	 *
	 * @param profile  - Expected traffic characteristics
	 */
	virtual void startListening( const TrafficProfile &profile ) = 0;

	/**
	 * Shutsdown this stack. 
	 * The application should make no more reference to this stack 
	 * after this method returns
	 *
	 * @param callback - callback for onShutdown
	 */
	virtual void shutdown( SIPTransactionUser* callback ) = 0;

	/**
	 * Sends the given request out onto the network, statelessly.
	 * - The stack will select a suitable LP, prepends a Via header, and 
	 *   routes the request to its destination (according to the topmost 
	 *   Route header)
	 *
	 * @param req - The SIP request to send, may be stack allocated
	 * @param viaParams - optional parameters to add to the Via header, default none
	 *
	 * @return size of sent request, in bytes
	 */
	virtual unsigned sendRequest( SIPRequest& req, Param *viaParams=0 ) const 
		throw (IOException,InvalidArgumentException) = 0;
	
	/**
	 * Sends the given response out onto the network, statelessly.
	 * For use by proxy applications only (@todo move into proxy layer)
	 * 
	 * @param res - The SIP response to send, may be stack allocated
	 * @return size of sent response, in bytes
	 *
	 * @note For UAS use SIPTxPoint#sendResponse instead, response must 
	 *		  always use same transport as request came in on
	 */
	virtual unsigned sendResponse( SIPResponse& res ) const 
		throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException) = 0;

	/**
	 * Used by proxy applications, call this method once every 3 minutes or so
	 * This will cleanup any INVITE ClientTransactions that remain unanswered
	 * since the last time this method was called
	 *
	 * @todo Move to a 'ProxyLayer' analogous to 'SIPDialogLayer'
	 * @ingroup Proxy
	 */
	virtual void processTimerC() const = 0;

	// Debugging
	virtual void printResources( int time, FILE *file ) = 0;

	/**
	 * Enables / disables tracing of SIP messages
	 * @param tracing - application provided trace handler (callback)
	 */
	virtual void setTracing( SIPMessageTracing *tracing ) = 0;
};
	
}	// namespace

#endif

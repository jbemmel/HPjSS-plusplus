/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file SIPTxPoint.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Alcatel-Lucent
 */

#ifndef SIPTXPOINT_H
#define SIPTXPOINT_H

#include "mystring.h"
#include "exceptions.h"
#include "Transport.h"

namespace SIP {

class SIPRequest;
class SIPResponse;
class Param;
class ClientTransaction;
class ServerTransaction;
class SIPTxPoint;
class Registration;
class Dialog;
class DialogHandler;
class URI;
class Header;
struct Challenge;

/**
 * Connection management interface used for TCP
 *
 * The application can remain mostly agnostic about the type of transport
 * used for particular SIP messages. However, extensions such as 'outbound'
 * require the application to be aware of connection setup, such that 
 * connection loss can be detected and responded to
 *
 * On some platforms connection setup blocks; this interface enables the
 * application to initiate a connection first, then upon connection
 * it receives a callback to initiate SIP messaging (typically REGISTER)
 */
class ConnectionHandler 
{
public:
	/**
	 * Called when a connection is succesfully established to the
	 * designated target
	 */
	virtual void onConnectionUp( SIPTxPoint &TCPtx, const URI &target ) = 0;

	/**
	 * Called when a connection is lost
	 */
	virtual void onConnectionLost( SIPTxPoint &TCPtx, const URI &target ) = 0;
};


/**
 * A SIPTxPoint encapsulates a SIP "port" on which the application 
 * can send/receive messages. It is used to support applications that use 
 * multiple network interfaces and/or multiple ports to separate 
 * their signaling. A SIPTxPoint may support multiple transports.
 *
 * @ingroup Transport
 * @ingroup Proxy UAC UAS B2BUA
 */
class SIPDLL_API SIPTxPoint
{
public:

	/**
	 * Initiates a transport connection to the designated target host
	 *
	 * Note that the stack will automatically create a connection when 
	 * needed, this method allows an application to avoid blocking
	 *
	 * @return true iff immediately succesful, false if postponed
	 */
	virtual bool openConnection( const URI &targetHost, ConnectionHandler &h, 
		Transport::TRANSPORT = Transport::TCP ) throw (IOException) = 0;

	/**
	 * Sends a STUN request packet to the given address using this SIPTxPoint
	 * @param targetHost - address to send packet to (including transport to use, default UDP)
	 */
	virtual bool sendSTUN( const URI &targetHost ) = 0;

	/**
	 * Returns an URI that points to this SIPtxPoint (ip+port)
	 * @param secure - [optional] whether a secure port should be returned
	 *
	 * @return URI
	 */ 
	virtual URI getURI( bool secure = 0 ) const = 0;

	/**
	 * Returns the current IP address of this TxPoint
	 *
	 * @note Automatically updated when a change is detected (e.g. DHCP update)
	 */
	virtual const util::string& getIPAddress() const = 0;

	/**
	 * Returns the port on which this transceiver is installed
	 * @return port [1..65535]
	 */
	virtual unsigned short getPort() const = 0;

	/**
	 * Sets the default timer values used for ClientTransactions 
	 * on this TxPoint
	 *
	 * @param t1 - T1 value in ms [default: 500ms]
	 *			   RTT Estimate
	 * @param t4 - T4 value in ms [default: 5s = 5000ms], 
	 *		  	   Maximum duration a message will remain in the network
	 *
	 * Note that the stack uses 8*T1 for T2 (maximum retransmit interval 
	 * for non-INVITE requests and INVITE responses)
	 */
	virtual void setTransactionTimers( unsigned t1, unsigned t4 ) 
		throw (InvalidArgumentException) = 0;

	// could combine these using a struct timerSettings
	virtual unsigned getT1() const = 0;
	virtual unsigned getT2() const = 0;
	virtual unsigned getT4() const = 0;

	/**
	 * Closes and destroys this transceiver
	 */
	virtual void destroy() throw (IOException) = 0;

	/**
	 * Sends the given request out onto the network, statelessly.
	 * - The stack will prepend a Via header, and routes the
	 *   request to its destination (according to the topmost Route 
	 *   header or request URI)
	 *
	 * @param req - The SIP request to send, may be allocated on the stack
	 * @param viaParams - optional parameters to add to the Via header, 
						  default none
	 *
	 * @return size of sent request, in bytes
	 *
	 * Note that the stack will select the appropriate transport based
	 * on the contents of the request. If 'this' is an UDP TxPoint, it
	 * may be that the request is sent over a different TxPoint for TCP, 
	 * and vice versa
	 */
	virtual unsigned sendRequest( SIPRequest& req, Param *viaParams=0 ) 
		throw (IOException,InvalidArgumentException,NeedMoreBufferException,ParseException) = 0;
	
	/**
	 * Sends the given response out onto the network, statelessly
	 * 
	 * @param res - The SIP response to send, may be stack allocated
	 * @return size of sent response, in bytes
	 */
	virtual unsigned sendResponse( SIPResponse& res ) 
		throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException) = 0;

	/**
	 * Sends an error response
	 * @param err		- error code (3xx-6xx)
	 * @param reason	- reason phrase
	 * @param headers	- extra Header objects to add
	 * @param req		- The received request
	 * @param st		- [optional] ServerTransaction if already created
	 * @return size of sent response, in bytes
	 *
	 * @note The stack will handle filtering of ACKs that result from sending an
	 *		 error response to INVITE.
	 */
	virtual unsigned sendErrorResponse( ResponseCode err, 
		const util::string& reason, Header* headers,
		SIPRequest& req, ServerTransaction *st ) throw() = 0;


	/**
	 * Sends a challenge to the given request, statelessly
	 * @param req - request to challenge
	 * @param ch  - challenge parameters, @see Challenge
	 * @param asProxy - whether to use 407 (default: 401)
	 *
	 * @return number of bytes sent
	 */
	virtual unsigned sendChallenge( SIPRequest &req, 
		const Challenge& ch, bool asProxy = false ) 
		throw (IOException,BadRequest,BadResponse,InvalidArgumentException,ParseException) = 0;

	/**
	 * Returns a new ServerTransaction to handle the given request
	 * (which must have arrived on this SIPTxPoint)
	 *
	 * @param req - received request to handle transaction-statefully
	 *              Cannot be ACK
	 * @param dialog - Dialog on which the request was received, default NULL
	 *
	 * @throw TransactionExistsException when the ST already exists
	 * @throw InvalidArgumentException when the request is an ACK
	 * @throw InsufficientMemoryException when not enough resources
	 *
	 * @todo Could start a timer after creating, to detect applications that
	 *       do not send any response and cause a leak
	 */
	virtual ServerTransaction& getNewServerTransaction( SIPRequest &req, Dialog *dialog ) 
		throw (TransactionExistsException, InvalidArgumentException,
			   InsufficientMemoryException) = 0;

	/**
	 * Returns a new ClientTransaction to forward the given request statefully
	 * @param req - received or locally created request
	 *		        Cannot be ACK
	 * @param st - ServerTransaction to associate with the new CT, for 
	 *             proxy applications (optional)
	 * @throw InvalidArgumentException when the request is an ACK
	 * @throw InsufficientMemoryException when insufficient resources are available
	 */
	virtual ClientTransaction& getNewClientTransaction( SIPRequest &req, 
		ServerTransaction* st=0 ) 
		throw (InvalidArgumentException,InsufficientMemoryException) = 0;

	/**
	 * Returns the logical ID associated with this TxPoint.
	 * Logical IDs are used to group TxPoints, eg for loop detection
	 * purposes
	 */
	inline const util::string& getLogicalID() const { return logicalId; }

protected:
	inline SIPTxPoint( const string& lid ) 
		: logicalId(lid) {}

	const util::string& logicalId;
};

}	// namespace

#endif

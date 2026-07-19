#ifndef SIPDIALOGLAYER_H
#define SIPDIALOGLAYER_H

#include "SIPTransactionUser.h"
#include "mystring.h"
#include "exceptions.h"

namespace SIP {

class SIPDialogUser;
class Dialog;
class Registration;
class ClientTransaction;
class URI;
class Param;
class Header;

/**
 * (optional) Dialog layer
 *
 * This layer is a SIPTransactionUser which an UAC/UAS application can 
 * instantiate to perform dialog related processing. It adds support
 * for dialog handling and subscribe/notify extensions, as well as
 * client-side registration & publication processing
 *
 * @ingroup UAC UAS
 */
class SIPDLL_API SIPDialogLayer : public SIPTransactionUser 
{
public:
	/**
	 * Factory function
	 */
	static SIPDialogLayer& createInstance( SIPDialogUser &user,
		unsigned maxParallelDialogs );

	/**
	 * Generates a unique (random) Call-ID to be used for G_SIPRequest::G_SIPRequest
	 * @param buf - buffer to use
	 * @param host - optional host part
	 *
	 * @return unique Call-ID string
	 *
	 * @ingroup UAC
	 */
	virtual util::string generateCallID( unsigned buf[8],
		const util::string& host = util::string() ) const = 0;

	/**
	 * UAC: Performs a registration with the given registrar 
	 * (using SIPMessage::REGISTER)
	 *
	 * @param registrar - URI of the registrar
	 * @param fromAoR   - URI to use in the FromHeader
	 * @param toAoR		- URI to use in the ToHeader (typically same as fromAoR)
	 * @param contactParams - [optional] parameters to add to the Contact, eg callee capabilities
	 * @param additionalHeaders - [optional] any additional headers to add to the REGISTER request
	 * @param tx - SIPTxPoint to use, used to determine the value for Contact
	 * @param contactUser - optional username to use in the Contact header, to distinguish multiple
	 *
	 * @return a Registration object
	 *
	 * @throw ProtocolException when another registration is already pending
	 *
	 * @note Transport is selected based on the registrar URI; add 
	 *  a 'transport=' param there for non-UDP transports
	 *
	 * @ingroup Registration
	 */
	virtual Registration& doRegister( 
		const URI& registrar,
		const URI& fromAoR,
		const URI& toAoR,
		Param *contactParams,
		Header *additionalHeaders,
		SIPTxPoint &tx, const util::string &contactUser = string::INVALID ) 
		throw (IOException,InsufficientMemoryException,ProtocolException) = 0;

	/**
	 * Returns a newly initialized dialog for the given ClientTransaction
	 * @param ct - ClientTransaction for a dialog-creating request;
	 * @param localContact - Contact URI to be used, e.g. a GRUU
	 * @param  t - transport to use for Contact, default UDP
	 *
	 * @throw InvalidArgumentException - eg if not a dialog-creating request
	 * @throw InsufficientMemoryException - when dialog resources are exhausted
	 * @return newly initialized Dialog
	 *
	 * @ingroup UAC
	 */
	virtual Dialog& getNewDialog( ClientTransaction &ct, 
		const URI& localContact = URI::invalid,
		Transport::TRANSPORT t = Transport::UDP ) 
		throw (InvalidArgumentException,InsufficientMemoryException) = 0;

	/**
	 * Returns a newly initialized dialog for the given ServerTransaction.
	 *
	 * @param st - ServerTransaction for a dialog-creating request;
	 * @param localContact - [optional] Contact URI to use, based on st.txPoint if not given
	 *                       Can be used for GRUU
	 * @param t - [optional] Contact transport to use, default UDP
	 *
	 * @throw InvalidArgumentException
	 * @throw InsufficientMemoryException
	 * @return newly initialized Dialog
	 *
	 * @ingroup UAS
	 */
	virtual Dialog& getNewDialog( ServerTransaction &st, 
		const URI& localContact = URI::invalid,
		Transport::TRANSPORT t = Transport::UDP ) 
		throw (InvalidArgumentException,InsufficientMemoryException,
				ParseException,BadRequest,NeedMoreBufferException) = 0;

	/**
	 * Sends a copy of the initial request using a new CT, while adding
	 * the challenge response (which is obtained through a callback to 
	 * the app using SIPDialogUser#onChallenge)
	 *
	 * @note Call this from within SIPDialogUser#processResponse
	 *
	 * The request sent is identical to the original except for the
	 * following:
	 * - CSeq increased by one
	 * - New Via branch
	 * - Added authentication header (RFC3261::AuthorizationHeader for 401
	 *   and/or RFC3261::ProxyAuthorizationHeader for 407)
	 *
	 * @param req	  - ClientTransaction handling the request (not PUBLISH)
	 * @param res_40x - response (401/407) received containing the challenge
	 *
	 * @throw IOException       - when sending the request failed
	 * @throw ProtocolException - when this CT is in an invalid state
	 *						      (i.e. has not received a 401/407 response)
	 * @throw InvalidCredentials - when invalid credentials are provided twice
	 * @throw InsufficientMemoryException - when no CT resources are available
	 *
	 * @return the new CT used to send the request
	 *
	 * @note Implementation limit: at most 1 ongoing challenge per Dialog
	 * @note Does not yet handle multiple challenges in one response
	 *
	 * @ingroup UAC
	 */
	virtual ClientTransaction& handleChallenge( const ClientTransaction &req, const SIPResponse &res_40x ) 
		throw (IOException,ProtocolException,InsufficientMemoryException,InvalidCredentials) = 0;

	/**
	 * Sends a PUBLISH request and creates a new Publication for the given event state.
	 *
	 * @param resource
	 * @param fromAoR
	 * @param toAoR
	 * @param serviceRoute
	 * @param event
	 * @param contentType
	 * @param body
	 * @param h
	 * @param tx
	 * @param expiration - [optional] expiration time, default not sent
	 *
	 * @return reference to Publication object
	 *
	 * @throw IOException
	 * @throw InsufficientMemoryException
	 * @throw ProtocolException
	 *
	 * @ingroup Publishing
	 */
	virtual Publication& publish( 
		const URI& resource,
		const URI& fromAoR,
		const URI& toAoR,
		SIP::LooseRouteHeader &serviceRoute,
		RFC3265::EventHeader &event,
		const util::string& contentType,
		const util::string &body, PublisherHandler &h, SIPTxPoint &tx, unsigned expiration = 0 ) 
		throw (IOException,InsufficientMemoryException,ProtocolException) = 0;

	/**
	 * Handles an incoming Replaces header for an INVITE
	 *
	 * @param ist - INVITE ServerTransaction created for an incoming INVITE (should have no to-tag)
	 * @param replaces - received Replaces header
	 *
	 * @throw ProtocolException - when there is something
	 *
	 * @note The application is expected to have authorized the sending party
	 */
	virtual void handleReplaces( ServerTransaction &ist, const RFC3891::ReplacesHeader &replaces ) const
		throw (ProtocolException) = 0;

	/**
	 * Looks up the dialog for the given Join header
	 *
	 * @note Caller should check for duplicate Join headers
	 */
	virtual Dialog* findDialogToJoin( const RFC3911::JoinHeader &join ) const = 0;

	/**
	 * Prints the current resource usage to the given FILE. Used for debugging
	 */
	virtual unsigned printResources( FILE*, bool showDialogs  ) = 0;

protected:
	virtual void processRequest( SIPRequest&, SIPTxPoint& ) = 0;
	virtual void processCancel( ServerTransaction&, SIPTxPoint& ) = 0;
	virtual void processResponse( SIPResponse&, SIPTxPoint&, ClientTransaction* ) = 0;
	virtual void processError( E_ERROR, void* ) = 0;
	virtual void onPublicAddressDiscovered( const char* ip, unsigned port ) = 0;
};
	
}	// namespace

#endif

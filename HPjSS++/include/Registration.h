/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file Registration.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef REGISTRATION_H
#define REGISTRATION_H

#include "exceptions.h"

/**
 * Functionality relevant for UAC applications
 * @defgroup UAC User Agent Client
 */

/**
 * @defgroup Registration Registration
 * @ingroup Dialog
 * @ingroup UAC
 * 
 * Contains support functionality for registering (UAC side)
 *
 * \page outbound Support for outbound draft-11 
 * \section Description
 * The outbound specification (see http://tools.ietf.org/html/draft-ietf-sip-outbound-11)
 * provides a mechanism for UAC behind NAT gateways to keep open a UAC-initiated 'flow'
 * towards the registrar, for receiving incoming requests.
 *
 * Outbound is automatically supported through SIP::SIPDialogLayer#doRegister which adds a 'reg-id'
 * parameter to the Contact header being registered. The application must provide a "+sip.instance"
 * parameter. The implementation of SIP::Registration detects support for keep-alive (through the 
 * 'keep' URI parameter) and performs STUN-based (if supported) or OPTIONS-based keep-alive for UDP, 
 * and native (if locally supported) or CRLF-based keep-alive for TCP/TLS
 *
 * For dialog creating initial requests, the application should set the 'useOutbound' 
 * parameter in SIP::Dialog#sendInitialRequest; this adds an 'ob' flag to the Contact header
 */
namespace SIP {

/**
 * Represents a registration with a registrar
 *
 * @ingroup Registration
 *
 * @todo flow keep-alive for outbound
 */
class SIPDLL_API Registration
{
public:

	/**
	 * Checks whether this registration is currently pending (defined as
	 * no response received yet, or a challenge response received).
	 *
	 * An UA MUST NOT initiate a new registration while another one is pending. 
	 * Therefore, the application should call this method before attempting a 
	 * new Register() or refresh()
	 *
	 * @return true iff registration is still pending
	 */
	virtual bool isPending() const throw() = 0;

	/**
	 * Refreshes this registration by sending a new REGISTER.
	 * The REGISTER is sent with the same dialog ID
	 */
	virtual void refresh() 
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException) = 0;

	/**
	 * Ends this registration, sending an appropriate SIPRequest
	 * (REGISTER w/ Expires=0) if needed.
	 */
	virtual bool end( unsigned maxWaitMs, 
		const util::string &reason = util::string::INVALID )
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException) = 0;

	/**
	 * Like end(), but using <code>Contact: *</code> to unregister all contacts
	 */
	virtual void deregisterAllContacts() 
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException) = 0;

	/**
	 * Returns the service route discovered through this registration.
	 * If no Service-Route headers were received, this will return the 
	 * outbound proxy used for registration
	 *
	 * @param lr [out] - Route header to receive the service route
	 * @return true if the route is valid
	 */
	virtual bool getServiceRoute( SIP::LooseRouteHeader &lr ) const throw() = 0;

	/**
	 * Returns whether NAT was detected during registration
	 */
	inline bool isNATDetected() const throw() { return m_bNATDetected; }

	/// @todo getPublicAddress

protected:
	inline Registration() : m_bNATDetected(0) {}

	// disallow delete
	inline ~Registration() throw() {}

	bool m_bNATDetected;
};

}

#endif

/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file Publication.h
 * @date 18/3/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef PUBLICATION_H
#define PUBLICATION_H

#include "RFC3261_Headers.h"

/**
 * @defgroup Publishing Publication
 * @ingroup  Dialog
 * 
 * Contains support functionality for publishing information
 */

namespace SIP {

class SIPTxPoint;
class Publication;

/**
 * Application notification interface for Publisher-side callbacks
 * @ingroup Publishing
 */
class PublisherHandler
{
public:

	/**
	 * Called when a response for PUBLISH is received (instead of SIPDialogUser)
	 */
	virtual void processPublishResponse( SIPResponse& res, 
		Publication &p, SIPTxPoint& rx, ClientTransaction* ct ) = 0;

	/**
	 * Called when the given publication has almost expired.
	 */
	virtual void onPreExpired( Publication& p, unsigned secsRemaining ) = 0;

	/**
	 * Called when a challenge is received for a request (401/407 response),
	 * after the application calls SIPDialogLayer#handleChallenge
	 *
	 * @return true if res filled in
	 */
	virtual bool onChallenge( const struct Challenge& challenge, 
		ChallengeResponse &res ) = 0;
};


/**
 * Represents a publication for an event package
 * @ingroup Publishing
 */
class SIPDLL_API Publication
{
public:

	/**
	 * Returns the remaining lifetime of this publication, 0 if invalid or expired.
	 */
	virtual unsigned getExpiration() = 0;

	/**
	 * Refreshes this publication
	 *
	 * @param expires - suggested lifetime for the publication, default -1 = server determines
	 */
	inline void refresh( int expires = -1 ) {
		this->modify( string::INVALID, string::INVALID, expires );
	}

	/**
	 * Sends a new PUBLISH to modify this publication
	 *
	 * @param contentType - content type for the body
	 * @param body - new body to replace the existing event state
	 * @param expires - suggested lifetime for the publication, default -1 = server determines
	 */
	virtual void modify( const util::string &contentType, const util::string &body, 
		int expires = -1 ) throw (IOException,NeedMoreBufferException) = 0;

	/** 
	 * Sends a PUBLISH with Expires=0 and no body.
	 * This publication becomes invalid after this method returns.
	 */
	virtual void remove() 
		throw (IOException,NeedMoreBufferException) = 0;

	/**
	 * Re-sends the PUBLISH containing credentials
	 *
	 * @param ct - ClientTransaction handling the PUBLISH
	 * @param res_40x - 401 or 407 response received from server
	 *
	 * @return newly created ClientTransaction for the new PUBLISH, 0 when something goes wrong
	 *
	 * @throw IOException		 - when sending of the new PUBLISH fails
	 * @throw InvalidCredentials - when invalid credentials are used twice
	 * @throw ProtocolException  - when challenge scheme is not supported
	 */
	virtual ClientTransaction& handleChallenge( const ClientTransaction &ct,
		const SIPResponse &res_40x )
		throw (IOException,ProtocolException,InvalidCredentials) = 0;


protected:
	inline Publication( ) {}
	inline ~Publication() {}
};

}

#endif

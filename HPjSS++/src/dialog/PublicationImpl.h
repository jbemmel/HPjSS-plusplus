#ifndef PUBLICATION_IMPL_H
#define PUBLICATION_IMPL_H

#include "Publication.h"
#include "mystring.h"
#include "../util/TimerFactory.h"
#include "RFC3265_Headers.h"

namespace SIP {

class SIPResponse;

namespace impl {

class ClientTransactionBase;
class DialogLayerImpl;

class PublicationImpl : public Publication /* util::StackItem ?*/
{
	void sendPublish( const util::string &contentType, const util::string &body, int expires );

public:

	virtual unsigned getExpiration();	
	
	virtual void modify( const util::string &contentType, const util::string &body, 
		int expires = -1 ) throw (IOException,NeedMoreBufferException);
	
	virtual void remove() throw (IOException,NeedMoreBufferException);

	virtual ClientTransaction& handleChallenge( const ClientTransaction &ct, 
		const SIPResponse &res_40x )
		throw (IOException,ProtocolException,InvalidCredentials);

private:
	friend class DialogLayerImpl;
	PublicationImpl();
	~PublicationImpl();

	void doInitialPublish(
		const URI& resource,
		const URI& fromAoR,
		const URI& toAoR,
		SIP::LooseRouteHeader &serviceRoute,
		RFC3265::EventHeader &event,
		const util::string& contentType,
		const util::string &body, unsigned expiration, PublisherHandler &handler,
		DialogLayerImpl &h, SIPTxPoint &tx );

	void saveHeaders( const SIPRequest &publish );

	static void CALLBACK onTimer( void *_this );
	void onTimer();

	/**
	 * Called for PUBLISH response
	 */
	bool onResponse( SIPResponse& response, SIPTxPoint &tx, ClientTransaction *ct );

	/**
	 * Called when transmission of a PUBLISH fails
	 */
	void onCTError( const ClientTransactionBase &pubCt );

private:
	PublisherHandler *pubapp;
	SIPTxPoint *tx;

	char headers[400];	// From, To, etc
	unsigned sipetagIndex;
	unsigned lastCredentialsHash;

	char resourceURIBuf[64];
	URI resourceURI;
	unsigned cseq;

	util::Timer timer;
	time_t expiresAt;		// absolute time this publication expires, in seconds
};

}}

#endif

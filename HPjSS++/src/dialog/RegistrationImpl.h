#ifndef REGISTRATION_IMPL_H
#define REGISTRATION_IMPL_H

#include "Registration.h"
#include "mystring.h"
#include "DialogImpl.h"
#include "../util/TimerFactory.h"
#include "../util/sync_event.h"

namespace SIP {
namespace impl {

using util::Timer;

/**
 * Although technically a registration is not a dialog, we use a dialog to
 * maintain registration state
 */
class RegistrationImpl : public DialogImpl,  public Registration
{
	// override Dialog methods
	virtual void onRequest( SIPRequest &req, SIPTxPoint &p, SIPDialogUser &app );
	virtual void onResponse( SIPResponse &res, SIPTxPoint &p, ClientTransactionBase *ct );
	virtual void onCTError( ClientTransactionBase &cb ) throw();
	virtual void reuse( bool initDone = true );

	virtual unsigned sendACK( unsigned cseq, const string& contentType, const string& body )
		throw (IOException,NeedMoreBufferException,ProtocolException);

	void onResponseProcessed() throw();

public:
	virtual bool isPending() const throw() {
		return state==E_TRYING || state==E_CHALLENGED;
	}
	virtual void refresh()
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException);

	virtual bool end( unsigned maxWaitMs, const util::string &reason = util::string::INVALID )
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException);

	virtual void deregisterAllContacts()
		throw (IOException,NeedMoreBufferException,InsufficientMemoryException);

	virtual bool getServiceRoute( SIP::LooseRouteHeader &lr ) const throw();

	unsigned sendRegistrationRequest(
		const URI& registrar,
		const URI& fromAoR,
		const URI& toAoR,
		RFC3261::ContactHeader &contact,
		Header *additional,
		DialogLayerImpl &h, SIPTxPoint &tx )
			throw (ProtocolException, InsufficientMemoryException,
					IOException, NeedMoreBufferException, ParseException);

	// override
	void onLocalAddressChange( const SIPTxPointImpl &t, const char* oldIP, const char* newIP );

	bool isBackupRoute( SocketAddress &addr ) const;

private:
	friend class DialogLayerImpl;

	RegistrationImpl();
	~RegistrationImpl();

	unsigned sendRefresh( Header* additional, unsigned flags )
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException);

	void startKeepAliveTimer( bool cancel );

	void terminate();
	void onPublicAddressDiscovered( const char* ip, unsigned port );
	static bool determineOutboundSupport( SIPResponse &ok );

	static void CALLBACK onTimer( void *_this );
	static void CALLBACK onKeepAliveTimer( void *_this );

	void sendKeepAlive();

	Timer timer;		// todo: when sessiontimers are used, reuse that

	Timer keepaliveTimer;		//< Used for UDP outbound
	SIPTxPoint *keepaliveTX;	//< SIPTxPoint used to send STUN/OPTIONS to outbound proxy
	bool supportsSTUN;

	util::SyncEvent m_deregEvent;	// Event used to synchronize on deregister

	ClientTransaction* pending;		// keep a reference, for aborting
	unsigned clientExpires;			// app-suggested Expires

	// Remember registrar URI for Route headers in refresh / terminate
	char regUriBuf[80];
	URI registrar;

	char serviceRoute[100];
	int routeLength;				// #bytes of Service-Route entries

	SocketAddress outboundProxy;		//< Address of the outbound proxy, for HA / failover
	Transport::TRANSPORT obTransport;	//< Transport used for registration
};

}}

#endif

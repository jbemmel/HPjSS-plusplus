// a single header file to be included by applications
#include "SIPStack.h"
#include "RegistrarState.h"
#include "Registration.h"

// TODO: move this file into include?
#include "../src/util/Logger.h"

using namespace SIP;

class Registrar : public SIPDialogUser, public NotifierHandler
{
	RegistrarState state;
	const char* domain;

	SIPDialogLayer &dialogLayer;	// for 'reg' subscriptions


	string onChallengeResponse( const struct Challenge& challenge, const ChallengeResponse &res )
	{
		return "secret";
	}

public:
	inline Registrar( const char* _domain, unsigned maxRegs ) 
		: state(maxRegs), domain(_domain)
		, dialogLayer( SIPDialogLayer::createInstance( *this, maxRegs / 16 ) ) {}

	bool processRegister( SIPRequest& rq, SIPTxPoint &p );
	bool processSubscribe( SIPRequest& rq, SIPTxPoint &p );

	inline ::Registration* lookup( const URI& reqURI, TRUUFactory::TRUUData &data ) const {

		// check for temporary TRUU
		const util::string gr = reqURI.getParameter("gr");
		if ( gr.isValid() && gr.getLength() == 0 ) {
			return state.findRegistrationByTRUU( reqURI.getUser(), data );
		} else {
			char workbuf[128];		
			return state.findRegistration( reqURI.canonicalForm( workbuf, sizeof(workbuf) ) );
		}
	}

	inline void release( ::Registration &r ) {
		r.clear();
		state.release( r );
	}

private:
	// SIPDialogUser
	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx );
	virtual void processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, Dialog &d );
	virtual void processACK( SIPRequest& ack, SIPTxPoint& rx, Dialog &d ) {};
	virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, Dialog *d );
	virtual bool onChallenge( const struct Challenge& challenge, 
		ChallengeResponse &res ) { return false; }
	virtual void processError( E_ERROR e, void *data ) {};

	// NotifierHandler
	virtual void onRefresh( Notification& s, SIPRequest &subscribe, SIPTxPoint &p );
	virtual void onUnsubscribe( Notification& s, SIPRequest &subscribe, SIPTxPoint &p );
	virtual void onEnded( Notification& s, E_END_REASON );
	virtual void onLocalIPChanged( Notification& s );
};

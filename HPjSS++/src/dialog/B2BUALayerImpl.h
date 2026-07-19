#ifndef B2BUALAYER_IMPL_H
#define B2BUALAYER_IMPL_H

#include "B2BUALayer.h"

namespace SIP { 
namespace impl {

using util::string;

/**
 * Implementation of the B2BUALayer
 */
class B2BUALayerImpl : public B2BUALayer
{

public:
	B2BUALayerImpl( B2BUAUser &a, unsigned maxDialogs, bool logicSeparate );
	~B2BUALayerImpl();

	virtual SIPDialogLayer& getASide() const { return m_hASide; }
	virtual SIPDialogLayer& getBSide() const { return m_hBSide; }

	virtual B2BDialog& startNewB2BDialog( const URI &nextHop, 
		ServerTransaction &ist,	SIPTxPoint &tx, Header *extra, 
		Transport::TRANSPORT t = Transport::UDP ) 
		throw (InvalidArgumentException,InsufficientMemoryException);

	virtual void sendInDialogRequest( ServerTransaction& st, SIPTxPoint& tx, 
		B2BDialog &b2b, Dialog &target, Header *extra = 0 ) 
		throw (IOException);

	virtual void shutdown( SIPStack &stack );
	virtual unsigned printResources( FILE *f, bool showDialogs ) const;

protected:
	// SIPDialogUser API functions
	virtual void processRequest( SIPRequest& req, SIPTxPoint& rx );
	virtual void processInDialogRequest( SIPRequest& req, SIPTxPoint& rx, Dialog &d );
	virtual void processACK( SIPRequest& ack, SIPTxPoint& rx, Dialog &d );
	virtual void processResponse( SIPResponse& res, SIPTxPoint& rx, 
		ClientTransaction* ct, Dialog *d );
	virtual bool onChallenge( const struct Challenge& challenge, 
		ChallengeResponse &res );
	virtual void processError( E_ERROR e, void *data );
	
	virtual bool onDialogEnded( Dialog &ended );
	virtual void onRegistrationStatusChange( 
		Registration& reg, bool registered ) {}

private:
    // instance variables
	B2BUAUser &m_hApp;
	SIPDialogLayer &m_hASide;
	SIPDialogLayer &m_hBSide;
};

}}

#endif

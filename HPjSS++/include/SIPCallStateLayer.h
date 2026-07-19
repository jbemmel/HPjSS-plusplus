#ifndef SIPCALLSTATELAYER_H
#define SIPCALLSTATELAYER_H

#include "SIPTransactionUser.h"
#include "mystring.h"
#include "exceptions.h"

namespace SIP {

class SIPCallStateUser;
class CallState;

/**
 * (optional) Call State layer
 *
 * This layer is a SIPTransactionUser which a proxy application can 
 * instantiate to maintain call state. 
 *
 * As opposed to a B2BUA, this layer allows an application to behave as a proxy while
 * still maintaining call state. This avoids interfering with end-2-end SIP features
 * (e.g. signatures).
 *
 * Possible use cases:
 * - pre-paid gateway, ending the call when credit ends
 * - Dialog event package, monitoring call state for all users
 *
 * @ingroup Proxy
 */
class SIPDLL_API SIPCallStateLayer : public SIPTransactionUser 
{
public:
	/**
	 * Factory function
	 */
	static SIPCallStateLayer& createInstance( SIPCallStateUser &user,
		unsigned maxParallelCalls );

	
	/**
	 * Returns a newly initialized CallState object for the given ClientTransaction
	 * @param st - ServerTransaction for a dialog-creating request;
	 *
	 * @throw InvalidArgumentException - eg if not a dialog-creating request
	 * @throw InsufficientMemoryException - when state resources are exhausted
	 * @return newly initialized CallState
	 *
	 * @ingroup Proxy
	 */
	virtual CallState& getNewCallState( ServerTransaction &st )
		throw (InvalidArgumentException,InsufficientMemoryException) = 0;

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

#ifndef CALLSTATE_H
#define CALLSTATE_H

namespace SIP {

/**
 * 
 *
 * @ingroup Proxy
 */
class SIPDLL_API CallState
{
public:

	/**
	 * To be used for proxying the initial request, this inserts a double Record-Route
	 * header in the request for tracking call state
	 *
	 * @param ct - ClientTransaction created for the initial request
	 */
	virtual unsigned proxyInitialRequest( ClientTransaction &ct )
		throw (IOException,NeedMoreBufferException) = 0;

	/**
	 * Ends this call by sending an appropriate request to both parties
	 **/
	virtual void terminate() = 0;
};
	
}	// namespace

#endif

/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file ProxyUtil.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef PROXYUTIL_H
#define PROXYUTIL_H

#include "mystring.h"
#include "exceptions.h"
#include "SIPRequest.h"
#include "SIPResponse.h"
#include "SIPTxPoint.h"

/**
 * Functionality relevant for proxy applications
 * @defgroup Proxy Proxy Applications
 */

namespace SIP { namespace Util {

/**
 * Contains convenience classes for commonly used proxy constructs / functionality
 * @ingroup Proxy
 */
namespace Proxy {

using util::string;

/**
 * Convenience class to challenge a request. It inspects the request
 * for any credentials provided, and sends a challenge response
 * if none / no valid ones are found (except for ACK or CANCEL)
 *
 * This should be done *before* requesting a new ServerTransaction.
 * The subsequent ACK for INVITEs that are challenged get filtered; these can be
 * recognised by the 'auth' to-tag set by this code
 *
 * Proxies that might get chained with other proxies should be prepared to add
 * their challenge to a 407 response from a proxy further downstream
 *
 * @ingroup Proxy
 */
class CHALLENGE {
	Challenge ch;

public:
	/**
	 * Constructs a CHALLENGE helper
	 * @param realm - 'realm' to use when challenging
	 * @param opaque - [optional] 'opaque' parameter to use, default none
	 */
	inline CHALLENGE( const string& realm, const string& opaque = string::INVALID  )
		: ch( realm, string::INVALID, opaque )	// nonce set later
	{
	}

	/**
	 * Method to be called for authorizing the request
	 *
	 * @param req  - request to challenge
	 * @param tx - SIP Tx point to use as target
	 * @param h - callback to obtain credentials
	 * @param removePAH - whether PAH header should be removed, default true
	 *
	 * @return true when OK, false when challenge response was sent
	 *
	 * @note ACK and CANCEL are checked for credentials,
	 *       but not challenged
	 *
	 * alternative design: throw exception when challenging
	 */
	bool isAuthorized( SIPRequest &req, SIPTxPoint &tx, AuthHandler &h,
		bool removePAH = true );
};

/**
 * Convenience class to record-route a dialog-creating request.
 *
 * Record-Routing causes subsequent requests within the dialog to route via this
 * element. See <a href="http://www.rfcsearch.org/rfcview/RFC/3261.html#16.6">
 * RFC3261 Request Forwarding</a> point 4. The Record-Route header is
 * prepended (before any other Record-Route headers)
 *
 * Note: non-dialog creating requests such as BYE are not Record-Routed
 * (no point)
 * Note 2: mid-dialog requests (defined as those having a to-tag) are also not R-R'd
 *
 * @ingroup Proxy
 */
class RECORD_ROUTE {

public:
	/**
	 * Constructor (to be used on-stack)
	 *
	 * @param req - request to record-route
	 * @param tx  - SIP Tx point to use as target (where subsequent requests are received)
	 * @param trans - transport to use in R-R (default UDP)
	 * @param allowDuplicate - if true, allow multiple RR for same URI
	 *
	 * @note Always adds a 'transport' parameter, even for UDP, better to be explicit in R-R
	 * @note adds an 'id' header param with the logical id of the tx point
	 */
	inline RECORD_ROUTE( SIPRequest &req, SIPTxPoint &tx,
		Transport::TRANSPORT trans = Transport::UDP,
		bool allowDuplicate = false )
		: transport("transport",Transport::toString(trans) ), lr("lr")
		, id("id",tx.getLogicalID() ), rr( tx.getURI(trans==Transport::TLS_TCP) )
	{
		if ((req.getType() & SIPMessage::DIALOG_CREATING)
			&& !req.getToHeader().hasTag() ) {

			if (!allowDuplicate) {
				RFC3261::RecordRouteHeader *rr2 = (RFC3261::RecordRouteHeader*)
					req.getFirstHeader( H_RECORD_ROUTE );
				// only checking top here, could check all
				if (rr2 && rr2->getParameter("id").equals(tx.getLogicalID())) {
					// TraceEx( "Not record-routing twice" );
					return;
				}
			}

			// if (trans != Transport::UDP)
			URI &u = rr.getURI();
			u.setTransportParam( transport );
			u.addParameter( lr, false );
			rr.addParameter( id );
			req.prependHeader( rr );	// must prepend, not append
		}
	}

	/**
	 * Sets a flow token in the user part of the URI in this Record-Route header
	 * @param flow - flowtoken to set
	 */
	inline void setFlowToken( const util::string &flow ) {
		rr.getURI().setUser( flow );
	}

	inline void updateTransport( Transport::TRANSPORT trans ) {
		this->transport.setValue( Transport::toString(trans) );	// already added
	}

	inline void setPort( unsigned short port ) {
		rr.getURI().setPort( port );
	}

	inline void addURIParam( Param &p ) {
		rr.getURI().addParameter(p);
	}

	inline void addHeaderParam( Param &p ) {
		rr.addParameter(p);
	}

	inline Param removeHeaderParam( const util::string &n ) {
		return rr.removeParameter(n);
	}

	/**
	 * Removes the Record-Route header from the request
	 */
	inline void removeRR() {
		rr.removeFromMessage();
	}

private:
	// Disallow dynamic allocation
	inline void operator delete(void*) throw()  { }
	inline void* operator new( size_t ) throw() { return 0; }

	Param transport;
	Param lr;
	Param id;
	RFC3261::RecordRouteHeader rr;
};

/**
 * Convenience class to decrement Max-Forwards in a request
 *
 * See <a href="http://www.rfcsearch.org/rfcview/RFC/3261.html#16.6">
 * RFC3261 Max-Forwards</a> point 3
 *
 * @ingroup Proxy
 */
class CHECK_MAX_FORWARDS {

public:
	/**
	 * Checks the Max-Forwards header, optionally capping it.
	 * Sends a 483 response when Max-Forwards was 0
	 * @param rq - received SIPRequest
	 * @param p - SIPTxPoint on which to send an error response if needed
	 * @param cap - [optional] cap on max forwards, default 70
	 */
	inline CHECK_MAX_FORWARDS( SIPRequest &rq, SIPTxPoint &p, unsigned cap = 70 )
		throw (ProtocolException,ParseException)
		: maxForward( cap )
	{
		RFC3261::MaxForwardsHeader *maxfwd = rq.getMaxForwardsHeader();
		if (maxfwd) {
			if ( !maxfwd->decrement() ) {

				// if it was an OPTIONS, this could mean we should respond!
				// TODO!
				assert( rq.getType() != SIPMessage::OPTIONS );

				// send max hops error, except for ACK
				if ( rq.getType() != SIPMessage::ACK ) {
					this->sendTooManyHops( rq, p );
				}
				throw ProtocolException( INVALID, "Too many hops" );
			} else if ( maxfwd->getValue() > cap ) {
				maxfwd->setValue( cap );
			}
		} else {
			// none present, add one with default (cap=70) value
			rq.prependHeader( maxForward );
		}
	}

private:
	void sendTooManyHops( SIPRequest &rq, SIPTxPoint &p ) throw (ParseException);

	RFC3261::MaxForwardsHeader maxForward;	// added header in case none found
};

/**
 * Convenience class to perform a loop check
 * @see RFC3261 section 16.3 point 4 (and 16.4 point 8)
 *
 * This should be done *before* creating a ServerTransaction, but
 * *after* stripping the topmost Route header (if it matches this element)
 * @ingroup Proxy
 */
class LOOP_CHECK
{
	Param lc;		///< Via parameter "lc", added upon second passage
	char buf[12];	///< ASCII value of the loopcheck calculated, in hex

public:
	/**
	 * Constructor
	 */
	inline LOOP_CHECK() : lc("lc",string(buf,8)) { buf[0]=0; }

	/**
	 * Determines whether this request is looping (ie passing
	 * through this element for the 3rd time without having been
	 * changed)
	 *
	 * @param r - request to be checked
	 * @param p - SIPTxPoint on which the request *will be forwarded*
	 *			  (may ~not~ be the one on which it was received!)
	 *
	 * @throw ParseException - when Via parsing fails
	 * @throw BadRequest     - when a loop is detected (stack sends error)
	 */
	void detectLoop( SIPRequest &r, SIPTxPoint &p )
		throw (ParseException, BadRequest);

	/**
	 * To be called by proxy application to pass an additional
	 * parameter to the via header being generated. May return 0
	 * when not needed
	 */
	inline Param* getViaParam() {
		return buf[0] ? &lc : 0;
	}
};

/**
 * Convenience class to check if a request requires any extensions the
 * proxy does not support
 *
 * Instantiate this class once, then reuse for each request
 * @ingroup Proxy
 */
class PROXY_REQUIRE_CHECK
{
	// disallow dynamic allocation
	void* operator new( size_t );
	void operator delete( void* );

	// Could sort these, or put in hashmap
	const string* supportedFeatures;

public:
	/**
	 * Constructs a new PROXY_REQUIRE_CHECK
	 * @param features - 0-terminated list of supported features
	 */
	inline PROXY_REQUIRE_CHECK( const string features[] )
		: supportedFeatures(features) {}

	/**
	 * Checks the given request against the list of supported features
	 * @param req - SIPRequest to check
	 * @param p - SIPTxPoint on which to send an error response if needed
	 *
	 * @throw UnsupportedExtensionException - when the request requires extensions
	 *                                        not supported (not in list)
	 */
	void checkRequire( SIPRequest &req, SIPTxPoint &p )
		throw ( UnsupportedExtensionException, ParseException );
};

/**
 * Determines which transport will be used to send out a given request
 * @ingroup Proxy
 */
inline Transport::TRANSPORT determineTransport( const SIPRequest &req ) {
	RFC3261::RouteHeader* rh = req.getFirstRouteHeader();
	const URI& u = rh ? rh->getURI() : req.getRequestURI();
	Transport::TRANSPORT t = u.getTransport();
	return t!=Transport::UNKNOWN ? t : Transport::UDP;
}


}}}	// namespace

#endif

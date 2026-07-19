#ifndef RFC3265_HEADERS_H
#define RFC3265_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3265 - 
 * Session Initiation Protocol (SIP)-Specific Event Notification
 *
 * @see http://www.faqs.org/rfcs/rfc3265.html
 */
namespace RFC3265 {

using util::string;

/**
 * The "Allow-Events" header defines which event packages the sender supports.
 */
class SIPDLL_API AllowEventsHeader : public TokenListHeader
{
public:
	/**
	 * Constructs a new Allow-Events header with the given list of events.
	 */
	inline AllowEventsHeader( const string& eventlist )
		: TokenListHeader( H_ALLOW_EVENTS, eventlist ) {}

	/**
	 * Checks whether this header contains a given event package.
	 */
	inline bool hasEvent( const string& event ) const {
		return hasToken(event);
	}

private:
	friend class impl::SIPParser;
	inline AllowEventsHeader( RxContext& m, const char* hname )
		: TokenListHeader( H_ALLOW_EVENTS, m, hname ) {}
};

/**
 * The "Event" header is used in SUBSCRIBE or NOTIFY requests, to indicate the event package.
 */
class SIPDLL_API EventHeader : public TokenHeaderWithParams
{
public:
	/**
	 * Constructor for an Event header based on an event package name and parameters
	 * @param eventname - Name of the event package, e.g. "presence"
	 * @param params    - [optional] additional parameters such as 'id'
	 */
	inline EventHeader( const string &eventname, Param *params ) 
		: TokenHeaderWithParams( H_EVENT, eventname, params )
	{}

	/**
	 * Constructor for an Event header based on a serialized string
	 * @param serialized - serialized Event header (starting with '\\r\\n')
	 */
	explicit inline EventHeader( const string &serialized ) throw()
		: TokenHeaderWithParams( H_EVENT, serialized )
	{}

	/**
	 * @return event package name
	 */
	inline const string& getEvent() const {
		return this->getValue();
	}	

	/**
	 * @return value of the 'id' parameter
	 */
	inline const string getID() const {
		return this->getParameter("id");
	}

private:
	friend class impl::SIPParser;
	inline EventHeader( RxContext& m, const char* hname )
		: TokenHeaderWithParams( H_EVENT, m, hname ) {}
};

/**
 * The "Subscription-State" header is used in NOTIFY to convey the 
 * state of the subscription.
 *
 * @note Applications have no need to deal with this header directly
 */
class SIPDLL_API SubscriptionStateHeader : public TokenHeaderWithParams
{
public:
	/**
	 * Constructs a Subscription-State header
	 *
	 * @note used internally by the stack in the implementation of Notification
	 */
	inline SubscriptionStateHeader( const string &state, Param &params ) 
		: TokenHeaderWithParams( H_SUBSCRIPTION_STATE, state, &params )
	{}

	inline const string& getState() const {
		return this->getValue();
	}

	inline const string getReason() const {
		return this->getParameter("reason");
	}

	/**
	 * @return value of the 'expires' parameter, -1 if not present
	 */
	inline int getExpires() const {
		return this->getIntParameter("expires");
	}

	/**
	 * @return value of the 'retry-after' parameter, -1 if not present
	 */
	inline int getRetryAfter() const {
		return this->getIntParameter("retry-after");
	}

private:
	friend class impl::SIPParser;
	inline SubscriptionStateHeader( RxContext& m, const char* hname )
		: TokenHeaderWithParams( H_SUBSCRIPTION_STATE, m, hname )
	{}

};

}}	// namespace

#endif

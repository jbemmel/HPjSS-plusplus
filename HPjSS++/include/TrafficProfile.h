#ifndef TRAFFIC_PROFILE_H
#define TRAFFIC_PROFILE_H

namespace SIP {

/**
 * Provides some parameters which are used to estimate the amount of resources 
 * (transactions, buffers, timers, etc) that are needed
 *
 * Also includes transaction timers (@todo may vary per TxPoint)
 */
struct TrafficProfile
{
	/**
	 * Role of this element
	 */
	enum E_ROLE {
		E_UAC, E_UAS, E_UACUAS, E_B2BUA, E_STATEFUL_PROXY, E_STATELESS_PROXY
	} role;

	/**
	 * Represents the delay between receiving an INVITE and sending(UAS)/receiving(proxy) 
	 * its final response. E.g. for VoIP calls, this is the time it takes the callee to 
	 * pickup the phone (in seconds, rounded up).
	 */
	unsigned avgTimeToAnswer;	

	/**
	 * Expected maximum number of call initiations per 1-second interval
	 * Both INVITE-initiated and other dialog creation requests
	 */
	unsigned callsPerSecond;

	/**
	 * Represents the average duration of a call (dialog), in seconds
	 * Use 0(default) for proxies
	 */
	unsigned avgDialogLifetime;

	/**
	 * Average number of non-INVITE requests per call. Usually at least 
	 * 1(default) (for BYE)
	 */
	unsigned avgNonInviteRequestsPerCall;

	/**
	 * Transaction timers (ms), see RFC3261:
	 * T1 - RTT Estimate [default: 500ms]
	 * T2 - Amount of time a non-INVITE ST will take to respond to a request [default: 4s = 4000ms]
	 * T4 - Maximum duration a message will remain in the network [default: 5s = 5000ms]
	 */
	unsigned T1, T2, T4;

	/**
	 * Number of receiver threads to use. Measurements have shown that less is better here, even
	 * 1 thread can read a lot on modern hardware
	 *
	 * Only in case the application benefits from multiple threads more than the overhead this adds,
	 * set this higher
	 */
	unsigned threads;

	/**
	 * Initializes this profile with default values
	 */
	inline TrafficProfile( 
		E_ROLE _role, 
		unsigned _avgTimeToAnswer, 
		unsigned _callsPerSecond,
		unsigned _avgDialogLifetime = 0,
		unsigned _avgNonInviteRequestsPerCall = 1 )
		: role( _role )
		, avgTimeToAnswer( _avgTimeToAnswer )
		, callsPerSecond( _callsPerSecond )
		, avgDialogLifetime( _avgDialogLifetime )
		, avgNonInviteRequestsPerCall( _avgNonInviteRequestsPerCall )
	{
		T1 = 500;
		T2 = 4000;
		T4 = 5000;

		threads = 1;	// default
	}

	inline bool isStateful() const { return role!=E_STATELESS_PROXY; }
};

}	// namespace

#endif

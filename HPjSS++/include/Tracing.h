/*
 * Tracing interface, mainly for debugging
 */
#ifndef SIPTRACING_H
#define SIPTRACING_H

#include "mystring.h"

namespace SIP {

/**
 * Interface to be implemented by the application for tracing SIP messages
 * (both sent and received)
 */
class SIPMessageTracing {

public:
	/**
	 * Called when an incoming SIP message is received
	 */
	virtual void onReceivedMessage( const util::string &msg,
		const util::string &receivedFrom ) = 0;

	/**
	 * Called when an outgoing SIP message is about to be sent
	 * (also for retransmissions)
	 */
	virtual void onSendingMessage( const util::string &msg, 
		const util::string &sendTo, bool isRetransmission ) = 0;
};

}	// namespace

#endif

#ifndef DIALOGHEADERS_H
#define DIALOGHEADERS_H

#include "Header.h"
#include "RFC3261_Headers.h"

namespace SIP { 

class SIPResponse;

namespace impl {

/**
 * Represents a block of headers that remain the same during 
 * the dialog (in order):
 *
 * [ any Route headers ]
 * Max-Forwards
 * Call-ID
 * From
 * To
 *
 * To-tag is filled in later 
 *
 * More candidates?
 */
class HeaderBlock
{
	// All must fit within this memory.
	// There can be several, long Record-Route URIs...
	char buf[400];	

	string callId;
	string bytes;			// total value
	string toTag;			// to-tag, for matching forked NOTIFYs
	string strictRouterURI;	// optional URI of first strict router

	bool hasRouteHeaders;

	int addAddressHeader( NameAddressHeader &to, char* p );
	int saveStrictRouterURI( URI &u );

public:
	inline HeaderBlock() : hasRouteHeaders(false) {}

	inline TOKEN getType() const { return hasRouteHeaders 
		? H_ROUTE : H_MAX_FORWARDS; }

	inline void initCallId( const string& id ) {
		// Used by UAC, to match incoming responses. Gets overwritten in initUAC	
		this->callId.set1( buf, id.getAsCStr( buf, sizeof(buf) ));
	}

	// The to-tag and any Route headers are discovered upon first dialog-creating response
	void initUAC( const SIPResponse &confirm );
	int initUACRegistered( const SIPResponse &regOk, const URI &registrar );

	void initUAS( const SIPRequest& dialogCreating, Param& mytag )
		throw (ParseException,NeedMoreBufferException);

	const string& getCallID() const { return callId; }
	const string& getBytes() const { return bytes; }
	const string& getRemoteTag() const { return toTag; }

	inline bool firstIsStrictRouter() const { 
		return strictRouterURI.isValid(); 
	}

	inline URI getStrictRouterURI() const {
		return URI( strictRouterURI );
	}

	inline void clear() {
		strictRouterURI.invalidate();	// could also to this in initUAS/initUAC
		bytes.invalidate();
		
		// callId.invalidate();		// leave this for the moment, else assert fails
	}
};

/**
 * For on-stack allocation of a reference to the headerblock
 *
 * Use URIHeaderBase in case there are Route headers
 */
class DialogHeaders : public URIHeaderBase
{
public:
	// header type is type of first header, H_MAX_FORWARDS
	// or H_ROUTE_HEADER, needed for routing decision!
	inline DialogHeaders( HeaderBlock &h ) 
		: URIHeaderBase( h.getType(), h.getBytes() ) 
	{}

};


}}

#endif

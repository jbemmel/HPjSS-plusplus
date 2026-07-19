/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file SIPRequest.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Alcatel-Lucent
 */

#ifndef SIPREQUEST_H
#define SIPREQUEST_H

#include "SIPMessage.h"
#include "RequestLine.h"
#include "RFC3261_Headers.h"

namespace SIP {

class SIPResponse;

namespace impl {
	class SIPParser;
}

// Forward declarations for often used request headers
namespace RFC3261 {
	class MaxForwardsHeader;
	class RouteHeader;
}

namespace RFC3515 {
	class ReferToHeader;
}

namespace RFC3892 {
	class ReferredByHeader;
}

/**
 * Represents a SIP request message.
 *
 * General format: {method} {URI} SIP/2.0, eg INVITE sip:user\@domain SIP/2.0
 *
 * @ingroup Syntax
 */
class SIPDLL_API SIPRequest : public SIPMessage
{
public:
	/** 
	 * Constructs a new SIP request. 
	 * @param t - request method, eg M_INVITE
	 * @param u - request URI (see note)
	 * @param midDialog - [optional] flag for mid-dialog requests
	 * @note Can be allocated on the stack
	 * @note disallowed URI components are automatically stripped
	 */
	inline SIPRequest( TOKEN t, const URI& u, unsigned midDialog = 0 )
		: SIPMessage(requestLine), requestLine(t,u)
		, maxfwd(0), firstRoute(0)
		, eRequestType( (TYPE) (convert(t) | midDialog) )
		, hashValue(0) 
	{
	}

	/**
	 * Copy constructor, to be used by proxy applications
	 */
	SIPRequest( const SIPRequest& received );

	/**
	 * Converts a string representing a SIP method to a TOKEN, 
	 * eg "INVITE" to M_INVITE
	 * @param method - string to convert, case sensitive
	 */
	static TOKEN methodStringToToken( const util::string &method ) 
		throw (ParseException);

	/**
	 * Returns the method of this request
	 * @return string representing the method
	 */
	inline const string& getMethod() const { 
		return requestLine.getMethod(); 
	}
	
	/**
	 * Returns the request URI of this request
	 * @return URI
	 */
	inline URI& getRequestURI() { return requestLine.getURI(); }
	
	/**
	 * Returns the request URI of this request
	 * @return URI
	 */
	inline const URI& getRequestURI() const { return requestLine.getURI(); }

	/**
	 * Returns the type code of this request (one bit set).
	 * Can be used for bitmask tests
	 * @return type of this message, @see TYPE
	 */
	inline TYPE getType() const { 
		return (TYPE) (eRequestType & ALL); 
	}

	inline bool isMidDialog() const {
		return (eRequestType & MID_DIALOG) != 0;
	}

	/**
	 * Sets the request URI
	 * @param u - new request URI
	 *
	 * @note disallowed URI elements are stripped
	 */
	inline void setRequestURI( const URI &u ) { 
		requestLine.setURI(u);
	}

	/**
	 * Returns the SIP version in this request, typically "SIP/2.0"
	 */
	inline const string& getSIPVersion() const { 
		return requestLine.getSIPVersion(); 
	}

	/**
	 * Returns the Max-Forwards header in this request (which each SIP request SHOULD have)
	 * @return Max-Forwards header, NULL if not present
	 */
	RFC3261::MaxForwardsHeader* getMaxForwardsHeader() const
		throw (ParseException);
	
	/**
	 * Returns the first Route header in this request, 0 if not present
	 * @return topmost Route header
	 */
	RFC3261::RouteHeader* getFirstRouteHeader() const
		throw (ParseException);

	/**
	 * Returns the 'branch' parameter of the topmost Via header
	 * @return value of the 'branch' parameter
	 * @throws BadRequest - when the request contains no Via header
	 * @throws ParseException - when there is something wrong with the Via
	 */
	inline const util::string& getFirstViaBranch() const throw (BadRequest,ParseException) {
	   if (!firstViaBranch.isValid()) {
	      firstViaBranch = getFirstViaHeader().getBranch();
	   }
	   return firstViaBranch;
	}

	/**
	 * Returns a hash code for this request, to be used for ServerTransaction matching
	 * @return hashcode, MSB set when request is RFC3261 compliant
	 */
	inline unsigned hash() const throw (BadRequest,ParseException) {
	   if (hashValue==0) {
	      hashValue = this->calculateHash();
	   }
	   return hashValue;
	}

	/**
	 * Returns whether this request was sent/forwarded by a RFC3261-compliant agent
	 * @return true iff the top via branch starts with the magic cookie
	 */
	inline bool isRFC3261Compliant() const {
		return (hash() & 0x80000000) != 0;
	}

	// Bunch of convenience methods

	inline RFC3515::ReferToHeader* getReferTo() const 
		throw (ParseException) {
		return (RFC3515::ReferToHeader*)
			this->getFirstHeader( H_REFER_TO );
	}
	
	inline RFC3892::ReferredByHeader* getReferredBy() const 
		throw (ParseException) {
		return (RFC3892::ReferredByHeader*)
			this->getFirstHeader( H_REFERRED_BY );
	}

protected:
	/// Constructor for incoming requests, called by parser
	SIPRequest( TOKEN t, RxContext& ctxt, const char* eol ) throw (ParseException,BadRequest);

	friend class impl::SIPParser;
	friend class impl::ServerTransactionBase;

	unsigned calculateHash() const throw (BadRequest,ParseException);

	/// Moves all Route headers (and more) from this request to the target 
	// (no copy)
	void stealHeaders( SIPRequest &target );
	friend class G_SIPRequest;

	RequestLine requestLine;

	friend class RFC3261::MaxForwardsHeader;
	friend class RFC3261::RouteHeader;

	// settable by SIPMessage too
	friend class SIPMessage;

	mutable RFC3261::MaxForwardsHeader* maxfwd;
	mutable RFC3261::RouteHeader* firstRoute;

	// Cache the first via branch (could also cache the hash)
	mutable string firstViaBranch;

	// Cache the SIPMessage::TYPE code, convert in constructor
	const TYPE eRequestType;

	// Cache the hash used for ServerTransactions
	mutable unsigned hashValue;
};

/**
 * Base class for locally generated request, contains memory (typically on stack)
 * for mandatory request headers
 *
 * Applications do not use this class directly, but rather one of its subclasses
 * (specific for the request being created)
 */
class SIPDLL_API G_SIPRequest : public SIPRequest
{
	// Via is added by listeningpoint
	Param m_fromTag;	// when using dialog, this gets overwritten

protected:
	RFC3261::MaxForwardsHeader m_maxFwd;
	RFC3261::FromHeader m_from;
	RFC3261::ToHeader m_to;
	RFC3261::CSeqHeader m_cseq;
	RFC3261::CallIDHeader m_callId;
	
	// only used when setBody is called
	RFC3261::ContentLengthHeader m_contentLength;
	RFC3261::ContentTypeHeader m_contentType;

	char tagbuf[12];	// enough space for '\0' too..

public:
	/**
	 * Constructs a new SIP request
	 *
	 * @param method  - method to use, see TOKEN constants
	 * @param req_uri - request URI to use
	 * @param from    - From header to use
	 * @param to      - To header to use
	 * @param call_id - Call-ID to use, see SIPDialogLayer#generateCallID
	 * @param cseq    - CSeq number to use, default 1
	 * @param setRandomFromTag - [optional] flag to generate a random tag, default true
	 *                           If set to false, any existing tag is re-used
	 *
	 * @note RFC3261 says "The initial Request-URI of the message SHOULD be set to the 
	 * value of the URI in the To field" (except for REGISTER and/or privacy reasons
	 *
	 */
	G_SIPRequest( TOKEN method, const URI& req_uri,
		const RFC3261::FromHeader &from,
		const RFC3261::ToHeader &to,
		const util::string& call_id, unsigned cseq=1, bool setRandomFromTag=1 ) 
		throw (ProtocolException);

	/**
	 * Used to construct requests for unsupported methods
	 * @param m - (unsupported) method string to set
	 *
	 * @note updates both request line and CSeq
	 */
	inline void setMethod( const util::string& m ) {
		requestLine.setMethod(m);
		m_cseq.setMethod(m);
	}

	/**
	 * Sets the body for this request, and adds a Content-Type 
	 * and Content-Length header
	 * @param contentType - content type to use, e.g. "application/sdp"
	 * @param body - body content to use
	 */
	void setBody( const util::string& contentType, const util::string& body );

protected:	// Don't allow use by application
	/// Constructs a request based on the original request, used for ACK and CANCEL
	G_SIPRequest( TOKEN method, SIPRequest &original );
};

}	// namespace

#endif

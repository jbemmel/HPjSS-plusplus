/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file SIPMessage.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Alcatel-Lucent
 */
#ifndef SIPMESSAGE_H
#define SIPMESSAGE_H

/**
 * @defgroup Syntax Message Syntax
 *
 * Includes all functionality to parse & generate SIP messages and headers
 */

#include "URI.h"
#include "Header.h"
#include "token.h"

namespace SIP {

namespace impl {
	class TxContext;
	class RxContext;
	class ServerTransactionBase;
	class UDPTransport;
	class TCPConnection;
	class TCPTransport;
	class DialogImpl;
	class SIPTxPointImpl;
}


// Forward declarations for often used headers
namespace RFC3261 {
	class FromHeader;
	class ToHeader;
	class ViaHeader;
	class CSeqHeader;
	class CallIDHeader;
	class ContentLengthHeader;
	class ContentTypeHeader;
}

typedef unsigned char byte;

/**
 * Abstract base class for SIPRequest and SIPResponse
 * 
 * @ingroup Syntax
 */
class SIPDLL_API SIPMessage
{
protected:
#if defined(USE_SSE2) || defined(USE_SSE4)
	// Already fully parsed at reception
	inline void fullParse() const throw (ParseException) {}
#else
	inline void fullParse() const throw (ParseException) {
		getFirstHeader( END_OF_HEADERS );
	}

	inline Header* parseNext( TOKEN htype ) const throw (ParseException);
	inline Header* parseNext( const util::string& hname ) const throw (ParseException);
#endif

public:		
	/**
	 * Default protocol version string: SIP/2.0
	 */
	static const util::string SIP2_0;	

	/** 
	 * Single-bit message type codes, to be used in matching using bitmasks
	 */
	enum TYPE {
		NONE		= 0x000,	///< Should not appear (init only)
		RESPONSE	= 0x001,	///< Message is a SIPResponse
		ACK			= 0x002,
		BYE			= 0x004,
		CANCEL		= 0x008,
		INFO		= 0x010,	///< @see http://www.faqs.org/rfcs/rfc2976.html
		INVITE		= 0x020,
		MESSAGE		= 0x040,	///< @see http://www.faqs.org/rfcs/rfc3428.html
		NOTIFY		= 0x080,	///< @see http://www.faqs.org/rfcs/rfc3265.html
		OPTIONS		= 0x100,
		PRACK		= 0x200,	///< @see http://www.faqs.org/rfcs/rfc3262.html
		PUBLISH		= 0x400,	///< @see http://www.faqs.org/rfcs/rfc3903.html
		REFER		= 0x800,	///< @see http://www.faqs.org/rfcs/rfc3515.html
		REGISTER	= 0x1000,
		SUBSCRIBE	= 0x2000,	///< @see http://www.faqs.org/rfcs/rfc3265.html
		UPDATE		= 0x4000,	///< @see http://www.faqs.org/rfcs/rfc3311.html
		
		/// An unknown method, perhaps from a new draft
		UNKNOWN_METHOD	= 0x8000,	

		/// Target refresh methods, includes UNKNOWN_METHOD
		TARGET_REFRESH = INVITE | REFER | UPDATE | SUBSCRIBE | NOTIFY 
						 | UNKNOWN_METHOD,

		/// Dialog creating methods, includes UNKNOWN_METHOD
		DIALOG_CREATING = INVITE | REFER | SUBSCRIBE | NOTIFY 
						 | UNKNOWN_METHOD,

		/// Requests that are only allowed in-dialog. ACK is not included here
		IN_DIALOG = BYE | CANCEL | PRACK | NOTIFY | UPDATE,

		/// Mask matching all defined types
		ALL			= 0x0000FFFF,

		// Special flag to mark generated mid-dialog requests
		MID_DIALOG	= 0x10000000,
	};

	/**
	 * Converts parser tokens for methods to the corresponding type code
	 */
	static TYPE convert( TOKEN t );

	/**
	 * Returns the TOKEN representing the type of message (request or response).
	 * Typical usage: <code> switch (m.getMethodToken()) { case M_INVITE: ... } </code>
	 *
	 * @return TOKEN representing the type of this SIPMessage
	 */
	inline TOKEN getMethodToken() const { return firstLine->getType(); }

	/**
	 * Returns true iff this is a request, false for a response
	 */
	inline bool isRequest() const { return getMethodToken() != M_RESPONSE; }

	/**
	 * Returns true iff this is an INVITE request
	 */
	inline bool isINVITE() const { return getMethodToken() == M_INVITE; }

	/**
	 * Returns first header of a particular type. May trigger parse 
	 */
	Header* getFirstHeader( TOKEN t ) const throw (ParseException);
	
	/**
	 * Returns first header of a particular type, based on name. May trigger parse 
	 * Use this for headers that are not natively supported
	 */
	Header* getFirstHeader( const string& headername ) const
		throw (ParseException);

	inline RFC3261::ViaHeader& getFirstViaHeader() const  
		throw (BadRequest,ParseException)
	{ 
		if (!firstVia) getFirstHeader( H_VIA );
		if (firstVia) {
			return *firstVia;
		}
		throw BadRequest( BAD_REQUEST, "No Via header in message" );
	}

	inline RFC3261::ToHeader& getToHeader() const 
		throw (BadRequest,ParseException)
	{ 
		if (!to) getFirstHeader( H_TO );
		if (to) {
			return *to;
		}
		throw BadRequest( BAD_REQUEST, "No To header in message" );
	}

	inline RFC3261::FromHeader& getFromHeader() const 
		throw (BadRequest,ParseException)
	{ 
		/// @todo could optimize this, lots of branches
		if (!from) getFirstHeader( H_FROM );
		if (from) {
			return *from;
		}
		throw BadRequest( BAD_REQUEST, "No From header in message" );
	}

	inline RFC3261::CallIDHeader& getCallIDHeader() const 
		throw (BadRequest,ParseException)
	{ 
		if (!callID) getFirstHeader( H_CALL_ID );
		if (callID) {
			return *callID;
		}
		throw BadRequest( BAD_REQUEST, "No Call-ID header in message" );
	}

	inline RFC3261::ContentLengthHeader* getContentLengthHeader() const 
		throw (ParseException)
	{ 
		if (!contentLength) getFirstHeader( H_CONTENT_LENGTH );
		return contentLength;
	}

	inline RFC3261::CSeqHeader& getCSeqHeader() const 
		throw (BadRequest,ParseException)
	{ 
		if (!cseq) getFirstHeader( H_CSEQ );

		if (cseq) {
			return *cseq;
		}
		throw BadRequest( BAD_REQUEST, "No CSeq header in message" );
	}

	/**
	 * Gets the list of headers in this message, triggers a full parse
	 */
	inline Header* getHeaders() const throw (ParseException) { 
		fullParse();
		return firstLine->next; 
	}

	/**
	 * Gets the last header in this message, triggers a full parse
	 */
	inline Header* getLastHeader() const throw (ParseException) {
		fullParse();
		return tail_hdrs;
	}

	/**
	 * Gets the last header of the given type in this message
	 * @param t - header type to look for
	 * @return last header of the given type
	 */
	inline Header* getLastHeader( TOKEN t ) const throw (ParseException) {
		Header *h = this->getFirstHeader(t);
		if (h && !h->isSingleton()) {
			do {
				Header *n = h->getNextSame();
				if ( !n ) break;
				h = n;
			} while ( 1 );			
		}
		return h;
	}

	const string& getBody() const throw (ParseException);

	/**
 	 * Returns whether this message was received (true) or locally generated
	 */
	bool comesFromNetwork() const;

	/**
	 * Returns the network address from which this message was received
	 * @return length of network address string, -1 if not available
	 */
	int getReceivedFrom( char buf[64] ) const;

	/**
	 * Returns number of received bytes for this message, 0 if locally generated
	 */
	unsigned getMessageSize() const;

	/**
	 * Prepends a header to this message. May not be used for mandatory headers
	 */
	void prependHeader( Header& h, bool autoRemove=true );

	/**
	 * Appends a (list of) headers to this message. 
	 * @param h - header to add (not: Via, CSeq, From, To, Call-ID, Max-Forwards)
	 * @param autoRemove - when true, h is automatically removed when out of scope
	 */
	void appendHeader( Header& h, bool autoRemove=true );

	/**
	 * Removes the given header from this message
	 */
	void removeHeader( Header &h ) throw (ParseException) ;

	/**
	 * Removes all headers of the given type
	 * @return first header removed (head of chain of all headers removed), 0 if none
	 */
	Header* removeHeaders( TOKEN headerType ) throw (ParseException);

	/**
	 * Sets the content body of this message
	 * @param len  - Content-Length header, is appended to this message
	 * @param body - body for this message
	 */
	void setBody( RFC3261::ContentLengthHeader &len, const util::string &body );

	/**
	 * Convenience method: retrieves the Content-Type header (if present)
	 * @return Content-Type header, 0 if not present
	 */
	inline RFC3261::ContentTypeHeader* getContentType() const 
		throw (ParseException) {
		return (RFC3261::ContentTypeHeader*) 
			this->getFirstHeader( H_CONTENT_TYPE );
	}

	/**
	 * Convenience method: checks if this message contains a 'Supported'
	 * header with the given token
	 */
	inline bool isSupported( const string& extensionToken ) const 
		throw (ParseException)
	{
		return this->hasToken( H_SUPPORTED, extensionToken );
	}

	/**
	 * Convenience method: checks if this message contains a 'Require'
	 * header with the given token
	 */
	inline bool isRequired( const string& extensionToken ) const 
		throw (ParseException) 
	{
		return this->hasToken( H_REQUIRE, extensionToken );
	}

	/**
	 * Convenience method: checks if this message contains a 'Proxy-Require'
	 * header with the given token
	 */
	inline bool isProxyRequired( const string& extensionToken ) const 
		throw (ParseException) 
	{
		return this->hasToken( H_PROXY_REQUIRE, extensionToken );
	}

	/**
	 * For tracing / debugging: prints the contents of a received 
	 * request/response to a given FILE
	 *
	 * @param toFile - [optional] FILE to print to, default stderr
	 * @return true iff message was received from network
	 *
	 * @note Can only print messages received from the network, and dump does not 
	 * reflect modifications performed after the message was received
	 */
	bool print( FILE* toFile = stderr );

	/**
	 * Prints this message to a given FILE, reflecting any changes
	 *
	 * @return number of bytes written
	 */
	int printModified( FILE* toFile = stderr )
		throw (NeedMoreBufferException,ParseException);

/**
 * Implementation details
 */
protected:
	friend class impl::SIPTxPointImpl;
	friend class impl::UDPTransport;
	friend class impl::TCPConnection;
	friend class impl::TCPTransport;

	impl::RxContext* rx;//< Pointer to rx context, null if locally generated request
	Header *firstLine;	//< Always points to requestLine or responseLine (->duplicate)
	Header *tail_hdrs;	//< Last header
	mutable util::string body;	//< Body content, @todo could model body as special header 

	/**
	 * Only keep pointers to often used headers, and few linked list of often iterated headers
	 * Brief testing showed that if headers are adjacent, a generic getNextSame() implementation
	 * is just as fast as keeping an additional linked list of only that type of hdrs. What could
	 * matter, is knowing where to start and when to stop iterating (first, last)
	 */
	RFC3261::ToHeader *to;
	RFC3261::FromHeader *from;
	RFC3261::ViaHeader *firstVia;
	RFC3261::CSeqHeader *cseq;
	RFC3261::CallIDHeader *callID;

	// Also Content-Length is common: always used for TCP
	RFC3261::ContentLengthHeader *contentLength;

	SIPMessage( RxContext& ctxt, Header &firstLine );

	// for locally generated messages
	SIPMessage( Header &firstLine );

	inline void addHeaderInternal( Header& h, bool setMsg = true ) {
		// assert( tail_hdrs );

		tail_hdrs->setNext( &h );
		// h.prev = tail_hdrs;
		tail_hdrs = &h;
		if (setMsg) {
			h.msg = this;	// to remove it again in destructor of the header
		}
	}

	/// Checks whether this message contains a token header of the given type
	/// (like Require, Supported, etc.) with the given token
	bool hasToken( TOKEN headerType, const string& extToken ) const
		throw (ParseException);

	// Allow these classes access to set headers directly
	friend class Header;
	friend class HeaderWithParams;
	friend class MultiNameAddressHeader;
	friend class RFC3261::FromHeader;
	friend class RFC3261::ToHeader;
	friend class RFC3261::ViaHeader;
	friend class RFC3261::CSeqHeader;
	friend class RFC3261::CallIDHeader;
	friend class RFC3261::ContentLengthHeader;
	friend class URI::Headers;

	friend class impl::ServerTransactionBase;	// for rx
	friend class impl::DialogImpl;	// uses addHeaderInternal
};	

}	// namespace

#endif

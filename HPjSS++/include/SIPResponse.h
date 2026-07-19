#ifndef SIPRESPONSE_H
#define SIPRESPONSE_H

#include "SIPMessage.h"
#include "ResponseLine.h"
#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Represents a SIP response message.
 *
 * General format: SIP/2.0 <3-digit code> {reason}, eg "SIP/2.0 200 OK"
 * @ingroup Syntax
 *
 * @note To construct responses, the application should use G_SIPResponse; it
 *       does not need to instantiate this class
 */
class SIPDLL_API SIPResponse : public SIPMessage
{
protected:
	/// Disallow construction by application
	inline SIPResponse( ResponseCode c, unsigned sizeEstimate ) 
		: SIPMessage( responseLine ), responseLine(c,sizeEstimate) {}

	friend class impl::SIPParser;
	SIPResponse( RxContext& ctxt, const char* eol );

public:
	/**
	 * Returns the status code for this response
	 * @return ResponseCode (range: 100-699)
	 */
	inline ResponseCode getStatusCode() const throw() { 
		return responseLine.getStatusCode(); 
	}

	/** 
	 * Returns the reason phrase for this response
	 * @return Reason phrase, e.g. "OK"
	 */
	inline const string& getReason() const throw() { 
		return responseLine.getReason(); 
	}

	/**
	 * Returns the SIP version for this response
	 * @return SIP version, typically "SIP/2.0"
	 */
	inline const string& getSIPVersion() const throw() { 
		return responseLine.getSIPVersion(); 
	}

	/** 
	 * Returns the entire status line (first line) of this response
	 * @return Status line characters
	 */
	inline const string& getStatusLine() const throw() { 
		return responseLine.getBytes(); 
	}

	/**
	 * Returns a size estimate for this response
	 * @return estimated number of bytes when serialized
	 */
	inline unsigned getSizeEstimate() const throw() { 
		return responseLine.getSizeEstimate(); 
	}
	
	inline void updateSizeEstimate( unsigned l ) {
		responseLine.updateSizeEstimate( l );
	}

	/**
	 * Updates the reason phrase for this response
	 * @param r - new reason phrase
	 */
	inline void setReason( const string& r ) throw() { 
		responseLine.setReason(r); 
	}

	/**
	 * Removes the top Via header from this response
	 * @return removed Via header
	 * @throw ProtocolException when there are no Via headers in this response
	 *
	 * @note Use hasViaHeaders to avoid an exception
	 */
	RFC3261::ViaHeader& removeTopViaHeader() 
		throw (ProtocolException,ParseException);

	/**
	 * Returns true iff this response has any Via headers
	 */
	inline bool hasViaHeaders() const 
		throw (ParseException)
	{ 
		if (!firstVia) getFirstHeader( H_VIA );
		return (firstVia!=0);
	}

	/**
	 * (for received responses) Provides a hint to the transport layer that any
	 * connection can now be closed
	 */
	void closeConnection() const;

protected:
	ResponseLine responseLine;
};

/**
 * Class for locally generated responses, contains memory (can be on stack)
 * for copied request headers (which may get modified, e.g. to-tag set)
 * @ingroup Syntax
 */
class SIPDLL_API G_SIPResponse : public SIPResponse
{
	// Helper class to serialize Via headers from the request
	class SIPDLL_API ViaHeaders : public RFC3261::ViaHeader {
		RFC3261::ViaHeader &firstVia;
		mutable Header *nextToWrite;	// when serialize fails, continue here
	
	public:
		ViaHeaders( RFC3261::ViaHeader &first );
		virtual unsigned writeAdditional( char to[], int limit ) const
			throw (NeedMoreBufferException,ParseException);
	};

	// required headers, added in order of request buffer	
	ViaHeaders m_vialist;
	RFC3261::FromHeader m_from;
	RFC3261::ToHeader m_to;
	Param m_toTag;	// RFC3261: final responses MUST have to-tag
	RFC3261::CSeqHeader m_cseq;
	RFC3261::CallIDHeader m_callId;
	
	// optional, only copy in 100 Trying
	// RFC3261::TimestampHeader timestamp;

	// remaining via headers are copied when needed from request, also R-R	(could copy more?)
	const SIPRequest &m_hReq;

public:
	/**
	 * Constructs a locally generated response
	 * @param r - response code to use (default reason phrase is filled in by stack)
	 * @param req - SIPRequest for which a response is being generated
	 *
	 * @note Can be used for stack based construction too
	 */
	G_SIPResponse( ResponseCode r, SIPRequest &req ) 
		throw (BadRequest,ParseException);

	/**
	 * Destructor
	 * @note cannot inline this one, code too large
	 */
	~G_SIPResponse();

	/**
	 * Overrides the to-tag
	 * @param to_tag - new value for the 'tag' parameter
	 *
	 * @note the to-tag is part of the dialog identification mechanism, the
	 *       stack manages tags internally. Applications should not need to call
	 *       this method
	 */
	inline void setToTag( const string& to_tag ) {
		this->m_toTag.setValue( to_tag );
		m_to.setTag( this->m_toTag, true );	// replace
	}

	/**
	 * Sets the body for this response
	 * @param len  - Content-Length header, length assumed to be correct
	 * @param body - new body content to set
	 */
	inline void setBody( RFC3261::ContentLengthHeader &len, 
		const util::string &body ) 
	{
		SIPMessage::setBody( len, body );
		this->updateSizeEstimate( len.getValue() );
	}
};

}	// namespace

#endif

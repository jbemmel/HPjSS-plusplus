#ifndef RFC3262_HEADERS_H
#define RFC3262_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3262 - 
 * Reliability of Provisional Responses in the 
 * Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc3262.html
 */
namespace RFC3262 {

using util::string;

/**
 * The "RSeq" header contains a sequence number for provisional responses
 */
class SIPDLL_API RSeqHeader : public NumberHeader
{
public:
	inline RSeqHeader( unsigned e ) 
		: NumberHeader( H_RSEQ, e )
	{	
	}

private:
	friend class impl::SIPParser;
	inline RSeqHeader( RxContext& m, const char* hname )
		: NumberHeader( H_RSEQ, m, hname )
	{}
};

/**
 * The "RAck" header is used in PRACK, and contains two sequence numbers
 * (CSeq and RSeq) and the method (typically INVITE)
 */
class SIPDLL_API RAckHeader : public Header
{
	unsigned rseq, cseq;	//< Sequence numbers, 0..2^32-1 (dont start > 2^31-1)
	string method;	//< Method, case sensitive

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	friend class impl::SIPParser;
	inline RAckHeader( RxContext &m, const char* hname ) 
		throw (BadRequest,ParseException) 
		: Header( H_RACK, m, hname ), rseq(0), cseq(0) 
		{

		}

public:
	/**
	 * Constructs a new RAck header
	 * @param _rseq - RSeq header from 100rel response
	 * @param _cseq - CSeq header from 100rel response
	 *
	 * @note Applications should not create this header directly, 
	 *       it is managed by the stack
	 */
	inline RAckHeader( const RSeqHeader & _rseq, 
		const RFC3261::CSeqHeader & _cseq )
		: Header( H_RACK, PARSED ), rseq(_rseq.getValue())
		, cseq(_cseq.getSequenceNumber()), method(_cseq.getMethod())
	{
	}

	/**
	 * Returns the method part of this header
	 * @return The method part of this RAck header, e.g. "INVITE"
	 *
	 * @note use {@link #getMethodToken} instead, unless the 
	 *        method is non-standard
	 */
	inline const string& getMethod() const throw (ParseException) {
		parseValue();
		return method;
	}

	/**
	 * Returns the method part of this header as a {@link SIP::TOKEN} (M_*)
	 */
	TOKEN getMethodToken() const throw (ParseException);

	/**
	 * Returns the RSeq number in this RAck header
	 * @return sequence number, range [0..2^32-1]
	 */
	inline unsigned getRSeq() const throw (ParseException) {
		parseValue();
		return rseq;
	}

	/**
	 * Returns the CSeq number in this RAck header
	 * @return sequence number, range [0..2^32-1]
	 */
	inline unsigned getCSeq() const throw (ParseException) {
		parseValue();
		return cseq;
	}

	/**
	 * Sets the CSeq number (used for B2BUA applications)
	 * @param cseq - new CSeq value
	 */
	inline void setCSeq( unsigned cseq ) throw (ParseException) {
		parseValue();
		this->cseq = cseq;
		this->setModified();
	}

	/**
	 * Sets the RSeq number (used for B2BUA applications)
	 * @param rseq - new RSeq value
	 */
	inline void setRSeq( unsigned rseq ) throw (ParseException) {
		parseValue();
		this->rseq = rseq;
		this->setModified();
	}
};


}}	// namespace

#endif

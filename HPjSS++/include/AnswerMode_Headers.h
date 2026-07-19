#ifndef ANSWERMODE_HEADERS_H
#define ANSWERMODE_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for the Answer-Mode and Priv-Answer-Mode header defined in RFC xxxx - 
 * Requesting Answering Modes for the Session Initiation Protocol (SIP)
 *
 * @see http://www.ietf.org/internet-drafts/draft-ietf-sip-answermode-07.txt
 */
namespace RFCxxxx {

using util::string;

class AnswerModeBase : public TokenHeaderWithParams
{
public:
	/**
	 * Option string "answermode", to be used with Supported headers
	 */
	static const string ANSWERMODE_OPTION;

	static const string ANSWER_MODE_MANUAL;
	static const string ANSWER_MODE_AUTO;

	/**
	 * Checks whether the 'require' flag is set
	 */
	inline bool isRequired() const {
		return this->hasParameter("require");
	}

	/**
	 * Returns the answermode value, one of "Manual", "Auto", or a custom token
	 * @return Answer mode value, typically "Manual" or "Auto"
	 */
	inline const util::string& getAnswerMode() const {
		return this->getValue();
	}

protected:
	inline AnswerModeBase( TOKEN r, RxContext &m, const char* hname )
		: TokenHeaderWithParams( r, m, hname ) {}

	inline AnswerModeBase( TOKEN t, const string& mode )
		: TokenHeaderWithParams( t, mode, 0 ) {}
};

/**
 * The Answer-Mode header field is used ...
 *
\verbatim
Answer-Mode = "Answer-Mode" HCOLON answer-mode-value
       *(SEMI answer-mode-param)

answer-mode-value = "Manual" / "Auto" / token

answer-mode-param= "require" / generic-param

\endverbatim
 *
 * @note an option tag "answermode" is also defined in this RFC
 */
class SIPDLL_API AnswerModeHeader : public AnswerModeBase
{
	friend class impl::SIPParser;
	inline AnswerModeHeader( RxContext& m, const char* hname )
		: AnswerModeBase( H_ANSWER_MODE, m, hname ) {}

public:	
	/**
	 * Creates a new Answer-Mode header
	 * @param mode - "Manual" or "Auto", @see AnswerModeBase::ANSWER_MODE_MANUAL
	 */
	inline AnswerModeHeader( const string& mode )
		: AnswerModeBase( H_ANSWER_MODE, mode ) {}	
};

/**
 * The Priv-Answer-Mode header field is used ...
 *
\verbatim
Priv-Answer-Mode = "Priv-Answer-Mode" HCOLON answer-mode-value
       *(SEMI answer-mode-param)

answer-mode-value = "Manual" / "Auto" / token

answer-mode-param= "require" / generic-param

\endverbatim
 *
 * @note an option tag "answermode" is also defined in this RFC
 */
class SIPDLL_API PrivAnswerModeHeader : public AnswerModeBase
{
	friend class impl::SIPParser;
	inline PrivAnswerModeHeader( RxContext& m, const char* hname )
		: AnswerModeBase( H_PRIV_ANSWER_MODE, m, hname ) {}

public:	
	/**
	 * Creates a new Answer-Mode header
	 * @param mode - "Manual
	 */
	inline PrivAnswerModeHeader( const string& mode )
		: AnswerModeBase( H_PRIV_ANSWER_MODE, mode ) {}	
};

}}	// namespace

#endif

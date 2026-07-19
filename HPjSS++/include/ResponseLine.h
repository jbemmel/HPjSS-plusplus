/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file ResponseLine.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef RESPONSELINE_H
#define RESPONSELINE_H

#include "Header.h"
#include "ResponseCodes.h"

namespace SIP {

/**
 * The response line is treated as a special kind of header: always comes first
 * in the message, cannot be removed
 */
class SIPDLL_API ResponseLine : public Header
{
	string sipVersion;
	string reasonPhrase;
	ResponseCode code;		// 3 digits, max. 999
	unsigned sizeEstimate;	// estimated size of the response, in bytes. Internal helper

	friend class SIPResponse;
	ResponseLine( RxContext &m, const char* eol );

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Constructs a new response line (application does not use this directly)
	 */
	ResponseLine( ResponseCode code, unsigned sizeEstimate );

	/**
	 * Returns the status code in this ResponseLine, e.g. 200
	 * @return ResponseCode
	 */
	inline ResponseCode getStatusCode() const  { return code; }

	/**
	 * Returns the reason phrase in this ResponseLine, e.g. "OK"
	 * @return string
	 */
	inline const string& getReason() const     { return reasonPhrase; }

	/**
	 * Returns the SIP version in this ResponseLine, e.g. "SIP/2.0"
	 * @return string
	 */
	inline const string& getSIPVersion() const { return sipVersion; }

	inline void setReason( const string& s )  { reasonPhrase = s; }

	inline unsigned getSizeEstimate() const { return sizeEstimate; }
	inline void updateSizeEstimate( int s ) { sizeEstimate += s; }
};

}	// namespace

#endif

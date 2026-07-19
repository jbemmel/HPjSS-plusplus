/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file RequestLine.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef REQUESTLINE_H
#define REQUESTLINE_H

#include "Header.h"
#include "URI.h"

namespace SIP {

/**
 * The request line is treated as a special kind of header: always comes first
 * in the message, cannot be removed
 */
class SIPDLL_API RequestLine : public Header
{
	string method;	// only really needed for unknown methods
	URI uri;
	string sipVersion;

	friend class SIPRequest;
	RequestLine( RxContext &m, TOKEN t, const char* eol ) throw (BadRequest);
	RequestLine( TOKEN t, const URI& u );
	RequestLine( const RequestLine& rx );

	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

	virtual unsigned writeAdditional( char to[], int limit ) const
		throw (NeedMoreBufferException,ParseException);

public:
	/**
	 * Returns the method in this RequestLine
	 */
	inline const string& getMethod() const { return method; }
	
	/**
	 * Sets (replaces) the method in this RequestLine
	 * @note mainly used for custom methods
	 */
	void setMethod( const string& m );

	/**
	 * Returns the request URI in this RequestLine
	 */
	inline URI& getURI() { return uri; }

	/**
	 * Returns the request URI in this RequestLine
	 */
	inline const URI& getURI() const { return uri; }

	/**
	 * Returns the SIP version in this RequestLine (e.g. "SIP/2.0")
	 */
	inline const string& getSIPVersion() const { return sipVersion; }

	/**
	 * Sets the request URI in this RequestLine
	 * @param u - URI to set
	 */
	inline void setURI( const URI& u ) {
		this->uri = u;
		this->uri.removeHeaders();
		if (htype!=M_UNKNOWN_METHOD) this->setModified();
	}
};

}	// namespace

#endif

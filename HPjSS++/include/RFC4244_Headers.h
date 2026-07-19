#ifndef RFC4244_HEADER_H
#define RFC4244_HEADER_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 4244 - An Extension to the 
 * Session Initiation Protocol (SIP) for Request History Information
 *
 * @see http://www.rfc-archive.org/getrfc.php?rfc=4244
 *
 * Similar to Diversion, except that parameters are encoded in the URI rather than
 * as parameters of this header
 */
namespace RFC4244 {

using util::string;

class SIPDLL_API HistoryInfoHeader : public NameAddressHeader
{
public:
	/**
	 * Constructs a new History-Info header with the given request URI.
	 * @param u - URI to use
	 * @param index - mandatory parameter 'index'
	 */
	inline HistoryInfoHeader( const URI &u, Param &index ) 
		: NameAddressHeader( H_HISTORY_INFO, string::INVALID, u, &index )
	{	
	}

	/**
	 * Returns the 'index' parameter of this header, e.g. "1.1.1"
	 */
	inline util::string getIndex() const {
		return this->getParameter("index");
	}

private:
	friend class impl::SIPParser;
	inline HistoryInfoHeader( RxContext& m, const char* hname )
		: NameAddressHeader( H_HISTORY_INFO, m, hname )
	{
	}

};

}}	// namespace

#endif

#ifndef RFC4412_HEADERS_H
#define RFC4412_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 4412 - 
 * Communications Resource Priority for
 * the Session Initiation Protocol (SIP)
 *
 * @see http://www.faqs.org/rfcs/rfc4412.html
 */
namespace RFC4412 {

using util::string;


class SIPDLL_API PriorityHeaderBase : public TokenListHeader
{
public:

	/**
	 * Standards defined priorities
	 * @note Values from different namespaces are not ordered
	 */
	enum E_DSN_PRIORITIES {
		E_DSN_ROUTINE			= 1<<0,	// lowest DSN (Defence Switched Network)
		E_DSN_PRIORITY			= 1<<1,
		E_DSN_IMMEDIATE			= 1<<2,
		E_DSN_FLASH				= 1<<3,
		E_DSN_FLASH_OVERRIDE	= 1<<4,	// highest
	};

	enum E_DRSN_PRIORITIES {
		E_DRSN_ROUTINE			= 1<<5,	// lowest DRSN (Defence Switched Network)
		E_DRSN_PRIORITY			= 1<<6,
		E_DRSN_IMMEDIATE		= 1<<7,
		E_DRSN_FLASH			= 1<<8,
		E_DRSN_FLASH_OVERRIDE	= 1<<9,	
		E_DRSN_FLASH_OVERRIDE_OVERRIDE = 1<<10,	// highest
	};

	enum E_Q735_PRIORITIES {
		E_Q735_4 = 1<<11,	// lowest
		E_Q735_3 = 1<<12,	
		E_Q735_2 = 1<<13,	
		E_Q735_1 = 1<<14,	
		E_Q735_0 = 1<<15,	// highest
	};

	/// Emergency Telecommunications Service
	enum E_ETS_PRIORITIES {
		E_ETS_4 = 1<<16,	// lowest
		E_ETS_3 = 1<<17,	
		E_ETS_2 = 1<<18,	
		E_ETS_1 = 1<<19,	
		E_ETS_0 = 1<<20,	// highest
	};

	/// Wireless Priority Service
	enum E_WPS_PRIORITIES {
		E_WPS_4 = 1<<21,	// lowest
		E_WPS_3 = 1<<22,	
		E_WPS_2 = 1<<23,	
		E_WPS_1 = 1<<24,	
		E_WPS_0 = 1<<25,	// highest
	};

	/**
	 * Returns a bitmask of E_DSN_PRIORITIES, E_DRSN_PRIORITIES etc 
	 * representing the requested priorities
	 */
	inline unsigned getPriorities() const throw (ParseException) {		
		return 0;	// @todo
	}

protected:	
	inline PriorityHeaderBase( TOKEN t, const util::string &priorities ) 
		: TokenListHeader( t, priorities )
	{	
	}

	inline PriorityHeaderBase( TOKEN t, RxContext& m, const char* hname )
		: TokenListHeader( t, m, hname )
	{}
};

/**
 * The "Resource-Priority" header can be used to specify priority handling for requests.
\verbatim
   Resource-Priority  = "Resource-Priority" HCOLON
                           r-value *(COMMA r-value)
      r-value            = namespace "." r-priority
      namespace          = token-nodot
      r-priority         = token-nodot
      token-nodot        = 1*( alphanum / "-"  / "!" / "%" / "*"
                                  / "_" / "+" / "`" / "'" / "~" )
\endverbatim
 *   
 */
class SIPDLL_API ResourcePriorityHeader : public PriorityHeaderBase
{
public:
	/**
	 * Constructs a new Resource-Priority header
	 * @param priorities - list of priorities
	 */
	inline ResourcePriorityHeader( const util::string &priorities ) 
		: PriorityHeaderBase( H_RESOURCE_PRIORITY, priorities )
	{	
	}

private:
	friend class impl::SIPParser;
	inline ResourcePriorityHeader( RxContext& m, const char* hname )
		: PriorityHeaderBase( H_RESOURCE_PRIORITY, m, hname )
	{}
};

/**
 * Lists accepted resource priorities
 *
\verbatim
Accept-Resource-Priority = "Accept-Resource-Priority" HCOLON
                                 [r-value *(COMMA r-value)]
\endverbatim
 */
class SIPDLL_API AcceptResourcePriorityHeader : public PriorityHeaderBase
{
public:
	/**
	 * Constructs a new Accept-Resource-Priority header
	 * @param priorities - list of priorities
	 */
	inline AcceptResourcePriorityHeader( const util::string &priorities ) 
		: PriorityHeaderBase( H_ACCEPT_RESOURCE_PRIORITY, priorities )
	{	
	}

private:
	friend class impl::SIPParser;
	inline AcceptResourcePriorityHeader( RxContext& m, const char* hname )
		: PriorityHeaderBase( H_ACCEPT_RESOURCE_PRIORITY, m, hname )
	{}
};

}}	// namespace

#endif

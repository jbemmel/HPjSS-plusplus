#ifndef RFC3455_HEADERS_H
#define RFC3455_HEADERS_H

#include "RFC3261_Headers.h"

namespace SIP {

/**
 * Namespace for headers defined in RFC 3455 - Private Header (P-Header) Extensions 
 * to the Session Initiation Protocol (SIP) for the 3rd-Generation Partnership Project (3GPP)
 *
 * @see http://www.faqs.org/rfcs/rfc3455.html
 */
namespace RFC3455 {

using util::string;

/**
 * This header is useful in SIP-based networks that also provide layer 2/layer 3
 * connectivity through different access technologies.  SIP User Agents
 * may use this header to relay information about the access technology
 * to proxies that are providing services.

\verbatim
P-Access-Network-Info  = "P-Access-Network-Info" HCOLON access-net-spec
access-net-spec        = access-type *(SEMI access-info)
access-type            = "IEEE-802.11a" / "IEEE-802.11b" /
						 "3GPP-GERAN" / "3GPP-UTRAN-FDD" /
                         "3GPP-UTRAN-TDD" / "3GPP-CDMA2000" / token
access-info            = cgi-3gpp / utran-cell-id-3gpp / extension-access-info
extension-access-info  = gen-value
cgi-3gpp               = "cgi-3gpp" EQUAL (token / quoted-string)
utran-cell-id-3gpp     = "utran-cell-id-3gpp" EQUAL (token / quoted-string)
\endverbatim

 * @note There is a flaw in the ABNF, it allows only flag parameters 
 * as extensions
 */
class SIPDLL_API P_AccessNetworkInfoHeader : public TokenHeaderWithParams
{
	friend class impl::SIPParser;
	inline P_AccessNetworkInfoHeader( RxContext& m, const char* hname )
		: TokenHeaderWithParams( H_PACCESSNETWORKINFO, m, hname ) {}

public:
	inline P_AccessNetworkInfoHeader( const string& info, Param *p = 0 )
		: TokenHeaderWithParams( H_PACCESSNETWORKINFO, info, p ) {}

	/**
	 * Constants for the various access network types recognized
	 */
	enum E_ACCESSTYPE {
		E_IEEE_802_11a, 
		E_IEEE_802_11b,
		E_3GPP_GERAN, 
		E_3GPP_UTRAN_FDD,
		E_3GPP_UTRAN_TDD,
		E_3GPP_CDMA2000,
		E_OTHER_TYPE
	};

	/**
	 * Returns the type of access network
	 * @return E_ACCESSTYPE
	 */
	E_ACCESSTYPE getAccessType() const;

	/**
	 * Returns the value of the 'cgi-3gpp' parameter, if any
	 */
	inline string getCGI_3GPP() const { 
		return this->getParameter("cgi-3gpp");
	}

	/**
	 * Returns the value of the 'utran-cell-id-3gpp' parameter, if any
	 */
	inline string getUTRAN_CellId_3GPP() const { 
		return this->getParameter("utran-cell-id-3gpp");
	}

};

/**
 * This extension allows a registrar to return a set of associated URIs
 * for a registered address-of-record.  We define the P-Associated-URI
 * header field, used in the 200 OK response to a REGISTER request.  The
 * P-Associated-URI header field transports the set of Associated URIs
 * to the registered address-of-record.
 *
 * @note Can be empty
 */
class SIPDLL_API P_AssociatedURIHeader : public MultiNameAddressHeader
{
	friend class impl::SIPParser;
	friend class MultiNameAddressHeader;

	inline P_AssociatedURIHeader( RxContext& m, const char* hname )
		: MultiNameAddressHeader( H_PASSOCIATEDURI, m, hname ) {}

	inline P_AssociatedURIHeader( MultiNameAddressHeader &first, const char* comma )
			: MultiNameAddressHeader( first, comma ) {}

	// Override to handle case of empty header (e.g. in REGISTER OK with barred PuID)
	virtual const char* doParseValue() throw (ParseException);

public:
	/**
	 * Constructs a new P-Associated-URI header. Should only be used by
	 * registrar applications, in a 200 OK response to REGISTER
	 */
	inline P_AssociatedURIHeader( const string& displayName, const URI& u )
		: MultiNameAddressHeader( H_PASSOCIATEDURI, displayName, u ) {}
};

/**
 * A proxy server inserts a P-Called-Party-ID header, typically in an
 * INVITE request, en-route to its destination.  The header is populated
 * with the Request-URI received by the proxy in the request.
 */
class SIPDLL_API P_CalledPartyIDHeader : public NameAddressHeader
{
	friend class impl::SIPParser;
	inline P_CalledPartyIDHeader( RxContext& m, const char* hname )
		: NameAddressHeader( H_PCALLEDPARTYID, m, hname ) {}

public:
	inline P_CalledPartyIDHeader( const string& displayName, const URI& u )
		: NameAddressHeader( H_PCALLEDPARTYID, displayName, u ) {}
};

/**
 * Class representing the P-Charging-Function-Addresses header
 *
 * @note This header violates RFC 3261, the examples use multiple instances
 *	     of the same parameter name (for network redundancy, i.e. backup server addresses)
 */
class SIPDLL_API P_ChargingFunctionAddressesHeader : public HeaderWithParams
{
	friend class impl::SIPParser;
	inline P_ChargingFunctionAddressesHeader( RxContext& m, const char* hname )
		: HeaderWithParams( H_PCHARGINGFUNCTIONADDRESSES, m, hname ) {}

	virtual const char* doParseValue() throw (ParseException,BadRequest);
	virtual unsigned writeModified( char to[], int limit ) const 
		throw (NeedMoreBufferException);

public:
	/**
	 * Constructs a new P-Charging-Function-Addresses header
	 * @param ccf_or_ecf : address of a CCF or ECF
	 */
	inline P_ChargingFunctionAddressesHeader( Param& ccf_or_ecf )
		: HeaderWithParams( H_PCHARGINGFUNCTIONADDRESSES, PARSED, &ccf_or_ecf ) {}

	/**
	 * Returns the value of the first 'ccf' parameter (Charging Collection Function), if any
	 *
	 * @note any subsequent 'ccf' parameters can be obtained by calling removeParameter,
	 *       but this changes the header (also on the wire if forwarded)
	 */
	inline string getFirstCCF() const { 
		return this->getParameter("ccf"); 
	}

	/**
	 * Returns the value of the first 'ecf' parameter (Event Charging Function), if any
	 *
	 * @note any subsequent 'ecf' parameters can be obtained by calling removeParameter
	 *       but this changes the header (also on the wire if forwarded)
	 */
	inline string getFirstECF() const { 
		return this->getParameter("ecf"); 
	}

};

class SIPDLL_API P_ChargingVectorHeader : public HeaderWithParams
{
	friend class impl::SIPParser;
	inline P_ChargingVectorHeader( RxContext& m, const char* hname )
		: HeaderWithParams( H_PCHARGINGVECTOR, m, hname ) {}

	virtual const char* doParseValue() throw (ParseException,BadRequest);
	virtual unsigned writeModified( char to[], int limit ) const 
		throw (NeedMoreBufferException);

public:
	inline P_ChargingVectorHeader( Param& icid )
		: HeaderWithParams( H_PCHARGINGVECTOR, PARSED, &icid ) {}

	/**
	 * Returns the value of the mandatory 'icid-value' parameter
	 */
	inline string getIcid() const { 
		return this->getParameter("icid-value"); 
	}

};

class SIPDLL_API P_VisitedNetworkIDHeader : public HeaderWithParams
{
	friend class impl::SIPParser;
	inline P_VisitedNetworkIDHeader( RxContext& m, const char* hname )
		: HeaderWithParams( H_PVISITEDNETWORKID, m, hname ) {}

	virtual const char* doParseValue() throw (ParseException);
	virtual unsigned writeModified( char to[], int limit ) const
		throw (NeedMoreBufferException);

public:
	/**
	 * Constructs a new P-Visited-Network-ID header (used by proxies)
	 * @param id - the ID of the network
	 * @param  p - optional extension parameters, default none
	 */
	inline P_VisitedNetworkIDHeader( const string& id, Param *p = 0 )
		: HeaderWithParams( H_PVISITEDNETWORKID, PARSED, p ), value(id) {}

	/**
	 * Sets the token or quoted string value of this header.
	 * @param v - the new ID to set, either a token or quoted string
	 */
	inline void setID( const util::string& v ) {
		parseValue();
		this->value = v;
		this->serialized.invalidate();
	}

	/**
	 * Returns the token / quoted string ID of this header.
	 * @return token or quoted string value (only valid in the context of 
	 *  {@link SIPTransactionUser#processRequest} or other callbacks)
	 */
	inline const util::string& getID() const {
		parseValue();
		return value;
	}

private:
	string value;	//< Token or quoted string
};


}}	// namespace

#endif

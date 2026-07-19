#include "StdAfx.h"

#include "SIPParser.h"	// ParseException
#include "RFC3455_Headers.h"
#include "Address.h"

namespace SIP {
namespace RFC3455 {

using impl::Scan;

// virtual 
const char*
P_VisitedNetworkIDHeader::doParseValue() throw (ParseException)
{
	const char* p = valuestart;
	if ( *p == '"' ) {
		p = Scan::findEndQuote( p+1, serialized.end() );
		++p;	// include '"' in the value returned to the app
	} else {
		while (Scan::isTokenchar[ (u8) *p ]) ++p;
	}

	this->value.set2( valuestart, p );
	return checkParamStart(p);
}

// virtual 
unsigned 
P_VisitedNetworkIDHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	unsigned n = value.getAsCStr( to, limit );
	return n + HeaderWithParams::writeParams( &to[n], limit-n );
}

// virtual 
const char*
P_ChargingFunctionAddressesHeader::doParseValue() throw (ParseException,BadRequest)
{
	// Parsing assumes this starts with ';', so -1
	this->params = string( valuestart-1, serialized.end() );
	return serialized.end();
}

// virtual 
unsigned 
P_ChargingFunctionAddressesHeader::writeModified( char to[], int limit ) const 
	throw (NeedMoreBufferException)
{
	return this->writeParams( to, limit );
}

// virtual 
const char*
P_ChargingVectorHeader::doParseValue() throw (ParseException,BadRequest)
{
	// Parsing assumes this starts with ';', so -1
	this->params = string( valuestart-1, serialized.end() );

	// icid-value is mandatory, check this
	if ( !this->getIcid().isValid() ) 
		throw BadRequest( BAD_REQUEST, "Missing icid-value parameter" );
	return serialized.end();
}

// virtual 
unsigned 
P_ChargingVectorHeader::writeModified( char to[], int limit ) const 
	throw (NeedMoreBufferException)
{
	return this->writeParams( to, limit );
}

P_AccessNetworkInfoHeader::E_ACCESSTYPE
P_AccessNetworkInfoHeader::getAccessType() const
{
	string type = this->getValue();
	if (type.startsWithIgnoreCase( "3GPP-" )) {
		if (type.equalsIgnoreCase("3GPP-GERAN")) return E_3GPP_GERAN;
		if (type.equalsIgnoreCase("3GPP-UTRAN-FDD")) return E_3GPP_UTRAN_FDD;
		if (type.equalsIgnoreCase("3GPP-UTRAN-TDD")) return E_3GPP_UTRAN_TDD;
	} else if (type.startsWithIgnoreCase( "IEEE-" )) {
		if (type.equalsIgnoreCase("IEEE-802.11a")) return E_IEEE_802_11a;
		if (type.equalsIgnoreCase("IEEE-802.11b")) return E_IEEE_802_11b;
	}
	
	return E_OTHER_TYPE;
}

// virtual
const char*
P_AssociatedURIHeader::doParseValue() throw (ParseException)
{
	// can be empty
	if ( !Scan::isLWS[ (u8) *valuestart ] ) {	
		return NameAddressHeader::doParseValue();
	} else {
		address.invalidate();
		return serialized.end();
	}
}


}}	// namespace

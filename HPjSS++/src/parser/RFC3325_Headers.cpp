#include "StdAfx.h"

#include "SIPParser.h"	// ParseException
#include "RFC3325_Headers.h"
#include "Address.h"

namespace SIP {

using impl::Scan;

URI&
IdentityHeaderBase::getURI( bool invalidate )
{
	this->parseValue();
	if (invalidate) {
		serialized.invalidate();	// i.e. URI is changed
	}
	return this->uri;
}

const char*
IdentityHeaderBase::doParseValue() throw (ParseException)
{
	return impl::Address::parse( valuestart, serialized.end(), displayname, uri );	// no parameters allowed
}

// virtual
unsigned
IdentityHeaderBase::writeModified( char to[], int limit ) const 
	throw (NeedMoreBufferException)
{
	unsigned n = 0;
	if (displayname.getLength() > 0) {

		// Always write quotes around displayname (unless not present)
		if (limit<(2+displayname.getLength())) {
			throw NeedMoreBufferException();
		}

		to[0] = '"';
		n = 1 + displayname.getAsCStr( &to[1], limit-2 );
		to[n++] = '"';
	}
	if ((limit-n)<=0) throw NeedMoreBufferException();
	to[n++] = '<';
	n += uri.serialize( &to[n], limit-n );
	if ((limit-n)<=0) {
		throw NeedMoreBufferException();
	}
	to[n++] = '>';
	return n;
}

}	// namespace

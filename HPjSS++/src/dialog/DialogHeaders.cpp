#include "StdAfx.h"
#include "DialogHeaders.h"
#include "SIPRequest.h"
#include "SIPResponse.h"
#include "../parser/Scan.h"

namespace SIP { namespace impl {

using RFC3261::RecordRouteHeader;

int
HeaderBlock::addAddressHeader( NameAddressHeader &to, char* p )
{
	unsigned tolen = to.serialize( p, &buf[sizeof(buf)] - p );
	const Param tag = to.getRxParameter("tag");
	if ( tag.isValid() ) {
		// point to tag in our own buffer, by calculating offset
		// This is done to account for things like "; tag = "
		size_t offset = tag.getValue().getChars() - to.getBytes().getChars();
		this->toTag.set1( p+offset, tag.getValue().getLength() );
	}
	return tolen;
}

int 
HeaderBlock::saveStrictRouterURI( URI &u )
{
	// Saves the first strict router URI at the end of the buffer, removing any 
	// disallowed URI components. This will get used as request URI
	int len = u.asString().getLength() + 1;		// terminating 0 is written

	// remove components that are disallowed: headers, method parameter
	u.removeHeaders();
	char *workbuf = (char*) ::alloca( len );
	u.removeParameter( "method", workbuf, len );

	int result = u.serialize( &buf[sizeof(buf)-len], len );
	this->strictRouterURI = string( &buf[sizeof(buf)-len], result );
	return len;		// may have some left after the URI, but rarely
}

void
HeaderBlock::initUAC( const SIPResponse &r )
{
	char *p = buf;

	// Add route-set here, in reverse order. Only copy URI, not header parameters
	this->hasRouteHeaders = false;
	char *buflimit = &buf[sizeof(buf)];
	for (Header *h = r.getLastHeader(); h; h = h->getPrev()) {
		if RARELY(h->getType() == H_RECORD_ROUTE) {
			RecordRouteHeader *rr = (RecordRouteHeader*) h;
			if (!hasRouteHeaders) {
				if (!strictRouterURI.isValid()) {
					if (!rr->getURI().hasLR()) {
						buflimit -= this->saveStrictRouterURI( rr->getURI() );
						continue;	// then dont write it!
					}
				}
				::memcpy( p, "\r\nRoute: <", 10 );	// only done 1st iteration, so fits in p(==buf[256])
				p += 10;
				hasRouteHeaders = true;
			} else if ( (buflimit - p) > 2 )  {	// ensure enough space
				*p++ = ',';
				*p++ = '<';
			}
			p += rr->getURI().serialize( p, buflimit - p );
			*p++ = '>';
		}
	}

	// Dont depend on Max-Forwards in the request, just create one here
	RFC3261::MaxForwardsHeader maxFwd(70);
	p += maxFwd.serialize( p, buflimit - p );

	/* Put additional headers here? may be needed by proxies. Need API call for this
	while (additional) {
		p += additional->serialize( p, &buf[sizeof(buf)] - p );
		additional = additional->getNext();
	}
	*/

	unsigned cidValueLen = r.getCallIDHeader().getValue().getLength();
	unsigned cidFullLen = r.getCallIDHeader().serialize( p, buflimit - p );
	p += cidFullLen;
	this->callId.set1( p - cidValueLen, cidValueLen );
		
	p += r.getFromHeader().serialize( p, buflimit - p );
	p += addAddressHeader( r.getToHeader(), p );
	this->bytes.set2( buf, p );
}

int
HeaderBlock::initUACRegistered( const SIPResponse &r, const URI &registrar )
{
	char *p = buf;

	// Add route-set here, in reverse order. Only copy URI, not header parameters
	this->hasRouteHeaders = false;
	char *buflimit = &buf[sizeof(buf)];
	intptr_t routeLength = -1;

	/* Now in RegistrationImpl
	for (Header *h = r.getFirstHeader(H_SERVICE_ROUTE); h; h = h->getNextSame()) {
		using RFC3608::ServiceRouteHeader;
		ServiceRouteHeader *rr = (ServiceRouteHeader*) h;
		if (!hasRouteHeaders) {
			if (!strictRouterURI.isValid()) {
				if (!rr->getURI().hasLR()) {
					TraceEx( "Warning: Service-Route has no 'lr'" );
					buflimit -= this->saveStrictRouterURI( rr->getURI() );
					continue;	// then dont write it!
				}
			}
			::memcpy( p, "\r\nRoute: <", 10 );	// only done 1st iteration, so fits in p(==buf[256])
			p += 10;
			hasRouteHeaders = true;
		} else if ( (buflimit - p) > 2 )  {	// ensure enough space
			*p++ = ',';
			*p++ = '<';
		}
		p += rr->getURI().serialize( p, buflimit - p );
		*p++ = '>';
	}
	*/

	// take registrar as implicit route
#ifndef IMS_VERSION
	if (!this->hasRouteHeaders) {
		SIP::LooseRouteHeader implRoute( registrar );
		p += implRoute.serialize( p, buflimit - p );
		hasRouteHeaders = true;
	}
#endif
	routeLength = p-buf;

	// Used for register refresh
	RFC3261::MaxForwardsHeader maxFwd(70);
	p += maxFwd.serialize( p, buflimit - p );

	unsigned cidValueLen = r.getCallIDHeader().getValue().getLength();
	unsigned cidFullLen = r.getCallIDHeader().serialize( p, buflimit - p );
	p += cidFullLen;
	this->callId.set1( p - cidValueLen, cidValueLen );
		
	p += r.getFromHeader().serialize( p, buflimit - p );
	p += addAddressHeader( r.getToHeader(), p );

	this->bytes.set2( buf, p );
	return (int) routeLength;
}

void
HeaderBlock::initUAS( const SIPRequest &r, Param& mytag )
	throw (ParseException,NeedMoreBufferException)
{
	assert( r.comesFromNetwork() );

	char *p = buf;

	// Copy route-set, in-order (TODO: non-RFC3261 first Record-Route)
	// Note that UAS response MUST include header parameters, but here not
	//
	// Do this first, and change type to H_ROUTE_HEADER if any are present,
	// needed for routing
	this->hasRouteHeaders = false;
	char *buflimit = &buf[sizeof(buf)];
	for ( RecordRouteHeader *rr = (RecordRouteHeader*) r.getFirstHeader(H_RECORD_ROUTE); 
		rr; rr = (RecordRouteHeader*) rr->getNextSame(true) ) {
		if (!hasRouteHeaders) {
			if (!strictRouterURI.isValid()) {
				if (!rr->getURI().hasLR()) {
					buflimit -= this->saveStrictRouterURI( rr->getURI() );
					continue;	// then dont write it!
				}
			}
			::memcpy( p, "\r\nRoute: <", 10 );	// only done 1st iteration, so fits in p(==buf[256])
			p += 10;
			hasRouteHeaders = true;
		} else if ( (buflimit - p) > 2 )  {	// ensure enough space
			*p++ = ',';
			*p++ = '<';
		}
		p += rr->getURI().serialize( p, buflimit - p );
		*p++ = '>';
	}
	

	// Dont depend on Max-Forwards in the request, just create one here
	RFC3261::MaxForwardsHeader maxFwd(70);
	p += maxFwd.serialize( p, buflimit - p );

	// get the value first, this forces a parse to detect any errors
	unsigned cidValueLen = r.getCallIDHeader().getValue().getLength();
	unsigned cidFullLen = r.getCallIDHeader().serialize( p, buflimit - p );
	p += cidFullLen;
	this->callId.set1( p - cidValueLen, cidValueLen );
		
	// My From is his To, and vice versa
	RFC3261::FromHeader &peerFrom = r.getFromHeader();
	RFC3261::ToHeader   &peerTo   = r.getToHeader();

	// Need to generate our own here
	RFC3261::FromHeader myFrom( peerTo.getDisplayName(), peerTo.getURI() );
	myFrom.setTag( mytag );

	RFC3261::ToHeader myTo( peerFrom.getDisplayName(), peerFrom.getURI() );
	Param tag( "tag", peerFrom.getTag() );
	myTo.setTag( tag );

	p += myFrom.serialize( p, buflimit - p );
	p += myTo.serialize( p, buflimit - p );
	unsigned len = tag.getValue().getLength();
	this->toTag.set1( p-len, len );
	this->bytes.set2( buf, p );
}

}}	// namespace

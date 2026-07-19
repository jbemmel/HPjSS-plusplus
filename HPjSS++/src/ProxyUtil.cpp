#include "StdAfx.h"

#include "util/zlib.h"
#include "ProxyUtil.h"
#include "SIPStackImpl.h"	// calcAuthResponse
#include "Util.h"

namespace SIP { namespace Util { namespace Proxy {

bool
CHALLENGE::isAuthorized( SIPRequest &req, SIPTxPoint &tx, 
						AuthHandler &h, bool removePAH )
{
	return Util::isAuthorized( req, &tx, ch, h, 0, 
		removePAH ? (Util::E_REMOVE_HEADER|Util::E_AS_PROXY) : Util::E_AS_PROXY );
}

void
LOOP_CHECK::detectLoop( SIPRequest &req, SIPTxPoint &tx ) 
	throw (ParseException, BadRequest)
{
	assert( req.comesFromNetwork() );

	// ACKs for looped INVITEs are filtered by SIPTxPoint
	// (needed in particular when stateless forwarding was used)

	string ip = tx.getIPAddress();
	int port = tx.getPort();

	// Find the *topmost* via header that we might have added
	using RFC3261::ViaHeader;
	for ( ViaHeader* v = &req.getFirstViaHeader(); v; 
			v = (ViaHeader*) v->getNextSame(true)) {

		if (v->getHost().equalsIgnoreCase( ip ) 
			// XX assuming we always add it, even if default
			&& v->getPort() == port) {
			
			// For loop checking, we only hash the request URI and the top route
			// and the Call-ID (in case of hash clashes, a retry wont fail
			// twice). Could hash the Via branch, but tricky to find the right
			// one! (lc is added to next generated Via header, that branch is
			// not yet calculated at this point)
			//
			// Since our hash() function is a linear hash, we need to take special
			// care in mixing in the call-id
			//
			/// @todo still not 100% correct, if clash is in Route then salt needs to go there also
			//
			unsigned lc = req.getRequestURI().asString().hash( req.getCallIDHeader().getValue() );
			RFC3261::RouteHeader *topRoute = req.getFirstRouteHeader();
			
			//
			// Should perhaps not include Route that points to this element,
			// because then request with/without Route not seen as loop
			//
			if (topRoute) {
				// hash only host (case insensitive) and port
				const URI &u = topRoute->getURI();
				lc += u.getHost().hash_caseinsensitive() + u.getPort();
			}

			// add the logical id of the tx point where the req was received
			// could cache the hash value (or derive a string class, or use int)
			lc += tx.getLogicalID().hash();

			string lc2 = v->getParameter("lc");
			unsigned lc2u;
			if ( lc2.isValid() 
				&& ::sscanf( lc2.getChars(), "%8x", &lc2u ) == 1 
				&& (lc2u==lc)) 
			{
				// Stack will send this error response, @todo dedicated exception class for this case
				throw BadRequest( LOOP_DETECTED, "Loop Detected" );
			}

			// Put it in our generated via, in hex
			impl::Scan::utoa_hex( lc, buf );
			// ::sprintf( buf, "%08x", lc );
			break;
		}
	}
	
	// no loop detected
}

void
CHECK_MAX_FORWARDS::sendTooManyHops( SIPRequest &rq, SIPTxPoint &p ) 
	throw (ParseException)
{
	TraceEx( "Preparing to send TooManyHops" );
	G_SIPResponse tooManyHops( SIP::TOO_MANY_HOPS, rq );

	// Formulate diagnostic error body
	// Simple: message/sipfrag, as many Via headers as will fit
	// in 200 + Content Length
	
	RFC3261::ContentTypeHeader cth( "message/sipfrag" );
	tooManyHops.appendHeader( cth );
	RFC3261::ContentEncodingHeader enc("deflate");
	tooManyHops.appendHeader( enc );

#ifdef TOO_MANY_HOPS_BODY
	size_t len = 200 + rq.getBody().getLength();

	// Use 'deflate'
	char inbuf[ 1024 ];
	char* outbuf = (char*) ::alloca( len );

	z_stream zipstream;
	memset( &zipstream, 0, sizeof(zipstream) );
	zipstream.next_out = (Bytef*) outbuf;
	zipstream.next_in = (Bytef*) inbuf;
	zipstream.avail_out = len;

	// Use deflateInit2 to get gzip output instead of zlib, for Java
	int err = deflateInit2( &zipstream, Z_BEST_COMPRESSION,
		Z_DEFLATED, 15+16, 8, Z_DEFAULT_STRATEGY );
	assert( err==0 );
	int n = 0;

	// Start with request URI
	n += rq.getMethod().getAsCStr( &inbuf[n], sizeof(inbuf) - n );
	inbuf[n++] = ' ';
	n += rq.getRequestURI().serialize( &inbuf[n], sizeof(inbuf) - n );
	inbuf[n++] = ' ';
	n += rq.getSIPVersion().getAsCStr( &inbuf[n], sizeof(inbuf) - n );

	using RFC3261::ViaHeader;
	try {
		for (ViaHeader *v = (ViaHeader*) &rq.getFirstViaHeader(); v && (zipstream.avail_out > 20);
			v = (ViaHeader*) v->getNextSame(true)) {
			
			// could also call writeModified, and make comma-separated
			n += v->serialize( &inbuf[n], sizeof(inbuf) - n );
			zipstream.avail_in += n;
			err = deflate( &zipstream, Z_NO_FLUSH );
			n = 0;
		}
	} catch (NeedMoreBufferException &) {
		// OK, abort
		TraceEx( "Could not fit all Via headers" );
	}

	err = deflate( &zipstream, Z_FINISH );
	RFC3261::ContentLengthHeader cl( zipstream.total_out );
	tooManyHops.setBody( cl, string((char*)outbuf,zipstream.total_out) );
#endif

	p.sendResponse( tooManyHops );

#ifdef TOO_MANY_HOPS_BODY
	err = deflateEnd( &zipstream );
#endif
}

void
PROXY_REQUIRE_CHECK::checkRequire( SIPRequest &req, SIPTxPoint &p )
	throw (UnsupportedExtensionException,ParseException)
{
	using RFC3261::ProxyRequireHeader;
	for (ProxyRequireHeader *rh = (ProxyRequireHeader*) 
		req.getFirstHeader( H_PROXY_REQUIRE ); rh; 
		rh = (ProxyRequireHeader*) rh->getNextSame(true) ) {

		util::string unsupported = rh->firstNotIn( supportedFeatures );
		if ( unsupported.isValid() ) {
			throw UnsupportedExtensionException( unsupported );
		}
	}
}


}}}	// namespace

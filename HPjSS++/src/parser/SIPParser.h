#ifndef SIPPARSER_H
#define SIPPARSER_H

#include "RFC3261_Headers.h"

namespace SIP { namespace impl {

using namespace SIP;
using namespace SIP::RFC3261;

//
// Trade-off: memory (~500K) versus speed(~2x)
// on linux: unoptimized ~5x
//

// WinCE devices dont have much memory, select alternative parser
#ifdef _WIN32_WCE
#define USE_ALT_PARSER
#endif

#ifdef USE_ALT_PARSER
#define GETHTYPE impl::SIPParser::getHeaderType
#else
#define GETHTYPE impl::HeaderParser::getHeaderType
#endif

class SIPParser
{
	// actually: static member func of SIPParser
	typedef Header* (FASTCALL *parsemethod)( RxContext& m, const char *hname, const char* eol );
		/* throw (ParseException,BadRequest); gcc dont like this */

	static struct HTABLE {
		const char* headername;
		parsemethod method;
		int hlen;
		char shortname;			// == 0 if not exist, const but WinCE does not like that
		bool neededForProxy;	// If false, dont recognise it for proxy applications
	} headertable[END_OF_HEADERS+1];

	static const string methodtable[ END_OF_METHODS - START_OF_METHODS ];

public:

	static unsigned initialize( bool asProxy );
	static void deinitialize();

	static TOKEN parseMethod( const char** pmsg ) throw (ParseException);

	// same as parseMethod, but no whitespace after method. Used for CSeq and Allow
	static TOKEN parseMethodNoWS( const char** pmsg );

	static TOKEN parseMessage( RxContext& ctxt/*, unsigned interest = SIPMessage::ALL */ )
		throw (BadRequest,ParseException,InsufficientMemoryException);

	static TOKEN getHeaderType( const char** pmsg ) throw();

	static Header* parseHeader( RxContext& m ) 
		throw (ParseException,BadRequest,BadResponse);

	inline static string getMethodString( TOKEN m ) {

		assert( m > START_OF_METHODS && m < END_OF_METHODS );

		return methodtable[ m - (START_OF_METHODS+1) ];
	}

	inline static string getHeaderName( TOKEN t ) {

		assert( t <= END_OF_HEADERS );

		if ( t != END_OF_HEADERS ) {
			return string( headertable[t].headername + 2, headertable[t].hlen - 4 );
		} else {
			return string( headertable[t].headername, headertable[t].hlen - 1 );
		}
	}

	/**
	 * Writes '\\r' + '\\n' + hname + ':' + ' '
	 * @return number of bytes written
	 */
	static unsigned writeHeaderNameChars( TOKEN t, char to[], unsigned limit )
		throw (NeedMoreBufferException);

	inline static void setSerializedValue( Header &h, const string& ser ) {
		h.serialized = ser;
		int colon = ser.indexOf(':');
		h.valuestart = (colon>0) ? Header::skipWS( ser.getChars() + colon + 1 ) : "";		
		h.flags = (Header::FLAGS) (h.flags & ~Header::PARSED);
	}

private:
	static Header* FASTCALL done( RxContext& m, const char *hname, const char* eol );

	
	// catch methods used in header section
	static Header* FASTCALL invalidHeader( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL unknownHeader( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	// headers
	static Header* FASTCALL parseAccept( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAcceptEncoding( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAcceptLanguage( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAlertInfo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAllow( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAllowEvents( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAnswerMode( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAuthenticationInfo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAuthorization( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseCallID( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseCallInfo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseContact( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseContentDisposition( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseContentEncoding( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseContentLanguage( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseContentLength( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseContentType( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseCSeq( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseDate( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseDiversion( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseErrorInfo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseEvent( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseExpires( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseFrom( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseHistoryInfo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseInReplyTo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseIdentity( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseIdentityInfo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseJoin( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseMaxForwards( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseMinExpires( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseMIMEVersion( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseOrganization( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parsePriority( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parsePrivAnswerMode( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parsePrivacy( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseProxyAuthenticate( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseProxyAuthorization( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseProxyRequire( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseReason( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseRecordRoute( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseReplyTo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseRequire( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseRetryAfter( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseRoute( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseSIPETag( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseSIPIfMatch( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseServer( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseSubject( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseSubscriptionState( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseSupported( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseTimestamp( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseTo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseUnsupported( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseUserAgent( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseVia( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseWarning( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseWWWAuthenticate( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseP_AccessNetworkInfo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseP_AssertedIdentity( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseP_AssociatedURI( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseP_CalledPartyID( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseP_ChargingFunctionAddresses( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseP_ChargingVector( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseP_PreferredIdentity( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseP_VisitedNetworkID( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parsePath( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseServiceRoute( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseSessionExpires( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseMinSE( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseReferSub( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseReferTo( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseReferredBy( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseReplaces( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseRAck( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseRSeq( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseAcceptContact( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseRejectContact( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseRequestDisposition( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseTargetDialog( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	static Header* FASTCALL parseResourcePriority( RxContext& m, const char *hname, const char* eol ) throw (ParseException);
	static Header* FASTCALL parseAcceptResourcePriority( RxContext& m, const char *hname, const char* eol ) throw (ParseException);

	// members
	// static Trie trie;	// could be used for method or header recognition

	// tested: slower
	// static parsemethod getParseMethod( char** hname );
};

}}	// namespace

#endif

#include "StdAfx.h"

#include "SIPParser.h"
#include "SIPMessage.h"
#include "SIPResponse.h"

#include "RFC3261_HeadersImpl.h"
#include "RFC3265_Headers.h"
#include "RFC3325_Headers.h"
#include "RFC3841_Headers.h"
#include "RFC3903_Headers.h"
#include "RFC4028_Headers.h"

#include "HeaderParser.h"
#include "../transport/RxContext.h"
#include "Scan.h"

namespace SIP { 
namespace impl {

// can be Indexed by TOKEN, sorted alphabetically
// @see http://www.iana.org/assignments/sip-parameters
SIPParser::HTABLE SIPParser::headertable[END_OF_HEADERS+1] = {
  { "Invalid",                    invalidHeader           ,7, 0  , true },
  { "Unknown",                    unknownHeader           ,7, 0  , true },
                                                               
  { "\r\nAccept: ",               parseAccept             ,0, 0  , false},
  { "\r\nAccept-Contact: ",       parseAcceptContact      ,0, 'a', true},
  { "\r\nAccept-Encoding: ",      parseAcceptEncoding     ,0, 0  , false},
  { "\r\nAccept-Language: ",      parseAcceptLanguage     ,0, 0  , false},
  { "\r\nAccept-Resource-Priority: ", parseAcceptResourcePriority,0, 0  , false},
  { "\r\nAlert-Info: ",           parseAlertInfo          ,0, 0  , false},
  { "\r\nAllow: ",                parseAllow              ,0, 0  , false},
  { "\r\nAllow-Events: ",         parseAllowEvents        ,0, 'u', false},
  { "\r\nAnswer-Mode: ",          parseAnswerMode		  ,0, 0  , false},
  { "\r\nAuthentication-Info: ",  parseAuthenticationInfo ,0, 0  , false},
  { "\r\nAuthorization: ",        parseAuthorization      ,0, 0  , true},
  { "\r\nCall-ID: ",              parseCallID             ,0, 'i', true},
  { "\r\nCall-Info: ",            parseCallInfo           ,0, 0  , false},
  { "\r\nContact: ",              parseContact            ,0, 'm', false},
  { "\r\nContent-Disposition: ",  parseContentDisposition ,0, 0  , false},
  { "\r\nContent-Encoding: ",     parseContentEncoding    ,0, 'e', true},
  { "\r\nContent-Language: ",     parseContentLanguage    ,0, 0  , false},
  { "\r\nContent-Length: ",       parseContentLength      ,0, 'l', true},
  { "\r\nContent-Type: ",         parseContentType        ,0, 'c', false},
  { "\r\nCSeq: ",                 parseCSeq               ,0, 0  , true},
  { "\r\nDate: ",                 parseDate               ,0, 0  , false},
  { "\r\nDiversion: ",            parseDiversion          ,0, 0  , true},
  { "\r\nError-Info: ",           parseErrorInfo          ,0, 0  , false},
  { "\r\nEvent: ",                parseEvent              ,0, 'o', false},
  { "\r\nExpires: ",              parseExpires            ,0, 0  , true},
  { "\r\nFrom: ",                 parseFrom               ,0, 'f', true},
  { "\r\nHistory-Info: ",         parseHistoryInfo		  ,0, 0  , true},
  { "\r\nIdentity: ",             parseIdentity           ,0, 'y', true},
  { "\r\nIdentity-Info: ",        parseIdentityInfo       ,0, 'n', true},
  { "\r\nIn-Reply-To: ",          parseInReplyTo          ,0, 0  , false},
  { "\r\nJoin: ",				  parseJoin				  ,0, 0  , false},
  { "\r\nMax-Forwards: ",         parseMaxForwards        ,0, 0  , true},
  { "\r\nMin-Expires: ",          parseMinExpires         ,0, 0  , false},
  { "\r\nMin-SE: ",				  parseMinSE			  ,0, 0  , true},
  { "\r\nMIME-Version: ",         parseMIMEVersion        ,0, 0  , false},
  { "\r\nOrganization: ",         parseOrganization       ,0, 0  , false},

  /**
   * IMS headers
   */
  { "\r\nP-Access-Network-Info: ", parseP_AccessNetworkInfo , 0, 0  , true},
  { "\r\nP-Asserted-Identity: ",   parseP_AssertedIdentity  , 0, 0  , true},
  { "\r\nP-Associated-URI: ",      parseP_AssociatedURI     , 0, 0  , true},
  { "\r\nP-Called-Party-Id: ",     parseP_CalledPartyID     , 0, 0  , true},
  { "\r\nP-Charging-Function-Addresses: ", parseP_ChargingFunctionAddresses, 0, 0  , true},
  { "\r\nP-Charging-Vector: ",     parseP_ChargingVector    , 0, 0  , true},
  { "\r\nP-Preferred-Identity: ",  parseP_PreferredIdentity , 0, 0  , true},
  { "\r\nP-Visited-Network-ID: ",  parseP_VisitedNetworkID  , 0, 0  , true},

  { "\r\nPath: ",				  parsePath               ,0, 0  , true},	// Proxy: add/remove
  { "\r\nPriority: ",             parsePriority           ,0, 0  , true},
  { "\r\nPriv-Answer-Mode: ",     parsePrivAnswerMode	  ,0, 0  , false},
  { "\r\nPrivacy: ",              parsePrivacy            ,0, 0  , true},
  { "\r\nProxy-Authenticate: ",   parseProxyAuthenticate  ,0, 0  , true},
  { "\r\nProxy-Authorization: ",  parseProxyAuthorization ,0, 0  , true},
  { "\r\nProxy-Require: ",        parseProxyRequire       ,0, 0  , true},
  { "\r\nRAck: ",                 parseRAck               ,0, 0  , false},
  { "\r\nReason: ",               parseReason             ,0, 0  , false},
  { "\r\nRecord-Route: ",         parseRecordRoute        ,0, 0  , true},
  { "\r\nRefer-Sub: ",            parseReferSub           ,0, 0  , false},
  { "\r\nRefer-To: ",             parseReferTo            ,0, 'r', false},
  { "\r\nReferred-By: ",          parseReferredBy         ,0, 'b', false},
  { "\r\nReject-Contact: ",       parseRejectContact      ,0, 'j', true},
  { "\r\nReplaces: ",             parseReplaces           ,0, 0  , false},
  { "\r\nReply-To: ",             parseReplyTo            ,0, 0  , false},
  { "\r\nRequest-Disposition: ",  parseRequestDisposition ,0, 'd', true},
  { "\r\nRequire: ",              parseRequire            ,0, 0  , false},
  { "\r\nResource-Priority: ",    parseResourcePriority   ,0, 0  , true},
  { "\r\nRetry-After: ",          parseRetryAfter         ,0, 0  , false},
  { "\r\nRoute: ",                parseRoute              ,0, 0  , true},
  { "\r\nRSeq: ",                 parseRSeq               ,0, 0  , false},
  { "\r\nServer: ",               parseServer             ,0, 0  , false},
  { "\r\nService-Route: ",        parseServiceRoute       ,0, 0  , false},
  { "\r\nSession-Expires: ",      parseSessionExpires     ,0, 'x', true},
  { "\r\nSIP-ETag: ",             parseSIPETag            ,0, 0  , false},
  { "\r\nSIP-If-Match: ",         parseSIPIfMatch         ,0, 0  , false},
  { "\r\nSubject: ",              parseSubject            ,0, 's', false},
  { "\r\nSubscription-State: ",   parseSubscriptionState  ,0, 0  , false},
  { "\r\nSupported: ",            parseSupported          ,0, 'k', true},
  { "\r\nTarget-Dialog: ",        parseTargetDialog       ,0, 0  , false},
  { "\r\nTimestamp: ",            parseTimestamp          ,0, 0  , false},
  { "\r\nTo: ",                   parseTo                 ,0, 't', true},
  { "\r\nUnsupported: ",          parseUnsupported        ,0, 0  , true},
  { "\r\nUser-Agent: ",           parseUserAgent          ,0, 0  , false},
  { "\r\nVia: ",                  parseVia                ,0, 'v', true},
  { "\r\nWarning: ",              parseWarning            ,0, 0  , false},
  { "\r\nWWW-Authenticate: ",     parseWWWAuthenticate    ,0, 0  , true},

  /**
   * end-of-headers entry (@todo not needed anymore?)
   */
  { "\r\n\r\n",                   done                    ,0, 0  , true },
};

// As a less memory-intensive alternative: table to look up first header token
// starting with a given character, then simply iterate until found
static unsigned char firstToken[256] = {  
  0,0,0,0,0,0,0,0,0,0,END_OF_HEADERS,0,0,END_OF_HEADERS,0,0,  // 0x00-0x0F
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,  // 'A'=0x41, 'a'=0x61
  0,H_ACCEPT,0,H_CALL_ID,H_DATE,H_ERROR_INFO,H_FROM,
    0,H_HISTORY_INFO,H_IDENTITY,H_JOIN,0,0,H_MAX_FORWARDS,0,H_ORGANIZATION,
    H_PRIORITY,0,H_RACK,H_SERVER,H_TARGET_DIALOG,
    H_UNSUPPORTED,H_VIA,H_WARNING,0,0,0,0,0,0,0,0,
  0,H_ACCEPT,0,H_CALL_ID,H_DATE,H_ERROR_INFO,H_FROM,
    0,H_HISTORY_INFO,H_IDENTITY,H_JOIN,0,0,H_MAX_FORWARDS,0,H_ORGANIZATION,
    H_PACCESSNETWORKINFO,0,H_RACK,H_SERVER,H_TARGET_DIALOG,
    H_UNSUPPORTED,H_VIA,H_WARNING,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
};

static /* TOKEN */ unsigned char shortforms[256] = {  
  0,0,0,0,0,0,0,0,0,0,END_OF_HEADERS,0,0,END_OF_HEADERS,0,0,  // 0x00-0x0F
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,  
  0,H_ACCEPT_CONTACT,H_REFERRED_BY,H_CONTENT_TYPE,H_REQUEST_DISPOSITION,H_CONTENT_ENCODING,H_FROM,  // 'A'=0x41, 
  0,0,H_CALL_ID,H_REJECT_CONTACT,H_SUPPORTED,H_CONTENT_LENGTH,H_CONTACT,H_IDENTITY_INFO,H_EVENT,
  0,0,H_REFER_TO,H_SUBJECT,H_TO,H_ALLOW_EVENTS,H_VIA,0,H_SESSION_EXPIRES,H_IDENTITY,0,0,0,0,0,0,
  0,H_ACCEPT_CONTACT,H_REFERRED_BY,H_CONTENT_TYPE,H_REQUEST_DISPOSITION,H_CONTENT_ENCODING,H_FROM,
  0,0,H_CALL_ID,H_REJECT_CONTACT,H_SUPPORTED,H_CONTENT_LENGTH,H_CONTACT,H_IDENTITY_INFO,H_EVENT, // 'a'=0x61
  0,0,H_REFER_TO,H_SUBJECT,H_TO,H_ALLOW_EVENTS,H_VIA,0,H_SESSION_EXPIRES,H_IDENTITY,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
};

const string
SIPParser::methodtable[ END_OF_METHODS - START_OF_METHODS ] = {
	"SIP/2.0",	// M_RESPONSE, note hardcoded version
	"ACK",		// M_ACK,	
	"BYE",		// M_BYE,
	"CANCEL",	// M_CANCEL,
	"INFO",		// M_INFO,
	"INVITE",	// M_INVITE,
	"MESSAGE",	// M_MESSAGE,
	"NOTIFY",	// M_NOTIFY
	"OPTIONS",	// M_OPTIONS,
	"PRACK",	// M_PRACK,
	"PUBLISH",	// M_PUBLISH,
	"REFER",	// M_REFER, 
	"REGISTER",	// M_REGISTER,
	"SUBSCRIBE",// M_SUBSCRIBE,
	"UPDATE"	// M_UPDATE	
};

// Memory-efficient alternative, about 50% slower
// static 
TOKEN 
SIPParser::getHeaderType( const char** pmsg ) throw()
{
  register const unsigned char *buf = (const unsigned char *) *pmsg;
  

  // Check for shortform first, this catches EoH too
  register char secondChar = buf[1];
  if ( secondChar == ':' || secondChar <= ' ' ) {
  
    // Most common case is ':' (for response to our own request)  
    if (secondChar==':' || secondChar=='\n') {
      *pmsg = (char*) buf+2;  // point after colon
      return (TOKEN) shortforms[ *buf ];
    } else {
      TOKEN t = (TOKEN) shortforms[ *buf ];
      while ( *++buf==' ' || *buf=='\t' );  // skip until ':'
      *pmsg = (char*) ++buf;  // point after colon
      return t;
    }
  }
  
  // '-' == 0x2D does not change by ORing with 0x20 to make lower case
  register char firstChar = *buf | 0x20;
  unsigned char index = firstToken[ *buf ];
  string hname = SIPParser::getHeaderName( (TOKEN) index );
  do {
    if ( !Scan::isTokenchar[ buf[hname.getLength()] ] && hname.equalsIgnoreCaseN( (char*) buf ) ) {
		if (index != END_OF_HEADERS) {
			buf += hname.getLength(); // Find colon if header
			while (*buf == ' ' || *buf=='\t') ++buf;
		} else {
			*pmsg = (char*) buf /* +2 */;     // point at CRLF before start of body
			return END_OF_HEADERS;
		}
		*pmsg = (char*) ++buf;  // point after ':' or ' ' (methods)
		return (TOKEN) index;
	}
    hname = SIPParser::getHeaderName( (TOKEN) ++index );
  } while ( (hname.getChars()[0] | 0x20) == firstChar );

  return T_UNKNOWN;
}

unsigned
SIPParser::initialize( bool asProxy )
{
  unsigned mem = 0;

#ifndef USE_ALT_PARSER
  mem = HeaderParser::initialize(); 
#endif

  // a table of long, short names & parse methods for each
  for ( unsigned t = (T_UNKNOWN+1); t <= END_OF_HEADERS; ++t ) {
    // trie.addMethod( headertable[h].headername, headertable[h].method );
    
    // Fill in length of string, including leading "\r\n" and trailing ": "
    headertable[t].hlen = (int) ::strlen( headertable[t].headername );

	if ( asProxy && !headertable[t].neededForProxy ) continue;

#ifndef USE_ALT_PARSER
    string name = getHeaderName( (TOKEN) t );
#ifdef USE_SSE2
    mem += HeaderParser::put( name, (TOKEN) t,
    		t<END_OF_HEADERS?headertable[t+1].headername + 2 : 0 );
    
    if ( headertable[t].shortname ) {
		mem += HeaderParser::put(
			util::string( &headertable[t].shortname, 1), (TOKEN) t, 0 );
    }
#else
    mem += HeaderParser::put( name, (TOKEN) t );
    if ( headertable[t].shortname ) {
    	mem += HeaderParser::put(
    			util::string( &headertable[t].shortname, 1), (TOKEN) t );
    }
#endif	// USE_SSE2
#endif	// USE_ALT_PARSER
  }

  // test
  // const char *st = "INVITE ";
  // TOKEN tk = HeaderParser::getHeaderType( &st );

  return mem;
}

void
SIPParser::deinitialize()
{
#ifndef _WIN32_WCE
  HeaderParser::deinitialize();
#endif
}

// static 
inline TOKEN 
SIPParser::parseMethod( const char** pmsg ) throw (ParseException)
{
	// p is aligned
	const char* p = *pmsg;
		
	switch ( *p )
	{
	case 'A':
		if ( EQ4(p,'A','C','K',' ') ) {
			*pmsg = p + 4;
			return M_ACK;
		}
		break;

	case 'B':
		if ( EQ4(p,'B','Y','E',' ') ) {
			*pmsg = p + 4;
			return M_BYE;
		}
		break;

	case 'C':
		if ( EQ7(p,'C','A','N','C','E','L',' ') ) {
			*pmsg = p + 7;
			return M_CANCEL;
		} 
		break;

	case 'I':
		if ( EQ7(p,'I','N','V','I','T','E',' ') ) {
			*pmsg = p + 7;
			return M_INVITE;
		} else if ( EQ5( p, 'I', 'N', 'F', 'O', ' ' ) ) {
			*pmsg = p + 5;
			return M_INFO;
		}
		break;

	case 'M':	// MESSAGE
		if ( EQ8(p,'M','E','S','S','A','G','E',' ') ) {
			*pmsg = p + 8;
			return M_MESSAGE;
		} 
		break;

	case 'N':	// NOTIFY
		if ( EQ7(p,'N','O','T','I','F','Y',' ') ) {
			*pmsg = p + 7;
			return M_NOTIFY;
		} 
		break;

	case 'O':	// OPTIONS
		if ( EQ8(p,'O','P','T','I','O','N','S',' ') ) {
			*pmsg = p + 8;
			return M_OPTIONS;
		} 
		break;

	case 'P':	// PUBLISH or PRACK
		if ( EQ8(p,'P','U','B','L','I','S','H',' ') ) {
			*pmsg = p + 8;
			return M_PUBLISH;
		} else if ( EQ6(p,'P','R','A','C','K',' ') ) {
			*pmsg = p + 6;
			return M_PRACK;
		} 
		break;

	case 'R':	// REFER or REGISTER
		if ( EQ8(p,'R','E','G','I','S','T','E','R') && p[8]==' ') {
			*pmsg = p + 9;
			return M_REGISTER;
		} else if ( EQ6(p,'R','E','F','E','R',' ') ) {
			*pmsg = p + 6;
			return M_REFER;
		}
		break;

	case 'S':
		if ( EQ8(p,'S','U','B','S','C','R','I','B') && EQ2(p+8,'E',' ') ) {
			*pmsg = p + 10;
			return M_SUBSCRIBE;
		}
		break;

	case 'U':	// UPDATE
		if ( EQ7(p,'U','P','D','A','T','E',' ') ) {
			*pmsg = p + 7;
			return M_UPDATE;
		} 
		break;

	}
	LOG( E_LEVEL_WARNING, E_MESSAGE, "Unknown method: '%.10s(...)'", p );
	while (Scan::isTokenchar[ (u8) *p ]) ++p;
	if ( *p==' ' && (p > *pmsg) ) {
		*pmsg = p + 1;	// after ' '
	} else throw ParseException( "Invalid method token" );

	return M_UNKNOWN_METHOD;
}

// static 
TOKEN 
SIPParser::parseMethodNoWS( const char** pmsg )
{
	const char* p = *pmsg;
		
	switch ( *p )
	{
	case 'A':
		if ( EQ3(p,'A','C','K') ) {
			*pmsg = p + 3;
			return M_ACK;
		}
		break;

	case 'B':
		if ( EQ3(p,'B','Y','E') ) {
			*pmsg = p + 3;
			return M_BYE;
		}
		break;

	case 'C':
		if ( EQ6(p,'C','A','N','C','E','L') ) {
			*pmsg = p + 6;
			return M_CANCEL;
		} 
		break;

	case 'I':
		if ( EQ6(p,'I','N','V','I','T','E') ) {
			*pmsg = p + 6;
			return M_INVITE;
		} else if ( EQ4( p, 'I', 'N', 'F', 'O' ) ) {
			*pmsg = p + 4;
			return M_INFO;
		}
		break;

	case 'M':	// MESSAGE
		if ( EQ7(p,'M','E','S','S','A','G','E') ) {
			*pmsg = p + 7;
			return M_MESSAGE;
		} 
		break;

	case 'N':	// NOTIFY
		if ( EQ6(p,'N','O','T','I','F','Y') ) {
			*pmsg = p + 6;
			return M_NOTIFY;
		} 
		break;

	case 'O':	// OPTIONS
		if ( EQ7(p,'O','P','T','I','O','N','S') ) {
			*pmsg = p + 7;
			return M_OPTIONS;
		} 
		break;

	case 'P':	// PUBLISH or PRACK
		if ( EQ7(p,'P','U','B','L','I','S','H') ) {
			*pmsg = p + 7;
			return M_PUBLISH;
		} else if ( EQ5(p,'P','R','A','C','K') ) {
			*pmsg = p + 5;
			return M_PRACK;
		} 
		break;

	case 'R':	// REFER or REGISTER
		if ( EQ8(p,'R','E','G','I','S','T','E','R')) {
			*pmsg = p + 8;
			return M_REGISTER;
		} else if ( EQ5(p,'R','E','F','E','R') ) {
			*pmsg = p + 5;
			return M_REFER;
		}
		break;

	case 'S':
		if ( EQ8(p,'S','U','B','S','C','R','I','B') && p[8]=='E' 
			&& !Scan::isTokenchar[ (u8) p[9] ] ) {
			*pmsg = p + 9;
			return M_SUBSCRIBE;
		}
		break;

	case 'U':	// UPDATE
		if ( EQ6(p,'U','P','D','A','T','E') ) {
			*pmsg = p + 6;
			return M_UPDATE;
		} 
		break;

	}
	LOG( E_LEVEL_WARNING, E_MESSAGE, "Unknown method parsed: %.*s", 10, p );
	return M_UNKNOWN_METHOD;
}

TOKEN
SIPParser::parseMessage( RxContext& ctxt ) 
	throw (BadRequest,ParseException,InsufficientMemoryException)
{
	assert( ctxt.state == Context::S_DONE_RX );
	LOG( E_LEVEL_TRACE, E_MESSAGE | E_LOG_DEBUG, "parseMessage: %.32s[...]", ctxt.parsedUntil );

#ifdef USE_SSE4
	const __m128i newline = _mm_set_epi8( 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, '\n' );
	const int mode = _SIDD_UBYTE_OPS | _SIDD_CMP_EQUAL_ANY | _SIDD_LEAST_SIGNIFICANT;

	unsigned int index;
	const char* m = ctxt.parsedUntil;
	do {
		index = _mm_cmpistri( newline, * reinterpret_cast<const __m128i *>(m), mode );
		m += 16;
	} while ( index==16 );
	const char* eol = m - 16 + index;
	m = eol + 1 - 16;	// start 16 bytes before

/*
	const uintptr_t alignmask = ((-1L)<<4);	// 16-byte aligned
	const char* m = ctxt.parsedUntil;
	__m128i *p = (__m128i*) (((uintptr_t)m)&alignmask);	// align, may point before msg
	int index = _mm_cmpistri( *p, newline, mode );
	if ( index<16 ) {
		index -= ((uintptr_t)m)&0xF;	// found '\n'; fix alignment
		if ( index<0 ) index = 16;		// found in invalid region
	}

	while ( index==16 ) {
		index = _mm_cmpistri( p[1], newline, mode );
		++p;
	}
	const char* eol = ((const char*)p) + index;
*/
#elif defined(USE_SSE2)
	const uintptr_t alignmask = ((-1L)<<4);	// 16-byte aligned
	const char* m = ctxt.parsedUntil;
	__m128i *p = (__m128i*) (((uintptr_t)m)&alignmask);	// align, may point before msg
	__m128i eols = _mm_set1_epi8('\n');   // look for newline character
	__m128i r = _mm_cmpeq_epi8( *p, eols );

	// only lower 16 bits, rest 0
	unsigned foundbits = _mm_movemask_epi8(r);
	foundbits &= (0xFFFFFFFF) << (((uintptr_t)m)&0xF);	// mask out hits before *msg

	while ( foundbits == 0 )
	{
		r = _mm_cmpeq_epi8( p[1], eols );
		foundbits = _mm_movemask_epi8(r);
		++p;
	}

	unsigned int index = bsf(foundbits);	// 0..15
	const char* eol = ((const char*)p) + index;

#else
	const char* eol = Scan::findEOL( ctxt.parsedUntil );
#endif

	// over 50% of the time, it is a response... (allow case insensitive token)
	TOKEN t;
	if ( EQ4I(ctxt.parsedUntil,'S','I','P','/') ) {
		ctxt.parsedUntil += 4;	// point after '/' in "SIP/2.0 "
		ctxt.msg = new (ctxt.alloc(sizeof(SIPResponse))) SIPResponse( ctxt, eol );
		t = M_RESPONSE;
	} else {
		t = parseMethod( &ctxt.parsedUntil );
		ctxt.msg = new (ctxt.alloc(sizeof(SIPRequest))) SIPRequest( t, ctxt, eol );
	}

	// Tested: about 10% better performance than SSE2 version below
	// Might be possible to get higher performance using aligned memory access
	// and low-level asm to optimize check/flag jumps
	//
#ifdef USE_SSE4
	const char* hdrstart = eol + 1;
	for (;;) {

		do {
			// Currently using misaligned reads; align like SSE2 better?
			index = _mm_cmpistri( newline, reinterpret_cast<const __m128i *>(m)[1], mode );
			if RARELY( index<16 ) { m+=16; break; }
			index = _mm_cmpistri( newline, reinterpret_cast<const __m128i *>(m)[2], mode );
			if RARELY( index<16 ) { m+=32; break; }
			index = _mm_cmpistri( newline, reinterpret_cast<const __m128i *>(m)[3], mode );
			m += 48;
		} while ( index==16 );

		m += index;				// points at '\n' character
		const char c = m[1];	// check next char
		if LIKELY( c != ' ' && c != '\t') {	// skip continuations
			  // fprintf( stderr, "\nHeader: %.*s", m - hdrstart - 1, hdrstart );
			  ctxt.parsedUntil = hdrstart;	// XX suboptimal passing around?
			  headertable[ GETHTYPE( &ctxt.parsedUntil ) ].method( ctxt, hdrstart, m );
			  hdrstart = m + 1;
			  if RARELY( c == '\r' ) {	// end-of-headers CRLFCRLF
				  ctxt.parsedUntil = hdrstart;
				  return t;
			  }
		}
		m -= 15;	// compensate for [1] indexing in loop (-16), skip '\n' (+1)
	}
#elif defined(USE_SSE2)
	const char* hdrstart = eol + 1;

	// Deal with any headers < 16 bytes right after first line!
	foundbits >>= (index+1);
	if RARELY( foundbits ) goto check_bits;

	for (;;) {
		do {
			assert( ctxt.inMsgBuf( (char*) p) );

			r = _mm_cmpeq_epi8( p[1], eols );
			foundbits = _mm_movemask_epi8(r);
			if ( foundbits!=0 ) { p+=1; break; }
			r = _mm_cmpeq_epi8( p[2], eols );
			foundbits = _mm_movemask_epi8(r);
			if ( foundbits!=0 ) { p+=2; break; }
			r = _mm_cmpeq_epi8( p[3], eols );
			foundbits = _mm_movemask_epi8(r);
			p += 3;
		} while ( foundbits==0 );
		eol = (const char*) p;
check_bits:
		do {
			index = bsf(foundbits);
			eol += index + 1;	// point after '\n' character
			if LIKELY(*eol!=' ' && *eol!='\t') {	// skip continuations
				// fprintf( stderr, "\nmask=%x index=%d Header: %.*s next=%.10s", foundbits, index, eol - hdrstart - 2, hdrstart, eol );
				ctxt.parsedUntil = hdrstart;
				headertable[ GETHTYPE( &ctxt.parsedUntil ) ].method( ctxt, hdrstart, eol-1 );
				// Not checking following '\n' here ( RxContext puts '\0' )
				if RARELY( *eol == '\r' ) { // end-of-headers, double CRLF
					ctxt.parsedUntil = eol;
					return t;
				}
				hdrstart = eol;	// move to next hdr
			}
			foundbits >>= (index+1);	// shift by 1..16
		} while ( foundbits );
	}
#else
	return t;
#endif
}

Header*
SIPParser::invalidHeader( RxContext& m, const char *hname, const char* eol ) throw (ParseException)
{
	LOG( E_LEVEL_WARNING, E_MESSAGE | E_LOG_DEBUG, "Invalid headername found: %.*s", eol-hname, hname );
	throw ParseException( "Invalid header name" );
}

// static FASTCALL 
Header*
SIPParser::unknownHeader( RxContext& m, const char *hname, const char* eol ) throw (ParseException)
{
	// throw ParseException( "Invalid headername" );
	assert( hname < m.endOfMessage() );
	LOG( E_LEVEL_WARNING, E_MESSAGE | E_LOG_DEBUG,
			"Unknown header found: %.*s", eol-hname, hname );

	// Validity already checked by HeaderParser, parsedUntil points after ':'
/*
	const char* p = hname;
	while ( Scan::isTokenchar[ (u8) *p] ) ++p;
	while ( Scan::isLWS[ (u8) *p] ) ++p;
	if (*p!=':') {

		// This commonly happens twice: once when parsing a request, and then again when
		// trying to send a 'badrequest' response
		// Could throw a different exception to avoid the latter, but in any case fixup
		// parsedUntil, as otherwise the second time it has progressed +1
		--m.parsedUntil;

		int ofs = (int) (p - m.startOfMessage());
		LOG( E_LEVEL_TRACE, E_MESSAGE, "Invalid header at message offset %u; hname=%p eol=%p context=%.*s",
			ofs, hname, eol, eol-hname+10, hname );
		// XX May also be that CRLFCRLF is missing -> need to correct m.parsedUntil then!
		throw ParseException( "Invalid header (missing ':')" );
	}
	m.parsedUntil = ++p;
*/
	class UnknownHeader : public Header
	{	
		virtual unsigned writeModified( char to[], int limit ) const 
			throw (NeedMoreBufferException) { return 0; }

	public:
		inline UnknownHeader( RxContext &c, const char* hname ) 
			: Header( T_UNKNOWN,c,hname) {}

		// to keep VCE happy
		inline void operator delete( void*, SIPMessage &msg ) {}
		inline void operator delete( void* ) {}
	};

	UnknownHeader *unknown = new (*m.msg) UnknownHeader( m, hname );
	return unknown->init(m,eol);
}

// Only needed when USE_SSE2 and USE_SSE4 are not set
Header*
SIPParser::parseHeader( RxContext& m ) 
	throw (ParseException,BadRequest,BadResponse) 
{
  const char* hname = m.parsedUntil;
  register TOKEN t = GETHTYPE( &m.parsedUntil );
  return headertable[ t ].method( m, hname, Scan::findEOL(hname) );   // 'm.parsedUntil' is updated
}

// Macro for common parser methods
#define PARSEHEADER_N(T,N) \
  Header* SIPParser::parse##T( RxContext& m, const char* hname, const char* eol ) throw (ParseException) \
{ register N::T##Header *h = new (*m.msg) N::T##Header(m,hname); \
  return h->init(m,eol); }

#define PARSEHEADER(T) PARSEHEADER_N(T,RFC3261)

#define PARSEMULTIHEADER_N(T,N) \
  Header* SIPParser::parse##T( RxContext& m, const char* hname, const char* eol ) throw (ParseException) \
{ N::T##Header *first = new (*m.msg) N::T##Header(m,hname); \
  register N::T##Header *h = first; \
  while ( h->initMulti(m,eol) ) { h = new (*m.msg) N::T##Header(m,m.parsedUntil); } \
  return first; }

#define PARSEMULTIHEADER(T) PARSEMULTIHEADER_N(T,RFC3261)

//PARSEMULTIHEADER(Accept)
PARSEHEADER(Accept)			// MULTI
PARSEHEADER(AcceptEncoding)	// MULTI
PARSEHEADER(AcceptLanguage)	// MULTI
PARSEHEADER(Allow)	// MULTI eat it up as one (much more efficient)
PARSEMULTIHEADER_N(AllowEvents,RFC3265)
PARSEMULTIHEADER(AlertInfo)
PARSEHEADER(Authorization)
PARSEHEADER(AuthenticationInfo)   // "," separated, but special
PARSEHEADER(CallID)
PARSEMULTIHEADER(CallInfo)
PARSEMULTIHEADER(Contact)
PARSEHEADER(ContentDisposition)
PARSEHEADER(ContentEncoding)	// MULTI
PARSEHEADER(ContentLanguage)	// MULTI
PARSEHEADER(ContentLength)
PARSEHEADER(ContentType)
PARSEHEADER(CSeq)
PARSEHEADER(Date)
PARSEMULTIHEADER(ErrorInfo)
PARSEHEADER_N(Event, RFC3265)
PARSEHEADER(Expires)
PARSEHEADER(From)
PARSEHEADER(InReplyTo)	// Multi header, but then API can only return first call-id
PARSEHEADER_N(Join,RFC3911)
PARSEHEADER(MaxForwards)
PARSEHEADER(MIMEVersion)
PARSEHEADER(MinExpires)
PARSEHEADER(Organization)
PARSEHEADER(Priority)
PARSEHEADER_N(Privacy,RFC3323)	// MULTI
PARSEHEADER(ProxyAuthenticate)
PARSEHEADER(ProxyAuthorization)
//PARSEMULTIHEADER(ProxyRequire)
PARSEHEADER(ProxyRequire)
PARSEHEADER_N(Reason, RFC3326)
PARSEHEADER_N(RSeq, RFC3262)
PARSEHEADER_N(RAck, RFC3262)
PARSEMULTIHEADER(RecordRoute)
PARSEHEADER(ReplyTo)
//PARSEMULTIHEADER(Require)
PARSEHEADER(Require)
PARSEHEADER(RetryAfter)
PARSEMULTIHEADER(Route)
PARSEHEADER(Server)
PARSEHEADER_N(SIPETag,RFC3903)
PARSEHEADER_N(SIPIfMatch,RFC3903)
PARSEHEADER(Subject)
PARSEHEADER_N(SubscriptionState,RFC3265)
// PARSEMULTIHEADER(Supported)
PARSEHEADER(Supported)
PARSEHEADER(Timestamp)
PARSEHEADER(To)
//PARSEMULTIHEADER(Unsupported)
PARSEHEADER(Unsupported)
PARSEHEADER(UserAgent)
PARSEMULTIHEADER(Via)
PARSEMULTIHEADER(Warning)
PARSEHEADER(WWWAuthenticate)

// IMS headers
PARSEMULTIHEADER_N(P_AssertedIdentity,RFC3325)
PARSEMULTIHEADER_N(P_PreferredIdentity,RFC3325)
PARSEHEADER_N(P_AccessNetworkInfo,RFC3455)
PARSEMULTIHEADER_N(P_AssociatedURI,RFC3455)
PARSEHEADER_N(P_CalledPartyID,RFC3455)
PARSEHEADER_N(P_ChargingFunctionAddresses,RFC3455)
PARSEHEADER_N(P_ChargingVector,RFC3455)
PARSEMULTIHEADER_N(P_VisitedNetworkID,RFC3455)

PARSEMULTIHEADER_N(Path,RFC3327)

PARSEMULTIHEADER_N(ServiceRoute,RFC3608)

PARSEHEADER_N(SessionExpires,RFC4028)
PARSEHEADER_N(MinSE,RFC4028)

PARSEHEADER_N(Replaces,RFC3891)
PARSEHEADER_N(ReferredBy,RFC3892)
PARSEHEADER_N(ReferTo,RFC3515)
PARSEHEADER_N(ReferSub,RFC4488)

PARSEHEADER_N(TargetDialog,RFC4538)

// All treated as single headers (token list)
PARSEHEADER_N(AcceptContact,RFC3841)
PARSEHEADER_N(RejectContact,RFC3841)
PARSEHEADER_N(RequestDisposition,RFC3841)

PARSEMULTIHEADER_N(Diversion,draft_Diversion)
PARSEMULTIHEADER_N(HistoryInfo,RFC4244)

// RFC4412
PARSEHEADER_N(ResourcePriority,RFC4412)
PARSEHEADER_N(AcceptResourcePriority,RFC4412)

// RFC4474
PARSEHEADER_N(Identity,RFC4474)
PARSEHEADER_N(IdentityInfo,RFC4474)

// RFCxxxx
PARSEHEADER_N(AnswerMode,RFCxxxx)
PARSEHEADER_N(PrivAnswerMode,RFCxxxx)

// TODO: Not needed anymore
Header*
SIPParser::done( RxContext& m, const char* eoh, const char* eol )
{
  // make parsedUntil point to second CRLF of eoh
  m.parsedUntil = eoh;
  return 0;       // stop parsing headers
}

/**
 * Writes '\\r' + '\\n' + hname + ':' + ' '
 * @return number of bytes written
 */
// static
unsigned
SIPParser::writeHeaderNameChars( TOKEN t, char to[], unsigned limit )
	throw (NeedMoreBufferException)
{

	// Also use this to write method names
	if ( t > START_OF_METHODS ) {
		int n = getMethodString(t).getAsCStr( to, limit );
		to[n] = ' ';
		return n+1;
	}

	// could make use of shortnames configurable
#ifndef DONT_GENERATE_SHORT_HEADERS
	if ( headertable[t].shortname ) {	// note: SIPp does not support this well
		if ( 4 <= limit ) {
			*to++ = '\r';
			*to++ = '\n';
			*to++ = headertable[t].shortname;
			*to++ = ':';
			return 4;
		}
	} else
#endif
	{
		unsigned len = headertable[t].hlen;
		if (len<=limit) {
			::memcpy( to, headertable[t].headername, len );
			return len;
		}
	}
	throw NeedMoreBufferException();
}

// tested: slower than trie
/*
parsemethod 
SIPParser::getParseMethod( char** msg )
{
  register char* m = *msg;
  switch (*m++)
  {
  // Call-ID, CSeq, Content-Length
  case 'C': case 'c':
    switch (*m++) {
      // Call-ID
      case 'A': case 'a':
        if (*m++=='l'||*m=='L') {
          if (*m++=='l'||*m=='L') {
            if (*m++=='-') {
              if (*m++=='I'||*m=='i') {
                if (*m++=='D'||*m=='d') {
                  if ((*m++==':') || *m==' ' || *m=='\t') { *msg=m; return parseCallID; }
                }
              }
            }
          }
        }
        goto unknown;

      // Contact, Content-Length, Content-Type
      case 'O': case 'o':
        if (strnicmp(m, "ntact", 5)==0) {
          m+=5;
          if ((*m==':') || *m==' ' || *m=='\t') { *msg=m; return parseContact; }
        } else if (strnicmp(m, "ntent-Length", 12)==0) {
          m+=12;
          if ((*m==':') || *m==' ' || *m=='\t') { *msg=m; return parseContentLength; }
        } else if (strnicmp(m, "ntent-Type", 10)==0) {
          m+=10;
          if ((*m==':') || *m==' ' || *m=='\t') { *msg=m; return parseContentType; }
        }
        goto unknown;

      // CSeq
      case 'S': case 's':
        if (*m++=='e'||*m=='E') {
          if (*m++=='q'||*m=='Q') {
            if ((*m++==':') || *m==' ' || *m=='\t') { *msg=m; return parseCSeq; }
          }
        }
        goto unknown;
      case ' ': case '\t': case ':':
        { *msg=m; return parseContentType; }  // short form Content-Type
    }
    break;


  // From
  case 'F': case 'f':
    switch (*m++) {
      case 'R': case 'r':
        if (*m++=='o'||*m=='O') {
          if (*m++=='m'||*m=='M') {
            if ((*m++==':') || *m==' ' || *m=='\t') { *msg=m; return parseFrom; }
          }
        }
        goto unknown;
      case ' ': case '\t': case ':':
        { *msg=m; return parseFrom; } // short form
    }
    break;

  // Content-Length, short form
  case 'L': case 'l':
    if ((*m++==':') || *m==' ' || *m=='\t') { *msg=m; return parseContentLength; }
    break;

  case 'M': case 'm':
    if (strnicmp(m,"ax-Forwards",11)==0) {
      m+=11;
      if ((*m==':') || *m==' ' || *m=='\t') { *msg=m; return parseMaxForwards; }
    }
    break;

  // To
  case 'T': case 't':
    switch (*m++) {
      case 'O': case 'o':
        if ((*m++==':') || *m==' ' || *m=='\t') { *msg=m; return parseTo; }
        goto unknown;
      case ' ': case '\t': case ':':
        { *msg=m; return parseTo; } // short form
    }
    break;

  // Via
  case 'V': case 'v':
    switch (*m++) {
      case 'i': case 'I':
        if (*m++=='a'||*m=='A') {
          if ((*m++==':') || *m==' ' || *m=='\t') { *msg=m; return parseVia; }
        }
        goto unknown;
      case ' ': case '\t': case ':':
        { *msg=m; return parseVia; }  // short form
    }
    break;

  // CRLF
  case '\r':
    *msg = m+2;
    return done;
  }

unknown:
  return unknownHeader;
}
*/

}}

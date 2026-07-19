#include "StdAfx.h"
#include "Address.h"
#include "Scan.h"

#define TOKEN_START \
	'a': case 'b': case 'c': case 'd': case 'e': case 'f': case 'g': case 'h': case 'i': \
	case 'j': case 'k': case 'l': case 'm': case 'n': case 'o': case 'p': case 'q': case 'r': \
	case 's': case 't': case 'u': case 'v': case 'w': case 'x': case 'y': case 'z': \
	case 'A': case 'B': case 'C': case 'D': case 'E': case 'F': case 'G': case 'H': case 'I': \
	case 'J': case 'K': case 'L': case 'M': case 'N': case 'O': case 'P': case 'Q': case 'R': \
	case 'S': case 'T': case 'U': case 'V': case 'W': case 'X': case 'Y': case 'Z': \
	case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': \
	case '9': case '-': case '.': case '!': case '%': case '_': case '+': case '`': \
	case '\'': case '~': case '*'


namespace SIP {
namespace impl {

using impl::Scan;

/**
 * This type of header (e.g. From and To) has a lovely syntax to parse:
 * ( name_addr | addr_spec )
 * where
 *  name_addr = [ display_name ] '<' addr_spec '>'
 *  addr_spec = 'sip:'... | 'sips:'... | absoluteURI
 *  display_name = *( token LWS ) | '"' string '"'
 *  absoluteURI  = scheme ':' stuff
 *
 * Basically this means you know nothing until you see '"', '<' or ':' 
 * (':' is guaranteed present)
 *
 */
const char* 
Address::parse( const char* p, const char* end, string &displayname, URI& uri ) 
	throw (ParseException)
{
	assert( p<end );

	// Start of last token
	const char* tokenstart = 0;
	bool inToken = false;

	for ( ; p<end; ++p) {
		switch ( *p )
		{
		case '\n':	// allow continuation in address header
		case '\r':
		case ' ':
		case '\t':
			if (inToken) {
				inToken = false;
				displayname.setLength2( p );
			}
			break;

		case TOKEN_START:			
			if (!inToken) {
				if (tokenstart==0) displayname.set1( p, 0 );
				tokenstart = p;
				inToken = true;
			}
			break;

		case '"':
			if (inToken) throw ParseException( "Quoted string after token");

			// reuse tokenstart to remember start of displayname
			tokenstart = ++p;

			p = Scan::findEndQuote( p, end );
			displayname.set2( tokenstart, p );
			while ( Scan::isLWS[ (u8) *++p ] );
			if (*p=='<') {
parseAddr:
				p = uri.parse( string(++p,end) );

				// Must be first '>', no LWS; URI.parse returns this
				if (*p++!='>') {
					throw ParseException( "Missing '>'" );
				}
				return p;	// '>' already skipped
			} else {
				throw ParseException( "Missing '<'");
			}
			break;	// does not come here

		case '<':
			// displayname.value should already be set, if not it's empty (invalid)
			// Check for case where there is no white space before '<'
			if ( inToken ) {
				displayname.setLength2( p-1 );
			}
			goto parseAddr;		// should know that '>' ends the URI

		case ':':
		{
			if (tokenstart==0) throw ParseException( "Missing URI scheme" );
			if (inToken && displayname.getLength()>0) {
				throw ParseException( "Missing '<' in address" );
			}

			// scheme         =  ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )

			// this means 'tokenstart' points at URI scheme			
			displayname.invalidate();
			tokenstart = uri.parse( string(tokenstart,end) );

			// any parameters are *header* parameters 
			// (which may have LWS before ';', such that URI would not find them)
			const char* e = uri.removeParams();	// may return 0 when no params
			return e ? e : tokenstart;
		}

		default:
			TraceEx( "Illegal char in address?@[-5]='%.*s'", end-p, p );
			throw ParseException( "Invalid address syntax (illegal character or empty)" );
		}
	}

	// When parsing comes here, it means invalid syntax!
	TraceEx( "Invalid address? p==end=%.10s", p );
	throw ParseException( "Invalid address syntax");
}

}}	// namespace

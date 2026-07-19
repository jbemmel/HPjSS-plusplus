#include "StdAfx.h"
#include "SDP.h"
#include "Scan.h"
#include "../transport/SocketAddress.h"

namespace SDP {

using SIP::impl::Scan;
using SIP::impl::SocketAddress;

// TODO: Rework to split entire body into lines first (using SSE2/SSE4)
SessionDescription::SessionDescription( const util::string &body ) throw (ParseException)
: version(0), nMedia(0)
{
	assert( body.isValid() );
	const char* p = body.getChars();

	// Must start with 'v', does not tolerate any characters before
	if ( p[0] == 'v' && p[1]=='=' ) {
		this->version = Scan::atou( p );
		p = Scan::findEOL( p ) + 1;
		if ( p > body.end() ) throw ParseException( "Missing EOL after 'v='" );
	} else throw ParseException( "Missing v=" );
	
	p = this->origin.parse( body.substr(p) );
	if ( p[0]=='s' && p[1]=='=') {
		this->sessionName = body.substr( p+2 );
		p = Scan::findEOL( p ) + 1;
		if ( p > body.end() ) throw ParseException( "Missing EOL after 's='" );
		this->sessionName.setLength2( p-2 );
	} else throw ParseException( "Missing s=" );
/*
				
		// optional 'i=' line on line 4
		if ( m[next] == 'i' ) {
			next = super.parseInfo( m, next );
		}
		
		if ( m[next] == 'u' ) {
			this.uri = new URIImpl( m, next );
			next = uri.findCRLF();
		}

		// Zero or more email addresses
		if ( m[next] == 'e' ) {
			Vector<EMailImpl> emails = this.getEmails(true);
			do {
				EMailImpl email = new EMailImpl( m, next );
				emails.add( email );
				next = email.findCRLF();
			} while ( m[next] == 'e' );
		}

		// Zero or more phone numbers		
		if ( m[next] == 'p' ) {
			Vector<PhoneImpl> phones = this.getPhones(true);
			do {
				PhoneImpl phone = new PhoneImpl( m, next );
				phones.add( phone );
				next = phone.findCRLF();
			} while ( m[next] == 'p' );
		}
		
		// "Either an email or a phone number should be specified"
		//if ( emailAddresses==null && phoneNumbers==null ) {
		//	throw SdpParseException( m, next, "There MUST be at least 1 email or phonenumber" );
		//}
		//
		// RFC3264 relaxes this, they may both be absent for SIP
*/		
		// Optional connection, if not here it should be in each media
		if (p[0]=='c' && p[1]=='=') {
			p = this->connection.parse( body.substr(p+2) );
		}

		// Zero or more bandwidth	
		while (p[0]=='b')
		{
			/// @todo parse them
			p = Scan::findEOL(p) + 1;
		}

		// One or more time descriptions, these are composed of multiple fields
		// We only support 1, @todo
		while (p[0]=='t')
		{
			/// @todo parse them
			p = Scan::findEOL(p) + 1;
		}

		// Zero or more timezone adjustments
		while (p[0]=='z')
		{
			/// @todo parse them
			p = Scan::findEOL(p) + 1;
		}

		// optional key	
		if ( p[0] == 'k' ) {
			/// @todo parse it
			p = Scan::findEOL(p) + 1;
		}

		// Zero or more attributes
		while (p[0]=='a')
		{
			/// @todo parse them
			p = Scan::findEOL(p) + 1;
		}

		// Zero or more media descriptions, these are composed of multiple fields
		if ( p[0] == 'm' && p[1]=='=') {
			do {
				p = media[nMedia].parse( body.substr( p+2 ) );
			} while ( (++nMedia < E_MAX_MEDIA) && p[0]=='m' && p[1]=='=' );
		}

/*
		// At this point, we should be at the end of the SDP message
		// If it contained unknown type characters (e.g. 'x') then that's wrong
		// (NIST throws java.text.ParseException, but it should be a SdpParseException)
		//
		// we'll allow whitespace after the SDP, but nothing else
		while ( next < m.length ) {
			switch ( m[next] )
			{
			case ' ': case '\t': case '\r': case '\n': 
				break;
						
			default:
				throw SdpParseException( m, next, "Invalid type char or SDP syntax" );
			}
			++next;
		}
	*/
}

bool 
SessionDescription::getMediaAddress( sockaddr_in &peer, int mediaIndex ) const
{
	const MediaDescription &m = this->getMediaDescription(mediaIndex);
	/// @todo if (m.hasConnection) ...
	SocketAddress s( this->connection.getAddress(), m.getPort() );	
	return s.asSockAddr( peer );
}

int
SessionDescription::writeAnswer( char buf[], int l, const util::string &ip, 
								int localport, E_AVP_CODEC codec ) const
{
	int len = SNPRINTF( buf, l, "v=%u\r\n", this->version );
	len += this->origin.writeAnswer( &buf[len], l-len, ip );
	len += SNPRINTF( &buf[len], l-len, "s=%.*s\r\n", 
		this->sessionName.getLength(), this->sessionName.getChars() );
	// Always write a global connection c= line
	len += SNPRINTF( &buf[len], l-len, "c=IN IP4 %.*s\r\n", 
		ip.getLength(), ip.getChars() );
	len += SNPRINTF( &buf[len], l-len, "t=0 0\r\n" );	/// @todo fill in
	
	// XX assumes 1 media line
	len += this->getMediaDescription(0).writeAnswer( 
		&buf[len], l-len, localport, codec );	
	return len;
}

const char*
Origin::parse( const util::string &line ) throw (ParseException)
{
	// o=<username> <session id> <version> <network type> <address type> <address>
	const char *p = line.getChars();
	if ( p[0] == 'o' && p[1]=='=' ) {
		int index = line.indexOf(' ');
		this->userName = line.substring( 2, index );
		p += index + 1;
		this->sessionId = Scan::atou( p );
		++p;	// skip space
		this->version = Scan::atou( p );
		return this->connection.parse( line.substr(p+1) );	
	} else throw ParseException( "Missing o=" );
}

int
Origin::writeAnswer( char buf[], int l, const util::string &ip ) const
{
	/// @todo IPv6
	return SNPRINTF( buf, l, "o=%.*s %u %u IN IP4 %.*s\r\n", 
		this->userName.getLength(), this->userName.getChars(),
		this->sessionId, this->version,
		ip.getLength(), ip.getChars()
	);
}

const char*
Connection::parse( const util::string &line ) throw (ParseException)
{
	const char* p = line.getChars();

	// c= already parsed, <network type> <address type> <connection address>
	if (strncmp(p,"IN IP",5)) throw ParseException( "Unsupported network type/address" );
	p += 5;	// skip "IN IP"
	if ( *p=='4' ) {
		this->addressType = E_IP4;
	} else if ( *p == '6' ) {
		this->addressType = E_IP6;
	} else throw ParseException( "Unsupported address type" );
	int index = line.indexOf('\n');
	if (index>0) {
		this->address = line.substring( (p - line.getChars()) + 2, index-1 );
		return address.end() + 2;	// skip CRLF
	} else throw ParseException( "No CRLF after c=" );
}

const char*
MediaDescription::parse( const util::string &line ) throw (ParseException)
{
	const char* p = line.getChars();

	// m= already parsed, <media> <port> <transport> <fmt list>
	int index = line.indexOf(' ');
	this->media = line.substring( 0, index );
	p += index + 1;
	unsigned _port = Scan::atou( p );
	if ( _port > 0xffff ) throw ParseException( "SDP port out of range", p );
	this->port = (unsigned short) _port;
	++p;
	this->transport = line.substr( p );	// eg RTP/AVP
	index = transport.indexOf(' ');	
	this->formats = transport.substring( index+1 );
	this->transport.setLength1( index );
	int eof = formats.indexOf('\n');
	this->formats.setLength1( eof-1 );	// XXX assumes '\r' without checking
	if (eof<0) throw ParseException( "Invalid media string (no EOL)", formats.getChars() );
	p = formats.end() + 2;

	// Skip 'i=,c=,b=,k=' if any
	if ( p[0]=='i' ) {
		p += line.substr(p).indexOf('\n') + 1;
	}
	if ( p[0]=='c' ) {
		p += line.substr(p).indexOf('\n') + 1;
	}
	while ( p[0]=='b' ) {
		p += line.substr(p).indexOf('\n') + 1;
	}
	if ( p[0]=='k' ) {
		p += line.substr(p).indexOf('\n') + 1;
	}

	// parse attributes
	while ( p<line.end() && (p[0] == 'a') ) 
	{
		p = this->attributes[ nAttributes++ ].parse( line.substr(p+1) );
	}
	return p;
}

int
MediaDescription::writeAnswer( char buf[], int l, 
							  int localport, E_AVP_CODEC codec ) const
{
	int len = SNPRINTF( buf, l, "m=%.*s %u %.*s %u\r\n", 
		this->media.getLength(), this->media.getChars(),
		localport,
		this->transport.getLength(), this->transport.getChars(),		
		codec
	);

	// find rtpmap attribute, copy it
	int index = 0;
	const RtpMapAttribute* rtpmap = (RtpMapAttribute*) this->getAttribute( "rtpmap", index );
	while ( rtpmap && rtpmap->getCodec() != (int) codec ) {
		rtpmap = (RtpMapAttribute*) this->getAttribute( "rtpmap", index );
	}
	if (rtpmap) {
		len += rtpmap->write( &buf[len], l-len );
	}
	len += SNPRINTF( &buf[len], l-len, "a=sendrecv\r\n" );
	return len;
}

int 
MediaDescription::getFormats( E_AVP_CODEC codecs[10] ) const
{
	assert( this->formats.isValid() );

	if (this->formats.isValid()) {
		int nCodecs = 0;
		const char* f = formats.getChars();
		do {
			codecs[nCodecs] = (E_AVP_CODEC) Scan::atou( f );
		} while ( (++nCodecs<10) && *f++ == ' ' );
		return nCodecs;
	}
	return 0;
}

const char*
Attribute::parse( const util::string &line ) throw (ParseException)
{
	// parse e.g. a=rtpmap:n proto/samplerate, 'a' already parsed
	const char* p = line.getChars();

	if (*p!='=') throw ParseException( "Missing '='" );
	int index = line.indexOf(':');
	if ( index>=0 ) {
		this->name = line.substring( 1, index );
		this->value = line.substring( index+1 );
		int eol = value.indexOf('\r');
		if ( eol>=0 ) {
			this->value.setLength1( eol );	// if -1, invalidates
			return value.end() + 2;		// skip CRLF
		} else return line.end();		// e.g. last attribute in body
	} else {	// flag attribute, e.g. 'recvonly'
		index = line.indexOf('\r');
		if ( index>=0 ) {
			this->name = line.substring( 1, index );
		} else {
			this->name = line.substring( 1 );
		}
		return name.end() + 2;
	}

}

int 
Attribute::write( char buf[], int len ) const
{
	return SNPRINTF( buf, len, "a=%.*s:%.*s\r\n", 
		name.getLength(), name.getChars(),
		value.getLength(), value.getChars()
	);
}

int 
RtpMapAttribute::getCodec() const throw (ParseException)
{
	int codec;
	if (::sscanf( value.getChars(), "%3u ", &codec ) == 1) {	// 2/3 digits
		return codec;
	}
	throw ParseException( "Invalid rtpmap format" );
}

util::string 
RtpMapAttribute::getCodecName() const throw (ParseException)
{
	int space = value.indexOf(' ');
	int slash = value.indexOf('/');
	if (space>=0 && slash>=0) {
		return value.substring( space+1, slash );
	}
	throw ParseException( "Invalid rtpmap format" );
}

int 
RtpMapAttribute::getSampleRate() const throw (ParseException)
{
	int slash = value.indexOf('/');
	if (slash>0) {
		int rate;
		if (::sscanf( value.substring( slash+1 ).getChars(), "%12u", &rate ) == 1) {
			return rate;
		}
	}
	throw ParseException( "Invalid rtpmap format" );
}

}	// namespace

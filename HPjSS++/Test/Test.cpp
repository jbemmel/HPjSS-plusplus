#include "stdafx.h"

/*
#include "SIPStack.h"
#include "../src/StdAfx.h"
#include "../src/util/atomic.h"

#include "../src/parser/SIPParser.h"
#include "../src/transport/RxContext.h"

#include <assert.h>
*/

/*
using namespace SIP;
using namespace SIP::impl;
using namespace SIP::RFC3261;
*/

/* testing
#include "../src/transport/RxContext.h"
#include "../src/parser/SIPParser.h"

using namespace SIP;
using namespace SIP::RFC3261;
using namespace SIP::impl;
using util::string;
*/

/*
int _tmain(int argc, _TCHAR* argv[])
{
	SIPStack &stack = SIPStack::createInstance( * (SIPMessageHandler*) 0 );

	FromHeader from( "uac", URI( URI::SIP, "uac", "example.com" ) );
	ToHeader to( "uas", URI( URI::SIP, "uas", "example.com" ) );
	G_SIPRequest invite( M_INVITE, URI( URI::SIP, "uas", "example.com" ), 
		from, to, "call@1.2.3.4", 1 );

	RxContext rx( Context::S_ISSUED );
	rx.msg = &invite;

	char *test = "\r\nRoute: \"displayname\\\\\"<tel:0123456789ABCDEF#*-.();isub=/:-_.!~*'()%00;phone-context=+123-.();-=[]/:>;x=\"\";y=\"\\\"\\\\\"\r\n";
	RFC3261::RouteHeader route( rx, test+2 );
	const char *msg = test+8;
	route.initMulti( &msg );	// to set valuestart

	string d = route.getDisplayName();
	string u = route.getURI().asString();
	string phone_context = route.getURI().getParameter("phone-context");
	string isub = route.getURI().getParameter("isub");
	string dash = route.getURI().getParameter("-");
	string x = route.getParameter( "x" );
	string y = route.getParameter( "y" );

	printf( "\nDisplayname: %.*s", d.getLength(), d.getChars() );	// should be "displayname\\"
	printf( "\nURI: %.*s", u.getLength(), u.getChars() );	// should be 
	printf( "\nphone_context: %.*s", phone_context.getLength(), phone_context.getChars() );	// should be 
	printf( "\nisub: %.*s", isub.getLength(), isub.getChars() );	// should be 
	printf( "\ndash: %.*s", dash.getLength(), dash.getChars() );	// should be 
	printf( "\nX: %.*s", x.getLength(), x.getChars() );	// should be <empty>
	printf( "\nY: %.*s", y.getLength(), y.getChars() );	// should be 
	return 0;
}
*/

/*
int main( int argc, char* argv[] )
{
	RxContext rx( "\r\nINVITE sip:+19981000003@ssp998.lucentlab.com;user=phone;method=INVITE SIP/2.0\r\n"
				"Via: SIP/2.0/UDP 135.2.84.59:5060;branch=z9hG4bKd7fc65c15a577fca5e45d94d86eade534480a040-1149535474517362\r\n"
				"Via: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK_01_1149535474-517069-LucentNGFS\r\n"
				"To: sip:+19981000003@ssp998.lucentlab.com;a=b;x=\"y\";tag=123\r\n"
				"From: <sip:+19980000001@ssp998.lucentlab.com>;tag=4480a040-1149535474517054lucentNGFS-000165\r\n"
				"Call-ID: LU-1149535474517048@135.2.84.59\r\n"
				"CSeq: 1 INVITE\r\n"
				"Route: <sip:135.2.84.62:5171;lr;SBprid=m.hkvawm9ww5qu.enz1s2rc.2tm3j4;SBsid=s.19c324eu9ityi.enz1s2rc.2tm3j4>\r\n"
				"Route: <sip:scsf-stdn.imsgroup0-000.ssp998.lucentlab.com:5060;lr;lsstag=st-189-127>\r\n"
				//"Allow: INVITE,BYE,REGISTER,ACK,OPTIONS,CANCEL,SUBSCRIBE,NOTIFY,PRACK,INFO,REFER\r\n"
				//"Contact: <sip:stas-stdn.fs5000group0-000.ssp998.lucentlab.com:5060;transport=udp>\r\n"
				"Content-Type: application/sdp\r\n"
				"Max-Forwards: 70\r\n"
				"Request-Disposition: no-fork\r\n"
				"Privacy: id\r\n"
				"P-Asserted-Identity: Unavailable <sip:+19980000001@ssp998.lucentlab.com>\r\n"
				"P-Charging-Vector: icid-value=\"PCSF:135.2.84.61-131466757-1326517786\"\r\n"
				//"Supported: 100rel\r\n"
				"User-Agent: Lucent-HPSS v3.0.3\r\n"
				"Content-Length: 0\r\n"
				"m:*\r\n"
				"m:<sip:135.244.64.1:5065>;expires=0,<sip:81.59.113.49:5065>\r\n"

				"allow:\r\n"
				"accept-encoding:\r\n"
				"accept-language:\r\n"
				"subject:\r\n"
				"supported:\r\n"
				"\r\n" );

**
  empty headers:

    case HeaderTypes.ALLOW:
    case HeaderTypes.ACCEPTENCODING:
    case HeaderTypes.ACCEPTLANGUAGE:
    case HeaderTypes.SUBJECT:
    case HeaderTypes.SUPPORTED:
    case HeaderTypes.PASSOCIATEDURI:
    case HeaderTypes.UNRECOGNIZED:		// can be!
**

	SIPParser::initialize(false);
	TOKEN t = SIPParser::parseMessage( rx );
	assert( t == M_INVITE );
	SIPRequest *req = (SIPRequest*) rx.msg;

	RFC3325::P_AssertedIdentityHeader *paid = (RFC3325::P_AssertedIdentityHeader*) 
		req->getFirstHeader( H_PASSERTEDIDENTITY );
	assert( paid );
	 
	util::string uri = paid->getURI().asString();
	::fprintf( stdout, "displayname=%.*s URI=%.*s", 
		paid->getDisplayName().getLength(),
		paid->getDisplayName().getChars(),
		uri.getLength(), uri.getChars() );

	RFC3261::AllowHeader *al = (RFC3261::AllowHeader*) req->getFirstHeader( H_ALLOW );
	assert( al->getAllowedMethods() == 0 );
	RFC3261::AcceptEncodingHeader *ae = (RFC3261::AcceptEncodingHeader*) req->getFirstHeader( H_ACCEPT_ENCODING );
	assert( ae->getValue().isValid() && ae->getValue().getLength() == 0 );
	RFC3261::AcceptLanguageHeader *ala = (RFC3261::AcceptLanguageHeader*) req->getFirstHeader( H_ACCEPT_LANGUAGE );
	assert( ala->getValue().isValid() && ala->getValue().getLength() == 0 );
	RFC3261::SubjectHeader *s = (RFC3261::SubjectHeader*) req->getFirstHeader( H_SUBJECT );
	assert( s->getValue().isValid() && s->getValue().getLength() == 0 );
	RFC3261::SupportedHeader *sp = (RFC3261::SupportedHeader*) req->getFirstHeader( H_SUPPORTED );
	assert( sp->getValue().isValid() && sp->getValue().getLength() == 0 );

	return 0;
}

/*
int main( int argc, char* argv[] )
{
	unsigned x = 1;
	TraceEx( "Testing XCHG..." );
	unsigned z = XCHG( &x, 3 );
	TraceEx( "Result: z=%ld x=%ld", z, x );
	assert( z==1 );
	assert( x==3 );

	TraceEx( "Testing CMPXCHG..." );
	unsigned n = CMPXCHG( &x, 5, 3 );
	assert( n==3 );
	assert( x==5 );

	unsigned o = CMPXCHG( &x, 7, 3 );	// test no match too
	assert( o==5 );
	assert( x==5 );	// unchanged

	void *p = &x;
	void *q = &z;
	TraceEx( "Testing XCHG_PTR..." );
	void *r = XCHG_PTR( &p, q );
	assert( p == &z );
	assert( q == &z );	// unchanged
	assert( r == &x );

	TraceEx( "Testing CMPXCHG_PTR..." );
	r = CMPXCHG_PTR( &p, &x, &z );
	assert( p == &x );
	assert( r == &z );

	TraceEx( "Testing ATOMIC_INC..." );
	int a = 7;
	int b = ATOMIC_INC( &a );
	assert( a == 8 );
	assert( b == 8 );

	TraceEx( "Testing ATOMIC_DEC..." );
	b = ATOMIC_DEC( &a );
	assert( a == 7 );
	assert( b == 7 );

	TraceEx( "All tests passed!" );
	return 0;
}
*/

/*
using namespace SIP;

int main( int argc, char* argv[] )
{
	const char* m = "INVITE sip:xxx";
	const char** p = &m;
	TOKEN t = SIP::impl::SIPParser::parseMethod( p );
	fprintf( stderr, "parseMethod: %d", t );
	
	fprintf( stderr, " U8(msg)=%llx *m=%llx EQ7=%d", U8( m[0],m[1],m[2],m[3],m[4],m[5],m[6],0 ),
		(*(long*)(m))&0x00ffffffffffffffL, EQ7(m,'I','N','V','I','T','E',' ') );
	
	assert( t == M_INVITE );
	return 0;
}
*/

/*
#define SECURITY_WIN32
#include "Security.h"

int main( int argc, char* argv[] )
{
	PSecPkgInfo packages = NULL;
	DWORD numPkg = 0;
	SECURITY_STATUS s = ::EnumerateSecurityPackages( &numPkg, &packages );
	for (int n=0; n<numPkg; ++n) {
		TraceEx( "Name[%d]=%S", n, packages[n].Name );
	}
	::FreeContextBuffer( packages );

	// most likely need "Schannel"

	return 0;
}
*/

//#include <mmsystem.h>
//#include <mmreg.h>
#include <windows.h>
#include <stdio.h>
#include <Vfw.h>

#include "AudioTransceiver.h"

int main( int argc, char* argv[] )
{
	WORD version = MAKEWORD(2,2);
	WSADATA data;
	int err = ::WSAStartup(version, &data);

	sockaddr_in peer = { AF_INET, htons(5000), 0, 0 };
	peer.sin_addr.s_addr = inet_addr("127.0.0.1");
	Media::AudioTransceiver  tx( peer );

	do {
		::Sleep( 5000 );
	} while (1);

/*
	//
	// For video capture, can install callback to receive frames, then send over RTP
	//
	TCHAR szDeviceName[80];
	TCHAR szDeviceVersion[80];

	for (int wIndex = 0; wIndex < 10; wIndex++) 
	{
		if ( capGetDriverDescription(wIndex, szDeviceName, 
			sizeof (szDeviceName), szDeviceVersion, sizeof (szDeviceVersion) )) {
			// Append name to list of installed capture drivers
			// and then let the user select a driver to use.
			fprintf( stdout, "Device=%s ver=%s", szDeviceName, szDeviceVersion );
		}
	}
*/

/*
	HWAVEIN hWaveIn;

	const WAVEFORMATEX format = {
		WAVE_FORMAT_ALAW,	// see mmreg.h
		1,					// 1=mono 2=stereo
		8000,				// samples per sec, 8Khz
		8000,				// avg samples / sec == freq * nBlockAlign / 8
		8,					// nBlockAlign
		8,					// bits per sample
		0					// extra room in struct
	};

	// eventproc: to process messages related to progress of recording
	MMRESULT r = ::waveInOpen( &hWaveIn, WAVE_MAPPER, &format, NULL, 0, CALLBACK_NULL );
	fprintf( stdout, "\nwaveInOpen -> %d", r );

	// WAVE_MAPPED -> MMSYSERR_INVALFLAG

	char data[ 8000 ];
	WAVEHDR hdr = { data, sizeof(data), 0, 0, 0, 0, 0, 0 };
	r = ::waveInPrepareHeader( hWaveIn, &hdr, sizeof(hdr) );
	fprintf( stdout, "\nwaveInPrepareHeader -> %d", r );

	r = ::waveInAddBuffer( hWaveIn, &hdr, sizeof(hdr) );
	fprintf( stdout, "\nwaveInAddBuffer -> %d", r );

	// capture begins after this, or after waveInAddBuffer if not done already
	r = ::waveInStart( hWaveIn );
	fprintf( stdout, "\nwaveInAddBuffer -> %d", r );

	while ( (hdr.dwFlags & WHDR_DONE) == 0 ) {
		::Sleep( 500 );
		fprintf( stdout, "\nwaited .5 secs..." );
	}

	r = ::waveInStop( hWaveIn );
	fprintf( stdout, "\nwaveInStop -> %d", r );
	
	r = ::waveInUnprepareHeader( hWaveIn, &hdr, sizeof(hdr) );
	fprintf( stdout, "\nwaveInUnprepareHeader -> %d", r );

	r = ::waveInClose( hWaveIn );
	fprintf( stdout, "\nwaveInClose -> %d", r );

	// Play it!
	HWAVEOUT hWaveOut;
	r = ::waveOutOpen( &hWaveOut, WAVE_MAPPER, &format, NULL, 0, CALLBACK_NULL );
	fprintf( stdout, "\nwaveOutOpen -> %d", r );

	// flags need to be 0, perhaps already so? no, WHDR_DONE is set
	hdr.dwFlags = 0;

	r = ::waveOutPrepareHeader( hWaveOut, &hdr, sizeof(hdr) );
	fprintf( stdout, "\nwaveOutPrepareHeader -> %d", r );
	
	r = ::waveOutWrite( hWaveOut, &hdr, sizeof(hdr) );
	fprintf( stdout, "\nwaveOutWrite -> %d", r );
	
	while ( (hdr.dwFlags & WHDR_DONE) == 0 ) {
		::Sleep( 500 );
		fprintf( stdout, "\nwaited .5 secs..." );
	}

	r = ::waveOutUnprepareHeader( hWaveOut, &hdr, sizeof(hdr) );
	fprintf( stdout, "\nwaveOutUnprepareHeader -> %d", r );

	r = ::waveOutClose( hWaveOut );
	fprintf( stdout, "\nwaveOutClose -> %d", r );
*/
	return 0;
}
























#include "stdafx.h"

#include "SIPStack.h"
#include "../src/StdAfx.h"
#include "../src/util/atomic.h"

#include "../src/parser/SIPParser.h"
#include "../src/transport/RxContext.h"

#include <assert.h>

using namespace SIP;
using namespace SIP::impl;
using namespace SIP::RFC3261;

#include "SIPStack.h"
#include "SDP.h"
#include "../src/transport/RxContext.h"
#include "../src/parser/SIPParser.h"

using namespace SIP;
using namespace SIP::RFC3261;
using namespace SIP::impl;
using util::string;

/*
int main(int argc, char* argv[])
{
	SIPStack &stack = SIPStack::createInstance();

	FromHeader from( "uac", URI( URI::SIP, "uac", "example.com" ) );
	ToHeader to( "uas", URI( URI::SIP, "uas", "example.com" ) );
	G_SIPRequest invite( M_INVITE, URI( URI::SIP, "uas", "example.com" ), 
		from, to, "call@1.2.3.4", 1 );

	//RxContext rx( Context::S_ISSUED );
	//rx.msg = &invite;

	char *test = "\r\nRoute: \"displayname\\\\\"<tel:0123456789ABCDEF#*-.();isub=/:-_.!~*'()%00;phone-context=+123-.();-=[]/:>;x=\"\";y=\"\\\"\\\\\"\r\n";
	RFC3261::RouteHeader route( test );
	//const char *msg = test+8;
	//route.initMulti( &msg );	// to set valuestart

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

int main( int argc, char* argv[] )
{
	fprintf( stderr, "\nStarting parser test..." );
	/*RxContext rx( "\r\nINVITE sip:+19981000003@ssp998.lucentlab.com;user=phone;method=INVITE SIP/2.0\r\n"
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
				"\r\n" );*/

	RxContext rx( 
		"\r\nINVITE sip:+19981000003@xyz;user=phone SIP/2.0\r\n"
		// A
		"Accept: application/sdp,*/*\r\n"
		"Accept-Contact: *\r\n"
		"Accept-Encoding: gzip\r\n"
		"Accept-Language: en,us\r\n"
		"Accept-Resource-Priority: dsn.flash\r\n"
		"Alert-Info: http://x.y.z:80\r\n"
		"Allow: INVITE\r\n"
		"Allow-Events: presence\r\n"
		"Authentication-Info: nextnonce=\"1\", qop=auth, nc=00000002, cnonce=\"x\", rspauth=\"w\"\r\n"
		"Authorization: Digest username=\"Alice\", realm=\"x\", nonce=\"s\", response=\"z\"\r\n"
		// B: none
		// C
		"Call-ID: x\r\n"
		"Call-Info: http://x\r\n"
		"Contact: sip:x:5060;expires=3600\r\n"

		"Join: x;from-tag=y;to-tag=z\r\n"

		// Test Subject with UTF-8 (tm-sign)
		"s: Test UTF-8™\r\n"

		// Test header parser routines
		"X-Custom-Header-Longer-Than-16: X\r\n"	// custom header with same prefix as existing short
		"Allow : NOTIFY\r\n"		// white space before ':'
		"Joon: x\r\n"				// different char in tail
		"To : sip:x\r\n"			// Header with taillen==1 & LWS

		// "P-Charging-Function-Addresses: ccf=192.1.1.1;ccf=192.1.1.2;ecf=192.1.1.3;ecf=192.1.1.4\r\n"

		// Test multi-value headers
		"Via: SIP/2.0/UDP h1 ,SIP/2.0/UDP h2;branch=z9hG4bK_01_1149535474-517069-LucentNGFS;x=\",\", SIP/2.0/UDP h3\r\n"
		"Route: <sip:h1;lr> ,sip:h2;p1=y , sip:h3 ; p1 = x; p2=y;p3=z\r\n"
		"Record-Route: <sip:h1;lr> ,sip:h2 , sip:h3\r\n"
		"Content-Type: application/sdp\r\n"
		"Content-Length: 202\r\n"
		"\r\n"
"v=0\r\n"
"o=UserAgent 7181 811 IN IP4 10.6.3.1\r\n"
"s=SIP Call\r\n"
"c=IN IP4 10.6.3.1\r\n"
"t=0 0\r\n"
"m=audio 18990 RTP/AVP 0 19\r\n"
"c=IN IP4 10.6.3.1\r\n"
"a=rtpmap:0 PCMU/8000\r\n"
"a=rtpmap:19 CN/8000\r\n"
"a=ptime:20\r\n"
"a=recvonly" );

	SIPParser::initialize(false);
	TOKEN t = SIPParser::parseMessage( rx );
	assert( t == M_INVITE );
	SIPRequest *req = (SIPRequest*) rx.msg;

	using namespace RFC3261;

	AcceptHeader *ac = (AcceptHeader*) req->getFirstHeader( H_ACCEPT );
	assert( ac->getMediaRanges().equals("application/sdp,*/*") );
	RFC3841::AcceptContactHeader *ach = (RFC3841::AcceptContactHeader*) req->getFirstHeader( H_ACCEPT_CONTACT ); 
	assert( ach && ach->isWildcard() );
	AcceptEncodingHeader *ae = (AcceptEncodingHeader*) req->getFirstHeader( H_ACCEPT_ENCODING );
	assert( ae->getValue().equals("gzip") );
	AcceptLanguageHeader *ala = (AcceptLanguageHeader*) req->getFirstHeader( H_ACCEPT_LANGUAGE );
	assert( ala->Header::getValue().equals("en,us") );
	RFC4412::AcceptResourcePriorityHeader *arph = (RFC4412::AcceptResourcePriorityHeader *) 
		req->getFirstHeader( H_ACCEPT_RESOURCE_PRIORITY );
	// assert( arph && arph->getPriorities() & RFC4412::AcceptResourcePriorityHeader::E_DSN_FLASH );
	AlertInfoHeader *aih = (AlertInfoHeader*) req->getFirstHeader( H_ALERT_INFO );
	assert( aih && aih->getURI().getScheme().equals("http") && aih->getURI().getHost().equals("//x.y.z:80") );
	AllowHeader *al = (AllowHeader*) req->getFirstHeader( H_ALLOW );
	assert( al->getAllowedMethods() == SIPMessage::INVITE );
	RFC3265::AllowEventsHeader *aeh = (RFC3265::AllowEventsHeader*) req->getFirstHeader( H_ALLOW_EVENTS );
	assert( aeh->hasEvent("presence") );
	AuthenticationInfoHeader *atih = (AuthenticationInfoHeader*) req->getFirstHeader( H_AUTHENTICATION_INFO );
	AuthInfoData aid;
	assert( atih && atih->parse(aid) && aid.qop.equals("auth") 
		&& aid.nextNonce.equals("1") && aid.responseAuth[0]=='w' );
	AuthorizationHeader *ah = (AuthorizationHeader*) req->getFirstHeader( H_AUTHORIZATION );
	AuthData ad;
	assert( ah && ah->parse( ad ) && ad.ch.scheme.equals("Digest") && ad.cr.user.equals("Alice") );

	// B: none

	assert( req->getCallIDHeader().getValue().equals("x") );
	CallInfoHeader *cih = (CallInfoHeader*) req->getFirstHeader( H_CALL_INFO );
	assert( cih && cih->getURI().asString().equals( "http://x" ) );
	ContactHeader *c = (ContactHeader*) req->getFirstHeader( H_CONTACT );
	assert( c && c->getExpires() == 3600 );
	assert( !c->getURI().getParameter("expires").isValid() );

	RFC3911::JoinHeader *join = (RFC3911::JoinHeader*) req->getFirstHeader( H_JOIN );
	assert( join && join->getCallID().equals("x") && join->getFromTag().equals("y") && join->getToTag().equals("z") );

	Header *custom = req->getFirstHeader( "X-Custom-Header-Longer-Than-16" );
	assert( custom && custom->getValue().equals("X") );

	RFC3261::AllowHeader *al2 = (AllowHeader*) req->getLastHeader( H_ALLOW );
	assert( al2 );
	assert( al2->getAllowedMethods() == SIPMessage::NOTIFY );

	Header *custom2 = req->getFirstHeader( "Joon" );
	assert( custom2 && custom2->getValue().equals("x") );

	ToHeader &to = req->getToHeader();
	assert( to.getURI(0).getHost().equals("x") );

	// Test UTF-8
	SubjectHeader *s = (SubjectHeader*) req->getFirstHeader( H_SUBJECT );
	assert( s );
	assert( s->getValue().equals( "Test UTF-8™") );

//	RFC3455::P_ChargingFunctionAddressesHeader *pcaf = (RFC3455::P_ChargingFunctionAddressesHeader *)
//		req->getFirstHeader( H_PCHARGINGFUNCTIONADDRESSES );
//	assert( pcaf->getFirstCCF().equals("192.1.1.1") );
//	pcaf->removeParameter( "ccf" );
//	assert( pcaf->getFirstCCF().equals("192.1.1.2") );

	ViaHeader &via = req->getFirstViaHeader();
	assert( via.getHost().equals("h1") );
	ViaHeader* via2 = (ViaHeader*) via.getNextSame();
	assert( via2 && via2->getHost().equals("h2") );

	Param ext1( "extra1", 0 );
	via.addParameter( ext1, true );
	req->printModified();

	via.removeFromMessage();
	Param ext2( "branch", "newBranch", Param::E_NONE, 0 );
	via2->addParameter( ext2, true );
	ViaHeader* via3 = (ViaHeader*) via2->getNextSame();
	assert( via3 && via3->getHost().equals("h3") );

	// View serialized form
	req->printModified();

	RouteHeader *route = req->getFirstRouteHeader();
	assert( route && route->getURI(false).getHost().equals("h1") );
	RouteHeader* route2 = (RouteHeader*) route->getNextSame();
	assert( route2 );
	assert( route2->getURI(0).getHost().equals("h2") );

	Param ext3( "extra3", 0 );
	route->addParameter( ext3, true );
	req->printModified();

	route->removeFromMessage();
	Param ext4( "p1", 0 );
	route2->addParameter( ext4, true );
	RouteHeader* route3 = (RouteHeader*) route2->getNextSame();
	assert( route3 );
	assert( route3->getURI(0).getHost().equals("h3") );

	// change existing param in middle, LWS around ';' and '='
	Param ext5( "p1", 0 );
	route3->addParameter( ext5, true );

	// Change a 2nd existing parameter
	Param ext6( "p3", "newP3" );
	route3->addParameter( ext6, true );

	// Test removal too
	route3->removeParameter( "p2" );	// middle
	route3->removeParameter( "p3" );	// last param

	// View serialized form
	req->printModified();

	// test SDP
	SDP::SessionDescription sdp( req->getBody() );
	assert( sdp.getVersion() == 0 );
	assert( sdp.getOrigin().getUsername().equals("UserAgent") );
	assert( sdp.getOrigin().getSessionId() == 7181 );
	assert( sdp.getOrigin().getVersion() == 811 );
	assert( sdp.getOrigin().getAddressType() == SDP::E_IP4 );
	assert( sdp.getOrigin().getAddress().equals( "10.6.3.1" ) );

	const SDP::Connection *conn = sdp.getConnection();
	assert( conn );
	assert( conn->getAddress().equals("10.6.3.1") );

	assert( sdp.getMediaCount() == 1 );
	const SDP::MediaDescription &m = sdp.getMediaDescription(0);
	assert( m.getMedia().equals("audio"));
	assert( m.getPort() == 18990 );
	assert( m.getTransport().equals("RTP/AVP") );

	SDP::E_AVP_CODEC codecs[10];
	int nFormats = m.getFormats( codecs );
	assert( nFormats == 2 );
	assert( codecs[0] == 0 );
	assert( codecs[1] == 19 );

	fprintf( stderr, "\n#atts:%d", m.getAttributeCount() );
	assert( m.getAttributeCount() == 4 );
	const SDP::Attribute &a = m.getAttribute(0);
	assert( a.getName().equals("rtpmap") );
	assert( a.getValue().equals("0 PCMU/8000") );
	const SDP::Attribute &a2 = m.getAttribute(3);
	assert( a2.getName().equals("recvonly"));

	fprintf( stderr, "\nAll tests OK!" );
	return 0;
}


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
using util::string;

// For SSE
#include <emmintrin.h>
#ifdef LINUX
#include <stdint.h>
#endif
#include <stdio.h>

#include "../src/defs.h"

static void doParse() {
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
	TOKEN t = SIPParser::parseMessage( rx );

	rx.msg->getFirstHeader( H_SUPPORTED );	// force full parse
}

int main( int argc, char* argv[] )
{
	fprintf( stderr, "\nStarting test sequence...\n" );

#ifdef LINUX
	// Call each function once to avoid false comparisons
	SIPParser::initialize(false);
	doParse();

	const int COUNT = 1000000;
	ts_t startPlain = rdtsc();	
	for (int m=0; m<COUNT; ++m) {
		doParse();
	}
	ts_t stopPlain = rdtsc();	

	fprintf( stderr, "\nResult  : %llu\nPer call: %u",
			stopPlain-startPlain, (stopPlain-startPlain)/(COUNT) );

#endif
	return 0;
}

#include "StdAfx.h"

#include "SIPParser.h"	// ParseException
#include "RFC3262_Headers.h"
#include "Scan.h"
#include "HeaderParser.h"

namespace SIP {

using impl::Scan;

namespace RFC3262 {

// virtual 
const char*
RAckHeader::doParseValue() throw (ParseException)
{
	// this->cseq = 0, this->rseq = 0 
	
	register char d;
	const char* p = valuestart;
	if LIKELY( Scan::isNumchar[ (u8) (d = *p) ] ) {
		unsigned seq = 0;
		do {
			seq = 10 * seq + (d-'0');
		} while ( Scan::isNumchar[ (u8) (d = *++p) ] );
		this->rseq = seq;
	} else throw ParseException( "Invalid RAck (missing RSeq)" );

	while (Scan::isLWS[ (u8) *p ]) ++p;

	if LIKELY( Scan::isNumchar[ (u8) (d = *p) ] ) {
		unsigned seq = 0;
		do {
			seq = 10 * seq + (d-'0');
		} while ( Scan::isNumchar[ (u8) (d = *++p) ] );
		this->cseq = seq;
	} else throw ParseException( "Invalid RAck (missing CSeq)" );

	while (Scan::isLWS[ (u8) *p ]) ++p;

	const char* start = p;
	while (Scan::isTokenchar[ (u8) *++p ]);
	this->method.set2( start, p );
	return p;
}

// virtual 
unsigned 
RAckHeader::writeModified( char to[], int limit ) const
	throw (NeedMoreBufferException)
{
	if (limit>=24) {
		unsigned n = Scan::utoa( rseq, to );
		to[n++] = ' ';
		n += Scan::utoa( cseq, &to[n] );
		to[n++] = ' ';
		return n + method.getAsCStr(&to[n],limit-n);
	}
	throw NeedMoreBufferException();
}

TOKEN
RAckHeader::getMethodToken() const throw (ParseException)
{
	const char* m = getMethod().getChars();
	return impl::SIPParser::parseMethodNoWS( &m );
}

}}	// namespace

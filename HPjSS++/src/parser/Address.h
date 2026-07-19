#ifndef ADDRESS_H
#define ADDRESS_H

namespace SIP { namespace impl {

struct Address {
	static const char* parse( const char* p, const char* end, string &displayname, URI& uri ) 
		throw (ParseException);
};

}}	// namespace

#endif

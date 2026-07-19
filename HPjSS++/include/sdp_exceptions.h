#ifndef SDPEXCEPTIONS_H
#define SDPEXCEPTIONS_H

#include <stdexcept>
#include "mystring.h"

namespace SDP {

class SDPException {

protected:
	inline SDPException( const char* m ) {
		// cannot call what() here
	}

public:
	virtual ~SDPException() throw () {}
	virtual const char *what() const = 0;
	// . . . 
};

class SIPDLL_API ParseException
  : public std::runtime_error, public SDPException {

  const char* location;

public:
  ParseException( const char *msg = "parse exception", const char* loc = 0 )
    : std::runtime_error( msg ), SDPException(msg), location(loc) {}

  virtual const char *what() const throw ()
    { return runtime_error::what(); }
};

}	// namespace

#endif

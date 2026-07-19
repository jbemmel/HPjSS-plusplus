/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file exceptions.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Lucent Technologies
 */
#ifndef EXCEPTIONS_H
#define EXCEPTIONS_H

#include <stdexcept>
#include "mystring.h"
#include "ResponseCodes.h"

namespace SIP {

class SIPRequest;
class ServerTransaction;
class Header;

using util::NeedMoreBufferException;

/**
 * Base for all exception classes
 */
class SIPDLL_API SIPException {

protected:
	SIPException( const char* );

public:
	virtual ~SIPException() throw () {}
	virtual const char *what() const = 0;
	// . . . 
};

class SIPDLL_API ParseException
  : public std::runtime_error, public SIPException {

  const char* location;

public:
  ParseException( const char *msg = "parse exception", const char* loc = 0 );

  virtual const char *what() const throw ()
    { return runtime_error::what(); }
};

class SIPDLL_API ProtocolException
  : public std::runtime_error, public SIPException {

  ResponseCode code;	// suitable response code, if any	

public:
  explicit ProtocolException( ResponseCode r = INVALID,
		  const char *msg = "semantic exception" );

  inline ResponseCode getCode() const { return code; }

  virtual const char *what() const throw ()
    { return runtime_error::what(); }
};

class SIPDLL_API BadRequest : public ProtocolException {

public:  
	/**
	 * Constructs a BadRequest exception
	 * @param c    - appropriate response code, default 400
	 * @param msg  - appropriate reason phrase
	 */
	BadRequest( ResponseCode c = BAD_REQUEST, const char *msg = "Bad message" );
};

/**
 * Difference with BadRequest is that a response cannot be responded to
 */
class SIPDLL_API BadResponse : public ProtocolException {

public:  
	/**
	 * Constructs a BadResponse exception
	 * @param msg  - appropriate reason phrase
	 */
	BadResponse( const char *msg = "Bad response" );
};

class SIPDLL_API UnsupportedExtensionException : public ProtocolException {

	const util::string& extension;

public:  
	/**
	 * Constructs a UnsupportedExtensionException exception
	 * @param ext - the extension token which is unsupported
	 * @param msg - appropriate reason phrase
	 */
	UnsupportedExtensionException( const util::string& ext,
		const char *msg = "Unsupported extension" );

	inline const util::string& getExtension() const { return extension; }
};


class SIPDLL_API IOException
  : public std::runtime_error, public SIPException {

int wsaError;

public:
	explicit IOException( const char *msg = "IO exception", int error=0 );

	virtual const char *what() const throw ()
		{ return runtime_error::what(); }

	/**
	 * @return error code as returned by WSAGetLastError
	 */
	inline int getErrorCode() const { return wsaError; }
};

class SIPDLL_API InvalidArgumentException
  : public std::runtime_error, public SIPException {
public:
  inline explicit InvalidArgumentException( const char *msg = "invalid argument" )
    : std::runtime_error( msg ), SIPException(msg) {}

  virtual const char *what() const throw ()
    { return runtime_error::what(); }
};


class SIPDLL_API InsufficientMemoryException
  : public std::runtime_error, public SIPException {
public:
  inline explicit InsufficientMemoryException( const char *msg = "insufficient memory" )
    : std::runtime_error( msg ), SIPException(msg) {}

  virtual const char *what() const throw ()
    { return runtime_error::what(); }
};

class SIPDLL_API TransactionExistsException
  : public std::runtime_error, public SIPException {

	SIPRequest &req;
	ServerTransaction &existing;

public:
	TransactionExistsException( SIPRequest &r, ServerTransaction &st );

	inline ServerTransaction& getExistingST() const { return existing; }

	inline SIPRequest& getRequest() const { return req; }

	virtual const char *what() const throw ()
		{ return runtime_error::what(); }
};

/**
 * Thrown when a 407 response without challenge is received
 */
class SIPDLL_API IMSNotRegisteredException
  : public std::runtime_error, public SIPException {

public:
	  inline IMSNotRegisteredException() 
		  : std::runtime_error( "(IMS) Not registered" )
		  , SIPException("(IMS) Not registered") {}

	  virtual const char *what() const throw ()
		{ return runtime_error::what(); }
 };

/**
 * Used to convert structured exceptions to C++ exceptions
 *
class SE_Exception : public std::runtime_error {

	unsigned code;

public:

  static void __cdecl trans_func( unsigned int u, EXCEPTION_POINTERS* pExp );

  explicit SE_Exception( unsigned n )
    : std::runtime_error( "structured exception" ), code(n) {}

  virtual const char *what() const throw ()
    { return runtime_error::what(); }

	unsigned getCode() const { return code; }
};
*/
}

#endif

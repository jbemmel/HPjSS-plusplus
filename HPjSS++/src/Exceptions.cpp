#include "exceptions.h"

/**
 * Never inline exception constructors: They are called rarely, and increase
 * code size
 */
 
namespace SIP { 

SIPException::SIPException( const char* ) {
		// cannot call what() here
/*
#ifdef LOGGER_H
		LOG( E_LEVEL_WARNING, E_GENERAL
#ifndef NDEBUG
			| E_LOG_STACKTRACE
#endif
			, "Throwing exception: %s", m );
#endif
*/
		// TraceEx( "Throwing exception" );
}

ParseException::ParseException( const char *msg, const char* loc )
    : std::runtime_error( msg ), SIPException(msg), location(loc)
{}

BadRequest::BadRequest( ResponseCode c, const char *msg )
	: ProtocolException( c, msg )
{}

BadResponse::BadResponse( const char *msg  )
	: ProtocolException( INVALID, msg )
{}

ProtocolException::ProtocolException( ResponseCode r, const char *msg )
	: std::runtime_error( msg ), SIPException(msg), code(r)
{}

UnsupportedExtensionException::UnsupportedExtensionException(
		const util::string& ext, const char *msg  )
	: ProtocolException( BAD_EXTENSION, msg ), extension(ext)
{}

IOException::IOException( const char *msg, int error )
	: std::runtime_error( msg ), SIPException(msg), wsaError(error)
{}

TransactionExistsException::TransactionExistsException( SIPRequest &r, ServerTransaction &st )
	: std::runtime_error( "Transaction already exists" )
	, SIPException("Transaction already exists")
	, req(r), existing(st) {}

}	// SIP

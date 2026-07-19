/**
 * This file is part of HPjSS++. Copyright(C) 2006-2007 Alcatel-Lucent, all rights reserved.
 *
 * @file Transport.h
 * @date 28/2/2007
 * @author Jeroen van Bemmel (jbemmel@alcatel-lucent.com), Bell Labs Europe, Alcatel-Lucent
 */

#ifndef TRANSPORT_H
#define TRANSPORT_H

#include "mystring.h"
#include "exceptions.h"

/**
 * @defgroup Transport Network Transport
 *
 * Contains transport related functionality
 */

namespace SIP {

using util::string;

/**
 * Container class (namespace?) for supported transports
 * @ingroup Transport
 */
class SIPDLL_API Transport {

public:
	/**
	 * Supported transports, bitmaskable
	 */
	enum TRANSPORT {
		UNKNOWN		= 0,

		UDP			= 1,
		TCP			= 2,
		SCTP		= 4,
		TLS_TCP		= 8,
		TLS_SCTP	= 16,

		ALL_SUPPORTED = UDP | TCP | SCTP
	};

	/** UDP transport */
	static const string sUDP;

	/** TCP transport */
	static const string sTCP;

	/** SCTP transport */
	static const string sSCTP;

	/** TLS transport */
	static const string sTLS;

	/** TLS-SCTP transport */
	static const string sTLSSCTP;

	/**
	 * Converts a transport given as string to an enum value
	 * @param t - transport as string, e.g. "udp"
	 * @return TRANSPORT enum value
	 */
	inline static TRANSPORT fromString( const string& t ) {

		if (!t.isValid()) return UNKNOWN; // return UDP;

		// XX not too efficient
		if (t.equalsIgnoreCase( sUDP )) {
			return UDP;
		} else if (t.equalsIgnoreCase( sTCP )) {
			return TCP;
		} else if (t.equalsIgnoreCase( sSCTP )) {
			return SCTP;
		} else if (t.equalsIgnoreCase( sTLS )) {
			return TLS_TCP;
		}


		return UNKNOWN;
	}

	/**
	 * Converts a transport given as enum to a string
	 * @param t - transport as enum
	 * @return string
	 */
	static const string& toString( TRANSPORT t );

	/**
	 * Returns the default port for the given transport
	 * @param t - TRANSPORT for which to return the port
	 * @return int port value, e.g. 5060
	 */
	inline static unsigned short getDefaultPort( TRANSPORT t ) {
		switch (t)
		{
		case UNKNOWN:	// also, equals tcp/udp
		case UDP:
		case TCP:
		case SCTP:
			return 5060;

		case TLS_TCP:
		case TLS_SCTP:
			return 5061;

		default:
			return 0;
		}
	}
};

/**
 * Thrown when a requested transport is not supported
 */
class SIPDLL_API UnsupportedTransportException
  : public std::runtime_error, public SIPException {

	unsigned transports;

public:
  explicit UnsupportedTransportException( unsigned _t )
    : std::runtime_error( "Unsupported transport" )
	, SIPException("UnsupportedTransportException"), transports(_t) {}

  virtual const char *what() const throw ()
    { return runtime_error::what(); }
};

}	// namespace

#endif

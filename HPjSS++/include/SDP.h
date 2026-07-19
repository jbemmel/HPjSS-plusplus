#ifndef LIBSDP_H
#define LIBSDP_H

/**
 * SDP related API elements
 *
 * @see RFC4566 : http://www.ietf.org/rfc/rfc4566.txt
 */
#include "sdp_exceptions.h"
#include "mystring.h"	// borrowed from HPjSS++

#include <netinet/in.h>

namespace SDP {

using util::IndexOutOfBoundsException;

/**
 * AVP codec indices (only supported codecs)
 * @see http://www.iana.org/assignments/rtp-parameters
 */
enum E_AVP_CODEC {
	E_PCMU		= 0,	//< U-law
	E_GSM		= 3,	//< GSM codec
	E_G723		= 4,	//< G.723
	E_DVI4_8K	= 5,	//< DVI4 8000Hz
	E_DVI4_16K	= 6,	//< DVI4 16000Hz
	E_PCMA		= 8,	//< A-law
	
	// E_MPA	= 14,	//< MPeg-audio, see RFC2250

	E_G728		= 15,	//< G.728, see RFC4856

	E_MAX_CODEC = 15,
	E_INVALID_CODEC = 0xffffffff
};

/**
 * Address types, used in Origin(o) and Connection(c) fields
 */
enum E_AddressType { E_INVALID, E_IP4, E_IP6 };

/**
 * Represents the c= information.
 * c=[network type] [address type] [connection address]
 */
class SIPDLL_API Connection
{
public:
	inline Connection() : addressType(E_INVALID) {}

	inline bool isValid() const { return addressType != E_INVALID; }

	// Parses the c= line
	const char* parse( const util::string &line ) throw (ParseException);

	// always "IN" == Internet
	// inline E_NetworkType getNetworkType() const { return networkType; }

	inline E_AddressType getAddressType() const { return addressType; }
	
	/**
	 * Returns the address, ie IPv4 or IPv6 address. 
	 * Format: {ip}[/ttl[/count]]
	 */
	inline const util::string& getAddress() const { return address; }

private:
	E_AddressType addressType;
	util::string address;
};

/**
 * Represents the o= information.
 * o=[username] [session id] [version] [network type] [address type] [address]
 */
class SIPDLL_API Origin
{
	friend class SessionDescription;

	// Parses the o= line
	const char* parse( const util::string &line ) throw (ParseException);

public:
	inline unsigned getSessionId() const { return sessionId; }
	inline const util::string& getUsername() const { return userName; }
	inline unsigned getVersion() const { return version; }
	
	// always "IN" == Internet
	// inline E_NetworkType getNetworkType() const { return networkType; }

	inline E_AddressType getAddressType() const { return connection.getAddressType(); }
	
	/**
	 * Returns the address, ie IPv4 or IPv6 address or FQDN
	 */
	inline const util::string& getAddress() const { return connection.getAddress(); }

	int writeAnswer( char buf[], int len, const util::string &ip ) const;


private:
	util::string userName;
	unsigned sessionId;
	unsigned version;
	Connection connection;
};

/**
 * Represents the t= field.
 * t=[start time] [stop time]
 */
class SIPDLL_API TimeDescription
{
public:
	inline int getStartTime() const { return startTime; }
	inline int getStopTime() const { return stopTime; }

private:
	int startTime;	// in NTP
	int stopTime;
};

/**
 * Represents an attribute(a=).
 */
class SIPDLL_API Attribute
{
public:
	inline const util::string& getName() const { return name; }
	inline const util::string& getValue() const { return value; }

protected:	
	friend class MediaDescription;

	// Parses the a= line
	const char* parse( const util::string &line ) throw (ParseException);

	int write( char buf[], int len ) const;

	util::string name;
	util::string value;
};

/**
 * Represents a media description (m=).
 * m=[media] [port] [transport] [fmt list]
 * a=* ( zero or more)
 *
 * Note: any c=,b= etc lines are currently ignored
 */
class SIPDLL_API MediaDescription
{
	friend class SessionDescription;

	/**
	 * Parses the m= line
	 */
	const char* parse( const util::string &line ) throw (ParseException);

  // Maximum number of attributes supported, implementation limit
#define MAX_ATTRIBUTES 10
  
public:
  /**
   * Constructs a new MediaDescription
   */
	inline MediaDescription() : port(0), nAttributes(0) {}

  /**
   * Returns the media string (e.g. "audio")
   * @return string
   */
	inline const util::string& getMedia() const { return media; }
	  
	/**
	 * Returns the port on which media are received
	 * @return port number
	 */
	inline unsigned short getPort() const { return port; }
	
	/**
	 * Returns the transport
	 * @return transport, e.g. "RTP/AVP"
	 */
	inline const util::string& getTransport() const { return transport; }

  /**
   * Returns the codecs in this MediaDescription
   * @param codecs - [out] buffer to receive codecs, max. 10 codecs supported
   * @return number of codecs
   */
	int getFormats( E_AVP_CODEC codecs[10] ) const;

  /**
   * Returns the number of Attribute (a=) lines in this MediaDescription
   * @return number of attributes
   */
	inline int getAttributeCount() const { return nAttributes; }
	
	/**
	 * Returns the n-th Attribute indexed by count (0 based)
	 * @param n - index of the attribute (0 based)
	 * @return reference to the n-th Attribute
	 *
	 * @throws IndexOutOfBoundsException - when index is out of range
	 */
	inline const Attribute& getAttribute( int n ) const throw (IndexOutOfBoundsException) { 
		if (n<nAttributes) return attributes[n];
		throw IndexOutOfBoundsException( n );
	}

  /**
	 * Returns the named Attribute
	 * @param name - name of the attribute
	 * @param index - [out] index of the attribute, if found
	 * @return pointer to the Attribute, <code>NULL</code> if not found
	 */
	inline const Attribute* getAttribute( 
		const util::string &name, int &index ) const throw()
	{ 
		for ( ; index<nAttributes; ++index) {
			if (this->attributes[index].getName().equals(name)) {
				return &attributes[index];
			}
		}
		return 0;
	}

  /**
   * Writes an answer to this MediaDescription to the given buffer
   * @param buf - buffer to write to
   * @param len - size in bytes of the buffer
   * @param localport - local port to answer for media
   * @param codec - codec to propose (@todo list of codecs)
   *
   * @return number of bytes written
   */
	int writeAnswer( char buf[], int len, int localport, 
		E_AVP_CODEC codec ) const;

private:
	util::string media;
	util::string transport;
	util::string formats;
	unsigned short port;

	int nAttributes;
	Attribute attributes[MAX_ATTRIBUTES];	// for now, hardcoded maximum
};

/**
 * Class derived from Attribute, does not add variables, only 
 * for reinterpretation
 */
class SIPDLL_API RtpMapAttribute : public Attribute
{
public:
	int getCodec() const throw (ParseException);
	util::string getCodecName() const throw (ParseException);
	int getSampleRate() const throw (ParseException);
};

/**
 * Represents a parsed or generated SDP body (offer or answer)
 */
class SIPDLL_API SessionDescription
{
public:
	/**
	 * Constructs an SDP description from a received SIP body
	 * @param body - received SDP body to parse
	 *
	 * @throws ParseException - when parsing fails
	 */
	SessionDescription( const util::string &body ) throw (ParseException);

  /**
   * Returns the SDP version
   * @return version
   */
	inline int getVersion() const { return version; }
	
	/**
	 * Returns the session name (s=) line. There must be exactly 1
	 */
	inline const util::string& getSessionName() const { return sessionName; }
	
	/**
	 * Returns the o= line
	 * @return Origin
	 */
	inline const Origin& getOrigin() const { return origin; }

	/**
	 * [optional] global connection info, can also be per media
	 */
	inline const Connection* getConnection() const { 
		return connection.isValid() ? &connection : 0; 
	}

  /**
   * Returns the number of media lines in this SessionDescription
   * @return number of m= sections
   */
	inline int getMediaCount() const { return nMedia; }
	
	/**
	 * Returns the n-th MediaDescription in this SessionDescription
	 * @param n - index of m= section to retrieve (0 based)
	 * @return MediaDescription
	 *
	 * @throws IndexOutOfBoundsException when n is out of range
	 */
	inline const MediaDescription& getMediaDescription( int n ) const 
		throw (IndexOutOfBoundsException)
	{ 
		if ( n < nMedia ) return media[n];
		throw IndexOutOfBoundsException( n );
	}

	/**
	 * Returns the media address (ip:port) for the given m= line
	 */
	bool getMediaAddress( sockaddr_in &peer, int mediaIndex ) const;

  /**
   * Writes an answer for this offer to the given buffer
   * @param buf - buffer to write to
   * @param len - size of buffer
   * @param ip - IP address to propose
   * @param localport - port for receiving media
   * @param codec - codec to propose
   */
	int writeAnswer( char buf[], int len, const util::string &ip, int localport,
		E_AVP_CODEC codec ) const;

private:
	int version;				// v=
	Origin origin;				// o=
	util::string sessionName;	// s=
	Connection connection;		// c=

	int nMedia;
	enum { E_MAX_MEDIA = 3 };
	MediaDescription media[E_MAX_MEDIA];	// m= lines, hardcoded maximum for now
};

}

#endif

#include "StdAfx.h"
#include "TRUUFactory.h"

static const char base64digits[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static unsigned char* to64frombits(unsigned char *out, const unsigned char *in, int inlen)
{
	for (; inlen >= 3; inlen -= 3)
	{
		*out++ = base64digits[in[0] >> 2];
		*out++ = base64digits[((in[0] << 4) & 0x30) | (in[1] >> 4)];
		*out++ = base64digits[((in[1] << 2) & 0x3c) | (in[2] >> 6)];
		*out++ = base64digits[in[2] & 0x3f];
		in += 3;
	}
	
	if (inlen > 0)
	{
		unsigned char fragment;

		*out++ = base64digits[in[0] >> 2];
		fragment = (in[0] << 4) & 0x30;
		if (inlen > 1)
			fragment |= in[1] >> 4;
		*out++ = base64digits[fragment];
		*out++ = (inlen < 2) ? '=' : base64digits[(in[1] << 2) & 0x3c];
		*out++ = '=';
	}

	*out = '\0';
	return out;
}

#define BAD	-1
static const char base64val[] = {
    BAD,BAD,BAD,BAD, BAD,BAD,BAD,BAD, BAD,BAD,BAD,BAD, BAD,BAD,BAD,BAD,
    BAD,BAD,BAD,BAD, BAD,BAD,BAD,BAD, BAD,BAD,BAD,BAD, BAD,BAD,BAD,BAD,
    BAD,BAD,BAD,BAD, BAD,BAD,BAD,BAD, BAD,BAD,BAD, 62, BAD,BAD,BAD, 63,
     52, 53, 54, 55,  56, 57, 58, 59,  60, 61,BAD,BAD, BAD,BAD,BAD,BAD,
    BAD,  0,  1,  2,   3,  4,  5,  6,   7,  8,  9, 10,  11, 12, 13, 14,
     15, 16, 17, 18,  19, 20, 21, 22,  23, 24, 25,BAD, BAD,BAD,BAD,BAD,
    BAD, 26, 27, 28,  29, 30, 31, 32,  33, 34, 35, 36,  37, 38, 39, 40,
     41, 42, 43, 44,  45, 46, 47, 48,  49, 50, 51,BAD, BAD,BAD,BAD,BAD
};
#define DECODE64(c)  (isascii(c) ? base64val[c] : BAD)

static int from64tobits( char *out, int outlen, const char *in, int inlen )  
{
	int len = 0;
	register unsigned char digit1, digit2, digit3, digit4;

	/*if (in[0] == '+' && in[1] == ' ')
		in += 2;
	if (*in == '\r')
		return(0);*/

	do {
		digit1 = in[0];
		if (DECODE64(digit1) == BAD)
			return(-1);
		digit2 = in[1];
		if (DECODE64(digit2) == BAD)
			return(-1);
		digit3 = in[2];
		if (digit3 != '=' && DECODE64(digit3) == BAD)
			return(-1);
		digit4 = in[3];
		if (digit4 != '=' && DECODE64(digit4) == BAD)
			return(-1);
		if ( ++len > outlen ) return -1;
		in += 4;
		*out++ = (DECODE64(digit1) << 2) | (DECODE64(digit2) >> 4);		
		if (digit3 != '=')
		{
			*out++ = ((DECODE64(digit2) << 4) & 0xf0) | (DECODE64(digit3) >> 2);
			++len;
			if (digit4 != '=') {
				*out++ = ((DECODE64(digit3) << 6) & 0xc0) | DECODE64(digit4);
				++len;
			}
		}
	} while ( ((inlen-=4)>0) && digit4 != '=' );
	return (len);
}

static unsigned secret = (::rand() << 16) | ::rand();

struct TRUU {
	unsigned aorHashXor;
	unsigned idHashXor;
	unsigned callIdHashXor;
	unsigned cseq;			// CSeq used in REGISTER, to make TRUU unique per registration attempt
							// (not decoded)

	inline TRUU( const util::string &aor, ::Registration::ContactBinding &b )
		: aorHashXor( aor.hash() ^ secret )
		, idHashXor( b.getInstanceId().hash() ^ secret )
		, callIdHashXor( (b.getCallId().hash()/*+b.getContact().hash()*/) ^ secret )
		, cseq ( b.getCSeq() )
	{
		// protect against correlation
		this->aorHashXor ^= this->callIdHashXor;
		this->idHashXor ^= this->callIdHashXor;
		this->cseq ^= this->callIdHashXor;
	}

	inline int serialize( char* buf, size_t buflen ) const {
		char* end = (char*) to64frombits( (unsigned char*) buf, 
			(const unsigned char*) this, sizeof(*this) );
		return (int) ( end - buf ); 
	}

};


int
TRUUFactory::generateTRUU( const util::string &aor, 
						  ::Registration::ContactBinding &binding, char buf[], size_t limit )
{
	TRUU truu( aor, binding );

	// encode as base64 chars in user part of URI
	int n = 4;	// sizeof(sip:)
	strcpy( buf, "sip:" );
	n += truu.serialize( &buf[n], limit - n );
	n += aor.substring( aor.indexOf( '@' ) ).getAsCStr( &buf[n], limit - n );
	::strncat( &buf[n], ";gr", limit - n );
	return n + 3;
}

bool 
TRUUFactory::decodeTRUU( const util::string &truu, TRUUData &decoded )
{
	// inverse base64
	char buf[ sizeof(TRUU) ];
	int len = from64tobits( buf, sizeof(buf), truu.getChars(), truu.getLength() );
	if (len==sizeof(TRUU)) {
		unsigned cidHashXor = *((unsigned*) (&buf[8]));
		decoded.callIdHash = cidHashXor ^ secret;
		decoded.aorHash = *((unsigned*)    (&buf[0])) ^ secret ^ cidHashXor;
		decoded.idHash = *((unsigned*)     (&buf[4])) ^ secret ^ cidHashXor;
		
		TraceEx( "TRUU decoded, aorHash=%x", decoded.aorHash );

		return true;
	} else return false;
}

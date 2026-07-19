#ifndef TRUUFACTORY_H
#define TRUUFACTORY_H

#include "SIPStack.h"
#include "Registration.h"

// #include <Wincrypt.h>

/**
 * Generates TRUUs
 */
class TRUUFactory
{
	inline TRUUFactory() {}
public:
	struct TRUUData {
		unsigned aorHash;
		unsigned idHash;
		unsigned callIdHash;	// Could add Contact URI hash, in case UAC does not use distinct
								// call-ids for registering multiple contacts using outbound
		
	};

	static int generateTRUU( const util::string &aor, ::Registration::ContactBinding &binding, char buf[], size_t limit );
	static bool decodeTRUU( const util::string &truu, TRUUData &decoded );
};

#endif

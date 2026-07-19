#ifndef REGISTRARSTATE_H
#define REGISTRARSTATE_H

#include "SIPStack.h"

#include "../src/util/AtomicStack2.h"
#include "../src/util/rwlock.h"
#include "TRUUFactory.h"

class Registration;

class RegistrationExistsException : public std::runtime_error
{
public:
	inline RegistrationExistsException( Registration &existing ) 
		: runtime_error("Registration exists") {}

	virtual const char *what() const throw ()
    { return runtime_error::what(); }
};

class OutOfResourcesException : public std::runtime_error
{
public:
	inline OutOfResourcesException() : runtime_error("Out Of Resources") {}

	virtual const char *what() const throw ()
		{ return runtime_error::what(); }
};

/**
 * Maintains registration state
 */
class RegistrarState
{
public:
	RegistrarState( unsigned maxRegs );
	~RegistrarState();
	
	Registration* findRegistration( const util::string &toURI ) const;
	Registration* findRegistrationByTRUU( const util::string &truu, TRUUFactory::TRUUData &data ) const;

	void release( Registration &r );

	::Registration& getNewRegistration( const util::string &toURI )
		throw (RegistrationExistsException, OutOfResourcesException);

protected:

	static unsigned regmask;

	// Open-addressed hashtable of registrations
	static Registration *all_regs;

	Registration **active_regs;
	mutable util::RWLock lock;

	// Pools are global
	static util::AtomicStack poolRegs;

	static unsigned maxRegs;
};

#endif

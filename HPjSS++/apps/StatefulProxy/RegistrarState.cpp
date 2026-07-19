#include "StdAfx.h"

#include "RegistrarState.h"
#include "Registration.h"
#include "TRUUFactory.h"

unsigned RegistrarState::regmask = 0;

Registration *RegistrarState::all_regs=0;

// Pools are global
util::AtomicStack RegistrarState::poolRegs;
unsigned RegistrarState::maxRegs=0;

// Two options: bitwise and (&) and modulo (%) for hashing
// Modulo (2^n-1) should work nicely, but is slightly more expensive to compute. Let's try both
// Modulo leaves 1 entry in the table unused (index m)
static inline unsigned INDEX( unsigned i, unsigned m ) {
#ifdef HASH_USE_MODULO
	return i%m;
#else
	return i&m;
#endif
}

// Determines the closest power of 2 strictly larger than n
static inline unsigned ceillog2( unsigned n ) {
	unsigned m = 0x80000000;
	for (; m; m >>=1 ) {
		if (n&m) return (m<<1);
	}
	return 0;
}

RegistrarState::RegistrarState( unsigned maxRegs )
: active_regs(0)
{
	regmask = ceillog2(maxRegs) - 1;				// odd works best :)
	all_regs = new Registration[ maxRegs ];
	for (unsigned n=0; n<maxRegs; ++n) {
		poolRegs.push( &all_regs[n] );
	}

	void* mem = 0;
	int err = ::posix_memalign( &mem, 0x1000, (regmask+1)*sizeof(Registration*) );
	assert( err==0 );
	active_regs = new (mem) Registration*[ regmask+1 ];
	memset( active_regs, 0, (regmask+1) * sizeof(Registration*) );
}

RegistrarState::~RegistrarState()
{
	while ( Registration* r = (Registration*) poolRegs.pop() );

	delete [] all_regs;
	all_regs = 0;
	::free( active_regs );
}

::Registration&
RegistrarState::getNewRegistration( const util::string &canonicalURI )
	throw (RegistrationExistsException, OutOfResourcesException)
{
	unsigned hash = canonicalURI.hash();

	// Allocate *before* looking for a place: else we need to undo changes
	// XX Could do this within the critical section, then atomics are not needed;
	// a simple list pointer would suffice
	// But do 'unregister' and 'reuse' always coincide?
	Registration *st = (Registration *) poolRegs.pop();
	if (!st) {
		throw OutOfResourcesException();
	}
	assert( st->nextInBucket == 0 );

	unsigned index = INDEX(hash,regmask);
	TraceEx( "About to lock for write..." );
	lock.lock_for_write();		// XX Could lock for read first
	Registration *h = active_regs[ index ];
	if (h) {
		Registration *tail;
		do {
			if ( h->matches( canonicalURI ) ) {
				lock.unlock();
				poolRegs.push( st );
				throw RegistrationExistsException( *h );
			}
			tail = h;
		} while ( (h = (Registration*) h->nextInBucket) );
		tail->nextInBucket = st;	// FIFO
	} else {
		active_regs[ index ] = st;
	}
	// Better to do this before putting it in the table?
	st->initialize( canonicalURI );

#ifdef _DEBUG
	st->unregistered = false;
#endif
	lock.unlock();
	return *st;

}

::Registration*
RegistrarState::findRegistrationByTRUU( const util::string &truu, TRUUFactory::TRUUData &data ) const
{
	if (TRUUFactory::decodeTRUU( truu, data )) {
		// Check for the common case first, without locking? index can contain a clash
		register unsigned index = INDEX(data.aorHash,regmask);
		Registration *st = active_regs[index];
		if (st==0) {
			TraceEx( "findRegistration -> 0" );
			return 0;
		}

		// If something is there, apply locking. Read it again
		lock.lock_for_read();
		for ( st = active_regs[index]; st; st = (Registration*) st->nextInBucket ) {
			if ( st->matches( data.aorHash ) ) break;
		}
		lock.unlock();
		return st;
	}
	return 0;
}

::Registration*
RegistrarState::findRegistration( const util::string &canonicalURI ) const
{
	unsigned hash = canonicalURI.hash();

	// Check for the common case first, without locking? index can contain a clash
	register unsigned index = INDEX(hash,regmask);
	Registration *st = active_regs[index];
	if (st==0) {
		TraceEx( "findRegistration -> 0" );
		return 0;
	}

	// If something is there, apply locking. Read it again
	lock.lock_for_read();
	for ( st = active_regs[index]; st; st = (Registration*) st->nextInBucket ) {
		if ( st->matches( canonicalURI ) ) {
//			assert( !st->unregistered );
			break;
		}
	}
	lock.unlock();
	return st;
}

void
RegistrarState::release( Registration &st )
{
#ifdef _DEBUG
	assert( st.unregistered == false );
#endif

	unsigned hash = st.getHash();

	unsigned index = INDEX(hash,regmask);
	Registration *prev=0;
	lock.lock_for_write();
	for (Registration *t = active_regs[index]; t;
		prev=t, t = (Registration*) t->nextInBucket ) {
		if ( t == &st ) {
			if (prev==0) {
				active_regs[index] = (Registration*)st.nextInBucket;
			} else {
				prev->nextInBucket = st.nextInBucket;
			}
			break;
		}
	}
	lock.unlock();
	st.nextInBucket = 0;
#ifdef _DEBUG
	// TraceEx( "### RELEASE %p", &st );
	st.unregistered = true;
#endif

	poolRegs.push( &st );
}

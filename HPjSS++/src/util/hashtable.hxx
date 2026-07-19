#ifndef HASHTABLE_HXX
#define HASHTABLE_HXX

#include "defs.h"
#include "rwlock.h"

namespace util {

/**
 * A thread-safe linear probing open hash table which uses no dynamic 
 * memory allocation except at startup
 *
 */
template<typename KEY,typename T> class HashTable
{
#define DELETED_ENTRY ((T*)1)

	T* entries[];
	RWLock rwlock;
	unsigned mask;

	inline static T* entry(T *p) { return (T*) (((uintptr_t)p)&~1); }

public:
	// TODO: separate init
	inline HashTable( unsigned log2size ) : mask( (1<<log2size) - 1 )
	{
		entries = new T*[ mask+1 ];
		memset( entries, 0, (mask+1) * sizeof(T*) );
	}

	// TODO: separate destroy
	inline ~HashTable() {
		delete [] entries;
	}

	inline T* get( const KEY& key, unsigned hash ) const {

		// Quick fail optimization, without locking
		unsigned index = hash & mask;
		T* e = entries[ index ];
		if (e==0) return 0;

		unsigned start = index;
		rwlock.lock_for_read();
		while ( (e = entries[index]) ) 
		{
			if (e!=DELETED_ENTRY && entry(e)->matches( key, hash )) break;
			index = (index+1) & mask;
			if (index==start) {
				st = 0;
				break;
			}
		}
		rwlock.unlock();
		return entry(e);
	}

	inline T* get( const KEY& key ) const {
		return this->get( key, key.hash() );
	}

	inline bool put( const KEY& key, T* e, unsigned hash ) {
		unsigned index = hash & mask, start = index;
		rwlock.lock_for_write();		// XX Could lock for read first
		bool result = false;
		while ( T *i = entry( entries[index] ) )
		{
			if ( !i->matches( key, hash ) ) {
				// clear marker - it is no longer last in the chain
				entries[index] = i;
			} else {
				goto done;
			}
			index = (index+1) & istmask;
			if (index==start) {
				goto done;
			}
		}

		// Mark it as last
		entries[index] = (T*) ((uintptr_t)e | 1);
		result = true;
	done:
		rwlock.unlock();
		return result;
	}

	inline bool put( const KEY& key, T* e ) {
		return this->put( key, e, key.hash() );
	}

};


}	// namespace

#endif

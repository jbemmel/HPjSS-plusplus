#ifndef TRANSACTIONSTATE_H
#define TRANSACTIONSTATE_H

#include "../util/AtomicStack2.h"
#include "../util/rwlock.h"

//#include "INVITECTransaction.h"
//#include "NonINVITECTransaction.h"

namespace SIP { 
namespace impl {

class ClientTransactionBase;
class ServerTransactionBase;
class INVITECTransaction;
class INVITESTransaction;
class NonINVITECTransaction;
class NonINVITESTransaction;
class IOPoint;

/**
 * Maintains global and per-txpoint transaction state
 */
class TransactionState
{
public:
	TransactionState();
	~TransactionState();

	void allocSTs( TrafficProfile::E_ROLE role );

	static void reuseST( ServerTransactionBase &st );	
	
	static inline void reuseICT( util::StackItem &ct ) {
		poolICT.push( &ct );
	}

	static inline void reuseNICT( util::StackItem &ct ) {
		poolNICT.push( &ct );
	}

	static unsigned printResources( FILE *f );

	static void processTimerC();

	ServerTransactionBase* findST( const SIPRequest &req ) const;
	void unregisterST( ServerTransactionBase &st );

	/**
	 * CT related methods
	 */
	void registerCT( ClientTransactionBase &ct ) throw (TransactionExistsException);
	ClientTransactionBase* findCT( const SIPResponse &res ) const;
	void printHashTable( FILE *f );

	ServerTransaction& getNewServerTransaction( 
		SIPRequest &req, IOPoint &t, Dialog *dialog )
		throw (TransactionExistsException, InsufficientMemoryException,InvalidArgumentException);

	static ClientTransaction& getNewClientTransaction( 
		SIPRequest &req, SIPTxPointImpl &t, ServerTransaction* st )
		throw (InsufficientMemoryException);

	/**
	 * Returns the current load on this TxPoint, in terms of
	 * the percentage of servertransactions in use
	 * @return load as 0..100
	 */
	inline unsigned getLoad( bool ist ) const {
		// maxSTS * 8 for NIST
		if ( ist )
			return maxISTs ? (100 - (100 * poolIST.getApproximateSize()) / maxISTs) : 0;
		else
			return maxNISTs ? (100 - (100 * poolNIST.getApproximateSize()) / maxNISTs) : 0;
	}

	void reportConnectionError( IOPoint &transport ); 

	bool isMergedRequest( const SIPRequest &invite ) const;

	/**
	 * Removes references to the given IOPoint for active servertransactions
	 */
	void removeReferences( IOPoint &io );

private:
	friend class SIPStackImpl;
	static void initState( const TrafficProfile &p );
	static void abortTransactions(  ) throw (IOException);
	static void freeState(  );

protected:
	// Bitmask describing which requests we handle statefully
	unsigned statefulRequests;

	// Internal lookup functions
	INVITESTransaction* findIST( const SIPRequest &req, unsigned hash ) const;
	NonINVITESTransaction* findNIST( const SIPRequest &req, unsigned hash ) const;

	/**
	 * ST related state
	 */
	static unsigned istmask;
	static unsigned nistmask;

	// Open-addressed hashtable of server transactions, split between I and NI
	// because lifetimes differ significantly
	static INVITESTransaction *all_ists;
	static NonINVITESTransaction *all_nists;

	// Active transactions are per IOPoint
	INVITESTransaction **active_ists;
	NonINVITESTransaction **active_nists;
	mutable util::RWLock rwIST;
	mutable util::RWLock rwNIST;

	// Pools are global
	static util::AtomicStack poolIST, poolNIST;

	static unsigned maxICTs, maxISTs, maxNICTs, maxNISTs;

	static INVITECTransaction *icts;		///< Array of maxICTs INVITE CTs
	static NonINVITECTransaction *nicts;	///< Array of maxNICTs non-INVITE CTs

	static util::AtomicStack poolICT, poolNICT;
};

}}	// namespace

#endif

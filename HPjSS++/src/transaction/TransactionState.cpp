#include "StdAfx.h"

#include "TransactionState.h"

#include "TransactionBase.h"
#include "INVITESTransaction.h"
#include "NonINVITESTransaction.h"
#include "INVITECTransaction.h"
#include "NonINVITECTransaction.h"

namespace SIP { namespace impl {

unsigned TransactionState::istmask = 0;
unsigned TransactionState::nistmask = 0;

INVITESTransaction *TransactionState::all_ists=0;
NonINVITESTransaction *TransactionState::all_nists=0;

// Pools are global
util::AtomicStack TransactionState::poolIST, TransactionState::poolNIST;

/// @todo per TxPoint
unsigned TransactionState::maxICTs=0;
unsigned TransactionState::maxISTs=0;
unsigned TransactionState::maxNICTs=0;
unsigned TransactionState::maxNISTs=0;

INVITECTransaction*    TransactionState::icts  = 0;	///< Array of maxCTs INVITE CTs
NonINVITECTransaction* TransactionState::nicts = 0;	///< Array of maxCTs non-INVITE CTs

util::AtomicStack TransactionState::poolICT, TransactionState::poolNICT;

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

TransactionState::TransactionState()
: statefulRequests(0), active_ists(0), active_nists(0)
{

}

// static 
void 
TransactionState::initState( const TrafficProfile &p )	// checked: p.isStateful
{
	switch (p.role)
	{
	case TrafficProfile::E_UAC:
		maxICTs  = p.callsPerSecond * (p.avgTimeToAnswer+(2*p.T1)/1000);
		maxISTs  = maxICTs/2;	// not 0, eg incoming calls
		// a bit more than T2
		maxNICTs = (unsigned) ((p.T2/990.0) * p.callsPerSecond * p.avgNonInviteRequestsPerCall );	
		maxNISTs = 10;	// not 0, eg BYE processing
		break;

	case TrafficProfile::E_B2BUA:
		maxICTs  = p.callsPerSecond * (p.avgTimeToAnswer+(2*p.T1)/1000);
		maxISTs  = (unsigned) (p.callsPerSecond * (p.avgTimeToAnswer+1) * 1.05);	// allow 5% variation
		maxNICTs = (unsigned) ((p.T2/990.0) * p.callsPerSecond * p.avgNonInviteRequestsPerCall );	
		maxNISTs = (p.callsPerSecond * p.avgNonInviteRequestsPerCall) * (((64+3)*p.T1)/1000);

		// debug: what happens if no more CT resources for BYE...
		// maxNICTs = 0;
		break;

	case TrafficProfile::E_UAS:
		maxICTs  = 1;	/// @todo may need some for reINVITEs
		maxISTs  = (unsigned) (p.callsPerSecond * (p.avgTimeToAnswer+1) * 1.05);	// allow 5% variation
		
		// need some to send BYE, assume we will send 50% (could be a param)
		maxNICTs = (p.callsPerSecond * p.avgNonInviteRequestsPerCall) / 2;	
		
		// lifetime: 32 (64*T1) + a bit
		maxNISTs = (p.callsPerSecond * p.avgNonInviteRequestsPerCall) * (((64+3)*p.T1)/1000);
		break;

	case TrafficProfile::E_UACUAS:
		maxICTs  = p.callsPerSecond * (p.avgTimeToAnswer+(2*p.T1)/1000);
		maxISTs  = (unsigned) (p.callsPerSecond * (p.avgTimeToAnswer+1) * 1.05);	// allow 5% variation
		// a bit more than T2
		maxNICTs = (unsigned) ((p.T2/990.0) * p.callsPerSecond * p.avgNonInviteRequestsPerCall );	
		maxNISTs = (p.callsPerSecond * p.avgNonInviteRequestsPerCall) * (((64+3)*p.T1)/1000);
		break;

	case TrafficProfile::E_STATEFUL_PROXY:
		// add 2*RTT, allow 5% variation
		maxICTs  = (unsigned) (p.callsPerSecond * (p.avgTimeToAnswer+(2*p.T1)/1000) * 1.05);
		maxISTs  = (unsigned) (p.callsPerSecond * (p.avgTimeToAnswer+(2*p.T1)/1000) * 1.05);
		// T2+1.5RTT second
		maxNICTs = ((p.T2+3*p.T1) * p.callsPerSecond * p.avgNonInviteRequestsPerCall ) / 1000;	
		maxNISTs = (p.callsPerSecond * p.avgNonInviteRequestsPerCall) * 33;	// lifetime: 32 + a bit
		break;

	case TrafficProfile::E_STATELESS_PROXY:
		// all 0
		break;
	}

	LOG( E_LEVEL_INFO, E_TRANSACTION, "maxICTs=%d maxNICTs=%d maxISTs=%d maxNISTs=%d",
		maxICTs, maxNICTs, maxISTs, maxNISTs );

	if ( maxISTs > 0 ) {
		istmask = ceillog2(maxISTs) - 1;				// odd works best :)
		all_ists = new INVITESTransaction[ maxISTs ];
		for (unsigned n=0; n<maxISTs; ++n) {
			poolIST.push( &all_ists[n] );
		}
	}

	// Non-INVITE server transactions live longer (32s), so usually more of them (~ *8)
	if ( maxNISTs > 0 ) {
		nistmask = ceillog2(maxNISTs) - 1;
		all_nists = new NonINVITESTransaction[ maxNISTs ];
		for (unsigned o=0; o<maxNISTs; ++o) {
			poolNIST.push( &all_nists[o] );
		}
	}

	// Allocate all CTs (could optimize: cur size = 100, 
	// 128 is a power of 2, faster array indexing)
	if ( maxICTs > 0 ) {
		icts  = new INVITECTransaction[ maxICTs ];
		for (unsigned t=0; t<maxICTs; ++t) {
			poolICT.push( &icts[t] );
		}
	}

	if ( maxNICTs > 0 ) {
		nicts = new NonINVITECTransaction[ maxNICTs ];
		for (unsigned t2=0; t2<maxNICTs; ++t2) {
			poolNICT.push( &nicts[t2] );
		}
	}
}

// static 
void 
TransactionState::abortTransactions( ) throw (IOException)
{
	TraceEx( "TransactionState::abortTransactions( )" );

	// To be nice, could first send CANCEL on all INVITE CTs...

	// Abort CTs
	unsigned n;
	for (n=0; n<maxICTs; ++n) {
		icts[n].abort();	// not cancel! that doesn't remove it
	}
	for (n=0; n<maxNICTs; ++n) {
		nicts[n].abort();
	}
	for (n=0; n<maxISTs; ++n) {
		all_ists[n].abort();
	}
	for (n=0; n<maxNISTs; ++n) {
		all_nists[n].abort();
	}	
}

// static 
void 
TransactionState::freeState( )
{
	LOG( E_LEVEL_TRACE, E_TRANSACTION, "freeing transaction state" );

	// Abort CTs, this may send CANCEL
	abortTransactions();

	delete [] all_ists;
	delete [] all_nists;
	delete [] icts;
	delete [] nicts;

	all_ists = 0;
	all_nists = 0;		
	icts = 0;	
	nicts = 0;

	maxICTs = 0;
	maxISTs = 0;
	maxNICTs = 0;
	maxNISTs = 0;
}

/// @todo UDP/TCP should have access to same STs -> redesign
void 
TransactionState::allocSTs( TrafficProfile::E_ROLE role )	// hashtables, per Tx point
{
	assert( active_ists == 0 && active_nists == 0);

	//
	// Note: the size of these tables is 2* the next power of 2 from maxSTS
	// (and 8*maxSTS for non-INVITE). Therefore, when all transactions are
	// used there should still be (1<<ceil(log2(maxSTS))) - maxSTS free 
	// buckets. For example, for maxSTS = 2500, tablesize is 8192, so at
	// most 31% gets filled (rest possibly with dummy '1' entries). 
	// On average, iteration for a free bucket
	// should require at most 2 steps (assuming a good hash function)
	//
	if (istmask!=0) {
		void* mem = 0; // = ::malloc( (istmask+1)*sizeof(INVITESTransaction*) );
		int err = ::posix_memalign( &mem, 0x1000, (istmask+1)*sizeof(INVITESTransaction*) );
		assert( err==0 );
		active_ists = new (mem) INVITESTransaction*[ istmask+1 ];
		memset( active_ists, 0, (istmask+1) * sizeof(INVITESTransaction*) );

		statefulRequests |= SIPMessage::INVITE;
	}

	if (nistmask!=0) {
		void* mem = 0; // ::malloc( (nistmask+1)*sizeof(NonINVITESTransaction*) );
		int err = ::posix_memalign( &mem, 0x1000, (nistmask+1)*sizeof(NonINVITESTransaction*) );
		assert( err==0 );
		active_nists = new (mem) NonINVITESTransaction*[ nistmask+1 ];
		memset( active_nists, 0, (nistmask+1) * sizeof(NonINVITESTransaction*) );

		/// @todo App could tweak this further
		statefulRequests |= ( SIPMessage::ALL & ~SIPMessage::INVITE);
	}

	// Fix stateful settings for UAC/UAS
	switch (role)
	{
	case TrafficProfile::E_UAC:
	case TrafficProfile::E_UAS:
	case TrafficProfile::E_UACUAS:
	case TrafficProfile::E_B2BUA:
		statefulRequests = SIPMessage::ALL;
		break;
	}
}

void 
TransactionState::removeReferences( IOPoint &io )
{
	if ( active_ists ) {
		rwIST.lock_for_read();		// recurses, does not cause deadlock
		for (unsigned i=0; i<=istmask; ++i) {
			INVITESTransaction *ist = active_ists[i];
			if (ist) {
				do {
					ist->removeReference( io );
				} while (( ist = (INVITESTransaction*) ist->nextInBucket ));
			}
		}
		rwIST.unlock();
	}

	if (active_nists) {
		rwNIST.lock_for_read();
		for (unsigned j=0; j<=nistmask; ++j) {
			NonINVITESTransaction *nist = active_nists[j];
			if (nist) {
				do {
					nist->removeReference( io );
				} while (( nist = (NonINVITESTransaction*) nist->nextInBucket ));
			}
		}
		rwNIST.unlock();
	}
}

TransactionState::~TransactionState()
{
	::free( active_ists );
	::free( active_nists );
}

// static
ClientTransaction& 
TransactionState::getNewClientTransaction( 
	SIPRequest &req, SIPTxPointImpl &tx, ServerTransaction* st )
	throw (InsufficientMemoryException)
{
	assert( req.getMethodToken() != M_ACK );

	ClientTransactionBase* ct = (ClientTransactionBase*)
		(req.getMethodToken() != M_INVITE ? poolNICT.pop() : poolICT.pop() );

	if (ct) {
		// CTs are not maintained per TXPoint, still set one
		//
		ct->setRequest( req, static_cast<ServerTransactionBase*>(st), tx );
		return *ct;
	} else {
		// only occurs when more cps than provisioned for
		LOG( E_LEVEL_WARNING, E_TRANSACTION, 
			"Insufficient CT resources for %.*s maxICT=%d maxNICT=%d", 
			req.getMethod().getLength(), req.getMethod().getChars(), 
			maxICTs, maxNICTs );
		throw InsufficientMemoryException( "Insufficient CT resources" );
	}
}

ServerTransaction& 
TransactionState::getNewServerTransaction( SIPRequest &req, IOPoint &t, Dialog *d ) 
	throw (TransactionExistsException, InsufficientMemoryException, InvalidArgumentException)
{
	unsigned hash = req.hash();	
	switch ( req.getMethodToken() )
	{
	case M_INVITE:
	{
		// Allocate *before* looking for a place: else we need to undo changes
		// XX Could do this within the critical section, then atomics are not needed;
		// a simple list pointer would suffice
		// But do 'unregister' and 'reuse' always coincide?
		INVITESTransaction *st = (INVITESTransaction *) poolIST.pop();
		if (!st) {
			throw InsufficientMemoryException( "Insufficient IST resources" );
		}
		assert( st->nextInBucket == 0 );

		unsigned index = INDEX(hash,istmask);
		rwIST.lock_for_write();		// XX Could lock for read first
		INVITESTransaction *h = active_ists[ index ];
		if (h) {
			INVITESTransaction *tail;
			//
			// TODO: Protect against DoS attack using hash collisions?
			// e.g. by limiting max length of hash buckets
			//
			do {
				if ( h->matches( req, hash ) ) {
					rwIST.unlock();
					poolIST.push( st );
					throw TransactionExistsException( req, *h );
				}
				tail = h;
			} while ( (h = (INVITESTransaction*) h->nextInBucket) );
			tail->nextInBucket = st;	// FIFO
		} else {
			active_ists[ index ] = st;
		}
		// Better to do this before putting it in the table?
		st->setRequest( req, hash, TransactionBase::PROCEEDING, t, (DialogImpl*) d );
		rwIST.unlock();
		return *st;
	}

	case M_ACK:
		assert(0);
		throw InvalidArgumentException( "Cannot create ST for ACK" );

	default:
		NonINVITESTransaction *st = (NonINVITESTransaction *) poolNIST.pop();
		if (!st) {
			throw InsufficientMemoryException( "Insufficient NIST resources" );
		}
#ifdef _DEBUG
		assert( st->unregistered );
#endif

		unsigned index = INDEX(hash,nistmask);
		rwNIST.lock_for_write();		// XX Could lock for read first
		NonINVITESTransaction *h = active_nists[ index ];
		if (h) {
			NonINVITESTransaction *tail;
			do {
				if ( h->matches( req, hash ) ) {
					rwNIST.unlock();
					poolNIST.push( st );
					throw TransactionExistsException( req, *h );
				}
				tail = h;
			} while ( (h = (NonINVITESTransaction*) h->nextInBucket) );

			
			tail->nextInBucket = st;	// FIFO
		} else {
			active_nists[ index ] = st;
		}
		// Better to do this before putting it in the table? "should not" matter
		st->setRequest( req, hash, TransactionBase::TRYING, t, (DialogImpl*) d );
		rwNIST.unlock();
		return *st;
	}
}

INVITESTransaction* 
TransactionState::findIST( const SIPRequest &req, unsigned hash ) const
{
	// Check for the common case first, without locking? index can contain a clash
	register unsigned index = INDEX(hash,istmask);
	INVITESTransaction *st = active_ists[index];
	if (st==0) {
		// TraceEx( "findIST -> 0" );
		return 0;
	}

	// If something is there, apply locking. Read it again
	rwIST.lock_for_read();
	for ( st = active_ists[index]; st; st = (INVITESTransaction*) st->nextInBucket ) {
		if ( st->matches( req, hash ) ) break;
	}
	rwIST.unlock();
	return st;
}

bool 
TransactionState::isMergedRequest( const SIPRequest &invite ) const
{
	rwIST.lock_for_read();
	for (unsigned i=0; i<istmask; ++i) {
		for ( INVITESTransaction *st = active_ists[i]; st; st = (INVITESTransaction*) st->nextInBucket ) {
			if ( st->isMergedRequest( invite ) ) {
				rwIST.unlock();
				return true;
			}
		}
	}
	rwIST.unlock();
	return false;
}

NonINVITESTransaction* 
TransactionState::findNIST( const SIPRequest &req, unsigned hash ) const
{
	// Check for the common case first, without locking? index can contain a clash
	register unsigned index = INDEX(hash,nistmask);
	NonINVITESTransaction *st = active_nists[index];
	if (st==0) return 0;

	// If something is there, apply locking. Read it again
	rwNIST.lock_for_read();
	for ( st = active_nists[index]; st; st = (NonINVITESTransaction*) st->nextInBucket ) {
		if ( st->matches( req, hash ) ) break;
	}
	rwNIST.unlock();
	return st;
}

/**
 * Note: switched to linear probing (instead of quadratic) since the latter
 * is hard to implement efficiently: i = (i*2) % size does not work ( 0 remains 0 )
 * and i = (i*2+1) % size quickly becomes full:
 * 0, 1, 3, 7, 15, 31=1 (when size=15)
 *
 * Profiling shows this function to be the hotspot, 37% of the time is 
 * spent here...
 *
 * To see if it is lock contention, split up those functions
 *
 * @see also http://www.maths.lse.ac.uk/Courses/MA407/del-hash.pdf#search=%22open%20hashing%20delete%22
 */
ServerTransactionBase*
TransactionState::findST( const SIPRequest &req ) const
{
	SIPMessage::TYPE type = req.getType();
	// TraceEx( "TransactionState::findST type=%x mask=%x", type, statefulRequests );

	// First check for stateless operation
	if ((statefulRequests & type)==0) return 0;

	/**
	 * Time spent seems to be mostly here!
	 */
	unsigned hash = req.hash();

	ServerTransactionBase *st = 0;

	// First check non-INVITE, in particular find CANCEL ST 
	// before INVITE ST it cancels
	if (type & ~(SIPMessage::INVITE|SIPMessage::ACK)) {
		st = findNIST( req, hash ); 

		// dont return 0 or DELETED (latter checked in findNIST)
		if ( (type!=SIPMessage::CANCEL) || st ) return st;	

		// Code comes here -> hash may be used for CANCEL. 
		// Adjust to match an INVITE hash, if non-RFC3261
		if ( !req.isRFC3261Compliant() ) {	// RFC3261 compliant?
			hash = (hash - M_INVITE + M_CANCEL) | 0x80000000;
		}
	}
	// XX Assuming CANCEL only for INVITE here
	// (non-INVITE ST would clash in table)
	return findIST( req, hash );
}


void
TransactionState::unregisterST( ServerTransactionBase &st )
{
#ifdef _DEBUG
	assert( st.unregistered == false );
#endif

	unsigned hash = st.getHash();
	//LOG( E_LEVEL_TRACE, E_TRANSACTION, "unregisterST(%p) hash=%d hash&istmask=%d", 
	//	&st, hash, hash & istmask );	
	
	if ( st.getMessageType() == SIPMessage::INVITE ) {
		unsigned index = INDEX(hash,istmask);
		INVITESTransaction *prev=0;
		rwIST.lock_for_write();
		for (INVITESTransaction *t = active_ists[index]; t; 
			prev=t, t = (INVITESTransaction*) t->nextInBucket ) {
			if ( t == &st ) {
				if (prev==0) {
					active_ists[index] = (INVITESTransaction*)st.nextInBucket;
				} else {
					prev->nextInBucket = st.nextInBucket;
				}
				break;
			}
		}		
		rwIST.unlock();
	} else {
		unsigned index = INDEX(hash,nistmask);
		NonINVITESTransaction *prev=0;
		rwNIST.lock_for_write();
		for (NonINVITESTransaction *t = active_nists[index]; t; 
			prev=t, t = (NonINVITESTransaction*) t->nextInBucket ) {
			if ( t == &st ) {
				if (prev==0) {
					active_nists[index] = (NonINVITESTransaction*) st.nextInBucket;
				} else {
					prev->nextInBucket = st.nextInBucket;
				}
				break;
			}
		}
		rwNIST.unlock();
	}
	st.nextInBucket = 0;
#ifndef NDEBUG
	st.unregistered = true;
#endif
}

// static
void 
TransactionState::reuseST( ServerTransactionBase &st )
{
	if (st.reuse()) {
		poolIST.push( &st );
	} else {
		poolNIST.push( &st );
	}
}

ClientTransactionBase*
TransactionState::findCT( const SIPResponse &res ) const
{
	TOKEN m = res.getCSeqHeader().getMethodToken();

	if ( statefulRequests & SIPMessage::convert(m) ) {

		// Via branch should be valid (inserted by us)
		const string viaBranch = res.getFirstViaHeader().getBranch();
			
		//
		// CANCEL CTs have the same branch id as the INVITE CT they target. Hence,
		// we add an additional 'i' parameter to the Via header to distinguish them
		//
		// Alternatively, as in Java, we could use a different string class for
		// CANCEL branches, and have it return a different hash. Or, we could
		// maintain a hashtable for CANCEL CTs (to avoid dependency on 'i')
		//
		ClientTransactionBase *c = (m!=M_CANCEL) 
			? ClientTransactionBase::branch2trans( viaBranch )
			: ClientTransactionBase::branch2cancel( viaBranch, 
				res.getFirstViaHeader().getParameter("i") );
		
		// Check for a valid, aligned pointer
		if (c && ((((intptr_t)c)&(sizeof(void*)-1))==0) ) {
			if ( m != M_INVITE) {
				if (c>=&nicts[0] && c<&nicts[maxNICTs]) {
					return c->checkMatch( viaBranch );
				}
			} else {
				if (c>=&icts[0] && c<&icts[maxICTs] ) {
					return c->checkMatch( viaBranch );
				}
			}
		} else {
			assert(c==0);
		}
	} else {
		LOG( E_LEVEL_TRACE, E_TRANSACTION | E_LOG_DEBUG,
			"No CT match (mask=%x)", statefulRequests );
	}
	return 0;
}

// static
void 
TransactionState::processTimerC()
{
	for (unsigned t=0; t<maxICTs; ++t) {
		try {
			icts[t].processTimerC();
		} catch (IOException &io) {
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"Warning: IO exception during processTimerC: %s", io.what() );
		} catch (InsufficientMemoryException&) {
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"Warning: could mean not enough CT resources for processTimerC" );
			
			// Then kill it! Else it stays around forever
			icts[t].abort();
			
			// next may fail too, but not sure ( may be only this specific message is too large )
		} catch (...) {
			LOG( E_LEVEL_WARNING, E_TRANSACTION, 
				"Warning: Timer C caught an unexpected exception" );
		}
	}

	/* Debug
	for (unsigned i=0; i<maxISTs; ++i) {
		if (all_ists[i].getState() != TransactionBase::UNDEFINED) {
			all_ists[i].getRequest().print();
		}
	}*/
}

// static
unsigned
TransactionState::printResources( FILE *f )
{
	// XX In truth a bit more
	unsigned mem = (maxICTs - poolICT.getApproximateSize()) * sizeof(INVITECTransaction)
				 + (maxNICTs - poolNICT.getApproximateSize()) * sizeof(NonINVITECTransaction)
				 + (maxISTs - poolIST.getApproximateSize()) * sizeof(INVITESTransaction)
				 + (maxNISTs - poolNIST.getApproximateSize()) * sizeof(NonINVITESTransaction);

	::fprintf( f, "CTS=%04d %04d(%04d,%04d) STS=%04d %06d(%04d,%06d)",
	// ::fprintf( f, "\t%05d\t%05d\t%05d\t%05d\t%05d\t%05d\t%05d\t%05d",
		(maxICTs - poolICT.getApproximateSize()), 
		(maxNICTs - poolNICT.getApproximateSize()),
		poolICT.getApproximateSize(), poolNICT.getApproximateSize(),
		(maxISTs - poolIST.getApproximateSize()), 
		(maxNISTs - poolNIST.getApproximateSize()),
		poolIST.getApproximateSize(), poolNIST.getApproximateSize()
	);
	/*
	static int count = 0;
	if ( (++count % 100) == 0 ) {
		unsigned n;
		for (n=0; n<maxICTs; ++n) {
			if (icts[n].getState() != TransactionBase::UNDEFINED) {
				TraceEx( "ICT(%p) state: %d", &icts[n], icts[n].getState() );
			}
		}
		for (n=0; n<maxNICTs; ++n) {
			if (nicts[n].getState() != TransactionBase::UNDEFINED) {
				TraceEx( "NICT(%p) state: %d", &nicts[n], nicts[n].getState() );
			}
		}
		for (n=0; n<maxISTs; ++n) {
			if (all_ists[n].getState() != TransactionBase::UNDEFINED) {
				TraceEx( "IST(%p) state: %d", &all_ists[n], all_ists[n].getState() );
			}
		}
		for (n=0; n<maxNISTs; ++n) {
			if (all_nists[n].getState() != TransactionBase::UNDEFINED) {
				TraceEx( "NIST(%p) state: %d", &all_nists[n], all_nists[n].getState() );
			}
		}

		//for (TxContext *t = TxContext::firstTx; t; t = t->nextTx) {
		//	if (t->state != TxContext::S_POOLED) {
		//		TraceEx( "TxContext(%p) not pooled but %d", t, t->state );
		//	}
		//}
	}*/
	return mem;
}

// debug
// TxContext *TxContext::firstTx = 0;

void 
TransactionState::printHashTable( FILE *f )	// show some stats on the hashing, without locking
{
	unsigned emptyIST=0, emptyNIST=0;
	unsigned maxChainIST=0, maxChainNIST=0;
	unsigned i;

	for (i=0; i<=istmask; ++i) {
		// XX safe to walk down these chains?
		INVITESTransaction *ist = active_ists[i];
		if (ist) {
			unsigned chainlength = 0;
			do {
				++chainlength;
			} while (( ist = (INVITESTransaction*) ist->nextInBucket ));
			if (chainlength>maxChainIST) maxChainIST = chainlength;
		} else ++emptyIST;
	}

	for (i=0; i<=nistmask; ++i) {
		// XX safe to walk down these chains?
		NonINVITESTransaction *ist = active_nists[i];
		if (ist) {
			unsigned chainlength = 0;
			do {
				++chainlength;
			} while (( ist = (NonINVITESTransaction*) ist->nextInBucket ));
			if (chainlength>maxChainNIST) maxChainNIST = chainlength;
		} else ++emptyNIST;
	}
	fprintf( f, "\nAvailable %02.2f%%(IST) %02.2f%%(NIST) max_chain=%d(IST) %d(NIST)",
		(emptyIST * 100.0) / istmask, (emptyNIST * 100.0) / nistmask, maxChainIST, maxChainNIST );
}

void 
TransactionState::reportConnectionError( IOPoint &transport )
{
	// trigger timeouts on ongoing client&server transactions
	for (unsigned t=0; t<maxICTs; ++t) {
		icts[t].checkTransportError( transport );
	}
	for (unsigned x=0; x<maxNICTs; ++x) {
		nicts[x].checkTransportError( transport );
	}

	rwIST.lock_for_read();		// recurses, does not cause deadlock
	for (unsigned i=0; i<=istmask; ++i) {
		// XX safe to walk down these chains?
		INVITESTransaction *ist = active_ists[i];
		if (ist) {
			do {
				if (ist->io == &transport) {
					ist->abort();	/// @todo signal app
				}
			} while (( ist = (INVITESTransaction*) ist->nextInBucket ));
		}
	}
	rwIST.unlock();

	rwNIST.lock_for_read();
	for (unsigned j=0; j<=nistmask; ++j) {
		// XX safe to walk down these chains?
		NonINVITESTransaction *ist = active_nists[j];
		if (ist) {
			do {
				if (ist->io == &transport) {
					ist->abort();	/// @todo signal app
				}
			} while (( ist = (NonINVITESTransaction*) ist->nextInBucket ));
		}
	}
	rwNIST.unlock();
}

}}	// namespace

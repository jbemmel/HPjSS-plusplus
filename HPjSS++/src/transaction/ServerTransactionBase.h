#ifndef SERVERTRANSACTION_BASE_H
#define SERVERTRANSACTION_BASE_H

#include "ServerTransaction.h"
#include "ClientTransactionBase.h"
#include "../dialog/DialogImpl.h"
#include "../transport/IOPoint.h"

namespace SIP { namespace impl {
	
class ListeningPoint;

class INVITESTransaction;
class NonINVITESTransaction;

/**
 *
 * Note: need to declare ServerTransaction first, cast from 
 * ServerTransaction to ServerTransactionBase is used
 */
class ServerTransactionBase : public ServerTransaction, public TransactionBase
{
	friend class SIPTxPointImpl;	// calls onRequest

	virtual ClientTransaction* getCTs() const { return cts; }

	/**
	 * Called when a matching request is received (e.g. ACK, CANCEL or retransmission)
	 */
	virtual void onRequest( SIPRequest &r ) = 0;

	void releaseErrorResponse();
	bool setBestErrorResponse( SIPResponse& res, bool lastBranchFinished );

	virtual bool updateBestErrorResponse( SIPResponse& res, const ClientTransaction &branch ) 
		throw (ProtocolException,IOException);

protected:
	void onTXComplete( TxContext &c );
	void reportError( E_ERROR e ) throw();

	inline void releaseRXBuf() {
		/**
		 * Tricky RACE condition with SIPTxPointImpl::onMessage
		 * There the state is set to S_POOLED at the end
		 */
		RxContext *r = (RxContext*) XCHG_PTR( &v_rxReq, 0 );
		if (r && r->swapStateAtomic( Context::S_POOLED ) == Context::S_POOLED ) {
			// TraceEx( "ST(%x): releasing RxContext(%p)", this, r );
			SIPStackImpl::instance->releaseMsgContext( *r );
		}
	}

	void doReuse();

	/**
	 * Atomically changes the state from COMPLETED to TERMINATED,
	 * and frees this ST (if transmission is finished)
	 *
	 * Called from onTimerH (IST) and onTimerJ (NIST) and for transport errors
	 */
	void terminate();

	void doSendTrying() throw();

	unsigned doSendResponse( SIPResponse &res );

	bool matchesInternal( const SIPRequest &r ) const;

public:
	ServerTransactionBase( );
	virtual ~ServerTransactionBase();

	// used by Dialog, @todo restructure?
	inline SIPTxPointImpl& getTransceiver() const throw (IOException) {
		if (IOPoint *i = io) {
			return i->getTransceiver();
		}
		throw IOException( "IOPoint no longer available (connection closed?)" );
	}

	inline void removeReference( IOPoint &_io ) {
		CMPXCHG_PTR( (void* volatile*) &this->io, 0, &_io );
	}

	inline unsigned getHash() const { return hash; }

	/**
	 * Try to set the request, returns true if success
	 */
	void setRequest( SIPRequest& incoming, unsigned hash, STATE init, 
		IOPoint &t, DialogImpl *d );

	/**
	 * 4 cases:
	 * 0 - hash match but no matchesInternal, should be rare
	 * 1 - exact match
	 * 2 - no match
	 * 3 - (hash&tablemask) match, hash collision
	 */
	inline bool matches( const SIPRequest &r, unsigned rHash ) const {
		return (this->hash == rHash) && matchesInternal(r);
	}	

	// Returns the request that created this transaction
	virtual inline SIPRequest& getRequest() const 
		throw (ProtocolException) 
	{
		if ( rxReq && rxReq->msg ) {
			return * (SIPRequest*) rxReq->msg;
		}
		// XX classname could be better
		throw ProtocolException( INVALID, "Request no longer available" );
	}

	virtual bool finalResponseSent() const throw()
	{
		return (state >= COMPLETED) || (state==RETRANSMITTING);	
	}

	// internal functions
	virtual bool reuse() = 0;

	inline void addCT( ClientTransactionBase *h ) {
		h->setNextCT( cts );
		cts = h;

		// !! refcount! Else list is cleared upon forwarding first response
		this->addRef();
	}

	// TODO: atomic
	inline bool removeCT( ClientTransactionBase *h ) {
		ClientTransactionBase *prev=0;
		for (ClientTransactionBase* c = cts; c; c = (ClientTransactionBase*) c->getNextCT() ) {
			if (c==h) {
				if (prev) prev->setNextCT( h->getNextCT() );
				else cts = (ClientTransactionBase*) h->getNextCT();

				if ( decRef() ) TransactionState::reuseST( *this );
				return true;
			}
			prev = (ClientTransactionBase *) c;
		}
		return false;
	}

	/**
	 * @todo upon shutdown, send 487 response?
	 *
	 * called for ICT timeout after CANCEL
	 */
	virtual void abort() = 0;

	inline void unregister() {
		if LIKELY(io!=0) {
			io->unregisterST( *this );
			// this->unregistered set to true in unregisterST
		} else {	// 0: can happen when abort() is called
#ifndef NDEBUG
 			this->unregistered = true;
			// assert( this->nextInBucket == 0 );
			this->nextInBucket = 0;
#endif
		}
	}

	/**
	 * Returns a URI that represents the IOPoint on which this ST was created
	 */
	inline URI getURI( Param &transport ) const {
		assert(io);
		if (io) {
			return io->getURI(transport);
		}
		return URI::invalid;
	}

protected:
	ClientTransactionBase *cts;			//< Zero or more associated CTs (only INVITE >1)

	// Linked list of entries that hash to the same bucket
	friend class TransactionState;
	ServerTransactionBase *nextInBucket;

	// Request that created this transaction, needed e.g. for generating timeout
	union {
		RxContext* rxReq;
		void* volatile v_rxReq;
	};

	// Last TxContext sent, only compared as pointer
	TxContext* lastResponseSent;

	union {
		SIPResponse* bestErrorResponse;		//< Best final response so far, only used for proxies
		void* volatile v_err;
	};

	unsigned hash;		//< Calculated hash, for matching
	unsigned cidHash;	//< Hash over call-id, used for NIST only

#ifndef NDEBUG
	unsigned rxTime;	//< Debug feature: analyse retransmission timing of client
	bool unregistered;
#endif
};

}}

#endif

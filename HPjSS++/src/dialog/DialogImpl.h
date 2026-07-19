#ifndef DIALOG_IMPL_H
#define DIALOG_IMPL_H

#include "Dialog.h"
#include "../transport/TxObserver.h"

#include "DialogHeaders.h"

namespace SIP {

class SIPMessage;
class SIPResponse;
class SIPDialogUser;
class SIPTxPoint;

namespace impl {

class RxContext;
class RegistrationImpl;
class ClientTransactionBase;
class INVITESTransaction;
class SIPTxPointImpl;
class DialogLayerImpl;
class SubscriptionImpl;
class NotificationImpl;

using util::string;

/**
 * Implementation of the Dialog interface.
 *
 *
 * @note HPjSS++ also uses Dialogs for registrations. Although strictly
 * speaking a registration is not a dialog, it has many of the same
 * characteristics (CSeq ordering, same call-id, etc).
 *
 * @note QueueItem is used for async queue to end dialogs
 * @todo support multiple dialog usages (>1 subscription/notification)
 *
 * Reference counting is used to ensure that a DialogImpl object is not reused
 * while there is an active reference to it. Relevant references include (split into
 * caller and callee side DialogImpl objects):
 * Caller side:
 * - INVITE ClientTransaction (for passing received responses & errors such as timeout)
 * - Forked dialogs (when receiving a response with a different to-tag)
 *
 * Callee side:
 * - INVITE ServerTransaction (for reporting transmission errors & timeouts)
 *
 * Both sides:
 * - ongoing (non-)INVITE ClientTransaction (for passing responses & errors such as timeout)
 * - ongoing reINVITE ServerTransactions (for reporting timeout)
 *
 * The above means that the reference count is incremented:
 * - when a new ClientTransaction is used within the Dialog (incl initial INVITE)
 * - when a new forked dialog is constructed
 * - when a 2xx for INVITE is received on the original dialog (to compensate
 *   for the decrement later and keep it around until the INVITE 64*T1 timer expires,
 *   to allow forked responses)
 *
 * And it is decremented:
 * - when the ClientTransaction is finished ( either final response or error/timeout )
 *   i.e. after a final response is processed
 * - when a forked dialog is ended
 * - when the INVITE CT 64*T1 timer fires
 */
class DialogImpl : public TxObserver, public Dialog, public util::QueueItem
{
	ClientTransactionBase& getCT( SIPRequest &req, ServerTransaction* b2bua_st = 0 )
		throw (InsufficientMemoryException);

	bool retryUponError( SIPResponse &res, ClientTransactionBase &ct );

public:
	// Helper class to serialize Record-Route headers from the request
	class RRHeaders : public RFC3261::RecordRouteHeader
	{
		RFC3261::RecordRouteHeader &firstRR;

	public:
		inline void* operator new( size_t, char* buf ) throw() { return buf; }
		inline void operator delete( void*, char* ) throw() {}

		RRHeaders( RFC3261::RecordRouteHeader &first );
		virtual unsigned writeAdditional( char to[], int limit ) const
			throw (NeedMoreBufferException,ParseException);
	};

	virtual unsigned sendInitialRequest( ClientTransaction &ct,
		Param *contactParam=0, unsigned sessionRefresh=0, bool useOutbound = true )
		throw (IOException,NeedMoreBufferException);

	virtual unsigned sendRequest( TOKEN method, unsigned flags,
		Header *additionalHeaders, const util::string &body,
		ServerTransaction *b2bua_st = 0, ClientTransaction **ct = 0 )
		throw (IOException,InvalidArgumentException,
			   NeedMoreBufferException,InsufficientMemoryException);

	virtual unsigned sendResponse( ResponseCode code,
		SIPRequest &req, ServerTransaction *st,
		Header *additionalHeaders, const util::string & body, bool rel100=0 )
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException);

	virtual unsigned sendACK( unsigned cseq, const string& contentType, const string& body )
		throw (IOException,NeedMoreBufferException,
				ProtocolException,InvalidArgumentException);

	virtual unsigned sendPRACK( const SIPResponse &rel100Response )
		throw (IOException,NeedMoreBufferException,
				ProtocolException,InvalidArgumentException,
				InsufficientMemoryException);

	// Used internally
	unsigned sendFinalRequest( TOKEN method, unsigned flags,
		Header *additionalHeaders, const util::string &body )
		throw (IOException,NeedMoreBufferException,
				InsufficientMemoryException,InvalidArgumentException);

	virtual bool end( unsigned ms, const util::string& reason = string::INVALID )
		throw (IOException,NeedMoreBufferException,
				InsufficientMemoryException,InvalidArgumentException);

	virtual Subscription& subscribe(
		ClientTransaction &sub,
		RFC3265::EventHeader &event,
		SubscriberHandler &h ) throw (IOException,NeedMoreBufferException);

	virtual Notification& acceptSubscribe( ServerTransaction &sub,
		NotifierHandler &h, unsigned ex, bool r202 ) throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException);

	virtual Subscription& refer( ClientTransaction &ref, const URI &refer_to,
		SubscriberHandler &h, bool norefersub )
		throw (IOException,NeedMoreBufferException);

	virtual Notification* acceptRefer( ServerTransaction &sub, NotifierHandler &h, unsigned ex, bool nr )
		throw (IOException,BadRequest,BadResponse,ParseException,
			ProtocolException,util::IndexOutOfBoundsException);

	virtual bool isActive() const throw();

	virtual Subscription* getSubscription() const throw();
	virtual Notification* getNotification() const throw();

	void onLocalAddressChange( const SIPTxPointImpl &t, const char* newIP );

	// Used for sending CANCEL OK
	inline string getLocalTag() const {
		return string( (char*) tagbuf, sizeof(tagbuf) );
	}

	inline const string& getRemoteTag() const {
		return headers.getRemoteTag();
	}

	/* Called from ServerTransactionBase
	inline bool onResponseSent() {
		if (state==E_TERMINATED) {
			this->reuse();
			return true;
		}
		return false;
	}*/

	inline void onCancel() {
		//
		// Called from ICT, therefore this can never be a forked Dialog,
		// so no need for release()
		//
		assert( this == original );
		TraceEx( "DialogImpl(%p) onCancel state=%d", this, state );
		this->changeStateAtomic( E_EARLY_CALLER, E_TERMINATING );
	}

	inline bool noRefsLeft() const { return refcount == 0; }

	virtual void onCTError( ClientTransactionBase &cb ) throw();

	void onSTError() throw();

	ClientTransaction& sendChallengeResponse( const SIPResponse &res, const TxContext &req )
		throw (IOException,ProtocolException,InsufficientMemoryException,InvalidCredentials);

	virtual bool verifyAuthenticationInfo( const SIPResponse &ok_res )
		throw (ProtocolException);

	inline void setINVITEST( INVITESTransaction *t ) {
		this->inviteST = t;
	}

	inline INVITESTransaction* getClearIST() {
		return (INVITESTransaction*) XCHG_PTR( &v_inviteST, 0 );
	}

	DialogImpl* getForked( const string& toTag );

	virtual const URI& getRemoteURI() const
	{
		return remoteContact;
	}

	inline bool awaitEarlyDialogs() const {
		assert( original == this );		// should always be the case: ICT points to original dialog
		return (state == E_TRYING || state == E_EARLY_CALLER);
	}

	inline void addRef() throw() {
		ATOMIC_INC_NORET( &refcount );
	}

	/**
	 * Releases a reference count to this dialog
	 */
	inline void release() throw() {
		assert( refcount>0 );
		TraceEx( "Decreasing refcount(%d) on dialog(%p)", refcount, this );
		if (ATOMIC_DEC( &refcount ) <= 0 && state == E_TERMINATED ) {
			this->reuse();
		}
	}

	// Called after 64*T1 waiting is done
	inline void endEarlyDialogsAfterTimeout() {
		this->endEarlyDialogs(true);
		this->release();
	}

	void finishCleanup();

	inline void endAsync() {
		assert( state != E_REUSING );
		SIPStackImpl::instance->asyncEndDialog( *this );
	}

protected:
	friend class DialogLayerImpl;
	DialogImpl();
	~DialogImpl();

	/**
	 * Application API call to create a Dialog upon sending a dialog-creating request
	 */
	void initUAC( ClientTransactionBase &creator, DialogLayerImpl &h,
		RFC3261::ContactHeader &ch );

	/**
	 * Application API call to create a Dialog upon receiving a dialog-creating request
	 */
	void initUAS( ServerTransactionBase &creator, DialogLayerImpl &h,
		RFC3261::ContactHeader &ch );

	/**
	 * Internal API call upon receiving a 2xx response to a forked INVITE
	 */
	void initForked( const SIPResponse &ok, DialogImpl &original );

	/**
	 * Internal API call upon receiving a NOTIFY request to a forked SUBSCRIBE
	 */
	void initForked( SIPRequest &notify, DialogImpl &original );

	virtual void reuse( bool initDone = true );

	friend class SIPTxPointImpl;
	friend class INVITECTransaction;
	friend class NonINVITECTransaction;

	virtual void onRequest( SIPRequest &req, SIPTxPoint &p, SIPDialogUser &app );

	virtual void onResponse( SIPResponse &res, SIPTxPoint &p, ClientTransactionBase *ct  );

	bool copyContact( const SIPMessage &m, bool isFirst2xx )
		throw (ParseException,InsufficientMemoryException,NeedMoreBufferException);

	void onSendingResponse( ResponseCode c, const SIPRequest &req );

	inline DialogImpl* checkMatch( const string &callid, unsigned id ) const {
		if ( id == this->id ) {
			if ( callid.equals( headers.getCallID() ) ) {
				return const_cast<DialogImpl*>(this);
			}
		} /*else if (forked) {	// no: index should match
			return forked->checkMatch( callid, id );
		}*/
		return 0;
	}

	inline void unregister() { id=0; }

	inline bool isEarlyUAC() const {
		return this->state == E_EARLY_CALLER;
	}

	inline bool isReplaceable() const {
		return (this->state == E_CONFIRMED || this->state == E_CONFIRMED_STABLE
			|| this->state == E_EARLY_CALLER)
			&& this->initialRequest == M_INVITE;
	}



	inline bool isOriginal() const { return original==this; }
	inline bool hasForks() const { return forked!=0; }
	inline bool wasForked() const { return m_bWasForked; }

private:
	/**
	 * Called from ICT in TERMINATED_UAC state, and internally upon 3xx-6xx
	 */
	void endEarlyDialogs( bool is2xx );

	unsigned doSendRequest( SIPRequest &req, unsigned flags,
		ServerTransaction* b2bua_st = 0, ClientTransaction **ct = 0 )
		throw (IOException,InsufficientMemoryException,
				ParseException,InvalidArgumentException);

	void processSessionTimerResponse( const SIPResponse &ok );
	static void CALLBACK sessionTimer( void *_this );
	void onSessionTimer();

protected:
	/**
	 * Dialog state, see RFC4235 section 3.7.1
	 */
	enum E_STATE {
		E_POOLED,
		E_NULL,			///< Initialized
		E_TRYING,		///< i.e. INVITE or other dialog creator sent
		E_CHALLENGED,
		E_PROCEEDING,	///< i.e. 1xx without to-tag sent
		E_EARLY_CALLER, ///< i.e. 1xx with to-tag received
		E_EARLY_CALLEE,	///< i.e. 1xx with to-tag sent
		E_CONFIRMED,		///< i.e. 2xx sent / received
		E_CONFIRMED_STABLE,	///< (UAC) E_CONFIRMED and 64*T1 period passed, so no more forked responses
		E_TERMINATING,	///< pseudo state, i.e. BYE or SUBSCRIBE(0) being sent
		E_CONN_LOST,
		E_TERMINATED,
		E_REUSING
	};

	union {
		E_STATE state;
		volatile unsigned v_state;
	};

	// Outstanding references count, to avoid reuse
	volatile int refcount;

	// for challenges and reporting dialog end
	DialogLayerImpl *handler;

	/**
	 * Change the state atomically, if it is equal to the given current value
	 */
	inline E_STATE changeStateAtomic( E_STATE oldstate, E_STATE newstate ) {
		return (E_STATE) CMPXCHG( &v_state, newstate, oldstate );
	}

	unsigned id;		// random ID generated upon creation

	unsigned initialCSeq;	//< initial CSeq at UAC side

	union {
		INVITESTransaction *inviteST;	//< For passing ACK to 2xx, stopping retransmissions
		void* volatile v_inviteST;
	};

	IOPoint *ioACK;				///< IOPoint on which the last ACK was sent
	HeaderBlock headers;

	// last local sequence number used
	volatile unsigned localCSeq;

	// last remote sequence number seen
	volatile unsigned remoteCSeq;

	// memory for To or From tag we set
	unsigned tagbuf[ 4 ];

	// memory for the remote Contact URI. Have seen 81 bytes on IMS
	char contacturibuf[ 100 ];
	URI remoteContact;

	// memory for local contact (serialized form, including any parameters)
	char localcontactbuf[ 256 ];
	unsigned localContactSize;

	// For now, max. 1 subscription per dialog
	union {
		SubscriptionImpl *subscription;
		void* volatile v_subscription;
	};

	union {
		NotificationImpl *notification;
		void* volatile v_notification;
	};

	// Support for forked Dialogs; original needed to clean up early dialogs
	DialogImpl *forked, *original;

	// Serialized form of an Authorization header we last sent.
	// Used to add same credentials to ACK for 2xx, and to verify server Authentication-Info
	char *authorization;

	// last tried credentials, don't try twice
	unsigned lastCredentialsHash;

	// remote allowed methods, bitmask of SIPMessage::TYPE
	unsigned peerAllowedMethods;

	// RFC3262 support
	unsigned rseq;				//< 100rel RSeq for rel responses, technically per IST
								// but does not hurt to do it per dialog (also used on UAC side)

	// RFC4028 support
	util::Timer m_sessionTimer;
	unsigned m_uSEinterval;
	bool m_bWeAreRefresher;
	bool m_bWasForked;

	// Type of request that created this dialog
	TOKEN initialRequest;
};

}}

#endif

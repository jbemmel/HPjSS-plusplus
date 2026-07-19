#ifndef MYREGISTRATION_H
#define MYREGISTRATION_H

#define MAX_CONTACTS_PER_USER 4

#include "SIPStack.h"
#include "../src/util/AtomicStack2.h"
#include "../src/parser/Scan.h"

class TRUUFactory;

using SIP::Notification;

/**
 * Maintains registration state
 */
class Registration : public util::StackItem
{
	Notification *regEventWatcher;		// @todo list of >1

	int toXML( char* buf, int limit, bool isFetch );

public:
	Registration();
	void initialize( const util::string &canonicURI );

	enum E_NOTIFY_REASON {
		E_WATCHER_INIT,		// this registration just created for watcher upon SUBSCRIBE
		E_REGISTER_EVENT,	// REGISTER was received
		E_WATCHER_REFRESH,
		E_WATCHER_UNSUBSCRIBE,
	};

	void generateNOTIFY( E_NOTIFY_REASON reason );

	inline void clear() {
		if (regEventWatcher) {
			regEventWatcher->terminate();
			regEventWatcher = 0;
		}
	}

	inline unsigned getHash() const { return hash; }

	inline bool matches( const util::string& canonURI ) const {
		return canonURI.equals( this->canonicalURI );
	}

	inline bool matches( unsigned hash ) const {
		return hash == this->hash;
	}

	inline void addWatcher( Notification &noti ) {
		this->regEventWatcher = &noti;
	}

	inline void removeWatcher( Notification &noti ) {
		if ( this->regEventWatcher == &noti ) {
			this->regEventWatcher = 0;
		}
	}

	inline const util::string& getURI() const {
		return canonicalURI;
	}

	inline const char* getPath( unsigned index ) const {
		return contacts[index].pathbuf;
	}

	class ContactBinding {
		char contactURIBuf[64];
		SIP::URI contactURI;
		unsigned regId;				// outbound support, 0 if not found

		char callIdBuf[64];			// Call-ID used in REGISTER
		unsigned cseq;				// cseq used in REGISTER
		unsigned expiration;		// absolute time of expiry, in seconds
		unsigned registeredAt;		// time of registration
		// float q;					// 'q' parameter, 1.0 if not present
		unsigned methods;			// bitmask of SIPMessage::TYPE

		// Path state
		char pathbuf[128];

		// event for RFC3680
		enum E_REGEVENT {
			E_INVALID,
			E_REGISTERED,
			E_REFRESHED,
			E_UNREGISTERED
		} event_state;

		// state for gruu-11
		char instanceId[64];

		// state for outbound, URI (ip:port+transport) where requests should be sent
		char flowBuf[64];

		friend class Registration;

	public:
		inline ContactBinding() : regId(0), cseq(0), expiration(0), registeredAt(0), methods(0),
			event_state(E_INVALID)
		{
			instanceId[0] = 0;
		}

		inline void invalidate() { contactURI.invalidate(); instanceId[0] = 0; regId = 0; }

		int toXML( char* buf, int limit, const util::string &aor, unsigned now, bool isFetch );

		/**
		 * Returns the contact URI for this binding
		 */
		inline const SIP::URI& getURI( unsigned now, const util::string &gr,
			unsigned instanceHash=0, unsigned callIdHash=0 ) {
			if (expiration<=now) {
				this->invalidate();
				return SIP::URI::invalid;
			}
			//
			// if the 'gr' parameter is present, the request URI is a GRUU and targets a specific
			// instance
			//
			if ( gr.isValid() ) {
				if ( gr.getLength() > 0 ) {
					unsigned hash;
					if ( ::sscanf( gr.getChars(), "%8x", &hash ) == 1 ) {
						if ( util::string( this->instanceId ).hash() != hash ) {
							return SIP::URI::invalid;
						}
					}
				} else {	// TRUU processing
					// Could include the Contact URI in the hash, to distinguish multiple
					// outbound contacts for UAC using same call-id
					if (( util::string( this->instanceId ).hash() != instanceHash )
						|| (( util::string( this->callIdBuf ).hash()
						    /*+ util::string( this->contactURIBuf ).hash()*/ )!= callIdHash )) {
						return SIP::URI::invalid;
					}
				}
			}
			return contactURI;
		}

		inline util::string getFlowURI() const {
			if ( this->regId == 0 ) {
				return util::string::INVALID;
			} else {
				return util::string( this->flowBuf );
			}
		}

		inline bool usesOutbound() const { return regId > 0; }

		inline bool supportsMethod( SIP::SIPMessage::TYPE t ) const {
			// if UAC does not announce 'methods', assume supported
			return methods==0 || ((methods&t)!=0);
		}

		void setFlowToken( const SIP::SIPRequest &reg );

		void update( const SIP::URI& contact,
			const util::string &callId, unsigned cseq, int expiration, const util::string& path,
			const util::string &instanceId, int regid, const SIP::SIPRequest &reg, unsigned methods );

		inline bool matches( const SIP::URI& _contactURI, const util::string& instance, int regid ) const {
			return (( (int) this->regId == regid) && this->getInstanceId().equals( instance ))
				|| ((regid<=0) && this->contactURI.equals( _contactURI, SIP::URI::E_IGNORE_USER ));
		}

		inline util::string getInstanceId() const { return util::string(instanceId); }
		inline util::string getCallId() const { return util::string(callIdBuf); }
		inline util::string getContact() const { return util::string(contactURIBuf); }
		inline unsigned getExpirationMoment() const { return expiration; }
		inline unsigned getCSeq() const { return cseq; }
	};

	// Data added to REGISTER response
	struct ResponseData {
		SIP::RFC3261::ContactHeader contact;
		SIP::Param expires;
		char expBuf[12];

		// gruu state, all params quoted
		SIP::Param instanceID;
		SIP::Param tempGRUU;
		SIP::Param pubGRUU;

		// outbound state, copy this to response (@todo MUST store all header parameters)
		SIP::Param regId;

		char tempGRUUbuf[100];
		char pubGRUUbuf[64];
		char regidbuf[12];

		inline ResponseData()
			: expires("expires",util::string(expBuf,(size_t)0))
			, instanceID("+sip.instance",util::string::INVALID,SIP::Param::E_QUOTED)
			, tempGRUU("temp-gruu",util::string::INVALID,SIP::Param::E_QUOTED)
			, pubGRUU("pub-gruu",util::string::INVALID,SIP::Param::E_QUOTED)
			, regId("reg-id")
		{
			contact.addParameter( expires );
		}
	};

	/**
	 * @return true if an instance.id parameter is found, which indicates outbound support
	 */
	bool updateBinding( const SIP::RFC3261::ContactHeader &contact,
		const util::string &callId, unsigned cseq, int expiration,
		const util::string &path, const SIP::SIPRequest &reg );

	void addContacts( SIP::SIPResponse &ok, ResponseData contacts[], bool gruu_supported );

	inline const SIP::URI& getContactURI( unsigned now, unsigned index,
		const util::string &gr, unsigned instanceHash, unsigned callIdHash ) {
		if ( index < MAX_CONTACTS_PER_USER ) {
			return contacts[index].getURI(now,gr,instanceHash,callIdHash );
		}
		return SIP::URI::invalid;
	}

	inline bool usesOutbound( unsigned index ) const {
		if ( index < MAX_CONTACTS_PER_USER ) {
			return contacts[index].usesOutbound();
		}
		return false;
	}

	inline bool supportsMethod( unsigned index, SIP::SIPMessage::TYPE t ) const {
		if ( index < MAX_CONTACTS_PER_USER ) {
			return contacts[index].supportsMethod(t);
		}
		return false;
	}

	inline util::string getFlowURI( unsigned index ) const {
		if ( index < MAX_CONTACTS_PER_USER ) {
			return contacts[index].getFlowURI();
		}
		return util::string::INVALID;
	}

private:
	ContactBinding contacts[MAX_CONTACTS_PER_USER];	// max. 4 contacts per entry

	char canonicalURIBuf[64];
	util::string canonicalURI;
	unsigned hash;

	friend class RegistrarState;
	Registration* nextInBucket;

#ifdef _DEBUG
	bool unregistered;
#endif
};

#endif

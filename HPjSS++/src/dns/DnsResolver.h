#ifndef DNSRESOLVER_H
#define DNSRESOLVER_H

#include "../parser/TxContext.h"

namespace SIP { 
namespace impl {

/**
 * Contains DNS related functionality
 */
namespace DNS {

/**
 * A custom DNS resolver is really needed for SIP. It must be asynchronous and fit in with the
 * control flow for transmission of messages, after they have been serialized.
 * 
 * In other words, DNS is linked to TxContexts
 *
 * We do *not* do caching (beyond a single entry, to support a common case for clients). 
 * Cache-only DNS servers are a much better solution for caching, since then all processes
 * on the CPU / all system boards can share the cache. A per-program cache is of little use, and
 * only wastes memory
 */

/**
 * Starts a DNS lookup for the given TX Context
 */
bool resolve( TxContext &tx, const Hop& target );

}}}	// SIP/impl/DNS

#endif

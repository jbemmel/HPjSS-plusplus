# HPjSS++

HPjSS++ is a high-performance C++ implementation of a Session Initiation
Protocol (SIP) stack. It follows the design and API style of the High
Performance Java SIP Stack (HPJSS) and JAIN SIP while targeting applications
that need predictable memory use and high signaling throughput, such as SIP
proxies, registrars, user agents, and back-to-back user agents (B2BUAs).

The code implements SIP message parsing and serialization, transactions,
dialogs, registrations, subscriptions, publications, authentication, and
Linux network transports. It also includes runnable UAC, UAS, and stateful
proxy/registrar examples.

## Project history

Source headers identify the original work as an Alcatel-Lucent/Bell Labs Europe
project by Jeroen van Bemmel, primarily dating from 2006–2007. The original
documentation describes HPjSS++ as a C++ implementation of HPJSS, designed to
avoid dynamic allocation in common critical paths and to preallocate resources
from an expected traffic profile. A surviving build record dated January 16,
2012 identifies the software as version `0.9beta`, build 807.

The project was imported into this Git repository in 2026. That import date is
not the date the software was originally created. During the import the build
was modernized for current GCC on x86-64 Linux, obsolete Cygwin and Windows
implementations and project files were removed, and a native GNU Make build was
added. The present repository should therefore be understood as a Linux-focused
preservation and modernization of an older production-oriented SIP stack, not
as a new SIP implementation started in 2026.

HPjSS++ is distributed under the Apache License 2.0; see [LICENSE](LICENSE).

## Design overview

The stack is layered around a small callback-oriented public API:

```text
Application
  │  SIPTransactionUser / SIPDialogUser callbacks
  ▼
SIPStack and SIPTxPoint
  ├── Dialog and service layer
  ├── Client/server transaction state machines
  ├── SIP parser, headers, URI, and SDP
  └── UDP / TCP / SCTP transport layer
          │
          ▼
        Linux sockets
```

### Stack and transceiver points

`SIPStack` is the main application entry point. An application creates the
stack, adds one or more `SIPTxPoint` instances, supplies a `TrafficProfile`, and
starts listening. A transceiver point combines a local network endpoint with
message routing, transaction dispatch, and application callbacks.

The `TrafficProfile` drives resource sizing before traffic begins. Receive
contexts, transaction state, timers, and related objects are pooled or
preallocated where possible. This reflects the original goal of stable memory
usage at a configured call rate rather than unrestricted allocation under load.

### Parsing and message ownership

The parser operates directly on receive buffers and uses lightweight string
views rather than copying every token. Headers are parsed lazily where possible;
specialized header classes expose typed values while retaining serialized data
for efficient forwarding. `RxContext` owns the packet storage and arena-like
space used by parsed message objects, so the lifetime of views and headers is
tied to their receive context.

### Transactions

Separate state machines implement INVITE and non-INVITE client and server
transactions. They handle retransmission, timeout, matching, cancellation, and
state transitions defined by RFC 3261. Atomic state operations and timer queues
support concurrent transport and application processing.

### Dialogs and SIP services

The dialog layer builds longer-lived SIP relationships on top of transactions.
It provides user-agent behavior and higher-level objects for authentication,
registration, publication, subscription/notification, and B2BUA relationships.
Applications receive events through interfaces such as `SIPDialogUser` and
service-specific handlers.

### Transport and concurrency

The Linux transport layer provides UDP and TCP networking plus SCTP integration
when the required platform support is available. It contains connection tables,
socket-address handling, receive/transmit contexts, and transport-specific event
loops. Utility code supplies pthread wrappers, locks, atomic containers, timer
management, logging, and cryptographic hashes used by SIP authentication.

## Source modules

The estimates below count physical lines in C/C++ headers and implementation
files. They include comments and blank lines, exclude generated `build/` output,
and are rounded because the code continues to evolve.

| Module | Purpose | Approx. lines | Files |
| --- | --- | ---: | ---: |
| `HPjSS++/include` | Public API, SIP headers, messages, dialogs, services, and SDP | 11,300 | 60 |
| `HPjSS++/src` (top level) | Stack orchestration, transceiver dispatch, and shared internals | 2,800 | 14 |
| `HPjSS++/src/parser` | Scanner, parser, URI, SIP messages/headers, and SDP | 8,000 | 28 |
| `HPjSS++/src/transaction` | INVITE and non-INVITE client/server state machines | 5,100 | 16 |
| `HPjSS++/src/dialog` | Dialogs, authentication, registrations, subscriptions, publications, and B2BUA | 6,600 | 17 |
| `HPjSS++/src/transport` | UDP/TCP/SCTP networking, connections, and message contexts | 5,000 | 24 |
| `HPjSS++/src/util` | Atomics, queues, threading, timers, logging, MD5/SHA-2, and support code | 5,200 | 25 |
| `HPjSS++/apps` | Example and demonstration SIP applications | 6,200 | 39 |
| `HPjSS++/Test` | Parser, hashing, SCTP, and performance test programs | 1,500 | 12 |
| **Total** | **Maintained C/C++ source tree** | **about 51,700** | **235** |

The largest example is `apps/StatefulProxy` at roughly 2,500 lines. It combines
a stateful proxy with registrar state, registration-event support, and temporary
GRUU handling. The UAC and UAS examples are roughly 400 and 600 lines
respectively. Other application directories are historical examples and are not
currently part of the default binary build.

## Repository layout

```text
HPjSS++/
├── include/       Public headers consumed by applications
├── src/           Stack implementation
│   ├── parser/    SIP/SDP parsing and serialization
│   ├── transaction/
│   ├── dialog/
│   ├── transport/
│   └── util/
├── apps/          Example SIP applications
├── Test/          Tests and benchmarks
├── Makefile       Linux debug, optimized, and documentation builds
└── doxyfile       Doxygen configuration
```

## Building

Requirements are a modern GNU C++ toolchain, GNU Make, pthreads, and libatomic.
Doxygen and Graphviz are needed only for API documentation.

```sh
cd HPjSS++
make all
```

This creates debug and optimized variants of:

- `build/debug/apps/UAC` and `build/optimize/apps/UAC`
- `build/debug/apps/UAS` and `build/optimize/apps/UAS`
- `build/debug/apps/StatefulProxy` and
  `build/optimize/apps/StatefulProxy`
- `build/debug/libHPjSS++.a` and `build/optimize/libHPjSS++.a`

Individual configurations can be built with `make debug` or `make optimize`.
Run `make clean` to remove all generated files.

Generate the API reference with:

```sh
make doxygen
```

The entry page is written to `HPjSS++/build/doc/html/index.html`.

## Current scope and caveats

- The maintained build targets x86-64 Linux and uses some x86-specific atomic
  and timestamp instructions.
- The public API reflects pre-C++11 conventions, including dynamic exception
  specifications, custom string views, and explicit ownership rules.
- TLS enum values remain in parts of the historical public API, but this tree
  does not contain a maintained TLS transport implementation.
- SCTP behavior depends on system headers, libraries, and kernel support.
- Many protocol extensions are represented by typed headers, but coverage and
  maturity vary by RFC.
- The example applications are useful design references, not hardened turnkey
  deployments. Review configuration, authentication, error handling, and
  security behavior before production use.

For detailed API documentation and class relationships, build the Doxygen
reference. For known historical issues and design notes, see
`HPjSS++/TODO.txt` and `HPjSS++/RACE_analysis.txt`.

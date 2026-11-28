<!-- SPDX-License-Identifier: CC0-1.0 -->
# Key transparency

**Status:** describes the protocol as implemented by the `peachy-protocol`
0.3.0 release. **Revision:** 1, 2026-11-26. **Editor:** Peachy Social, Inc.

The Peachy server issues every device credential and vouches for the first
sight of every account's identity key ([Security
considerations](identity.md#security-considerations)). Key transparency makes
it publish what it vouches for: every account's identity key and certified
devices, and who holds each handle and phone number, go into one append-only
log. Every client checks the log's proofs offline against tree heads it
fetched itself, each account's own devices watch its entries for changes
they did not make, and an auditor checks that the log is one log, the same
for everyone.

It does not stop the server from publishing a wrong key. It makes doing so
visible to the person whose key it is, and makes the server show the same
key to everyone.

It builds on [Device identity](identity.md), [Delivery](delivery.md),
[Sealed messages](sealed-messages.md) and [MLS core](mls-core.md). The
auditors' side is [Transparency auditing](transparency-auditing.md).

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY" and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
(RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as
shown here.

- `||` is byte concatenation. Times are milliseconds since the Unix epoch.
- Structures are in the TLS presentation language. **Vector lengths count
  elements, not bytes**, as the draft editor's own implementation does; for
  `opaque` vectors the two are the same.
- "The draft" is draft-ietf-keytrans-protocol-05, and "draft §N" its
  section N.
- A **label** is what the log maps, a **value** what a label maps to at one
  **version**. Every change to a label is a new version.

## The log

The log is the draft's: a log tree with one leaf per entry, each leaf the
hash of a timestamp and a prefix tree root; a prefix tree keyed by VRF
outputs over (label, version); values held as commitments; greatest-version
and fixed-version search with binary ladders; monitoring; distinguished
entries; and credentials, which this document calls **transparency
proofs**. `mls/keytrans` implements it from the draft, with no I/O: the
verifier every client runs inside the core, the prover the log runs, and the
auditor's checks.

Peachy's profile:

| Parameter | Value |
|---|---|
| Cipher suite | `0x0002`, `KT_128_SHA256_Ed25519`: SHA-256, Ed25519, ECVRF-EDWARDS25519-SHA512-TAI |
| Deployment mode | `thirdPartyAuditing` |
| `max_auditor_lag` | 604,800,000 (7 days) |
| `max_ahead`, `max_behind` | 86,400,000 each (24 hours) |
| `reasonable_monitoring_window` | 86,400,000 (1 day) |
| `maximum_lifetime` | Absent: the log never removes an entry |
| Recency window | 604,800,000 (7 days): a transparency proof anchored at an older distinguished entry has expired |
| Label kinds | `a`, `h`, `p` and `k` ([What is logged](#what-is-logged)) |

The values are constants in `mls/keytrans/src/profile/params.rs`, and
`mls/fixtures/keytrans.json` pins them with the encodings and proofs they
produce.

**One extension.** The draft names one auditor per log. Peachy's log signs
each tree head once per auditor, each under that auditor's own
`Configuration`, so the signed bytes are the draft's exactly and an app
counts auditors by a quorum ([Tree heads](#tree-heads)).

**The configuration version.** `config_version` (1, for draft-05) is not in
the signed `Configuration`, which has no version field. It is the first four
bytes, big-endian, of every request, response, proof bundle and proof set on
the wire, so a reader learns it before it decodes anything else. A reader
takes the configuration from its own build and refuses a version it does not
carry. A new `config_version` MUST change the signed `Configuration` bytes,
or come with a new log signature key, so a head made under one version never
verifies under another.

**The pinned configuration.** A client takes the log's signature key, its
VRF key, the parameters above and the auditor set from its own build
(`mls/core/pinned-kt-config.json`, read by `mls/core/src/keytrans/config.rs`),
one set per server, chosen from the host the build talks to and never from
anything a server says. A build with no set for its server runs key
transparency as off ([Modes](#modes)).

## What is logged

Identity has three layers ([Device identity](identity.md)): keys, addresses
and the viewer's label. The log holds the first two and never the third.
Each label starts with one byte naming its kind, so the spaces cannot
collide. The log's trees hold only VRF outputs of labels and commitments to
values.

### The account label

```
label = 0x61 ("a") || actor_id            // 16 bytes, the UUID's raw bytes

struct {
  uint8 kind;                             // 1 = live, 0 = closed
  select (AccountValue.kind) {
    case 1:
      opaque account_identity_key[32];    // Ed25519 public key
      opaque device_set_root[32];         // The device set
    case 0:
      struct {};                          // the account was deleted
  };
} AccountValue;
```

A closed account stays closed: the log never appends a live value over a
closed one. An account key, once replaced, is never the account's again.

### The device set

```
struct {
  opaque device_id<1..64>;                // the MLS device's id, ASCII
  opaque device_key[32];                  // its Ed25519 key, the leaf's signature key
  opaque account_sig[64];                 // its account certificate
} DeviceEntry;
```

The set is every live MLS device of the account whose account certificate
the server admitted ([The account identity key](identity.md#the-account-identity-key)),
at most 1,024. Its root is an RFC 6962-shaped Merkle tree over the entries
sorted by `device_key`:

```
leaf  = SHA-256(0x00 || "peachy-kt-device-v1" || 0x00 || encoded DeviceEntry)
node  = SHA-256(0x01 || left || right)    // split at the largest power of two below the count
empty = SHA-256("peachy-kt-device-v1" || 0x00 || "empty")
```

A device proves its own membership with an inclusion path, so its contacts
see one entry, never its siblings' keys. Each entry carries its account
certificate, so a reader checks that the logged account key signed the
device key without trusting the server for it. `mls/keytrans/src/profile/device_set.rs`
implements the root and the path.

### The handle label

```
label = 0x68 ("h") || handle              // lowercase UTF-8, 1 to 254 bytes
struct { opaque actor_id<0..16>; } MappingValue;   // empty: released
```

A handle change writes the new handle's label and an empty value at the old
one.

### The phone label

```
label = 0x70 ("p") || phone_lookup        // 32 bytes
value = MappingValue
```

`phone_lookup` is a keyed blind index of the number, computed only by
Peachy's contact matching service under a key the API does not hold. No
client sends a phone number to the log. A device learns the index of its own
number from that service, sealed to it, never from the API. A number never
passes from one account to the next in adjacent versions: when it changes
hands, the log writes its release in an entry of its own first. An account
that cannot be found by its number keeps its label in the log, and its owner
still watches it; the log answers other people's searches for it with
`not_found` ([The search gates](#the-search-gates)).

### The auditor instance label

```
label = 0x6B ("k") || instance_key        // 32 bytes

struct {
  uint64 boot_time;
  uint64 start_position;                  // 0: every instance verifies from entry 0
  opaque predecessor_key<0..32>;          // empty only for the first instance
  opaque handoff_sig<0..64>;              // the predecessor's signature, or empty
} AuditorInstance;
```

It belongs to no person: it logs every key [the auditor](#the-auditor) has
signed under, in order.

### When the server writes

The server writes and the log signs. Every write is the label's full value
computed from the server's records when it is appended, never a change, so a
repeated or reordered write appends nothing new. The writes are made in the
same database transaction as the change, whatever code path made it.

| Event | Labels written |
|---|---|
| A device's account certificate admitted (a new device, or a device under a new key) | account |
| A device removed, a copied install revoked, a PIN restore signing the others out | account |
| `ClaimSoleDevice`, a registration that made the device the account's only one | account |
| A handle set or changed | the new handle, the old one released |
| A phone number's index written or changed | the new phone label, the old one released |
| The account deleted | account (closed), its handle and phone labels released |

The log appends at most every 250 ms, batching what is pending, and appends
an empty entry when 12 hours pass with none, so the rightmost entry of a
running log is never older than `max_behind` allows. A daily pass compares
every account's records with its logged value and writes any difference.

### What is not logged

- The viewer's label for a person, and anything else in the account store.
- The server's credential keys, which every build pins
  ([The trusted server keys](identity.md#the-trusted-server-keys)).
- A credential renewal, which changes no key.

## The server's side

The log is part of the API, behind one writer. Its signing key and VRF key
are the server's. What carries the guarantee is not where the log runs: it
is [the auditor](#the-auditor), whose key the server does not hold, and the
clients' checks.

The log is never on the path of a message, an add, a founding or a join. A
log that is down, stalled or not yet live costs verification and nothing
else.

**Registration.** `RegisterDeviceRequest.want_kt_position` asks the server to
wait, up to 5 seconds, for the entry that holds the device's new account
value, and `RegisterDeviceResponse.kt_position` carries that entry's
position. Only a registration that changes the logged value waits, and only
for a caller that asks. When the wait runs out the answer is the certified
credential without a position. A server MAY instead answer `unavailable`
with the header `peachy-refusal: kt-log-wait`; a caller that sets
`want_kt_position` MUST then retry with backoff for at least 30 seconds,
keeping its keys. The server never gives that answer to a caller that did
not ask, to a registration whose answer is given once (a PIN restore, a
sole-device claim, a new approval), or once the account's pending write is
20 seconds old. A `kt-log-wait` answer is never `failed_precondition` and
never an uncertified credential.

### Publishing a proof

`PublishKeyPackagesRequest.transparency_proof` carries the device's current
[proof bundle](#the-proof-bundle), at most 65,535 bytes. The server keeps
one per device, the last it was sent, and hands it out with each of the
device's packages (`FetchedKeyPackage.transparency_proof`). A publish with a
proof and no packages replaces the kept proof and changes nothing else; one
with no proof leaves it; removing the device deletes it. The server refuses
a proof past the bound, one that does not decode as a bundle under a
version it serves, and one that is not for the calling device's own account
label and device key. Beside packages, a refused proof is dropped and the
packages kept. It checks nothing else and alters nothing: every reader
verifies the bundle itself.

`PublishKeyPackagesRequest.kt_proof_retry` says the caller can answer a
refusal for a missing proof. A server MAY refuse a publish of packages that
sets it, carries no proof it keeps, and finds none on record for the device,
with `failed_precondition` and the header `peachy-refusal: kt-proof-required`.
The caller then fetches its proof (`KtProof`) and publishes again with it,
retrying with backoff from 1 second doubling to 30, and always setting the
field. The server refuses only what its own prover can hand over at that
moment, and for at most 2 minutes from a device's first refusal; a caller
that does not set the field is never refused for it.

## The rpcs

Five ChatService rpcs, all sessionless ([Access keys](delivery.md#access-keys)):
no session rides with them, so the log learns no account from the caller.
Each carries one opaque request and one opaque response:

| Rpc | Request field | Response field | `op` |
|---|---|---|---|
| `KtDistinguished` | `request` | `response` | `distinguished` |
| `KtSearch` | `request` | `response` | `search` |
| `KtMonitor` | `request` | `response` | `contact_monitor`, `owner_init`, `owner_monitor`, `update` |
| `KtProof` | `request` | `response` | `proof` |
| `KtProofUpdate` | `request` | `response` | `proof_update` |

`request` is a `KtRequest` of at most 8,192 bytes and `response` a
`KtResponse` of at most 1,048,576, both defined once in
`mls/keytrans/src/profile/rpc.rs`, which the core and the log both use:

```
enum {
  distinguished(1), search(2), contact_monitor(3), owner_init(4),
  owner_monitor(5), update(6), proof(7), proof_update(8), (255)
} KtOp;

enum { none(0), one(1), all(2), (255) } KtDeviceAskType;
struct {
  KtDeviceAskType type;
  select (KtDeviceAsk.type) {
    case none: struct {};
    case one:  opaque device_key[32];
    case all:  struct {};
  };
} KtDeviceAsk;

struct {
  opaque label<0..2^8-1>;             // an account label
  uint64 position;                    // the distinguished entry to anchor at
  opaque device_key[32];              // whose DeviceProof to return
} ProofRequest;

struct {
  opaque label<0..2^8-1>;
  uint32 version;                     // the provisional proof's version
  uint64 tree_size;                   // its tree head's size
} ProofUpdateRequest;

struct {
  uint32 config_version;
  KtOp op;
  select (KtRequest.op) {
    case distinguished:   DistinguishedRequest request;   // draft §13.6
    case search:          SearchRequest request;          // draft §13.1
                          KtDeviceAsk devices;
    case contact_monitor: ContactMonitorRequest request;  // draft §13.2
    case owner_init:      OwnerInitRequest request;       // draft §13.3
    case owner_monitor:   OwnerMonitorRequest request;    // draft §13.4
    case update:          UpdateRequest request;          // draft §13.5
    case proof:           ProofRequest request;           // draft §14
    case proof_update:    ProofUpdateRequest request;     // draft §14.2
  };
  KtGate gate;                        // The search gates
} KtRequest;

struct {
  DeviceEntry entry;
  uint32 index;                       // its place in the sorted set
  uint32 size;                        // entries in the set, 1 to 1,024
  HashValue path<0..10>;              // siblings, the leaf's first
} DeviceProof;

struct {
  KtDeviceAskType type;
  select (KtDevices.type) {
    case none: struct {};
    case one:  DeviceProof proof;
    case all:  DeviceEntry entries<0..1024>;   // ascending device key
  };
} KtDevices;

enum { ok(1), not_found(2), unsupported_config(3), no_log(4), (255) } KtStatus;
struct {
  uint32 config_version;
  KtStatus status;
  select (KtResponse.status) {
    case ok:
      KtOp op;                        // the request's
      select (KtResponse.op) {
        case distinguished:   DistinguishedResponse response;
        case search:          KtDevices devices;
                              SearchResponse response;
        case contact_monitor: ContactMonitorResponse response;
        case owner_init:      OwnerInitResponse response;
        case owner_monitor:   OwnerMonitorResponse response;
        case update:          UpdateResponse responses<0..2^8-1>;
        case proof:           Credential credential;
                              optional<DeviceProof> device;
        case proof_update:    optional<CredentialUpdate> update;
      };
    case not_found:          struct {};
    case unsupported_config: struct {};
    case no_log:             struct {};
  };
} KtResponse;
```

A response is read against its request: the `op` must be the request's, a
`DeviceProof` for the device key asked, a credential for the label and
anchor asked. `devices` is `none` when none were asked for, when the device
asked for is not in the set at that version, and for a closed account.

- `not_found` is one constant response, `00 00 00 01 02`. The log gives it
  for a label or version that does not exist, a gate that did not open, and
  a request its trees cannot answer. The bytes never say which.
- `unsupported_config` names, in its `config_version`, the version the log
  serves. A client refuses any other response under a version it did not
  ask in.
- `no_log`: the log holds no entry yet. Every rpc gives it for every
  request until the first entry, before any gate is looked at.

An rpc handed another rpc's `op`, or bytes that are not a `KtRequest`, is
`invalid_argument`. Rate limiting, an oversized body and an unreachable log
are Connect errors, never a `KtResponse`. The rpcs are metered per address.

**The owner's device signature.** The `device_signature` gate carries an
Ed25519 signature by a device key of the signer's own account, the key its
MLS leaf signs with, over

```
"peachy-kt-request-v1" || 0x00 || the request's bytes up to its gate
  || device_key[32] || uint64 signed_at
```

The log accepts it when the key is in the device set at the gate's version
or the one before, `signed_at` is within five minutes of the log's clock
either way, and the signature verifies.

### The search gates

The log answers a request only for a requester that already holds what it
asks about, so a search confirms and never looks up. Every request carries
one gate:

```
enum {
  none(0), account_key(1), device_signature(2), actor(3),
  commitment_index(4), (255)
} KtGateType;
struct {
  KtGateType type;
  select (KtGate.type) {
    case none:             struct {};
    case account_key:      opaque account_identity_key[32];
    case device_signature: opaque device_key[32];
                           uint64 signed_at;
                           opaque signature[64];
    case actor:            opaque actor_id[16];
    case commitment_index: uint32 version;
                           opaque index[32];    // that version's VRF output
  };
} KtGate;
```

| Operation | Label | Gate that opens it |
|---|---|---|
| `distinguished` | none | `none` |
| `search` | account | `account_key`; or `device_signature`, which alone opens `devices = all` |
| `search` | handle | `actor`, `devices = none` |
| `search` | phone | `actor`, `devices = none`, and the account can be found by its number; or `device_signature` by a device of the account the number maps to, `devices = none` |
| `search` | auditor instance | `none` |
| `owner_init`, `update` | account | `account_key` or `device_signature` |
| `owner_init`, `update` | handle, phone | `actor` |
| `contact_monitor`, `owner_monitor` | any | `commitment_index` |
| `proof` | account | `account_key` or `device_signature` |
| `proof_update` | account | `account_key` |

Anything else is refused, and a refusal is `not_found`. A holder gate
(`account_key`, `device_signature`, `actor`) is judged against the label's
value at one version and the version just before it: for `search` the
version asked, else the greatest; for `owner_init` and `proof` the greatest;
for `update` the version after the greatest the requester advertises; for
`proof_update` the proof's version. So an owner, and a contact whose key is
one change behind, can walk forward across a change, and nobody is given a
key they did not have. A closed account is opened by its last key. A
`commitment_index` is a version's VRF output, which a requester holds only
from a verified answer about the label. `check_gate` in
`mls/keytrans/src/profile/rpc.rs` is the whole rule.

## The auditor

An auditor receives each entry's `AuditorUpdate`, checks that it extends the
previous entry, recomputes the roots, and signs an `AuditorTreeHead`. It
sees VRF outputs, commitments, positions and timestamps: no account,
handle, number or key. It signs one lineage only, so showing two people two
logs needs the auditor's signature on both.

The production log's auditor is Peachy's own, running in an attested enclave.
It is the `auditor` feature of `mls/keytrans`. Its Ed25519 key is generated inside at boot, held in memory and stored nowhere;
only the public half leaves, published by the attested host beside its
attestation. The API never serves it. The server cannot sign as the auditor,
and cannot change what the auditor runs without a new measured release.

**How a client accepts the auditor's key.** The build names the attested
host and the repositories whose releases its attestation is checked
against. A client reads the key from that host only after verifying the
attestation, and hands it to `kt_accept_auditor_key`, which holds it as
pending. The key counts only once a search of its `k` label (gate `none`)
verifies that the log holds it; the client takes the instance's
`start_position` from the logged `AuditorInstance`. A key the log does not
hold is dropped.

**Instances.** Every boot is a new instance with a new key, and every
instance replays the log from entry 0 before it signs anything. A relaunch
hands over: the running instance signs the new key and its last head, the
new instance replays to that head and records the signature only if the
head is over the root it computed itself, and the old instance keeps signing
until the new one is live. An instance with no predecessor to ask resumes
from the latest head its predecessor signed, checks that signature under the
predecessor's logged key and the root it computed itself, and logs itself
with an empty `handoff_sig`. Every instance, and whether it was handed over,
is in the log under the `k` label.

### Outside auditors

The log serves any number of auditors. An outside auditor holds a long-lived
key of its own, carried in the build as a pinned slot, and audits through
the API in [Transparency auditing](transparency-auditing.md). The production
set today has one slot, Peachy's own auditor, with a quorum of 1.

## What a client checks

All verification runs in the MLS core ([The core's doors](#the-cores-doors)),
fed by the client's networking. Every proof is checked offline against the
configuration the build carries and the heads the client fetched itself.

### Tree heads

A client keeps its last verified full tree head and the distinguished
entries it has walked, in the core's store. It asks for a head
(`KtDistinguished`, which names no account) at start, when the stored one is
a day old, and whenever a check needs a newer one (`need_head`).

A head is accepted when the log's signature verifies, its timestamp is within
`max_ahead` and `max_behind` of the client's clock, it is consistent with
the client's last head and its distinguished entries, and at least the
quorum of the build's auditor slots are fresh in it. The client walks the
distinguished entries between its stored one and the new rightmost, keeping
what the draft says to keep (draft §10).

**The auditor set.** A build carries a set: one slot per auditor, each with
an `id`, a `kind` (`attested`, a key read live as above; or `pinned`, one or
two keys carried in the build) and whether it is `independent` of Peachy,
and a `quorum`.

- **A slot is fresh** in a head when, under one of its keys, the head carries
  the log's signature and an auditor tree head that both verify, and the
  auditor head is at most `max_auditor_lag` behind the rightmost entry.
- **A head is accepted with at least `quorum` fresh slots.** A slot absent or
  behind is not counted; fewer than the quorum is a log fault. No server
  answer, flag or timer lowers the quorum or drops a slot.
- **Present and wrong is a fault** whatever the count: a log signature or an
  auditor head under a carried key that does not verify, two auditor heads
  for one key, or an auditor head of size 0, past the log's size, or
  timestamped after the rightmost entry.
- **Keys the build does not carry are skipped**, so the log can sign for an
  auditor before any build counts it.
- **Which quorums a build may carry.** With `n` slots of which `o` are not
  independent, a set MUST have `quorum = n` or `2 × quorum − n − o ≥ 1`, so
  any two quorums share an independent slot. The core refuses any other set
  (`quorum_allowed` in `mls/keytrans/src/verify/config.rs`).
- **Rotating a pinned key.** A pinned slot lists at most two keys; the second
  carries `rotationSig`, the first key's Ed25519 signature over
  `"peachy keytrans auditor rotation v1" || 0x00 || id || 0x00 || new key`,
  and the core refuses a set whose second key lacks a valid one.

The set changes only with a new build. In the store apps that is a release
everyone gets; the web client is code the server sends on each load.

**Not ready.** Until a client has verified its first head it is not ready:
a log that answers `no_log`, or whose auditor key is not published or not yet
logged, leaves it waiting, and nothing is judged, counted or shown. Once it
has verified a head the log is live for it for good: `no_log` in answer to
a head request, or a head older than `max_behind`, is then a log fault.

### Your own account

Every device of an account is the owner of its account label, its handle's
label and its phone label, and runs the draft's owner algorithm over them:
whatever the server shows anyone has to be in the one log, and the owner
sees the log.

**When.** While the app is in use and signed in: at start, at least daily
with up to an hour of random delay, and within five minutes of an account
change this device makes or learns of. Never by a background wake. Signing
out, or being removed, stops it and drops every key transparency record on
the device (`kt_wipe`).

**What.** The owner fetches every version of its labels since the last one
it verified, a fixed-version search for each, so a device added and removed
between two checks is still seen. For the account label it also fetches the
full device list (`devices = all`, gated by its own device signature) and
recomputes the root.

**The devices a device joins.** A device is a witness from the moment its
own entry is in the log, and not before. The first verified set that holds
it names the devices it joined; it records them and reports none.

**What comes after.** A device added in any later version is recognized when
its key is on this device's own approval chain, or its approval verifies
under the key of a device already recognized and not removed. Anything else
is reported.

**A removed device.** A device this one removed approves nobody and is never
recognized in the latest set. A removal can reach a device before the log
does, so it is reported once a check a day or more after the first that
still lists it.

**No index yet is not ready.** A device that holds no index for its own
number (the contact matching service does not offer one yet, or the number
is changing) watches no phone label and keeps nothing about one, and
reports nothing.

**A label that is not there.** The gates answer `not_found` both for a label
the log lacks and for one that maps elsewhere. Once the device has verified
its own account label, a handle or phone label this account holds that
answers `not_found` on two checks a day apart is reported.

**An answer that says nothing.** A `not_found` proves nothing either way,
and the owner never asks for a proof of absence. After its first
`owner_init` every request it sends is gated at a version it verified
itself, so an honest log refuses one only where the device's own records say
the gate is shut. A refusal anywhere else is a log fault.

**A check that cannot finish.** A device that holds evidence its account is
in the log (its own account label verified, or its own proof) and has not
finished a self-check for two days reports a log fault with `reason`
`owner_check_stale`, at once and in every mode.

| Outcome | Means |
|---|---|
| `ok` | Every version explained |
| `unrecognized_device` | A device entry this device does not recognize (above), named by id and key, once each |
| `foreign_account_key` | An account key that is not the one this device holds, while this device is live |
| `self_missing` | This device's own entry is absent from the latest set while the server lists it live. The device registers again; a second in a row is a `log_fault` |
| `handle_mismatch` | The account's handle maps elsewhere, is absent on two checks a day apart, or an old handle was not released within a day |
| `phone_mismatch` | The phone label for the account's number maps elsewhere, or is absent on two checks a day apart |
| `log_fault` | A proof or head failed, `no_log` after a verified head, an answer that says nothing where an honest log answers, or a check that cannot finish |

`unrecognized_device` and `foreign_account_key` are the substance: they are
what a server publishing a key or device the person did not make looks like
to that person.

### Your own proof

Each device keeps a transparency proof for its own account label: a draft
§14 credential, standard when the account's current version is in a
distinguished entry and provisional otherwise, and its own device's
inclusion path. Together they are its [proof bundle](#the-proof-bundle). It
fetches it with `KtProof` after each account change it verifies and again
when a head brings a distinguished entry newer than its proof's anchor,
about once a day, which is also how a provisional proof becomes standard.

It sends the bundle beside its key packages ([Publishing a
proof](#publishing-a-proof)) and, through [the in-band
writer](#the-in-band-writer), in transcript and Welcome frames. A device
publishes key packages whether or not it holds a proof, and sends a proof
when it gets one. Under `Require` it first asks for its own proof and waits
for it at most 30 seconds from the registration's answer.

### A contact's keys

A client verifies a contact's bundle offline against its own heads. No
contact is searched in the background: the proofs arrive beside key
packages, in transcript frames and in Welcome frames.

| Door | Checks | Under `Compare` | Under `Require` |
|---|---|---|---|
| Adding a member (`add_member`) | Each key package's bundle, for the package's own actor, device id and key | Recorded; the add goes ahead | A [proven mismatch](#require) is refused; anything else is seated, unverified when no proof verified |
| Founding (`founding_refusals`) | Every package's bundle | Recorded | A proven mismatch is refused; the rest are seated |
| Joining by Welcome | The bundles in the Welcome frame, for the tree's leaves | Recorded | The Welcome is refused only when its committer's leaf is a proven mismatch |
| A received commit | The adder's bundles, from its next frame | Recorded | Recorded. Never a refusal: members' verdicts on a commit must not depend on what each could fetch |
| First sight of an account key | None | Pinned as before | Pinned as before |

A key is pinned on first sight in every mode, and a pinned person's new key
draws "security code changed" whether or not the log verified either key
([Security code changed](identity.md#security-code-changed)).

**The asked-for check.** The security code screen's "Verify automatically"
sends one sessionless `KtSearch` per device of the contact seated under the
code's account key, at once, and never retries on its own. When one answers
that the key was replaced or the account closed, it sends one fixed-version
search for the version before, which is what lets this device prove the
key replaced ([Require](#require)). It shows
"Encryption verified" only while the core answers `verified` for every one
of those devices; one `not_in_log` is a mismatch, and anything else leaves
the comparison of security codes as the check. A `verified` result lapses 7
days after the time it is as of.

**A guest order's signer.** A device that cannot prove the signer of a guest
order from its own pins searches the signer's account label, as
[Guest orders](sealed-messages.md#guest-orders) step 5b says.

### The person's switch

`autoKeyVerification` in the `account` record of the account store
([account](account-store.md#account)), on unless it is `false`. While it is
off, a device asks the log nothing about anyone else (no asked-for check, no
signer search) and shows no contact as verified by it. It still hands the
core the proofs that arrive, still checks its own account and fetches its
own proof, and its doors still refuse what the proofs they were handed
prove. No server answer or flag sets it.

### Failures

| Kind | Example | Outcome |
|---|---|---|
| Fetch failure | No network, the log unavailable, rate-limited, not ready | Not a verdict: retried with backoff. The key is unverified; nothing waits on it |
| Bad proof | A bundle that does not decode, does not verify against the reader's heads, or is for another claim | Missing: it says nothing, and the leaf stays unverified until the next proof |
| Not published | The account's value holds the claimed key, and the device is not in its set, or its logged certificate does not verify | Unverified, never a mismatch |
| Not in log | A verified proof that the account is closed, or that the claimed key was replaced | The proven mismatch ([Require](#require)) |
| Log fault | A bad signature, a failed consistency proof, fewer fresh auditor slots than the quorum, a fork found while walking distinguished entries | The device keeps its last good view and accepts no new head. Every new key is unverified, and no door refuses while the view is at fault. The heads in question are kept for a support export the person may send |

### The core's doors

The doors, their JSON and the mode are in [Key transparency
doors](mls-core.md#key-transparency-doors); every binding reaches them. The
core never makes a network call: a request door returns the bytes to post
to an rpc, and an apply door takes the answer back. Rejection code 14,
`not_in_log`, is the proven mismatch ([Rejection
codes](mls-core.md#rejection-codes)). The golden fixture
`mls/fixtures/keytrans.json` pins every encoding, proof and rejection, and
is replayed in all four languages.

### The proof bundle

What a device hands its peers is one structure, the same bytes beside a key
package, in a transcript frame and in a Welcome frame
(`mls/keytrans/src/profile/proof_bundle.rs`):

```
struct {
  uint32 config_version;
  uint8 format;                       // 1
  Credential credential;              // draft §14, standard or provisional
  DeviceProof device;                 // the device's entry and path
} ProofBundle;
```

`credential.label` is the device's account label, `credential` shows that
label's greatest version, and `device` proves the presenting device into
that version's `device_set_root`. A bundle is at most 65,535 bytes. A reader
refuses bytes past a bound, trailing bytes and a truncated bundle before it
verifies anything, and reads a `config_version` or `format` it does not
carry as missing.

**What a reader checks** (`verify_bundle`), in order, stopping at the first
failure. The claim is what the device's own leaf or key package credential
says: its actor, account identity key, device id and device key.

| # | Check | Failing means |
|---|---|---|
| 1 | The configuration version and format are carried by this build | Missing |
| 2 | `credential.label` is the claimed actor's account label | Missing |
| 3 | The credential verifies against the reader's own distinguished entries (draft §14) | Missing; or `need_head` when its anchor is past the newest the reader holds, or `need_auditor_key` when its head is signed for an auditor key not yet accepted: the core keeps it and checks it again after the next head or key |
| 4 | The value is a live `AccountValue` | Closed: `not_in_log` |
| 5 | Its `account_identity_key` is the claimed one | Replaced or unverified ([Require](#require)) |
| 6 | `device.entry` has the claimed device id and device key | Missing |
| 7 | `device`'s path takes the entry to the value's `device_set_root` | Missing |
| 8 | `device.entry.account_sig` verifies under the logged account key over the device key | Not published |

A contact's provisional bundle is missing: its head carries the log's
signature and no auditor's, and nothing in it shows it consistent with the
reader's audited view. Only a device's own provisional proof is used, to
publish until the standard one arrives. Verifying a bundle never moves the
reader's view of the log.

**How old a proof may be.** Every verified result is as of a time: a
standard bundle's anchor entry, or for a search the rightmost entry of the
head it verified under. A `verified` result older than 7 days is no result.
A newer result replaces an older one whatever carried it; an older version
is `stale` and writes nothing. A `not_in_log` result stands until a result
for a newer version replaces it.

### Proofs in frames

Transcript and Welcome frames carry a **proof set**: bundles for any number
of devices, each account's credential written once.

```
struct {
  Credential credential;
  DeviceProof devices<1..2^8-1>;
} AccountProofs;

struct {
  uint32 config_version;
  uint8 format;                       // 1
  AccountProofs accounts<0..2^16-1>;
} ProofSet;
```

Each (credential, device) pair is one bundle and is checked as one. A
reader matches a pair to a leaf by the actor in the label and the entry's
device key; a pair that matches no leaf is not kept. A set claims nothing by
itself.

- **In a transcript frame**, the `kt` key: standard base64 of a proof set, at
  most 16,384 bytes before encoding ([Keys of a
  frame](sealed-messages.md#keys-of-a-frame)). A value that does not decode
  reads as absent, and the message is delivered.
- **In a Welcome frame**, the sealed proofs block of versions 3 and 4 ([The
  padded Welcome frame](delivery.md#the-padded-welcome-frame)). A joiner
  reads at most 128 accounts and verifies only pairs that match a leaf of
  the tree it is joining. A proof never decides whether a Welcome is taken,
  except the committer's under `Require`.
- **The capability.** `peachy_kt_proofs` (`0xF1B6`, [Extensions and
  capabilities](mls-core.md#extensions-and-capabilities)): a leaf that
  lists it reads both forms. Every core that reads them lists it.

### The in-band writer

A device writes the two in-band forms only while all of these hold, and
writes the plain forms otherwise:

1. its mode is not off;
2. the remote flag `kt.proofs_in_band` is on for it, or it holds the one-way
   floor `kt.proofs_in_band.floor`;
3. every reader lists `peachy_kt_proofs`: every leaf of the group for `kt`,
   every joiner's key package for the Welcome. The floor makes this one
   unconditional.

**In a transcript frame**, before sealing a new send, the client asks the
core (`kt_frame_proofs`) and writes what it gets: its own bundle when the
one it holds is not the one it last sent into this group, and the bundles it
keeps for leaves its own commits added that have not reached every other
leaf yet. Its own account goes first, and the set is cut to whole accounts
that fit. Once the server has taken the send, the client tells the core
which devices it reached (`kt_frame_proofs_sent`, from the send's
placement). A bundle is sent again until it has reached every leaf owed it,
those it missed have left, or four taken sends have carried it.

**In a Welcome frame**, the set holds a current bundle for every leaf of the
tree the Welcome opens, the adder's own account first, then the joiners',
then the others', at most 128 accounts.

**What a device keeps to hand on.** Only bundles that verified, for the
newest version of each account it has seen, for devices that are leaves of
its groups or whose key packages it fetched: at most 4,096, none older than
7 days.

### Require

`Require` changes one thing: a door refuses a key the log proves is no
longer the account's. It never refuses, and never holds, a key because a
check could not be made.

| Verdict | When | A `Require` door |
|---|---|---|
| `verified` | A bundle or a search for the claim passed every check, at the newest version of the account this device has verified | Seats it |
| `not_in_log` | A proven mismatch (below) | Refuses it |
| `unverified` | Everything else | Seats it, not shown as verified |

**A proven mismatch** is one of two things, each read only from proofs this
device verified in full, at the newest version of the account label it has
verified, while its view is not at fault:

1. **Closed.** That version's value is a closed account.
2. **Replaced.** That version holds another account key, and this device has
   also verified the claimed key as the label's value at an earlier version.

The log only runs behind the account, a closed account never reopens, and a
replaced key never comes back, so neither can come from an outage or a
proof that has not arrived.

**What is never a mismatch.** Everything else is `unverified`: no proof, a
proof that does not verify, a key that differs from the one last verified
with no proof it was ever the account's, a device that is not published,
any `not_found`, `no_log`, error or timeout, a device not ready or at
fault, the person's switch off.

| Door | Claims judged | On `not_in_log` |
|---|---|---|
| Adding | Each key package's | That package is refused, named by its index; the rest are seated |
| Founding | Each key package's | That package is refused; the founding seats the rest |
| Joining by Welcome | The committer's leaf only | The Welcome is refused and dropped |

**Preparing a door.** Before an add or a founding the client hands the core
the bundles that came with the key packages, and asks for a newer head when
one needs it, for at most 2 seconds in all; then the door is called with
what the device holds. Nothing precedes a Welcome.

**Authority needs proof.** Where a device acts on a signer's word (a guest
order), a pin proves the signer only when the pin is itself proven: pinned
before this device first ran `Require`, found by a search this device made
at a head less than a day old, or marked verified by the person. Otherwise
the order waits, as for a signer never pinned.

**A seat that stays unverified.** A device writes one conversation notice,
"Couldn't verify {name}'s keys. Compare security codes.", for a leaf of
another person unverified for 7 days without a break, when its own view is
ready, faultless and verified a head in the last 2 days, the leaf lists
`peachy_kt_proofs` and has sent a frame since, the floor is held, and the
person's switch is on. It refuses nothing (`unverified_stale` in
[Key transparency doors](mls-core.md#key-transparency-doors)).

**A device that cannot get ready.** A `Require` device whose asks for a head have
ended not ready, or waiting for the auditor's key, for 7 days reports
`not_ready_too_long`, shown as a log fault.

**What is measured.** The core counts what its doors did (`kt_counts_take`):
named numbers by door, verdict and cause, with no actor, group, device, key
or time in them. A client sends them at most once a day with its other
usage counts, without a session.

## Modes

A client sets the core's mode from its build (`set_kt_mode`), never from
anything a server says:

| Mode | What it does |
|---|---|
| `Off` | Nothing is verified and no door changes. A build with no pinned set for its server is `Off` whatever it asks for |
| `Compare` | Heads, proofs and self-checks are verified and recorded. No door changes what it does |
| `Require` | As `Compare`, and the adder, the founder and the joiner refuse a proven mismatch ([Require](#require)) |

Peachy's apps show the self-check's findings and the asked-for check in
either verifying mode; the bot SDK hands them to the bot's code. Which mode
a build runs, whether the server makes the refusals of [The server's
side](#the-servers-side), and whether proofs travel in frames
(`kt.proofs_in_band`) are each a build constant or a server setting; none
changes what a reader accepts. With proofs out of frames, a contact is
verified from the proofs beside its key packages and by the asked-for check.

No remote flag sets a mode, hides a finding, lowers a quorum or drops an
auditor. The flags that touch key transparency choose whether proofs travel
in band and whether the server waits or refuses, and each is safe either
way: a proof is checked the same way whichever way it came.

## What the server learns

- **Contact checks send nothing.** Proofs travel beside key packages the
  requester fetched anyway and inside sealed frames, and are checked against
  heads that name no account.
- **An asked-for check does send something.** One sessionless search per
  device of that contact tells the server, by address and timing, that some
  device looked that account up. A guest order's signer search does the same
  for the signer.
- **Self-checks name the owner.** A self-check from a device's address tells
  the server which account that address belongs to, which its signed-in
  calls already tell it.
- **The log is not a directory.** Labels are VRF outputs and values are
  commitments. A reader of the log's shape learns how many label versions
  each entry added, and when.
- **A proof shows the device count.** A `DeviceProof` carries the size of the
  account's device set, so whoever holds a bundle (the account's contacts,
  and through Welcomes the members of its groups) learns how many certified
  devices it has. A requester holding an account key learns from the
  label's versions how many times its keys or devices changed, and roughly
  when.
- **In-band proofs have a length.** A frame that carries a proof set is
  longer; a Welcome's proofs block has a size set by the member count.
- **The door tallies** are counts with no account on them; a server watching
  live traffic could tie one day's batch to the address that sent it.

The log's own records hold labels in the clear to compute their VRF outputs
(actor ids, handles, phone indexes, never a phone number), the values,
openings and trees. The auditor holds VRF outputs, commitments, positions
and timestamps.

## Security considerations

What this document trusts:

- **The log shows that a key was published, not who controls the account.**
  A key the server publishes becomes the account's newest version to every
  reader; the account's own devices are what catch one the person did not
  make, within a day of one of them being online and signed in.
- **The auditor is Peachy's own.** It runs in an attested enclave the server
  cannot sign for or change unseen, but no auditor independent of Peachy is
  counted yet.
- **The auditor set is as strong as the build.** A store release is one
  binary everyone gets; the web client is code the server sends on each
  load.
- **Under `Compare` no door refuses.** A proven mismatch is recorded and the
  key is seated.

An implementer MUST take the log's keys, parameters and auditor set from its
own build, never from an rpc answer; MUST read the auditor's key only from
the attested host the build names, after verifying its attestation, and
accept it only once the log holds it under `k`; MUST treat `not_found`,
`no_log` before a first verified head, and every failure to fetch as saying
nothing; and MUST NOT refuse a received commit for anything the log says.

## IPR

This document is dedicated to the public domain under CC0 1.0.

## References

- [RFC 2119] "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997. <https://www.rfc-editor.org/rfc/rfc2119>
- [RFC 8174] "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017. <https://www.rfc-editor.org/rfc/rfc8174>
- [RFC 6962] "Certificate Transparency", RFC 6962, June 2013. <https://www.rfc-editor.org/rfc/rfc6962>
- [RFC 9381] "Verifiable Random Functions (VRFs)", RFC 9381, August 2023. <https://www.rfc-editor.org/rfc/rfc9381>
- [KEYTRANS] "Key Transparency Protocol", draft-ietf-keytrans-protocol-05. <https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/05/>

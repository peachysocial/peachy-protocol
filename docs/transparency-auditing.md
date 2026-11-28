<!-- SPDX-License-Identifier: CC0-1.0 -->
# Transparency auditing

**Status:** describes the auditor interface of Peachy's key transparency
log. **Revision:** 1, 2026-11-20. **Editor:** Peachy Social, Inc.

This document is for someone outside Peachy who wants to audit Peachy's key
transparency log: what an auditor does, what it is given, what it must
check, and how its signature comes to be required by Peachy's apps.

## What an auditor is for

Peachy publishes every account's keys in an append-only log
(draft-ietf-keytrans-protocol-05, cipher suite `KT_128_SHA256_Ed25519`,
third-party auditing mode). Each app checks its own entries and its
contacts' against tree heads. What an app cannot check alone is that the log
it is shown is the log everyone else is shown.

An auditor closes that gap. It replays every entry, checks that each one
extends the last, and signs the tree head it arrives at. It signs one
lineage, ever. Apps accept a tree head only with enough auditors'
signatures over the same root, so the operator cannot show two people two
logs without an auditor signing both.

That guarantee needs auditors the operator doesn't run. Today production's
log has one auditor, and Peachy runs it. Outside auditors are what this
document is for.

An auditor does not judge what is in the log. It never sees an account, a
handle, a phone number or a key, and could not tell a wrong key from a right
one. Each person's own devices do that for their own account.

## What you are given, and what you hold

- **From Peachy, once:** an id for your auditor and a token for the API.
  You give Peachy your public key. You generate the key, and Peachy never
  holds it. Once the log has signed its first entry for your key, Peachy
  also sends you that entry's position, your first signed position. Start
  signing within a day of it, or the key must be retired (see State).
- **From the published configuration:** the log's signature public key, its
  VRF public key and the parameters below. Take them from the configuration
  the apps are built with (`mls/core/pinned-kt-config.json`), not from the
  API.
- **From the feed:** for each entry, a timestamp, the prefix-tree leaves it
  added (VRF outputs and commitments), a proof over the previous prefix
  tree, the roots the log claims, and the log's signature. That shows how
  many label versions each entry added and when. Nothing in it names anyone.
- **You hold:** your key, a mark that it has signed (see State), a
  checkpoint of the log tree (a size, the last entry, and at most 64
  hashes), your last signed head, the log's signature at that head, and the
  log tree root at each size of the last 7 days.

## The configuration you sign under

The draft's `Configuration`, with your key in it:

| Field | Value |
|---|---|
| `ciphersuite` | `0x0002` (`KT_128_SHA256_Ed25519`) |
| `signature_public_key`, `vrf_public_key` | The log's, from the published configuration |
| `mode` | `thirdPartyAuditing` |
| `max_auditor_lag` | 604,800,000 ms (7 days) |
| `auditor_start_pos` | 0 |
| `auditor_public_key` | Yours |
| `max_ahead`, `max_behind` | 86,400,000 ms each |
| `reasonable_monitoring_window` | 86,400,000 ms |
| `maximum_lifetime` | Absent: the log never removes an entry |

Peachy's profile of the draft has one extension that concerns you. The draft
names one auditor per log; Peachy's log has several, so it signs each tree
head once per auditor, each under that auditor's own `Configuration`. Your
signed bytes, and the log's signed bytes for you, are the draft's exactly.
How an app counts the auditors' signatures is in
[Key transparency doors](mls-core.md#key-transparency-doors).

Structures are in the TLS presentation language. **Vector lengths count
elements, not bytes**, as the draft editor's own implementation does; for
`opaque` vectors the two are the same.

## The API

Three endpoints on the API host, plain HTTPS, each with
`Authorization: Bearer <token>`.

| Endpoint | Answers |
|---|---|
| `GET /kt/audit/v1/config` | JSON: the configuration version, the log's keys and parameters, its size, and your record as the log holds it. For checking your setup; trust the published configuration, not this |
| `GET /kt/audit/v1/entries?from=N&limit=L&wait=S&key=K` | An `AuditFeed` starting at entry `N`: `L` entries at most, from 1 to 256 (64 when absent). With no entry at `N` yet, the request is held up to `S` seconds (0 to 30), then answered empty. `K`, your public key in lowercase hex, names the key the feed is for; it is required while you have two (see Changing your key) |
| `POST /kt/audit/v1/heads` | Takes an `AuditHead` (at most 512 bytes); `204` when kept |

Binary bodies are `application/octet-stream`. A feed is at most 4 MiB,
except that one entry is always served whole. Keys in JSON are lowercase
hex. `/config` names `firstSignedPosition`, the first
entry the log signed for your key.

```
struct {
  uint64 position;
  LogEntry entry;                     // draft §11.8: timestamp, prefix tree root
  AuditorUpdate update;               // draft §15.2
  opaque log_signature<0..2^16-1>;    // empty before you were registered
} AuditEntry;

struct {
  uint32 config_version;              // 1
  uint64 tree_size;                   // the log's size when it answered
  AuditEntry entries<0..2^16-1>;
} AuditFeed;

struct {
  uint32 config_version;              // 1
  opaque auditor_public_key<0..2^16-1>;
  AuditorTreeHead auditor_tree_head;  // draft §11.3
} AuditHead;
```

`log_signature` is the log's signature over the draft's `TreeHeadTBS`
(your `Configuration`, `tree_size = position + 1`, the log tree root).

Limits: 60 feed or configuration requests and 12 heads a minute; over
that, `429 rate_limited` with `Retry-After`. Requests without a valid token
are limited to 30 a minute per address. Errors carry
`{"error": "<code>"}`:

- `400 malformed`: bytes that do not decode, another `config_version`, a
  head over 512 bytes, a missing `from` or a query value out of range, or
  no `key` while you have two;
- `401`: no valid token;
- `403 not_your_key`: a key that is not yours;
- `404`: no auditor is registered for the log yet, or no such endpoint;
  `405`: the wrong method;
- for a head, `409` with `outside_log`, `wrong_timestamp`, `bad_signature`
  or `stale`. `bad_signature` means the log's root at that size is not
  yours, and `stale` that the log keeps a newer head of your key than the
  one sent. Send only your newest head (the same head again is kept): then
  both are failed checks;
- `503 unavailable`: try again later.

## What you check

Start from the empty log at entry 0. For each entry, in order, refuse unless:

1. its position is the next one;
2. its timestamp is not before the previous entry's;
3. `added` is sorted by VRF output, with none twice;
4. `removed` is empty;
5. the proof searches the previous prefix tree for every added key and finds
   none of them;
6. the proof evaluates to the previous prefix tree root as you computed it
   (for entry 0, the empty tree's);
7. inserting the added leaves gives the prefix tree root the log claims in
   `entry`, with the same timestamp;
8. `log_signature` verifies over the log tree root you computed after
   adding the entry's leaf. Before `firstSignedPosition` it is empty; from
   there on, an entry without one fails.

Then:

- **Sign only where the log signed.** Sign an `AuditorTreeHeadTBS` (your
  `Configuration`, the entry's timestamp, the tree size, the root) only at a
  size whose `log_signature` verified.
- **Wait for your clock.** Do not apply an entry timestamped more than 24
  hours ahead of your own clock until the clock reaches it; keep signing
  the entries before it.
- **Compare with the other auditors.** Publish each head with the root it
  covers, and fetch each other auditor's. If one is validly signed over a
  root that is not yours at a size you have verified, the log has shown the
  two of you different histories: that is a failed check, and the two heads
  prove it. A file that does not verify at all is a broken host, not a
  verdict. Never ask the log what another auditor signed.
- **Never sign backward or sideways.** Every head you sign extends every
  head you signed before.

The golden fixture (`mls/fixtures/keytrans.json`) has updates, heads and
every rejection as bytes, for testing an implementation of your own.

## State

Before a signed head leaves the machine, write your state to durable
storage, then write the head to the address you publish from, in that
order. After a restart, check your own signature over the checkpoint and
continue from it.

If you lose your state, replay from entry 0, and do not sign until you have
checked the last head you hold yourself (from your published address, or a
copy kept off the machine) over the root you recomputed at its size. Do not
take that head from the log. If you cannot produce your own last head, stop
signing with that key for good and register a new one: an auditor that
resumes from wherever the log says it was can be led onto a second lineage.

A key may start with no state and no head of its own only when it has never
signed. The log chooses every timestamp, so judge that from what you hold,
not from the log: keep a mark beside the key, written durably the first time
it signs, and take its first signed position from your registration, never
from the log. Start a key from nothing only with no mark, with that
position, while the log keeps no head for the key, and within a day of the
log's first signature for it. Otherwise retire it.

## Cadence

Sign after each batch you have verified, at most once every 10 seconds; aim
to be within 5 minutes of the log. The log appends at least every 12 hours
even when nothing changed. Apps stop counting an auditor whose latest head
is more than 7 days behind the log.

## When a check fails

Sign nothing further. Keep the entry, your state, and the log's last
signature: together with your own head they are the proof. Say so in public,
and tell Peachy privately as well, the way the release's SECURITY.md
describes. Do not skip the entry, restart from a later one, or start a
second lineage.

## The reference auditor

`peachy-kt-auditor` is the checks above as one program, MIT licensed, built
on the same library the apps verify with (`mls/keytrans`).

```
peachy-kt-auditor keygen  --key auditor.key      # prints your public key
peachy-kt-auditor run     --config auditor.json  # poll, check, persist, sign, submit
peachy-kt-auditor verify  --config auditor.json  # poll and check only; no key, signs nothing
peachy-kt-auditor status  --config auditor.json  # size, last head, lag
peachy-kt-auditor rotate  --key auditor.key --new-key next.key --id <id>
```

The configuration (`auditor.json`) names the API (`api`), the token file
(`tokenFile`), the key file (`keyFile`), the state directory (`stateDir`),
the log's two public keys (`log`), your first signed position
(`firstSignedPosition`), the directory you publish your heads from
(`publishDir`) and, optionally, the other auditors' ids, keys and addresses
(`peers`). `verify` and `status` need no `keyFile` or `publishDir`. It needs one small machine, a few megabytes of disk, an accurate
clock and outbound HTTPS.

- **The key's directory must be writable.** The first time a key signs,
  `run` writes a mark beside it (`auditor.key.signed` for `auditor.key`),
  and refuses to start where it cannot. A key with that mark and no state
  or head of its own never starts again.
- **`firstSignedPosition` is required** to start a key from nothing, and
  for that the auditor never takes it from the log. Whenever it is set, it
  must match the log's `/config`.
- **A last head kept off the machine** is given with
  `run --last-head <file>`; it is checked under your key.
- **`run` and `verify` never finish on their own.** Each checks up to the
  log's current size and then keeps polling for new entries, as an auditor
  must, until it is stopped or one of the stops below. To check once, as
  in a scheduled job, give it a time limit: it has no signal handler, so
  stopped by the limit it ends as the signal does (`timeout 300
  peachy-kt-auditor verify …` exits `124`, a bare SIGTERM `143`), which
  means it found nothing wrong so far; a `2` before the limit is a failed
  check. `verify` writes nothing, so each start checks from the beginning
  again; `status` reads `run`'s state, not `verify`'s.
- **Exit codes.** `0`: done (`keygen`, `status`, `rotate`). `1`: an error
  (a wrong configuration, a refused token, a disk that will not write): fix
  it and start again. `2`: a failed check. From `run`, the evidence is in
  the state directory (`evidence-<position>.bin`), and `run` refuses to
  start beside it: never restart past it, and give it no restart policy
  that restarts after a `2` (`on-failure` does). `verify` prints the
  failure and writes no evidence: run `run` to keep it.
- **Rotating.** `peachy-kt-auditor rotate` prints the new public key and
  the rotation statement for Peachy. Then set `secondKeyFile` (and
  `secondFirstSignedPosition`, from the new registration), and the auditor
  signs under both, keeping the second key's state in `<stateDir>/second/`
  and its heads in `<publishDir>/second/`. To finish, stop the auditor, move
  those two directories' files up over the first key's (the second key's
  mark stays beside its key file), set `keyFile` to the second key and
  `firstSignedPosition` to the second key's, and drop `secondKeyFile` and
  `secondFirstSignedPosition`. The auditor refuses a state or head of another key,
  and never overwrites one.

You may run it or write your own; the checks are the contract, not the
program. Peachy wrote this one, so do not take a binary from us: build it
from source at a commit you have read, and publish that commit beside your
heads. Its `Dockerfile` builds one image per commit, and the binary states
the commit it was built from in `head.json`.

## How your signature comes to be required

1. **Registered.** Peachy records your id and public key. From the next
   entry the log signs for your key, and serves your heads to every app.
   Apps that do not carry your key skip them.
2. **Soak.** You sign for at least 14 days with your lag under an hour.
3. **Counted.** An app release carries your key in its auditor set. Those
   apps count your signature toward the quorum their build requires, and
   refuse a tree head the quorum has not signed within 7 days.
4. **The floor.** Once every supported app version carries your key, no
   supported app accepts a head without the quorum you are part of.

The set and its quorum are in the app build, so in the store apps Peachy
cannot drop an auditor without shipping a release everyone can see. The web
app is code the server sends on each load, and carries that weaker promise.
With few auditors every one is required. An auditor that stops for more
than 7 days then stops key verification in those apps until a new release,
and where the apps refuse unverified keys, stops people being added to
conversations. Tell Peachy as early as you can if you intend to stop.

**Changing your key.** Generate the new key and sign a rotation statement
for it with the old one: an Ed25519 signature over
`"peachy keytrans auditor rotation v1" || 0x00 || your id || 0x00 || new
public key`. Peachy registers the new key with the statement, under the same
token; name the key a feed request is for with `key=<hex>`. Sign heads
under both. An app release carries both keys and checks the statement, so
no one else can put a key in your place. When every supported version
carries the new key, retire the old one. Do the same at once if a key may
be stolen, and say so: the old key counts until the last version carrying
it is unsupported.

## What Peachy asks of an auditor

- You are independent of Peachy: not run, deployed or directed by it.
- You generate and keep your own signing key.
- You sign only what you verified, and only one lineage.
- You keep durable state and an accurate clock.
- You publish your heads, compare them with the other auditors', and say in
  public when a check fails.
- You build what you run from source you have read.
- You name a contact, and give notice before you stop.

## IPR

This document is dedicated to the public domain under CC0 1.0.

<!-- SPDX-License-Identifier: CC0-1.0 -->
# Delivery

**Status:** describes the protocol as implemented by the `peachy-protocol`
0.3.0 release. **Revision:** 3, 2026-11-26. **Editor:** Peachy Social, Inc.

This document specifies how a client moves sealed bytes through the Peachy
server: conversation handles, the wrapped envelope, the per-device mailbox,
commits and Welcomes, the KeyPackage directory, the realtime pokes and sealed
media. The server is an MLS (RFC 9420) Delivery Service that decrypts
nothing. Of a Welcome it reads the cleartext KeyPackageRefs and the Welcome's
length, which is padded
([A Welcome names a package its device published](#a-welcome-names-a-package-its-device-published),
[The padded Welcome frame](#the-padded-welcome-frame)).
A send does not tell it which conversation the envelope belongs to; a commit
names its conversation's opaque handle. What the server learns is stated in
[Metadata](metadata.md). What goes inside
the MLS application messages is in [Sealed messages](sealed-messages.md);
devices, credentials and the account key are in [Device identity](identity.md).

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY" and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
(RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as
shown here.

- `‖` is byte concatenation. `SHA-256(x)` is the 32-byte digest.
- A **group id** is a random version-4 UUID minted by the device that founds
  the conversation, written in its 36-character lowercase hyphenated form. The
  MLS group id is the UTF-8 bytes of that string (36 bytes). It is also the
  client's local conversation id. It never leaves a member's device except
  inside MLS.
- `MLS-Exporter(label, context, length)` is the RFC 9420 exporter of the
  group's current epoch (`export_secret` in `mls/core`). Every exporter in this
  document uses the group id bytes as its context and a length of 32.
- An **account** is named by its actor id (a UUID). A **device** is named by
  the id of its MLS device row (see
  [One install, two rows](identity.md#one-install-two-rows)). Every recipient,
  mailbox and Welcome in this document names that MLS device id.
- Errors are Connect codes, written in their wire spelling
  (`invalid_argument`, `permission_denied`, ...).
- The ciphersuite is `0x004F`, MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519.
  The wire format policy is pure ciphertext: every handshake but a resync's
  external commit is a `PrivateMessage` (`PEACHY_WIRE_FORMAT_POLICY` in
  `mls/core/src/group.rs`).

The rpcs in scope are `CreateHandle`, `FetchConversationHead`, `SubmitCommit`,
`SendSealed`, `FetchMailbox`, `AckMailbox`, `SendSelfNote`,
`PublishKeyPackages`, `FetchKeyPackages`, `FetchKeyPackagesAnonymous`,
`ListPeopleDevices`, `KeyPackagePoolStatus`, `SetAccessKey`, `CreateUpload`,
`CreateSealedMetaUpload`, `GetCallTokenKeys`, `IssueCallTokens`,
`AbandonUpload`, `DeleteSealedObject`, `StreamEvents`, `BeatStream`,
`GetMinSupportedVersion` and `FetchVerifierAt`. Group links, join inboxes,
the call signaling rpcs (not the call-token doors) and push registration are
out of scope. Call signals travel as envelopes of kind 6
([Calls](calls.md)).

## Handles and sender-addressed delivery

Every DM and private group is **member-rostered**. Its members are the leaves
of its MLS tree and nothing else. The server holds no group row and no group
id, and no member list except in the conversations
[Metadata](metadata.md#what-the-server-never-holds) names: one that seats a
bot, a community's or organization's own group, and the store-review demo.
While a commit or a Welcome waits to be collected, its rows tie the handle
to the devices owed it ([The verifier log](metadata.md#the-verifier-log)). It
keys the conversation by an opaque handle, and every send names its recipient
devices itself.

### The derived values

The reference implementation is `mls/core/src/envelope.rs` (`group_handle`,
`seal_envelope`, `open_envelope_among`) and `mls/core/src/group.rs`
(`export_secret`, `export_pending_secret`).

| Value | Derivation | Length | Who sees it |
|---|---|---|---|
| handle | `SHA-256("peachy handle v1" ‖ group_id)` | 32 | the server |
| envelope key | `SHA-256("peachy envelope v1" ‖ group_id)` | 32 | members |
| route key | `SHA-256("peachy route v1" ‖ group_id)` | 32 | members |
| epoch envelope secret | `MLS-Exporter("peachy envelope epoch v1", group_id, 32)` | 32 | members of that epoch |
| epoch envelope key | `SHA-256("peachy epoch envelope v1" ‖ epoch_envelope_secret)` | 32 | members of that epoch |
| epoch route key | `SHA-256("peachy epoch route v1" ‖ epoch_envelope_secret)` | 32 | members of that epoch |
| send key | `MLS-Exporter("peachy sealed-sender v1", group_id, 32)` | 32 | members; presented to the server in `SubmitCommit` |
| verifier | `SHA-256(send_key)` | 32 | the server |
| next verifier | `SHA-256(export_pending_secret("peachy sealed-sender v1", group_id, 32))` over the staged commit | 32 | the server |
| typing key | `MLS-Exporter("peachy typing v1", group_id, 32)` | 32 | members |
| access key | 16 bytes derived from the profile key ([Format](profiles.md#format)) | 16 | the account, and the people who have opened a message it wrote; the server keeps `SHA-256` |

Labels are ASCII with no terminator, hashed directly in front of the group id
bytes (or the epoch envelope secret's), with no separator.

Worked example, from `mls/fixtures/rosters.json` (case `handle-11111111`):

```
group_id = "11111111-1111-4111-8111-111111111111"
handle   = 82e34558853d8a1d2d9a2f84db0f092338b8f6c1fd25736c7bd032d7557e2e34
```

### What each value authorizes

| rpc | Session | Authorized by |
|---|---|---|
| `CreateHandle` | none | nothing; the first create of a handle wins |
| `FetchConversationHead` | none by handle; a session for the sweep | nothing; it reveals epochs and verifiers |
| `SubmitCommit` | none, or a session | the current epoch's **send key**, AND either every recipient account's **access key** or a session |
| `SendSealed` | none, or a session | every recipient account's **access key**, or a session |
| `FetchKeyPackagesAnonymous` | none | the target account's **access key** |
| `FetchKeyPackages` | required | the session |
| `ListPeopleDevices` | required | the session |
| `SetAccessKey` | required | the session |
| `FetchMailbox`, `AckMailbox` | required | the session, and a device that registered under that session |
| `SendSelfNote` | required | the session; a named target is any live device of that account |
| `FetchVerifierAt` | none | nothing; it reveals a verifier the head already showed |

The send key proves "a member of this epoch made this commit", not which
member. The envelope, route and typing keys authorize nothing at the server;
they only hide routing from it. A member removed at a commit does not hold
the next epoch's envelope and route keys, so it cannot recognize, open or
forge an envelope sealed under them.

### Access keys

Every account has one access key, derived from its profile key
([Format](profiles.md#format)) and kept in the encrypted account store (the
`account` record, field `accessKey`, standard padded base64, 24 characters).

- The device registers it with `SetAccessKey { access_key }`. The server
  stores `SHA-256(access_key)` for the account. A key that is not 16 bytes is
  `invalid_argument`. A new call replaces the old key.
- Peers learn it from the `ak` field of the transcript frames it writes, and
  of a hello ([Hellos](sealed-messages.md#hellos)), and keep it in the
  `contact` record of their own account store; nothing else carries it.
  Every member device sends a hello within about 30 seconds of joining and of
  an account new to the tree being added.
- A client MUST NOT present its own account's key until `SetAccessKey` for
  that key has succeeded. Until then it sends identified.
- A client MUST NOT change where its key travels because it blocked
  somebody: that would tell the server whom it blocked. A block does mint a
  new key, which goes wherever the old one went
  ([Rotation](profiles.md#rotation)); what the server learns from the change
  is in [G5](metadata.md#what-the-server-never-holds).
  Removing a member from a group does not change any key.

**The check.** For a sessionless call the server computes, for every person's
account the call names (a send or commit needs no key for a bot:
[Bot accounts](bots.md#bot-accounts)), `SHA-256(presented key)` and compares it in constant time with
the stored hash, each account on its own key. A missing key, a wrong key, a
key of the wrong length, an account that never set a key, or an unknown
account all fail the **whole** call with one `permission_denied` ("access
denied"). Every account is compared whether or not an earlier one failed.
A deleted account has no key and passes whatever is presented for it (a
dummy is still compared): a send or commit places nothing for its devices,
which come back in `stale_device_ids`, and `FetchKeyPackagesAnonymous`
answers with no packages.

**Meters come after the check.** `FetchKeyPackagesAnonymous` is metered per
connecting IP address and per named account. The account's meter is charged
only once the key has matched, or the account is found deleted, so a caller
without the key cannot spend a live person's meter.

**Identified sends.** A call that carries a session is authorized by the
session alone and ignores `access_keys`. A client SHOULD go sessionless when
it holds the key of every person it names and MUST otherwise send with its
session ([G7](metadata.md#what-the-server-never-holds)).

**The sessionless transport.** A sessionless call MUST travel on a connection,
TCP and TLS, that has never carried `authorization`, and MUST NOT resume a TLS
session from one that has. It MUST NOT carry a cookie or a header naming
the account or the device; the user agent names only the kind of app.
Peachy's native apps also name their build on `GetUsers`, which shares that
connection, and their notification extensions on `FetchVerifierAt`. A client
SHOULD close an idle sessionless connection after a short while. The IP
address is not hidden ([Metadata](metadata.md#what-the-server-never-holds)).

### The wrapped envelope

Every sealed byte of a conversation (an MLS message, a commit, a seat ask, a
typing frame) is wrapped before it leaves the device, because an MLS
`PrivateMessage` carries its group id and epoch in the clear.

```
envelope  = version ‖ nonce(12) ‖ tag(16) ‖ AES-256-GCM(enc_key, nonce, aad, plaintext)
tag       = SHA-256(route_key ‖ nonce)[0..16]
aad       = version ‖ tag
plaintext = kind(1) ‖ u32be(len(inner)) ‖ inner ‖ 0x00 … 0x00

version 2:  under the envelope and route keys of the group id
version 3:  under the epoch envelope and route keys of the epoch it was sealed at
```

- `nonce` is 12 fresh random bytes per envelope.
- The header (version, nonce, tag) is 29 bytes and the ciphertext carries the
  16-byte GCM tag at its end, so an envelope adds 50 bytes to its inner bytes
  before padding.
- **Padding.** The zeros make the whole envelope
  `max(512, padme(50 + len(inner)))` bytes long, where `padme(L)` rounds `L`
  up so that only its top `floor(log2(floor(log2 L))) + 1` bits may be
  non-zero (Padmé [PURBs]; at most 12% overhead). The length depends on the
  inner length alone, never on the kind, so every short envelope (a short
  message, a reaction, a receipt, a seat ask, a typing frame, a call frame)
  is exactly 512 bytes. `padded_envelope_len` in `mls/core` computes it.
- A receiver MUST refuse a version 2 or 3 envelope whose length field runs
  past its end or whose padding is not all zeros.
- A receiver MUST open versions `0x02` and `0x03`. Anything else, `0x01`
  included, does not open. The version byte is authenticated (it is in the
  `aad`): a version 3 envelope relabeled `0x02` opens under no key.

**Which version is sent.** A member MUST seal version 3 into every group it
holds, or send nothing. Version 2 is sent only for a seat ask (kind 3), a
link preview (kind 5) and a resync answer (kind 7), whose reader holds no
epoch of the group, and for a new device's external commit (kind 2), whose
sender holds none yet ([A device back in by itself](#a-device-back-in-by-itself)). A member
MUST NOT seal a message, commit, typing frame or call signal by the group
id: it would open for a removed member or a link holder. A receiver still
opens and routes a version-2 envelope of kinds 1, 2, 4 and 6.

`Client::seal_envelope` in `mls/core` seals kinds 1 to 6 by this rule, and
refuses a message, commit, typing frame or call signal for a group the
device does not hold (`NO_SUCH_GROUP`); the core's resync calls seal kind 7
and the external commit themselves. The core's clientless door
(`envelope::seal_envelope`, `peachy_mls_seal_envelope`, the free
`sealEnvelope` in wasm) seals only kinds 3 and 5 and refuses every other.

**The epoch sealed at.** A message, a typing frame and a call signal are
sealed at the sender's current epoch. A commit is wrapped after the
committer merged it, when its receivers are still an epoch behind: kind 2
(and kind 1, which carries a carried commit) is sealed at the epoch the MLS
message inside says it was built in, read from its clear header. A member
keeps the epoch envelope secret of its current epoch and the 31 before it
(`ENVELOPE_PAST_EPOCHS`), more than the four whose message secrets it keeps
(`RETAINED_PAST_EPOCHS`), so a sender one commit behind still reaches the
members that moved on and a reseat can hand back the epochs missed. With
each secret it keeps a digest of the device keys the commit that left that
epoch added (`added_next`).

A client MUST NOT send a message or commit made at an epoch its copy no
longer keeps, nor anything but a seat ask or a link preview from a copy no
longer in the group: it encrypts the message again at its current epoch and
never resends the old bytes. The client's door refuses the first with
`STALE_COPY` and the second with `NOT_A_MEMBER`, and seals nothing.

| Kind | Name | Inner bytes | Sent through |
|---|---|---|---|
| 1 | MESSAGE | an MLS `PrivateMessage` of content type application | `SendSealed` |
| 2 | COMMIT | an MLS `PrivateMessage` carrying a commit, or a resync's external commit (a `PublicMessage`, [A device back in by itself](#a-device-back-in-by-itself)) | `SubmitCommit` |
| 3 | SEAT_ASK | the seat-ask JSON ([Rejoin with a sealed seat ask](#rejoin-with-a-sealed-seat-ask)) | `SendSealed` |
| 4 | TYPING | a typing frame ([Typing](#typing)) | `SendSealed` with `ephemeral` |
| 5 | LINK_PREVIEW | reserved for group links, out of scope | never in a mailbox |
| 6 | CALL | a call signal ([Calls](calls.md)) | `SendSealed` |
| 7 | RESYNC | a resync answer ([A device back in by itself](#a-device-back-in-by-itself)) | `SendSealed`, to the asking device alone |

A receiver MUST refuse any other kind. A Welcome is never wrapped: it is
sealed to one device's init key and routed by device.

**Opening.** The receiver does not know the group. For a version 2 envelope,
for each group it holds, it computes `SHA-256(route_key ‖ nonce)[0..16]` and
compares it with the tag; on a match it decrypts with that group's envelope
key. For a version 3 envelope it does the same with the epoch route and
envelope keys of each held group's current epoch, then of the past epochs it
kept. A failed decryption, a bad version or no matching group means the
envelope does not open (`open_envelope_among`, `Client::open_envelope`).

Worked example, `mls/fixtures/rosters.json` case `seal-message-v2`
(`envelopeVersion: 2`): group `11111111-1111-4111-8111-111111111111`, kind 1,
inner `68656c6c6f` ("hello"), nonce `000102030405060708090a0b`:

```
02                                  version
000102030405060708090a0b            nonce
5ccbefd44abeb17df395e2a8edfd31b5    tag
e4dcd644ef1d33e394d901d052 …        AES-256-GCM(0x01 ‖ 00000005 ‖ "hello" ‖ 457 zeros), 467 bytes
… 3dd634065dde0c6b37ac7949          GCM tag, the last 16 bytes
```

The envelope is 512 bytes, the floor. The same, case `seal-message-v3`,
sealed by the epoch envelope secret `0102…1f20` (the 32 bytes 0x01 to 0x20):

```
03                                  version
000102030405060708090a0b            nonce
ab187f5a712cdeddc17233e9d8db7147    tag
d69928d71fd6e88c60291f7ca4 …        AES-256-GCM(0x01 ‖ 00000005 ‖ "hello" ‖ 457 zeros), 467 bytes
… 0ac0959e39ecf1dc2b884e7a          GCM tag, the last 16 bytes
```


### Founding a conversation

1. Mint the group id (random UUID v4).
2. Create the MLS group (`create_group`), then, on the group of one, run
   steps 5.1 and 5.2. A founding that fails there forgets its group and
   sends nothing more.
3. `CreateHandle { handle, verifier }`, where `verifier` is
   `SHA-256(send key at epoch 0)`.
4. Commit the group's initial state (`peachy_group_meta`) with
   `SubmitCommit`, addressed to nobody (`recipients` empty), and merge it once
   accepted.
5. Seat the other people's devices and the founder's own other devices
   (`mls/core/src/founding.rs`):
   1. Fetch one KeyPackage of every device to seat, **this device's own
      included**, once: through `FetchKeyPackagesAnonymous` for each
      account whose access key this device holds (its own under its own
      key, once `SetAccessKey` has succeeded), and through
      `FetchKeyPackages` with its session for the rest, skipping no device
      of its own account ([G7](metadata.md#what-the-server-never-holds)).
      Fetch the accounts sorted bytewise by account id, the founder's own
      among them, once and never again: a repeat would tell the server who
      founded. If this device's own package did not come back, or
      `key_package_identity` does not read it as a valid KeyPackage of this
      device's own id and device key, fail the founding (`seat_founding`
      checks it again after `CreateHandle`).
   2. Take the other packages in the order of the device ids the server
      labeled them with (sorted bytewise), up to `FOUNDING_MAX_SEATS` (32)
      with this device's own. Leave out every package `founding_refusals`
      names, first come first seated: one the core refuses at an add (its
      credential and KeyPackage checks, its lifetime on the founder's clock,
      a leaf that does not list `peachy_group_meta`, and one person under one
      account key, judged against this device and the packages accepted
      before it), one whose device already holds a leaf, one of the founder's
      own devices that her device forgot as removed (`forget_own_device`, by
      its id or any key it was seen holding), a second package for a device
      id an earlier accepted package carries, and one the MLS founding commit
      would refuse (another cipher suite, leaf capabilities that don't list
      the group's suite or credential type, or keys another package or leaf
      already uses), left out before the other checks run again. If another
      person's packages came back and none is left, fail the founding; if
      none came back, go on, and add each other person one commit each once
      a package of theirs appears. A founding of only the founder's own
      devices fails only when some came back and none is left.
   3. Build **one commit** (`seat_founding`) that adds every device left
      but this one. Its one Welcome carries a secrets entry for each, plus
      one sealed to this device's own fetched KeyPackage, as long as the
      others, sorted by KeyPackageRef. The core seats the devices in an order
      drawn at random. If the core still refuses it, fail the founding.
   4. Submit it addressed to nobody, with that Welcome to every device it
      seats and to this one, listed in device-id order, and merge it once
      accepted.
   5. Then add the devices past the cap a batch per commit
      (`add_members`, fewer than the cap's seats each), and each device
      left out one commit each. A left-out package is refused there too, except one left out only
      because an earlier package carried, as its HPKE init key, this
      package's init key or leaf key: init keys are not in the tree, so that
      add can seat it.

A founding never falls back to one add per commit. Only a package whose
credential lapses between steps 5.2 and 5.3 can fail the founding after
`CreateHandle`.

The founder's own Welcome entry does not open (the core erases the
package's private half once it seals the entry); her device sweeps for its
page and acknowledges it like any Welcome it cannot open
([Two seats under one group id](#two-seats-under-one-group-id)). A reader
finds its own entry by its KeyPackageRef (RFC 9420 §12.4.3.1).

`CreateHandle` is sessionless and metered per IP. `handle` and `verifier`
MUST be 32 bytes (`invalid_argument` otherwise). It opens the head at epoch 0.
An identical retry succeeds. Any other create of an existing handle is
`already_exists` ("that handle is taken").

**A direct chat.** A conversation with `dm` set is a direct chat: a 1:1, a
note to self (only the founder's own devices), or an unnamed chat of several
people. Its initial state is:

```json
{"v":1,"n":"","adm":["<every member's actor id, the founder's included>"],"dm":true}
```

plus `dis` when the founder's default disappearing timer is on. Every member
of a direct chat is an admin from the first commit.

**One direct chat per set of people.** A direct chat's identity is its
member set: the actor ids in `adm`, the actors that hold a leaf, and the
viewer's own, deduplicated and sorted. Leaving does not take anybody out of
`adm`. If two active direct chats have the same member set, each device MUST
show only the one whose handle sorts lower, compared bytewise, and SHOULD
file messages that arrive in the other under it. A client starting a direct
chat SHOULD first look for an active one with the same member set and reopen
it.

### Sending

`SendSealedRequest`:

| Field | Rule |
|---|---|
| `payload` | the wrapped envelope. 1 byte to 1 MiB; 1 byte to 4 MiB for a stored send that is not `urgent` and names exactly one device (a resync answer, which carries the whole ratchet tree); 1 to 4096 bytes when `ephemeral` |
| `recipients` | `SealedRecipient { user_id, device_id }`. Required; empty is `invalid_argument` |
| `access_keys` | `RecipientAccessKey { user_id, access_key }`, one per account named, for a sessionless send |
| `urgent` | set exactly when the content hint is 1 or 3 ([The urgent bit](#the-urgent-bit)). Drives push and the rate lane |
| `ephemeral` | relay to open streams only; never stored (a typing frame, a live-lane call frame) |
| `client_message_id` | the retry key. A client MUST send one on every stored send, a UUID ([Idempotency](#idempotency)); not sent with `ephemeral` |

**Who to address.** A sender MUST name exactly the devices of the leaves in
its current tree, **its own device included**, and its own account's other
seated devices with them, and no other device. A device of its account that
holds no leaf in this conversation gets nothing until it is seated
([Seating your own new devices](sealed-messages.md#seating-your-own-new-devices)).
A sender MUST list `recipients` sorted bytewise by device id (the canonical
lowercase UUID string), once each, and `access_keys` in the order their
accounts first appear in `recipients`, then in `welcomes`; the same holds for
`SubmitCommit`, which lists its `welcomes` sorted by device id too. A sender
MUST NOT list `recipients` in the tree's leaf order, which is join history.
Neither the server nor a receiver checks the order. If the only leaf is the
sender's own device, the client sends nothing.

One exception: a group ring's `*_elsewhere` reply is sent to the replier's
own devices alone
([The ring is a message](calls.md#the-ring-is-a-message)).

**Server checks**, in order:

1. Payload size, `recipients` present, and a `client_message_id` that is a
   UUID when present (`invalid_argument`). A request that sets
   the retired field 7 is refused (`invalid_argument`), and so is a
   version 1 envelope (`failed_precondition`, `peachy-refusal:
   envelope-retired`; [Retired builds](#retired-builds)).
2. At most 10,240 recipient devices and 5,120 distinct accounts
   (`invalid_argument`). Pairs whose ids are not UUIDs are ignored.
3. Authorization ([Access keys](#access-keys)).
4. Rate meters: per IP for sessionless calls (one token per started 1,024
   devices the send names), per caller for identified ones (one per started
   256 accounts), and per recipient account, in three lanes: urgent (messages, reactions,
   edits, deletes, call rings), not urgent (control frames such as
   receipts), and ephemeral (typing frames, live-lane call frames). Each
   sender (the caller, or a sessionless call's IP address or IPv6 /64) has
   an allowance of its own in each lane. Only a send past it is charged to
   each account it names, from a budget that only senders past their
   allowances share, so a sender within its allowance is never refused
   because of another's traffic. An exceeded meter is `resource_exhausted`
   for the whole send, and nothing is charged. A client MUST back off and retry later. It MUST NOT spread
   one send across smaller calls to dodge the meter.
5. For each pair, the device must be that account's own, unrevoked, approved
   device that has a mailbox (a device gets one when it first publishes
   KeyPackages). Pairs that fail are dropped with no error, and are absent
   from `placement` ([Placement](#placement)). Device ids that do
   not exist or are revoked come back in `stale_device_ids`. A device marked
   retired is placed for like any other, and `retired_device_ids` is empty
   ([Retired devices](#retired-devices)).

The server then stores the payload once, with one mailbox entry per accepted
device, and returns `SendSealedResponse { id, received_at, stale_device_ids,
stale_revocations, retired_device_ids, throttled_device_ids, placement }`.

- `id` is the envelope's UUID, the same in every recipient's mailbox. Members
  use it to name a sealed message to each other outside the ciphertext (for
  example a resend ask).
- `received_at` is whole seconds.
- When `urgent` is set, each recipient account that still holds the envelope
  after a short delay gets a push.
- Every account given an entry is poked with `STATE_DOMAIN_MAILBOX`.

**Stale devices.** A client receiving `stale_device_ids` SHOULD remove those
leaves from the group in a later commit, each one the core allows on the
account's revocation in `stale_revocations` (the signature `ListDevices`
shows as `Device.revocation`) or a lapsed credential (see
[Revocation reaches a seated leaf through the roster](identity.md#revocation-reaches-a-seated-leaf-through-the-roster)).

#### Placement

`placement.device_ids` lists the devices this call gave a mailbox entry, and
no others: never a device dropped in step 5, a stale device, or a
throttled bot device ([Throttling](bots.md#throttling)). The server always
sets `placement`; a typing frame's list is empty. A retry answered by its
retry key ([Idempotency](#idempotency)) answers what the first call placed,
cut to the devices the retry names, while the server still holds that (in
memory, up to 15 minutes), and an empty list after. Placed is not read: an
entry can still expire unread, or go with a device revoked a moment later.

A client that needs to know who a frame reached, such as the key
transparency writer marking the proofs a frame carried as delivered, uses
this list. An empty list marks nothing, so what the frame carried goes again
with a later one. With `placement` unset, the client takes the devices it
named, less those listed as stale, retired or throttled.

#### The urgent bit

`urgent` is the one thing a stored send tells the server about what it
carries, derived from the content hint alone (see
[Sealed messages](sealed-messages.md)):

| Content hint | What it carries | `urgent` |
|---|---|---|
| 1 RESENDABLE | a transcript message | set |
| 3 RESENDABLE_LANE | a reaction, an edit, a delete | set |
| 2 IMPLICIT | a receipt, a resend ask or answer, a history share, a group event | clear |
| 0 DEFAULT | a call record | clear |

An envelope of kind 6 (CALL) sets it for a ring, an answer and a hang-up and
clears it for every other call signal (`call_signal_is_urgent`). Kinds 2, 3
and 4 clear it. A client MUST NOT set it any other way. A device that opens
any urgent frame from somebody else owes the same delivered mark
([Receipts](sealed-messages.md#receipts)). A client never reads the bit
back ([MailboxKind](#mailboxkind)).

#### Idempotency

Every stored send carries a retry key in `client_message_id`. When an
envelope with that key is still stored anywhere, the server places nothing
and returns the earlier `id` and `received_at`, with the first call's
placement while it holds it ([Placement](#placement)). After every recipient has
acknowledged the envelope, or after 30 days, a retry with the same key is a
new send. A stored send without a key is placed with no dedupe, so a
receiver treats a message whose id it already holds from the same sender as
that message again, and handles it once.

The key MUST be one nobody but the sending device can compute, because
whoever can present it learns from the answer whether the envelope is still
waiting:

- For a transcript message, the device keeps a 32-byte **retry secret**,
  random per install and never sent anywhere, and computes
  `HMAC-SHA256(retry_secret, "peachy retry key v1" ‖ message id)` [RFC 2104],
  the message id as its UTF-8 string, and takes the first 16 bytes with the
  UUID version-4 and variant bits set. The message id is the frame's `i`, so
  every retry of the same message, from an outbox that survives a restart,
  presents the same key.
- Every other stored send uses a random UUID kept with the pending send.
- A client MUST NOT use a message id, or anything else a recipient sees, as
  the key.

Every stored send keeps its key from when it is queued until it is placed,
and presents it on every retry. A client MUST NOT derive the key of a lane
frame from the message it names or from its content. Every urgent send is
retried under the same policy, in order per conversation.

`retryKey` in `mls/fixtures/formats/content-hint.json`
([Formats](formats.md#content-hintjson)) pins the derivation. A device that
loses its retry secret makes a new one.

**One stale-epoch retry.** If a send fails because the device's epoch is
behind (a refusal that a drain would fix), the client drains, re-encrypts the
same content at the new epoch, and sends the **new** bytes once. It MUST NOT
resend old ciphertext.

### Own sends come back

A device that names itself receives its own envelopes, and MLS will not
decrypt a device's own application message. So:

- Before sending, the device MUST remember each envelope's nonce (the 12 bytes
  after the version byte) durably.
- When an envelope with a remembered nonce comes back through its mailbox, the
  device MUST acknowledge it **without processing it**, with the rest of its
  page, at the page's floor ([The ack's floor](#the-acks-floor)).
- An own envelope the device no longer remembers is harmless: the doors
  answer it as an echo, or skip it as below the local epoch.

### Typing

A typing frame ([Typing inside the group](sealed-messages.md#typing-inside-the-group))
is the inner bytes of an envelope of kind 4.

- It is sent with `SendSealed { ephemeral: true, urgent: false }`, no
  `client_message_id`, to the whole tree. The server relays it as
  `EphemeralEvent.payload` to every open `StreamEvents` stream of each
  recipient account, and stores and pushes nothing.
- A frame is 284 bytes and signed; an unsigned frame is dropped. Wrapped, it
  is 512 bytes, like any other short envelope.

- A frame from an epoch the receiver has left does not open, and is ignored
  without a log.

## The ordering rule

The server orders commits and nothing else:

> A commit names the epoch it was built in, and is accepted only if that is
> still the head's epoch. Accepting it moves the head to the next epoch.

Each handle has one head: `(epoch, verifier)`. `SubmitCommit` locks the head,
compares, advances it and places every envelope the commit produces in one
atomic step. So:

- **Commits arrive in epoch order.** Within one device's mailbox, entries
  come back in the order they were placed. A commit into epoch N+1 is placed
  in the same step that moves the head to N+1, and any envelope a member seals
  at N+1 is placed after it in every mailbox that holds both.
- **Application messages are not ordered by the server.** A message sealed at
  epoch N may arrive after the commit to N+1. The receiver keeps the secrets
  of the 4 epochs before its current one (`RETAINED_PAST_EPOCHS` in
  `mls/core/src/group.rs`) to open it
  ([Retained past epochs](mls-core.md#retained-past-epochs)).

### SubmitCommit

`SubmitCommitRequest`:

| Field | Rule |
|---|---|
| `handle` | 32 bytes |
| `epoch` | the epoch the commit was built in |
| `commit` | the wrapped commit (envelope kind 2), 1 byte to the size [The group's size](#submitcommit) gives |
| `send_key` | the send key of `epoch`, 32 bytes |
| `next_verifier` | `SHA-256` of the send key the commit produces, 32 bytes |
| `recipients` | every device in the tree **before** the commit, the committer's own included; none for a founding's commits addressed to nobody ([Founding a conversation](#founding-a-conversation)) |
| `welcomes` | `MlsWelcome { recipient_device_id, recipient_user_id, welcome }`, at most 512, each 1 byte to the size [The group's size](#submitcommit) gives |
| `access_keys` | for every account in `recipients` and `welcomes`, for a sessionless commit |
| `meta_object_keys` | at most 4 `sealed-meta/<uuid>.bin` keys the new group state points at |
| `stamp` | empty, or 64 bytes: an admin device's stamp ([Commit stamps](#commit-stamps)) |
| `stamp_set` | empty (no change), or the handle's new stamp set ([Commit stamps](#commit-stamps)) |
| `scope` | `COMMIT_SCOPE_OWN` for an own-scope commit, unstamped ([Own-scope commits](#own-scope-commits)), else unspecified |
| `rewind` | true for an admin's stamped commit built below the head ([Rewinding a wedged head](#rewinding-a-wedged-head)) |

Server behavior:

1. Shapes: `invalid_argument` for a bad handle or `next_verifier` length, an
   empty or oversized commit or Welcome, too many Welcomes, a malformed
   Welcome recipient, or a bad `meta_object_keys` list. A version 1 commit is
   refused with `failed_precondition`, and any other commit that is not a
   version 2 or 3 envelope with `invalid_argument`, both with
   `peachy-refusal: envelope-retired` ([Retired builds](#retired-builds)).
   A `stamp` of another length than 0 or 64, or a malformed `stamp_set`, is
   `invalid_argument`; a commit the handle's stamp set does not allow,
   `permission_denied` ([Commit stamps](#commit-stamps)).
2. Authorization, exactly as for `SendSealed`, over `recipients` plus every
   Welcome recipient: at most 10,240 devices and 5,120 distinct accounts
   counted together (`invalid_argument`), then [Access keys](#access-keys).
3. Every Welcome's device MUST be its named account's live device; otherwise
   the whole commit is `invalid_argument`, naming those devices
   ([A refused add](#submitcommit)). Every Welcome MUST name a package
   that device published, which the server checks
   ([A Welcome names a package its device published](#a-welcome-names-a-package-its-device-published)).
   A signed-in commit's Welcome to a person with whom the caller has a
   block across Peachy, either way, is refused the same way, as a device
   that is not live.
4. Lock the head. No head: `not_found` ("no such conversation"). A head at
   another epoch: `failed_precondition`, but for a rewind, taken below the
   head ([Rewinding a wedged head](#rewinding-a-wedged-head)). `SHA-256(send_key)` not equal to the
   head's verifier, or a send key that is not 32 bytes: `permission_denied`
   ("not allowed").
   Then the handle's commit budget (`resource_exhausted`). Each Welcome's
   person's budget
   ([Welcomes are metered per person](#welcomes-are-metered-per-person)) is
   charged just before the lock, once the head as it stands has proved the
   send key (for a rewind, the verifier log's row at its epoch, under a head
   above it): a short one is `resource_exhausted`, naming the Welcomes of
   every person whose bucket is short, and nothing is placed or charged. A
   caller who cannot prove the key is charged nothing and is answered by the
   lock alone, never from a bucket. A commit refused after the
   charge gives every seat back. A commit whose Welcomes charge a seat and
   that reaches the lock uncharged, because it was sent before the commit ahead of it had
   moved the head, is `failed_precondition` and moves nothing: a client
   MUST NOT submit a commit with Welcomes before the answer to the one
   before it, and handles this refusal as any `failed_precondition`.
5. Move the head to `epoch + 1` with `next_verifier`. Mark the group-photo
   objects in `meta_object_keys` taken, so the sweep keeps them; one minted
   with a session is left as it was ([Abandon, delete](#abandon-delete)).

6. Place the commit (`MAILBOX_KIND_COMMIT`) for every accepted recipient
   device **except** the devices that receive a Welcome; a device marked
   retired is placed for like any other. Place each
   Welcome (`MAILBOX_KIND_WELCOME`) for its one device.
7. Poke every account given an entry with `STATE_DOMAIN_MAILBOX`. A commit
   made with a session also pokes the caller's account with
   `STATE_DOMAIN_MLS`.

**A refused add.** A commit refused for its Welcomes (step 3, or a person's
Welcome budget in step 4) carries the response header
`peachy-welcome-refused`: the refused Welcomes' device ids, lowercase,
sorted and comma-separated; the head did not move. A client committing
several things at once SHOULD rebuild the commit once without those adds
(`commit_proposals_without`) and submit it, so one refused add does not hold
back the leaves and key updates queued with it; the adds left out are tried
again later, one at a time. Other refusals name no add to leave out, a
bot's seat gate (`bots-gate`) among them.

**The group's size.** A receiver refuses a commit that leaves more than
10,240 member leaves or 5,120 accounts, or that brings in a leaf node over
12 KiB (`MAX_LEAF_NODE_BYTES`). A device stages no commit past 1,024 leaves
or 256 accounts unless every remaining member and every joiner lists
`peachy_large_trees` (0xF1B0) (`mls/core/src/policy.rs`). Past 1,024 members
a commit is padded to the largest path any member of that tree could send
([Size-hiding padding](sealed-messages.md#size-hiding-padding)). Every member
pads its commits to carry the largest leaf.

The size limits count every device the commit reaches (`recipients`, every
Welcome's device, and the committer): 4 MiB each, or past 1,024 devices 64
KiB plus 1.5 KiB a device for the commit and 5 KiB a device for each Welcome
when that is more. A Welcome gets 32 KiB and 1 KiB a device more at any width, for a
key transparency proofs block. The API reads no request over 80 MiB
(`resource_exhausted`), so adds of many devices into a very wide tree go in
several commits.

The response is `SubmitCommitResponse { seq, epoch, stale_device_ids,
stale_revocations, retired_device_ids, received_at }`, where `epoch` is the
new epoch and `seq` equals it, and `received_at` is when the server took the
commit, to the second: the one every recipient reads on the commit's mailbox
envelope. The head keeps only its hour. An answer without `received_at` is
read as no time. Commits are not metered per recipient; Welcomes are, per person
([Welcomes are metered per person](#welcomes-are-metered-per-person)).

**On success** the committer merges its staged commit
(`merge_pending_commit`). **On `failed_precondition`** it MUST NOT resend the
same bytes. It clears the staged commit, drains its mailbox, applies what it
missed, rebuilds the same intent against the new tree, and submits again.

**A submit whose answer was lost.** If the call fails without an answer, the
commit may have been taken. Before treating it as refused, the client MUST
read the head with `FetchConversationHead`. If the head's epoch is
`epoch + 1` and its verifier equals the `next_verifier` the commit carried,
the commit was taken: the client merges it.

### Commit stamps

A handle MAY hold a stamp set: the Ed25519 public keys of a governed group's
admins ([A commit the policy refuses](#a-commit-the-policy-refuses)). The
server then takes a commit only under a stamp by one of those keys, or marked
own-scope ([Own-scope commits](#own-scope-commits)). It reads no group state
and grants nothing; it only refuses. Devices judge every commit against the
sealed policy, and honor the server's set only if it equals the keys the
sealed state names in `stk` (`stamp_set_honored`).

An admin's stamp key for a group is their account's, not a device's: an
Ed25519 key whose seed is `HKDF-SHA256(store key, salt = empty, info =
"peachy stamp key v2" ‖ 0x00 ‖ group id)` ([The held account key](account-store.md#the-held-account-key)),
the same on every device of the account, one restored from the PIN
included.

#### The stamp keys are the leaves'

Every leaf a device makes carries its person's public stamp key for the
group in the leaf-node extension `peachy_stamp_key` (`0xF1B2`, the 32-byte
key), and lists that extension in its capabilities. A key package carries
none, so in a governed group a device seated from one renews its leaf at
once (`leaf_capabilities_stale`, by a proposal an admin's device commits).
Commit padding counts every leaf as carrying the key. A reader that does not
know `0xF1B2` carries it unread (RFC 9420 §7.3).

`stk` (entries `{a, k}`, at most 64) is computed, never written by hand: for
each admin, in `adm` order, the key their leaves carry (`keys_from_leaves`);
of one person's leaves that disagree, the key of the leaf whose credential
was issued last, then the lower key. The core writes it on every commit that
sets the state or changes an admin's leaves. Every device judges every
commit's new state (`judge_leaf_keys`): a `stk` other than the computed one,
or naming no key, is refused (`stamp_keys_invalid`, 33), and so is making an
admin of a person none of whose leaves carries a key
(`admin_needs_stamp_key`, 34).

```text
set        = k1 ‖ k2 ‖ … ‖ kn            1 ≤ n ≤ 64, 32 bytes each, strictly ascending
set_digest = SHA-256("peachy stamp set v1" ‖ set)
stamp      = Ed25519(key, "peachy commit stamp v1" ‖ handle ‖ BE64(epoch)
                          ‖ SHA-256(commit) ‖ new_set_digest)
```

`epoch` is `SubmitCommitRequest.epoch`, `commit` its bytes exactly as sent,
and `new_set_digest` the digest of `stamp_set`, or 32 zero bytes when it is
empty. Each key MUST be a valid Ed25519 point that is not of small order.

| The handle holds | `stamp_set` | The server |
|---|---|---|
| no set | empty | takes the commit; a stamp is ignored |
| no set | a set | enrolls it, only with the handle's founding commit (epoch 0): `stamp` MUST verify under a key of the new set |
| a set | empty | `stamp` MUST verify under a key of the set |
| a set | a set | `stamp` MUST verify under a key of the current set; the new set replaces it with the commit |

**Who enrolls.** Only a handle's founding commit enrolls a set, signed in,
from a session that the roster of the community `enroll_community_id` or the
organization `enroll_organization_id` (one of the two) names owner or admin;
never on a call link's handle. **A founding with no roster.** With
`enroll_founding` set instead, a handle's founding commit enrolls its set
with or without a session, and no roster, while the remote flag
`events.sealed` is on
(`failed_precondition` otherwise): the founder holds the whole
group at epoch 0, so nobody else need vouch for its admins, and the server
learns no account for them. Any group may be founded governed this way; an
encrypted event's founding is ([Governed by its hosts](events.md#governed-by-its-hosts)).
The stamp, the epoch-0 rule and the call-link refusal are as above. So the
roster rule does not decide who may found a governed group: any founder
may. What a community's or an organization's roster still decides is who
may enroll a group in its name. A group founded ungoverned comes under the
rule only by being founded again
([A commit the policy refuses](#a-commit-the-policy-refuses)).

**A community's group handle.** A community claims its group's handle
through an rpc outside the published subset, first or replacing another, and
only onto a fresh head: one the caller's own signed-in `CreateHandle`
opened, still at epoch 0 and holding no set (`failed_precondition`
otherwise), so the claim comes between `CreateHandle` and the founding
commit. A device opens
sessionless every head it will not claim.
A claimed head still at epoch 0 is replaced by the next owner's or admin's
claim: at once by the caller who opened it, by anybody after 10 minutes
without a commit. A founded head is never replaced, so a client that claims a
community's handle MUST NOT lose a founding commit the server may have taken: it stages the commit only once
the claim won, stored before it is sent
([A commit saved across a restart](mls-core.md#a-commit-saved-across-a-restart)),
and keeps the founding's group, epoch and next verifier until a head read
settles it. A client told another handle won waits to be admitted.

**An admin's new device.** Another admin's device seats it; with none online
it joins by itself ([A device back in by itself](#a-device-back-in-by-itself))
and stamps once its copy is confirmed. A person who signs in again with no
PIN holds no account key, so the group works on without an admin device
of theirs: messages flow and members renew their own devices, while adds,
removals and changes to the group wait for another admin's device.

**The group link.** Group links and join inboxes use rpcs outside the
published subset. On a handle with a set, the server takes a change to its
link or listing only with a `stamp` by a key of the set, in the commit
stamp's form with no set and, in the commit's place, over the link's fields
(a link with no join key hash signs an empty reader key hash; vectors in
`mls/fixtures/stamps.json`):

```text
statement = "peachy link stamp v1" ‖ u8 len ‖ join_key_hash ‖ u8 closed
            ‖ u8 len ‖ reader_key_hash ‖ SHA-256(preview)       each len 0 or 32
```

**Waiting for an admin's device.** In a governed group everything but an
own-scope commit takes effect only once an admin's device commits it, with
no bound on the wait. Until then a leaver's or revoked device's leaf keeps
the epoch secrets, so it could read what is sent meanwhile if it obtained the
ciphertext, and a key update gives no post-compromise security. A device
that commits MUST run `commit_proposals` and remove stale devices
each time it wakes, not only after a drain that brought a proposal.

A refused stamp, enrollment or link change is `permission_denied` marked
`peachy-refusal: unstamped`, and the head does not move; a client stops
retrying it. A set is never removed
([What the server learns](metadata.md#commit-stamps)).

Golden vectors: `mls/fixtures/stamps.json` (`mls/core/src/stamps.rs`).

#### Own-scope commits

In a governed group a member's device commits by itself, unstamped, a change
to its own account's leaves alone: its own leaf's renewal, the add of a
device certified by the account key its leaves carry, the removal of its
account's other leaves under that key, and a new device's external join
([A device back in by itself](#a-device-back-in-by-itself)). A bot's device
does the same for its own bot leaves only, and adds nobody. Such a commit
carries no one else's proposal and no change to the group's state;
`commit_stamp` answers `own` for it, and it goes with
`scope = COMMIT_SCOPE_OWN` and no `stamp` or `stamp_set`. An admin's device
stamps every commit; an unconfirmed copy's
([Confirming a copy](#confirming-a-copy)) stamps nothing and adds no device.
Anything else from a plain member is refused (`commit_needs_admin`, 32;
`is_own_scope` in `mls/core/src/policy.rs`, golden cases `own-scope/*` in
`mls/fixtures/rosters.json`).

On a handle with a set the server takes a commit marked own-scope unstamped,
records its epoch as own-scope in the verifier log, and meters them
(`resource_exhausted`; a client backs off and tries again). A member, from
several addresses, can use up a governed group's own-scope allowance and
delay every member's renewals until an admin removes it. An
own-scope commit
with a `stamp`, a `stamp_set`, an enrollment or `rewind`, or from a bot with
any Welcome, is `invalid_argument`. On any handle, one that carries a Welcome
goes signed in with every Welcome naming the caller's own account, or is
`invalid_argument`.

#### Rewinding a wedged head

A modified client can mark any commit own-scope. Every honest device refuses
one that is not (`commit_needs_admin`) and waits at its epoch
([A commit this device cannot apply](#a-commit-this-device-cannot-apply)).
An admin's device then removes the committer's leaves (`refused_committer`)
in a stamped commit built at its own epoch, submitted with `rewind = true`
and that epoch. The server takes a rewind only on a handle with a set, stamped by
a key of it (`permission_denied`, `peachy-refusal: unstamped`), built below
the head with every commit above that epoch own-scope, under the send key of
that epoch (`failed_precondition` or `permission_denied` otherwise). It drops
the verifier log above that epoch and moves the head to the next under the
rewind's `next_verifier`. A stamped commit is never rewound.

For a commit that does not open, which names no committer, an admin's
device rewinds with its own update, and the offender stays. A wedge lasts
until an admin's device runs; with none left, it lasts. A device that meets a refused or
unopened commit at the epoch it holds **waits** there, kept in its store
until its copy moves on. An admin whose devices all lost the group rewinds
from members' answers ([The asker](#the-asker)).

### The carried commit

A leave is the one proposal a commit names by reference
([Leaving](sealed-messages.md#leaving)), and a member that never received a
proposal cannot apply a commit that names it (RFC 9420 §12.4). So a commit
of leaves carries the proposal messages it names, exactly as the committer
took them in, in the same entry:

```text
raw     = MLSMessage(commit)                          starts 00 01
carried = ff 4c 43 01 ‖ n ‖ n × (uint32 len ‖ proposal) ‖ commit
```

`n` is one byte, 1 to 64, and each `len` is big-endian. The commit is
everything after the last proposal and is never empty
(`mls/core/src/carried_commit.rs`, `mls/fixtures/carried-commit.json`). The
frame sits inside the kind-2 envelope where a raw commit does. A reader tells
the two forms apart by the first byte. It takes each carried proposal through
the message door first (one it already holds, or one the door refuses,
changes nothing) and then the commit; anything carried that is not a proposal
is not opened. A frame with no proposal, more than 64, a length that runs
past its end, an empty proposal or no commit is refused. Every member that
commits a given leave carries the same proposal bytes.

### FetchConversationHead

Each `ConversationHead { handle, epoch, verifier, stamp_set_digest }` gives a
head's epoch, that epoch's verifier, and the digest of the handle's stamp set
([Commit stamps](#commit-stamps)), empty when it holds none. A member compares the verifier with `SHA-256` of its
own send key to learn whether its tree is the one the head was built on. A
list of handles read together is a list of one device's conversations, so the
call has two forms.

**The sweep**, `FetchConversationHead { every: true, after }`, reads every
head on the server, a page of at most 5000 in ascending handle order (about
80 bytes a head), naming none. `after` is empty for the first page and
otherwise the last handle of the page before, 32 bytes; `more` says whether
another page follows. The sweep requires a session and is metered per IP;
`handles` beside `every`, or an `after` of another length, is
`invalid_argument`. A client MUST use the sweep whenever it checks more than
the one handle it just committed to. It MUST read every page of a sweep it
starts, to the last, stopping after 1,000 pages (5,000,000 heads). It SHOULD
reuse one sweep for 30 seconds, but MUST judge a head below its local epoch
only on a sweep begun after it read that epoch
([A commit the server refuses](#a-commit-the-server-refuses)).

**Only the heads that moved.** A sweep's answer carries `as_of`, the server's
clock when it read the page, to the second. A sweep with `moved_since` set
returns only the heads that last moved in or after the hour which that time,
less a margin of two minutes, falls in; everything else about the sweep is
the same, and it still names no conversation, since the same pages go to
every caller with the same time. A head carries the hour its commit's
transaction began in, never the second
([The verifier log](metadata.md#the-verifier-log)), and shows only once that
transaction ends; the margin is what finds a commit that was in flight
across the top of an hour while the last sweep read. A client:

- hands back the `as_of` of the **first** page of its last sweep that ran to
  the end, the same value on every page of the new one, and keeps a new
  `as_of` only once that sweep has reached its last page;
- sweeps everything (no `moved_since`) the first time and whenever its kept
  time is more than a day old;
- treats an answer with no `as_of` as a sweep of everything;
- MUST NOT take a head that is absent from a delta as proof its copy is in
  step, unless it already judged that copy in step at its present epoch on
  an earlier reading. Absent means only "did not move since".

`moved_since` beside `handles` is `invalid_argument`.

**By handle**, `FetchConversationHead { handles }`, is sessionless and metered
per IP. At most 500 handles (`invalid_argument` otherwise). Handles that are
not 32 bytes are ignored; unknown handles are absent from the answer. A
client MUST use it only for the handle of a commit it just submitted itself
(a submit whose answer was lost, or one the server refused).

### FetchVerifierAt

`FetchVerifierAt { handle, epoch }` returns `{ verifier, kept_from }`: the
verifier the handle's head held at `epoch`, from the **verifier log**, or
empty when the log holds none, and the log's **floor**. Every handle is
logged: the server writes the row for epoch 0 at `CreateHandle`, and the row
for each epoch the head moves to in the transaction that moves it
(`SubmitCommit`, a group link's or a call link's commit, the founding of a
call link), so a Welcome placed by a commit always has its row. The log
keeps a handle's last 4096 epochs, trimmed by count, never by age
([The verifier log](metadata.md#the-verifier-log)).

`kept_from` is the first epoch of the unbroken run of rows that ends at the
head's own epoch, absent when the head's own epoch has no row. It is never
below the run's true start.

The call is sessionless and authorized by nothing: every verifier it answers
is one the head showed to anybody who asked by handle. It is metered per IP.
A negative epoch, one out of range, an unknown handle and an epoch with no
row all answer an empty verifier.

A device calls it for a Welcome **below** its group's head, after reading the
Welcome's group and epoch (`welcome_group`) and finding the head in the
page's sweep, with no session, and passes the answer to
`join_from_welcome_at_head_logged(welcome, head_epoch, head_verifier,
logged_verifier, kept_from)`. The core compares the verifier with `SHA-256`
of the Welcome's send key:

- **A mismatch** refuses the Welcome with `already a member`: the seat is in
  a group somebody founded under the id.
- **A match** places the seat as a Welcome at the head is placed, confirmed
  and able to replace a held copy that is not at the head
  ([Two seats under one group id](#two-seats-under-one-group-id)), except
  that it never replaces a live copy at or above its own epoch.
- **No verifier, at an epoch at or above `kept_from`** refuses it too. An
  empty answer, or one that is not 32 bytes, is none.
- **No verifier, below `kept_from` or with none named** is judged as without
  the log, and the client logs a warning. The seat is unconfirmed until its
  commits carry it up to a head, and names no devices of its people's that
  the new tree left out.

The read runs outside the group's lock. **A read that fails holds the
Welcome** in the mailbox for the next drain; an answer that could not be
read, `unimplemented` included, is never taken for "nothing logged".

## A commit this device cannot apply

A device drains its mailbox in order and hands each envelope to the engine
through the door for its kind (`process_message` or `process_commit`). When
the commit door refuses an entry, the client MUST decide among three
outcomes, using `commit_strands(group_id, message)` in `mls/core`
(`peachy_mls_group_commit_strands` in the C ABI), never the server's label on
the entry. It answers true exactly when this device holds the group, active, the
bytes are the commit at the device's local epoch that the commit door refused
last, and that commit **opened and verified** before it was refused: a member
of the group at this epoch built it, and this device's own checks (the group
policy, a credential) refused what the rest of the group merged.

A commit that did not open never strands, whatever its epoch: its framing is
in the clear, and anyone who holds the group id can write it. Such a commit,
framed at or above the local epoch, is skipped, and the client reads the
group's head ([A commit the server refuses](#a-commit-the-server-refuses))
at most once a minute per group.

| Case | Outcome |
|---|---|
| A transient failure: storage error, closed client, a panic, `commit_strands` itself failing | **hold**: do not acknowledge; stop the page; try again on the next drain |
| `commit_strands` true | **strand**: forget the group and ask back in ([Rejoin](#rejoin-with-a-sealed-seat-ask)) |
| `commit_strands` false and `refused_committer` names a leaf | **wait**: acknowledge and keep the copy at its epoch until an admin's device rewinds the head; on an admin's device, rewind ([Rewinding a wedged head](#rewinding-a-wedged-head)) |
| A commit framed at or above the local epoch that did not open | **skip**, and read the head: `behind` with the commit framed above the local epoch, `behind` that does not clear, or `forked` rejoins, but a settled copy of a governed group stuck behind is **held** ([Holding a copy](#holding-a-copy)). One framed at the local epoch is kept as the device waiting there |
| Anything else: a commit below the local epoch (a duplicate or replay), not a commit, unparseable, another group's | **skip**: acknowledge and go on |

In a governed group a member's commit that every honest device refuses
strands none of them. A device that forgets the group anyway takes a Welcome
back only from a person in `adm` of the state it kept, never from the
committer's fork.

Once the rejoin's Welcome lands, every commit that stranded the device is
below its epoch and is skipped. A group already waiting on a rejoin is
forgotten again if it came back, but no second ask is sent.

### A commit the policy refuses

Every receiver judges every commit against the group's sealed policy
([Group policy](sealed-messages.md#policy)), so a commit the policy refuses
is never merged on an honest device.

A group is **governed** when its state says `pol.meta: "adm"`, names admins
in `adm`, and names their stamp keys in `stk`
([The stamp keys are the leaves'](#the-stamp-keys-are-the-leaves)). A state
that only says `pol.meta: "adm"` is not governed: a member's commit is judged
by its policy alone, and a refused one strands as any other. In a governed
group:

- only an admin's device commits (`commit_needs_admin`, 32), but for a
  member's own-scope commit ([Own-scope commits](#own-scope-commits)). A
  member leaves, and brings in a device of its own, by a proposal an admin's
  device commits (`commit_proposals`, which skips a proposal it cannot take
  and commits the rest), and proposes no one else's add. `commits_here` tells
  a device which it does. Only a committing device answers a seat ask with a
  Welcome; any member's device answers with a resync
  ([A device back in by itself](#a-device-back-in-by-itself));
- each commit is stamped by the committing device (`commit_stamp`), and one
  that changes `stk` carries the new set;
- a Welcome back into the group is taken only from a person in `adm` of the
  state the device kept
  ([A Welcome into a group this device knew](#a-welcome-into-a-group-this-device-knew)).

**Bringing a group under the rule.** No group is brought under it in place:
the core refuses a state that names stamp keys where the one before named
none (`stamp_keys_invalid`), and the server takes a set only at a founding.
An admin founds the group again, by hand; nothing does it on its own. The
core says when (`governance_step`, from the head's set digest and epoch, its
own epoch, whether the community's roster names the person owner or admin,
and `commits_here`; [Governing a group](mls-core.md#governing-a-group)): it
answers `update`, only at the head's epoch, to a community admin for a group
that is not governed or whose handle holds a set its state does not name, and
to a person in `adm` of a governed group with no device holding their key;
else `governed` or `none`. The new group's state, written by the core
(`refounding_meta`), names the old group as `prev`; its people are seated in
batches of at most 128, one key-package fetch each (`refounding_batches`), and
each bot by the admin's own add (`refounding_bot_entry`). The old group's
listing inbox is closed and its link turned off.

A member follows a re-founding only when the core honors it
(`honor_refounding`): its state names the old group as `prev`, is governed,
and names as an admin the person whose Welcome seated the device, who was in
`adm` of the old state, by account, and the old state carries no `ee`: an
event is never re-founded ([Governed by its hosts](events.md#governed-by-its-hosts)). The old state is the one a settled copy
of the old group holds (`refounding_facts`). Any other group naming the old
one is ignored. The device that follows writes the move into the account
store, so every device of the account follows it too
([`chat`](account-store.md#chat)); a record that already names a successor
keeps it. A community's claim may name the group its new handle replaces, a
hint for a joiner only: no device follows or moves anything on it.

**An admin's new device** stamps once its copy is settled
([Confirming a copy](#confirming-a-copy)).

### A message that will not open

An application message the message door refuses falls in one of these
groups.

- **One this device already opened**, handed over again under a fresh
  envelope id: `Error::Duplicate` (`PEACHY_MLS_ERR_DUPLICATE`, 20), said only
  when the core's own record shows it opened exactly these bytes
  ([Receiving](mls-core.md#receiving)). The client acknowledges it and drops
  it in silence, with no placeholder, resend ask or head read.
- **From a device no longer in the group.** It opened and its signature
  verified, at an epoch the device still holds keys for, but the leaf that
  signed it is not in the current tree: `Error::NotFromAMember`
  (`PEACHY_MLS_ERR_NOT_FROM_A_MEMBER`, 17), even one sealed just before its
  sender's removal. The client drops it in silence. A message from a current
  member sealed at a past epoch still opens.
- **Transient**: held, as for a commit.
- **Sealed past this copy's epoch**: `Error::StaleCopy`
  (`PEACHY_MLS_ERR_STALE_COPY`, 23). The copy is behind or forked. The
  client reads the head as below, outside the minute's limit when the last
  read did not know of such a message, and a `behind` reading strands the
  copy at once ([A commit the server refuses](#a-commit-the-server-refuses)).
- **Anything else** (it does not decrypt at all): handled by its content hint
  ([sealed-messages.md](sealed-messages.md)), and the client reads the head at
  most once a minute per group. Bytes that do not decrypt cannot be
  attributed.

**An envelope that opens for no group.** A version 2 envelope that no held
group opens is acknowledged and dropped. A version 3 one may also be sealed
at an epoch this device's copy never reached, so the client MUST then check
every group it holds against its head, as after a lost mailbox
([Retention](#retention)), and SHOULD do so at most once every ten minutes.
The envelope itself is acknowledged. That check also judges a fork: a copy
on another branch at the head's own epoch opens none of its group's
envelopes, so this is the only reading it gets, and `forked` rejoins under
the backoff below ([A commit the server refuses](#a-commit-the-server-refuses)).

Before acknowledging a version 3 message envelope (mailbox kind MLS) that
opened for no group, the client hands it to its core to keep
(`Client::hold_envelope_sealed`, with the mailbox's id, kind and receive time,
and an empty seal). The same bytes are held once, whatever mailbox id they
come under. The core keeps at most 100 (`HELD_ENVELOPES_KEPT`; the oldest
goes first) and none older than 30 days (`HELD_ENVELOPE_MAX_AGE_MS`).

After every mailbox pass the client takes each one that opens now
(`Client::next_reopenable`, oldest first) through the path of a fresh
envelope, unacknowledged, and releases it (`Client::release_held`) once the
placeholder and the owed resend ask are stored, or it is not a message. A
reseat's gap block ([The padded Welcome frame](#the-padded-welcome-frame))
is what opens one: the message inside does not decrypt, so its content hint
and author's commitment make a placeholder and a resend ask
([sealed-messages.md](sealed-messages.md#content-hints)). Only messages are
taken back.

### A commit the server refuses

`SubmitCommit` refuses two different situations with the same codes: an
ordinary lost race (`failed_precondition`) or a recipient's bad access key
(`permission_denied`), and a **fork**, where this device merged a commit the
server never took. After a refusal with `failed_precondition` or
`permission_denied`, the client reads the head and compares it with its own
state:

| Head | Verdict |
|---|---|
| no head | retry |
| head epoch above the local epoch | **behind**: drain, apply, rebuild, resubmit |
| head epoch below the local epoch and below an epoch the group's own head stood at on this copy, naming the verifier this copy had there (or below every epoch it keeps, on a copy that has walked more than 64 epochs since its seat) | **rolled back**: keep the copy |
| head epoch below the local epoch, anything else | **forked** |
| same epoch, verifier equals `SHA-256` of the local send key | retry |
| same epoch, verifier differs | **forked** |
| same epoch, no verifier | retry |

Any other code is retry, with no head read.

The core applies this table and the rules below
([Group recovery](mls-core.md#group-recovery)): the client reads the head
between `recovery_begin` and `recovery_judge`, and does the step it answers.

After its own refused commit the client reads that one head by handle. A
client MAY run the same comparison when a group's messages keep failing to
open with no commit of its own in flight, taking the head from a sweep
([FetchConversationHead](#fetchconversationhead)).

A client also runs it when a conversation is opened whose head it last read
ten minutes ago or more, never for the copy it holds, or at a time its clock now
places in the future (`note_head_read` / `last_head_read` in `mls/core`,
kept with the copy, not during a fork backoff), under the once-a-minute limit
per group and at most one sweep per ten minutes.

- **Behind that does not clear is stranded.** If the client reads `behind` at
  the same local epoch twice with a complete mailbox drain begun between the
  two readings, or at least three times over at least five minutes (readings
  more than 30 minutes apart start over), or once after a message sealed past
  its epoch, it rejoins as for `forked`. A
  `behind` reading that strands nothing is read again after the next complete
  drain begun after it, outside the once-a-minute limit. A device whose core
  was handed the remote flag `sealed.strand_on_evidence` as on drops the
  three-readings rule: only the drain strands a copy, and a message sealed
  past its epoch ([Group recovery](mls-core.md#group-recovery)).
- **`forked`** rejoins: forget the group, ask back in.
- **Rolled back** keeps the copy (`head_rolled_back` in `mls/core`). Within
  the last 64 epochs the copy keeps verifiers for (`COPY_VERIFIERS_KEPT`), the
  head's epoch and verifier must be one this copy itself held; below them,
  only a copy that has walked more than 64 epochs since its seat reads rolled back, and a
  head below a kept seat reads `forked`. The head stood at an epoch of the
  copy when a head read named the copy's verifier there, the copy was seated
  at such a head, or the device merged its own commit there
  (`head_vouched`). The device keeps the group and spends no backoff; its
  commits are refused until the head comes back up to it, and its messages
  still go out at its own epoch.
- **Fork rejoins are rate-limited per group**: after the first, the next may
  go ahead only after 10 minutes, doubling each time, capped at 6 hours.

The ask grants nothing: a member seats only a person who still holds a leaf
in its own tree.

### Rejoin with a sealed seat ask

A device that has fallen off a group's ratchet cannot remove its own leaf or
encrypt. Everything it can do is local, plus one envelope.

1. `forget_group(group_id)` locally. It keeps what the Welcome that brings
   the device back is drawn against, chiefly the roster the device last saw
   in the group ([A Welcome into a group this device knew](#a-welcome-into-a-group-this-device-knew)),
   and the group's epoch mark.
   While the group holds a saved commit, `forget_group` (and a replacing or
   contested Welcome) refuses with `SETTLE_FIRST` (19) and changes nothing
   ([A commit saved across a restart](mls-core.md#a-commit-saved-across-a-restart)).
2. Make sure its KeyPackage pool is published
   ([The KeyPackage lifecycle](#the-keypackage-lifecycle)).
3. Send a **seat ask**: an envelope of kind 3, wrapped with the group's keys
   (which it can still derive from the group id), sent with `SendSealed`
   (`urgent: false`) to the leaves it last saw. The device MUST remember the
   leaves before forgetting the group.

The inner bytes are JSON:

```
{"d":"<asking device id>","a":"<asking actor id>","p":"<proof, standard padded base64>"}
```

An ask into a governed group, and only there, may also carry `"r"`, a
restored device's proof in the same encoding
([Restored from the PIN](#restored-from-the-pin)); `"c": 1`, from a device
that holds the group unconfirmed ([Confirming a copy](#confirming-a-copy));
and `"t"`, the actor ids the ask was sent to when that is not the whole tree.
A reader ignores a key it does not know.

The proof is 89 bytes (`mls/core/src/join_request.rs`,
`sign_join_request`):

```
proof     = 0x01 ‖ i64be(issued_at) ‖ nonce(16) ‖ Ed25519 signature(64)
statement = "peachy-join-request-v1" ‖ 0x00
          ‖ u32be(len) ‖ group_id ‖ u32be(len) ‖ actor_id ‖ u32be(len) ‖ device_id
          ‖ i64be(issued_at) ‖ nonce
```

`issued_at` is Unix seconds. The signature is by the asking device's MLS
signing key over `statement`. `mls/fixtures/join-request.json` pins it.

**A member serving the ask** (any member's device that drains it):

1. Ignore it if it has no proof, names this very device, or is for a group this
   device does not hold.
2. Read the asker's owner from this device's own tree: the actor of the leaf
   holding device `d`, or, when no leaf holds it, the hinted `a`. Ignore it if
   that actor is not a current member.
3. Decide against the tree:
   - **add** when device `d` holds no leaf;
   - **replace** when it holds a leaf and the asker has not landed since
     this device drained the ask;
   - **drop** otherwise.

   The asker has landed when a commit this device took in since the ask
   added the asking device. A client that does not track that reads any
   move of its local epoch as a landing (`seatAskStep`, fact `landed`),
   which drops the ask of a second device whenever another's re-seat moved
   the epoch first; the asker's next ask covers it (below).

   Where no rule says who commits (a group that is not governed), a
   member's device SHOULD wait its rank before a Welcome (`resyncAnswerRank`
   over the tree: two ranks at once, each later one 20 seconds after the one
   before, a device past the eighth after all of them) and judge the ask
   again when its turn comes.

   In a governed group (`seatAskStep`), where a committing device would add
   or replace, any other answers by resync at its rank
   ([A device back in by itself](#a-device-back-in-by-itself)). A plain ask
   from a device `d` that holds a leaf after the local epoch moved, and a
   `c` ask from one that holds a leaf, draw a confirm frame from a settled
   copy and nothing from an unconfirmed one. A `c` ask from a device that
   holds no leaf draws a resync answer only from a device waiting at its
   epoch. A bot's device answers nothing.

   **The rank** (`resyncAnswerRank`): the devices of the people `t` names,
   or of the whole tree, are ordered, people by
   `SHA-256("peachy resync rank v2" ‖ 0x00 ‖ group ‖ 0x00 ‖ asker device ‖ 0x00 ‖ the ask's proof ‖ 0x00 ‖ actor)`
   (ids in lowercase, the proof as received), each person's devices by the
   same hash over the device id, round-robin: every person's first device,
   then every second. Two ranks answer at once, each later one 20 seconds
   after the one before, and none past the eighth.
4. Fetch exactly that device's KeyPackage, `only_device_ids: [d]`:
   `FetchKeyPackagesAnonymous` with the access key this device holds for the
   asker, or, without it or for this device's own person,
   `FetchKeyPackages` with `user_ids: [asker]`.
5. Verify the proof against the KeyPackage's credential key
   (`verify_join_request`). The credential must name the same actor and
   device. The ask must be at most 86,400 seconds old and at most 60 seconds
   in the future. Last, the asker must be a member: their person holds a leaf
   in this device's own tree, or is this device's own person, or is among the
   people the caller names as still being added (`pending_actors`). An ask
   of this device's own person from a device the account forgot, by its id
   or by any key it was seen holding, is not a member's. Verdicts:
   0 accepted, 1 malformed, 2 credential rejected, 3 identity mismatch, 4 bad
   signature, 5 stale, 6 from the future, 7 not a member. Anything but 0
   seats nobody.
   - `pending_actors` MUST hold only people this device is itself inviting
     and has not seated yet. It MUST NOT be filled from the ask, and so never
     with the owner from step 2.
   - A person whose last leaf this device saw leave the group (removed by a
     commit it applied, or left out of the Welcome that brought it back) is
     verdict 7 even when `pending_actors` names them, until they hold a leaf
     again.
6. Judge the tree again after the fetch, on the store as it stands then,
   with no request in between but `ListDevices` for this device's own
   person. Then commit: `add_member_for_ask(group_id, key_package,
   pending_actors)` for an add, which judges the ask again under the same
   write lock; `replace_member(group_id, leaf_index, key_package)` for a
   replace (Remove and Add in one commit), which needs the device's leaf
   still at that index. The Welcome goes to device `d`. The core refuses,
   and a receiver refuses, a commit that gives a leaf to another device or
   account, seats a second leaf for one device id, or re-seats a device id
   under another device key.

Messages the device missed while off the ratchet stay undecryptable to it.
A reseat's Welcome carries a gap block, the envelope secrets of the epochs
the seat was held through
([The padded Welcome frame](#the-padded-welcome-frame)), so each envelope the
device kept ([A message that will not open](#a-message-that-will-not-open))
opens and becomes a placeholder and a resend ask to its author. The reseating
member walks its kept epochs from the newest down and stops at the first it
holds no secret for, whose adds it does not know, or whose commit added the
device being reseated. A plain add carries no gap block.

**The asker asks again.** An ask can land in every mailbox and seat nobody:
its members were away, dropped it, or lost their commit's race. A device
still out of a group that is not governed SHOULD send a new ask (a new
proof) 2 minutes after the last, doubling to an hour, each wait spread by a
quarter either way, until a Welcome lands. A governed group's asks follow
[The asker](#the-asker).

**A rejoin forgets MLS state, not history.** `forget_group` drops the
group's secrets and tree; the conversation and its placeholders stay. Once
the Welcome lands, each placeholder can be asked for again, within 14 days
of the message's arrival ([Rejoining](sealed-messages.md#rejoining)); "sent
before this device joined" means before its first join.

**Asking without forgetting.** A device also sends a seat ask, but keeps the
group, when a commit removed it while the tree it last saw still holds
another of its account's devices, or its leaf credential lapsed past its
grace period ([Refreshing a seated leaf](identity.md#refreshing-a-seated-leaf)).
If the last tree it saw holds none of its account's devices, the removal was
real and it MUST NOT ask. An ask waits in mailboxes for up to 30 days.

### Seat asks are taken in once

The proof is good for a day, and the server carries it, so each device keeps
a record of the asks it has taken in, keyed by `SHA-256(group_id)`, the
proof's nonce and its signature, until the proof is too old to verify
(`first_sight_of_join_request`, `peachy_mls_first_sight_of_join_request`). An
ask is checked on arrival, and one seen before is acknowledged and dropped. A
stale, future-dated or malformed proof is not recorded; the verdict refuses
it anyway. The record is per device and pruned by the device's clock.

### A device back in by itself

In a governed group a person's new device, or a bot's device that lost its
state, joins with no admin's device online by an external commit (RFC 9420
§12.4.3.2) built from a **resync answer** to its seat ask. Any member's
device but a bot's answers when the asker is certified by the account key a
leaf of its person (or bot) carries (`resync_answer(group_id, key_package)`,
after `verify_join_request`). An answer is one `SendSealed` payload of at
most 4 MiB, so in a tree wider than about 1,300 leaves no answer fits; there
a device is back only once a committing device adds it.

**Words.** A copy that came by a founding or a Welcome is **settled**, except
a Welcome's copy on a device asking by resync (it holds a resync record) when
the group is governed by the Welcome's state or by this device's own records
(a `rejoin` record names it, it holds a copy there, or the state it kept is
governed) and the signer is not a trusted device of its own person: that
copy, like one that came by a resync, is **unconfirmed**. **People** are the
other people this account's records name for the group: the `rejoin` field of
its `chat` record ([`chat`](account-store.md#chat)), or the roster the device
kept when it forgot the group; never this device's person or bots, and never
widened by a tree handed over in an answer. **Need** is one when People is
exactly one person, else two.

#### The answer

The answer is an envelope of kind 7, keyed by the group id as a seat ask is,
sent with `SendSealed` to the asking device alone. Beside the key package's
reference it carries, HPKE-sealed to the key package's init key (info
`"peachy resync v1"` and the group id, aad the reference):

```text
plaintext = opaque group_info<V> ‖ opaque send_key<V> ‖ uint8 claims ‖ opaque signature<V>
claims    = bit 0: settled (the answering copy is settled)
            bit 1: waits   (the answering device waits at this epoch)
signature = Ed25519(answering leaf's signature key, "peachy resync claims v1"
                    ‖ group_id ‖ u64be(epoch) ‖ claims ‖ the key package's reference)
```

`group_info` is signed by the answering device and carries the ratchet tree
and the external public key; `send_key` is the epoch's; **waits** is as in
[Rewinding a wedged head](#rewinding-a-wedged-head). An unconfirmed device's
answer, settled bit clear, can seat a device but confirms nobody. No mailbox
door opens kind 7: the asker hands it to `resync_offer`.

#### The asker

A device asks while it should be in a group it does not hold, holds
unconfirmed, or holds settled but cannot follow
([Holding a copy](#holding-a-copy)); the core keeps the resync record across
restarts. `resync_offer(group_id, answer, now)` verifies the answer's tree as
a Welcome's joiner does. The signer, the leaf whose key verifies the
GroupInfo and the claims, counts only as a verified leaf of a person in
People. Then, against the head the client reads:

| This device | Answer | What happens |
|---|---|---|
| holds an unconfirmed copy | settled, at the joined or the current context | the signer confirms the copy |
| holds no copy | at the head (`SHA-256(send_key)` is the head's verifier) | it joins at once, own-scope, unstamped; settled answers at the head that agree confirm it |
| holds no copy | below the head, not waiting | dropped; the ask is due again on the retry ladder |
| any | below the head, settled and waiting | kept; when Need people's kept answers agree (same context, tree and send key) and this account is an admin whose stamp key the answer's state names, it joins by a stamped rewind, replacing an unconfirmed copy if one is held, settled from the start |
| holds a settled copy it cannot follow | at the head, settled | kept; when Need people's kept answers agree, an own-scope join replaces the copy, settled from the start |

It answers `confirmed`, `kept` (the client then reads the head and calls
`resync_join`) or `ignored`. Kept answers are at most six per group, one per
person, and lapse after 30 days. Nothing joins because a timer ran out.

A join is an external commit (ExternalInit, and the removal of a leaf of its
own device key, if one is left), merged at once and submitted in a version 2
envelope of kind 2 with the answer's epoch and send key, own-scope and
unstamped but for the rewind. A refused submit forgets that copy
(`resync_refused`), keeps the epoch mark where it stood, and the ask is due
again on the retry ladder: 30 seconds after the previous ask, doubling with
each failure since the last landing to an hour (1, 2, 4, 8, 16, 32 minutes),
each step stretched by up to a quarter by a jitter drawn from the group, the
device and the step (`resync_jitter`), then every 20 hours. Never at once:
whatever the record says (a Welcome that leaves the copy unconfirmed makes a
`c` ask due now, and a landing starts the ladder over), no two asks for one
group go within 30 seconds of each other (`RESYNC_ASK_MIN_MS`). An ask a
client could not send (no device list, nobody to address, the send refused)
is never noted to the core, which keeps it due, so the client holds that
group back on the same ladder of its own until one goes.

#### Confirming a copy

A copy is settled once Need people of People have confirmed it from settled
copies. The record then goes, and the device behaves as any member's. A
confirmation is either a settled resync answer whose group context is the one
the device joined at or holds now, or a **confirm frame**,
`{"peachy":"resync-confirm","v":1}`
([Lane frames](sealed-messages.md#lane-frames)), which a settled device sends
when it takes a seat ask from a device that holds a leaf in its tree
(`resync_confirm`), at an epoch descending from the join. The message door
records the sender when it is a person in People.

While unconfirmed, a device reads and sends messages, renews its leaf and
removes its account's lost leaves, all own-scope. It stamps nothing, acts as
no admin (`commits_here` is false), adds no other device of its account,
sends no confirm frame, and confirms nobody. It asks with `c` 20 hours after
the last ask, then every 20 hours for 30 days, then weekly, to up to 16 of
People who have not confirmed, admins first, the rest in an order that
changes with each ask, whether or not they hold a leaf in its tree.

A Welcome settles the copy only on a device that isn't asking, or one
welcomed by its own person's trusted device. Any other Welcome into a group
governed by the Welcome's state or by this device's own records, to a device
holding a resync record, seats it unconfirmed: the record and its kept
answers stay, its signer counts as one confirmation when People names them,
and a `c` ask is due at once, 30 seconds after the last ask at the earliest. An unconfirmed copy's state is never the state
the rejoin rule judges a later Welcome against.

An unconfirmed copy speaks only for itself: no account-store record is
written or dropped from it, no re-founding honored, no pin set or read, and
no order, guest order or key link taken, until `settled(groupId)` answers
true (the group is held, active or not, and no resync record holds it
unconfirmed; a store that cannot answer reads as not settled).
`resync_status(group_id)` reads `none`, `asking`, `holding` or
`unconfirmed`.

A bot's device joins on the first answer at the head and is always settled:
it has no authority, answers no asks and confirms nobody. So a lying server,
with anyone who knows the group id, can seat a resyncing bot on a branch it
chooses.

#### Holding a copy

In a governed group a settled copy stuck behind is **held** (`hold`, 13, in
[A commit this device cannot apply](#a-commit-this-device-cannot-apply))
rather than forgotten: the device keeps it, answers others from it, and asks.
It moves on when the missing commit or an admin's rewind arrives, or when
Need people's settled answers at the head agree. A forked or lost copy is
still forgotten, and comes back unconfirmed.

A device that holds none of the group (its person's other devices all gone)
learns the group and whom to ask from its account's `chat` records, and
addresses its seat ask to every device `ListPeopleDevices` lists for those
people.

#### What every member checks

Every member judges a resync commit (`judge_resync` in
`mls/core/src/policy.rs`; golden cases `resync/*` in
`mls/fixtures/rosters.json`): a governed group; a joiner whose person, not
banned, holds a leaf there of the joiner's kind (a person's or a bot's) under
the joiner's account key, or a person restored from the PIN whose proof holds
(below); removing only that person's leaves under that key; from a device no
kept leaf holds. Every other external join is refused (`external_join`, 1).
A device that kept the state of a refused commit takes no resync: its way
back is a Welcome from an admin.

An answer comes from a member's own copy, which a modified client can forge;
a device seated on it is unconfirmed, and its commit stays own-scope and is
rewound. Need people of People who lie can still confirm a device on a
branch of their making, and so can the server, which vouches for every
device ([Security considerations](identity.md#security-considerations)),
with anyone who knows the group id.

#### Restored from the PIN

A device restored from the PIN in the two-key form holds the account's store
key under a new identity root
([The held account key](account-store.md#the-held-account-key)), so no leaf
of its person carries its account key, but every one carries its stamp key
([Commit stamps](#commit-stamps)). It proves itself with that key:

```text
restore_proof = Ed25519(stamp key, "peachy restore v1" ‖ 0x00
                         ‖ u32be(len) ‖ group_id ‖ leaf signature key(32))
```

`restore_proof(group_id)` makes it, 64 bytes, sent as `"r"` in the seat ask.
A member's device answers with `resync_answer_restored(group_id,
key_package, proof)` when the proof verifies, over the key package's leaf
key, under a stamp key a leaf of the asker's person carries. The resync
commit carries the proof as its authenticated data; every member checks it
the same way, and that the new leaf carries that key (golden cases
`resync/restored-*`). The person keeps their seat and role. `replaced` names
the leaves of its person under the old account key. Since a device refuses a
Welcome into a tree that holds one person under two account keys, the
restored device removes them: an admin's device by a stamped removal once its
copy is confirmed, anyone else's by proposing each removal.

Whoever holds the store key can make the proof, so it is only as strong as
the PIN and the registration lock that guard the vault
([Who may certify](identity.md#who-may-certify)).

## The mailbox

Every sealed byte a device is owed is an entry in that device's mailbox: one
stored payload, one entry per recipient device. There is no other copy and no
conversation history on the server.

### MailboxKind

| Value | Name | Payload | Placed by |
|---|---|---|---|
| 0 | `MAILBOX_KIND_UNSPECIFIED` | never used | |
| 1 | `MAILBOX_KIND_MLS` | a wrapped envelope (any kind but 2) | `SendSealed` |
| 2 | `MAILBOX_KIND_WELCOME` | an MLS Welcome, not wrapped | `SubmitCommit` |
| 3 | reserved | | |
| 4 | `MAILBOX_KIND_SELF_NOTE` | `id(16) ‖ note_seal_signed(...)` | `SendSelfNote` |
| 5 | `MAILBOX_KIND_COMMIT` | a wrapped commit (kind 2) | `SubmitCommit` |

The mailbox kind is what the server knows; the envelope kind inside is what
the receiver learns on opening. A seat ask and a message both arrive as
`MAILBOX_KIND_MLS`.

The receiver holds the two kinds to the table: a kind-2 envelope is a commit
only inside `MAILBOX_KIND_COMMIT`, and `MAILBOX_KIND_COMMIT` carries only kind
2. Any other pairing is acknowledged and dropped, since a commit that went
through `SendSealed` skipped the head.

A client routes by both kinds through the core's mailbox door
(`process_mailbox_entry`; `peachy_mls_group_process_mailbox_entry` in C,
`processMailboxEntry` in wasm and Swift), which refuses any other pairing
unread, or asks `envelope_door` and hands a message entry to
`process_message_as` with the entry's id, which keeps the words with the key
they spent ([Receiving](mls-core.md#receiving)); a client that leaves
envelopes for the next drain (below) does the latter. Never by the envelope
kind alone.

`MailboxEnvelope { id, kind, payload, received_at }`: `id` is a UUID and
`received_at` has whole-second precision. What an envelope that will not open
was is read from its content hint, inside the envelope (see
[Sealed messages](sealed-messages.md)).

### FetchMailbox and AckMailbox

`FetchMailbox { device_id, limit }` needs a session, and `device_id` must be
the device that registered under that session. An unknown or other
account's device is `not_found`. Another device of the same account is
`permission_denied`, and so is a revoked device. A device still waiting
for approval reaches its own mailbox. `limit` 0 means 200; the
maximum is 500. A page also stops before the entry that would take it past
8 MiB, and says `more`; its first entry comes whatever its size. The
response is `{ envelopes, more, lost, server_time }`:

- `envelopes`: the oldest entries, in placement order.
- `more`: more entries remain after this page.
- `lost`: something addressed to this device expired uncollected since the
  last fetch. The server reports it once and clears it.
- `server_time`: the server's clock, to compute an envelope's age as
  `server_time - received_at`.

An identified send carries `report_token`, 32 opaque bytes, only to a
recipient it reached first or seated in a group, and who has not written back
since; the field is empty on every other envelope. A client MAY keep the
latest one per sender to hand back when it reports that sender; the server
keeps only a hash bound to the envelope, sender and recipient.

Reading removes nothing. `AckMailbox { device_id, ids }` removes entries,
under the same device rule as `FetchMailbox`: at most 1000 ids per call
(`invalid_argument`); ids that are not UUIDs, or not in this device's mailbox,
are ignored, so an ack is idempotent. The call returns after the delete is
durable. A payload is deleted when its last entry is.

**The drain loop.** A client MUST:

1. Fetch a page.
2. Process each envelope in order: open it, apply it, and make the result
   durable.
3. Acknowledge what it processed, only after step 2 is durable for every id
   named, and no sooner than the page's floor ([The ack's floor](#the-acks-floor)).
   A client MAY make a long page durable and acknowledge it in chunks, in
   page order, each after its own step 2 (the web client closes a chunk at
   25 envelopes or 1 second), so a reload loses at most a chunk; every chunk's
   acknowledgment still waits for the page's floor.
4. If an envelope was **held**, stop: do not acknowledge it or anything after
   it, and try again on the next drain.
5. Otherwise, while `more`, go to 1. A page followed by another fetch MUST be
   acknowledged before that fetch, which would otherwise return it again.

**An envelope left for the next drain.** A message that opened but whose
words the client's archive would not take, or whose handling failed after
the open, is **left**: not acknowledged, its words kept with the key it spent
([Receiving](mls-core.md#receiving)), and the drain goes on past it; a page
of nothing but left envelopes ends the drain, which still counts as
complete. Once one has failed 5 times over at least an hour, the client
draws it as a message that did not open, arms the resend ask, and
acknowledges it (anything else, or a message already stored, is just
acknowledged). The count is kept per envelope, dropped at the ack, at
sign-out, or after 31 days, and only a failure of that envelope counts: if a
probe write to the same store also fails, the envelope is held as in step 4.

A message with nothing in it (no words, no attachments, no place and no story
mention, for example a frame of nothing but extras, `0xFF 0x05 {"i": …}`, or
one whose only extras are unknown or malformed) is what the archive refuses.
A client MUST treat such a frame as unreadable before it asks its store,
drawing it as a message that did not open.

A client SHOULD keep the ids it has processed (for at least 35 days) so that a
redelivery after a crash between steps 2 and 3 is harmless.

**Per kind:**

- `MLS` and `COMMIT`: open the envelope ([Opening](#the-wrapped-envelope)). An
  envelope no held group opens, or one for a group the device has not
  joined, is acknowledged and dropped. Otherwise hand the inner bytes to the
  engine by envelope kind. Own envelopes are acknowledged unprocessed
  ([Own sends come back](#own-sends-come-back)).
- `WELCOME`: join ([Welcome semantics](#welcome-semantics)).
- `SELF_NOTE`: open with the account key, by the note's first byte; see
  [Self-notes](#self-notes).

#### The ack's floor

`AckMailbox` is made with the session, and a device's own copies are
acknowledged unprocessed, so an immediate ack would name the sender of a
sessionless send. When a page's `FetchMailbox` answer arrives, before it
looks at the page, the client MUST draw the page's floor, uniformly between 1 and 3 seconds,
and MUST NOT acknowledge the page sooner than that after the answer. It
acknowledges it at the floor, or once step 2 is durable if that takes
longer. The rule holds for every page, whatever it holds. The last page's
acknowledgment MAY go after the drain has otherwise finished; a drain that
starts before it lands meets those envelopes again, already processed, and
acknowledges them at its own page's floor.

### Self-notes

`SendSelfNote { payload, device_id }` places one entry in the mailbox of every
approved mailbox device of the caller's own account (the caller's device
included), or only in `device_id` when set. It needs a session. The payload
is 1 byte to 1 MiB (`invalid_argument` otherwise). It is rate-limited per
account (`resource_exhausted`). A named device must be the caller's own and
unrevoked; if it cannot receive notes yet, the call is `failed_precondition`.
The response is `{ id }`.

The payload is `id ‖ note`, where `id` is 16 random bytes and `note` is
sealed under the account key and signed by the sending device
([Self-notes](sealed-messages.md#self-notes)).
A device without the account key cannot read or write notes. The note kinds
inside are listed in [Sealed messages](sealed-messages.md).

## Retention

| What | Kept until |
|---|---|
| A mailbox entry | acknowledged by its device, its device is revoked or deleted, or 30 days after `received_at` |
| A stored payload | its last entry is gone |
| An ephemeral payload (a typing frame, a live-lane call frame) | never stored |
| A `sealed/` object (message attachment) | 30 days after upload |
| A `sealed-meta/` object (group photo) | deleted with its delete token; or 7 days after upload if no accepted commit named it |
| An unconsumed, live KeyPackage | consumed, or its credential lapses |
| A consumed KeyPackage, with when it was handed out (to the second) | at most about ten minutes after it was handed out; its device keeps the day of its latest one for 30 days |
| A device's last-resort KeyPackage | 30 days after the device publishes another |
| A head | the server keeps it; it holds a handle, an epoch, a verifier and the time of its last commit, to the second |
| A spent token's hash ([Tokens](#upload)) | its key expires (at most two weeks), then the next sweep (at most hourly, on a key fetch) |

An envelope that expires uncollected sets that device's `lost` flag.

### The client contract on `behind_retention`

`behind_retention` names the state of a device that was away longer than the
30-day mailbox retention, or otherwise lost envelopes. The wire signal is
`FetchMailboxResponse.lost`. The commits it missed are gone, so it must
rejoin.

On `lost`, the client MUST:

0. **Get a second opinion.** Finish the drain (until `more` is false), then
   sweep every head ([FetchConversationHead](#fetchconversationhead)) and
   compare each active group's local epoch with its head's
   (`is_behind(group_id, head_epoch)` in `mls/core`). The flag alone MUST NOT
   make a device forget a group: forgetting cannot be undone.
1. **Forget** each group that is behind (`forget_group`).
2. **Ask back in** with a sealed seat ask to the leaves it last saw
   ([Rejoin with a sealed seat ask](#rejoin-with-a-sealed-seat-ask)).
3. **Wait** for a member's device to re-seat it with `replace_member`, and join
   on the Welcome.

Groups where the device is not behind are kept, but for one the head shows
`forked` ([A commit the server refuses](#a-commit-the-server-refuses)), which
rejoins as there.

## Welcome semantics

A Welcome is sealed to one device's init key. The server cannot tell which
group it is for, so the committer says which device gets it.

- A Welcome is submitted **with the commit that produced it**, in the same
  `SubmitCommit`, with `recipient_user_id` beside `recipient_device_id`. A
  commit that adds a device MUST carry that device's Welcome. The same
  Welcome bytes MAY be addressed to each device the commit adds.
- A welcomed device does not receive the commit that added it. Everything
  after the Welcome in its mailbox is at or after the epoch the Welcome joins.
- On a `WELCOME` entry the device reads which group the Welcome is for
  (`welcome_group`), finds that group's head in the sweep the page earned
  whether or not the Welcome opens, and calls `join_from_welcome_at_head`,
  which returns the group id
  ([Two seats under one group id](#two-seats-under-one-group-id)). The local
  conversation is built entirely from the group: the members are the leaves,
  and the name, photo, admins and other state come from `peachy_group_meta`.
- `welcome_sender` names the adder, the actor (not the device) whose device
  signed the Welcome: the committer, also when it commits a member's
  proposed add. A client decides from it, and from what the account holds
  itself (its account store; for a community's group, the `adm` of the
  community's own group), never the server's roster, whether the new
  conversation is a request. A Welcome signed by a device
  the account forgot is refused (error 18).
- A Welcome for a group the device holds and is still active in is refused by
  the engine (`ALREADY_A_MEMBER`, 12) and acknowledged, unless it is at the
  head and the held copy is not, when it replaces the copy
  ([Two seats under one group id](#two-seats-under-one-group-id)). A Welcome
  for a group the device holds but is no longer active in replaces the local
  group. Either way, and for a group the device forgot, the Welcome is drawn
  against the people the device knew there, except for a copy its whole
  person was removed from, which makes it a first join
  ([A Welcome into a group this device knew](#a-welcome-into-a-group-this-device-knew)).
- A Welcome at or below the group's **epoch mark** is refused
  (`ALREADY_A_MEMBER`, 12), acknowledged and dropped, before anything is
  judged or kept, whatever head is given. The mark is the highest epoch the
  head vouched for on this device: the epoch of a seat taken against the
  head (a seat below the head, only its own epoch), and every epoch a copy
  reaches while **confirmed** (once a head named it or its own commit
  merged). An open raises it for a copy with no head record, a resync lowers
  it only to undo its own raise, and it survives a removal, a leave and a forget. A Welcome sealed to a last-resort key
  package is taken once: the device records the seat it opened (group, epoch
  and transcript) until it drops that package, and refuses it again however
  re-encoded (`mls/core/tests/stale_welcome.rs`,
  `mls/core/tests/epoch_mark_squat.rs`).
- A Welcome that cannot be processed because of a transient local failure is
  held, like a commit.

### A Welcome names a package its device published

An RFC 9420 Welcome names each joiner in the clear, by the KeyPackageRef of
the package its secrets are sealed to, so a joiner can find its own entry.
That ref is the one the joiner's device published beside the package
(`PublishKeyPackages` `key_package_ref`). The server reads the refs of each
framed Welcome a `SubmitCommit` carries, and checks that at least one
is a package of the Welcome's recipient device that the directory handed
out: consumed, or that device's last-resort package, or a ref that device
reserved ([A reserved package](#a-reserved-package)). A `SubmitCommit`
carrying a Welcome that names no such package is refused, `invalid_argument`
with `peachy-welcome-refused` ([A refused add](#submitcommit)).

A taken package is deleted minutes after its take; in its place the server
keeps SHA-256 of the device id and the ref, with the hour, for one to two
hours, so a Welcome submitted late still binds.

It does not bind a Welcome to its commit, nor a package to whoever fetched
it, and records no ref a Welcome names.

### A reserved package

An ask to join an encrypted event ([Encrypted events](events.md)) carries a
KeyPackage its device made for that one ask and never published, so that a
Welcome built from it can only be an answer to that ask. The binding above
knows only packages the directory handed out, so before it sends the ask the
device reserves the package:

- It sends the directory the package's ref alone,
  `PublishKeyPackagesRequest.reserved_refs` (1 to 128 bytes each, at most 4
  a call; a call may carry nothing else), under its own session, as for any
  publish. The directory never hands a reserved ref out and holds no package
  for it.
- The binding takes a Welcome to that device that names a ref it reserved,
  once: the commit that places it spends the ref in the same transaction,
  and a commit refused leaves it. The spend takes the ref's row, so of two
  commits to two different groups that both passed the binding, the second
  finds the row spent and is refused. So an ask the server hands a second host's
  device seats nobody, Approve Guests on or off: its Welcome names a spent
  ref and is refused.
  The device would refuse a second one anyway: the package's private half
  was spent by the first.
- A device keeps at most 16 reserved refs; a 17th drops its oldest. Each is
  deleted 7 days after the hour it was reserved, which covers an ask's 24
  hours, its renewals every 12 (each with a fresh package, reserved again)
  and a host who approves late.
- A device that cannot reserve (the call fails) does not send the ask, and
  says so as any failed ask does.

What the server learns: that a device reserved a ref, in which hour, and
later that a Welcome for it named that ref. With the ask that follows the
reservation, that ties the device to an inbox by time, as its ask and its
status polls already do ([Metadata](metadata.md#encrypted-events)). It
learns nothing about the package, the event or the hosts.

### Welcomes are metered per person

Each `SubmitCommit` charges every person it welcomes one seat, however many
of their devices it names, all or none, from buckets a server restart does
not refill. The server charges them
just before the commit's transaction, in statements of their own, once the
head as it stands has proved the send key, and gives them back if the commit
is then refused. While a bucket reads below full, at most about two hours,
its row can tie the person to the conversation
([The verifier log](metadata.md#the-verifier-log)).

| Who commits | Bucket | Size |
|---|---|---|
| the person's own account (identified) | none | |
| sessionless, every access key proved | `keyed` | 1,000, then 0.4 a second |
| identified: a friend, or a member of a community the person is in | `related` | 100, then 120 an hour |
| identified: anybody else | `stranger` | 100, then 120 an hour |

An honest seat by somebody else names a package fetched for it, and the
directory answers at most 80 fetches naming one person at once, then 120 an
hour, across both doors. A refusal is `resource_exhausted`; a client backs
off and retries, as for any meter on this door.

### The padded Welcome frame

The server parses every Welcome (below), so a Welcome is padded inside its
encryption, in the GroupInfo, and the frame then rounds it up for the
network:

```text
raw    = MLSMessage(Welcome)               starts 00 01 (the MLS version)
framed = ff 50 57 01 ‖ uint32 len ‖ welcome ‖ zero fill
```

**The GroupInfo's pad.** The GroupInfo carries `peachy_welcome_pad`
(`0xF1B4`, private use), a body of zeros of at least 64 bytes, sized so the
GroupInfo is one length with its tree taken at a bound read from the tree's
shape alone (its width, its member count and its leaves' sizes, every parent
counted filled and every leaf as a commit re-signs it) and its GroupContext's
extensions rounded up to 256 bytes, every length prefix counted. A pad due
at 16,388 or 16,389 bytes, lengths no single extension takes (the body's
length prefix steps from two bytes to four), is split: `peachy_welcome_pad`
68 bytes shorter, and `peachy_welcome_pad_split` (`0xF1B8`, private use)
with 64 zeros beside it. The writer builds the commit without the pad to
measure it, then with it. The extension
is in the GroupInfo only, never the GroupContext, and no leaf lists it; a
joiner ignores it (`groupInfoPad` in `mls/fixtures/welcome-frame.json` pins
the sizing). Welcomes from builds older than 0.3.0 are not padded: their
length shows which part of the tree the adding device sits in and the group
state's exact size.

`len` is big-endian and names the Welcome's own bytes. The fill is zeros, and
the frame's whole length is the Welcome plus the 8-byte header, rounded up
to 256 bytes
(`mls/core/src/welcome_frame.rs`, the pad in
`mls/core/src/commit_padding.rs`; `mls/fixtures/welcome-frame.json`;
`mls/core/tests/welcome_inner_length.rs`). Adds,
reseats (`replace_member`) and a device seating its own person's new device
all pad this way.

A reader refuses a raw Welcome (one that does not start `ff`), and a frame
whose length runs past its end, that holds no Welcome, or whose fill is not
all zeros.

The server checks the KeyPackageRefs inside
([A Welcome names a package its device published](#a-welcome-names-a-package-its-device-published)),
so it reads `len` and the encrypted GroupInfo's length: the tree's shape and
the group state's size to the 256-byte block.

**The gap block.** A reseat (`replace_member`) sends a version 2 frame,
which carries the envelope secrets of the epochs the returning device missed
([Rejoin with a sealed seat ask](#rejoin-with-a-sealed-seat-ask)):

```text
framed    = ff 50 57 02 ‖ uint32 len ‖ welcome ‖ gap block ‖ zero fill
gap block = nonce(12) ‖ AES-256-GCM(key, count ‖ (uint64 epoch ‖ secret(32)) × count ‖ zeros) ‖ tag(16)
key       = MLS-Exporter("peachy welcome gap v1", group_id, 32) of the epoch the Welcome opens
```

The associated data is the label `peachy welcome gap v1`. The plaintext is
always room for 32 entries (`WELCOME_GAP_EPOCHS`), so the block is always
1,309 bytes (`WELCOME_GAP_BLOCK_BYTES`); the frame's padding target counts it.
Only the reseated device and the members of the new epoch can open it. A
reader refuses a version 2 frame that ends before a whole block or whose fill
after it is not all zeros; a block that does not open, opens to more than 32
entries or to fill that is not zeros, is ignored and the Welcome is taken
without it. The joiner keeps the secrets of epochs before the one the
Welcome seats it at beside its copy (`envelope_gap`) until the copy is
replaced or forgotten.

**The proofs block.** Versions 3 and 4 are versions 1 and 2 with a proofs
block after the Welcome (and the gap block), before the fill: the key
transparency proofs of the tree's leaves, sealed to the new epoch:

```text
version 3    = ff 50 57 03 ‖ uint32 len ‖ welcome ‖ proofs block ‖ zero fill
version 4    = ff 50 57 04 ‖ uint32 len ‖ welcome ‖ gap block ‖ proofs block ‖ zero fill
proofs block = uint32 n ‖ nonce(12) ‖ AES-256-GCM(key, uint32 m ‖ proof set ‖ zeros) ‖ tag(16)
key          = MLS-Exporter("peachy welcome kt v1", group_id, 32) of the epoch the Welcome opens
```

The associated data is the label `peachy welcome kt v1`. Both lengths are
big-endian: `n` counts the nonce, the ciphertext and the tag, and `m` the
proof set's bytes, the proof set a transcript frame's `kt` key carries
([Keys of a frame](sealed-messages.md#keys-of-a-frame)). The plaintext is
zero-filled to whole 4,096-byte blocks (`WELCOME_PROOFS_BLOCK`): 4 blocks plus
one for every 4 occupied leaves of the tree the Welcome opens, joiners
included, at most 256 blocks (1 MiB, `WELCOME_PROOFS_MAX`), so the length
follows the member count alone. The set holds at most 128 accounts
(`WELCOME_PROOFS_MAX_ACCOUNTS`), cut by whole accounts to fit.

A reader refuses as malformed a frame whose proofs block runs past its end,
is longer than 1 MiB, does not open, is not whole blocks, has fill that is
not zeros, or holds a set that does not decode. A set under a configuration
version or format the reader does not carry reads as no set. A set is
evidence only: the joiner checks, leaf by leaf, the proofs of at most 128
accounts that match a leaf of its tree
([Key transparency doors](mls-core.md#key-transparency-doors)), and never
decides by them whether the Welcome is taken.

**Which version is sent.** An add sends version 3 and a reseat version 4 when
key transparency is not off on the writing device and every joiner lists
`peachy_kt_proofs` (`0xF1B6`,
[Extensions and capabilities](mls-core.md#extensions-and-capabilities)) in
its leaf, or the one-way floor `kt.proofs_in_band.floor` is held; otherwise
version 1 or 2. A device that reads Welcome frames MUST read all four
versions before its leaves list `0xF1B6` (`mls/fixtures/welcome-frame.json`;
`mls/core/src/welcome_frame.rs`).

### Two seats under one group id

Anyone who knows a group's id can found a group of their own under it, at
any epoch they sign, and seat a device in it with a Welcome. Nothing in the
Welcome says which is the real group.

The head does. `SubmitCommit` moves a handle's head and places the Welcomes
of the commit that moved it in one step, so the Welcome of a real add is
never above the head, and is at the head's epoch under the head's verifier
until the group moves again. So a device takes every Welcome against the
head. It reads the Welcome's group and epoch without taking it
(`welcome_group`), finds that group's head in a sweep of every head
([FetchConversationHead](#fetchconversationhead)) begun after the mailbox
page was fetched, and calls
`join_from_welcome_at_head(welcome, head_epoch, head_verifier)`.

**The sweep follows the page, not the Welcome.** A device begins the sweep
once it has fetched a mailbox page holding any `WELCOME` entry it has not
seen, before reading any Welcome on it, even one `welcome_group` cannot read,
and acknowledges the page only after the sweep. A sweep that fails holds the
page at its first unseen Welcome.

| Welcome | Held copy | Result |
|---|---|---|
| above the head's epoch, or at it under another verifier | any | refused (`already a member`): it seats the device in no group the server holds |
| at the head | none, or inactive | taken, and confirmed |
| at the head | active, not at the head, and below the Welcome's epoch | the Welcome replaces the held copy, drawn against its roster, and is confirmed |
| at the head | active, not at the head, at or above the Welcome's epoch, and a head matched it once | keep the held copy; the Welcome is dropped (`already a member`): a live copy never moves back |
| at the head | active, not at the head, and no head ever matched it | the Welcome replaces the held copy, drawn against its roster, and is confirmed |
| at the head | active and at the head | keep the held copy; the Welcome is dropped (`already a member`) |
| below the head, and its send key is not the verifier logged at its epoch | any | refused (`already a member`): it seats the device in a group somebody founded under the id |
| below the head, and its send key is the verifier logged at its epoch | any | as at the head: taken and confirmed, replacing a held copy that is not at the head |
| below the head, nothing logged at its epoch | none, or inactive | taken unconfirmed; confirmed when a head names the epoch its commits carry it to |
| below the head, nothing logged at its epoch | active | keep the held copy; the Welcome is dropped (`already a member`) |
| at or below the epoch mark | any | refused (`already a member`), whatever the head says |


The client hands every head it reads to `confirm_head`. A copy at the head
is confirmed, as is one whose own commit merged and a group the device
founded. A confirmed copy at the head's epoch under another verifier
**lapses**: the mark is first raised to its epoch, and its later epochs raise
nothing until a head matches it again. A confirmed or lapsed copy is not
judged by a head below it. A group with no head is joined with
`join_from_welcome`, unconfirmed; a device that cannot read the heads holds
the Welcome and tries again.

**A copy no head has matched yet is held to its own history.** The device
keeps the verifier of each of the copy's last 64 epochs and, for a seat taken
below the head, the head it was taken against. A head at one of those
epochs, or the seat's own head once the copy's commits reach that epoch,
confirms the copy when the verifiers match. When they differ, the copy is
**contested**: the server holds another group under the id. A later matching
head, or a merge of the device's own commit, still confirms it. A contested
copy vouches for nothing, so the real group's Welcome at the head can still
replace it, and the client tells the person once; it does the same after the
delivery service refuses 16 of the device's own commits in a row in a copy no
head has matched. A head above the copy, or at an epoch the copy has no
verifier for, changes nothing.

**A Welcome below the head is held to the verifier log.** The device reads
the verifier the head held at the Welcome's own epoch
([FetchVerifierAt](#fetchverifierat)) and hands it to the join: an impostor's
Welcome, founded under the id at an epoch the real group also passed
through, carries another send key there and is refused
(`mls/core/tests/impostor_welcome_guard.rs`).

A Welcome that replaces anything is drawn against the roster of the copy it
replaces, or the one kept when the device forgot the group
([A Welcome into a group this device knew](#a-welcome-into-a-group-this-device-knew)),
never as a first join (`mls/core/tests/head_lapse.rs`).

`join_from_welcome` keeps a Welcome into a group the device is active in as
the **contested Welcome** (`contested_welcome_group_id`), for
`join_contested_welcome(head_epoch, head_verifier)`, under the same rules as
`join_from_welcome_at_head`; only the latest is kept, until the next
Welcome.

### A Welcome into a group this device knew

A group id is not a secret, and a Welcome proves who signed the group it
creates, not that the group is the one this device was in. So a Welcome that
would restore or replace a group the device knew is **drawn against the
people the device last saw there**. Nobody is refused for who they are,
except a device the account removed.

- **What is kept.** `forget_group` keeps the roster of the copy it forgets:
  each person's actor id with their account identity key, the device's own
  person included, and the group's state (admins and policy) when a head
  matched the copy once. A copy still held, active or ended by a removal
  while another device of its person is seated, is drawn against by its own
  roster, every leaf counted. A held group with no leaf of its person left is
  a real removal and keeps nothing. The kept roster loses each person the
  device sees leave afterwards and never gains anyone; who left is kept, so a
  seat ask from them is not answered. All of it survives a restart, and goes
  once a copy in the id is confirmed. A Welcome into an id the device still
  has a claim on, or kept a roster for, is always drawn. Any other Welcome is
  a first join, with no report: into an id the device never held, left on
  purpose (`forget_remembered_roster`), or was removed from with its
  person.
- **What is refused.** A Welcome signed by a device the account forgot (by
  its id or by any key it was seen holding) is refused with `welcome from
  outside the group` (error 18), into this group or any new one. A Welcome
  into a group the device knew whose signer's credential does not identify is
  refused the same way. A Welcome whose tree holds one person under two
  account keys, or this device's person under another key, is refused with
  `group policy refused` (error 3)
  ([One account key per person](identity.md#one-account-key-per-person)).
  A Welcome back into a governed group from anyone not in `adm` of the
  state the device kept is refused with `group policy refused` (error 3),
  reason `rejoin_needs_admin`
  ([A commit the policy refuses](#a-commit-the-policy-refuses)).
  Nothing changes; the client acknowledges and drops it. A device waiting to
  rejoin keeps waiting after the first, and asks again after the second (at
  most once per group per ten minutes).
- **What is told.** Every other such Welcome is taken, and leaves a **rejoin
  report**: who re-seated the device and from which of their devices,
  whether that device is an untrusted one of its own person
  (`readded_by_untrusted`), whether the admins changed against the state it
  kept, who the new tree adds to the roster and who it leaves out, and every
  device of a kept person the new tree leaves out (`dropped_devices`; this
  device's own and its person's forgotten devices excepted). People are
  matched by actor and account key; the report names actors. Reports are
  kept in order, with a random nonzero id each; past 32 waiting, a new one is
  folded into the newest, keeping every flag and person. The client peeks the
  oldest (`peek_rejoin_report(group, now_ms)`), shows it to the person, and
  only then drops it (`drop_rejoin_report`); the first peek fixes
  `drawn_at_ms`, so a repeat after a crash shows the same. Peek and drop run
  under the store's write lock
  ([A store two processes share](mls-core.md#a-store-two-processes-share));
  `take_rejoin_report` does both. A dropped device of the own person sets the
  own-seat pass going
  ([Seating your own new devices](sealed-messages.md#seating-your-own-new-devices));
  another person's device asks back in itself.
- **One's own devices.** A Welcome signed as the device's own person counts
  as one of its own only when the signing device is not this device's own id,
  is not one the account forgot, was not seen seated from outside the
  own-device check ([What the adder checks](identity.md#what-the-adder-checks)),
  and is on this device's approval chain; any other is reported as untrusted.
- **Leaving on purpose.** A person who leaves calls
  `forget_remembered_roster` after `forget_group`. A later Welcome into the
  id is then a new invitation, and any report not yet dropped goes with the
  roster.

## The KeyPackage lifecycle

Publish, consume, replenish, with one standing fallback.

### Publish

`PublishKeyPackages { device_id, key_packages, reserved_refs }` needs a session.
`device_id` must be the caller's own unrevoked MLS device, registered under
the calling session (`permission_denied` from any other session of the
account), and approved for the account (`failed_precondition` while it is
pending). Each
`MlsKeyPackage { ciphersuite, key_package, key_package_ref, last_resort }`:

| Field | Rule |
|---|---|
| `ciphersuite` | MUST be `0x004F` (79) |
| `key_package` | the serialized KeyPackage, at most 32 KiB |
| `key_package_ref` | the RFC 9420 KeyPackageRef, at most 128 bytes, computed by the client (`generate_key_package_with_ref` in the core, `peachy_mls_key_package_with_ref` in the C ABI) |
| `last_resort` | at most one per call |

0 to 100 packages per call; a call with none carries reserved refs
([A reserved package](#a-reserved-package)) or a transparency proof.
Anything else is `invalid_argument`. Publishing
is idempotent on `key_package_ref`. A new last-resort package retires the
previous one. The response is `{ published, available, has_last_resort,
replaced }`, counting only live packages. A device's mailbox exists from its
first publish. A successful publish pokes the account with
`STATE_DOMAIN_SESSIONS`.

**Replacing the pool.** With `replace_pool` set, every unconsumed ordinary
package of the device that the call does not carry is deleted in the same
write; taken packages are untouched, and the last-resort package follows the
rule above. The call MUST carry at least one ordinary package
(`invalid_argument` otherwise). `replaced` is true when the server honored
it; a server that does not know the field answers false, and the client
publishes with it again on a later pass.

A KeyPackage advertises the capabilities of the core that minted it, for
its whole life. An Add of a package that lacks a capability the group
requires is refused by the adder's core (RFC 9420 §7.3, §11.1) and by
every member's, so a device whose pool was minted under a different set
than it now advertises can't be added to such a group until those packages
are gone. So a device whose advertised set
(`peachy_mls_client_advertised_capabilities`) differs from the set its pool
was minted under MUST publish a full ordinary pool with `replace_pool` and a
new last-resort package (`last_resort_rotation_due` answers true for a
last-resort package that lists a different set). It keeps the set it
published under, and asks again on every launch.

Builds that predate `replace_pool` never ask, so the server does it for
the one capability groups require: a call without `replace_pool` that
carries an ordinary package advertising `0xF1AB` (`peachy_bot_aware`)
deletes the device's unconsumed ordinary packages that don't, read off
each package's leaf capabilities; a package whose bytes don't read is
kept.

**Liveness.** A package is live while its credential's `exp` is more than 5
days away; a package whose credential carries no readable `exp` is live for 25
days from publish. A stale package is never served or counted. A device MUST
publish packages minted with a fresh credential (see
[The credential](identity.md#the-credential)).

### Consume

`FetchKeyPackages { user_ids, skip_device_ids, only_device_ids }` needs a
session. 1 to 128 user ids, each a known account. At most 16 ids in each
device filter. It names no group. For each approved, unrevoked device of each
person (minus `skip_device_ids`, or only `only_device_ids`), the server:

- hands out and **consumes** that device's oldest live ordinary package;
- otherwise hands out its live last-resort package with
  `used_last_resort: true`, without consuming it;
- otherwise lists the device in `devices_without_packages`.

Each `FetchedKeyPackage` carries `user_id`, `device_id`, `ciphersuite`,
`key_package`, `key_package_ref` and `used_last_resort`. Two concurrent
callers never receive the same ordinary package.

A person with whom the caller has a block across Peachy, either way, is
answered as an account with no device: no package and nothing in
`devices_without_packages`
([Blocked accounts](sealed-messages.md#blocked-accounts)). A block kept only
on the blocker's devices is never the server's to see.

Fetching is metered per (caller, person) and per caller, and is
`resource_exhausted` beyond it. A caller fetching its own account's packages
skips the per-person meter. Across both doors, at most 80 fetches naming
one person are answered at once, then 120 an hour
([Welcomes are metered per person](#welcomes-are-metered-per-person)).

`FetchKeyPackagesAnonymous { user_id, access_key, only_device_ids }` is the
same handout for **one** person, with no session. The key is checked in
constant time. A wrong key, a missing key, an account that never set a key
and an unknown account all answer the same `permission_denied`. A deleted
account passes with any key and gets an empty handout
([The check](#access-keys)). It is metered per target and per IP. A client
SHOULD use it whenever it holds the person's access key. Only
`permission_denied` sends a client to `FetchKeyPackages` for that person
(its key is stale). On `resource_exhausted` from
`FetchKeyPackagesAnonymous` a client MUST back off and retry later, and MUST
NOT fall back to `FetchKeyPackages`.

`ListPeopleDevices { user_ids }` needs a session: 1 to 128 user ids, and for
each, in the order named, `{ user_id, device_ids }`, the devices
`FetchKeyPackages` would hand a package each, with no package spent; a bot,
an unknown account and a person blocked across Peachy either way answer
none. It addresses a seat ask to people a device holds no tree of ([A device back in by itself](#a-device-back-in-by-itself)).
Each person listed counts toward the caller's daily people cap shared with
`FetchKeyPackages` (once within a minute), plus one token per person per
caller, and per (caller, person) three at once and then one a minute; the
caller's own account costs nothing. A refusal is `resource_exhausted` with a
`retry-after` (the daily one waits until midnight UTC). A client treats any
error as "not known", never as "no devices".

A device seating its own account's other devices passes its own id in
`skip_device_ids`, except at a founding, which needs its own package too
and skips nothing ([Founding a conversation](#founding-a-conversation)).

The adder MUST verify each package before adding it (see
[What the adder checks](identity.md#what-the-adder-checks)).

### Replenish

`KeyPackagePoolStatus` returns `{ devices, low_water }` for the caller's
unrevoked devices, each `{ device_id, platform, available, has_last_resort,
low }`. A device MUST check its own entry on launch and on every
`STATE_DOMAIN_MLS` poke, and SHOULD also on every stream connect and return
to the foreground. When `low` or `!has_last_resort`, it MUST publish up to
`2 × low_water` live ordinary packages, plus a last-resort package if it has
none or `last_resort_rotation_due` answers true.

A device that skips this is addable for a while and then is not: every
ordinary package is taken or stops being live within 25 days, its
last-resort package with it, and the server then lists the device in
`devices_without_packages`. An adder can't seat a device with no package,
so every chat founded or joined from then on goes on without it.

The server pokes the device's account with `STATE_DOMAIN_MLS` when a handout
leaves the device below `low_water`, and, within about an hour, when its
packages stop being live (see Liveness above) and leave it below `low_water`
or with no live last-resort package. Aging out happens on a clock, with
nobody fetching, so a client that only replenishes on pokes is told too.

**Last resort.** Every device keeps one last-resort package (it carries the
`last_resort` extension, so it can open more than one Welcome) and replaces it
every 2 days (`LAST_RESORT_ROTATION_INTERVAL_SECONDS`, `last_resort_rotation_due`
in `mls/core`). Every joiner served from it shares one init key until it is
replaced. It exists so that a device that has been offline can still be added.

## Realtime: StreamEvents

`StreamEvents` is a server stream and needs a session. The fields in scope
of `StreamEventsResponse` are:

| Field | Meaning |
|---|---|
| `state_versions` | the first event only: the server's current version of each store domain it versions |
| `state_changed` | `{ domains, versions }`: a successful call dirtied these domains for this account |
| `ephemeral` | `{ payload }`: a typing or live-lane call envelope relayed as sent |
| `reconnect` | `{ after_ms }`: the server is closing the stream on purpose; wait, then reconnect |
| `mailbox` | a page of this device's mailbox, on a stream that asked for it ([The mailbox on the stream](#the-mailbox-on-the-stream)) |
| `beat` | the beat this session asked for with `BeatStream`, never sent otherwise |

Other fields belong to out-of-scope features; a client ignores them.

A poke carries no data. The client answers it by fetching:

| Domain | Value | Sent when | Client answer |
|---|---|---|---|
| `STATE_DOMAIN_MAILBOX` | 18 | an envelope was placed for one of this account's devices | `FetchMailbox` (drain) |
| `STATE_DOMAIN_MLS` | 14 | this account's KeyPackage pool fell low (a handout, or packages aging out), or one of its devices committed with a session | `KeyPackagePoolStatus` and replenish; drain |
| `STATE_DOMAIN_ACCOUNT_STORE` | 17 | a `WriteStore` landed | `ReadStore` the manifest |
| `STATE_DOMAIN_SESSIONS` | 5 | the account's devices or sessions changed, including a publish | `ListDevices` / `ListSessions` |
| `STATE_DOMAIN_PEOPLE` | 20 | somebody the server knows this account holds changed their public row | `GetUsers` for the people held |

Pokes are fire-and-forget. `STATE_DOMAIN_MAILBOX` and `STATE_DOMAIN_MLS`
have no version. A client MUST drain its mailbox on every stream connect and
every return to the foreground, not only on a poke. `STATE_DOMAIN_PEOPLE`
does not cover co-members a client knows only from a group: a client SHOULD
refresh those with `GetUsers` on returning to the foreground.

### The mailbox on the stream

A client MAY name its own device when it opens the stream
(`StreamEventsRequest.mailbox_device_id`, held to the rule `FetchMailbox`
holds `device_id` to). The server then hands it that device's mailbox on the
stream, envelope by envelope as each is placed, and a message costs no
`FetchMailbox` round trip:

- The opening frame (`state_versions`) also carries `mailbox`: a page, exactly
  what `FetchMailbox` would answer, so a connect drains without a fetch.
- Each time something is placed for the device, the stream sends a new
  `mailbox` page in place of the `STATE_DOMAIN_MAILBOX` poke. A burst of
  placements is carried by one read where it can be.
- An envelope this stream has already carried comes back with its `id`,
  `kind` and `received_at` and an **empty** `payload`. A placed envelope never
  has an empty payload, so this means only "you were handed this one". Bytes
  cross once per stream.
- A page carries at most 256 KiB of payload and says `more` when it stops
  short; the client fetches the rest.
- `lost` is never set on a stream page and `notices_waiting` never is either.
  A device owed `lost` is sent the poke instead, and fetches.

The client treats a page as the first page of a drain: the drain loop
([FetchMailbox and AckMailbox](#fetchmailbox-and-ackmailbox)) runs unchanged,
the ack's floor counted from the page's arrival. It MUST fetch instead of
using the page when an empty-payload envelope on it is one the client has not
processed and does not hold from an earlier page, which is the case for
anything left or held by an earlier drain.

A server may ignore the field and poke instead; a client handles both.

The server learns nothing more: the bytes are the ones `FetchMailbox` would
hand the same session.

**A send need not drain first.** While its stream is open, every placement
for the device reaches it on the stream, so a client whose last drain was
clean, with no page or poke since, holds everything the server holds for it.
It MAY then seal without draining first, within 60 seconds of that drain
ending, and only while the stream has sent it something within the last 25
seconds. A refusal for a stale epoch still drains and re-seals.

A stream can die unnoticed when the network path changes under it. So on
every network path change it is told of, a client MUST stop treating the
mailbox as quiet until it knows its stream still reaches it: the beat it asks
for arrives ([A network change](#a-network-change)), or a new stream's
opening page has been drained. A heartbeat or page that arrives meanwhile
does not count. The server sends something on every stream at least every 20
seconds, so a stream silent for 25 has stopped vouching, whatever the client
was told; not every path change is told. A message sealed in the race that
remains is sealed at the epoch before a commit, which every member still
opens (`RETAINED_PAST_EPOCHS`), a member that commit removed included.

### A network change

When the network moves under a client, it probes its stream rather than end
it:

1. It waits until the changes have stopped for a second: a burst of them is
   one change.
2. It calls `BeatStream` with a nonce of its own. The server sends a
   `StreamBeat` carrying that nonce on the calling session's own streams, and
   on no one else's, and answers whether the session holds a stream at all.
3. If the beat arrives on the stream within 5 seconds of the call, the stream
   reaches the client: it is kept, with no reconnect and no catch-up, and
   vouches for a quiet mailbox again.
4. Anything else ends the stream and opens the next one at once: no beat
   within the 5 seconds, `streaming` false, or the call failing.

`BeatStream` is rate-limited per session (`resource_exhausted`). Nothing is
written; the server only sends the beat.

A client that does not probe ends its stream on every change it is told
of.

## Sealed media

A sealed attachment is ciphertext in public storage. The pointer that names
it, and the encryption format, are in [Sealed messages](sealed-messages.md).

A bot downloads attachments like any member ([Bots](bots.md#files)).

### Upload

`CreateUpload` needs a session:

| Field | Value |
|---|---|
| `kind` | `UPLOAD_KIND_FILE`. A sealed class with any other kind is `invalid_argument` |
| `content_type` | `application/octet-stream` (required; image and video types are refused for a FILE) |
| `content_length` | the exact ciphertext length, greater than 0 |
| `sealed_class` | `SEALED_CLASS_ATTACHMENT` (1) or `SEALED_CLASS_META` (2) |
| `resumable` | ATTACHMENT only: ask for a multipart upload ([Resumable upload](#resumable-upload)). A client SHOULD ask when the object is larger than 8,388,608 bytes |

| Class | Object key | Size limit | Lifetime |
|---|---|---|---|
| ATTACHMENT | `sealed/<uuid>.bin` | 100,000,000 bytes | 30 days after upload |
| META (a group photo, or a sealed profile's photo) | `sealed-meta/<uuid>.bin` | 8,000,000 bytes | until deleted with its token |

A group photo MUST go up with no session; the request's address and timing
remain ([G7](metadata.md#what-the-server-never-holds)). A META object
minted with `CreateUpload` is the account's own: the server records the
account against it, only that account's sealed-profile write keeps it
([Writing a profile](profiles.md#writing-a-profile)), and a
commit that names it leaves it pending ([Abandon, delete](#abandon-delete)).

`CreateSealedMetaUpload { content_length, token }` is sessionless and metered
per IP. `token` is one anonymous token of the `group-photo` purpose. A token
that is not one (wrong length or type), or a length of 0 or over the META
limit, is `invalid_argument` and spends nothing; a spent token is
`permission_denied`; one of another purpose, under a lapsed key or with a bad
signature is `unauthenticated` (refetch the keys and retry once with a fresh
token). It mints a META object and answers exactly as `CreateUpload` does. A
client MUST NOT fall back to `CreateUpload` when it is refused, and one that
holds no token sets no group photo.

**Tokens** are RFC 9578 type 2 for the TokenChallenge with issuer_name
`pchy.app`, an empty redemption_context and origin_info `group-photo`,
blind-signed by `IssueCallTokens` (with a session) under a key
`GetCallTokenKeys` (sessionless) lists. A client checks that a key's id is
its hash. A client keeps a stock of tokens.

The response `{ upload_url, object_key, public_url, delete_token, resumable }`:

- `upload_url` is a presigned HTTPS `PUT` URL, valid for 10 minutes. The
  client MUST send the body with exactly these headers, which the signature
  covers: `Content-Type: application/octet-stream`,
  `Content-Disposition: attachment`, and a `Content-Length` equal to
  `content_length`. Any 2xx status is success.
- `object_key` is what the sealed pointer (inside the ciphertext) or the
  commit (`meta_object_keys`) names. The server records no account against a
  sealed attachment or a group photo.
- `public_url` is where anyone can `GET` the ciphertext with plain HTTPS and no
  credentials.
- `delete_token` is set for META only: 32 random bytes, base64url without
  padding. The server keeps only its `SHA-256`. The uploader writes it into the
  group state beside the photo pointer, so any member can later delete the
  object.
- `resumable` is set only when the request asked for it, for an ATTACHMENT,
  the server offers parts at all (an operator switch), and it could open a
  multipart upload. `upload_url` is still a working single `PUT` to the same
  object.

### Resumable upload

An attachment larger than one part goes up in parts, so an interrupted upload
continues from the last part the storage holds. The server opens a multipart
upload in the storage for the object it minted, pins the object's headers
there (`Content-Type: application/octet-stream`,
`Content-Disposition: attachment`), and presigns every step:

| Field | Meaning |
|---|---|
| `upload_id` | The storage's id for the multipart upload |
| `part_bytes` | Every part but the last is exactly this long; the last is the rest. 8,388,608 now; a client MUST take it from here |
| `part_urls` | One presigned `PUT` per part, in order: `part_urls[i]` is part number `i + 1`, bytes `[i · part_bytes, min(length, (i + 1) · part_bytes))` of the object. The signature covers the part's `Content-Length` |
| `list_parts_url` | Presigned `GET` of the storage's `ListParts` XML: each held part's `PartNumber`, `ETag` and `Size` |
| `complete_url` | Presigned `POST` of the `CompleteMultipartUpload` XML: every part's `PartNumber` and `ETag`, in order |
| `abort_url` | Presigned `DELETE`: give the upload up |
| `expires_at` | Unix seconds after which none of these URLs works (6 hours) |

A client:

1. `GET`s `list_parts_url` and sends only the parts that are missing or of the
   wrong size. A part `PUT` carries the part's bytes and no other header the
   signature needs. Repeating a part `PUT` replaces the part.
2. When every part is held, takes the ETags from `list_parts_url` (or from
   each `PUT`'s `ETag` header) and `POST`s the complete. Success is a `2xx`
   whose body is not an `<Error>` document.
3. After any failure, waits and goes back to 1.
4. Reads a `404` from `list_parts_url` or `complete_url` as "this upload is
   finished or gone": a `HEAD` of `public_url` whose `Content-Length` is the
   object's length means an earlier complete succeeded and its answer was
   lost; anything else means starting over with a new `CreateUpload`.
5. Starts over with a new `CreateUpload` once `expires_at` is less than five
   minutes away.
6. On a canceled send, or once it gives the upload up, `DELETE`s `abort_url`,
   best effort.

A client that cannot use the parts falls back to `upload_url`. A part,
`list_parts_url` or complete answered with a refusal that waiting will not
change (a `4xx` other than `404`, `408` and `429`, or a `501`) makes the
client give the upload up and send the object by one `PUT` to a new
`CreateUpload` that does not ask for parts, once per object. A complete that
gets no answer while `list_parts_url` still answers, twice, is that refusal.
The server keeps nothing about a resumable upload.

### Abandon, delete

- A META object is pending until something keeps it, and one still pending
  after 7 days is deleted. A group photo (minted by `CreateSealedMetaUpload`)
  is kept by an accepted `SubmitCommit` that lists it in `meta_object_keys`,
  and the server records no uploader for it. A META object minted by
  `CreateUpload` names its account, and only that account's sealed-profile
  write keeps it; a commit naming it leaves it pending. That write also
  keeps a pending group-photo object it names, which becomes the account's.

- An account keeps at most 4 META objects for its profile, ordered by when its
  profile last named each (a profile names its photo and cover on every
  write), and holds at most 8 it minted with a session and nothing has kept.
  Past either, the server deletes the oldest at once. Deleting the account
  deletes them all.

- `AbandonUpload` does not apply to sealed objects: it returns
  `{ abandoned: false }`. A canceled attachment expires with its prefix.
- **Orphans expire by age**: an unsent attachment after 30 days; an
  unfinished multipart upload 8 to 14 hours after it began.
- `DeleteSealedObject { object_key, delete_token }` is sessionless and metered
  per IP. The key MUST be a `sealed-meta/` key and the token MUST hash to the
  stored hash; otherwise `permission_denied` ("not allowed"). An unknown or
  already deleted object succeeds. The member who replaces a group photo
  SHOULD delete the old one.

### Download

A recipient downloads with a plain `GET` of the pointer's URL as soon as the
envelope arrives, because the object expires 30 days after upload. A `403`,
`404` or `410` means the object is gone.

A chunked object (pointer version 2 or 3) is opened as it arrives, one
authenticated chunk at a time
([Reading as it arrives](sealed-messages.md#reading-as-it-arrives)). A body
that breaks off, or ends cleanly before the object does, SHOULD be resumed
with `Range: bytes=<offset>-`, where the offset is the start of the first
chunk that has not verified; a `206` continues there, and a `200` is the whole
object again, read from the start. A body that breaks off after the last chunk
is in needs nothing more: the digest decides.

## Retired builds

A build below its platform's minimum supported version is turned away by the
server, not only by its own update screen.

**The session's door.** A native client names its build number in the
`x-peachy-build` header of its authenticated calls, and its platform in its
User-Agent. On every rpc that needs a session, a call naming a build below
its platform's minimum (the last component of the version
`GetMinSupportedVersion` answers: `1.0.100` is build number 100) is refused
before its handler runs: `failed_precondition`, `peachy-refusal:
update-required`. A call with a Peachy app's User-Agent and no build header
at all comes from an app older than any minimum, and is refused the same way
wherever its platform has a minimum.
Build numbers only rise. A build at the minimum is served, and so is a build
an app store is still reviewing, which the operator may exempt; it runs an
older core that differs from these documents.

**The web names its bundle.** The web client names its bundle's build stamp,
the UTC minute it was built as `YYYYMMDD.HHMM`, in the
`x-peachy-web-build` header of its authenticated calls (never on the
sessionless door). A browser's call naming a stamp below the web minimum
(compared as dotted numbers, so `20261130` turns away every bundle built
before that day) is refused the same way, `failed_precondition`,
`peachy-refusal: update-required`; a tab kept open without a break learns it
there, not only from its own minimum check. Once the web minimum is at or
past the first bundle that names itself, a browser's call naming no stamp
comes from an older bundle and is refused too; until then it is served. A
refused tab's devices are not marked retired (below): a reload is its whole
update.

**A client of your own names itself.** A client that is not one of Peachy's
apps or its web client, such as a page built on the published core, sends
`x-peachy-client` on its authenticated calls: a short name of its choosing,
for example `my-client/1.2`. Peachy's own clients never send it. A
browser's call naming a client is not judged by the web minimum, which
belongs to Peachy's web client: it is served whether it names a stamp or
none. Such a client has no minimum of its own; the envelope rules below and
the protocol floor ([The protocol floor](#the-protocol-floor)) are what it
keeps up with. Without the header, a browser's call is judged as Peachy's
web client.

**The sessionless door.** Sessionless sends and commits carry no build, so
this door judges the envelope's clear version byte. The server refuses a
version 1 envelope (unpadded, keyed by the group id) as a `SendSealed`
payload or a `SubmitCommit` commit: `failed_precondition`, `peachy-refusal:
envelope-retired`. Version 1 envelopes already in mailboxes are not
touched. A `SubmitCommit` commit must be a version 2 or 3 envelope, the
only versions current readers open; any other version byte, or bytes too
short to be an envelope, is `invalid_argument` with the same mark.

**The published core counts too.** A client built on the published core
(`peachy-protocol`) has no minimum, so an envelope version is refused only
once the published core seals no kind of envelope in it.

### The protocol floor

Every `GetMinSupportedVersion` answer carries `protocol`, a `ProtocolFloor`:
the envelope versions `SendSealed` and `SubmitCommit` take now
(`envelope_versions`), and, when one is scheduled, the version to be
refused next (`next_refused_envelope_version`, 0 for none) and from when
(`next_refused_at`), the same in every answer. A client that is not one of
Peachy's apps asks with the platform `protocol`, which has no minimum, and
SHOULD ask at start-up and plan for the date.

`client_refusals` names checks switched on for every client; a client keeps
each name it knows for good, so the server can turn a check on and never off.

A signed-in caller's answer also carries `account_client_refusals`, checks
switched on for its account alone, kept the same way. A client hands both
lists to its core
(`Client::adopt_client_refusals`, `peachy_mls_client_adopt_refusals`), which
keeps every name it knows and ignores the rest. The names are listed in
[Client refusals](CHANGELOG.md#client-refusals).

**It fails open.** Only a request positively identified as a retired build is
refused, a Peachy app naming no build among them (above). A header that is
not a number (on the web, not a stamp), an app or script that is not
Peachy's, a platform with no minimum, or a minimum that does not end in a
number (on the web, that is not a stamp) is served. A minimum is raised only once each
platform's store serves a build at or above it. The operator can turn the
session's door off, for the web as for the apps, which also
releases every retired device (below); the envelope refusal stays.

**The build refuses itself too.** A build that learns it is retired (its own
minimum check, its build expiry, or any `peachy-refusal: update-required`)
stops sealed sends, commits, join asks and other group writes on both doors;
reads stay open. The web goes further: a tab that learns it is retired draws
its update screen, whose only way out is a reload, and makes no call but
`GetMinSupportedVersion` until then.

### Retired devices

The server marks the devices a refused login speaks for as retired, with the
build number of the minimum it fell below (public, never the device's own
build). While a device is marked, and its platform's minimum is still at or
above that number:

- **It is placed for.** A sender that names it gets an entry placed for it,
  commits and messages as for any device, under the ordinary 30-day
  retention, and a Welcome to it is placed. It cannot drain while its build
  is refused; once it updates it drains what waited, as a build that reads
  everything it was sent.
- **Senders are not told.** `retired_device_ids` is always empty, in
  `SendSealed` and `SubmitCommit` answers alike, and a retired device never
  comes back in `stale_device_ids`: it is the person's live device, and its
  leaf stays, except where a bot's add removes it beside another of the
  person's leaves ([Bots](bots.md#the-chats-bot-keys)); it drains that
  removal like any commit and asks back in. A client that still acts on the list removes such a leaf only
  through the core's `remove_stale_leaf`, and forgets each id ten minutes
  after it was last told.
- **Nobody seats it in a new group.** Its key packages are not handed out,
  and `ListPeopleDevices` leaves it out.

An updated device's first served call clears the mark, and the clear owes
it a lost mailbox once, on the first fetch with nothing older left in its
mailbox
([The client contract on `behind_retention`](#the-client-contract-on-behind_retention)):
it reads every group's head, keeps a copy that is level, and asks back into
one that is behind with the ordinary seat ask (envelope kind 3).

**What a current device drops.** A frame a retired device seals after its leaf
is gone is refused as not from a member (code 17), and a version 1 envelope
is not opened. Both are acknowledged and dropped, with no head check, and
are never evidence that this device is behind
([Retiring a wire format](formats.md#retiring-a-wire-format)).

## Third-party client conformance

A client other than Peachy's apps is held to every rule in these documents.
These are the ones most often missed:

- **Seal through the client** (`Client::seal_envelope`,
  `peachy_mls_client_seal_envelope`), by the epoch, so a removed member
  cannot open it. The clientless door seals only a seat ask and a link
  preview ([The wrapped envelope](#the-wrapped-envelope)).
- **Choose the door from the mailbox kind**: `process_mailbox_entry` with
  the entry's kind, or `envelope_door` and then `process_message_as`
  ([MailboxKind](#mailboxkind)).
- **Take only the padded Welcome frame, and only from the delivery
  service.** A refused frame still spends its key package, so keep the pool
  full ([The padded Welcome frame](#the-padded-welcome-frame)).
- **Replenish and rotate (MUST).** Check the pool status on launch and on
  every `STATE_DOMAIN_MLS` poke, top up the ordinary pool, and replace the
  last-resort package every 2 days
  ([Replenish](#replenish)). Publishing once at sign-in works for weeks,
  then the pool is taken or ages out and nobody can add the device to a new
  chat. Nothing tells the people adding it; their devices go on without it.
- **Republish when your capabilities change (MUST).** After a new core or a
  newly declared capability, publish a full pool with `replace_pool` and a
  new last-resort package, or the pool keeps advertising the set it was
  minted under ([Replacing the pool](#publish)).
- **Remove a stale or retired leaf only through `remove_stale_leaf`**, never
  this device's own ([Retired devices](#retired-devices)); while signed
  revocations are not enforced, it takes one on the server's word that the
  person keeps another live leaf
  ([Revocation reaches a seated leaf through the roster](identity.md#revocation-reaches-a-seated-leaf-through-the-roster)).
- **Keep the store encrypted, its key apart, and its directory private**
  ([Backends](mls-core.md#backends): `PLAINTEXT_STORE`, `INSECURE_STORE`,
  `peachy_mls_client_open_existing`).
- **Detect a copy behind or forked, and ask back in**, as the core's
  recovery steps say ([Group recovery](mls-core.md#group-recovery)), never
  on `STALE_COPY` alone, keeping the backoff the core keeps
  ([Rejoin with a sealed seat ask](#rejoin-with-a-sealed-seat-ask)).
- **In a governed group, stamp or propose**: submit each commit with the
  stamp and set `commit_stamp` writes, or propose as a plain member; honor
  the server's set only when the sealed state names it
  ([A commit the policy refuses](#a-commit-the-policy-refuses)).
- **Derive `own_account_identity` on the device** from the account key it
  holds: one read off its own credential, or handed over by the server,
  passes the check for any credential
  ([The C ABI contract](mls-core.md#the-c-abi-contract)).
- **Trust only the pinned server keys**, narrowed by
  `server_keys_pinned_json`
  ([The trusted server keys](identity.md#the-trusted-server-keys)).
- **Take the account key only from a vouched box**
  (`account_key_accept_hybrid`), and set `server_approval_allowed` only for
  a test server or a 555-01xx sign-in
  ([Which approver to believe](identity.md#fetching-and-opening-the-account-key)).
- **Send hellos and `ak`**, or every co-member's send to this client is
  identified ([G7](metadata.md#what-the-server-never-holds)). Its own sealed
  sends stay linkable to it by address and client fingerprint.
- **Do not present as an app.** Send no `x-peachy-build` and no Peachy app's
  user agent: a copied retired build's header gets the client's devices
  marked retired ([Retired devices](#retired-devices)).

## Security considerations

What the server holds is in [Metadata](metadata.md). Beyond that:

- **The server is trusted for availability, not for content.** It can
  withhold, delay or drop envelopes and commits, and it decides which of two
  competing commits comes first ([The ordering rule](#the-ordering-rule)). It
  cannot read or forge them, except through a device it certifies under an
  account identity key of its own making, which comparing security codes
  catches ([Security considerations](identity.md#security-considerations)),
  and in the store-review login's demo conversations, where it runs the
  other members' devices
  ([Metadata](metadata.md#what-the-server-never-holds)).
- **The web client is the server's to send.** Peachy's web client is loaded
  from Peachy's server each time it opens, so a person using it trusts that
  server with the code as well as the delivery. Any script that runs in the
  page can use its keys.
- **Replays.** A receiver drops a replayed message only while its record of
  the last 4096 it opened holds it. An older one fails to open.

## IPR

This document is dedicated to the public domain under CC0 1.0.

## References

- [RFC 2119] "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997. <https://www.rfc-editor.org/rfc/rfc2119>
- [RFC 8174] "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017. <https://www.rfc-editor.org/rfc/rfc8174>
- [RFC 9420] "The Messaging Layer Security (MLS) Protocol", RFC 9420, July 2023. <https://www.rfc-editor.org/rfc/rfc9420>
- [RFC 7748] "Elliptic Curves for Security", RFC 7748, January 2016. <https://www.rfc-editor.org/rfc/rfc7748>
- [RFC 8032] "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, January 2017. <https://www.rfc-editor.org/rfc/rfc8032>
- [SP 800-38D] NIST, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC", SP 800-38D, November 2007. <https://doi.org/10.6028/NIST.SP.800-38D>
- [FIPS 180-4] NIST, "Secure Hash Standard (SHS)", FIPS 180-4, August 2015. <https://doi.org/10.6028/NIST.FIPS.180-4>
- [RFC 4648] "The Base16, Base32, and Base64 Data Encodings", RFC 4648, October 2006. <https://www.rfc-editor.org/rfc/rfc4648>
- [RFC 8259] "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, December 2017. <https://www.rfc-editor.org/rfc/rfc8259>
- [RFC 9562] "Universally Unique IDentifiers (UUIDs)", RFC 9562, May 2024. <https://www.rfc-editor.org/rfc/rfc9562>
- [RFC 9474] "RSA Blind Signatures", RFC 9474, October 2023. <https://www.rfc-editor.org/rfc/rfc9474>
- [RFC 9578] "Privacy Pass Issuance Protocols", RFC 9578, June 2024. <https://www.rfc-editor.org/rfc/rfc9578>
- [RFC 2104] "HMAC: Keyed-Hashing for Message Authentication", RFC 2104, February 1997. <https://www.rfc-editor.org/rfc/rfc2104>
- [PURBs] K. Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs", Proceedings on Privacy Enhancing Technologies 2019(4). <https://doi.org/10.2478/popets-2019-0056>

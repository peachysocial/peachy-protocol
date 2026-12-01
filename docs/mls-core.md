<!-- SPDX-License-Identifier: CC0-1.0 -->
# MLS core

**Status:** describes the protocol as implemented by the `peachy-protocol`
0.3.0 release. **Revision:** 3, 2026-11-26. **Editor:** Peachy Social, Inc.

This is a guide to the `mls/` workspace: the Rust engine every Peachy client uses for end-to-end encryption, and its C, JavaScript and Swift bindings. It fixes the MLS profile a conforming client MUST speak (ciphersuite, extensions, capabilities, ratchet limits, padding, wire format), the leaf credential, the group policy every member enforces, and the key-package and leaf-rotation rules. It also says how to build, test and cross-compile the workspace, and which golden fixtures pin each rule. Transport is in [delivery](delivery.md); the credential format is in [identity](identity.md).

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY" and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
(RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as
shown here.

## What exists

| Path | What it is | Shipped in a client |
|---|---|---|
| `mls/core` | Crate `peachy-mls-core`. The engine: RFC 9420 groups on OpenMLS, the Peachy identity provider, group policy, storage, the mailbox envelope, the account store primitives, device linking. | Yes |
| `mls/cabi` | Crate `peachy-mls-cabi`. The C ABI over the core: a `staticlib`, a `cdylib` and an `rlib`. The committed header is `mls/cabi/include/peachy_mls.h`. | Yes |
| `mls/wasm` | Crate `peachy-mls-wasm`. A `wasm-bindgen` binding over the core (not over the C ABI). | Yes (web) |
| `mls/swift` | Swift package `PeachyMLS` over the C ABI, plus `build-xcframework.sh`. | Yes (Apple) |
| (Android) | A Kotlin binding over the C ABI through JNI, replaying the same fixtures. | Not in this tree |
| `mls/keytrans` | Crate `peachy-keytrans`: key transparency verification ([Key transparency doors](#key-transparency-doors)). | Yes, inside the core |
| `mls/keytrans-node` | Crate `peachy-keytrans-node`: the log's prover and auditor, for Node. | No |
| `mls/fixtures` | Golden JSON tables replayed in every language. | No (tests) |
| `mls/fuzz` | `cargo-fuzz` targets; its own workspace, nightly toolchain. | No |
| `mls/formal` | ProVerif models of calls. | No |

`mls/Cargo.toml` is the workspace (`core`, `cabi`, `wasm`, `keytrans`, `keytrans-node`); every dependency is pinned with `=`, `Cargo.lock` holding the tree. The four OpenMLS crates (`openmls` 0.9.0; `openmls_traits`, `openmls_rust_crypto` and `openmls_basic_credential` 0.6.0) are built with the feature `draft-ietf-mls-pq-ciphersuites`, which makes ciphersuite 0x004F available.

The release profile sets `lto = true`, `codegen-units = 1`, `panic = "unwind"` (required: the C ABI catches panics at its edge, [The C ABI contract](#the-c-abi-contract)) and `strip = "debuginfo"`.

The core crate is `#![forbid(unsafe_code)]` and denies `unwrap`, `expect` and `panic!` through Clippy; errors are returned as data. It logs through the `log` facade only what a `Result` cannot carry, as fixed text at most followed by an error's message, naming no group, handle, key, credential field or content.

The call cryptography (`mls/core/src/call`: key schedule, signal codec, ring reducer) is in [Calls](calls.md); call rpcs, the media server and push are out of scope.

### Core features

| Feature | Default | What it adds | Shipped |
|---|---|---|---|
| (none) | yes | The engine, in-memory storage. | yes |
| `sqlite` | no | `SqliteKv`, an encrypted SQLite store (SQLCipher). The C ABI always enables it. | yes |
| `test-issuer` | no | An in-process credential issuer. See [The `test-issuer` door](#the-test-issuer-door). | never |
| `fixture` | no | The JSON fixture door. Implies `test-issuer`. | never |
| `test-forgery` | no | Hidden `forge_*` methods building messages an honest client never sends, for refusal tests. | never |
| `insecure-plaintext-store` | no | `SqliteKv::open` and a keyless C store path: a cleartext store, for tests and tools. | never |
| `development-keys` | no | The `development` server key set (local and test servers' key, public seed); empty without it ([The `test-issuer` door](#the-test-issuer-door)). | never |

## The MLS profile

A Peachy group is an RFC 9420 group with the parameters below. A client that wants to join, add to, or read Peachy groups MUST use exactly this profile. The constants live in `mls/core/src/group.rs` and `mls/core/src/group_meta.rs`.

### Ciphersuite 0x004F

Every group, key package and leaf uses one ciphersuite:

`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, code point `0x004F` (core constant `PEACHY_CIPHERSUITE`).

| Component | Algorithm |
|---|---|
| KEM | X-Wing: ML-KEM-768 combined with X25519 |
| AEAD | AES-128-GCM |
| Hash / KDF | SHA-256 / HKDF-SHA256 |
| Signature | Ed25519 |

Both identifiers are provisional. `0x004F` is OpenMLS 0.9.0's (`openmls_traits` 0.6.0) code point for the placeholder "TBD1" of [draft-ietf-mls-pq-ciphersuites], assigned by no published revision nor IANA. The KEM is X-Wing per draft-connolly-cfrg-xwing-kem-06 [X-Wing], HPKE KEM id `0x004D` (`XWingKemDraft6`), implemented by `hpke-rs` 0.7.0 over the `x-wing` crate 0.1.0. A later revision of either draft that changes the combiner or the code points is a different suite, and a conforming client MUST NOT treat it as this one.

All HPKE encryption to leaves and init keys goes through the hybrid KEM. Signatures are classical: the leaf signature key MUST be the device's Ed25519 key, byte for byte ([The leaf credential is a Peachy device credential](#the-leaf-credential-is-a-peachy-device-credential)). No group negotiates: a key package in any other suite is refused, and leaves advertise only `0x004F`. A key package is about 3.2 KB, and the commit adding a second member about 6.7 KB (`mls/core/tests/post_quantum.rs`, `--nocapture`).

### Group configuration

| Setting | Value | Meaning |
|---|---|---|
| Wire format policy | `PURE_CIPHERTEXT` (`PEACHY_WIRE_FORMAT_POLICY`) | A `PublicMessage` is refused unless it is a resync's external commit (`judge_resync`). |
| Ratchet tree extension | on | The Welcome carries the tree. |
| Retained past epochs | 4 (`RETAINED_PAST_EPOCHS`) | Application messages from the current epoch and up to 4 back open ([Retained past epochs](#retained-past-epochs)). |
| Out-of-order tolerance | 1000 (`OUT_OF_ORDER_TOLERANCE`) | Up to 1000 generations behind the newest read from that sender in that epoch. |
| Maximum forward distance | 1000 (`MAXIMUM_FORWARD_DISTANCE`) | Up to 1000 generations ahead of the newest read from that sender. |
| Application padding | 256 (`APPLICATION_PADDING_BLOCK`) | RFC 9420 section 6.3.1: content, signature and AEAD tag padded to a multiple of 256 bytes. Receivers MUST check the padding is all zeros; an unpadded message still opens. |
| Commit padding | the longest commit any member could make (`mls/core/src/commit_padding.rs`) | Padded to what no surviving member's commit could exceed, from the tree's width, member count and largest leaf, proposals counted as at least the group's state plus 64 bytes, rounded up to 256 bytes ([Size-hiding padding](sealed-messages.md#size-hiding-padding)). |

A client MUST apply this configuration to every group it creates or joins; the core re-applies it to stored groups on open.

#### Retained past epochs

Past epochs serve only a message sealed at epoch N and placed after the commit to N+1 ([The ordering rule](delivery.md#the-ordering-rule)); a device draining in placement order opens each message at its own epoch. The bound is the current epoch and 4 before it, with no time bound (OpenMLS's time-based deletion is not used). A message more than 4 commits late does not open, and its content hint asks for it again ([Content hints](sealed-messages.md#content-hints)). A seized device gives up the last five epochs' unread traffic.

### Extensions and capabilities

| Type | Code | Where | Meaning |
|---|---|---|---|
| `peachy_group_meta` | `0xF1A9` | GroupContext | The group's own state as opaque UTF-8 JSON. |
| `last_resort` | `0x000A` | KeyPackage | RFC 9420 last-resort extension, only on last-resort key packages. |
| `peachy_reads_epoch_envelopes` | `0xF1AA` | leaf | Listed by every leaf, never sent. |
| `peachy_bot_aware` | `0xF1AB` | leaf; may be required by a group that seats a bot, never needed for one ([A leaf that doesn't read bots](bots.md#a-leaf-that-doesnt-read-bots)) | Reads the bot keys of the group's state ([Bots](bots.md)). |
| `peachy_probe` | `0xF1AC` | leaf | A test code point with no form; no product build lists it. |
| `peachy_shared_groups` | `0xF1AD` | leaf (app) | Reads `xdir`, `lst` and `sh` ([The value](sealed-messages.md#the-value)); keeps a group of a community its person is not in; only such devices are seated from a listing. |
| `peachy_posting` | `0xF1AE` | leaf (app) | Reads and keeps `pol.post` ([Policy](sealed-messages.md#policy)). |
| `peachy_join_rules` | `0xF1AF` | leaf (app) | Reads and keeps a listed group's `wj`, `pol.join`, preview and approval inbox key. |
| `peachy_large_trees` | `0xF1B0` | leaf | Reads a tree of up to 10,240 leaves and 5,120 accounts (`MAX_GROUP_LEAVES`, `MAX_GROUP_ACCOUNTS`), not 1,024 and 256; a tree grows past those only while every remaining leaf lists it and `groups.large_trees` is on ([SubmitCommit](delivery.md#submitcommit)). |
| `peachy_admin_orders` | `0xF1B1` | leaf (app) | Reads and keeps admin orders ([Admin orders](sealed-messages.md#admin-orders)), a community group's `lk` ([The community link's key](sealed-messages.md#the-community-links-key)), `lr` and `own`; seats nobody on a server list's word. |
| `peachy_stamp_key` | `0xF1B2` | leaf; leaf-node extension | The leaf's 32-byte public stamp key, signed with the leaf ([The stamp keys are the leaves'](delivery.md#the-stamp-keys-are-the-leaves)). Never in a key package. |
| `peachy_welcome_pad` | `0xF1B4` | GroupInfo only | Zeros that pad a Welcome's GroupInfo ([The padded Welcome frame](delivery.md#the-padded-welcome-frame)). |
| `peachy_welcome_pad_split` | `0xF1B8` | GroupInfo only | 64 zeros beside a shortened `peachy_welcome_pad` when the pad is due at 16,388 or 16,389 bytes, lengths no single extension takes ([The padded Welcome frame](delivery.md#the-padded-welcome-frame)). |
| `peachy_guest_orders` | `0xF1B5` | leaf (app) | Reads and keeps guest orders and `sh` share records ([Guest orders](sealed-messages.md#guest-orders)). |
| `peachy_kt_proofs` | `0xF1B6` | leaf | Reads key transparency proofs in band: version 3 and 4 Welcome frames and a transcript frame's `kt` key ([Keys of a frame](sealed-messages.md#keys-of-a-frame)); floor flag `kt.proofs_in_band.floor` ([Key transparency doors](#key-transparency-doors)). Bots list it too. |
| `peachy_long_directory` | `0xF1B7` | leaf | Reads a community group's long form ([A long directory](sealed-messages.md#a-long-directory)). |
| `peachy_events` | `0xF1B9` | leaf (app) | Draws an encrypted event as an event; a group whose state carries `ee` requires it, which the core adds itself ([The capability](events.md#the-capability)). |

Leaves list `ciphersuites` `[0x004F]` and `extensions` `[0xF1A9, 0xF1AA]`, `0xF1AB`, `0xF1B0`, `0xF1B2`, `0xF1B6`, `0xF1B7` and the declared app capabilities (`0xF1AD`, `0xF1AE`, `0xF1AF`, `0xF1B1`, `0xF1B5`, and `0xF1B9` where the app draws events), plus `0x000A` on a last-resort package. Every key package and every leaf MUST advertise `0xF1A9`; a leaf without it cannot join a group that has group meta set. `0xF1AA` is never required of a group. Code points `0xF1A7`, `0xF1A8` and `0xF1B3` are retired and MUST NOT be reused.

**The registry.** `mls/fixtures/capabilities.json` lists the code points, compiled into the core (`mls/core/src/capabilities.rs`) and replayed by every binding: private-use (`0xF000`-`0xFFFF`), allocated upward from `nextFree`, never reused, never GREASE. `layer` is `core` or `app` (declared at open with `declare_app_capabilities`, only by a build reading the form on every path; the core refuses an unlisted one). `status` is `advertised`, `required` (every leaf lists it), `floor` (every supported build reads it), `reserved` or `retired`. An unknown code point is carried as an unknown extension type.

**How a sender decides.** A new form is written only when enabled and every recipient lists the capability, or its floor holds:

- In a group: `group_supports(group, cap)` over every leaf of the current tree, the sender's own devices included, asked at seal time. An entry marked `peopleOnly` (the five app capabilities) skips bots' leaves (a `pdc3` credential).
- Outside one: `key_packages_support(packages, cap)` over the recipients' published key packages, the last-resort one included. A package that doesn't verify is no evidence, nor is an empty set.
- A floor holds when the status is `floor`, or the entry's `floorFlag` (a one-way remote flag) has been adopted on.
- A sender that can't see the recipients waits on a remote flag instead ([Remote flags](#remote-flags)).

The delivery service never parses a capability list, but key packages are stored in the clear, so the code points they list roughly bracket a device's build.

**Renewing a leaf.** `own_leaf_capability_drift(group)` compares the leaf with the build's set. A leaf update is due at once when the leaf lacks a `required` code point (or one the group requires) or lists a private one this build doesn't advertise; when it only lacks one, within 24 hours of the store first seeing the set (`CAPABILITY_RENEWAL_SPREAD_SECONDS`), at a moment picked by the device's key and the group. `leaf_credential_expiring` and `credential_refresh_due` then answer true; `last_resort_rotation_due` once the newest last-resort package lists a different set.

**Group meta** (`mls/core/src/group_meta.rs`) is non-empty UTF-8 JSON, at most 16 384 bytes (`MAX_GROUP_META_BYTES`), or 65,536 in a community group's long form; a change past the cap is refused on the device making it. The core treats it as opaque except for [Group policy](#group-policy). Setting it adds `0xF1A9` to `required_capabilities`, merged as a set. It changes only through a commit whose one proposal is a GroupContextExtensions changing nothing but the meta.

### Remote flags

The delivery service serves a document of rules (`GetRemoteConfig`). Fetched signed out, it is the shared document, the same for every caller. Fetched signed in, it is resolved for that account (`RemoteConfig.account_id` names it): each share is already decided by the bucket below, and a flag the operator turned on for that account by name is served with a share of everyone, so every `parts_per_million` in it is 0 or 1000000; the device evaluates it the same way and keeps it for that account only. A client fetches it signed in whenever it holds a session, and again on sign-in, sign-out and an account switch. A device evaluates it with the free function `evaluate_remote_flags(registry, config, context, held)`, so it works before sign-in: `config` is the protobuf `RemoteConfig` bytes as served (empty: never fetched), `registry` the device's compiled registry, `context` the platform, build, channel, account id when signed in and the server's time as the device reckons it, and `held` the one-way names the device holds. The rules, pinned by `mls/fixtures/remote-flags.json`:

- A name the registry doesn't carry, or a rule whose kind differs from the registry's, is ignored: a `kill` flag stays on, a `rollout` or `one_way` flag off.
- A held one-way flag is on; a one-way flag that evaluates on joins the held set, which never shrinks.
- Otherwise a rule is on when served on, for a listed platform at or above its minimum build (native as integers, web stamps as strings), not an excepted build, on a listed channel (if any), at or past `not_before`, and the share selects.
- The share: `d = SHA-256("peachy flag" || 0x00 || name || 0x00 || account id)`, `bucket = (BE-u32(d[0..4]) * 1000000) >> 32`. An account is selected when the share is everyone, or when signed in and `bucket < parts_per_million`. Names from the client-refusal ratchet use the prefix `"peachy client refusal" || 0x00`.

A document that doesn't decode is refused; the last good one is kept. `adopt_remote_flags(values)` hands the values to an open client after every open and refresh; a capability floor switched on stays on for the client's life.

### Content hint

An application message sealed with a hint (`encrypt_with_hint`, or `encrypt`, which uses hint 0) carries the `authenticated_data` `0x70 0x01 <hint> <commitment>` (`mls/core/src/hint.rs`): a tag, a version, the hint and the author's 16-byte commitment, zeros for none ([Asking for a message again](sealed-messages.md#asking-for-a-message-again)). A receiver reads a hint from any `authenticated_data` starting `0x70 0x01` and a hint value in the table below, whatever follows, and a commitment from the next 16 bytes when present and not all zero. Anything else is "no hint", including the `0x63 0x01` (and 16 zero bytes) of every call signal on the MLS lane ([The two lanes](calls.md#the-two-lanes)).

| Hint | Value | Meaning for a receiver that cannot open the message |
|---|---|---|
| default | 0 | Show the loss now. Ask for nothing. |
| resendable | 1 | Hide the loss, ask the sender's device for the message again, and show the loss only if no answer comes. |
| implicit | 2 | Count the loss and show nothing. |
| resendable lane | 3 | As resendable, for a reaction, an edit or a delete; only a resent lane frame answers it. |

The hint and commitment are readable without a key (`peek_message`) and authenticated once the message opens ([The content hint is read before the message is authenticated](#security-considerations)). The delivery service never sees them, since every message travels inside a mailbox envelope. Which hint each payload uses is in [Content hints](sealed-messages.md#content-hints).

## The leaf credential is a Peachy device credential

Every leaf carries an MLS `BasicCredential` whose `identity` bytes are a Peachy device credential token: the ASCII string `pdc1.<payload>.<signature>`, specified in [identity](identity.md), or a bot's `pdc3` ([The bot credential](bots.md#the-bot-credential)). The MLS layer checks it (`mls/core/src/identity.rs`, `mls/core/src/credential.rs`) as follows.

Another MLS credential type is `wrong_credential_type`; then, in order, the first failure names the rejection:

1. Parse. The token is at most 8192 bytes. A payload whose `v` is not `1` (`3` for a `pdc3`) is `unsupported_version`. The payload is JSON with exactly the keys `v`, `kid`, `actor_id`, `device_id`, `device_key`, `account_key`, `account_sig`, `iat`, `exp` (a `pdc3` adds `kind`). Unknown keys are refused. The token must be the canonical spelling of its fields, with a `kid` of 8 lowercase hex characters ([Format](identity.md#format)); any other spelling is `malformed`.
2. `kid` must name a trusted server key.
3. Ed25519 `verify_strict` over the payload bytes exactly as they arrived.
4. Expiry. `exp` is exclusive. See the grace rule below.
5. Not-before. `iat` may be at most 60 seconds in the future (`CLOCK_SKEW_SECONDS`).
6. Plausible lifetime. `iat` must not be after `exp`, and `exp - iat` must be at most 31 days.
7. The leaf's signature key MUST equal `device_key`, compared as 32 raw bytes. This binds the MLS leaf to the device.
8. The account certificate (`account_key`, `account_sig`) must verify. A credential without one is `not_approved`.

### Rejection codes

These numbers are stable across all bindings (`CredentialRejection` in `mls/core/src/error.rs`):

| Code | Name |
|---|---|
| 1 | `malformed` |
| 2 | `unknown_kid` |
| 3 | `bad_signature` |
| 4 | `expired` |
| 5 | `not_yet_valid` |
| 6 | `leaf_key_mismatch` |
| 7 | `unsupported_version` |
| 8 | `wrong_credential_type` |
| 9 | reserved, never reused |
| 10 | `implausible_lifetime` |
| 11 | `account_signature` |
| 12 | `not_approved` |
| 13 | `not_own_account_key` |
| 14 | `not_in_log`: key transparency, `REQUIRE` mode only. A proven mismatch: the account is closed, or its key was replaced after this device verified the claimed key. An unverified key is seated |
| 15 | `log_fault`: reserved; no door produces it |

A client is held to the account key its device holds (`own_account_identity`, the identity key derived from that account key): it refuses to open on, or to install, a credential certified under any other key, as `not_own_account_key`, and keeps the credential it had. A client given no key refuses every certified credential the same way and runs only uncertified ([Verifying a credential](identity.md#verifying-a-credential)).

### Trusted server keys

A client is constructed with the server's published credential keys, narrowed to those its build carries, as JSON:

```json
{"enabled": true, "keys": [{"kid": "fe812c12", "publicKey": "<base64>", "current": true, "use": "device"}]}
```

- `publicKey` is a raw 32-byte Ed25519 key in standard base64 with padding.
- A key whose `use` is present and not `"device"` is dropped; no `use` means a device key.
- The list holds the current key and every previous key still vouching for live credentials. A client MUST narrow it with `server_keys_pinned_json` to the keys its build carries before handing it to the core, which then trusts every key in it, current or previous ([The trusted server keys](identity.md#the-trusted-server-keys)).

Where a client fetches this list is in [identity](identity.md).

### Time rules

| Constant | Value | Use |
|---|---|---|
| `CLOCK_SKEW_SECONDS` | 60 | Allowed future `iat`. |
| `CREDENTIAL_REFRESH_WINDOW_SECONDS` | 10 days | A device renews its own leaf when its credential has less than this left. |
| `EXPIRED_LEAF_GRACE_SECONDS` | 56 days | How long after `exp` a seated leaf still identifies its sender. |
| `RENEWAL_CUTOFF_MARGIN_SECONDS` | 1 day | Margin used by the tree clock bound. |
| Credential lifetime | 30 to 31 days | What the issuer mints. A verifier refuses more than 31 days. |
| `MAX_TREE_CLOCK_JUMP_SECONDS` | 85 days | How far one commit may move the tree clock. |
| `MAX_RECEIVED_IAT_LEAD_SECONDS` | 2 days | How far past the receiver's own clock a leaf in a commit may claim its `iat`. |

Two clocks judge leaves:

- **Application messages** are judged on the receiver's wall clock; a leaf expired up to 56 days ago still identifies its sender. A message from a device its account signed out, when the receiver holds that signature, is judged on the delivery service's receive time ([A revoked leaf's messages](identity.md#a-revoked-leafs-messages)).
- **Proposals and commits** are judged on the **tree clock**: the latest `iat` among the group's person leaves, plus any leaves the commit introduces. A commit that would move the tree clock by more than 85 days is refused, and so is one bringing in a leaf whose `iat` is more than 2 days past the receiver's own clock.

A member whose own leaf has lapsed past the grace may commit only a renewal of that leaf.

## Group policy

Policy runs on every member's device before it merges a commit, and the server cannot read it (except in the store-review login's demo conversations, [Metadata](metadata.md#what-the-server-never-holds)). The server checks only a governed group's commit stamps ([Commit stamps](delivery.md#commit-stamps)) and a bot's commits ([Bot accounts](bots.md#bot-accounts), [Throttling](bots.md#throttling)). Two layers judge each commit: the proposal rules, then the group's own policy.

### The proposal rules

`mls/core/src/rules.rs` decides which senders may send which proposals, checking the sender before the kind.

| Sender | Code |
|---|---|
| member | 1 |
| external | 2 |
| new_member_proposal | 3 |
| new_member_commit | 4 |

| Proposal | Code | Rule |
|---|---|---|
| add | 1 | From a member: allowed (still subject to group policy). |
| update | 2 | Allowed only for the sender's own leaf. |
| remove | 3 | From a member: allowed (still subject to group policy). |
| psk | 4 | Refused. |
| reinit | 5 | Refused. |
| external_init | 6 | Refused. |
| group_context_extensions | 7 | Allowed only if the only change is `peachy_group_meta`. |
| self_remove | 8 | Refused. A leave is a Remove by reference instead (below). |
| unrecognised | 9 | Refused. |

External senders and joins but a resync are refused; of a commit's proposals the first denial wins.

Every proposal travels inline in its maker's commit, except three a member sends for another to commit, each judged as its proposer's: a **leave** (a Remove of a leaf of the proposer's own person, `removesOwnLeaf` in the fixture; [Leaving](sealed-messages.md#leaving)), an **Update** of its own leaf (`propose_update`) and an **Add** of its own person's new device (`propose_add`). In a governed group a member may instead commit the last two itself, own-scope ([Own-scope commits](delivery.md#own-scope-commits)), and proposes no add of anybody else ([In an admin-run group only admins add](bots.md#in-an-admin-run-group-only-admins-add)). Any other proposal by reference is refused (`proposal_by_reference`), after the sender check and before the kind, never stored, and a commit naming one is refused whole. A committer MUST NOT include any other queued proposal. The message door keeps only those three (`Incoming::ProposalQueued`).

Deny reasons, stable across bindings:

| Code | Reason |
|---|---|
| 1 | `external_join` |
| 2 | `external_sender` |
| 3 | `non_member_proposal` |
| 4 | `psk_unsupported` |
| 5 | `reinit_unsupported` |
| 6 | `group_context_extensions_unsupported` |
| 7 | `self_remove_unsupported` |
| 8 | `update_of_another_leaf` |
| 9 | `unrecognised_proposal` |
| 10 to 15 | reserved, never reused |
| 16 | `add_needs_admin` |
| 17 | `remove_needs_admin` |
| 18 | `meta_needs_admin` |
| 19 | `acp_needs_admin` |
| 20 | `policy_needs_admin` |
| 21 | `meta_unreadable` |
| 22 | `add_banned` |
| 23 | `proposal_by_reference` |
| 24 | `account_key_conflict` |
| 25 | `bot_meta_needs_adder` |
| 26 | `bot_entry_mismatch` |
| 27 | `member_set_not_own` (retired: no rule returns it) |
| 28 | `bot_seated_when_disallowed` |
| 29 | `no_admin_left` |
| 30 | `rejoin_needs_admin` |
| 32 | `commit_needs_admin` |
| 33 | `stamp_keys_invalid` |
| 34 | `admin_needs_stamp_key` |
| 35 | `event_state_invalid` ([The rules](events.md#the-rules)) |

Code 24 is the account-key rule ([One account key per person](identity.md#one-account-key-per-person)). Codes 29 and 32 to 34 are a governed group's last admin, committer and stamp keys ([The group's policy](#the-groups-policy)). Code 30 refuses a Welcome back into a governed group from anyone not in `adm` of the state kept ([A commit the policy refuses](delivery.md#a-commit-the-policy-refuses)). Code 31 is retired. Codes 25 to 28 are the bot rules ([The core's bot rules](bots.md#the-cores-bot-rules)), the `bot/` and `capabilities/` cases of `mls/fixtures/rosters.json`; they fire only when the state before or after a commit holds a `pdc3` leaf or a bot key (`mls/core/tests/bot_rules_inert.rs`, `mls/fixtures/pre-bots-reader.json`).

### The group's policy

`mls/core/src/policy.rs` reads these keys of the group meta JSON:

| Key | Type | Meaning |
|---|---|---|
| `adm` | array of actor ids (lowercase hyphenated UUIDs), at most 64 | The group's admins. A group whose `adm`, `pol`, `lk` and `ban` all read is a **policy group**. |
| `pol` | object `{"add", "meta", "acp", "rm"}`, each `"any"` or `"adm"` | Who may add, edit name/topic/photo/timer, change `acp`, and remove others. |
| `dm` | `true` | A direct chat ([Delivery](delivery.md#founding-a-conversation)). |
| `acp`, `n`, `t`, `a`, `dis` | any | AI-relay opt-out; name, topic, photo, disappearing timer. |
| `lk`, `ban` | object, array | `lk` is a community group's link key ([The community link's key](sealed-messages.md#the-community-links-key)), elsewhere out of scope with `ban`. A client MUST carry both over unchanged when it rewrites the meta. `lk` reads when absent or an object whose `k` and `r` are different 22-character base64url strings and whose `a` is `"any"`, `"adm"` or `"off"`; `ban` when absent or at most 100 distinct actor ids. |

Absent `pol` keys default to: `add` any, `meta` any, `acp` admins (any in a `dm` group), `rm` admins.

Each proposal is judged as its sender's (inline: the committer's), and the commit is refused whole if any share is. For the proposals of `sender`:

- A group with no meta (only a call link's group) is not judged.
- A prior meta never falls open. No `adm` names no admin, while its `pol`, `lk` and `ban` still read with their defaults, so nobody may remove somebody else (unless `pol.rm` is `any`) or change `adm`, `pol`, `dm`, `lk` or `ban`. A part that does not read is closed: `adm` names no admin, `pol` makes every rule `adm`, `lk` lets nobody in, `ban` makes every add of somebody else need an admin (and rewriting or dropping it is a change to `ban`). A meta that is not a JSON object names no admin, and every key of a new meta counts as changed. A receiver refuses what this rule refuses ([Every member enforces the policy](#security-considerations)).
- A sender whose leaf credential expired on the tree clock, or whose actor cannot be read, is unidentified: never an admin, owning no added or removed leaf, but free to do what any member may.
- An add of an actor in `ban` is refused, whoever commits.
- A remove and an add of the same seat (actor, device id and account identity key) in one commit is a **reseat**, allowed to anyone; anything else is judged half by half. The same device id under another device key is refused, by the adder (`replace_member`) and every receiver, as is a commit leaving two leaves under one device id.
- Adding one's own actor (a new device), removing one's own leaves, and removing a leaf whose credential no longer identifies anyone (even one inside its grace) is always allowed.
- A group is **governed** when its state has `pol.meta` of `adm`, a non-empty `adm`, and an `stk` of 1 to 64 entries `{a, k}`, each an admin in `adm` and their account's Ed25519 stamp key for the group, base64url ([Commit stamps](delivery.md#commit-stamps)). There only an admin commits (`commit_needs_admin`), except an **own-scope** commit, unstamped: a member's or bot's own leaf renewal, own account's devices and own resync join ([Own-scope commits](delivery.md#own-scope-commits)). A member leaves by proposal; `commits_here(group_id)` says whether a device commits or proposes. `stk` is computed, never written by hand: every leaf a device makes carries its person's stamp key (`peachy_stamp_key`, `0xF1B2`; a device seated from a key package renews at once), and every commit that sets the state writes `stk` as each admin's key, in `adm` order, as their leaves carry it ([The stamp keys are the leaves'](delivery.md#the-stamp-keys-are-the-leaves)). Any other `stk`, or none, is `stamp_keys_invalid`; making an admin of a person whose leaves carry no key is `admin_needs_stamp_key`.
- Any other add needs `pol.add`, unless the prior meta's `lk` has `a` of `any`, which lets any member add. Any other remove needs `pol.rm`, except that in a governed group removing a leaf of somebody `adm` names needs an admin whatever `pol.rm` says (`remove_needs_admin`).
- A governed group keeps an admin: where some admin held a leaf, a commit leaving no actor of `adm` holding one is refused whoever commits it (`no_admin_left`); the last admin names a successor first.
- A meta change must parse as strict JSON with no duplicate key at any depth, carry `v` of exactly 1, keep a non-empty `adm` of at most 64 entries (or none, only where the prior meta had none), and keep `pol`, `lk` and `ban` readable, or it is `meta_unreadable`. Changing `adm`, `pol`, `dm`, `lk` or `ban` needs an admin; `acp` needs `pol.acp`; `n`, `t`, `a` or `dis` need `pol.meta`. Under `pol.meta` of `adm` every other key needs an admin, `v` and unknown keys included, except `inv` (an invitation's answer, at most 512 bytes of JSON), `dir` and `xdir`: a member may only append `dir` entries for groups not listed (no `au`, a readable `ra` if any), keeping the rest in order and `dir` within 40 entries and 8 KiB of JSON, and a `dir` or `xdir` entry whose `ra` (the listed group's admins, 1 to 64 distinct actor ids) names the sender may have its `k`, `n`, `t` and `ra` changed. The prior meta is read leniently. The value is at most 16,384 bytes, or 65,536 for a community's own group in the long form (`cg` with `dl` of `true`, [A long directory](sealed-messages.md#a-long-directory)); a receiver holds a commit to that cap and nothing else about the directory's length. The writer also keeps `dir` to 40 entries, or 200 in the long form (`check_directory_form`).

After the policy, every commit is judged by the account-key rule ([One account key per person](identity.md#one-account-key-per-person)), refused as `account_key_conflict`.

A committing client runs the same checks before it submits, and the core clears a commit its peers would refuse. Every honest member refuses a modified client's commit that breaks the policy, and the group cannot advance past that epoch.

### Golden rules fixture

`mls/fixtures/rules.json` pins the proposal rules: 66 cases across `evaluate` (one proposal), `evaluateAll` (a commit's, first denial wins) and `evaluateCommitSender`, exhaustive over sender and proposal kinds and reaching every deny reason, each with its `reasonCode` and a `why`. A proposal may carry `byReference: true` (default false, inline). A Remove may carry `removesOwnLeaf: true`; with `byReference` that is a leave.

`mls/fixtures/rosters.json` pins the group policy and the account-key rule (kind `"roster"`), with group handles and envelope sealing ([delivery](delivery.md)):

- `judge`: leaves by actor id or `{actor, device, accountKey}`; `kept` (leaves left in place) and `reader` (the judge's seat) feed the account-key rule; `received: true` judges as a receiver; a `committer` with an `accountKey` touching only its account's leaves is own-scope (`is_own_scope`).
- `judgeRejoin`: a Welcome into a group the device knew (`judge_rejoin_welcome`): `priorMeta` the state it kept, `sender` the Welcome's signer, `stranded` whether a refused commit stranded it.
- `judgeResync`: an external commit by a new device (`judge_resync`): `priorMeta`, `sender` the joining leaf, `kept` the tree before and `removed` the leaves it removes.

A new implementation SHOULD replay both tables before talking to a real group. See [The fixture door](#the-fixture-door).

### Golden credential fixture

`mls/fixtures/credentials.json` (kind `"credential"`) pins the checks through `validateToken`, `validateCredential` (with a leaf key), `validateMember`, `validateOwn` (against `heldAccountKey`) and `judgeMessage`. `judgeMessage` judges an application message's sender: `validateMember` without the expiry, then the message rule on `receivedAt` (the second the delivery service received it), `revokedBy` (an account key whose revocation of the device key the reader holds) with `revokedAt` (absent is unknown), and `treeClock` (of the sealing epoch when the group is in it now; absent for a past epoch). It answers an acceptance (`"lapsed": true` inside the grace), `expired` ([A lapsed leaf's new messages](identity.md#a-lapsed-leafs-new-messages)) or `{"decision": "revoked"}`. Cases mint tokens from 32-byte hex seeds and fix the clock with `nowUnix`; an accepted verdict carries `actorId`, `deviceId`, `kid` and `expiresAt`. Every rejection code is reached, and two-failure tokens pin the check order.

## The commit lifecycle

The core never applies its own commit by itself. Every operation that changes the tree stages a commit and returns it; the client submits it ([delivery](delivery.md)) and tells the core the outcome.

1. **Stage.** One of `add_member`, `add_members`, `remove_member`, `replace_member`, `self_update`, `set_group_meta`, `refresh_credential` or `commit_proposals`. Each carries exactly its own change, inline, except `commit_proposals`, which names by reference every kept leave not of its own person, every kept Update of another member's own leaf and every kept Add of a proposer's own new device they may make, and nothing else (`None` when there is none); its commit carries the proposal messages it names ([The carried commit](delivery.md#the-carried-commit)), and its Welcome goes to the devices `staged_joiners` names. `propose_leave`, `propose_update`, `propose_add` and `begin_leave` stage nothing but return the proposals to send; `begin_leave` keeps the group as a leaving stub that `follow_leave` takes each commit of ([Leaving](sealed-messages.md#leaving)).

   **A key package seats once** (RFC 9420 §16.8). Every commit a device merges, its own or another's, notes the KeyPackageRefs it seats in that group, kept 25 hours (`SPENT_KEY_PACKAGE_SECONDS`: a seat ask's proof holds 24); `add_member`, `add_members`, `add_member_for_ask`, `replace_member`, the reseat and `propose_add` refuse a noted package with `INVALID_ARGUMENT` ("a key package seats once"), and `commit_proposals` leaves a proposed Add of one out of its commit, as it leaves out every other proposal it would not commit. Only the device building a commit or a proposal reads its notes; merging a commit, judging it and opening a Welcome never do, so devices whose notes differ (one seated after the first seat, one whose copy of the group was replaced, a client that keeps no notes) merge exactly the same commits and the rule cannot split a group. A last-resort package is neither noted nor refused: §16.8 lets it be used again, and a removed device with no other published is seated back through it. Its device forgot the private key when the first Welcome opened, so a second seat from it is a leaf nobody holds: the replay of a seat ask after its asker left ([Encrypted events](events.md#governed-by-its-hosts)).

   `remove_member` names the leaf by index and tree signature key from one roster entry (`RosterEntry::leaf_key`; `out_leaf_key` of `peachy_mls_group_member`, `leafKey` in wasm), and refuses with `NoSuchMember` if the key no longer matches.

   **The stamp.** Before submitting, the client asks `commit_stamp(group_id, submitted)` (`submitted`: the bytes `SubmitCommit` carries) for the stamp, plus the handle's new set when the commit changes `stk` or is a governed group's first; none where no stamp key is named before or after, and `commit_needs_admin` for a key the signing set lacks. The key derives from the account key (`set_account_key`, handed in after every start) and the group id; `stamp_key_entry(group_id)` answers its `stk` entry, and `link_stamp` stamps a group link change.

   A stage returns a `CommitBundle`: the commit (an `MLSMessage`), an optional Welcome, and the epoch it produces (current epoch + 1; the build epoch is `epoch()`); its outcome names who left (`CommitOutcome::left`, sorted actor ids). A group holds at most one staged commit.
2. **Submit** the commit to the delivery service.
3. **Merge or discard.**
   - Accepted: call `merge_pending_commit`. The group moves to the new epoch. It is an error to merge with nothing staged.
   - Refused (for example, another device won the epoch): call `clear_pending_commit`, process the winning commit, and try again if still needed. Clearing with nothing staged is safe.

No store transaction spans the request to the delivery service: the stage is committed before it returns, and the merge or clear is a write of its own. A client SHOULD merge as soon as the delivery service answers.

### A commit saved across a restart

A client that opens a store and finds a commit staged does not know whether the delivery service took it, so the open keeps it, writes nothing, and marks it saved (`has_saved_commit(group_id)`). The core stores the SHA-256 of every staged commit (namespace `staged_commit`) until its merge or clear, since the author cannot open its own echo.

The app that owns the store settles a saved commit before processing anything for the group, reading the head and calling `settle_saved_commit(group_id, head_epoch, head_verifier)`:

- **Merged** (1): the head is at the commit's epoch with the send-key verifier the commit produces.
- **Cleared** (2): the head is at or below the group's epoch, or at the commit's epoch with another verifier.
- **Waiting** (3): the head is past the commit's epoch. The client reads the verifier logged at the commit's epoch ([FetchVerifierAt](delivery.md#fetchverifierat)) and settles again with it (its own merges, any other clears, no row proves nothing): the recovery driver's `SETTLE_FIRST` step ([Group recovery](#group-recovery)). Waiting for the echo instead can leave the commit saved for good, every later commit and message refused with `STALE_COPY`.

A client that cannot read the head settles and processes nothing for the group and never rejoins while the verdict is unknown. A saved commit refuses what a staged one refuses (sealing, staging another); `merge_pending_commit` refuses it with `SETTLE_FIRST`, and `clear_pending_commit` leaves it. `forget_group`, `join_contested_welcome` and a Welcome replacing the held group refuse with `SETTLE_FIRST` (19). `settle_saved_commit` with no saved commit is `INVALID_ARGUMENT`. Only the app settles; a notification extension on the same store leaves the commit alone.

### Staging and joining

- `add_member` takes an `MLSMessage`-wrapped KeyPackage whose credential passes the checks above, certified.
- `replace_member` swaps a leaf for a fresh key package of the same actor, device and account key in one commit; never the committer's own or an unidentified leaf.
- `refresh_credential` is a self-update with an update path and no proposals, carrying the current credential ([Periodic leaf rotation](#periodic-leaf-rotation)).
- `create_group` refuses an empty or duplicate group id and an uncertified device.
- `join_from_welcome` takes only a padded Welcome frame ([The padded Welcome frame](delivery.md#the-padded-welcome-frame)): version 1 for an add and 2 for a reseat, or 3 and 4 with key transparency proofs for joiners that list `0xF1B6`. `welcome_group(welcome)` reads a frame's group id and epoch without taking it, refusing (and spending the key package) as the doors do.
- The apps take every Welcome through `join_from_welcome_at_head(welcome, head_epoch, head_verifier)`, or below the head `join_from_welcome_at_head_logged(welcome, head_epoch, head_verifier, logged_verifier, kept_from)` ([FetchVerifierAt](delivery.md#fetchverifierat); no floor is `PEACHY_MLS_NO_FLOOR` in C, null in the bindings). `join_from_welcome` reads no head, so its seat is unconfirmed; into a group the device is active in it keeps the contested Welcome (`contested_welcome_group_id`) for `join_contested_welcome(head_epoch, head_verifier)`.
- Every Welcome door applies the expired-leaf grace, refuses with `POLICY` (`account_key_conflict`) a tree holding this device's person under another account key or one person under two, records the signer (`welcome_sender`), and refuses with `ALREADY_A_MEMBER` a Welcome at or below the epoch mark or to a used last-resort seat, spending the key package on every outcome but `join_from_welcome_at_head`'s `SETTLE_FIRST` ([Welcome semantics](delivery.md#welcome-semantics), [Two seats under one group id](delivery.md#two-seats-under-one-group-id)). A seat no head or log answer places names no `dropped_devices`.
- `confirm_head(group_id, head_epoch, head_verifier)`: a copy at the head is **confirmed**, and **lapses** at the head's epoch under another send key. An unconfirmed copy is confirmed by a matching head at one of its last 64 epochs (or its seating head) and **contested** by a mismatch or 16 own commits refused in a row. An own merge confirms; `create_group` founds confirmed.
- A Welcome signed by a forgotten own device (by id or any key it held) is `WELCOME_FROM_OUTSIDER`, as is one into a group this device knew whose signer does not identify. Any other Welcome into a known group leaves a **rejoin report** ([A Welcome into a group this device knew](delivery.md#a-welcome-into-a-group-this-device-knew)): `peek_rejoin_report(group_id, now_ms)` returns the oldest, fixing `drawn_at_ms` at the first peek (`now_ms`, or the millisecond after the last report's `line_span` of 4 plus one per person added or gone, kept as `rejoin_draw_floor`); `drop_rejoin_report(group_id, id)` removes it by its random nonzero `id`; `take_rejoin_report(group_id)` does both, answering `id` 0. Fields: `readded_by_untrusted`, `admins_changed`, `added_actors`, `departed_actors`, `dropped_devices`, `contested`. Past 32 waiting (`REJOIN_REPORTS_KEPT`), a new report folds into the newest.

### Receiving

- `process_message(group_id, message)` and `process_commit(group_id, message)` return `application` (plaintext and sender), `proposal` (one the message door keeps, `Incoming::ProposalQueued`, [The proposal rules](#the-proposal-rules)), `commit` (`removed_self` and the new epoch) or `echo` (the device's own message).
- `is_behind(group_id, epoch)` is true when the local epoch is lower than `epoch`; after a complete drain a client passes the head's epoch ([delivery](delivery.md#the-client-contract-on-behind_retention)).
- `NOT_FROM_A_MEMBER`: a verified message at a past epoch from a leaf no longer in the tree, or from a device whose signed revocation this device holds (kept by `stale_leaf_removable`) unless its receipt is placed before it. `process_message_received_at(group_id, message, received_at)` takes the envelope's `received_at`; `process_message` passes 0, unknown, which counts as after ([A revoked leaf's messages](identity.md#a-revoked-leafs-messages)).
- A lapsed sender's NEW message (received at or after its `exp`, or sealed in the current epoch at or past it on the tree clock) is `EXPIRED` ([A lapsed leaf's new messages](identity.md#a-lapsed-leafs-new-messages)). `encrypt` refuses with `EXPIRED` once the leaf's `exp` is at or before the tree clock, or within 60 seconds of the device's clock (`CLOCK_SKEW_SECONDS`).
- The exact bytes of a message already opened are `DUPLICATE` (recorded under `opened` in the write that spends its key, the last 4096 per group, `OPENED_KEPT`). Processing is all or nothing: any refusal rolls back every write, so a forged copy cannot burn the real message's key. A spent key (OpenMLS's `SecretReuseError`) the record does not hold is `MLS` ([Replays](delivery.md#security-considerations)).
- `process_message_as(group_id, message, envelope_id)` also keeps the opened result under `opened_content` in the same write, answering a re-handed envelope from it; `release_opened(envelope_id)` and `release_opened_all(envelope_ids)` drop it once the client's copy is stored ([An envelope left for the next drain](delivery.md#fetchmailbox-and-ackmailbox)). Records older than 30 days, and the oldest past 1000, are pruned.
- `commit_strands(group_id, message)`, asked after the commit door refused an entry, is true exactly when it is the commit at this device's epoch the door refused last and it opened and verified first: the device must rejoin ([delivery](delivery.md#a-commit-this-device-cannot-apply)); else the client reads the head. `refused_committer(group_id, message)`, under the same condition, names its committer's leaf index, and the bot's actor id for a `pdc3` leaf, so a client stops a bot only for its own refused commit ([Stopping a bot](bots.md#stopping-a-bot)).
- `forget_group` drops the group's state, keeping for a Welcome back its roster (people and account keys) and, for a copy a head once matched, its group state; a confirmed copy also raises the epoch mark. A roster no head matched is `remembered_unvouched`; a copy removed with its person keeps nothing. `forget_remembered_roster` drops all but the epoch mark.
- `verify_join_request(group_id, actor_id, device_id, proof, key_package, pending_actors)` judges a signed seat ask: the asker's person must hold a leaf here, be this device's person, or be in `pending_actors` (the caller's own invitations, never read off the ask), else verdict 7, `not_a_member`, as for an own-person ask from a forgotten or unnamed device. `pending_actors` is ignored for a person seen leaving, until they hold a leaf again or `forget_remembered_roster` runs.
- `add_members(group_id, key_packages)` adds a batch (at least one, fewer than a founding's seats) in one commit in random leaf order, each checked as `add_member` checks it; any refusal refuses the batch (`INVALID_ARGUMENT` naming the index).
- `add_member_for_ask(group_id, key_package, pending_actors)` re-judges an accepted seat ask under the write lock (`INVALID_ARGUMENT` naming the verdict unless still `accepted`).
- `verify_admitted_join_request(group_id, actor_id, device_id, proof, key_package)` skips the membership check, for a person admitted by this device's own rule (an open group's join inbox, an approved link); never a rejoin.

### Group recovery

For a copy behind the head with nothing to carry it up, or forked, the core
decides when to forget the group and ask back in; the client reads the head
and sends the seat ask.

- `recovery_begin(group_id)` snapshots the copy's epoch, verifier and last
  complete drain, and answers `READ_HEAD` (11) or `NO_COPY` (9).
- `recovery_judge(group_id, kind, head, fresh, now_ms)` judges that head
  (`None` when the server holds none) and answers the step. `kind` is
  `CHECK` (0), `SEALED_AHEAD` (1, a `STALE_COPY` refusal) or `LOST` (2, a
  lost mailbox); `fresh`: the read began after the begin. The head goes to
  `confirm_head`, and the read is noted (`note_head_read`) outside a fork
  backoff.
- `recovery_read_due(group_id, sealed_ahead, now_ms)`: whether unopened
  messages owe a head read now (one a minute per group, or sooner for one
  sealed past the copy).
- `recovery_drain_complete(started_at_ms, evidence, now_ms)`: a mailbox
  drain ran to the end; answers the groups owed a second read. When a drain
  that is evidence began is also kept in the store, for
  [the seal gate](#the-seal-gate).
- `recovery_note_as_of(group_id, as_of_ms)`: the delivery service's time of
  the head read about to be judged (the `as_of` of its
  [FetchConversationHead](delivery.md#fetchconversationhead) answer), given
  between the begin and the judge. The judge keeps its reading for the seal
  gate with that time. A read that carried none does not call it.

The steps (`PEACHY_MLS_RECOVERY_*`):

| # | Step | The client |
|---|---|---|
| 0 | `IN_STEP` | does nothing |
| 1 | `BEHIND` | lets the mailbox catch the copy up |
| 2 | `ROLLED_BACK` | keeps the copy |
| 5, 6, 7 | `REJOIN_FORKED`, `REJOIN_STUCK`, `REJOIN_LOST` | forgets the group and asks back in ([Rejoin with a sealed seat ask](delivery.md#rejoin-with-a-sealed-seat-ask)) |
| 8 | `BACKOFF` | waits: a fork rejoin of the group is too recent |
| 9 | `NO_COPY` | does nothing |
| 10 | `READ_AGAIN` | reads the head again, fresh, and judges again |
| 11 | `READ_HEAD` | reads the head, then judges |
| 12 | `SETTLE_FIRST` | settles the saved commit by the verifier logged at the copy's epoch plus one ([FetchVerifierAt](delivery.md#fetchverifierat)), then begins again |
| 13 | `HOLD` | keeps the copy, answers from it and asks: a governed group's copy stuck behind ([Holding a copy](delivery.md#holding-a-copy)) |

The rules are [A commit the server refuses](delivery.md#a-commit-the-server-refuses)
and [Retention](delivery.md#retention). Steps 3 and 4 are retired, never
reused. A fork at the copy's own epoch shows only in the verifier, so the
head's verifier is always compared. Counts are kept in memory, per client.

**The stuck rule has two forms.** A copy that reads `behind` at one epoch is
stranded when a complete mailbox drain began after the reading before it, or
after three readings over five minutes. A core handed the remote flag
`sealed.strand_on_evidence` as on ([Remote flags](#remote-flags)) drops the
second: only a complete drain that began after the reading before strands
the copy, and time and count alone never do, so a copy catching up through a
long drain is not forgotten for being slow. The core reads the flag at each
judging; both forms keep the same counts. A read made over a message sealed
past the copy's epoch (`SEALED_AHEAD`) strands on that one reading under
either form. The `stuckBehindOnEvidence` and `sealedAhead` tables of
[commit-refusal.json](formats.md#commit-refusaljson) pin both.

### The sent record

A device whose copy fell behind the head seals messages nobody else can
open. The core keeps what a device needs to tell, later, which of its own
messages those were (`mls/core/src/sent.rs`). No door re-sends from it,
and nothing a peer or the delivery service sees changes. A
record holds a frame id, an epoch, times and a state, never words. The
record's write shares the seal's store write, and whatever goes wrong in the
bookkeeping is logged and never fails the seal; only a step the store itself
refuses loses that write, as it would for the ratchet beside it
([Storage layout](#storage-layout)).

- **One record per transcript message** this device seals with hint 1
  ([Content hint](#content-hint)), keyed by the group and the frame's own id
  (`i`, lowercased), written in the seal's own store write: the epoch the
  FIRST sealing used, when it was sealed, the delivery service's receive time
  once noted, when it ends, and a state (`unverified`, `clean`, `suspect`,
  `resent`, `done`). A second sealing of the frame (a retry) changes nothing:
  a repeated retry key is answered with the first envelope
  ([Idempotency](delivery.md#idempotency)). Lane frames are not recorded.
- **Per group, the receive time of the last 64 commits** the copy applied,
  by the epoch each led to; the first time noted for an epoch stands. A
  commit that no record of the group sits below (no record at an epoch
  under the one it led to) is not kept: its time would judge nothing, and a
  group the device never sends in grows no row. A record is sealed at the
  epoch the copy holds, so one sealed later never needs a time skipped
  before it.
- **Per group, the confirmed epoch:** the highest epoch at which
  `recovery_judge` found the head naming this copy's own verifier.

The doors (C `peachy_mls_group_*`):

- `sent_note_answer(group_id, frame_id, server_at_ms, until_ms)`: the answer
  to the send. The receive time is kept only when the record has none;
  `until_ms` (the chat's timer) ends the record, never later than 14 days
  after the first time the core has for it. Zero or less: not given.
- `commit_time_note(group_id, epoch_after, received_at_ms)`: a commit's
  receive time, from its mailbox envelope or, for this device's own, from
  the submit's answer ([SubmitCommit](delivery.md#submitcommit)).
- `sent_note_in_step(group_id, epoch, read_began_at_ms)`: when the head
  reading that confirmed the copy at `epoch` began. Kept only at the
  confirmed epoch. A client that gave the read's time to
  `recovery_note_as_of` need not call it: the judge did.
- `sent_judge(group_id, now_ms)`: judge the group's records, and drop the
  ones past their end.
- `sent_due(group_id, now_ms)`: the frame ids of the suspect records not
  past their end, oldest first, at most 100. `sent_record(group_id,
  frame_id)`: one record, as JSON.
- `sent_forget(group_id, frame_id)`: the message was deleted or expired
  here. `sent_note_resent(group_id, frame_id)`: counts a re-send of a
  suspect record, done at 3.

**Judging.** Times are the delivery service's, whole seconds, and a tie is
suspect. With `e` the record's epoch, `t` its receive time and `c` the
receive time of the commit that led to `e + 1`:

1. `t` and `c` known: clean when `c > t`, else suspect.
2. Else a confirmed head reading at exactly `e` that began at least 120
   seconds after `t`: clean. A commit carries the time its transaction on
   the delivery service began and is seen by a head read only once the
   transaction ends, so a reading sooner than that after `t` may have missed
   a commit stamped at or before `t` (the margin is the one
   [FetchConversationHead](delivery.md#fetchconversationhead) reads moved
   heads with). A reading at a newer epoch says nothing of an older record.
3. Else the copy past `e` (for a group not held, the last epoch its copy
   held): suspect. That covers a commit time never noted or no longer kept,
   and a record whose receive time never arrived.
4. Else unverified.

On a rejoin step of `recovery_judge`, before the client forgets the group:
`REJOIN_STUCK` and `REJOIN_LOST` make an unverified record at the abandoned
epoch suspect; `REJOIN_FORKED` makes every unverified or clean record above
the confirmed epoch suspect, and with no confirmed epoch every record of the
group, since a forked copy's own commits carry receive times of their own.
Before it does, `REJOIN_FORKED` lowers the confirmed epoch to the last epoch
the copy can still share with the head's branch, when it is above it: the
head's own epoch when the head names the verifier this copy had there (the
copy ran ahead of it), else the epoch before the head's, and none at all
below epoch 0. Nothing a reading confirmed past that counts on the head's
branch, at this fork or a later one.
The rest are then judged as above. The step answered is unchanged. Suspect
is final.

**Bounds.** 2,000 records a device, the oldest dropped first (by receive
time, else seal time, then the order written). Records and commit times
outlive `forget_group`, since a rejoin is when they are judged, and go when
the person leaves the group for good (`forget_remembered_roster`). They are
stored under the `sent` namespace ([Storage layout](#storage-layout)), about
110 bytes a record and at most about 1 KB a group, and read by no open: a
SQLite store costs no memory for them until a door above runs; a wasm host's
store, read whole at open, holds at most about 220 KB of them.

`mls/fixtures/formats/redelivery.json` pins the rules
([redelivery.json](formats.md#redeliveryjson)).

### The seal gate

Before a person's send is sealed, a client can ask the core whether the copy
it would seal with is level with the group's head (`mls/core/src/seal_gate.rs`).
The gate reads no head and holds nothing. It answers from two things the
recovery driver keeps in the store, and the client acts on the answer.

**What is kept.**

- **Per group, the last judged reading:** the epoch and verifier of the copy
  `recovery_judge` judged, what the head said of it (`in step`: the head
  named that copy's own verifier at its epoch; `behind`: the head was ahead
  of a copy that is kept), the delivery service's time of the head read when
  the client gave one (`recovery_note_as_of`), and when the last complete
  mailbox drain known at the start of that read began. A head that proves
  nothing (none, or one with no verifier) leaves an in-step reading as it is
  and drops a `behind` one. A reading that repeats the one kept, at a time
  under 30 seconds later, is not written again. It goes when the copy is
  forgotten.
- **Per device, when the last complete mailbox drain began**, from
  `recovery_drain_complete`, so a process that never drains reads it.

A reading speaks only for a copy at its own epoch under its own verifier.

**The doors** (C `peachy_mls_group_*`):

- `seal_gate(group_id, now_ms, mailbox_quiet)`: the answer below. `now_ms`
  is the caller's estimate of the delivery service's time (its clock plus
  the skew it keeps), since a reading's time is the delivery service's.
  `mailbox_quiet`: the client knows the mailbox holds nothing for this
  device. Reads only. A group with no active copy answers `GO_UNVERIFIED`.
- `seal_gate_note_unmoved(group_id, as_of_ms)`: a head read that asked only
  for the heads moved since an earlier read (`moved_since`) ran to its last
  page at `as_of_ms`, asked from a time at or before the kept reading's own,
  and named no head for this group. An in-step reading for the copy as it
  is now, with a time of its own, is carried forward to that time. Answers
  whether one was kept; if not, the group's head must be read whole.

| # | Answer | What is kept for the copy as it is now | The client |
|---|---|---|---|
| 0 | `GO` | in step, read under 2 minutes before `now_ms` | seals |
| 1 | `GO_UNVERIFIED` | behind, and no complete drain is known at all | seals, and leaves the send's record unverified |
| 2 | `HOLD` | behind, and the mailbox is quiet; or behind, a complete drain was known when that read began, and none has begun since | does not seal yet: drains the mailbox and reads the group's head again, apart from the send, lets the recovery driver catch the copy up or strand it, then asks again |
| 3 | `READ_WANTED` | nothing, a reading for another epoch or verifier, an in-step reading that is older or has no time, or a behind reading with a complete drain begun since the one it knew of | waits a short, bounded time for a head read already in flight and asks again; then seals as for `GO_UNVERIFIED` |

Which drain a reading followed is settled by what the driver knew when the
read began, never by comparing the delivery service's clock with the
device's. Behind does not age: a head does not move back, so the reading
stands while the copy stays at its epoch. A sent record starts unverified
([The sent record](#the-sent-record)), so `GO_UNVERIFIED` needs no mark.

**The head read is never made at the send.** A signed-in head read beside a
sessionless send would link the two. A client reads when a person is about
to write (the app comes forward, a chat opens, the composer takes focus) and
whether or not anything is then sent. Marks, receipts and the other frames a
device sends on its own do not ask the gate.

`mls/fixtures/formats/seal-gate.json` pins the decision
([seal-gate.json](formats.md#seal-gatejson)).

### Governing a group

The rules of [A commit the policy refuses](delivery.md#a-commit-the-policy-refuses) are the core's. The roots door (`mls/core/src/roots.rs`, `evaluateRoots(json)`, C `peachy_mls_roots_evaluate`) answers, as JSON:

| Call | Answers |
|---|---|
| `governanceStep` | `governed`, `update` (re-found: at the head, a day after founding, for a community admin in `adm` with a key on a leaf and no admin's committing device seated), `waiting`, `mismatch` (the handle's set is not `stk`'s) or `none`. Inputs include `foundedAt`, `now` and `Client::governance_facts` (`commitsHere`, `keyOnLeaf`, `committers`, `committerDevices` `{a, d}`, through live leaves among `liveDevices`). |
| `mustNameAdminBeforeLeaving` | Whether an admin names another first (counting admins `stk` names with a committing device). |
| `stampSetHonored` | Whether the handle's set is `stk`'s. |
| `refoundingMeta`, `refoundingBotEntry`, `refoundingBatches` | The re-founded group (`prev` names the old), its bots, and who each step seats (at most 128 people a key-package fetch). |
| `honorRefounding` | Whether to follow a group naming the old one as `prev`: governed, its founder in the old `adm` and seated in the old tree under the account key the new tree names (`Client::refounding_facts`), every old admin kept, the new handle holding `stk`'s set. |
| `foundingCommitter` | `me`, the committer of a Welcome seating this device at epoch 1, or null (`foundedBy`; `seatedBy` is the `founder` judged above). |
| `directoryAsk`, `judgeDirectoryAsk`, `directoryAskStatus`, `parseDirectoryAsk`, `entryVersion`, `listingMoved` | Directory asks (below): the commit for one, its status (`landed`, `waiting`, `expired`, `refused`), whether a moved listing landed (a Reset closes the old inbox only then). |
| `suggestionAsk`, `parseSuggestionAsk`, `takeSuggestion`, `suggestionDue`, `suggestionClose`, `parseSuggestionClose` | Group suggestions (below). |
| `rejoinRecord`, `rejoinAsks`, `resyncAnswerRank` | The people a `chat` record names in `rejoin` (admins first, at most 16, not the account), the groups to ask back into, and the resync rank: by SHA-256 of "peachy resync rank v2" over the group, the asker device, the ask's proof and the actor ([Rejoin with a sealed seat ask](delivery.md#rejoin-with-a-sealed-seat-ask)), the first two answer at once, the next wait 20 seconds a rank while the asker has not landed, none past the eighth. |
| `moveChatRecord`, `moveListing`, `unlist`, `mayRelist`, `needsUpdatingFirst` | `chat` records after a move ([The account store](account-store.md)); a re-founded or removed group's directory entry; whether an order waits on a room being governed. |

A **directory ask**, `{"dra": {"e": <entry>, "x": true?, "v": <version>?, "f": <group>?, "at": <unix seconds>}}`, lives 7 days; `v` is the replaced entry's version (the first 16 bytes of SHA-256("peachy directory entry v1" ‖ the entry as compact JSON, keys sorted), base64url). Only a community admin lists or re-points (`f`); a room admin the entry's `ra` names changes `k`, `n` and `t`, `k` only where the judge holds the room (`groupMeta`). Names (1 to 100 scalars) and topics (at most 1,000 scalars and 4,000 bytes) carry no control, bidi, invisible or tag character; a new topic past 500 scalars or 1,000 bytes needs `longTopics` (`communities.long_topics`).

A **suggestion**, `{"sga": {"i": <id>, "n": <name>, "t": <topic>?, "at": <unix seconds>}}`, goes to the community group's admins only, at most 3 pending per member, resent daily or when the admins change, for 7 days. Its close, `{"sgc": {"i", "s": <suggester>, "d": "approved"|"declined", "g": <group>?}}`, goes to every device of the suggester and the admins but the closer's.

Bindings (wasm; C `peachy_mls_group_*`, `peachy_mls_guest_sign`, `peachy_mls_guest_host`, `peachy_mls_guest_sent`; signatures in `mls/cabi/include/peachy_mls.h`):

| Doors | What |
|---|---|
| `setAccountKey`, `stampKeyEntry`, `commitStamp`, `commitsHere`, `linkStamp`, `proposeUpdate`, `proposeAdd`, `commitProposals`, `commitProposalsWithout(groupId, deviceIds)`, `stagedJoiners`, `addMembers(groupId, keyPackages)` | [The commit lifecycle](#the-commit-lifecycle); `commitProposalsWithout` skips queued Adds of the devices named. |
| `resyncAnswer(groupId, keyPackage)`, `resyncAnswerRestored(groupId, keyPackage, restoreProof)`, `restoreProof(groupId)`, `resyncWant(groupId, people)`, `resyncAsksDue(nowMs)`, `resyncAsked(groupId, nowMs)`, `resyncOffer(groupId, answer, nowMs)`, `resyncJoin(groupId, headEpoch, headVerifier, nowMs)`, `resyncRefused(groupId, nowMs)`, `resyncConfirm(groupId, askerDevice)`, `resyncStatus(groupId)` | [A device back in by itself](delivery.md#a-device-back-in-by-itself); `resyncJoin` answers `"null"` when nothing joins. |
| `guestSign(json)` | Signs a guest order or link with this account and the signer certificate; `signers` says which signers of a set of copies this device proves, taking an optional `verified` (`verifiedKey`, `{actor id: account key hex}`) ([Guest orders](sealed-messages.md#guest-orders) step 5b). |
| `guestHost(json)` | The host book (steps 5a, 5b): copies held and judged, closes, whom rows name; takes `signers`' answer as `signerKeys`, `signerSearch` on `take` and `judge`, and answers `search` while a copy waits `signer-unproven`. |
| `guestSent(json)` | The sent book: own orders, which are due, what a settled copy shows, and `keysSeen`. |

### Exporter secrets

`export_secret(group_id, label, context, length)` is the RFC 9420 MLS-Exporter for the current epoch. The label MUST be non-empty, and the length MUST be 1 to 65535. `export_pending_secret` exports from the epoch a staged commit will produce. The exporter labels Peachy uses are specified where each one is used.

## Last-resort key packages

A device publishes one-time key packages and one **last-resort** key package (`PublishKeyPackages` with `last_resort` set), handed out only when the one-time pool is empty. It carries the RFC 9420 `last_resort` extension (`0x000A`), and the device keeps its private half after use.

| Constant | Value |
|---|---|
| `LAST_RESORT_ROTATION_INTERVAL_SECONDS` | 2 days |
| `LAST_RESORT_ARCHIVE_AGE_SECONDS` | 30 days |

Rules (`mls/core/src/group.rs`):

- `last_resort_rotation_due()` is true with no last-resort package or a newest one 2 days old or more; the client then mints one with `generate_last_resort_key_package_with_ref` and publishes it.
- Each mint keeps the newest and deletes the rest older than 30 days except the youngest of them, so a Welcome to a replaced package opens for at least 30 days.
- A leaf joined through the last-resort package is due for rotation at once, and the seat each such Welcome opened is recorded (`welcome_taken`) and refused again until the package is dropped.

Both mint calls return the package as an `MLSMessage` and its `KeyPackageRef`, `RefHash("MLS 1.0 KeyPackage Reference", KeyPackage)` over the bare KeyPackage. A device with no account certificate cannot mint (`not_approved`). Every mint is flushed before it returns; on wasm the host MUST await its `flush()` before publishing the package, since a lost key package is a Welcome no one can open. Key packages use the OpenMLS default lifetime, an hour before the device's now to 84 days after ([A KeyPackage's lifetime is checked by its adder](identity.md#a-keypackages-lifetime-is-checked-by-its-adder)).

## Periodic leaf rotation

MLS heals a compromised member only when it commits a new leaf (RFC 9420 section 16.6), so the core rotates each of the device's own leaves on a schedule.

| Constant | Value |
|---|---|
| `LEAF_ROTATION_INTERVAL_SECONDS` | 7 days |
| `LEAF_ROTATION_FRAME_BUDGET` | 250 |
| `ROUND_TRIP_ROTATION_MIN_SECONDS` | 10 minutes |

A leaf is **due** when any of these holds:

- It was put in the tree 7 days ago or more: the later of the device's own record (at creating, joining, or merging its own commit with an update path) and the credential's `iat`.
- The device has sealed 250 application messages on it.
- **The round trip.** The group seats exactly two people (by the leaves' actor ids), the device has opened an application message from the other person since the leaf was put in the tree, and the leaf is 10 minutes old or more. Opening one sets `peer_heard`, kept with the group; a new leaf clears it.

The 10-minute floor bounds the round trip to six rotations an hour per device. A leaf is never due while the device has a staged commit, or in a group where it is not active.

When a leaf is due, `leaf_credential_expiring` and `credential_refresh_due` answer true, and the client calls `refresh_credential` (a self-update with a fresh HPKE key and the current credential). A client asks at the moments [Refreshing a seated leaf](identity.md#refreshing-a-seated-leaf) names: before its next send into the group, and in one pass over every group when the app starts or returns to the foreground.

## Storage layout

The core keeps all state behind one key-value interface, `KvStore` in `mls/core/src/storage.rs`:

| Method | Contract |
|---|---|
| `get(key)` | The value, or none. |
| `put(key, value)` | Write. |
| `delete(key)` | Remove; a missing key is not an error. |
| `scan(prefix)` | Every pair whose key starts with `prefix`, in key byte order. |
| `flush()` | Make everything written so far durable, as one unit. |
| `rollback()` | Discard everything written since the last `flush` and release the write lock. Defaults to an error. |
| `erase_superseded()` | Remove from the medium what flushed operations replaced or deleted; `false` means "busy, retry at the next flush". Defaults to `true`. |
| `begin_write()` | Take the write lock until the next `flush`. Defaults to nothing. |
| `foreign_generation()` | Changes whenever another writer has committed since this connection last looked; `None` when the backend cannot tell ([A store two processes share](#a-store-two-processes-share)). |

The core flushes after every operation that changes state, a refusal after a write included, so a crash loses at most the last operation, whole (on wasm, durable once the host's `flush()` lands, [wasm binding](#wasm-binding)). No call returns with a store transaction open. Once a read or write of an operation fails, or an OpenMLS value does not decode, the operation is rolled back and the groups reloaded, so a retry starts clean (`mls/core/tests/store_fault_rollback.rs`). After every operation that replaces or deletes a secret the core calls `erase_superseded`, whose failure never fails the operation.

Opening a client over an existing store MUST only read it when nothing needs migrating or repairing (some platforms kill a suspended process holding a write lock on a shared database); repair is written at the tail of the open, under the lock, after reloading if another connection committed meanwhile.

The store is stamped with its schema version (`STORAGE_SCHEMA_VERSION`, currently `0x01`, the first byte of every key). A newer version is refused (`STORAGE`); an older one is re-stamped and its old keys are not read. Every key and value is laid out in `mls/core/STORAGE.md`.

A Peachy-owned value of the wrong length, or JSON that does not parse, reads as absent, except where absent would loosen a check: an unreadable `epoch_mark` reads as the highest epoch; a `head_confirmed` other than the one byte `0` or `2` as confirmed; an unreadable `last_resort` time as minted at second 0. An unreadable `remembered_roster` can make a Welcome back a new invitation, and an unreadable `rejoin_report` drops the reports not yet dropped.

The store holds every group secret this device has. A client MUST NOT let it be copied to another device or restored from a backup: a copy shares the leaf and reads everything until the original rotates.

### Backends

- **`MemoryKv`**: in memory, gone when the client is dropped.
- **`SqliteKv`** (feature `sqlite`): one table, `mls_kv (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID`, in WAL mode with `synchronous = FULL` and `checkpoint_fullfsync = ON`. Writes go into one transaction, which `flush` (or dropping the store) commits; an operation that writes group state opens it with the write lock taken. The library is SQLCipher with a raw key (no passphrase KDF), so the key MUST be 256 random bits:
  - 32-byte key: every page is AES-256 ciphertext, the header included.
  - 48-byte keyspec (32-byte key, 16-byte salt): the first 32 bytes stay a plaintext header, which some platforms need to keep a WAL database open while suspended.
  - No key (`SqliteKv::open`): plain SQLite, only in a build with `insecure-plaintext-store`, which no shipped archive turns on; the C door refuses a store path with no key.

  A wrong key fails as `STORAGE`. A cleartext file opened under a key (`SqliteKv::open_store`) fails as `PLAINTEXT_STORE`, untouched; `store_encrypt_in_place` (`peachy_mls_store_encrypt_in_place`) exports every row into a new file under the key, checks the count and renames it over the old one with its permissions, leaving no plaintext copy, log or index (the old blocks are freed, not overwritten). `SqliteKv::is_plaintext_store` reads the first 100 bytes. The store never repairs or falls back on its own.

  Every open, and `store_encrypt_in_place`, first refuses as `INSECURE_STORE` (`sqlite::check_store_permissions`) a store whose file, `-wal`, `-shm` or `-journal` is group- or other-writable or a symbolic link, since the bundled SQLite trusts a `-wal` beside the store (RUSTSEC-2026-0459). The directory is the caller's to keep private. Not judged off Unix.

  `peachy_mls_client_open_existing` opens a store that must exist (else `INVALID_ARGUMENT`), for a long-running client reopening its own; such a client SHOULD keep its store key apart from the store (a keystore, or a file only its user reads on another volume).

  Every connection sets `secure_delete = ON` and `journal_size_limit = 0`. On open and in `erase_superseded` the store runs `wal_checkpoint(TRUNCATE)`; a busy checkpoint is retried at the next flush ([Erasure is at the SQLite file](#security-considerations)).
- **wasm `CacheKv`**: a cache over a host store ([wasm binding](#wasm-binding)).

### A store two processes share

Two processes may hold clients on one SQLite store, such as an app and its notification extension, and neither may act on a stale copy.

So every operation that writes group state takes the write lock before it reads anything (`BEGIN IMMEDIATE`), reloads every group if SQLite's `data_version` moved since they were loaded, acts, and commits before it returns: the stage doors, `merge_pending_commit`, `clear_pending_commit`, `settle_saved_commit`, both receive doors, sealing, `create_group`, `forget_group`, the Welcome joins, the own-device doors (`remember_own_approver`, `forget_own_device`, `forget_own_device_with_key`, `own_sibling_leaves`, `check_own_device_approval`), the seat-ask record (`first_sight_of_join_request`, `join_request_seen`), the rejoin reports (`peek_rejoin_report`, `drop_rejoin_report`, `take_rejoin_report`, `forget_remembered_roster`) and the account-key pins (`observe_account_keys`). Minting a key package writes no group state and runs outside the lock. A stage is a client's own only while the `staged_commit` digest beside it is the one that client recorded; any other stage is a saved commit to it ([A commit saved across a restart](#a-commit-saved-across-a-restart)), its `merge_pending_commit` refused with `SETTLE_FIRST` and its `clear_pending_commit` leaving it.

Which process commits in a group is agreed above the core, by a lease; the core keeps either side from forking the group regardless. Under a lease a second process may take a member's plain rotation with `process_peer_rotation(group_id, mailbox_kind, envelope_kind, inner)`: a COMMIT entry's update-path commit with no proposal, whose new leaf keeps the old one's capabilities and extensions (but a stamp key added at a first rotation). Anything more answers nothing (`out_taken` false in C) and is rolled back.

Every read door of the C ABI (the roster from `peachy_mls_group_member_count`, the epoch, the group's state, active or behind, the exporters, the call doors, the seat-ask verdict) reloads only when `data_version` moved, under the lock, writing nothing (`refresh_if_moved`); a Rust caller calls `refresh_if_moved` itself. The lock is held for one operation, never across a request to the delivery service. A backend whose `foreign_generation` is `None` (`MemoryKv`, the wasm `CacheKv`) never reloads, so each such store MUST have one live client at a time.

Where the store key lives is the client's choice. It SHOULD be wrapped by the platform keystore.

## Account store

The encrypted account store is specified in [account store](account-store.md); the core provides its primitives: the account key box (`account_key_seal` / `account_key_accept_hybrid`; `account_key_open`, the unvouched opener, only in `fixture` builds), record sealing (`store_seal` / `store_open`), note-to-self sealing (`note_seal_signed` / `note_sender` / `note_open_signed`), and the account identity key used to vouch for devices. `mls/fixtures/account-store.json` pins them (kind `"account_store"`). The core never contacts the server, and never decides what a record means.

### Bot doors

Bot doors ([Bots](bots.md); signatures in `mls/cabi/include/peachy_mls.h`):

| C door | Binding | What |
|---|---|---|
| `peachy_mls_group_add_bot_with_meta` | `groupAddBotWithMeta(groupId, keyPackage, newMeta)` | One commit: `new_meta` (the bot's `bots` entry appended, `by` the caller, its `at` above the group's `bat`, `bat` set to it; `0xF1AB` required, unless the `bots.beside_old_devices` flag the app handed in is on and some leaf after the commit, the bot's own included, lacks it) and the bot's Add. Refused with `PEACHY_MLS_ERR_EXTENSION_UNSUPPORTED` (13) when it would require `0xF1AB` while such a leaf is there. `0xF1AB` is never dropped once required. Returns the commit and Welcome. |
| `peachy_mls_group_remove_with_meta` | `groupRemoveWithMeta(groupId, leaves, newMeta)` | One commit: `new_meta` (each removed bot's entry deleted) and the Removes of `leaves` (`{leafIndex, expectedLeafKey}`; in C a u32 big-endian count, then per leaf a u32 big-endian leaf index, a u32 big-endian length and the key). The only way a bot's leaf goes: `commit_proposals` leaves a bot's own leave proposal for this. |
| `peachy_mls_group_member_kind` | `groupMemberKind(groupId, position)` → `{kind, ownerKind, owner}` | `PEACHY_MLS_MEMBER_PERSON` (0) or `PEACHY_MLS_MEMBER_BOT` (1, a verified `pdc3`); owner always `PEACHY_MLS_OWNER_NONE` (0), empty (a bot's owner comes from `GetBot`). On failure, a person. A caller MUST read an unknown kind as a person's. |
| `peachy_mls_group_member_credential` | `groupMemberCredential(groupId, position)` | The token byte for byte (`pdc1` or `pdc3`) if it verifies, else `PEACHY_MLS_ERR_CREDENTIAL`. |
| `peachy_mls_group_member_supports_bot` | `groupMemberSupportsBot(groupId, position)` | Whether the leaf lists `peachy_bot_aware` (`0xF1AB`); false on failure. |
| `peachy_mls_group_requires_bot_aware` | `groupRequiresBotAware(groupId)` | Whether the group's context requires `0xF1AB` of every leaf, so a key package without it can't be added; false on failure (a group this device doesn't hold included). |
| `peachy_mls_group_refused_committer` | `refusedCommitter(groupId, message)` → `{leafIndex, bot}` or nothing | `refused_committer` ([Receiving](#receiving)). |
| (wasm only) | `foundBotDm` | `found_bot_dm(group_id, key_packages, own_key_package, new_meta)`: a bot's founding, `seat_founding`'s commit also setting `new_meta`, and requiring `0xF1AB` unless `bots.beside_old_devices` is on and some package it seats lacks it ([Bot accounts](bots.md#bot-accounts)). |

**The client write rule.** A client writes `bot` only while `GetMe.feature_gates` includes `"bots.read"`, and, while `bots.beside_old_devices` is off, only when every leaf lists `0xF1AB` or `pol.meta` lets a plain member change it or the writer is an admin. A client that reads bots sends one jittered self-update in each group whose own leaf lacks `0xF1AB` ([The chat's bot keys](bots.md#the-chats-bot-keys); `tagWrite`, `leafUpdate` in `mls/fixtures/formats/bot-addressing.json`).

### Key transparency doors

The core verifies a key transparency log (draft-ietf-keytrans-protocol-05, through `mls/keytrans`) and never fetches: a request door returns bytes the client posts to the log, and an apply door takes them back with the answer and returns its finding as JSON. The mode (`PEACHY_MLS_KT_MODE_OFF`, `_COMPARE`, `_REQUIRE`) is set from the build with `peachy_mls_kt_set_mode`, never from anything a server says, and reads as off while the build carries no log for its server. While off, the request and apply doors return `PEACHY_MLS_ERR_UNSUPPORTED`, `peachy_mls_kt_own_proof` an empty buffer and `peachy_mls_kt_status` `not_ready`.

Doors: `peachy_mls_kt_mode`, `_set_mode`, `_head_request`, `_apply_head`, `_accept_auditor_key`, `_auditor_check_request`, `_apply_auditor_check`, `_self_check_request`, `_apply_self_check`, `_proof_request`, `_apply_proof`, `_own_proof`, `_receive_proof`, `_receive_proof_set`, `_search_request`, `_apply_search`, `_status`, `_pending_checks`, `_counts_take`, `_evidence`, `_wipe` (drops every key transparency record and sets the mode to off) and the in-band writer's `_frame_proofs`, `_frame_proofs_sent` and `_in_band_state` (`ktMode`, `setKtMode`, `ktHeadRequest`, ... in the bindings). In `REQUIRE` mode the adder, founder and joiner refuse only a proven mismatch, rejection code 14 (`not_in_log`); the joiner judges only the Welcome's committer ([Rejection codes](#rejection-codes)).

**The in-band writer.** Proofs go in band only while the mode is not off, the remote flag `kt.proofs_in_band` is on or its one-way floor `kt.proofs_in_band.floor` is held, and every reader lists `peachy_kt_proofs` (`0xF1B6`) unless the floor is held. Readers are every leaf for a transcript frame (`_frame_proofs` returns the `kt` value or none, [Keys of a frame](sealed-messages.md#keys-of-a-frame)), and a Welcome's joiners, sent version 3 or 4, else 1 or 2 ([The padded Welcome frame](delivery.md#the-padded-welcome-frame)). A proof only adds evidence: the mode decides what a door refuses.

Under `REQUIRE`, `_pending_checks` also adds the notice `{"kind": "unverified_stale", "groupId", "actorId", "accountKey"}` once per group for another person's leaf unverified 7 days without a break that sent a transcript frame since and lists `peachy_kt_proofs`, while the floor is held and this device's view is ready, faultless and verified a head in the last 2 days; it refuses nothing. `_counts_take` returns and zeroes per-door tallies, `{"counts": [{"name", "props", "n"}]}` (`kt_door_seat`, `kt_seat_converged`, `kt_seat_stale`, `kt_head_asked`, `kt_finding`), naming no actor, group, device, key or time. `_apply_head` answers carry `"auditorSet": n`, `"auditors"` and, for diagnostics, `"auditorLog"` lines (`auditor_behind`, `auditor_back`); `"readAuditorKey": true` asks the client to read and check the live auditor's key in the background; a fault from too few fresh auditor slots carries `"reason": "below_quorum"`; a failed fetch handed in empty counts as `fetch_failed`, and a long wait reports `not_ready_too_long`. While off, `_counts_take` answers `{"counts": []}`.

## The C ABI contract

`mls/cabi/src/lib.rs` defines the ABI. `mls/cabi/include/peachy_mls.h` is the header, generated by `cbindgen` and committed.

### Rules

1. **No unwinding across the edge.** Every exported function runs inside `catch_unwind`. A panic returns `PEACHY_MLS_ERR_PANIC` (99).
2. **Status codes and a thread-local message.** Every fallible function returns an `int32_t` status. On failure, `peachy_mls_last_error()` returns a NUL-terminated UTF-8 message, valid until the next `peachy_mls_*` call on the same thread. The caller MUST NOT free it, and MUST read it on the same thread before any other call.
3. **Every returned buffer is the caller's to free, once,** with `peachy_mls_buffer_free`, never its own allocator: `PeachyMlsBuffer { uint8_t *data; uintptr_t len; }`, wiped and emptied (`data = NULL, len = 0`, also an empty result) so a second free is a no-op. A `PeachyMlsIncoming` is freed with `peachy_mls_incoming_free`.
4. **Null pointers are errors, not crashes.** A required NULL pointer, or a NULL data pointer with a non-zero length, returns `PEACHY_MLS_ERR_NULL_ARGUMENT`.
5. **Out-parameters are checked first and written only on success**, except that a door whose answer could let somebody in first writes the answer that admits nobody: the two own-device checks `PEACHY_MLS_OWN_DEVICE_UNANCHORED`; both join-request checks `PEACHY_MLS_JOIN_REQUEST_MALFORMED`; `peachy_mls_group_member` and `peachy_mls_key_package_identity` a malformed-credential rejection; `peachy_mls_group_member_kind` a person; the approval, account-device and link-commitment checks and the link QR match `false`; the two device-link steps `PEACHY_MLS_LINK_IGNORE` and `PEACHY_MLS_APPROVER_WAIT`; `peachy_mls_first_sight_of_join_request` `false`; `peachy_mls_join_request_seen` `true`. A caller that ignores the return code reads a refusal.
6. **No call leaves a store transaction open.** A caught panic is rolled back and the handle closed: every later call but `peachy_mls_client_free` returns `PEACHY_MLS_ERR_PANIC`; open a new client over the store.
7. **A list of strings is length-prefixed, never joined.** A u32 big-endian count, then each item as a u32 big-endian byte length and its UTF-8 bytes. An empty buffer is the empty list; a list not consumed exactly is `INVALID_ARGUMENT`.

Handles are opaque: `PeachyMlsClient *` (freed with `peachy_mls_client_free`) and, in test builds, `PeachyMlsTestIssuer *`. **A client handle is not thread-safe.** The caller MUST serialize every call on one handle, including the `peachy_mls_last_error` read after a failure. Input strings are NUL-terminated UTF-8; input byte arrays are pointer plus length, borrowed for the call.

**The ABI version** is 3 (`peachy_mls_abi_version()`, `PEACHY_MLS_ABI_VERSION`), raised when a signature, struct layout, constant or status code's meaning changes, and once for an addition (version 3: the bot doors and deny codes 25 to 28). A caller compares it with its header's constant before any other call and refuses to run on a mismatch. `peachy_mls_version()` names the crate release.

**Enumerated outputs.** Where a door writes a code from a fixed list, the header names each value (`PEACHY_MLS_HELD_ORDINARY`, `PEACHY_MLS_HELD_FORMER_MEMBER` and `PEACHY_MLS_HELD_ORPHAN` for `peachy_mls_held_disposition`), and a caller MUST read a value it does not know as the most cautious one the door names (here `PEACHY_MLS_HELD_FORMER_MEMBER`).

### Status codes

| Code | Name | Meaning |
|---|---|---|
| 0 | `PEACHY_MLS_OK` | Success. |
| 1 | `PEACHY_MLS_ERR_NULL_ARGUMENT` | A required pointer was NULL, or a pointer and length disagree. |
| 2 | `PEACHY_MLS_ERR_CREDENTIAL` | A credential failed a check; the message names the rejection. |
| 3 | `PEACHY_MLS_ERR_POLICY` | The proposal rules or group policy refused. From a Welcome door (account-key conflict, or the bot rules, [The core's bot rules](bots.md#the-cores-bot-rules)): nothing taken; drop it and, if rejoining, ask again. |
| 4 | `PEACHY_MLS_ERR_MLS` | OpenMLS refused (bad message, an epoch the copy has passed, failed decrypt). An epoch past the copy's is `STALE_COPY` (23). |
| 5 | `PEACHY_MLS_ERR_CODEC` | Bytes did not decode. |
| 6 | `PEACHY_MLS_ERR_NO_SUCH_GROUP` | No state for that group id. |
| 7 | `PEACHY_MLS_ERR_NOT_A_MEMBER` | This device is not active in the group. |
| 8 | `PEACHY_MLS_ERR_NO_SUCH_MEMBER` | No leaf at that index, or it no longer holds the key the caller read. |
| 9 | `PEACHY_MLS_ERR_UNSUPPORTED` | A valid request the core does not support. |
| 10 | `PEACHY_MLS_ERR_INVALID_ARGUMENT` | A value out of range: wrong seed length, empty label, nothing staged to merge. |
| 11 | `PEACHY_MLS_ERR_STORAGE` | The store failed; retryable, but for a wrong key or newer store. |
| 12 | `PEACHY_MLS_ERR_ALREADY_A_MEMBER` | A Welcome at or below the epoch mark or to a used last-resort seat; against the head, one above it or under another send key; or into a group this device is active in, unless it is at the head and the held copy is not (it then replaces the copy). |
| 13 | `PEACHY_MLS_ERR_EXTENSION_UNSUPPORTED` | A member's leaf lacks a capability the change needs. |
| 14, 15 | reserved | Never reused. |
| 16 | `PEACHY_MLS_ERR_WRONG_DOOR` | `process_mailbox_entry`: a commit outside a COMMIT entry, a message outside an MLS entry, a seat ask or call signal; `process_door`: a commit or non-leave proposal at the message door, anything but a commit at the commit door. Nothing moved. |
| 17 | `PEACHY_MLS_ERR_NOT_FROM_A_MEMBER` | A verified message from a leaf no longer in the group, or from a device signed out before its receipt. Drop it in silence. |
| 18 | `PEACHY_MLS_ERR_WELCOME_FROM_OUTSIDER` | A Welcome from a forgotten own device, or into a known group from a signer that does not identify. Drop it and log it. |
| 19 | `PEACHY_MLS_ERR_SETTLE_FIRST` | The group holds a saved commit: settle it and call again ([A commit saved across a restart](#a-commit-saved-across-a-restart)). |
| 20 | `PEACHY_MLS_ERR_DUPLICATE` | A message already opened ([Receiving](#receiving)). Drop it in silence: no placeholder, resend ask or notification ([A message that will not open](delivery.md#a-message-that-will-not-open)). |
| 21 | `PEACHY_MLS_ERR_PLAINTEXT_STORE` | A key was given for a cleartext file; encrypt it with `peachy_mls_store_encrypt_in_place` ([Backends](#backends)). |
| 22 | `PEACHY_MLS_ERR_INSECURE_STORE` | The store, `-wal`, `-shm` or `-journal` is group- or other-writable, or a symbolic link; nothing opened. Fix the modes, never adopt a file a link at `-wal`, `-shm` or `-journal` names, and never delete the store ([Backends](#backends)). |
| 23 | `PEACHY_MLS_ERR_STALE_COPY` | Framed past this copy's epoch (behind or forked); nothing moved. Judge the head ([Group recovery](#group-recovery)), never rejoin on this alone. From `Client::seal_envelope` (`peachy_mls_client_seal_envelope`): made at an epoch no longer kept; encrypt again. |
| 99 | `PEACHY_MLS_ERR_PANIC` | A panic was caught on this handle; free it and open a new client (rule 6). |

`peachy_mls_group_process_door` reports what arrived through `PeachyMlsIncoming`:

```c
typedef struct {
  int32_t kind;                     /* 1 application, 2 proposal, 3 commit, 4 echo */
  PeachyMlsBuffer sender_actor_id;  /* empty for echo */
  PeachyMlsBuffer sender_device_id; /* empty for echo */
  PeachyMlsBuffer plaintext;        /* application only */
  uint32_t proposal_kind;           /* proposal only; codes in "The proposal rules" */
  bool removed_self;                /* commit only */
  uint64_t epoch;                   /* the epoch after processing */
  PeachyMlsBuffer left_actor_ids;   /* commit only: the people who left, a sorted string list */
} PeachyMlsIncoming;
```

A client routes each mailbox entry through `peachy_mls_group_process_mailbox_entry` (`processMailboxEntry` in wasm and Swift), which takes the mailbox kind beside the sealed kind. The deprecated `peachy_mls_group_process_door` takes `PEACHY_MLS_DOOR_MESSAGE` (1) or `PEACHY_MLS_DOOR_COMMIT` (2); picking it from the sealed kind alone takes a commit nobody ordered. There is no doorless entry point (`process_message`, `process_commit` are per door), and a commit is merged only from a COMMIT entry the head ordered ([delivery](delivery.md)).

### Opening a client

```c
int32_t peachy_mls_client_open(const uint8_t *credential, uintptr_t credential_len,
                               const uint8_t *signature_seed, uintptr_t signature_seed_len,
                               const char *trusted_keys_json,
                               const char *store_path,
                               const uint8_t *store_key, uintptr_t store_key_len,
                               const uint8_t *own_account_identity,
                               uintptr_t own_account_identity_len,
                               PeachyMlsClient **out_client);
```

- `credential` is the `pdc1` token (a bot's `pdc3`), `signature_seed` the device's 32-byte Ed25519 seed, `trusted_keys_json` the server key list; a NULL or empty `store_path` opens in memory.
- `store_key_len` is 32, 48, or 0 with `store_key` NULL. Any other length, a key without a path, or a path with no key (outside a test-only `insecure-plaintext-store` build) is `INVALID_ARGUMENT`.
- A store that cannot be opened, a wrong key, or a newer schema is `STORAGE`. The client never falls back to memory.
- `own_account_identity` is the 32-byte identity key of the account key the device holds (`account_identity_public_key`), or NULL with length 0. It MUST be derived on the device: one read off its own credential or handed over by the server checks nothing. A credential certified under any other key, or certified at all when the pair is NULL, is `CREDENTIAL` (`not_own_account_key`). `peachy_mls_client_update_credential` takes the same pair, and a client opened with a key keeps holding to it.

`peachy_mls_client_new` takes the first five parameters and `out_client`, holds to no account key, and is in memory. The core reads the system clock.

The header documents every function: identity and key packages, server key pins (`peachy_mls_server_key_pin_report`, `peachy_mls_server_keys_pinned`), device approval and linking ([identity](identity.md)), account store primitives ([account store](account-store.md)), groups, commits, meta and handles, mailbox envelopes ([delivery](delivery.md)), members, join requests, encryption, `peek_message`, `process_door`, exporters and call cryptography ([calls](calls.md)).

### Regenerating the header

`mls/cabi/build.rs` writes the header into Cargo's `OUT_DIR` only; `mls/cabi/tests/header.rs` fails if it differs from the committed copy and prints the `cp` command (run from `mls/`) that updates it:

```sh
cd mls
cargo test -p peachy-mls-cabi --test header
```

Test-only declarations sit behind `#if defined(PEACHY_MLS_TEST_ISSUER)` and `#if defined(PEACHY_MLS_FIXTURE)`.

## wasm binding

`mls/wasm` wraps the core directly with `wasm-bindgen`, not through the C ABI.

- Bytes are `Uint8Array`, records plain objects, epochs numbers.
- Every failure throws a JavaScript `Error` whose message is the core's error text; there are no numeric codes.
- Methods are the core's names in camelCase (`createGroup`, `joinFromWelcome`, `addMember`, `mergePendingCommit`, `clearPendingCommit`, `encryptWithHint`, `processMessage`, `processCommit`, `exportSecret`, ...). Free functions such as `sealEnvelope`, `messageEpoch`, `messageHint`, `serverKeyPinReport` and `serverKeysPinned` ([The trusted server keys](identity.md#the-trusted-server-keys)) need no client.

Constructors: `new MlsClient(trustedKeysJson, credentialToken, seed32, ownAccountIdentity?)` in memory, `await MlsClient.open(trustedKeysJson, credentialToken, seed32, store, ownAccountIdentity?)` over a host store. `ownAccountIdentity` is as in the [C ABI](#opening-a-client) (`accountIdentityPublicKey`): a device holding the account key MUST pass it on every open, or a certified credential is refused (`not_own_account_key`). `updateCredential(credential, ownAccountIdentity?)` takes it too, defaulting to the key opened with.

The host store implements:

```ts
interface MlsKvStore {
  get(key: Uint8Array): Promise<Uint8Array | null | undefined>;
  writeBatch(entries: Array<[Uint8Array, Uint8Array | null]>): Promise<void>; // null = delete
  iterate(prefix: Uint8Array): Promise<Array<[Uint8Array, Uint8Array]>>;     // byte order
}
```

`open` reads the schema stamp with `get` and loads everything with one `iterate`; operations work on the cache. `client.flush()` sends every dirty key in one `writeBatch`, which MUST apply atomically and MUST NOT resolve before the write is durable (IndexedDB `durability: "strict"`); `pendingWrites` counts the rest. A client SHOULD `await flush()` after every state change and before closing (`free()` does not flush), and a host MUST `await flush()` before handing the server anything the client produced or consumed (a ciphertext, a commit, KeyPackages, a mailbox acknowledgement).

The wasm binding does not encrypt at rest; protecting the host store is the host's job. The core cannot see another client's writes ([A store two processes share](#a-store-two-processes-share)): a host where several clients can open one store, such as browser tabs, MUST let only one write at a time, and MUST rebuild a client whose store another wrote since it opened, before it acts.

A panic is a trap (`WebAssembly.RuntimeError`; `wasm32-unknown-unknown` cannot unwind). The panic hook first marks the instance POISONED: every export then throws an `Error` starting `poisoned:`, `flush()` rejects before writing, and only `isPoisoned()` answers, until a fresh module instance (a reload, or `__wbg_reset_state`). The host MUST discard the instance and reopen the client over its store, and SHOULD record a `poisoned:` refusal as a panic. `panicForTest()` (feature `fixture`) serves `mls/wasm/tests/node/poison.test.mjs`.

On `wasm32`, the build enables `getrandom`'s `wasm_js` backend (and `getrandom` 0.2 `js`) and OpenMLS's `js` feature, so randomness and time come from the JavaScript host.

## Swift binding

`mls/swift` is a Swift package over the C ABI. Minimum platforms: iOS 17 and macOS 14. Tools version 5.9.

| Target | What it is |
|---|---|
| `PeachyMLSCore` | A system library: `module.modulemap` over the C header (`include/peachy_mls.h`, a symlink), linking the Security framework. |
| `PeachyMLS` | The Swift API (product `PeachyMLS`). |
| `PeachyMLSTests` | Tests, linking a host build with the test features. |

The package carries no binary. An app adds `PeachyMLS` and links `PeachyMLSCore.xcframework`, which `build-xcframework.sh` builds ([Cross-compiling](#cross-compiling)).

`MLSClient` (`mls/swift/Sources/PeachyMLS/MLSClient.swift`):

- Locks around every call and its `peachy_mls_last_error` read, so it is `@unchecked Sendable`.
- `init(credential:signatureSeed:trustedKeysJSON:storePath:storeKey:ownAccountIdentity:)` opens a store at a path; the URL variant also excludes the database, `-wal` and `-shm` from backup ([Storage layout](#storage-layout)), and `storeURL(forDevice:in:)` puts it in Application Support.
- `ownAccountIdentity` (both initializers, `updateCredential(_:ownAccountIdentity:)`) is as in the [C ABI](#opening-a-client): a device holding the account key MUST pass it on every open, in every process.
- `MLSClient.serverKeyPinReport`, `MLSClient.serverKeysPinned`: the server key pins ([The trusted server keys](identity.md#the-trusted-server-keys)).
- `close()` frees the handle (later calls throw `MLSError.closed`); `destroyStore(at:)`, after `close()`, deletes the database and both journal files.

## The `test-issuer` door

The `test-issuer` feature adds an in-process issuer (`mls/core/src/issuer.rs`) minting `pdc1` tokens from a 32-byte seed, its key in the trusted-keys JSON shape. The C ABI exposes it as `peachy_mls_test_issuer_new`, `peachy_mls_test_issuer_published_keys`, `peachy_mls_test_issuer_issue` and `peachy_mls_test_issuer_free`; the wasm binding, under its own `test-issuer` feature.

The `fixture` feature implies `test-issuer` and adds the fixture door below and the caller-nonce sealers (`seal_envelope_with_nonce`, `seal_live_frame_with_nonce`, `store_seal_with`).

**Neither feature is ever built into a shipped client:** one with `test-issuer` can mint credentials any peer trusting the test key accepts. A release build MUST be built with no features beyond `sqlite`. Since every `cargo test`, the Swift host archive and the Node test bundle turn `test-issuer` on, the release checks assert with `cargo tree` that the C and wasm bindings' shipped graphs turn on no `test-issuer`, `fixture`, `development-keys`, `insecure-plaintext-store` or `test-forgery` feature of the core.

The `development-keys` feature is never built into a shipped client either: its key's seed is public. Without it the `development` set is empty, so a build talking to a local or test server trusts none of its keys. `cargo test --all-features`, the Swift host archive and local development builds (`--development-keys` on `build-xcframework.sh`) turn it on; the release checks also run the pin tests without it.

### The fixture door

One function evaluates a case from any golden table:

| Language | Entry point |
|---|---|
| Rust | `peachy_mls_core::fixture::evaluate_case_json(case_json) -> Result<String>` |
| C | `peachy_mls_fixture_evaluate_case(const char *case_json, PeachyMlsBuffer *out_verdict)` |
| JavaScript | `evaluateFixtureCase(caseJson)` |

The whole case goes in (`expect` and `why` ignored) and a verdict comes back as JSON text to compare with `expect`. `kind` picks the table:

| `kind` | Table |
|---|---|
| absent or `"rules"` | `mls/fixtures/rules.json` |
| `"credential"` | `mls/fixtures/credentials.json` |
| `"device_link"` | `mls/fixtures/device-link.json` |
| `"account_store"` | `mls/fixtures/account-store.json` |
| `"join_request"` | `mls/fixtures/join-request.json` |
| `"roster"` | `mls/fixtures/rosters.json` |
| `"call"` | `mls/fixtures/calls.json` ([Calls](calls.md)) |
| `"welcome_frame"` | `mls/fixtures/welcome-frame.json` ([The padded Welcome frame](delivery.md#the-padded-welcome-frame)) |
| `"carried_commit"` | `mls/fixtures/carried-commit.json` ([The carried commit](delivery.md#the-carried-commit)) |
| `"stamp"` | `mls/fixtures/stamps.json` ([Commit stamps](delivery.md#commit-stamps)) |
| `"event"` | `mls/fixtures/events.json` ([Encrypted events](events.md)) |
| `"typing"` | `mls/fixtures/formats/typing.json` ([Typing inside the group](sealed-messages.md#typing-inside-the-group)) |
| `"resend_commitment"` | `mls/fixtures/formats/resend.json` ([Content hints](sealed-messages.md#content-hints)) |

An unknown `kind` or missing field is an error, never a silent pass. Each language's test reads the files and asserts.

## Building and testing locally

Requirements:

- Rust through `rustup`. `mls/rust-toolchain.toml` pins the toolchain (with `rustfmt` and `clippy`). The minimum supported Rust version is 1.91.
- A C compiler. SQLCipher is compiled from source. Off Apple platforms its OpenSSL is compiled from source too, which also needs `perl` and `make`.
- For wasm: `wasm-pack` (checked against 0.13.1) and Node.js.
- For Swift: Xcode with the iOS SDK, on an Apple silicon Mac.

### Rust

The checks every release passes, run from `mls/`, are in the README's Building and testing section.

`--all-features` is required: most tests need `test-issuer`, `fixture`, `sqlite` and `test-forgery`. Build output goes to `mls/target/`.

#### Release checks

The README's two narrower test runs (`server_key_pins`, `shipped_store`) test the carried server keys without `development-keys` and the C store door without `test-issuer`. The release checks also run these two commands, and fail on any line `peachy-mls-core feature "<name>"` naming `test-issuer`, `fixture`, `development-keys`, `insecure-plaintext-store` or `test-forgery`; a release prints only `default` and `sqlite`:

```sh
cargo tree -p peachy-mls-cabi -e features,normal -i peachy-mls-core
cargo tree -p peachy-mls-wasm --target wasm32-unknown-unknown -e features,normal -i peachy-mls-core
```

### wasm

From the repository root:

```sh
# Rust tests compiled to wasm32 and run under Node
wasm-pack test --node mls/wasm

# The release bundle a web client ships (no test features)
wasm-pack build mls/wasm --target web --release --out-dir pkg
```

The Node bundle and the JavaScript replays are in the README. `mls/wasm/tests/journey.rs` runs only under `wasm-pack test`.

### Swift

`./build-xcframework.sh` in `mls/swift` builds all slices and the host test archive; `--host` only the archive `swift test` needs.

### Fuzzing

`mls/fuzz` holds libFuzzer targets for the core parsers of peer and server
bytes that `mls/fuzz/README.md` lists, with how to run them.
Some core parsers of peer and server bytes have no target yet, among them
the resync answer, some proof and log answers, the remote config, a
community's orders and asks, and the guest order.

## The tests

Each file under `mls/core/tests/` pins the claim its header names; `mls/cabi/tests/`, `mls/wasm/tests/node/` and `mls/swift/Tests/PeachyMLSTests/` replay the journeys and fixtures through the C, JavaScript and Swift doors. The RFC 9420 vectors are in the README.

## Cross-compiling

The C ABI is the door for every native platform. Build `peachy-mls-cabi` for the target and link the `staticlib` (or the `cdylib`) with the committed header. A release build MUST NOT pass `--features`.

### Apple

`mls/swift/build-xcframework.sh` builds three release slices of `peachy-mls-cabi`, with no features:

| Rust target | Slice |
|---|---|
| `aarch64-apple-ios` | `ios-arm64` |
| `aarch64-apple-ios-sim` | `ios-arm64-simulator` |
| `aarch64-apple-darwin` | `macos-arm64` |

It sets `IPHONEOS_DEPLOYMENT_TARGET=17.0` and `MACOSX_DEPLOYMENT_TARGET=14.0`, passes `-DSQLITE_ENABLE_SNAPSHOT`, checks each archive contains SQLCipher, link-checks each slice, and assembles `mls/swift/build/PeachyMLSCore.xcframework` with `xcodebuild -create-xcframework`. No `x86_64` slices; SQLCipher uses CommonCrypto.

It also builds a host archive with `--features test-issuer,fixture,development-keys,insecure-plaintext-store` at `mls/swift/build/host/libpeachy_mls_cabi.a`. Only `swift test` links it. An app MUST NOT. With `--development-keys` the three slices carry the `development` server keys, for a local or test build only.

### Other targets

Any target Rust and OpenMLS support should work through the C ABI:

```sh
cd mls
rustup target add <target>
cargo build --release -p peachy-mls-cabi --target <target>
```

Off Apple platforms SQLCipher builds against a vendored OpenSSL, so cross-compiling (Android through the NDK too) needs a C cross-compiler with `CC_<target>` / `AR_<target>` set as the `cc` crate expects.

## Security considerations

- **The suite is provisional.** Both code points in
  [Ciphersuite 0x004F](#ciphersuite-0x004f) come from drafts. Confidentiality
  is hybrid post-quantum, authentication classical Ed25519.
- **Every member enforces the policy.** A group with no readable `adm` has no
  admin and can never gain one; its recovery is a new group
  ([The group's policy](#the-groups-policy)).
- **The content hint is read before the message is authenticated**
  ([Content hint](#content-hint)), so a receiver MUST treat it as a hint.
- **The test doors forge credentials.** A build for people MUST NOT enable
  `test-issuer`, `fixture` or `test-forgery`
  ([The `test-issuer` door](#the-test-issuer-door)).
- **Erasure is at the SQLite file.** The store zeroes what it frees and cuts
  its log ([Backends](#backends)); below the file is the platform's. A group
  keeps its last 4 epochs of message secrets.

## IPR

This document is dedicated to the public domain under CC0 1.0.

## References

- [RFC 2119] "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997. <https://www.rfc-editor.org/rfc/rfc2119>
- [RFC 8174] "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017. <https://www.rfc-editor.org/rfc/rfc8174>
- [RFC 9420] "The Messaging Layer Security (MLS) Protocol", RFC 9420, July 2023. <https://www.rfc-editor.org/rfc/rfc9420>
- [RFC 9180] "Hybrid Public Key Encryption", RFC 9180, February 2022. <https://www.rfc-editor.org/rfc/rfc9180>
- [X-Wing] "X-Wing: general-purpose hybrid post-quantum KEM", draft-connolly-cfrg-xwing-kem-06, work in progress. The revision implemented here. <https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-06>
- [draft-ietf-mls-pq-ciphersuites] The MLS working group's draft of post-quantum and hybrid ciphersuites for MLS, work in progress. Ciphersuite 0x004F is OpenMLS 0.9.0's provisional code point for its suite "TBD1". <https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/>
- [FIPS 203] NIST, "Module-Lattice-Based Key-Encapsulation Mechanism Standard", FIPS 203, August 2024. <https://doi.org/10.6028/NIST.FIPS.203>
- [RFC 7748] "Elliptic Curves for Security", RFC 7748, January 2016. <https://www.rfc-editor.org/rfc/rfc7748>
- [RFC 8032] "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, January 2017. <https://www.rfc-editor.org/rfc/rfc8032>
- [RFC 5869] "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", RFC 5869, May 2010. <https://www.rfc-editor.org/rfc/rfc5869>
- [FIPS 180-4] NIST, "Secure Hash Standard (SHS)", FIPS 180-4, August 2015. <https://doi.org/10.6028/NIST.FIPS.180-4>
- [SP 800-38D] NIST, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC", SP 800-38D, November 2007. <https://doi.org/10.6028/NIST.SP.800-38D>
- [RFC 8259] "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, December 2017. <https://www.rfc-editor.org/rfc/rfc8259>

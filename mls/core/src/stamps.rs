// SPDX-License-Identifier: MIT
//! COMMIT STAMPS: in a GOVERNED group only admins commit, beside each
//! member's own-scope commits (docs/delivery.md §Commit stamps).
//!
//! Each admin holds a STAMP KEY for each governed group: an Ed25519 key
//! derived from their account's STORE KEY (docs/account-store.md §Key derivation domains) and the
//! group id ([`stamp_signing_key`], HKDF with its own domain), so every device
//! of the account derives the same key, a new device or a PIN restore
//! included, it needs no storage of its own, and no two groups
//! share one. The group's sealed state names every admin's public stamp key
//! in `stk` (`[{a, k}]`: the admin's actor, the key as 43 base64url
//! characters), and the group's handle at the server holds the same keys as
//! its STAMP SET. Every commit to a handle with a set carries a STAMP, a
//! signature by a key of the set over the commit ([`stamp_message`]); the
//! server refuses one without, unless it is marked own-scope (a refusal is a
//! subtraction: the server grants nothing). A change to the set rides on the commit that changes `stk`,
//! stamped by a key of the set it replaces.
//!
//! THE KEYS LIVE ON THE LEAVES. Every device puts its person's
//! public stamp key for the group on its own leaf, as the leaf-node
//! extension [`PEACHY_STAMP_KEY`], signed with the leaf by the device's
//! credential: from the leaf it founds a group with, and on every leaf it
//! renews or updates there; a process holding no account key (an app
//! extension, a sign-in with no PIN yet) carries over the key the leaf
//! already carries, so its renewal never drops an admin from `stk`
//! ([`crate::group::Client::leaf_capabilities_stale`] names the leaf that
//! still lacks one). A key package carries none: it is published
//! before any group is chosen, and a key is per group; a device seated from
//! one renews its leaf at once ([`crate::group::Client::leaf_capabilities_stale`]).
//! `stk` is never written by hand: the core computes it from `adm` and the
//! leaves the commit leaves in place ([`keys_from_leaves`]), on every state
//! it commits, and every device judges every new state's `stk` the same way
//! ([`judge_leaf_keys`]). So nobody names a key under another person's name,
//! a promotion names the new admin's key in the same commit, a demotion
//! drops it, and an admin whose account key changed is named by their new
//! key once a leaf of their new device carries it. A person whose leaves
//! carry no key is not made an admin
//! ([`crate::rules::DenyReason::AdminNeedsStampKey`]), and a commit that
//! would leave a governed group no key is refused
//! ([`crate::rules::DenyReason::StampKeysInvalid`]).
//!
//! The first set on a handle is its ENROLLMENT: a governed founding's first
//! commit, the one commit that writes `stk` where there was none; no group
//! is brought under the rule in place, and every device refuses a
//! state that names keys where the one before named none ([`judge_leaf_keys`]).
//! The server takes a set only from a session the community's roster names
//! owner or admin; devices honor the server's set only when it
//! equals the sealed keys ([`stamp_set_honored`]); a governed group whose
//! handle holds another set is flagged on every member's device, and an
//! admin who can founds it again ([`GovernanceStep::Mismatch`]).
//!
//! Devices still judge every commit against the sealed policy: a server that
//! let an unstamped commit through gains nobody anything.
//!
//! A member's device commits its OWN-SCOPE changes itself, unstamped and
//! marked so for the server ([`crate::policy::is_own_scope`]): its
//! renewal, and adding or removing its own account's devices. Everything
//! else a member changes goes by PROPOSAL (a leave, an add of another person
//! where the policy allows it), which an admin's device commits
//! ([`crate::group::Client::commit_proposals`]). Application messages need no
//! commit. An admin's new device is seated by another admin's device, or
//! joins by itself from any member's answer to its seat ask, and stamps
//! once enough people confirm it ([`crate::group::Client::resync_join`]). "Update this group" is
//! offered only where it can work and is needed ([`governance_step`]): to a
//! community admin seated with their key, when no admin's device
//! that commits is left in the tree. A modified client's own-scope commit
//! that every honest device refuses is rewound by an admin's device
//! (docs/delivery.md §Rewinding a wedged head).

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// The state key naming the admins' stamp keys.
pub const STAMP_KEYS_KEY: &str = "stk";
/// The most stamp keys a group's state (and its handle's set) holds.
pub const MAX_STAMP_KEYS: usize = 64;

/// The HKDF `info` prefix of a stamp key's seed: `"peachy stamp key v2" ‖
/// 0x00 ‖ group id`.
pub const STAMP_KEY_DOMAIN: &str = "peachy stamp key v2";
const STAMP_LABEL: &[u8] = b"peachy commit stamp v1";
const SET_LABEL: &[u8] = b"peachy stamp set v1";

/// `peachy_stamp_key`: the leaf-node extension that carries its
/// person's public stamp key for the group, 32 bytes, and the capability
/// every leaf of this build lists. In RFC 9420's private-use range. A build
/// that does not know it reads it as an unknown extension listed in the
/// leaf's own capabilities, which RFC 9420 §7.3 takes, and carries it.
pub const PEACHY_STAMP_KEY: u16 = 0xF1B2;

/// One person leaf of a tree as [`keys_from_leaves`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafKey {
    /// The person's actor id, lowercase.
    pub actor: String,
    /// When the leaf's credential was issued (unix seconds).
    pub issued_at: i64,
    /// The stamp key the leaf carries.
    pub key: [u8; 32],
}

/// The stamp key a leaf extension's bytes carry: exactly 32 bytes, a usable
/// Ed25519 key; `None` otherwise.
pub fn leaf_key_bytes(data: &[u8]) -> Option<[u8; 32]> {
    let key: [u8; 32] = data.try_into().ok()?;
    usable_key(&key).then_some(key)
}

/// THE KEY A PERSON'S LEAVES CARRY: the one every leaf of
/// `actor` that carries a key names. Leaves that disagree (an account key
/// changed: the old device's leaf and the new device's) give the key of the
/// leaf whose credential was issued last, and of two issued at the same
/// second, the lower key: one answer on every device, and an account's new
/// key wins once a leaf of its new device is in. `None` when no leaf of
/// `actor` carries one.
pub fn person_key(actor: &str, leaves: &[LeafKey]) -> Option<[u8; 32]> {
    leaves
        .iter()
        .filter(|l| l.actor.eq_ignore_ascii_case(actor))
        .max_by(|a, b| a.issued_at.cmp(&b.issued_at).then(b.key.cmp(&a.key)))
        .map(|l| l.key)
}

/// `stk` FROM THE LEAVES: for each of `admins`, in order and
/// each once, the key their leaves carry ([`person_key`]); an admin whose
/// leaves carry none, or whose key another admin's leaves already gave, is
/// not named. At most [`MAX_STAMP_KEYS`].
pub fn keys_from_leaves(admins: &[String], leaves: &[LeafKey]) -> Vec<StampEntry> {
    let mut out: Vec<StampEntry> = Vec::new();
    for admin in admins {
        let actor = admin.to_ascii_lowercase();
        if out.len() >= MAX_STAMP_KEYS || out.iter().any(|e| e.actor == actor) {
            continue;
        }
        if let Some(key) = person_key(&actor, leaves) {
            if !out.iter().any(|e| e.key == key) {
                out.push(StampEntry { actor, key });
            }
        }
    }
    out
}

/// The state `value` (bytes) as the core commits it: when it
/// names stamp keys at all (`stk` present), `stk` is [`keys_from_leaves`]
/// for its `adm` and `leaves`, the person leaves the commit leaves in
/// place. The same bytes when it names none, or does not read.
pub fn stk_from_leaves<'a>(value: &'a [u8], leaves: &[LeafKey]) -> std::borrow::Cow<'a, [u8]> {
    let next = serde_json::from_slice::<Value>(value)
        .ok()
        .and_then(|parsed| with_leaf_keys(&parsed, leaves))
        .and_then(|next| serde_json::to_vec(&next).ok());
    match next {
        Some(bytes) => std::borrow::Cow::Owned(bytes),
        None => std::borrow::Cow::Borrowed(value),
    }
}

/// `meta` with `stk` computed from `leaves`, or `None` when it names no
/// stamp keys or already names exactly those.
pub fn with_leaf_keys(meta: &Value, leaves: &[LeafKey]) -> Option<Value> {
    let map = meta.as_object()?;
    map.get(STAMP_KEYS_KEY)?;
    let computed = keys_from_leaves(&crate::orders::admins(meta), leaves);
    if entries(map).is_some_and(|current| same_entries(&current, &computed)) {
        return None;
    }
    let mut out = map.clone();
    out.insert(
        STAMP_KEYS_KEY.into(),
        Value::Array(computed.iter().map(StampEntry::to_json).collect()),
    );
    Some(Value::Object(out))
}

/// Whether two entry lists name the same people with the same keys, in any
/// order.
fn same_entries(a: &[StampEntry], b: &[StampEntry]) -> bool {
    a.len() == b.len() && a.iter().all(|e| b.contains(e))
}

/// THE STAMP-KEY JUDGE, run by every device on every commit that
/// changes a group's state, beside [`crate::policy::judge_commit`]: `prior`
/// the state before it, `next` the state it writes, `leaves` the person
/// leaves the commit leaves in place. Where either state names stamp keys:
///
/// - `prior` names them too, or there is no `prior` (the founding): keys go
///   on a group only with its founding, never in place ([`DenyReason::StampKeysInvalid`]);
/// - `next` keeps naming them, and names exactly the keys
///   [`keys_from_leaves`] gives for its `adm` (nobody's key under another's
///   name, a demoted admin's dropped, a promoted one's named at once), and
///   at least one ([`DenyReason::StampKeysInvalid`]);
/// - a person `next` makes an admin whom `prior` did not name holds a leaf
///   that carries a key ([`DenyReason::AdminNeedsStampKey`]). A founding
///   (no `prior`) may name admins who hold no leaf yet: their keys are
///   named once their leaves carry them.
///
/// A group that names no stamp keys before or after is not judged here.
pub fn judge_leaf_keys(
    prior: Option<&[u8]>,
    next: &[u8],
    leaves: &[LeafKey],
) -> crate::rules::PolicyDecision {
    use crate::rules::{DenyReason, PolicyDecision};
    let parse = |b: &[u8]| serde_json::from_slice::<Value>(b).ok();
    let prior = prior.and_then(parse);
    let Some(next) = parse(next) else {
        return PolicyDecision::Allow;
    };
    let named = |v: &Value| v.get(STAMP_KEYS_KEY).is_some();
    let prior_named = prior.as_ref().is_some_and(named);
    if !named(&next) && !prior_named {
        return PolicyDecision::Allow;
    }
    // KEYS GO ON A GROUP ONLY WITH ITS FOUNDING: a state that
    // names none never gains them in place.
    if prior.is_some() && !prior_named {
        return PolicyDecision::Deny(DenyReason::StampKeysInvalid);
    }
    let Some(stk) = next.as_object().and_then(entries) else {
        return PolicyDecision::Deny(DenyReason::StampKeysInvalid);
    };
    let admins = crate::orders::admins(&next);
    // A founding names admins who hold no leaf yet; a promotion does not.
    if let Some(prior) = prior.as_ref() {
        let prior_admins = crate::orders::admins(prior);
        if admins
            .iter()
            .any(|a| !prior_admins.contains(a) && person_key(a, leaves).is_none())
        {
            return PolicyDecision::Deny(DenyReason::AdminNeedsStampKey);
        }
    }
    let computed = keys_from_leaves(&admins, leaves);
    if stk.is_empty() || !same_entries(&stk, &computed) {
        return PolicyDecision::Deny(DenyReason::StampKeysInvalid);
    }
    PolicyDecision::Allow
}

/// WHAT AN EVENT WELCOME'S HOST JUDGE SAW, for the joiner's own log when it
/// refuses one ([`crate::group::Client::event_refusal_detail`]): the stage,
/// who signed and who joins, the state's `adm` and `stk`, the keys the leaves
/// give for it ([`keys_from_leaves`]), every leaf key read, and the signer's
/// own verified key. Public keys shown by their first 8 characters; nothing
/// here is secret, and it never leaves the device.
pub fn event_welcome_detail(
    stage: &str,
    meta: &[u8],
    signer: &str,
    joiner: &str,
    leaves: &[LeafKey],
    signer_key: Option<&LeafKey>,
) -> String {
    let short = |k: &[u8; 32]| {
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k);
        b[..8].to_owned()
    };
    let state = serde_json::from_slice::<Value>(meta).ok();
    let admins = state
        .as_ref()
        .map(crate::orders::admins)
        .unwrap_or_default();
    let stk = state
        .as_ref()
        .and_then(entries_of)
        .map(|e| {
            e.iter()
                .map(|e| format!("{}:{}", e.actor, short(&e.key)))
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| "unreadable".into());
    let computed = keys_from_leaves(&admins, leaves)
        .iter()
        .map(|e| format!("{}:{}", e.actor, short(&e.key)))
        .collect::<Vec<_>>()
        .join(",");
    let leaf_list = leaves
        .iter()
        .map(|l| format!("{}@{}:{}", l.actor, l.issued_at, short(&l.key)))
        .collect::<Vec<_>>()
        .join(",");
    let own = signer_key
        .map(|l| format!("{}@{}:{}", l.actor, l.issued_at, short(&l.key)))
        .unwrap_or_else(|| "none".into());
    format!(
        "stage={stage} signer={signer} joiner={joiner} adm=[{}] stk=[{stk}] from_leaves=[{computed}] leaves=[{leaf_list}] signer_leaf={own}",
        admins.join(",")
    )
}

/// One admin's stamp key, as `stk` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StampEntry {
    /// The admin's actor id, lowercase.
    pub actor: String,
    /// The public stamp key.
    pub key: [u8; 32],
}

impl StampEntry {
    /// `{"a","k"}`.
    pub fn to_json(&self) -> Value {
        json!({
            "a": self.actor,
            "k": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.key),
        })
    }

    /// One entry read strictly: exactly `a` and `k`; `a` a lowercase UUID;
    /// `k` a usable Ed25519 public key.
    pub fn from_json(value: &Value) -> Option<Self> {
        let map = value.as_object()?;
        if map.len() != 2 {
            return None;
        }
        let actor = map.get("a")?.as_str()?;
        let key = map.get("k")?.as_str()?;
        if !crate::orders::is_actor(actor) {
            return None;
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key)
            .ok()?;
        let key: [u8; 32] = bytes.try_into().ok()?;
        usable_key(&key).then(|| Self {
            actor: actor.to_owned(),
            key,
        })
    }
}

/// A key the server would take: a canonical, prime-order Ed25519 point.
pub(crate) fn usable_key(key: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|k| !k.is_weak())
}

/// The stamp keys a state names: `Some(empty)` when it names none, `None`
/// when `stk` does not read (not a list, too long, an entry that does not
/// read, a key or an admin named twice).
pub fn entries(map: &Map<String, Value>) -> Option<Vec<StampEntry>> {
    let Some(value) = map.get(STAMP_KEYS_KEY) else {
        return Some(Vec::new());
    };
    let items = value.as_array()?;
    if items.len() > MAX_STAMP_KEYS {
        return None;
    }
    let mut out: Vec<StampEntry> = Vec::with_capacity(items.len());
    for item in items {
        let entry = StampEntry::from_json(item)?;
        if out
            .iter()
            .any(|e| e.key == entry.key || e.actor == entry.actor)
        {
            return None;
        }
        out.push(entry);
    }
    Some(out)
}

/// [`entries`] of a state's JSON value; `None` for one that is not an
/// object.
pub fn entries_of(meta: &Value) -> Option<Vec<StampEntry>> {
    entries(meta.as_object()?)
}

/// The keys of `entries` as the server holds them: sorted, each once.
pub fn key_set(entries: &[StampEntry]) -> Vec<[u8; 32]> {
    let mut keys: Vec<[u8; 32]> = entries.iter().map(|e| e.key).collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// `SHA-256("peachy stamp set v1" ‖ k1 ‖ k2 ‖ …)` over a sorted set: what
/// the server answers for a handle's set, and what a stamp that changes the
/// set covers.
pub fn set_digest(keys: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SET_LABEL);
    for k in keys {
        h.update(k);
    }
    h.finalize().into()
}

/// What a stamp signs: `"peachy commit stamp v1" ‖ handle ‖ BE64(epoch) ‖
/// SHA-256(commit) ‖ (the new set's digest, or 32 zero bytes when the commit
/// leaves the set as it is)`. `commit` is the bytes exactly as submitted;
/// `epoch` the one the commit was built in.
pub fn stamp_message(
    handle: &[u8; 32],
    epoch: u64,
    commit: &[u8],
    new_set: Option<&[[u8; 32]]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(STAMP_LABEL.len() + 32 + 8 + 32 + 32);
    out.extend_from_slice(STAMP_LABEL);
    out.extend_from_slice(handle);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&Sha256::digest(commit));
    match new_set {
        Some(keys) => out.extend_from_slice(&set_digest(keys)),
        None => out.extend_from_slice(&[0u8; 32]),
    }
    out
}

/// The label of a GROUP LINK statement ([`link_statement`]).
pub const LINK_LABEL: &[u8] = b"peachy link stamp v1";

/// WHAT AN ADMIN STAMPS TO CHANGE A GOVERNED GROUP'S LINK: the
/// `SetGroupLink` fields as one statement, `"peachy link stamp v1" ‖
/// u8 len ‖ join key hash ‖ u8 closed ‖ u8 len ‖ reader key hash ‖
/// SHA-256(preview)`, which takes the commit's place in [`stamp_message`]
/// (no set): a governed handle's link moves only under a stamp by a key of
/// its set. It never reads as a commit: every submitted commit is an
/// envelope, whose first byte is its version, never `p`.
pub fn link_statement(
    join_key_hash: &[u8],
    closed: bool,
    preview: &[u8],
    reader_key_hash: &[u8],
) -> Result<Vec<u8>> {
    let len = |b: &[u8]| {
        u8::try_from(b.len())
            .ok()
            .filter(|n| *n == 0 || *n == 32)
            .ok_or_else(|| Error::invalid("a link hash is empty or 32 bytes"))
    };
    let mut out = Vec::with_capacity(LINK_LABEL.len() + 3 + 64 + 32);
    out.extend_from_slice(LINK_LABEL);
    out.push(len(join_key_hash)?);
    out.extend_from_slice(join_key_hash);
    out.push(u8::from(closed));
    out.push(len(reader_key_hash)?);
    out.extend_from_slice(reader_key_hash);
    out.extend_from_slice(&Sha256::digest(preview));
    Ok(out)
}

/// Whether `stamp` is a signature over `message` by a key of `set`: the
/// server's check, here for tests and the fixture door.
pub fn stamp_verifies(set: &[[u8; 32]], message: &[u8], stamp: &[u8]) -> bool {
    let Ok(signature) = ed25519_dalek::Signature::from_slice(stamp) else {
        return false;
    };
    set.iter().any(|key| {
        VerifyingKey::from_bytes(key).is_ok_and(|k| k.verify(message, &signature).is_ok())
    })
}

/// An admin's stamp key for `group_id`, from the store key of their account
/// key ([`crate::account_store::account_store_key`], either form): an
/// Ed25519 key whose seed is `HKDF-SHA256(store key, salt = empty, info =
/// "peachy stamp key v2" ‖ 0x00 ‖ group id)`. Every device of the account
/// derives the same one, a device restored from the PIN included, whose
/// identity root is new but whose store key is the account's.
pub fn stamp_signing_key(account_key: &[u8], group_id: &[u8]) -> Result<SigningKey> {
    let Ok(account_key) = crate::account_store::account_store_key(account_key) else {
        return Err(Error::invalid("an account key is 32 or 64 bytes"));
    };
    if group_id.is_empty() {
        return Err(Error::invalid("a group id must not be empty"));
    }
    let mut info = Vec::with_capacity(STAMP_KEY_DOMAIN.len() + 1 + group_id.len());
    info.extend_from_slice(STAMP_KEY_DOMAIN.as_bytes());
    info.push(0);
    info.extend_from_slice(group_id);
    let seed = crate::account_store::hkdf32(account_key, &info)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// The public stamp key [`stamp_signing_key`] derives.
pub fn stamp_public_key(account_key: &[u8], group_id: &[u8]) -> Result<[u8; 32]> {
    Ok(stamp_signing_key(account_key, group_id)?
        .verifying_key()
        .to_bytes())
}

/// The domain a RESTORE PROOF signs under ([`restore_statement`]).
pub const RESTORE_PROOF_DOMAIN: &[u8] = b"peachy restore v1";
/// A restore proof: one Ed25519 signature.
pub const RESTORE_PROOF_BYTES: usize = 64;

/// WHAT A RESTORE PROOF SIGNS: `"peachy restore v1" ‖ 0x00 ‖
/// u32be(len) ‖ group id ‖ the joining leaf's signature key`.
///
/// A device restored from the PIN holds the account's store key under a NEW
/// identity root, so its credentials carry a new account key and no leaf of
/// its person carries that key: a resync on the account key alone would
/// refuse it, and an admin whose every device was lost would lose the role
/// with them. Its stamp key for the group is the account's all the same
/// ([`stamp_signing_key`] derives it from the store key alone), and every
/// leaf of the person carries it. So the restored device signs its own
/// leaf's signature key with that stamp key: only a holder of the store key
/// can, and the signature names the one device and the one group it is for.
pub fn restore_statement(group_id: &[u8], device_key: &[u8]) -> Result<Vec<u8>> {
    let len =
        u32::try_from(group_id.len()).map_err(|_| Error::invalid("a group id is too long"))?;
    if group_id.is_empty() || device_key.len() != 32 {
        return Err(Error::invalid(
            "a restore proof names a group and a 32-byte device key",
        ));
    }
    let mut out = Vec::with_capacity(RESTORE_PROOF_DOMAIN.len() + 1 + 4 + group_id.len() + 32);
    out.extend_from_slice(RESTORE_PROOF_DOMAIN);
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(group_id);
    out.extend_from_slice(device_key);
    Ok(out)
}

/// A RESTORE PROOF for the device whose leaf signs with `device_key`, in
/// `group_id`, by the stamp key of `account_key` (either form; only its store
/// key is read).
pub fn sign_restore(
    account_key: &[u8],
    group_id: &[u8],
    device_key: &[u8],
) -> Result<[u8; RESTORE_PROOF_BYTES]> {
    let key = stamp_signing_key(account_key, group_id)?;
    Ok(sign(&key, &restore_statement(group_id, device_key)?))
}

/// WHETHER `proof` PROVES A RESTORED DEVICE of `actor` in `group_id`: it
/// verifies, over [`restore_statement`] for `device_key`, under a stamp key
/// that one of `leaves` (the person leaves of the group's tree, each with
/// the key it carries) of that same person carries. Answers that key, which
/// the restored device's own leaf must carry too; `None` otherwise.
pub fn restore_proven(
    group_id: &[u8],
    actor: &str,
    device_key: &[u8],
    proof: &[u8],
    leaves: &[LeafKey],
) -> Option<[u8; 32]> {
    let signature = ed25519_dalek::Signature::from_slice(proof).ok()?;
    let statement = restore_statement(group_id, device_key).ok()?;
    leaves
        .iter()
        .filter(|leaf| leaf.actor.eq_ignore_ascii_case(actor))
        .find(|leaf| {
            VerifyingKey::from_bytes(&leaf.key)
                .is_ok_and(|k| k.verify_strict(&statement, &signature).is_ok())
        })
        .map(|leaf| leaf.key)
}

/// What [`crate::group::Client::commit_stamp`] answers for a staged commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitStamp {
    /// The stamp `SubmitCommit` carries, or `None` when the handle takes
    /// none.
    pub stamp: Option<[u8; 64]>,
    /// The handle's new stamp set, sorted, when the commit changes it.
    pub set: Option<Vec<[u8; 32]>>,
    /// An unstamped OWN-SCOPE commit ([`crate::policy::is_own_scope`]) on a governed handle:
    /// `SubmitCommit` carries it with `scope = own`.
    pub own: bool,
}

impl CommitStamp {
    /// `{"stamp": base64url|null, "set": [base64url]|null, "own": bool}`, the form every
    /// binding hands it out in.
    pub fn to_json(&self) -> Value {
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        json!({
            "stamp": self.stamp.map(|s| b64(&s)),
            "set": self.set.as_ref().map(|keys| keys.iter().map(|k| b64(k)).collect::<Vec<_>>()),
            "own": self.own,
        })
    }
}

/// Sign `message` with `key`.
pub(crate) fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

/// Whether `entries` name only admins, as the policy requires of every new
/// state ([`crate::policy::judge_commit`]).
pub fn entries_fit(entries: &[StampEntry], admins: &[String]) -> bool {
    entries
        .iter()
        .all(|e| admins.iter().any(|a| a.eq_ignore_ascii_case(&e.actor)))
}

/// WHETHER A DEVICE HONORS THE SERVER'S SET (roots door call
/// `stampSetHonored`): the handle's set, as the server answers its
/// digest (`None`: the handle has no set), equals the stamp keys the sealed
/// state names. A group whose sealed state names none is honored only when
/// the server holds none either.
pub fn stamp_set_honored(meta: &Value, server_digest: Option<&[u8]>) -> bool {
    let sealed = entries_of(meta).unwrap_or_default();
    match server_digest {
        None => sealed.is_empty(),
        Some(digest) => !sealed.is_empty() && set_digest(&key_set(&sealed)) == digest,
    }
}

/// What an admin's device does about a group's governance (roots door call
/// `governanceStep`):
/// one reading every client offers "Update this group" by, says "needs
/// updating first" by, and draws the waiting line by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernanceStep {
    /// Governed: the sealed state is ([`crate::group_meta::authority`]) and
    /// the server's set is the sealed one; nothing for `me` to do.
    Governed,
    /// "Update this group": `me` founds it again by hand
    /// ([`crate::orders::refounding_meta`]). Answered only at the head, with
    /// the set read, to a person in `adm` whom the community's (or the
    /// organization's) roster names owner or admin, on a group not founded
    /// in the last [`FRESH_GROUP_SECONDS`], and only where it is needed: the
    /// group is not governed; or it is, a leaf carries `me`'s key, and either
    /// no seated leaf carries a key `stk` names (no admin's device is left to
    /// commit) or the server holds a set other than the sealed one.
    Update,
    /// `me` is an admin whose key `stk` does not name yet, and another
    /// admin's device that commits is seated: "Waiting for
    /// <Name>'s Peachy to finish making you an admin.", naming the first of
    /// the request's `committers` that is not `me`. No action.
    Waiting,
    /// `me` is an admin of a governed group whose device holds it
    /// UNCONFIRMED (joined by a resync not enough people confirmed yet):
    /// "Waiting for another member's Peachy to confirm this device." No
    /// action, and never [`Self::Update`] or [`Self::Waiting`].
    Confirming,
    /// The sealed state is governed and the server answers another set: the
    /// server does not hold the group's admins' keys.
    /// Every member's device flags it; an admin who can is answered
    /// [`Self::Update`] instead.
    Mismatch,
    /// Nothing for `me` to do here: not one of its admins, not a community
    /// admin, the group was founded in the last day, this device is behind
    /// the server's head, or nothing was read.
    None,
}

impl GovernanceStep {
    pub fn name(self) -> &'static str {
        match self {
            Self::Governed => "governed",
            Self::Update => "update",
            Self::Waiting => "waiting",
            Self::Confirming => "confirming",
            Self::Mismatch => "mismatch",
            Self::None => "none",
        }
    }
}

/// A group founded less than this long ago is never offered "Update this
/// group": its admins' keys are still coming in.
pub const FRESH_GROUP_SECONDS: u64 = 86_400;

/// What [`governance_step`] reads beside the sealed state and the set. The
/// device's own facts come from one core door,
/// [`crate::group::Client::governance_facts`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StepFacts {
    /// The epoch this device's copy of the group is at.
    pub local_epoch: u64,
    /// The epoch the server's head is at, from the same answer as the set's
    /// digest; `None` when no head was read. The step is judged only there.
    pub head_epoch: Option<u64>,
    /// The community's roster (the server's) names `me` owner or admin of
    /// the community the group belongs to, or, for an organization's group,
    /// the organization's roster does: what the server checks of every
    /// governed founding.
    pub community_admin: bool,
    /// This device commits in the group
    /// ([`crate::group::Client::commits_here`]): in a governed group, its
    /// account's key is in `stk`.
    pub commits: bool,
    /// A leaf in the tree carries `me`'s current stamp key for the group
    /// (this device's account's): `me` is seated with the key an Update's
    /// founding would carry.
    pub key_on_leaf: bool,
    /// The admins `stk` names whose named key a seated leaf carries: the
    /// people whose devices can commit here, in `stk`'s order.
    pub committers: Vec<String>,
    /// This device holds the group UNCONFIRMED (`governanceFacts`'
    /// `unconfirmed`).
    pub unconfirmed: bool,
    /// When the group was founded, or the earliest time this device knows it
    /// held it (unix seconds); `None` when unknown.
    pub founded_at: Option<u64>,
    /// Now (unix seconds); `None` when not given, which judges no group
    /// fresh.
    pub now: Option<u64>,
}

/// [`GovernanceStep`] for `me` in the group whose sealed state is `meta`,
/// with the server's set digest for its handle (`None`: no set; `unknown`
/// when the device has not read it) and [`StepFacts`].
///
/// Judged only at the head's epoch, with the digest read: a device one
/// commit behind a founding would otherwise read a set its state does not
/// name yet. `Update` is carried out only by hand.
pub fn governance_step(
    me: &str,
    meta: &Value,
    server_digest: Option<&[u8]>,
    unknown: bool,
    facts: &StepFacts,
) -> GovernanceStep {
    let me = me.to_ascii_lowercase();
    let at_head = facts.head_epoch == Some(facts.local_epoch);
    let admin = crate::orders::admins(meta).contains(&me);
    let fresh = match (facts.founded_at, facts.now) {
        (Some(at), Some(now)) => now < at.saturating_add(FRESH_GROUP_SECONDS),
        _ => false,
    };
    let may_update = at_head && !unknown && admin && facts.community_admin && !fresh;
    if crate::group_meta::authority(meta).governed {
        if admin && facts.unconfirmed {
            return GovernanceStep::Confirming;
        }
        if unknown {
            return GovernanceStep::Governed;
        }
        let honored = stamp_set_honored(meta, server_digest);
        if !at_head {
            return if honored {
                GovernanceStep::Governed
            } else {
                GovernanceStep::None
            };
        }
        if !honored {
            return if may_update && facts.key_on_leaf {
                GovernanceStep::Update
            } else {
                GovernanceStep::Mismatch
            };
        }
        if admin && !facts.commits {
            if facts
                .committers
                .iter()
                .any(|c| !c.eq_ignore_ascii_case(&me))
            {
                return GovernanceStep::Waiting;
            }
            if may_update && facts.key_on_leaf && facts.committers.is_empty() {
                return GovernanceStep::Update;
            }
        }
        return GovernanceStep::Governed;
    }
    if may_update {
        GovernanceStep::Update
    } else {
        GovernanceStep::None
    }
}

/// THE LEAVE GUARD (roots door call `mustNameAdminBeforeLeaving`): whether `me`
/// must name another admin before leaving the
/// group whose state is `meta`, `others` being everyone else seated. Yes when
/// `me` is an admin, somebody else is seated, and no other seated person is
/// an admin who can act: in a governed group, one whose key `stk` names (an
/// admin whose key is not in yet cannot commit, so leaving them alone
/// freezes the group); elsewhere, any admin. A DM never asks.
pub fn must_name_admin_before_leaving(meta: &Value, me: &str, others: &[String]) -> bool {
    must_name_admin_before_leaving_live(meta, me, others, None)
}

/// [`must_name_admin_before_leaving`], told `committers`: the admins a LIVE
/// leaf of whom carries their named key (`governanceFacts`' `committers`,
/// narrowed to the devices `ListDevices` still lists). In a governed group
/// only those count, so a deleted admin's leaf or a lost phone's never lets
/// the last admin who can act walk out. `None` counts every keyed admin
/// seated, as before.
pub fn must_name_admin_before_leaving_live(
    meta: &Value,
    me: &str,
    others: &[String],
    committers: Option<&[String]>,
) -> bool {
    let me = me.to_ascii_lowercase();
    if meta.get("dm") == Some(&Value::Bool(true)) || others.is_empty() {
        return false;
    }
    let admins = crate::orders::admins(meta);
    if !admins.contains(&me) {
        return false;
    }
    let seated = |a: &str| others.iter().any(|o| o.eq_ignore_ascii_case(a));
    if crate::group_meta::authority(meta).governed {
        let keyed = entries_of(meta).unwrap_or_default();
        let live = |a: &str| committers.is_none_or(|c| c.iter().any(|x| x.eq_ignore_ascii_case(a)));
        return !keyed.iter().any(|e| {
            e.actor != me && admins.contains(&e.actor) && seated(&e.actor) && live(&e.actor)
        });
    }
    !admins.iter().any(|a| *a != me && seated(a))
}
#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
    const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";

    fn entry(actor: &str, n: u8) -> StampEntry {
        StampEntry {
            actor: actor.into(),
            key: stamp_public_key(&[n; 32], b"g").unwrap(),
        }
    }

    fn governed(entries: &[StampEntry], admins: &[&str]) -> Value {
        json!({
            "v": 1,
            "adm": admins,
            "pol": {"meta": "adm"},
            "stk": entries.iter().map(StampEntry::to_json).collect::<Vec<_>>(),
        })
    }

    const CY: &str = "cccccccc-0000-4000-8000-000000000000";
    const NOW: u64 = 1_800_000_000;

    fn at_head() -> StepFacts {
        StepFacts {
            local_epoch: 4,
            head_epoch: Some(4),
            community_admin: true,
            commits: true,
            key_on_leaf: true,
            committers: vec![ADA.into()],
            unconfirmed: false,
            founded_at: None,
            now: None,
        }
    }

    #[test]
    fn every_device_of_an_account_derives_one_key_per_group() {
        let account = [7u8; 32];
        assert_eq!(
            stamp_public_key(&account, b"g1").unwrap(),
            stamp_public_key(&account, b"g1").unwrap()
        );
        assert_ne!(
            stamp_public_key(&account, b"g1").unwrap(),
            stamp_public_key(&account, b"g2").unwrap()
        );
        assert_ne!(
            stamp_public_key(&account, b"g1").unwrap(),
            stamp_public_key(&[8u8; 32], b"g1").unwrap()
        );
        assert!(stamp_signing_key(&[7u8; 31], b"g1").is_err());
        assert!(stamp_signing_key(&account, b"").is_err());
    }

    #[test]
    fn an_entry_round_trips_and_a_bad_one_does_not_read() {
        let e = entry(ADA, 1);
        assert_eq!(StampEntry::from_json(&e.to_json()), Some(e.clone()));
        let mut extra = e.to_json();
        extra["d"] = json!("device");
        assert_eq!(StampEntry::from_json(&extra), None);
        let mut short = e.to_json();
        short["k"] = json!("AAAA");
        assert_eq!(StampEntry::from_json(&short), None);
        // The identity point is weak.
        let mut weak = e.to_json();
        let mut id = [0u8; 32];
        id[0] = 1;
        weak["k"] = json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id));
        assert_eq!(StampEntry::from_json(&weak), None);
    }

    #[test]
    fn a_key_or_an_admin_named_twice_does_not_read() {
        let e = entry(ADA, 1);
        assert_eq!(entries_of(&governed(&[e.clone(), e], &[ADA])), None);
        let twice = governed(&[entry(ADA, 1), entry(ADA, 2)], &[ADA]);
        assert_eq!(entries_of(&twice), None);
    }

    #[test]
    fn a_stamp_verifies_under_its_set_only() {
        let key = stamp_signing_key(&[7; 32], b"g").unwrap();
        let other = stamp_signing_key(&[8; 32], b"g").unwrap();
        let msg = stamp_message(&[1; 32], 3, b"commit", None);
        let stamp = sign(&key, &msg);
        assert!(stamp_verifies(
            &[key.verifying_key().to_bytes()],
            &msg,
            &stamp
        ));
        assert!(!stamp_verifies(
            &[other.verifying_key().to_bytes()],
            &msg,
            &stamp
        ));
        let moved = stamp_message(&[1; 32], 4, b"commit", None);
        assert!(!stamp_verifies(
            &[key.verifying_key().to_bytes()],
            &moved,
            &stamp
        ));
    }

    fn leaf(actor: &str, n: u8, issued_at: i64) -> LeafKey {
        LeafKey {
            actor: actor.into(),
            issued_at,
            key: entry(actor, n).key,
        }
    }

    #[test]
    fn stk_is_computed_from_adm_and_the_leaves() {
        let leaves = [leaf(ADA, 1, 10), leaf(BO, 2, 10)];
        // Only admins are named, each by their own leaves' key.
        assert_eq!(
            keys_from_leaves(&[ADA.into()], &leaves),
            vec![entry(ADA, 1)]
        );
        assert_eq!(
            keys_from_leaves(&[ADA.into(), BO.into()], &leaves),
            vec![entry(ADA, 1), entry(BO, 2)]
        );
        // An admin whose leaves carry no key is not named.
        assert_eq!(
            keys_from_leaves(&[ADA.into(), BO.into()], &leaves[..1]),
            vec![entry(ADA, 1)]
        );
        // Leaves that disagree: the newest credential's key wins, and of
        // two issued together, the lower key.
        let changed = [leaf(ADA, 1, 10), leaf(ADA, 3, 20)];
        assert_eq!(person_key(ADA, &changed), Some(entry(ADA, 3).key));
        let tied = [leaf(ADA, 1, 10), leaf(ADA, 3, 10)];
        let low = entry(ADA, 1).key.min(entry(ADA, 3).key);
        assert_eq!(person_key(ADA, &tied), Some(low));
    }

    #[test]
    fn the_leaf_judge_refuses_planting_unkeyed_admins_and_an_empty_set() {
        use crate::rules::{DenyReason, PolicyDecision};
        let leaves = [leaf(ADA, 1, 10), leaf(BO, 2, 10)];
        let prior = serde_json::to_vec(&governed(&[entry(ADA, 1)], &[ADA])).unwrap();
        let judge = |next: &Value, leaves: &[LeafKey]| {
            judge_leaf_keys(Some(&prior), &serde_json::to_vec(next).unwrap(), leaves)
        };
        // Bo made an admin, his own key named in the same commit.
        let promoted = governed(&[entry(ADA, 1), entry(BO, 2)], &[ADA, BO]);
        assert_eq!(judge(&promoted, &leaves), PolicyDecision::Allow);
        // A key under Bo's name that his leaves do not carry: planted.
        let planted = governed(&[entry(ADA, 1), entry(BO, 9)], &[ADA, BO]);
        assert_eq!(
            judge(&planted, &leaves),
            PolicyDecision::Deny(DenyReason::StampKeysInvalid)
        );
        // Promoted without his key named: refused, as the core computes it.
        let unnamed = governed(&[entry(ADA, 1)], &[ADA, BO]);
        assert_eq!(
            judge(&unnamed, &leaves),
            PolicyDecision::Deny(DenyReason::StampKeysInvalid)
        );
        // A person whose leaves carry no key is not made an admin.
        assert_eq!(
            judge(&unnamed, &leaves[..1]),
            PolicyDecision::Deny(DenyReason::AdminNeedsStampKey)
        );
        // No key left.
        let empty = governed(&[], &[ADA]);
        assert_eq!(
            judge(&empty, &[]),
            PolicyDecision::Deny(DenyReason::StampKeysInvalid)
        );
        // A group with no keys before or after is not judged here.
        let bare = serde_json::to_vec(&json!({"v": 1, "adm": [ADA]})).unwrap();
        assert_eq!(
            judge_leaf_keys(Some(&bare), &bare, &[]),
            PolicyDecision::Allow
        );
        // The core's own write passes.
        let written = with_leaf_keys(&planted, &leaves).unwrap();
        assert_eq!(judge(&written, &leaves), PolicyDecision::Allow);
        // A founding names admins who hold no leaf yet, and only the keys
        // its leaves carry.
        let founding = governed(&[entry(ADA, 1)], &[ADA, BO]);
        assert_eq!(
            judge_leaf_keys(None, &serde_json::to_vec(&founding).unwrap(), &leaves[..1]),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn the_server_set_is_honored_only_when_it_is_the_sealed_one() {
        let e = entry(ADA, 1);
        let meta = governed(std::slice::from_ref(&e), &[ADA]);
        let digest = set_digest(&key_set(&[e]));
        assert!(stamp_set_honored(&meta, Some(&digest)));
        assert!(!stamp_set_honored(&meta, None));
        assert!(!stamp_set_honored(&meta, Some(&[0u8; 32])));
        let bare = json!({"v": 1, "adm": [ADA]});
        assert!(stamp_set_honored(&bare, None));
        assert!(!stamp_set_honored(&bare, Some(&digest)));
    }

    #[test]
    fn the_governance_step() {
        let e = entry(ADA, 1);
        let meta = governed(std::slice::from_ref(&e), &[ADA, BO]);
        let digest = set_digest(&key_set(&[e]));
        let step = |me, meta: &Value, digest: Option<&[u8]>, facts: &StepFacts| {
            governance_step(me, meta, digest, false, facts)
        };
        let at_head = at_head();
        assert_eq!(
            step(ADA, &meta, Some(&digest), &at_head),
            GovernanceStep::Governed
        );
        // A governed state with another set at the server: an
        // admin who can is told to update; everyone else flags it.
        assert_eq!(
            step(ADA, &meta, Some(&[9; 32]), &at_head),
            GovernanceStep::Update
        );
        let member = StepFacts {
            commits: false,
            key_on_leaf: false,
            community_admin: false,
            ..at_head.clone()
        };
        assert_eq!(
            step(CY, &meta, Some(&[9; 32]), &member),
            GovernanceStep::Mismatch
        );
        // Bo is an admin whose key is not in yet, and Ada's device is
        // seated: he waits for it, never "Update".
        let bo_waits = StepFacts {
            commits: false,
            key_on_leaf: false,
            ..at_head.clone()
        };
        assert_eq!(
            step(BO, &meta, Some(&digest), &bo_waits),
            GovernanceStep::Waiting
        );
        // His key is on his leaf but not committed in yet: still waiting.
        let keyed = StepFacts {
            key_on_leaf: true,
            ..bo_waits.clone()
        };
        assert_eq!(
            step(BO, &meta, Some(&digest), &keyed),
            GovernanceStep::Waiting
        );
        // No device that commits is seated, and his key is on a leaf: he
        // founds it again.
        let alone = StepFacts {
            committers: vec![],
            ..keyed.clone()
        };
        assert_eq!(
            step(BO, &meta, Some(&digest), &alone),
            GovernanceStep::Update
        );
        // ...but not as a room admin the community's roster does not name,
        // not without his key on a leaf, and not in the group's first day.
        for not_now in [
            StepFacts {
                community_admin: false,
                ..alone.clone()
            },
            StepFacts {
                key_on_leaf: false,
                ..alone.clone()
            },
            StepFacts {
                founded_at: Some(NOW - 3_600),
                now: Some(NOW),
                ..alone.clone()
            },
        ] {
            assert_eq!(
                step(BO, &meta, Some(&digest), &not_now),
                GovernanceStep::Governed
            );
        }
        let a_day_on = StepFacts {
            founded_at: Some(NOW - FRESH_GROUP_SECONDS),
            now: Some(NOW),
            ..alone.clone()
        };
        assert_eq!(
            step(BO, &meta, Some(&digest), &a_day_on),
            GovernanceStep::Update
        );
        // A member whose device does not commit proposes.
        assert_eq!(
            step(CY, &meta, Some(&digest), &member),
            GovernanceStep::Governed
        );
        // Behind the head: governed when the set is the sealed one, else
        // nothing.
        let behind = StepFacts {
            local_epoch: 3,
            ..alone.clone()
        };
        assert_eq!(
            step(BO, &meta, Some(&digest), &behind),
            GovernanceStep::Governed
        );
        assert_eq!(
            step(BO, &meta, Some(&[9; 32]), &behind),
            GovernanceStep::None
        );
        let bare = json!({"v": 1, "adm": [ADA], "pol": {"meta": "adm"}});
        // Not governed: founded again, never brought under the rule in place.
        assert_eq!(step(ADA, &bare, None, &at_head), GovernanceStep::Update);
        // Not a community admin: the server would refuse it.
        let not_admin = StepFacts {
            community_admin: false,
            ..at_head.clone()
        };
        assert_eq!(step(ADA, &bare, None, &not_admin), GovernanceStep::None);
        // Founded in the last day: not offered.
        let fresh = StepFacts {
            founded_at: Some(NOW),
            now: Some(NOW + 60),
            ..at_head.clone()
        };
        assert_eq!(step(ADA, &bare, None, &fresh), GovernanceStep::None);
        // Behind the head, or no head read: nothing.
        let behind = StepFacts {
            local_epoch: 3,
            ..at_head.clone()
        };
        assert_eq!(
            step(ADA, &bare, Some(&digest), &behind),
            GovernanceStep::None
        );
        let unread = StepFacts {
            head_epoch: None,
            ..at_head.clone()
        };
        assert_eq!(step(ADA, &bare, None, &unread), GovernanceStep::None);
        assert_eq!(
            governance_step(ADA, &bare, None, true, &at_head),
            GovernanceStep::None
        );
        // A handle somebody squatted.
        assert_eq!(
            step(ADA, &bare, Some(&digest), &at_head),
            GovernanceStep::Update
        );
        assert_eq!(
            step(BO, &bare, Some(&digest), &at_head),
            GovernanceStep::None
        );
    }

    #[test]
    fn the_leave_guard_counts_only_keyed_admins() {
        let others = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        // Ada and Bo are admins, but only Ada's key is in: she may not leave
        // Bo alone with Cy.
        let meta = governed(&[entry(ADA, 1)], &[ADA, BO]);
        assert!(must_name_admin_before_leaving(
            &meta,
            ADA,
            &others(&[BO, CY])
        ));
        // Bo may leave: Ada's key is in.
        assert!(!must_name_admin_before_leaving(
            &meta,
            BO,
            &others(&[ADA, CY])
        ));
        // With Bo's key in, Ada may leave.
        let both = governed(&[entry(ADA, 1), entry(BO, 2)], &[ADA, BO]);
        assert!(!must_name_admin_before_leaving(
            &both,
            ADA,
            &others(&[BO, CY])
        ));
        // Alone, or a member: never asked.
        assert!(!must_name_admin_before_leaving(&meta, ADA, &[]));
        assert!(!must_name_admin_before_leaving(&meta, CY, &others(&[ADA])));
        // Not governed: any other seated admin counts.
        let flat = json!({"v": 1, "adm": [ADA, BO]});
        assert!(!must_name_admin_before_leaving(&flat, ADA, &others(&[BO])));
        assert!(must_name_admin_before_leaving(&flat, ADA, &others(&[CY])));
        assert!(!must_name_admin_before_leaving(
            &json!({"dm": true, "adm": [ADA]}),
            ADA,
            &others(&[BO])
        ));
    }
}

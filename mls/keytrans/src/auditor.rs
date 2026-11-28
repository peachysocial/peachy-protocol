// SPDX-License-Identifier: MIT
//! The third-party auditor (draft-ietf-keytrans-protocol-05 §15.2): it
//! replays each log entry's [`AuditorUpdate`], refuses any that does not
//! extend the entries before it, and signs [`AuditorTreeHead`]s for the one
//! lineage it has verified.
//!
//! Compiled with the `auditor` feature (and in tests). It runs as wasm in
//! Node, so it takes its key seed and its inputs as arguments and keeps its
//! state in memory: no clock, no randomness, no storage.
//!
//! # What an [`Auditor`] holds
//!
//! The log as far as it has verified it, and nothing about any label: the
//! tree size, the rightmost entry (its timestamp and prefix tree root) and
//! the full subtrees of the log tree before it. That is enough to check the
//! next entry and to compute the log's root. Its state only moves forward,
//! one verified entry at a time; there is no way to set it back, so every
//! head it signs extends every head it signed before.
//!
//! # Checking one entry (§15.2)
//!
//! [`Auditor::apply`] takes the entry's position, its update and, when the
//! host has it, the entry the log claims to have written. It refuses, and
//! keeps its state, unless:
//!
//! 1. the position is the next one (a replayed, skipped or reordered entry
//!    names the wrong one);
//! 2. the timestamp is not before the previous entry's;
//! 3. `added` is sorted by VRF output, with no output twice;
//! 4. `removed` is empty: the configuration sets no maximum lifetime, so
//!    the log may never remove a leaf (§7.1), which also makes step 5 of
//!    §15.2, a removed leaf having been in a distinguished entry, moot;
//! 5. the proof searches the previous prefix tree for every added key, in
//!    order, and none of them is there;
//! 6. the proof evaluates to the previous entry's prefix tree root, the one
//!    this auditor computed (for the first entry, the empty tree's);
//! 7. inserting the added leaves into what the proof reveals gives the new
//!    prefix tree root, and, when the host passed the log's entry, that
//!    entry has this timestamp and this root.
//!
//! Then it adds the entry's leaf to its log tree. An update carries no new
//! prefix tree root, so a changed commitment, or an added leaf dropped
//! together with its search, only changes the root the auditor computes:
//! without the log's entry to compare with, it would sign a head the log
//! cannot use (the log checks every auditor head against its own root),
//! but not a head over a history it did not verify.
//!
//! [`Auditor::sign_head`] signs the current state (§15.2 step 8): the
//! timestamp of the rightmost entry, the tree size and the log tree root,
//! under the auditor's [`Configuration`].
//!
//! # Instances, handoffs and cold starts
//!
//! The key is made from a seed the host draws at launch and is never
//! exported. Each launch is a new instance with a new key:
//!
//! Every instance starts on the empty log ([`Auditor::new`]) and verifies
//! every entry from the first before it signs anything. A predecessor's
//! word is a record, never a shortcut: nothing builds an instance from a
//! checkpoint it did not compute itself.
//!
//! - **The first instance** has no predecessor.
//! - **A handoff.** The running instance signs a head at its current state
//!   and a [`Handoff`] naming the successor's key ([`Auditor::hand_off`]).
//!   The successor replays the log from the first entry to exactly the
//!   handoff's size, and records the predecessor's signature only if the
//!   handed state is the one it computed itself
//!   ([`Auditor::confirm_handoff`]). Handing off does not stop the
//!   predecessor: both sign only what they verified, one lineage, and the
//!   host stops the predecessor ([`Auditor::retire`]) once the successor is
//!   live.
//! - **A cold start**, with no handoff: the new instance verifies every
//!   entry up to the predecessor's latest head, and checks that head's
//!   signature over the root it computed ([`Auditor::confirm_predecessor`]).
//!
//! [`Auditor::instance`] gives the instance's
//! [`AuditorInstance`] value for the log's `k` label.
//!
//! # External auditors
//!
//! A long-lived auditor of someone other than Peachy
//! (docs/transparency.md §Outside auditors) uses the same checks, plus three:
//!
//! - **The log's signature.** [`Auditor::apply_signed`] takes the log's
//!   signature over each entry's tree head under this auditor's
//!   configuration, and refuses one that does not verify, or a missing one
//!   from the first position the log signs for this key
//!   ([`Auditor::with_first_signed`]). [`Auditor::sign_head_attested`] signs
//!   only at a size whose entry carried a signature that verified.
//! - **Its own state.** [`Auditor::restore`] resumes from the auditor's own
//!   checkpoint and last head; after losing them, it replays from the first
//!   entry and checks the last head it published with
//!   [`Auditor::confirm_own_head`] before signing anything.
//! - **The other auditors.** It keeps the log's root at every size whose
//!   entry is within `max_auditor_lag` of the newest ([`Auditor::root_at`]),
//!   and checks another auditor's published head against it
//!   ([`Auditor::check_peer_head`]): two authentic heads over two roots at
//!   one size prove a fork.
//!
//! The library has no clock: holding back an entry timestamped too far
//! ahead of the auditor's clock is the host's.
//!
//! # The start position
//!
//! A client rebuilds the configuration an auditor head is signed under from
//! the instance's logged `start_position`, so the configuration's
//! `auditor_start_pos` is the instance's `start_position`: 0, since every
//! instance verifies the log from its first entry.

use crate::codec::{decode, encode, v8};
use crate::error::Error;
use crate::head::{
    auditor_key, sign_auditor_tree_head, verify_auditor_tree_head, verify_tree_head,
};
use crate::log_tree::{full_subtrees, leaf_hash, parent_hash, root_from_full_subtrees, Subtree};
use crate::prefix_proof::{bit, evaluate_skeleton, PrefixSearch, Skeleton, EMPTY};
use crate::profile::values::AuditorInstance;
use crate::suite::{Hash, PublicKey, SecretKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::verify::rotation_message;
use crate::wire::{
    AuditorTreeHead, AuditorUpdate, Configuration, KeyedAuditorTreeHead, LogEntry, ModeConfig,
    PrefixLeaf, PrefixSearchOutcome, TreeHead, TreeHeadSignature,
};
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};

/// The deepest a prefix tree leaf can sit: a search result's depth is a
/// `uint8` on the wire, so a deeper leaf could never be proved.
const MAX_DEPTH: usize = 255;

/// The context string that opens the bytes of a handoff signature. An
/// `AuditorTreeHeadTBS` opens with the cipher suite (`0x0002`), and this
/// opens with its own length byte, so neither can be read as the other.
const HANDOFF_CONTEXT: &[u8] = b"peachy keytrans auditor handoff v1";

/// Everything the auditor refuses, one variant per check.
///
/// No variant names a label or a value: the auditor never sees one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuditError {
    /// The configuration is not one this auditor can sign under: not in
    /// third-party auditing mode, naming another auditor key, setting a
    /// maximum lifetime, or with an `auditor_start_pos` this instance cannot
    /// claim.
    #[error("unusable configuration: {0}")]
    Configuration(&'static str),
    /// This instance was retired ([`Auditor::retire`]) and signs nothing
    /// more.
    #[error("the auditor is retired")]
    Retired,
    /// The update is not for the next position: a replayed, skipped or
    /// reordered entry.
    #[error("update for position {got}, expected {expected}")]
    WrongPosition {
        /// The next position, the auditor's tree size.
        expected: u64,
        /// The position the update was given for.
        got: u64,
    },
    /// The timestamp is before the previous entry's (§15.2 step 1).
    #[error("timestamp before the previous entry's")]
    TimestampBackwards,
    /// `added` is not sorted by VRF output, or has one twice (step 2).
    #[error("added leaves not in strictly ascending order")]
    AddedNotSorted,
    /// The update removes leaves, and the configuration sets no maximum
    /// lifetime (steps 4 and 5).
    #[error("a leaf removed from a log that keeps every entry")]
    RemovalNotAllowed,
    /// The proof shows an added key already in the previous prefix tree
    /// (step 3).
    #[error("an added key is already in the prefix tree")]
    AddedAlreadyPresent,
    /// The proof does not evaluate to the previous prefix tree root this
    /// auditor holds (step 6): the update was made against another tree.
    #[error("the update does not extend the previous entry")]
    PreviousRootMismatch,
    /// The entry the log claims to have written differs from the one the
    /// update gives: another timestamp or another prefix tree root (step 7).
    #[error("the log's entry differs from the update's")]
    ClaimedEntryMismatch,
    /// The proof is malformed: results that do not match the searches, the
    /// wrong number of elements, searches that disagree.
    #[error("malformed update: {0}")]
    Malformed(Error),
    /// Nothing to sign or hand off: the auditor has verified no entry.
    #[error("the auditor has verified no entry")]
    Empty,
    /// A checkpoint whose parts do not fit together.
    #[error("inconsistent checkpoint: {0}")]
    Checkpoint(&'static str),
    /// The predecessor's head does not cover the state it is checked against,
    /// or its signature does not verify.
    #[error("the predecessor's head does not verify: {0}")]
    PredecessorHead(&'static str),
    /// The handoff names another successor, or its signature does not verify.
    #[error("the handoff does not verify: {0}")]
    Handoff(&'static str),
    /// The log's signature over the entry's tree head does not verify under
    /// this auditor's configuration.
    #[error("the log's signature does not verify")]
    LogSignature,
    /// No log signature where one is due: an entry at or after the first
    /// position the log signs for this key, or a head asked for at a size
    /// whose entry carried none.
    #[error("no log signature at this size")]
    NoLogSignature,
    /// This auditor's own head does not cover the state it is checked
    /// against, or its signature does not verify.
    #[error("this auditor's own head does not verify: {0}")]
    OwnHead(&'static str),
    /// Another auditor's head, signed under its key, over a root that is not
    /// this auditor's at that size: the log showed the two of them two
    /// histories.
    #[error("another auditor signed another root at a size this auditor holds")]
    PeerFork,
}

/// The auditor's result type.
pub type AuditResult<T> = core::result::Result<T, AuditError>;

impl From<Error> for AuditError {
    fn from(err: Error) -> Self {
        AuditError::Malformed(err)
    }
}

/// The state a handoff carries: the log at `tree_size` entries, as
/// the full subtrees of the entries before the rightmost one, and the
/// rightmost entry itself. Built by [`Auditor::checkpoint`]. A successor
/// never adopts it: it compares it with the state it computed itself
/// ([`Auditor::confirm_handoff`]).
///
/// ```text
/// struct {
///   uint64 tree_size;
///   LogEntry last;
///   HashValue preceding<0..2^8-1>;
/// } Checkpoint;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct Checkpoint {
    /// The number of entries verified.
    pub tree_size: u64,
    /// The rightmost entry.
    pub last: LogEntry,
    /// The values of the full subtrees of the first `tree_size - 1` entries,
    /// left to right.
    #[tls_codec(with = "v8")]
    pub preceding: Vec<Hash>,
}

impl Checkpoint {
    /// The checkpoint's bytes.
    pub fn to_bytes(&self) -> AuditResult<Vec<u8>> {
        Ok(encode(self)?)
    }

    /// Parses a checkpoint, refusing trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> AuditResult<Self> {
        Ok(decode(bytes)?)
    }

    /// The state the checkpoint describes, after checking that the parts
    /// fit: at least one entry, and one value per full subtree of the
    /// entries before the last.
    fn state(&self) -> AuditResult<State> {
        let before = self
            .tree_size
            .checked_sub(1)
            .ok_or(AuditError::Checkpoint("no entries"))?;
        let shape = full_subtrees(before);
        if shape.len() != self.preceding.len() {
            return Err(AuditError::Checkpoint(
                "wrong number of full subtree values",
            ));
        }
        let preceding: Vec<(Subtree, Hash)> = shape
            .into_iter()
            .zip(self.preceding.iter().copied())
            .collect();
        let mut frontier = preceding.clone();
        push_leaf(&mut frontier, before, leaf_hash(&self.last)?)?;
        Ok(State {
            size: self.tree_size,
            last: Some(self.last),
            preceding,
            frontier,
        })
    }
}

/// What a retiring instance gives its successor: a head at its last state,
/// the state itself, and its signature over the handoff.
///
/// The signature is over the TLS encoding of
///
/// ```text
/// struct {
///   opaque context<0..2^8-1>;      // "peachy keytrans auditor handoff v1"
///   opaque successor_key[32];
///   uint64 tree_size;
///   uint64 timestamp;
///   HashValue root;                // the log tree root at tree_size
/// } AuditorHandoffTBS;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct Handoff {
    /// The successor's public key.
    pub successor_key: [u8; PUBLIC_KEY_LEN],
    /// The predecessor's head at the checkpoint.
    pub head: AuditorTreeHead,
    /// The state the head covers.
    pub checkpoint: Checkpoint,
    /// The predecessor's signature over the handoff.
    pub signature: [u8; SIGNATURE_LEN],
}

impl Handoff {
    /// The handoff's bytes.
    pub fn to_bytes(&self) -> AuditResult<Vec<u8>> {
        Ok(encode(self)?)
    }

    /// Parses a handoff, refusing trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> AuditResult<Self> {
        Ok(decode(bytes)?)
    }
}

/// The log tree's root at one size, kept for comparing other auditors'
/// heads ([`Auditor::check_peer_head`]).
///
/// ```text
/// struct {
///   uint64 tree_size;
///   uint64 timestamp;                // the entry at tree_size - 1
///   HashValue root;
/// } RecentRoot;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct RecentRoot {
    /// The number of entries.
    pub tree_size: u64,
    /// The rightmost entry's timestamp.
    pub timestamp: u64,
    /// The log tree's root.
    pub root: Hash,
}

/// The most recent roots an auditor keeps: a persisted state lists them in
/// a vector of up to 2^16 - 1 elements.
pub const MAX_RECENT_ROOTS: usize = 0xffff;

/// The bytes a handoff signature covers.
fn handoff_tbs(
    successor_key: &[u8; PUBLIC_KEY_LEN],
    tree_size: u64,
    timestamp: u64,
    root: &Hash,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + HANDOFF_CONTEXT.len() + 32 + 16 + 32);
    // The context is shorter than 256 bytes, so its length is one byte.
    out.push(HANDOFF_CONTEXT.len() as u8);
    out.extend_from_slice(HANDOFF_CONTEXT);
    out.extend_from_slice(successor_key);
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(root);
    out
}

/// The log as the auditor has verified it.
#[derive(Clone)]
struct State {
    /// The number of entries.
    size: u64,
    /// The rightmost entry, if any.
    last: Option<LogEntry>,
    /// The full subtrees of the log tree at `size - 1`, left to right (empty
    /// while `size` is 0): what a [`Checkpoint`] carries.
    preceding: Vec<(Subtree, Hash)>,
    /// The full subtrees of the log tree at `size`, left to right.
    frontier: Vec<(Subtree, Hash)>,
}

impl State {
    fn empty() -> Self {
        State {
            size: 0,
            last: None,
            preceding: Vec::new(),
            frontier: Vec::new(),
        }
    }

    fn prefix_root(&self) -> Hash {
        self.last.map_or(EMPTY, |e| e.prefix_tree)
    }

    fn root(&self) -> AuditResult<Hash> {
        if self.size == 0 {
            return Err(AuditError::Empty);
        }
        Ok(root_from_full_subtrees(&self.frontier)?)
    }
}

/// Adds the leaf at `index` (the tree's size before it) to a tree's full
/// subtrees, merging equal neighbours as the log tree does.
fn push_leaf(frontier: &mut Vec<(Subtree, Hash)>, index: u64, value: Hash) -> AuditResult<()> {
    frontier.push((Subtree::leaf(index), value));
    while let [.., (left, lv), (right, rv)] = frontier.as_slice() {
        if left.size != right.size {
            break;
        }
        let merged = (
            Subtree::new(left.start, left.size * 2)?,
            parent_hash(lv, left.is_leaf(), rv, right.is_leaf()),
        );
        frontier.truncate(frontier.len() - 2);
        frontier.push(merged);
    }
    Ok(())
}

/// Inserts `leaf` under `node`, which sits `depth` deep, keeping every leaf
/// at the shallowest depth no other key shares its path.
fn insert(node: &mut Skeleton, leaf: PrefixLeaf, depth: usize) -> AuditResult<()> {
    match node {
        Skeleton::Empty => {
            *node = Skeleton::Leaf(leaf);
            Ok(())
        }
        Skeleton::Leaf(other) => {
            if other.vrf_output == leaf.vrf_output {
                return Err(AuditError::AddedAlreadyPresent);
            }
            *node = split(*other, leaf, depth)?;
            Ok(())
        }
        Skeleton::Parent(l, r) => {
            let child = if bit(&leaf.vrf_output, depth) { r } else { l };
            insert(child, leaf, depth + 1)
        }
        Skeleton::Copath(_) | Skeleton::Unknown => Err(AuditError::Malformed(
            Error::MalformedProof("an added key's path is not in the proof"),
        )),
    }
}

/// The subtree `depth` deep holding two leaves with distinct keys that share
/// their first `depth` bits.
fn split(a: PrefixLeaf, b: PrefixLeaf, depth: usize) -> AuditResult<Skeleton> {
    if depth >= MAX_DEPTH {
        return Err(AuditError::Malformed(Error::MalformedProof(
            "two keys share every provable bit",
        )));
    }
    let (ab, bb) = (bit(&a.vrf_output, depth), bit(&b.vrf_output, depth));
    let (left, right) = match (ab, bb) {
        (false, true) => (Skeleton::Leaf(a), Skeleton::Leaf(b)),
        (true, false) => (Skeleton::Leaf(b), Skeleton::Leaf(a)),
        (false, false) => (split(a, b, depth + 1)?, Skeleton::Empty),
        (true, true) => (Skeleton::Empty, split(a, b, depth + 1)?),
    };
    Ok(Skeleton::Parent(Box::new(left), Box::new(right)))
}

/// The prefix tree root after `update`, if it extends a tree whose root is
/// `previous` (§15.2 steps 2 to 7).
fn next_prefix_root(previous: &Hash, update: &AuditorUpdate) -> AuditResult<Hash> {
    if !update
        .added
        .windows(2)
        .all(|p| p[0].vrf_output < p[1].vrf_output)
    {
        return Err(AuditError::AddedNotSorted);
    }
    if !update.removed.is_empty() {
        return Err(AuditError::RemovalNotAllowed);
    }
    let searches: Vec<PrefixSearch> = update
        .added
        .iter()
        .map(|l| PrefixSearch {
            vrf_output: l.vrf_output,
            commitment: None,
        })
        .collect();
    if update.proof.results.len() == searches.len()
        && update
            .proof
            .results
            .iter()
            .any(|r| r.outcome == PrefixSearchOutcome::Inclusion)
    {
        return Err(AuditError::AddedAlreadyPresent);
    }
    let mut skeleton = evaluate_skeleton(&searches, &update.proof)?;
    if skeleton.hash()? != *previous {
        return Err(AuditError::PreviousRootMismatch);
    }
    for leaf in &update.added {
        insert(&mut skeleton, *leaf, 0)?;
    }
    Ok(skeleton.hash()?)
}

/// The auditor key and start position `config` names, after checking that
/// this auditor can sign under it.
fn check_config(config: &Configuration, key: &SecretKey) -> AuditResult<u64> {
    config
        .ciphersuite
        .require_supported()
        .map_err(|_| AuditError::Configuration("unsupported cipher suite"))?;
    let ModeConfig::ThirdPartyAuditing {
        auditor_start_pos,
        auditor_public_key,
        ..
    } = &config.mode
    else {
        return Err(AuditError::Configuration(
            "not in third-party auditing mode",
        ));
    };
    if auditor_public_key[..] != key.public_key().to_bytes() {
        return Err(AuditError::Configuration("names another auditor key"));
    }
    if config.maximum_lifetime.is_some() {
        return Err(AuditError::Configuration(
            "a maximum lifetime is not supported",
        ));
    }
    Ok(*auditor_start_pos)
}

/// The `max_auditor_lag` `config` names (0 outside third-party auditing).
fn max_lag(config: &Configuration) -> u64 {
    match &config.mode {
        ModeConfig::ThirdPartyAuditing {
            max_auditor_lag, ..
        } => *max_auditor_lag,
        _ => 0,
    }
}

/// `config` naming another auditor key and start position.
fn with_instance(config: &Configuration, key: &[u8; PUBLIC_KEY_LEN], start: u64) -> Configuration {
    let mut c = config.clone();
    if let ModeConfig::ThirdPartyAuditing {
        auditor_start_pos,
        auditor_public_key,
        ..
    } = &mut c.mode
    {
        *auditor_start_pos = start;
        *auditor_public_key = key.to_vec();
    }
    c
}

/// Signs the rotation statement (docs/transparency.md §The core's doors): the
/// key made from `seed` names `new_key` as its successor in the slot `id`,
/// over `"peachy keytrans auditor rotation v1" || 0x00 || id || 0x00 ||
/// new_key`. [`crate::verify::verify_rotation`] checks it.
pub fn sign_rotation(
    seed: &[u8; 32],
    id: &str,
    new_key: &[u8; PUBLIC_KEY_LEN],
) -> [u8; SIGNATURE_LEN] {
    SecretKey::from_seed(seed).sign(&rotation_message(id, new_key))
}

/// The auditor key `config` names.
fn named_key(config: &Configuration) -> AuditResult<[u8; PUBLIC_KEY_LEN]> {
    auditor_key(config)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or(AuditError::Configuration(
            "the predecessor's configuration names no auditor key",
        ))
}

/// `config` with its auditor key and start position cleared, to compare two
/// instances' configurations on everything else.
fn without_instance(config: &Configuration) -> Configuration {
    let mut c = config.clone();
    if let ModeConfig::ThirdPartyAuditing {
        auditor_start_pos,
        auditor_public_key,
        ..
    } = &mut c.mode
    {
        *auditor_start_pos = 0;
        auditor_public_key.clear();
    }
    c
}

/// One auditor instance: its key, the configuration it signs under, and the
/// log as far as it has verified it.
pub struct Auditor {
    key: SecretKey,
    config: Configuration,
    state: State,
    last_signed: Option<AuditorTreeHead>,
    predecessor_key: Option<[u8; PUBLIC_KEY_LEN]>,
    handoff_sig: Option<[u8; SIGNATURE_LEN]>,
    retired: bool,
    /// The first position the log signs for this key, if it is due there.
    first_signed: Option<u64>,
    /// The size whose entry carried a log signature that verified, while
    /// it is the current size.
    signable: Option<u64>,
    /// That signature.
    log_signature: Option<Vec<u8>>,
    /// The roots of the last `max_auditor_lag`, ascending by size.
    recent: Vec<RecentRoot>,
}

impl core::fmt::Debug for Auditor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Auditor")
            .field("public_key", &self.public_key())
            .field("tree_size", &self.state.size)
            .field("retired", &self.retired)
            .finish_non_exhaustive()
    }
}

impl Auditor {
    /// An instance on the empty log, with the key made from `seed` (32 random
    /// bytes the host draws and then forgets). `config` must name that key,
    /// be in third-party auditing mode, set no maximum lifetime, and have
    /// `auditor_start_pos` 0: this instance verifies every entry.
    pub fn new(seed: &[u8; 32], config: Configuration) -> AuditResult<Self> {
        let key = SecretKey::from_seed(seed);
        if check_config(&config, &key)? != 0 {
            return Err(AuditError::Configuration(
                "an instance on the empty log starts at 0",
            ));
        }
        Ok(Auditor {
            key,
            config,
            state: State::empty(),
            last_signed: None,
            predecessor_key: None,
            handoff_sig: None,
            retired: false,
            first_signed: None,
            signable: None,
            log_signature: None,
            recent: Vec::new(),
        })
    }

    /// The same instance, refusing an entry without a log signature from
    /// `position` on ([`Auditor::apply_signed`]): the first position the log
    /// signs for this key (`firstSignedPosition`).
    pub fn with_first_signed(mut self, position: u64) -> Self {
        self.first_signed = Some(position);
        self
    }

    /// A long-lived instance resuming from its own state: its `checkpoint`,
    /// the last head it signed there (`last_signed`) and the roots it kept
    /// (`recent`). `config` must name this key, set no maximum lifetime and
    /// start at 0. The checkpoint must be well formed, and `last_signed`
    /// must have its size and its rightmost entry's timestamp and verify
    /// under this key over its root. `recent` must ascend by size, end at or
    /// before the checkpoint's size, and agree with it there; the
    /// checkpoint's own root is added when it is missing. No predecessor is
    /// recorded, and nothing is signable until an entry with a verified log
    /// signature is applied.
    pub fn restore(
        seed: &[u8; 32],
        config: Configuration,
        checkpoint: &Checkpoint,
        last_signed: &AuditorTreeHead,
        recent: &[RecentRoot],
    ) -> AuditResult<Self> {
        let key = SecretKey::from_seed(seed);
        if check_config(&config, &key)? != 0 {
            return Err(AuditError::Configuration(
                "a long-lived instance starts at 0",
            ));
        }
        let state = checkpoint.state()?;
        let root = state.root()?;
        if last_signed.tree_size != checkpoint.tree_size {
            return Err(AuditError::OwnHead("covers another tree size"));
        }
        if last_signed.timestamp != checkpoint.last.timestamp {
            return Err(AuditError::OwnHead("not the rightmost entry's timestamp"));
        }
        verify_auditor_tree_head(last_signed, &config, &root)
            .map_err(|_| AuditError::OwnHead("bad signature"))?;
        if recent.len() > MAX_RECENT_ROOTS
            || !recent
                .windows(2)
                .all(|w| w[0].tree_size < w[1].tree_size && w[0].timestamp <= w[1].timestamp)
        {
            return Err(AuditError::Checkpoint("recent roots out of order"));
        }
        let mut recent = recent.to_vec();
        let here = RecentRoot {
            tree_size: checkpoint.tree_size,
            timestamp: checkpoint.last.timestamp,
            root,
        };
        match recent.last() {
            Some(last) if last.tree_size > here.tree_size => {
                return Err(AuditError::Checkpoint("a recent root past the checkpoint"))
            }
            Some(last) if last.tree_size == here.tree_size => {
                if *last != here {
                    return Err(AuditError::Checkpoint(
                        "a recent root that is not the checkpoint's",
                    ));
                }
            }
            _ => recent.push(here),
        }
        let mut auditor = Auditor {
            key,
            config,
            state,
            last_signed: Some(last_signed.clone()),
            predecessor_key: None,
            handoff_sig: None,
            retired: false,
            first_signed: None,
            signable: None,
            log_signature: None,
            recent,
        };
        auditor.prune_recent();
        Ok(auditor)
    }

    /// The instance's public key.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.key.public_key().to_bytes()
    }

    /// The configuration it signs under.
    pub fn config(&self) -> &Configuration {
        &self.config
    }

    /// The number of entries verified.
    pub fn tree_size(&self) -> u64 {
        self.state.size
    }

    /// The rightmost verified entry, if any.
    pub fn last_entry(&self) -> Option<LogEntry> {
        self.state.last
    }

    /// The log tree's root over the verified entries.
    pub fn root(&self) -> AuditResult<Hash> {
        self.state.root()
    }

    /// The last head this instance signed, if any.
    pub fn last_signed(&self) -> Option<&AuditorTreeHead> {
        self.last_signed.as_ref()
    }

    /// Whether this instance was retired.
    pub fn is_retired(&self) -> bool {
        self.retired
    }

    /// Retires this instance: it applies, signs and hands off nothing more.
    /// The host calls it once a successor is live.
    pub fn retire(&mut self) {
        self.retired = true;
    }

    /// Verifies the update for the entry at `position` and, if it extends
    /// the log, adds the entry (the module docs list the checks). `claimed`
    /// is the entry the log says it wrote there, when the host has it; it
    /// must match the entry the update gives. Returns that entry. On any
    /// refusal the state is unchanged.
    pub fn apply(
        &mut self,
        position: u64,
        update: &AuditorUpdate,
        claimed: Option<&LogEntry>,
    ) -> AuditResult<LogEntry> {
        let (entry, state) = self.next(position, update, claimed)?;
        let root = state.root()?;
        self.commit(state, root, None);
        Ok(entry)
    }

    /// As [`Auditor::apply`], with the log's claimed entry and its signature
    /// over the tree head at `position + 1` entries under this auditor's
    /// configuration (the draft's `TreeHeadTBS`, as
    /// [`crate::head::verify_tree_head`] checks it). A non-empty
    /// `log_signature` must verify over the root this auditor computed
    /// ([`AuditError::LogSignature`]); an empty one at or after the first
    /// signed position ([`Auditor::with_first_signed`]) is
    /// [`AuditError::NoLogSignature`]. On any refusal the state is
    /// unchanged. When the signature verified, the new size is signable
    /// ([`Auditor::sign_head_attested`]).
    pub fn apply_signed(
        &mut self,
        position: u64,
        update: &AuditorUpdate,
        claimed: &LogEntry,
        log_signature: &[u8],
    ) -> AuditResult<LogEntry> {
        if log_signature.is_empty() && self.first_signed.is_some_and(|f| position >= f) {
            return Err(AuditError::NoLogSignature);
        }
        let (entry, state) = self.next(position, update, Some(claimed))?;
        let root = state.root()?;
        let signed = if log_signature.is_empty() {
            None
        } else {
            let head = TreeHead {
                tree_size: state.size,
                signatures: vec![TreeHeadSignature {
                    auditor_public_key: self.public_key().to_vec(),
                    signature: log_signature.to_vec(),
                }],
            };
            verify_tree_head(&head, &self.config, &root).map_err(|_| AuditError::LogSignature)?;
            Some(log_signature.to_vec())
        };
        self.commit(state, root, signed);
        Ok(entry)
    }

    /// The state after the entry at `position`, if its update extends the
    /// log; changes nothing.
    fn next(
        &self,
        position: u64,
        update: &AuditorUpdate,
        claimed: Option<&LogEntry>,
    ) -> AuditResult<(LogEntry, State)> {
        if self.retired {
            return Err(AuditError::Retired);
        }
        if position != self.state.size {
            return Err(AuditError::WrongPosition {
                expected: self.state.size,
                got: position,
            });
        }
        if self
            .state
            .last
            .is_some_and(|e| update.timestamp < e.timestamp)
        {
            return Err(AuditError::TimestampBackwards);
        }
        let entry = LogEntry {
            timestamp: update.timestamp,
            prefix_tree: next_prefix_root(&self.state.prefix_root(), update)?,
        };
        if claimed.is_some_and(|c| *c != entry) {
            return Err(AuditError::ClaimedEntryMismatch);
        }
        let size = position
            .checked_add(1)
            .ok_or(AuditError::Malformed(Error::InvalidArgument("log full")))?;
        let preceding = self.state.frontier.clone();
        let mut frontier = preceding.clone();
        push_leaf(&mut frontier, position, leaf_hash(&entry)?)?;
        Ok((
            entry,
            State {
                size,
                last: Some(entry),
                preceding,
                frontier,
            },
        ))
    }

    /// Moves to `state`, whose root is `root`, keeping the root among the
    /// recent ones; `log_signature` is the verified log signature there.
    fn commit(&mut self, state: State, root: Hash, log_signature: Option<Vec<u8>>) {
        let size = state.size;
        let timestamp = state.last.map_or(0, |e| e.timestamp);
        self.state = state;
        self.signable = log_signature.as_ref().map(|_| size);
        self.log_signature = log_signature;
        self.recent.push(RecentRoot {
            tree_size: size,
            timestamp,
            root,
        });
        self.prune_recent();
    }

    /// Drops the roots more than `max_auditor_lag` older than the newest,
    /// and the oldest past [`MAX_RECENT_ROOTS`].
    fn prune_recent(&mut self) {
        let lag = max_lag(&self.config);
        let Some(newest) = self.recent.last().map(|r| r.timestamp) else {
            return;
        };
        let keep_from = self
            .recent
            .iter()
            .position(|r| newest.saturating_sub(r.timestamp) <= lag)
            .unwrap_or(self.recent.len());
        let over = self.recent.len().saturating_sub(MAX_RECENT_ROOTS);
        self.recent.drain(..keep_from.max(over));
    }

    /// The log tree's root at `size`, for a size this instance verified
    /// whose entry is within `max_auditor_lag` of its newest.
    pub fn root_at(&self, size: u64) -> Option<Hash> {
        self.recent
            .binary_search_by_key(&size, |r| r.tree_size)
            .ok()
            .and_then(|i| self.recent.get(i))
            .map(|r| r.root)
    }

    /// The roots kept for [`Auditor::root_at`], ascending by size: part of
    /// the state a long-lived instance persists ([`Auditor::restore`]).
    pub fn recent_roots(&self) -> &[RecentRoot] {
        &self.recent
    }

    /// The log's signature at the current size, if that entry carried one
    /// that verified: kept with the state, it and this auditor's head over
    /// one size are what prove a fork to a third party.
    pub fn last_log_signature(&self) -> Option<&[u8]> {
        self.log_signature.as_deref()
    }

    /// Checks another auditor's published head, and the root it says the
    /// head covers, against this auditor's own roots. The other auditor's
    /// configuration is this one's with its key and start position.
    ///
    /// - `Ok(None)`: no verdict. The signature does not verify over the
    ///   stated root (a broken or tampered host), the size is not one this
    ///   instance keeps a root for, or the head states another timestamp
    ///   than the entry at that size.
    /// - `Ok(Some(()))`: the head is over this auditor's root at that size.
    /// - `Err(AuditError::PeerFork)`: the head is authentic and over another
    ///   root: two auditors were shown two histories.
    pub fn check_peer_head(
        &self,
        peer_key: &[u8; PUBLIC_KEY_LEN],
        peer_start: u64,
        head: &AuditorTreeHead,
        stated_root: &Hash,
    ) -> AuditResult<Option<()>> {
        let config = with_instance(&self.config, peer_key, peer_start);
        if verify_auditor_tree_head(head, &config, stated_root).is_err() {
            return Ok(None);
        }
        let Some(ours) = self
            .recent
            .binary_search_by_key(&head.tree_size, |r| r.tree_size)
            .ok()
            .and_then(|i| self.recent.get(i))
        else {
            return Ok(None);
        };
        if ours.root != *stated_root {
            return Err(AuditError::PeerFork);
        }
        if ours.timestamp != head.timestamp {
            return Ok(None);
        }
        Ok(Some(()))
    }

    /// Signs a head over every entry verified so far (§15.2 step 8), keyed
    /// by this instance's public key, ready for the log.
    pub fn sign_head(&mut self) -> AuditResult<KeyedAuditorTreeHead> {
        if self.retired {
            return Err(AuditError::Retired);
        }
        let last = self.state.last.ok_or(AuditError::Empty)?;
        let head = sign_auditor_tree_head(
            &self.key,
            &self.config,
            last.timestamp,
            self.state.size,
            &self.state.root()?,
        )?;
        self.last_signed = Some(head.clone());
        Ok(KeyedAuditorTreeHead {
            auditor_public_key: self.public_key().to_vec(),
            auditor_tree_head: head,
        })
    }

    /// As [`Auditor::sign_head`], only at a size whose entry carried a log
    /// signature that verified ([`Auditor::apply_signed`]); else
    /// [`AuditError::NoLogSignature`]. The path of a long-lived auditor.
    pub fn sign_head_attested(&mut self) -> AuditResult<KeyedAuditorTreeHead> {
        if self.retired {
            return Err(AuditError::Retired);
        }
        if self.state.size == 0 || self.signable != Some(self.state.size) {
            return Err(AuditError::NoLogSignature);
        }
        self.sign_head()
    }

    /// The state a handoff carries ([`Auditor::hand_off`]).
    pub fn checkpoint(&self) -> AuditResult<Checkpoint> {
        let last = self.state.last.ok_or(AuditError::Empty)?;
        Ok(Checkpoint {
            tree_size: self.state.size,
            last,
            preceding: self.state.preceding.iter().map(|(_, v)| *v).collect(),
        })
    }

    /// Hands off to the successor whose public key is `successor_key`: signs
    /// a head at the current state and a [`Handoff`] covering it. The
    /// instance keeps running: the successor re-verifies the log itself
    /// ([`Auditor::confirm_handoff`]), so both sign one lineage, and the
    /// host retires this one once the successor is live. Refused on the
    /// empty log (the successor is then a first instance) and once retired.
    pub fn hand_off(&mut self, successor_key: &[u8; PUBLIC_KEY_LEN]) -> AuditResult<Handoff> {
        if self.retired {
            return Err(AuditError::Retired);
        }
        if *successor_key == self.public_key() {
            return Err(AuditError::Handoff("a successor needs a key of its own"));
        }
        PublicKey::from_bytes(successor_key)
            .map_err(|_| AuditError::Handoff("the successor key is not a valid key"))?;
        let checkpoint = self.checkpoint()?;
        let head = self.sign_head()?.auditor_tree_head;
        let root = self.state.root()?;
        let signature = self.key.sign(&handoff_tbs(
            successor_key,
            head.tree_size,
            head.timestamp,
            &root,
        ));
        Ok(Handoff {
            successor_key: *successor_key,
            head,
            checkpoint,
            signature,
        })
    }

    /// For a cold start: checks the predecessor's latest head against the
    /// entries this instance has verified, from the first, up to exactly the
    /// head's size, and records the predecessor. `predecessor` is the
    /// configuration it signed under. Refused once this instance has signed
    /// a head: the check comes before it signs anything.
    pub fn confirm_predecessor(
        &mut self,
        predecessor: &Configuration,
        head: &AuditorTreeHead,
    ) -> AuditResult<()> {
        if self.retired {
            return Err(AuditError::Retired);
        }
        if self.last_signed.is_some() || self.predecessor_key.is_some() {
            return Err(AuditError::PredecessorHead(
                "checked after this instance signed or resumed",
            ));
        }
        if without_instance(&self.config) != without_instance(predecessor) {
            return Err(AuditError::Configuration(
                "differs from the predecessor's beyond the auditor key and start",
            ));
        }
        let predecessor_key = named_key(predecessor)?;
        if predecessor_key == self.public_key() {
            return Err(AuditError::PredecessorHead("names this instance's own key"));
        }
        if head.tree_size != self.state.size {
            return Err(AuditError::PredecessorHead("covers another tree size"));
        }
        let last = self.state.last.ok_or(AuditError::Empty)?;
        if head.timestamp != last.timestamp {
            return Err(AuditError::PredecessorHead(
                "not the rightmost entry's timestamp",
            ));
        }
        verify_auditor_tree_head(head, predecessor, &self.state.root()?)
            .map_err(|_| AuditError::PredecessorHead("bad signature"))?;
        self.predecessor_key = Some(predecessor_key);
        Ok(())
    }

    /// For a successor that was handed off to: checks `handoff` against the
    /// entries this instance has verified, from the first, up to exactly the
    /// handoff's size, and records the predecessor and its handoff
    /// signature. `predecessor` is the configuration the predecessor signed
    /// under. The handoff must name this instance's key; its checkpoint must
    /// be the state this instance computed (the same size, the same
    /// rightmost entry, the same root); its head must cover that state and
    /// verify under the predecessor's key over this instance's own root; and
    /// its signature must verify under the predecessor's key. A handoff is a
    /// record, never a trust root: on any failure the state is unchanged, and
    /// the host falls back to a cold start. Refused once this instance has
    /// signed or recorded a predecessor.
    pub fn confirm_handoff(
        &mut self,
        predecessor: &Configuration,
        handoff: &Handoff,
    ) -> AuditResult<()> {
        if self.retired {
            return Err(AuditError::Retired);
        }
        if self.last_signed.is_some() || self.predecessor_key.is_some() {
            return Err(AuditError::Handoff(
                "checked after this instance signed or recorded a predecessor",
            ));
        }
        if without_instance(&self.config) != without_instance(predecessor) {
            return Err(AuditError::Configuration(
                "differs from the predecessor's beyond the auditor key and start",
            ));
        }
        let predecessor_key = named_key(predecessor)?;
        if predecessor_key == self.public_key() {
            return Err(AuditError::Handoff("names this instance's own key"));
        }
        if handoff.successor_key != self.public_key() {
            return Err(AuditError::Handoff("names another successor"));
        }
        let checkpoint = &handoff.checkpoint;
        if checkpoint.tree_size != self.state.size {
            return Err(AuditError::Handoff(
                "covers another tree size than this instance verified",
            ));
        }
        let last = self.state.last.ok_or(AuditError::Empty)?;
        if checkpoint.last != last {
            return Err(AuditError::Handoff(
                "another rightmost entry than this instance verified",
            ));
        }
        let root = self.state.root()?;
        if checkpoint.state()?.root()? != root {
            return Err(AuditError::Handoff(
                "another log than this instance verified",
            ));
        }
        let head = &handoff.head;
        if head.tree_size != self.state.size {
            return Err(AuditError::PredecessorHead("covers another tree size"));
        }
        if head.timestamp != last.timestamp {
            return Err(AuditError::PredecessorHead(
                "not the rightmost entry's timestamp",
            ));
        }
        verify_auditor_tree_head(head, predecessor, &root)
            .map_err(|_| AuditError::PredecessorHead("bad signature"))?;
        PublicKey::from_bytes(&predecessor_key)
            .and_then(|k| {
                k.verify(
                    &handoff_tbs(
                        &handoff.successor_key,
                        head.tree_size,
                        head.timestamp,
                        &root,
                    ),
                    &handoff.signature,
                )
            })
            .map_err(|_| AuditError::Handoff("bad signature"))?;
        self.predecessor_key = Some(predecessor_key);
        self.handoff_sig = Some(handoff.signature);
        Ok(())
    }

    /// For a long-lived instance that lost its state: checks a head this
    /// key published earlier (from its own published address or a copy
    /// kept off the machine, never from the log) against the entries this
    /// instance has verified, from the first, up to exactly the head's
    /// size. The same checks as [`Auditor::confirm_predecessor`], under this
    /// instance's own key; the head is then its last signed. Refused once
    /// this instance has signed or resumed.
    pub fn confirm_own_head(&mut self, head: &AuditorTreeHead) -> AuditResult<()> {
        if self.retired {
            return Err(AuditError::Retired);
        }
        if self.last_signed.is_some() || self.predecessor_key.is_some() {
            return Err(AuditError::OwnHead(
                "checked after this instance signed or resumed",
            ));
        }
        if head.tree_size != self.state.size {
            return Err(AuditError::OwnHead("covers another tree size"));
        }
        let last = self.state.last.ok_or(AuditError::Empty)?;
        if head.timestamp != last.timestamp {
            return Err(AuditError::OwnHead("not the rightmost entry's timestamp"));
        }
        verify_auditor_tree_head(head, &self.config, &self.state.root()?)
            .map_err(|_| AuditError::OwnHead("bad signature"))?;
        self.last_signed = Some(head.clone());
        Ok(())
    }

    /// The instance's value for the log's `k` label: its start position, its predecessor's key (after a
    /// handoff or a confirmed cold start) and the handoff signature (after a
    /// handoff only). `boot_time` is the host's launch time in milliseconds.
    pub fn instance(&self, boot_time: u64) -> AuditorInstance {
        let start_position = match &self.config.mode {
            ModeConfig::ThirdPartyAuditing {
                auditor_start_pos, ..
            } => *auditor_start_pos,
            _ => 0,
        };
        AuditorInstance {
            boot_time,
            start_position,
            predecessor_key: self.predecessor_key,
            handoff_sig: self.handoff_sig,
        }
    }
}

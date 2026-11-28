// SPDX-License-Identifier: MIT
//! Tree head checks (draft-ietf-keytrans-protocol-05 §11.3, §11.4) with the
//! profile's one signature and one auditor head per auditor, counted by the
//! build's quorum (docs/transparency.md §Tree heads).

use crate::head::{verify_auditor_tree_head, verify_tree_head};
use crate::suite::{Hash, PUBLIC_KEY_LEN};
use crate::verify::config::{AuditorKey, Deployment};
use crate::verify::error::{VerifyError, VerifyResult};
use crate::verify::state::{ClientState, SlotHead, View, ViewSlot};
use crate::wire::{KeyedAuditorTreeHead, TreeHead};

/// The keys a slot accepts, with each one's start position: a pinned slot's
/// keys, or the keys accepted for the live slot.
pub(crate) fn slot_keys(
    deployment: &Deployment,
    state: &ClientState,
    slot: usize,
) -> Vec<([u8; PUBLIC_KEY_LEN], u64)> {
    match deployment.auditors.get(slot) {
        Some(s) => match &s.key {
            AuditorKey::Pinned { keys } => keys
                .iter()
                .map(|k| (k.public_key, k.start_position))
                .collect(),
            AuditorKey::Live => state
                .accepted
                .iter()
                .filter(|a| a.slot == s.id.as_bytes())
                .map(|a| (a.public_key, a.start_position))
                .collect(),
        },
        None => Vec::new(),
    }
}

/// The slot an auditor key belongs to, if the client carries or accepted it.
pub(crate) fn slot_of(deployment: &Deployment, state: &ClientState, key: &[u8]) -> Option<usize> {
    (0..deployment.auditors.len()).find(|&i| {
        slot_keys(deployment, state, i)
            .iter()
            .any(|(k, _)| k[..] == *key)
    })
}

/// The keys `head` carries a log signature under that are in no slot.
pub(crate) fn unknown_keys(
    deployment: &Deployment,
    state: &ClientState,
    head: &TreeHead,
) -> Vec<[u8; PUBLIC_KEY_LEN]> {
    let mut out: Vec<[u8; PUBLIC_KEY_LEN]> = Vec::new();
    for s in &head.signatures {
        if slot_of(deployment, state, &s.auditor_public_key).is_none() {
            if let Ok(k) = <[u8; PUBLIC_KEY_LEN]>::try_from(s.auditor_public_key.as_slice()) {
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
    }
    out
}

/// Whether `head` carries the log's signature under `key` (slot `slot`, at
/// `start`) over `root`. A signature that does not verify, or two under one
/// key, is a fault.
fn log_signed(
    deployment: &Deployment,
    slot: usize,
    key: &[u8; PUBLIC_KEY_LEN],
    start: u64,
    head: &TreeHead,
    root: &Hash,
) -> VerifyResult<bool> {
    let present = head
        .signatures
        .iter()
        .filter(|s| s.auditor_public_key[..] == key[..])
        .count();
    if present == 0 {
        return Ok(false);
    }
    let config = deployment.configuration(slot, key, start)?;
    verify_tree_head(head, &config, root)
        .map_err(|_| VerifyError::BadTreeHeadSignature { slot })?;
    Ok(true)
}

/// The quorum, given which slots are fresh (`fresh[i]`). Below it, the
/// exception of docs/transparency.md §Tree heads: the head carries no log
/// signature under any key accepted for the live slot, names keys in no
/// slot, and the live slot would complete the quorum. Then the client reads
/// the live auditor's key ([`VerifyError::UnknownAuditorKeys`]).
fn check_quorum(
    deployment: &Deployment,
    state: &ClientState,
    head: &TreeHead,
    fresh: &[bool],
) -> VerifyResult<()> {
    let count = fresh.iter().filter(|f| **f).count();
    let quorum = usize::from(deployment.quorum);
    if count >= quorum {
        return Ok(());
    }
    if let Some(live) = deployment.live_slot() {
        let signed_live = slot_keys(deployment, state, live).iter().any(|(k, _)| {
            head.signatures
                .iter()
                .any(|s| s.auditor_public_key[..] == k[..])
        });
        let unknown = unknown_keys(deployment, state, head);
        if !signed_live && !unknown.is_empty() && !fresh[live] && count + 1 >= quorum {
            return Err(VerifyError::UnknownAuditorKeys(unknown));
        }
    }
    Err(VerifyError::BelowQuorum {
        fresh: u8::try_from(count).unwrap_or(u8::MAX),
        quorum: deployment.quorum,
    })
}

/// The slots fresh in a bare tree head, one carrying no auditor heads (a
/// provisional credential's, draft §14.2): a slot counts when the log's
/// signature under one of its keys verifies over `root`. A signature under a
/// carried key that does not verify is a fault; fewer counted than the
/// quorum is [`VerifyError::BelowQuorum`] (or, by the live slot's
/// exception, [`VerifyError::UnknownAuditorKeys`]).
pub(crate) fn verify_bare(
    deployment: &Deployment,
    state: &ClientState,
    head: &TreeHead,
    root: &Hash,
) -> VerifyResult<()> {
    let mut fresh = vec![false; deployment.auditors.len()];
    for (i, f) in fresh.iter_mut().enumerate() {
        for (key, start) in slot_keys(deployment, state, i) {
            if log_signed(deployment, i, &key, start, head, root)? {
                *f = true;
            }
        }
    }
    check_quorum(deployment, state, head, &fresh)
}

/// The inputs of [`verify_updated`].
pub(crate) struct UpdatedHead<'a> {
    pub tree_head: &'a TreeHead,
    pub auditor_tree_heads: &'a [KeyedAuditorTreeHead],
    /// The log's root at `tree_head.tree_size`.
    pub root: Hash,
    /// The log's root at each auditor head's size, in the heads' order.
    pub auditor_roots: &'a [Hash],
    /// The rightmost entry's timestamp.
    pub rightmost_timestamp: u64,
}

/// What [`verify_updated`] established: per slot, the head it was fresh
/// with, and the evidence to keep.
pub(crate) struct VerifiedHead {
    /// One per slot of the deployment, in order, by id.
    pub slots: Vec<ViewSlot>,
    /// The tree head with only the signatures under keys a slot carries.
    pub tree_head: TreeHead,
    /// The auditor heads under keys a slot carries.
    pub auditor_tree_heads: Vec<KeyedAuditorTreeHead>,
}

/// §11.4 step 2 for an `updated` head, given the roots the response's
/// inclusion proof computed (docs/transparency.md §Tree heads).
///
/// For each slot, each of its keys: with no log signature under the key, or
/// no auditor head under it, the key does not make the slot fresh. A log
/// signature under it that does not verify is a fault. With both, the
/// auditor head must be the only one under the key, cover 1 to `n` entries,
/// follow the previous head's coverage of the slot (§11.3 step 1), verify
/// under the key, and not be timestamped after the rightmost entry; each of
/// those failing is a fault. A head more than the slot's lag behind the
/// rightmost entry leaves it not fresh. Then at least the quorum of slots
/// must be fresh ([`check_quorum`]). Signatures and heads under keys in no
/// slot are ignored and not kept.
pub(crate) fn verify_updated(
    deployment: &Deployment,
    state: &ClientState,
    previous: Option<&View>,
    head: &UpdatedHead<'_>,
) -> VerifyResult<VerifiedHead> {
    let n = head.tree_head.tree_size;
    let mut slots = Vec::with_capacity(deployment.auditors.len());
    let mut fresh_flags = Vec::with_capacity(deployment.auditors.len());
    for (i, slot) in deployment.auditors.iter().enumerate() {
        let mut fresh: Option<SlotHead> = None;
        for (key, start) in slot_keys(deployment, state, i) {
            if !log_signed(deployment, i, &key, start, head.tree_head, &head.root)? {
                continue;
            }
            let mut matching = head
                .auditor_tree_heads
                .iter()
                .enumerate()
                .filter(|(_, h)| h.auditor_public_key[..] == key[..]);
            let Some((index, keyed)) = matching.next() else {
                continue;
            };
            if matching.next().is_some() {
                return Err(VerifyError::Proof("two heads from one auditor"));
            }
            let ah = &keyed.auditor_tree_head;
            // Step 3 was checked before the inclusion proof was read too.
            if ah.tree_size == 0 || ah.tree_size > n {
                return Err(VerifyError::AuditorAheadOfLog { slot: i });
            }
            // Step 1: the previous head's coverage reaches this key's start.
            if let Some(prev) = previous.and_then(|v| v.slot_head(slot.id.as_bytes())) {
                if prev.tree_size < start {
                    return Err(VerifyError::AuditorStartPosition { slot: i });
                }
            }
            // Step 4.
            let root = head
                .auditor_roots
                .get(index)
                .ok_or(VerifyError::Proof("no root for an auditor head"))?;
            let config = deployment.configuration(i, &key, start)?;
            verify_auditor_tree_head(ah, &config, root)
                .map_err(|_| VerifyError::BadAuditorSignature { slot: i })?;
            // Step 2: not after the log's rightmost entry; too far behind
            // only leaves the slot not fresh.
            if ah.timestamp > head.rightmost_timestamp {
                return Err(VerifyError::AuditorAheadOfLog { slot: i });
            }
            if head.rightmost_timestamp - ah.timestamp > slot.max_auditor_lag {
                continue;
            }
            if fresh.is_none() {
                fresh = Some(SlotHead {
                    auditor_public_key: key,
                    tree_size: ah.tree_size,
                    timestamp: ah.timestamp,
                });
            }
        }
        fresh_flags.push(fresh.is_some());
        slots.push(ViewSlot {
            id: slot.id.as_bytes().to_vec(),
            head: fresh,
        });
    }
    check_quorum(deployment, state, head.tree_head, &fresh_flags)?;
    let carried = |key: &[u8]| slot_of(deployment, state, key).is_some();
    Ok(VerifiedHead {
        slots,
        tree_head: TreeHead {
            tree_size: n,
            signatures: head
                .tree_head
                .signatures
                .iter()
                .filter(|s| carried(&s.auditor_public_key))
                .cloned()
                .collect(),
        },
        auditor_tree_heads: head
            .auditor_tree_heads
            .iter()
            .filter(|h| carried(&h.auditor_public_key))
            .cloned()
            .collect(),
    })
}

/// The clock window of §4.2 and §11.4 step 1.
pub(crate) fn check_clock(deployment: &Deployment, rightmost: u64, now: u64) -> VerifyResult<()> {
    if rightmost > now.saturating_add(deployment.max_ahead) {
        return Err(VerifyError::TooFarAhead {
            by: rightmost - now,
        });
    }
    if now > rightmost.saturating_add(deployment.max_behind) {
        return Err(VerifyError::TooFarBehind {
            by: now - rightmost,
        });
    }
    Ok(())
}

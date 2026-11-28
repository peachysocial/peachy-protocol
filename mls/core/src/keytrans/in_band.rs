// SPDX-License-Identifier: MIT
//! The in-band writer (docs/transparency.md §The in-band writer): what this device
//! puts in a transcript frame's `kt` key for a group, the mark that the
//! server took the send that carried it, why it writes or does not, and the
//! proof set a Welcome's proofs block seals.
//!
//! A client's whole part is two calls around a send and one read for its
//! screens: [`crate::Client::kt_frame_proofs`] before it seals a transcript
//! frame, [`crate::Client::kt_frame_proofs_sent`] once the server has taken
//! that send, and [`crate::Client::kt_status`] for what to show. The client
//! decides nothing: no flag, no capability, no size and no encoding of its
//! own.
//!
//! ## The gates
//!
//! One function for both writers ([`crate::Client::kt_in_band`]): key
//! transparency runs (a pinned set, a mode that is not `Off`); the remote
//! flag [`crate::policy::IN_BAND_FLAG`] is on or the capability's floor is
//! held; and the floor is held or every reader lists
//! [`crate::capabilities::PEACHY_KT_PROOFS`] (for a transcript frame, every
//! leaf of the group; for a Welcome, every leaf it seats). Whether a head is
//! verified, or any proof held, is not a gate: a gate that holds with
//! nothing to write writes an empty block, or no `kt` key.
//!
//! ## What a frame carries
//!
//! This device's own bundle until the sends that carried it have reached
//! every other leaf the group had when it was first sent (`sent/<group>`),
//! then the bundles of the leaves this device's own commits added
//! (`owed/<group>`), each while its kept bundle is current and until it has
//! reached every other leaf the same way, cut by whole accounts at
//! [`peachy_keytrans::profile::proof_bundle::MAX_TRANSCRIPT_PROOF_SET_BYTES`].

use base64::Engine as _;
use peachy_keytrans::profile::proof_bundle::{
    credential_as_of, ProofBundle, ProofSet, MAX_TRANSCRIPT_PROOF_SET_BYTES,
};
use peachy_keytrans::profile::Label;
use sha2::{Digest, Sha256};

use std::collections::HashSet;

use super::store::{
    lapsed, KeptBundle, KtStore, OwedLeaf, PeerRecord, SentOwn, MAX_BUNDLE_SENDS,
    MAX_PENDING_LEAVES, OWED_MAX_AGE_MS, WAITING_MAX_AGE_MS,
};
use super::{actor_text, hex, KtMode};
use crate::capabilities::PEACHY_KT_PROOFS;
use crate::error::{Error, Result};
use crate::identity::PeachyIdentityProvider;

/// Why a writer writes into a group or does not
/// ([`crate::Client::kt_in_band`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InBand {
    /// Every gate holds.
    Ok,
    /// Key transparency is off, or the build carries no set for its server.
    Off,
    /// Neither the remote flag nor the floor is on.
    Flag,
    /// A reader does not list the capability, and the floor is not held.
    Capability,
}

impl InBand {
    fn name(self) -> &'static str {
        match self {
            InBand::Ok => "ok",
            InBand::Off => "off",
            InBand::Flag => "flag",
            InBand::Capability => "capability",
        }
    }
}

/// The bytes of a proof set that holds nothing.
pub(crate) fn empty_proof_set() -> Result<Vec<u8>> {
    ProofSet::from_bundles(&[])
        .and_then(|set| set.to_bytes())
        .map_err(set_err)
}

/// The most devices one account's proofs list in a set (a one-byte count).
const MAX_ACCOUNT_DEVICES: usize = 255;

/// The tag a pending record names a leaf by: the first 8 bytes of its
/// signature key, hex. Two leaves of one group sharing one is a miss that
/// costs a proof, not a fault.
fn leaf_tag(key: &[u8]) -> String {
    hex(key.get(..8).unwrap_or(key))
}

/// [`leaf_tag`] of a key already in hex.
fn hex_tag(key_hex: &str) -> &str {
    key_hex.get(..16).unwrap_or(key_hex)
}

/// The leaves (tags) a bundle has still not reached after a send that
/// reached `reached` (`None`: every leaf): of `before` (`None`: every leaf
/// but `exclude`), those still in `leaves` and not reached. `None` again
/// when more than [`MAX_PENDING_LEAVES`] remain: owed to every leaf.
fn still_pending(
    before: Option<Vec<String>>,
    leaves: &[String],
    exclude: &[&str],
    reached: Option<&HashSet<String>>,
) -> Option<Vec<String>> {
    let Some(reached) = reached else {
        return Some(Vec::new());
    };
    let base: Vec<String> = match before {
        Some(before) => before
            .into_iter()
            .filter(|tag| leaves.contains(tag))
            .collect(),
        None => leaves
            .iter()
            .filter(|tag| !exclude.contains(&tag.as_str()))
            .cloned()
            .collect(),
    };
    let mut pending: Vec<String> = base
        .into_iter()
        .filter(|tag| !reached.contains(tag))
        .collect();
    pending.sort();
    pending.dedup();
    (pending.len() <= MAX_PENDING_LEAVES).then_some(pending)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn set_err(err: peachy_keytrans::Error) -> Error {
    Error::invalid(format!("a proof set: {err}"))
}

/// Whether a kept bundle still speaks for its device: kept at the version
/// the account's record holds, which is not closed and does not say the
/// device is absent. Its age is checked where it is read.
fn current(record: Option<&PeerRecord>, kept: &KeptBundle) -> bool {
    record.is_some_and(|record| {
        !record.closed
            && record.version == kept.version
            && !record.absent.contains(&kept.device_key)
    })
}

impl crate::Client {
    /// The `kt` value for the transcript frame this device is about to seal
    /// into `group_id` (docs/transparency.md §The in-band writer), as JSON:
    ///
    /// ```json
    /// {"kt": "<standard base64, with padding, of a ProofSet>"}
    /// {}
    /// ```
    ///
    /// `{}`: write no `kt` key. The client writes the string it gets as the
    /// frame's `kt`, unchanged, and once the server has taken the send hands
    /// the same string to [`Self::kt_frame_proofs_sent`]. Reads only, and
    /// never fails for a key transparency reason (off, a gate that does not
    /// hold, nothing owed, no proof held: `{}`); refused only for a group
    /// this client does not hold. Asked twice with no send taken between,
    /// it answers the same.
    pub fn kt_frame_proofs(&self, group_id: &[u8]) -> Result<String> {
        self.groups.get(group_id).ok_or(Error::NoSuchGroup)?;
        match self.kt_frame_set(group_id) {
            Ok(Some(set)) => Ok(serde_json::json!({
                "kt": base64::engine::general_purpose::STANDARD.encode(set),
            })
            .to_string()),
            Ok(None) => Ok("{}".to_owned()),
            Err(err) => {
                log::warn!("key transparency: no proofs for a frame: {err}");
                Ok("{}".to_owned())
            }
        }
    }

    /// Record that the server took a send into `group_id` whose frame
    /// carried `kt`, exactly the string inside [`Self::kt_frame_proofs`]'s
    /// `"kt"`, so what it carried is not owed again to the devices it went
    /// to. `recipients`: the device ids the send named and the server took
    /// (as a send lists its recipients); `None` for every leaf of the group.
    ///
    /// A bundle the set holds (this device's own, and each owed leaf's) is
    /// marked as having reached the leaves whose credential names one of
    /// `recipients`. It stays owed until it has reached every other leaf the
    /// group had when it was first sent, those it missed have left the tree,
    /// or four taken sends have carried it; past 64 missed leaves it is owed
    /// to every leaf again. An id that names no leaf is ignored. An empty
    /// `recipients` (a send that reached no device) marks nothing and is not
    /// one of the four taken sends for any bundle, unless the group has no
    /// leaf but this device's, which nobody is owed. A string that does not
    /// decode, or a group this client does not hold, changes nothing and is
    /// not an error.
    pub fn kt_frame_proofs_sent(
        &mut self,
        group_id: &[u8],
        kt: &str,
        recipients: Option<&[String]>,
    ) -> Result<()> {
        self.synced(|client| client.kt_frame_proofs_sent_now(group_id, kt, recipients))
    }

    fn kt_frame_proofs_sent_now(
        &self,
        group_id: &[u8],
        kt: &str,
        recipients: Option<&[String]>,
    ) -> Result<()> {
        let Some(group) = self.groups.get(group_id) else {
            return Ok(());
        };
        let Some((_, store)) = self.kt_any() else {
            return Ok(());
        };
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(kt) else {
            return Ok(());
        };
        // What `kt_frame_proofs` wrote, never more.
        if bytes.len() > MAX_TRANSCRIPT_PROOF_SET_BYTES {
            return Ok(());
        }
        let Ok(set) = ProofSet::from_bytes(&bytes) else {
            return Ok(());
        };
        let me = self.identity().actor_id.clone();
        let own_key = self.credential_with_key.signature_key.as_slice().to_vec();
        let own_hex = hex(&own_key);
        let own_tag = leaf_tag(&own_key);
        // Every leaf as the group stands, by its tag, with the device id its
        // credential names (parsed, not verified: every leaf of a held tree
        // was verified when it was seated). A leaf with none is never
        // waited on, since no send can name it.
        let leaves: Vec<(String, String)> = group
            .members()
            .filter_map(|member| {
                let (_, device_id, _) = PeachyIdentityProvider::claimed_person(&member.credential)?;
                Some((leaf_tag(member.signature_key.as_slice()), device_id))
            })
            .collect();
        // A send that reached no device carried nothing to anyone: it marks
        // nothing, and is not counted toward any bundle's four taken sends,
        // or four of them would stop the proof being sent again. In a group
        // with no other leaf, nobody is owed anything, and the mark records
        // that as before.
        if recipients.is_some_and(<[String]>::is_empty)
            && leaves.iter().any(|(tag, _)| *tag != own_tag)
        {
            return Ok(());
        }
        let waited: Vec<String> = leaves.iter().map(|(tag, _)| tag.clone()).collect();
        // The leaves the send reached; `None`: all of them. Every leaf that
        // names a reached device id, two leaves claiming one id included.
        let reached: Option<HashSet<String>> = recipients.map(|ids| {
            let ids: HashSet<&str> = ids.iter().map(String::as_str).collect();
            leaves
                .iter()
                .filter(|(_, device_id)| ids.contains(device_id.as_str()))
                .map(|(tag, _)| tag.clone())
                .collect()
        });
        let mut carried: Vec<(String, String)> = Vec::new();
        for account in &set.accounts {
            let Ok(Label::Account { actor_id }) = Label::from_bytes(&account.credential.label)
            else {
                continue;
            };
            let actor = actor_text(&actor_id);
            for device in &account.devices {
                let device_key = hex(&device.entry.device_key);
                if actor == me && device_key == own_hex {
                    let own = ProofBundle::new(account.credential.clone(), device.clone());
                    if let Ok(own) = own.to_bytes() {
                        let digest = sha256_hex(&own);
                        let before = store.sent(group_id)?.filter(|sent| sent.digest == digest);
                        let sends = before.as_ref().map_or(0, |sent| sent.sends) + 1;
                        let pending = if sends >= MAX_BUNDLE_SENDS {
                            Some(Vec::new())
                        } else {
                            let before = before.and_then(|sent| sent.pending);
                            still_pending(before, &waited, &[&own_tag], reached.as_ref())
                        };
                        store.put_sent(
                            group_id,
                            &SentOwn {
                                digest,
                                pending,
                                sends,
                            },
                        )?;
                    }
                }
                carried.push((actor.clone(), device_key));
            }
        }
        let mut owed = self.kt_owed_now(&store, group_id)?;
        owed.retain_mut(|leaf| {
            if !carried
                .iter()
                .any(|(actor, key)| *actor == leaf.actor_id && *key == leaf.device_key)
            {
                return true;
            }
            leaf.sends = leaf.sends.saturating_add(1);
            if leaf.sends >= MAX_BUNDLE_SENDS {
                return false;
            }
            let exclude = [own_tag.as_str(), hex_tag(&leaf.device_key)];
            let pending = still_pending(leaf.pending.take(), &waited, &exclude, reached.as_ref());
            if pending.as_ref().is_some_and(Vec::is_empty) {
                return false;
            }
            leaf.pending = pending;
            true
        });
        store.put_owed(group_id, &owed)
    }

    /// Whether this device writes proofs into `group_id`, and why not, as
    /// JSON, for tests and a support export:
    ///
    /// ```json
    /// {"writes": true, "why": "ok" | "off" | "flag" | "capability",
    ///  "floor": false, "ownOwed": true, "owedLeaves": 0, "kept": 12, "waiting": 0}
    /// ```
    ///
    /// `ownOwed`: this device's own bundle goes in the group's next frame.
    /// `owedLeaves`: leaves its commits added whose bundle has not yet
    /// reached every other leaf. `kept` and `waiting` count the whole store: bundles kept
    /// within the age bound, and bundles waiting for a head. Refused only
    /// for a group this client does not hold.
    pub fn kt_in_band_state(&self, group_id: &[u8]) -> Result<String> {
        self.groups.get(group_id).ok_or(Error::NoSuchGroup)?;
        let why = self.kt_in_band_into(group_id);
        let floor = self.remote_flags.floor_held(PEACHY_KT_PROOFS);
        let mut own_owed = false;
        let mut owed_leaves = 0;
        let mut kept = 0;
        let mut waiting = 0;
        if let Some((_, store)) = self.kt_any() {
            own_owed = self.kt_own_owed(&store, group_id)?.is_some();
            owed_leaves = self.kt_owed_now(&store, group_id)?.len();
            let now = self.kt_now();
            kept = store.kept_younger(now)?.len();
            waiting = store
                .waiting_index()?
                .iter()
                .filter(|w| now.saturating_sub(w.since_ms) < WAITING_MAX_AGE_MS)
                .count();
        }
        Ok(serde_json::json!({
            "writes": why == InBand::Ok,
            "why": why.name(),
            "floor": floor,
            "ownOwed": own_owed,
            "owedLeaves": owed_leaves,
            "kept": kept,
            "waiting": waiting,
        })
        .to_string())
    }

    /// THE GATES (docs/transparency.md §The in-band writer), for both writers:
    /// `readers` answers whether every reader lists
    /// [`PEACHY_KT_PROOFS`], and is asked only when the floor is not held.
    pub(crate) fn kt_in_band(&self, readers: impl FnOnce() -> bool) -> InBand {
        if self.kt_mode() == KtMode::Off {
            return InBand::Off;
        }
        let floor = self.remote_flags.floor_held(PEACHY_KT_PROOFS);
        if !floor && self.remote_flag(crate::policy::IN_BAND_FLAG) != Some(true) {
            return InBand::Flag;
        }
        if floor || readers() {
            InBand::Ok
        } else {
            InBand::Capability
        }
    }

    /// [`Self::kt_in_band`] for a transcript frame into `group_id`: its
    /// readers are every leaf of the group.
    fn kt_in_band_into(&self, group_id: &[u8]) -> InBand {
        self.kt_in_band(|| {
            self.group_supports(group_id, PEACHY_KT_PROOFS)
                .unwrap_or(false)
        })
    }

    /// The proof set for a transcript frame into `group_id`, or `None` when
    /// a gate does not hold or there is nothing to send.
    fn kt_frame_set(&self, group_id: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.kt_in_band_into(group_id) != InBand::Ok {
            return Ok(None);
        }
        let Some((_, store)) = self.kt_any() else {
            return Ok(None);
        };
        let now = self.kt_now();
        let mut bundles: Vec<ProofBundle> = Vec::new();
        if let Some(own) = self.kt_own_owed(&store, group_id)? {
            bundles.push(own);
        }
        let owed = self.kt_owed_now(&store, group_id)?;
        if !owed.is_empty() {
            let kept = store.kept_younger(now)?;
            let mut records: Vec<(String, Option<PeerRecord>)> = Vec::new();
            for leaf in &owed {
                let Some(entry) = kept
                    .iter()
                    .find(|k| k.actor_id == leaf.actor_id && k.device_key == leaf.device_key)
                else {
                    continue;
                };
                let record = match records.iter().find(|(actor, _)| *actor == leaf.actor_id) {
                    Some((_, record)) => record.clone(),
                    None => {
                        let record = store.peer(&leaf.actor_id)?;
                        records.push((leaf.actor_id.clone(), record.clone()));
                        record
                    }
                };
                if !current(record.as_ref(), entry) {
                    continue;
                }
                let Some(bytes) = store.kept_bytes(entry)? else {
                    continue;
                };
                if let Ok(bundle) = ProofBundle::from_bytes(&bytes) {
                    bundles.push(bundle);
                }
            }
        }
        if bundles.is_empty() {
            return Ok(None);
        }
        let set = ProofSet::from_bundles(&bundles)
            .and_then(|set| set.fitting(MAX_TRANSCRIPT_PROOF_SET_BYTES))
            .map_err(set_err)?;
        if set.accounts.is_empty() {
            return Ok(None);
        }
        set.to_bytes().map(Some).map_err(set_err)
    }

    /// This device's own bundle while it is one a contact can take: standard
    /// (a contact's provisional bundle proves nothing, docs/transparency.md
    /// §The in-band writer), anchored at an entry this device holds, and within the age
    /// bound at `now`. With the time it speaks for.
    fn kt_own_current(&self, store: &KtStore<'_>, now: u64) -> Result<Option<(ProofBundle, u64)>> {
        let Some(own) = store.own_proof()?.filter(|own| !own.is_empty()) else {
            return Ok(None);
        };
        let Ok(bundle) = ProofBundle::from_bytes(&own) else {
            return Ok(None);
        };
        if !bundle.is_standard() {
            return Ok(None);
        }
        let state = store.client_state()?;
        let Some(as_of) = credential_as_of(&state, &bundle.credential, None) else {
            return Ok(None);
        };
        let as_of = as_of.min(now);
        if lapsed(as_of, now) {
            return Ok(None);
        }
        Ok(Some((bundle, as_of)))
    }

    /// This device's own bundle ([`Self::kt_own_current`]), when `group_id`
    /// has not been sent it since it last changed, and it fits a frame's set
    /// alone.
    fn kt_own_owed(&self, store: &KtStore<'_>, group_id: &[u8]) -> Result<Option<ProofBundle>> {
        let Some((bundle, _)) = self.kt_own_current(store, self.kt_now())? else {
            return Ok(None);
        };
        // Its bytes as a set gives them back, which is what `sent` records.
        let Ok(bytes) = bundle.to_bytes() else {
            return Ok(None);
        };
        if let Some(sent) = store.sent(group_id)? {
            let reached_all = match &sent.pending {
                Some(pending) => !self.kt_any_leaf(group_id, pending)?,
                None => false,
            };
            if sent.digest == sha256_hex(&bytes) && reached_all {
                return Ok(None);
            }
        }
        let alone = ProofSet::from_bundles(std::slice::from_ref(&bundle))
            .and_then(|set| set.to_bytes())
            .map_err(set_err)?;
        Ok((alone.len() <= MAX_TRANSCRIPT_PROOF_SET_BYTES).then_some(bundle))
    }

    /// The leaves `group_id` is owed a bundle for, as they stand: each still
    /// a leaf of the group, and owed for less than [`OWED_MAX_AGE_MS`].
    fn kt_owed_now(&self, store: &KtStore<'_>, group_id: &[u8]) -> Result<Vec<OwedLeaf>> {
        let mut owed = store.owed(group_id)?;
        if owed.is_empty() {
            return Ok(owed);
        }
        let group = self.groups.get(group_id).ok_or(Error::NoSuchGroup)?;
        let leaves: HashSet<String> = group
            .members()
            .map(|member| hex(member.signature_key.as_slice()))
            .collect();
        let tags: HashSet<&str> = leaves.iter().map(|key| hex_tag(key)).collect();
        let now = self.kt_now();
        owed.retain(|leaf| {
            leaves.contains(&leaf.device_key)
                && now.saturating_sub(leaf.since_ms) < OWED_MAX_AGE_MS
                && leaf
                    .pending
                    .as_ref()
                    .is_none_or(|pending| pending.iter().any(|tag| tags.contains(tag.as_str())))
        });
        Ok(owed)
    }

    /// Whether any of `tags` ([`leaf_tag`]) is a leaf of `group_id`.
    fn kt_any_leaf(&self, group_id: &[u8], tags: &[String]) -> Result<bool> {
        if tags.is_empty() {
            return Ok(false);
        }
        let group = self.groups.get(group_id).ok_or(Error::NoSuchGroup)?;
        let tags: HashSet<&str> = tags.iter().map(String::as_str).collect();
        Ok(group
            .members()
            .any(|member| tags.contains(leaf_tag(member.signature_key.as_slice()).as_str())))
    }

    /// Note that a commit of this device's, just merged into `group_id`,
    /// added `added` (each leaf's actor and device key): they are owed a
    /// bundle in the group's next frame. Nothing while key transparency is
    /// off.
    pub(crate) fn kt_note_owed(&self, group_id: &[u8], added: &[(String, [u8; 32])]) -> Result<()> {
        if added.is_empty() {
            return Ok(());
        }
        let Some((_, store)) = self.kt_any() else {
            return Ok(());
        };
        let now = self.kt_now();
        let mut owed = self.kt_owed_now(&store, group_id)?;
        for (actor, key) in added {
            let key = hex(key);
            owed.retain(|leaf| !(leaf.actor_id == *actor && leaf.device_key == key));
            owed.push(OwedLeaf {
                actor_id: actor.clone(),
                device_key: key,
                since_ms: now,
                pending: None,
                sends: 0,
            });
        }
        store.put_owed(group_id, &owed)
    }

    /// Drop what this device sent into `group_id` and owes it: the group is
    /// gone from this client (or replaced by a Welcome).
    pub(crate) fn kt_forget_group(&self, group_id: &[u8]) -> Result<()> {
        KtStore::forget_group(self.peachy_storage(), group_id)
    }

    /// The proof set a Welcome's proofs block seals
    /// (docs/transparency.md §The in-band writer), at most `budget` bytes: for the
    /// leaves of the tree the Welcome opens (`leaves`, each leaf's actor and
    /// device key, in leaf order), this device's account first, then the
    /// accounts of `joiners`, then every other account by its first leaf, at
    /// most [`crate::welcome_frame::WELCOME_PROOFS_MAX_ACCOUNTS`] accounts.
    /// One credential an account: its newest among what this device holds
    /// (highest version, then latest as-of), with the devices whose bundle
    /// carries that credential. An empty set when key transparency is off or
    /// nothing is held.
    pub(crate) fn kt_welcome_set(
        &self,
        leaves: &[(String, [u8; 32])],
        joiners: &[String],
        budget: usize,
    ) -> Result<Vec<u8>> {
        let mut bundles: Vec<ProofBundle> = Vec::new();
        if let Some((_, store)) = self.kt_any() {
            let now = self.kt_now();
            let me = self.identity().actor_id.clone();
            let own_key = self.credential_with_key.signature_key.as_slice().to_vec();
            let mut order: Vec<&str> = vec![me.as_str()];
            for actor in joiners
                .iter()
                .map(String::as_str)
                .chain(leaves.iter().map(|(actor, _)| actor.as_str()))
            {
                if !order.contains(&actor) {
                    order.push(actor);
                }
            }
            let kept = store.kept_younger(now)?;
            let own = self.kt_own_current(&store, now)?;
            let mut accounts = 0;
            for actor in order {
                if accounts == crate::welcome_frame::WELCOME_PROOFS_MAX_ACCOUNTS {
                    break;
                }
                let mut held: Vec<(ProofBundle, u32, u64)> = Vec::new();
                let mut record: Option<Option<PeerRecord>> = None;
                for (_, key) in leaves.iter().filter(|(a, _)| a == actor) {
                    if actor == me && key.as_slice() == own_key.as_slice() {
                        if let Some((bundle, as_of)) = &own {
                            held.push((bundle.clone(), bundle.credential.version, *as_of));
                        }
                        continue;
                    }
                    let key = hex(key);
                    let Some(entry) = kept
                        .iter()
                        .find(|k| k.actor_id == actor && k.device_key == key)
                    else {
                        continue;
                    };
                    if record.is_none() {
                        record = Some(store.peer(actor)?);
                    }
                    if !current(record.as_ref().and_then(Option::as_ref), entry) {
                        continue;
                    }
                    if let Some(bundle) = store
                        .kept_bytes(entry)?
                        .and_then(|bytes| ProofBundle::from_bytes(&bytes).ok())
                    {
                        held.push((bundle, entry.version, entry.as_of_ms));
                    }
                }
                let Some(newest) = held
                    .iter()
                    .max_by_key(|(_, version, as_of)| (*version, *as_of))
                    .map(|(bundle, _, _)| bundle.credential.clone())
                else {
                    continue;
                };
                bundles.extend(
                    held.into_iter()
                        .filter(|(bundle, _, _)| bundle.credential == newest)
                        .take(MAX_ACCOUNT_DEVICES)
                        .map(|(bundle, _, _)| bundle),
                );
                accounts += 1;
            }
        }
        ProofSet::from_bundles(&bundles)
            .and_then(|set| set.fitting(budget))
            .and_then(|set| set.to_bytes())
            .map_err(set_err)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn tags(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn set(names: &[&str]) -> HashSet<String> {
        tags(names).into_iter().collect()
    }

    #[test]
    fn still_pending_waits_on_what_a_send_missed() {
        let leaves = tags(&["a", "b", "c", "d"]);
        // No recipients: every leaf reached.
        assert_eq!(still_pending(None, &leaves, &["a"], None), Some(vec![]));
        // A first send: every leaf but the excluded, less those reached.
        assert_eq!(
            still_pending(None, &leaves, &["a"], Some(&set(&["b", "x"]))),
            Some(tags(&["c", "d"]))
        );
        // Later sends only take away, and a leaf gone from the tree goes.
        let leaves = tags(&["a", "b", "c"]);
        assert_eq!(
            still_pending(Some(tags(&["c", "d"])), &leaves, &["a"], Some(&set(&[]))),
            Some(tags(&["c"]))
        );
        assert_eq!(
            still_pending(Some(tags(&["c"])), &leaves, &["a"], Some(&set(&["c"]))),
            Some(vec![])
        );
    }

    #[test]
    fn past_the_cap_a_bundle_is_owed_to_every_leaf() {
        let leaves: Vec<String> = (0..=MAX_PENDING_LEAVES + 1)
            .map(|n| format!("{n:016x}"))
            .collect();
        let me = leaves[0].clone();
        assert_eq!(
            still_pending(None, &leaves, &[me.as_str()], Some(&set(&[]))),
            None
        );
        let reached = set(&[leaves[1].as_str()]);
        assert_eq!(
            still_pending(None, &leaves, &[me.as_str()], Some(&reached))
                .map(|pending| pending.len()),
            Some(MAX_PENDING_LEAVES)
        );
    }

    #[test]
    fn a_tag_is_the_first_eight_bytes() {
        let key = [0xabu8; 32];
        assert_eq!(leaf_tag(&key), "abababababababab");
        assert_eq!(hex_tag(&hex(&key)), leaf_tag(&key));
    }
}

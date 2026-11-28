// SPDX-License-Identifier: MIT
//! The auditor for Node: [`peachy_keytrans::auditor`] (feature `auditor`)
//! with the profile's configuration built in, for the attested auditor
//! (the auditor's host, docs/transparency.md §The auditor).
//!
//! The host draws a seed, hands it in once and forgets it; the key never
//! leaves the wasm instance, and only its public half comes back. The host
//! feeds each stored entry's `AuditorUpdate` (and the `LogEntry` the log
//! claims it wrote) in order; the auditor refuses, and keeps its state,
//! for anything that does not extend what it has verified. Every
//! configuration it signs under is the profile's ([`Profile::configuration`])
//! over the log keys the host names, with `auditor_start_pos` at
//! [`ATTESTED_AUDITOR_START_POS`]: the same bytes the log signs its tree
//! heads under, so a head this auditor signs is one the log keeps.
//!
//! Failures throw an `Error` whose message starts with `kt/audit_<kind>: `,
//! the kind naming the check ([`AuditError`]): `audit_wrong_position`,
//! `audit_previous_root_mismatch`, `audit_handoff`, and so on.

use crate::cache::seed_of;
use peachy_keytrans::auditor::{AuditError, Auditor, Handoff};
use peachy_keytrans::codec::{decode, encode};
use peachy_keytrans::profile::audit::AuditHead;
use peachy_keytrans::profile::params::{
    Auditor as AuditorParams, Profile, ATTESTED_AUDITOR_START_POS, CONFIG_VERSION,
};
use peachy_keytrans::suite::{SecretKey, PUBLIC_KEY_LEN};
use peachy_keytrans::wire::{AuditorUpdate, Configuration, KeyedAuditorTreeHead, LogEntry};
use peachy_keytrans::Error;
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Why an auditor call failed: one of the auditor's checks, or the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// One of the auditor's checks ([`AuditError`]).
    Audit(AuditError),
    /// Bytes that do not decode, a key of the wrong length.
    Library(Error),
}

impl From<AuditError> for Failure {
    fn from(err: AuditError) -> Self {
        Failure::Audit(err)
    }
}

impl From<Error> for Failure {
    fn from(err: Error) -> Self {
        Failure::Library(err)
    }
}

/// The `kt/<kind>` prefix of a failure's message.
pub fn failure_kind(failure: &Failure) -> &'static str {
    match failure {
        Failure::Library(err) => crate::error_kind(err),
        Failure::Audit(err) => match err {
            AuditError::Configuration(_) => "audit_configuration",
            AuditError::Retired => "audit_retired",
            AuditError::WrongPosition { .. } => "audit_wrong_position",
            AuditError::TimestampBackwards => "audit_timestamp_backwards",
            AuditError::AddedNotSorted => "audit_added_not_sorted",
            AuditError::RemovalNotAllowed => "audit_removal_not_allowed",
            AuditError::AddedAlreadyPresent => "audit_added_already_present",
            AuditError::PreviousRootMismatch => "audit_previous_root_mismatch",
            AuditError::ClaimedEntryMismatch => "audit_claimed_entry_mismatch",
            AuditError::Malformed(_) => "audit_malformed",
            AuditError::Empty => "audit_empty",
            AuditError::Checkpoint(_) => "audit_checkpoint",
            AuditError::PredecessorHead(_) => "audit_predecessor_head",
            AuditError::Handoff(_) => "audit_handoff",
            AuditError::LogSignature => "audit_log_signature",
            AuditError::NoLogSignature => "audit_no_log_signature",
            _ => "audit",
        },
    }
}

fn throw(failure: Failure) -> JsError {
    let message = match &failure {
        Failure::Audit(err) => err.to_string(),
        Failure::Library(err) => err.to_string(),
    };
    JsError::new(&format!("kt/{}: {message}", failure_kind(&failure)))
}

fn key_of(bytes: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN], Failure> {
    bytes
        .try_into()
        .map_err(|_| Failure::Library(Error::InvalidArgument("a public key is 32 bytes")))
}

/// The profile's configuration naming the auditor `key` at `start_pos`,
/// over the log's two public keys: what the log signs its tree heads under
/// for that auditor (`peachy_keytrans::profile::params`).
pub fn configuration(
    log_public: &[u8; PUBLIC_KEY_LEN],
    vrf_public: &[u8; PUBLIC_KEY_LEN],
    key: [u8; PUBLIC_KEY_LEN],
    start_pos: u64,
) -> Result<Configuration, Failure> {
    let auditor = AuditorParams {
        public_key: key,
        start_pos,
    };
    Ok(Profile::new(*log_public, *vrf_public, vec![auditor])?.configuration(&auditor))
}

/// One auditor instance over one log's keys.
pub struct AuditorCore {
    inner: Auditor,
    log_public: [u8; PUBLIC_KEY_LEN],
    vrf_public: [u8; PUBLIC_KEY_LEN],
}

impl AuditorCore {
    /// An instance on the empty log, its key made from `seed` (a first
    /// instance, or a cold start that will verify every entry).
    pub fn new(seed: &[u8], log_public: &[u8], vrf_public: &[u8]) -> Result<Self, Failure> {
        let seed = seed_of(seed)?;
        let (log_public, vrf_public) = (key_of(log_public)?, key_of(vrf_public)?);
        let key = SecretKey::from_seed(&seed).public_key().to_bytes();
        let config = configuration(&log_public, &vrf_public, key, ATTESTED_AUDITOR_START_POS)?;
        Ok(AuditorCore {
            inner: Auditor::new(&seed, config)?,
            log_public,
            vrf_public,
        })
    }

    /// The instance's public key.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.inner.public_key()
    }

    /// The number of entries verified.
    pub fn tree_size(&self) -> u64 {
        self.inner.tree_size()
    }

    /// The rightmost verified entry's `LogEntry` encoding.
    pub fn last_entry(&self) -> Result<Option<Vec<u8>>, Failure> {
        Ok(self.inner.last_entry().map(|e| encode(&e)).transpose()?)
    }

    /// Whether this instance was retired and signs nothing more.
    pub fn is_retired(&self) -> bool {
        self.inner.is_retired()
    }

    /// Retires this instance: once a successor is live.
    pub fn retire(&mut self) {
        self.inner.retire();
    }

    /// Verifies the entry at `position` from its `AuditorUpdate` encoding,
    /// and, when given, the `LogEntry` the log claims it wrote there.
    pub fn apply(
        &mut self,
        position: u64,
        update: &[u8],
        claimed: Option<&[u8]>,
    ) -> Result<(), Failure> {
        let update: AuditorUpdate = decode(update)?;
        let claimed: Option<LogEntry> = claimed.map(decode).transpose()?;
        self.inner.apply(position, &update, claimed.as_ref())?;
        Ok(())
    }

    /// A `KeyedAuditorTreeHead` encoding over everything verified.
    pub fn sign_head(&mut self) -> Result<Vec<u8>, Failure> {
        Ok(encode(&self.inner.sign_head()?)?)
    }

    /// The same instance, refusing an entry without the log's signature
    /// from `position` on (an outside auditor's `firstSignedPosition`,
    /// docs/transparency.md §Outside auditors).
    pub fn with_first_signed(self, position: u64) -> Self {
        let AuditorCore {
            inner,
            log_public,
            vrf_public,
        } = self;
        AuditorCore {
            inner: inner.with_first_signed(position),
            log_public,
            vrf_public,
        }
    }

    /// As [`AuditorCore::apply`], with the `LogEntry` the log claims and its
    /// signature at `position + 1` entries under this auditor's
    /// configuration (empty for none): an `AuditEntry`'s fields.
    pub fn apply_signed(
        &mut self,
        position: u64,
        update: &[u8],
        claimed: &[u8],
        log_signature: &[u8],
    ) -> Result<(), Failure> {
        let update: AuditorUpdate = decode(update)?;
        let claimed: LogEntry = decode(claimed)?;
        self.inner
            .apply_signed(position, &update, &claimed, log_signature)?;
        Ok(())
    }

    /// An `AuditHead` encoding (the head door's body) over everything
    /// verified, only at a size whose log signature verified.
    pub fn sign_audit_head(&mut self) -> Result<Vec<u8>, Failure> {
        Ok(AuditHead {
            config_version: CONFIG_VERSION,
            head: self.inner.sign_head_attested()?,
        }
        .to_bytes()?)
    }

    /// Hands off to `successor_key`: the [`Handoff`] encoding, and the last
    /// head (a `KeyedAuditorTreeHead` encoding) it covers. The instance
    /// keeps running until the host retires it.
    pub fn hand_off(&mut self, successor_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
        let handoff = self.inner.hand_off(&key_of(successor_key)?)?;
        let head = encode(&KeyedAuditorTreeHead {
            auditor_public_key: self.public_key().to_vec(),
            auditor_tree_head: handoff.head.clone(),
        })?;
        Ok((handoff.to_bytes()?, head))
    }

    /// A cold start's link to its predecessor: `head` (a
    /// `KeyedAuditorTreeHead` encoding from `predecessor_key`, signing under
    /// a configuration that started at `predecessor_start`) must cover
    /// exactly what this instance has verified, and verify.
    pub fn confirm_predecessor(
        &mut self,
        predecessor_key: &[u8],
        predecessor_start: u64,
        head: &[u8],
    ) -> Result<(), Failure> {
        let key = key_of(predecessor_key)?;
        let head: KeyedAuditorTreeHead = decode(head)?;
        if head.auditor_public_key[..] != key[..] {
            return Err(Failure::Audit(AuditError::PredecessorHead(
                "signed by another key",
            )));
        }
        let predecessor =
            configuration(&self.log_public, &self.vrf_public, key, predecessor_start)?;
        self.inner
            .confirm_predecessor(&predecessor, &head.auditor_tree_head)?;
        Ok(())
    }

    /// A successor's link to the predecessor that handed off: `handoff` (a
    /// [`Handoff`] encoding from `predecessor_key`, signing under a
    /// configuration that started at `predecessor_start`) must cover exactly
    /// the state this instance computed by replaying from the first entry
    /// ([`Auditor::confirm_handoff`]). On a refusal nothing is recorded.
    pub fn confirm_handoff(
        &mut self,
        predecessor_key: &[u8],
        predecessor_start: u64,
        handoff: &[u8],
    ) -> Result<(), Failure> {
        let key = key_of(predecessor_key)?;
        let handoff = Handoff::from_bytes(handoff)?;
        let predecessor =
            configuration(&self.log_public, &self.vrf_public, key, predecessor_start)?;
        self.inner.confirm_handoff(&predecessor, &handoff)?;
        Ok(())
    }

    /// The instance's `AuditorInstance` value
    /// (docs/transparency.md §The auditor) for the log's `k` label, booted at
    /// `boot_time` (milliseconds).
    pub fn instance_value(&self, boot_time: u64) -> Result<Vec<u8>, Failure> {
        Ok(self.inner.instance(boot_time).to_bytes()?)
    }

    /// The predecessor's key: after a handoff, or a cold start that
    /// confirmed its predecessor's head.
    pub fn predecessor_key(&self) -> Option<[u8; PUBLIC_KEY_LEN]> {
        self.inner.instance(0).predecessor_key
    }

    /// The predecessor's handoff signature: present only after a handoff.
    pub fn handoff_signature(&self) -> Option<Vec<u8>> {
        self.inner.instance(0).handoff_sig.map(|s| s.to_vec())
    }
}

/// The tree size a [`Handoff`] encoding covers: how far a successor
/// replays before [`AuditorCore::confirm_handoff`]. A target only; the
/// confirmation checks everything.
pub fn handoff_tree_size(handoff: &[u8]) -> Result<u64, Failure> {
    Ok(Handoff::from_bytes(handoff)?.checkpoint.tree_size)
}

fn count(n: f64, what: &str) -> Result<u64, JsError> {
    crate::count(n, what)
}

/// The auditor, as the worker holds it.
#[wasm_bindgen]
pub struct KtAuditor {
    core: AuditorCore,
}

#[wasm_bindgen]
impl KtAuditor {
    /// An instance on the empty log with the key made from `seed` (32
    /// bytes, forgotten by the host after this call), auditing the log
    /// whose signature and VRF public keys are given.
    #[wasm_bindgen(constructor)]
    pub fn new(
        seed: &[u8],
        log_public_key: &[u8],
        vrf_public_key: &[u8],
    ) -> Result<KtAuditor, JsError> {
        Ok(KtAuditor {
            core: AuditorCore::new(seed, log_public_key, vrf_public_key).map_err(throw)?,
        })
    }

    /// The instance's public key, 32 bytes.
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.core.public_key().to_vec()
    }

    /// The number of entries verified.
    #[wasm_bindgen(js_name = treeSize)]
    pub fn tree_size(&self) -> f64 {
        self.core.tree_size() as f64
    }

    /// The rightmost verified entry's `LogEntry` encoding, or undefined.
    #[wasm_bindgen(js_name = lastEntry)]
    pub fn last_entry(&self) -> Result<Option<Vec<u8>>, JsError> {
        self.core.last_entry().map_err(throw)
    }

    /// An outside auditor (docs/transparency.md §Outside auditors) on the empty
    /// log, as `new` makes one, that refuses an entry without the log's
    /// signature from `firstSigned` on.
    #[wasm_bindgen(js_name = withFirstSigned)]
    pub fn with_first_signed(
        seed: &[u8],
        log_public_key: &[u8],
        vrf_public_key: &[u8],
        first_signed: f64,
    ) -> Result<KtAuditor, JsError> {
        let core = AuditorCore::new(seed, log_public_key, vrf_public_key).map_err(throw)?;
        Ok(KtAuditor {
            core: core.with_first_signed(count(first_signed, "firstSigned")?),
        })
    }

    /// Verifies an `AuditEntry`'s fields: the entry at `position`, its
    /// `AuditorUpdate` and `LogEntry` encodings, and the log's signature
    /// (empty for none), which must verify when present.
    #[wasm_bindgen(js_name = applySigned)]
    pub fn apply_signed(
        &mut self,
        position: f64,
        update: &[u8],
        claimed: &[u8],
        log_signature: &[u8],
    ) -> Result<(), JsError> {
        self.core
            .apply_signed(count(position, "position")?, update, claimed, log_signature)
            .map_err(throw)
    }

    /// An `AuditHead` encoding over everything verified, at a size whose
    /// log signature verified (else `kt/audit_no_log_signature`).
    #[wasm_bindgen(js_name = signAuditHead)]
    pub fn sign_audit_head(&mut self) -> Result<Vec<u8>, JsError> {
        self.core.sign_audit_head().map_err(throw)
    }

    /// Whether this instance was retired.
    #[wasm_bindgen(js_name = isRetired)]
    pub fn is_retired(&self) -> bool {
        self.core.is_retired()
    }

    /// Retires this instance: it signs nothing more.
    pub fn retire(&mut self) {
        self.core.retire();
    }

    /// Verifies the entry at `position`: its `AuditorUpdate` encoding and
    /// the `LogEntry` encoding the log stored for it (empty to skip that
    /// comparison).
    pub fn apply(&mut self, position: f64, update: &[u8], claimed: &[u8]) -> Result<(), JsError> {
        let claimed = (!claimed.is_empty()).then_some(claimed);
        self.core
            .apply(count(position, "position")?, update, claimed)
            .map_err(throw)
    }

    /// A `KeyedAuditorTreeHead` encoding over everything verified.
    #[wasm_bindgen(js_name = signHead)]
    pub fn sign_head(&mut self) -> Result<Vec<u8>, JsError> {
        self.core.sign_head().map_err(throw)
    }

    /// Hands off to `successorKey`; returns `{ handoff, head }`. The
    /// instance keeps running until it is retired.
    #[wasm_bindgen(js_name = handOff)]
    pub fn hand_off(&mut self, successor_key: &[u8]) -> Result<JsValue, JsError> {
        #[derive(Serialize)]
        struct Out {
            #[serde(with = "serde_bytes")]
            handoff: Vec<u8>,
            #[serde(with = "serde_bytes")]
            head: Vec<u8>,
        }
        let (handoff, head) = self.core.hand_off(successor_key).map_err(throw)?;
        crate::to_js(&Out { handoff, head })
    }

    /// Checks a cold start's predecessor head against what this instance
    /// verified (a `KeyedAuditorTreeHead` encoding).
    #[wasm_bindgen(js_name = confirmPredecessor)]
    pub fn confirm_predecessor(
        &mut self,
        predecessor_key: &[u8],
        predecessor_start: f64,
        head: &[u8],
    ) -> Result<(), JsError> {
        self.core
            .confirm_predecessor(
                predecessor_key,
                count(predecessor_start, "predecessorStart")?,
                head,
            )
            .map_err(throw)
    }

    /// Checks a predecessor's handoff against what this instance verified
    /// from the first entry (a `Handoff` encoding), and records it.
    #[wasm_bindgen(js_name = confirmHandoff)]
    pub fn confirm_handoff(
        &mut self,
        predecessor_key: &[u8],
        predecessor_start: f64,
        handoff: &[u8],
    ) -> Result<(), JsError> {
        self.core
            .confirm_handoff(
                predecessor_key,
                count(predecessor_start, "predecessorStart")?,
                handoff,
            )
            .map_err(throw)
    }

    /// The tree size a `Handoff` encoding covers.
    #[wasm_bindgen(js_name = handoffTreeSize)]
    pub fn handoff_tree_size(handoff: &[u8]) -> Result<f64, JsError> {
        Ok(handoff_tree_size(handoff).map_err(throw)? as f64)
    }

    /// The `AuditorInstance` value for the log's `k` label.
    #[wasm_bindgen(js_name = instanceValue)]
    pub fn instance_value(&self, boot_time: f64) -> Result<Vec<u8>, JsError> {
        self.core
            .instance_value(count(boot_time, "bootTime")?)
            .map_err(throw)
    }

    /// The predecessor's key, or undefined.
    #[wasm_bindgen(js_name = predecessorKey)]
    pub fn predecessor_key(&self) -> Option<Vec<u8>> {
        self.core.predecessor_key().map(|k| k.to_vec())
    }

    /// The predecessor's handoff signature (a handoff), or undefined (a
    /// first instance or a cold start).
    #[wasm_bindgen(js_name = handoffSignature)]
    pub fn handoff_signature(&self) -> Option<Vec<u8>> {
        self.core.handoff_signature()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::tests::{account, append, log, merge, AUDITOR_SEED};
    use crate::cache::{signature_public_key, vrf_public_key, EntryRow, KtCore, Rows};

    const LOG_SEED: [u8; 32] = [0x10; 32];
    const VRF_SEED: [u8; 32] = [0x20; 32];
    const SUCCESSOR_SEED: [u8; 32] = [0x31; 32];
    const STRANGER_SEED: [u8; 32] = [0x32; 32];

    fn keys() -> ([u8; 32], [u8; 32]) {
        (
            signature_public_key(&LOG_SEED).unwrap(),
            vrf_public_key(&VRF_SEED).unwrap(),
        )
    }

    fn auditor(seed: &[u8; 32]) -> AuditorCore {
        let (l, v) = keys();
        AuditorCore::new(seed, &l, &v).unwrap()
    }

    /// A log of `n` entries (an account in every other one), and its rows.
    fn grown(n: u8) -> (KtCore, Rows) {
        let mut core = log();
        let mut rows = Rows::default();
        for i in 0..n {
            let updates = if i % 2 == 0 {
                vec![account(i + 1, &[i])]
            } else {
                vec![]
            };
            merge(
                &mut rows,
                append(&mut core, 1_000 * (u64::from(i) + 1), updates),
            );
        }
        (core, rows)
    }

    fn feed(a: &mut AuditorCore, entries: &[EntryRow]) -> Result<(), Failure> {
        for e in entries {
            a.apply(e.position, &e.auditor_update, Some(&e.entry))?;
        }
        Ok(())
    }

    #[test]
    fn an_outside_auditor_reads_the_feed_and_its_head_is_kept() {
        use peachy_keytrans::profile::audit::AuditFeed;
        let (mut core, _) = grown(4);
        let mut a = auditor(&AUDITOR_SEED).with_first_signed(0);
        let feed = core.audit_feed(&a.public_key(), 0, 256).unwrap();
        for e in AuditFeed::from_bytes(&feed).unwrap().entries {
            a.apply_signed(
                e.position,
                &encode(&e.update).unwrap(),
                &encode(&e.entry).unwrap(),
                &e.log_signature,
            )
            .unwrap();
        }
        assert_eq!(a.tree_size(), 4);
        let head = a.sign_audit_head().unwrap();
        let kept = core.stage_audit_head(&head).unwrap();
        assert_eq!(kept.auditor_tree_head.tree_size, 4);
        core.commit().unwrap();

        // A key the log never signed for gets no signatures: an auditor
        // that requires them refuses the first entry, and one that does not
        // signs no head.
        let stranger = SecretKey::from_seed(&STRANGER_SEED).public_key().to_bytes();
        let feed = AuditFeed::from_bytes(&core.audit_feed(&stranger, 0, 256).unwrap()).unwrap();
        assert!(feed.entries.iter().all(|e| e.log_signature.is_empty()));
        let first = &feed.entries[0];
        let (update, entry) = (
            encode(&first.update).unwrap(),
            encode(&first.entry).unwrap(),
        );
        let mut strict = auditor(&STRANGER_SEED).with_first_signed(0);
        assert_eq!(
            strict.apply_signed(0, &update, &entry, &[]),
            Err(Failure::Audit(AuditError::NoLogSignature))
        );
        let mut lax = auditor(&STRANGER_SEED);
        lax.apply_signed(0, &update, &entry, &[]).unwrap();
        assert_eq!(
            lax.sign_audit_head(),
            Err(Failure::Audit(AuditError::NoLogSignature))
        );
        // Another key's signature does not verify for this one.
        let signed =
            AuditFeed::from_bytes(&core.audit_feed(&a.public_key(), 0, 1).unwrap()).unwrap();
        let mut other = auditor(&STRANGER_SEED);
        assert_eq!(
            other.apply_signed(0, &update, &entry, &signed.entries[0].log_signature),
            Err(Failure::Audit(AuditError::LogSignature))
        );
    }

    #[test]
    fn a_rotation_statement_verifies_only_for_its_id_and_key() {
        let old = SecretKey::from_seed(&AUDITOR_SEED).public_key().to_bytes();
        let new = SecretKey::from_seed(&SUCCESSOR_SEED)
            .public_key()
            .to_bytes();
        let sig = crate::sign_auditor_rotation(&AUDITOR_SEED, "acme", &new).unwrap();
        assert!(crate::verify_auditor_rotation(&old, "acme", &new, &sig));
        assert!(!crate::verify_auditor_rotation(&old, "other", &new, &sig));
        assert!(!crate::verify_auditor_rotation(&new, "acme", &new, &sig));
        assert!(!crate::verify_auditor_rotation(&old, "acme", &old, &sig));
        assert!(!crate::verify_auditor_rotation(
            &old[..31],
            "acme",
            &new,
            &sig
        ));
    }

    #[test]
    fn a_head_it_signs_over_the_log_is_one_the_log_keeps() {
        let (mut core, rows) = grown(5);
        let mut a = auditor(&AUDITOR_SEED);
        feed(&mut a, &rows.entries).unwrap();
        assert_eq!(a.tree_size(), 5);
        let head = a.sign_head().unwrap();
        assert!(core.keep_auditor_head(&head).unwrap());
        // The fixture's `auditor-instance/first` value.
        let mut first = 1_799_996_400_000u64.to_be_bytes().to_vec();
        first.extend_from_slice(&[0; 10]);
        assert_eq!(a.instance_value(1_799_996_400_000).unwrap(), first);
    }

    #[test]
    fn a_reordered_or_replayed_entry_is_refused_and_changes_nothing() {
        let (_, rows) = grown(4);
        let mut a = auditor(&AUDITOR_SEED);
        feed(&mut a, &rows.entries[..2]).unwrap();
        let before = a.last_entry().unwrap();
        // Entry 3's update offered as entry 2: made against another tree.
        let e = &rows.entries[2];
        let next = &rows.entries[3];
        let err = a.apply(2, &next.auditor_update, None).unwrap_err();
        assert!(
            matches!(
                failure_kind(&err),
                "audit_previous_root_mismatch" | "audit_added_already_present" | "audit_malformed"
            ),
            "{err:?}"
        );
        // Entry 2's own update with entry 3's claimed entry.
        let err = a
            .apply(2, &e.auditor_update, Some(&next.entry))
            .unwrap_err();
        assert_eq!(failure_kind(&err), "audit_claimed_entry_mismatch");
        // A replay of entry 1.
        let old = &rows.entries[1];
        let err = a.apply(1, &old.auditor_update, None).unwrap_err();
        assert_eq!(failure_kind(&err), "audit_wrong_position");
        assert_eq!(a.tree_size(), 2);
        assert_eq!(a.last_entry().unwrap(), before);
        feed(&mut a, &rows.entries[2..]).unwrap();
        assert_eq!(a.tree_size(), 4);
    }

    #[test]
    fn a_fork_from_a_verified_entry_is_refused() {
        let (_, rows) = grown(3);
        let mut a = auditor(&AUDITOR_SEED);
        feed(&mut a, &rows.entries).unwrap();
        // Another log that agrees on entry 0, then writes other entries.
        let mut other = log();
        let mut fork = Rows::default();
        merge(&mut fork, append(&mut other, 1_000, vec![account(1, &[0])]));
        merge(&mut fork, append(&mut other, 2_000, vec![account(7, &[7])]));
        merge(&mut fork, append(&mut other, 3_000, vec![account(9, &[9])]));
        merge(
            &mut fork,
            append(&mut other, 4_000, vec![account(11, &[11])]),
        );
        let err = feed(&mut a, &fork.entries[3..]).unwrap_err();
        assert_eq!(failure_kind(&err), "audit_previous_root_mismatch");
        assert_eq!(a.tree_size(), 3);
    }

    #[test]
    fn a_handoff_is_confirmed_only_over_the_state_the_successor_computed() {
        let (mut core, rows) = grown(4);
        let mut a = auditor(&AUDITOR_SEED);
        feed(&mut a, &rows.entries).unwrap();
        let successor = signature_public_key(&SUCCESSOR_SEED).unwrap();
        let (handoff, head) = a.hand_off(&successor).unwrap();
        assert!(core.keep_auditor_head(&head).unwrap());
        assert_eq!(handoff_tree_size(&handoff).unwrap(), 4);
        // Handing off does not stop the predecessor; its host retires it.
        assert!(!a.is_retired());
        a.sign_head().unwrap();
        a.retire();
        assert_eq!(
            failure_kind(&a.sign_head().unwrap_err()),
            "audit_retired",
            "a retired instance signs nothing more"
        );

        // A stranger's key cannot confirm it, and the successor cannot
        // name another predecessor.
        let mut stranger = auditor(&STRANGER_SEED);
        feed(&mut stranger, &rows.entries).unwrap();
        let err = stranger
            .confirm_handoff(&a.public_key(), 0, &handoff)
            .unwrap_err();
        assert_eq!(failure_kind(&err), "audit_handoff");
        let mut b = auditor(&SUCCESSOR_SEED);
        // Not before it has replayed to exactly the handoff's size.
        feed(&mut b, &rows.entries[..3]).unwrap();
        let err = b.confirm_handoff(&a.public_key(), 0, &handoff).unwrap_err();
        assert_eq!(failure_kind(&err), "audit_handoff");
        feed(&mut b, &rows.entries[3..]).unwrap();
        let other = signature_public_key(&STRANGER_SEED).unwrap();
        let err = b.confirm_handoff(&other, 0, &handoff).unwrap_err();
        assert_eq!(failure_kind(&err), "audit_predecessor_head");
        assert_eq!(b.predecessor_key(), None, "a refusal records nothing");

        b.confirm_handoff(&a.public_key(), 0, &handoff).unwrap();
        assert_eq!(b.tree_size(), 4);
        assert_eq!(b.predecessor_key(), Some(a.public_key()));
        assert_eq!(b.handoff_signature().map(|s| s.len()), Some(64));
        let staged = core.stage_append(5_000, vec![]).unwrap();
        core.commit().unwrap();
        feed(&mut b, &staged.rows.entries).unwrap();
        assert_eq!(b.tree_size(), 5);
        b.sign_head().unwrap();
    }

    #[test]
    fn a_handoff_over_another_log_of_the_same_size_is_refused() {
        let (_, rows) = grown(4);
        // A key the database names verified another log of the same size.
        let mut other = log();
        let mut fork = Rows::default();
        for i in 0..4u8 {
            merge(
                &mut fork,
                append(
                    &mut other,
                    1_000 * (u64::from(i) + 1),
                    vec![account(40 + i, &[i])],
                ),
            );
        }
        let mut impostor = auditor(&STRANGER_SEED);
        feed(&mut impostor, &fork.entries).unwrap();
        let successor = signature_public_key(&SUCCESSOR_SEED).unwrap();
        let (forged, _) = impostor.hand_off(&successor).unwrap();
        let mut b = auditor(&SUCCESSOR_SEED);
        feed(&mut b, &rows.entries).unwrap();
        let err = b
            .confirm_handoff(&impostor.public_key(), 0, &forged)
            .unwrap_err();
        assert_eq!(failure_kind(&err), "audit_handoff");
        assert_eq!(b.predecessor_key(), None);
        assert_eq!(b.handoff_signature(), None);
    }

    #[test]
    fn a_cold_start_confirms_its_predecessor_and_logs_no_handoff() {
        let (_, rows) = grown(4);
        let mut a = auditor(&AUDITOR_SEED);
        feed(&mut a, &rows.entries).unwrap();
        let head = a.sign_head().unwrap();

        let mut b = auditor(&SUCCESSOR_SEED);
        feed(&mut b, &rows.entries[..3]).unwrap();
        // A head over more than it has verified does not confirm.
        assert_eq!(
            failure_kind(
                &b.confirm_predecessor(&a.public_key(), 0, &head)
                    .unwrap_err()
            ),
            "audit_predecessor_head"
        );
        feed(&mut b, &rows.entries[3..]).unwrap();
        // Another key's name for the head does not confirm.
        let other = signature_public_key(&STRANGER_SEED).unwrap();
        assert_eq!(
            failure_kind(&b.confirm_predecessor(&other, 0, &head).unwrap_err()),
            "audit_predecessor_head"
        );
        b.confirm_predecessor(&a.public_key(), 0, &head).unwrap();
        assert_eq!(b.predecessor_key(), Some(a.public_key()));
        assert_eq!(b.handoff_signature(), None);
        let value = b.instance_value(1_800_259_200_000).unwrap();
        assert_eq!(value.len(), 8 + 8 + 1 + 32 + 1);
        assert_eq!(value.last(), Some(&0), "an empty handoff signature");
    }
}

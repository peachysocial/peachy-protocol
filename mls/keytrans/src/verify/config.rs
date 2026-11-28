// SPDX-License-Identifier: MIT
//! What a client build carries about the log: its keys, its parameters, and
//! one slot per auditor.
//!
//! The draft's `Configuration` (§11.2) names one auditor. This profile signs
//! one tree head per auditor, each under that auditor's own `Configuration`
//! ([`crate::wire`] explains the extension), so a [`Deployment`] is the
//! shared part plus a list of [`AuditorSlot`]s, and
//! [`Deployment::configuration`] builds the exact `Configuration` a signature
//! was computed under.
//!
//! A build counts its auditors by a quorum (docs/transparency.md
//! §Tree heads): a head is accepted when at least [`Deployment::quorum`] slots are
//! fresh in it, and signatures or auditor heads under keys in no slot are
//! ignored.

use crate::suite::{CipherSuite, PublicKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::verify::error::{VerifyError, VerifyResult};
use crate::vrf::VrfPublicKey;
use crate::wire::{Configuration, ModeConfig};

/// The application's definition of a "recent" distinguished entry (draft
/// §10.1). Credentials anchored at an entry that stops being recent expire
/// (draft §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recency {
    /// Recent while the rightmost entry's timestamp minus the entry's is
    /// less than this many milliseconds.
    Window(u64),
    /// Recent while fewer than this many distinguished entries lie to its
    /// right.
    Count(u32),
}

/// The most bytes a slot id holds.
pub const MAX_SLOT_ID_LEN: usize = 32;

/// The context that opens the bytes a rotation statement signs.
const ROTATION_CONTEXT: &[u8] = b"peachy keytrans auditor rotation v1";

/// The bytes an auditor's rotation statement signs
/// (docs/transparency.md §The core's doors): `"peachy keytrans auditor rotation
/// v1" || 0x00 || id || 0x00 || new_key`.
pub fn rotation_message(id: &str, new_key: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ROTATION_CONTEXT.len() + 2 + id.len() + PUBLIC_KEY_LEN);
    out.extend_from_slice(ROTATION_CONTEXT);
    out.push(0);
    out.extend_from_slice(id.as_bytes());
    out.push(0);
    out.extend_from_slice(new_key);
    out
}

/// Whether `sig` is `old_key`'s rotation statement naming `new_key` for the
/// slot `id`.
pub fn verify_rotation(
    old_key: &[u8; PUBLIC_KEY_LEN],
    id: &str,
    new_key: &[u8; PUBLIC_KEY_LEN],
    sig: &[u8],
) -> bool {
    PublicKey::from_bytes(old_key)
        .and_then(|k| k.verify(&rotation_message(id, new_key), sig))
        .is_ok()
}

/// One key a build carries for a pinned auditor slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    /// The auditor's Ed25519 public key.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// `auditor_start_pos` for this key.
    pub start_position: u64,
    /// For a slot's second key only: the first key's rotation statement
    /// naming this one ([`verify_rotation`]).
    pub rotation_sig: Option<[u8; SIGNATURE_LEN]>,
}

/// How a client accepts an auditor's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditorKey {
    /// Long-lived keys carried in the build: one, or two while the auditor
    /// rotates (the second carrying the first's rotation statement). The
    /// slot is fresh under either.
    Pinned {
        /// The keys, the current one first.
        keys: Vec<PinnedKey>,
    },
    /// An auditor whose key is made fresh at each launch and read by the
    /// client at run time from the auditor's attested service. The client
    /// hands each key it read to
    /// [`ClientState::accept_auditor_key`](super::ClientState::accept_auditor_key),
    /// with the start position the auditor logged for that instance. A set
    /// has at most one such slot, and it is never independent.
    Live,
}

/// One auditor the build counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditorSlot {
    /// The registry's name for the auditor: 1 to 32 bytes of `[a-z0-9-]`.
    /// What a client keeps per slot is kept under it.
    pub id: String,
    /// Whether Peachy neither runs nor deploys the auditor. The quorum rule
    /// counts on it ([`Deployment::validate`]).
    pub independent: bool,
    /// `max_auditor_lag`, in milliseconds: an auditor head further behind
    /// the rightmost entry leaves the slot not fresh.
    pub max_auditor_lag: u64,
    /// How its key is accepted.
    pub key: AuditorKey,
}

/// The log as a client build knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployment {
    /// The log's tree head signing key.
    pub signature_public_key: [u8; PUBLIC_KEY_LEN],
    /// The log's VRF public key.
    pub vrf_public_key: [u8; 32],
    /// `max_ahead`, in milliseconds.
    pub max_ahead: u64,
    /// `max_behind`, in milliseconds.
    pub max_behind: u64,
    /// `reasonable_monitoring_window`, in milliseconds.
    pub reasonable_monitoring_window: u64,
    /// `maximum_lifetime`, in milliseconds, if the log prunes.
    pub maximum_lifetime: Option<u64>,
    /// Which distinguished entries are recent.
    pub recency: Recency,
    /// Every auditor the build carries, one slot each. At least one, at
    /// most 255.
    pub auditors: Vec<AuditorSlot>,
    /// How many slots must be fresh for a head to be accepted
    /// (docs/transparency.md §Tree heads).
    pub quorum: u8,
}

/// Whether a set of `n` slots, `o` of them not independent, may require
/// `quorum` fresh slots: all of them, or enough that any two quorums share
/// an independent slot (`2 * quorum - n - o >= 1`).
pub fn quorum_allowed(n: usize, o: usize, quorum: u8) -> bool {
    let q = i64::from(quorum);
    let (n, o) = (n as i64, o as i64);
    q >= 1 && q <= n && (q == n || 2 * q - n - o >= 1)
}

/// Whether `id` is a slot id: 1 to 32 bytes of `[a-z0-9-]`.
pub fn valid_slot_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SLOT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Deployment {
    /// Checks the keys, the parameters and the auditor set once, so
    /// verification can rely on them. Refuses: no slot or more than 255; a
    /// quorum of 0, above the number of slots, or below what the quorum
    /// rule allows ([`quorum_allowed`]); a slot id that is not 1 to 32 bytes
    /// of `[a-z0-9-]`, or one id twice; a live slot marked independent, or
    /// two live slots; a pinned slot with no key or more than two; a key
    /// twice, or the log's own; a first key with a rotation statement, or a
    /// second without one that verifies under the first key and the slot id.
    pub fn validate(&self) -> VerifyResult<()> {
        PublicKey::from_bytes(&self.signature_public_key)?;
        VrfPublicKey::from_bytes(&self.vrf_public_key)?;
        let n = self.auditors.len();
        if n == 0 || n > 0xff {
            return Err(VerifyError::BadDeployment(
                "a deployment carries 1 to 255 auditors",
            ));
        }
        let mut keys: Vec<[u8; PUBLIC_KEY_LEN]> = Vec::new();
        let mut live = 0;
        for (i, slot) in self.auditors.iter().enumerate() {
            if !valid_slot_id(&slot.id) {
                return Err(VerifyError::BadDeployment(
                    "a slot id is 1 to 32 bytes of [a-z0-9-]",
                ));
            }
            if self.auditors[..i].iter().any(|s| s.id == slot.id) {
                return Err(VerifyError::BadDeployment("one slot id twice"));
            }
            match &slot.key {
                AuditorKey::Live => {
                    if slot.independent {
                        return Err(VerifyError::BadDeployment(
                            "a live auditor is not independent",
                        ));
                    }
                    live += 1;
                }
                AuditorKey::Pinned { keys: pinned } => {
                    if pinned.is_empty() || pinned.len() > 2 {
                        return Err(VerifyError::BadDeployment(
                            "a pinned slot carries one or two keys",
                        ));
                    }
                    for (j, k) in pinned.iter().enumerate() {
                        PublicKey::from_bytes(&k.public_key)?;
                        match (j, &k.rotation_sig) {
                            (0, None) => {}
                            (0, Some(_)) => {
                                return Err(VerifyError::BadDeployment(
                                    "a slot's first key carries no rotation statement",
                                ))
                            }
                            (_, Some(sig)) => {
                                if !verify_rotation(
                                    &pinned[0].public_key,
                                    &slot.id,
                                    &k.public_key,
                                    sig,
                                ) {
                                    return Err(VerifyError::BadDeployment(
                                        "a rotation statement that does not verify",
                                    ));
                                }
                            }
                            (_, None) => {
                                return Err(VerifyError::BadDeployment(
                                    "a slot's second key carries the first's rotation statement",
                                ))
                            }
                        }
                        if k.public_key == self.signature_public_key {
                            return Err(VerifyError::BadDeployment(
                                "an auditor key is the log's own",
                            ));
                        }
                        if keys.contains(&k.public_key) {
                            return Err(VerifyError::BadDeployment("one auditor key twice"));
                        }
                        keys.push(k.public_key);
                    }
                }
            }
        }
        if live > 1 {
            return Err(VerifyError::BadDeployment("two live auditor slots"));
        }
        let o = self.auditors.iter().filter(|s| !s.independent).count();
        if !quorum_allowed(n, o, self.quorum) {
            return Err(VerifyError::BadDeployment(
                "a quorum the rule does not allow",
            ));
        }
        if let Some(lifetime) = self.maximum_lifetime {
            // Draft §7.1: greater than zero and greater than the window.
            if lifetime == 0 || lifetime <= self.reasonable_monitoring_window {
                return Err(VerifyError::RequestMismatch(
                    "maximum lifetime must exceed the monitoring window",
                ));
            }
        }
        Ok(())
    }

    /// The index of the live slot, if the set has one.
    pub fn live_slot(&self) -> Option<usize> {
        self.auditors.iter().position(|s| s.key == AuditorKey::Live)
    }

    /// The index of the slot named `id`.
    pub fn slot_index(&self, id: &[u8]) -> Option<usize> {
        self.auditors.iter().position(|s| s.id.as_bytes() == id)
    }

    /// The `Configuration` the log signs under for one auditor instance.
    pub fn configuration(
        &self,
        slot: usize,
        auditor_public_key: &[u8],
        auditor_start_pos: u64,
    ) -> VerifyResult<Configuration> {
        let s = self.auditors.get(slot).ok_or(VerifyError::NoSuchSlot)?;
        Ok(Configuration {
            ciphersuite: CipherSuite::Kt128Sha256Ed25519,
            signature_public_key: self.signature_public_key.to_vec(),
            vrf_public_key: self.vrf_public_key.to_vec(),
            mode: ModeConfig::ThirdPartyAuditing {
                max_auditor_lag: s.max_auditor_lag,
                auditor_start_pos,
                auditor_public_key: auditor_public_key.to_vec(),
            },
            max_ahead: self.max_ahead,
            max_behind: self.max_behind,
            reasonable_monitoring_window: self.reasonable_monitoring_window,
            maximum_lifetime: self.maximum_lifetime,
        })
    }

    /// The VRF key, parsed.
    pub(crate) fn vrf(&self) -> VerifyResult<VrfPublicKey> {
        Ok(VrfPublicKey::from_bytes(&self.vrf_public_key)?)
    }
}

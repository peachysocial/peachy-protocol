// SPDX-License-Identifier: MIT
//! The transparency proof bundle: what a device hands the people it talks to
//! so they can check its keys against the log without asking the log.
//!
//! A bundle is the draft's §14 credential for the device's account label
//! (standard or provisional), the device's own [`DeviceEntry`] with its
//! inclusion path to the account value's `device_set_root`, and the
//! configuration version all of it was made under:
//!
//! ```text
//! struct {
//!   DeviceEntry entry;
//!   uint32 index;                       // position in the sorted set
//!   uint32 size;                        // entries in the set, 1..1024
//!   HashValue path<0..10>;              // siblings, leaf's first
//! } DeviceProof;
//!
//! struct {
//!   uint32 config_version;              // always the first four bytes
//!   uint8 format;                       // 1
//!   Credential credential;              // draft §14
//!   DeviceProof device;
//! } ProofBundle;
//! ```
//!
//! Vectors count elements, as everywhere in this crate ([`crate::codec`]).
//! A bundle is at most [`MAX_BUNDLE_BYTES`] long. The same bytes travel
//! beside a key package, in a sealed transcript frame and in the padded
//! Welcome frame; nothing in them depends on the channel.
//!
//! # What a receiver checks
//!
//! [`verify_bundle`] runs, in order, and stops at the first failure:
//!
//! 1. the configuration version and format are ones this build carries;
//! 2. the credential's label is the account label of the actor the device
//!    claims to belong to;
//! 3. the credential verifies against the receiver's own distinguished
//!    entries ([`Verifier::verify_credential`]);
//! 4. the value is a live account;
//! 5. its account identity key is the one the device presented;
//! 6. the device entry is the presented device (id and key);
//! 7. the inclusion path takes the entry to the value's `device_set_root`;
//! 8. the entry's `account_sig` verifies under the logged account key over
//!    the device key.
//!
//! Each failure maps to what the receiver does next ([`BundleError::action`]):
//! a bundle that is malformed, for someone else or does not verify is
//! treated as missing; one that verifies for a value that does not hold this
//! account key, or holds an entry the account key did not sign, means the
//! device is not in the log.
//!
//! The account certificate's format is the MLS core's, so step 8 is a
//! function the caller passes in.

use std::io::{Read, Write};

use tls_codec::{Deserialize, Serialize, Size, TlsDeserialize, TlsSerialize, TlsSize};

use crate::codec::{b8, decode, encode, v16, v8};
use crate::error::Error;
use crate::profile::device_set::{DeviceEntry, DeviceInclusion, DeviceSet, MAX_DEVICE_ID_LEN};
use crate::profile::labels::Label;
use crate::profile::params::CONFIG_VERSION;
use crate::profile::values::AccountValue;
use crate::suite::{Hash, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::verify::{ClientState, FailureKind, PendingCredential, Verifier, VerifyError};
use crate::wire::{Credential, CredentialBody, HashValue};

/// The bundle format this module reads and writes.
pub const BUNDLE_FORMAT: u8 = 1;

/// The longest bundle a receiver decodes, in bytes. A bundle fits a two-byte
/// length wherever it is listed.
pub const MAX_BUNDLE_BYTES: usize = 0xffff;

/// The most certified devices one account's set holds on the wire. A full
/// device list and an inclusion path are refused past it.
pub const MAX_DEVICE_SET: usize = 1024;

/// The longest inclusion path: a set of [`MAX_DEVICE_SET`] entries is ten
/// levels deep.
pub const MAX_DEVICE_PATH: usize = 10;

// ---------------------------------------------------------------------------
// DeviceEntry on the wire
// ---------------------------------------------------------------------------

impl Size for DeviceEntry {
    fn tls_serialized_len(&self) -> usize {
        1 + self.device_id.len() + PUBLIC_KEY_LEN + SIGNATURE_LEN
    }
}

impl Serialize for DeviceEntry {
    fn tls_serialize<W: Write>(
        &self,
        writer: &mut W,
    ) -> core::result::Result<usize, tls_codec::Error> {
        // The entry's own encoding (docs/transparency.md §The device set) is
        // self-delimiting; it also refuses a device id outside its bounds.
        let bytes = self
            .to_bytes()
            .map_err(|_| tls_codec::Error::InvalidVectorLength)?;
        writer
            .write_all(&bytes)
            .map_err(|e| tls_codec::Error::EncodingError(e.to_string()))?;
        Ok(bytes.len())
    }
}

impl Deserialize for DeviceEntry {
    fn tls_deserialize<R: Read>(reader: &mut R) -> core::result::Result<Self, tls_codec::Error> {
        let device_id = b8::tls_deserialize(reader)?;
        if device_id.is_empty() || device_id.len() > MAX_DEVICE_ID_LEN || !device_id.is_ascii() {
            return Err(tls_codec::Error::DecodingError(
                "device id outside its bounds".into(),
            ));
        }
        Ok(DeviceEntry {
            device_id,
            device_key: <[u8; PUBLIC_KEY_LEN]>::tls_deserialize(reader)?,
            account_sig: <[u8; SIGNATURE_LEN]>::tls_deserialize(reader)?,
        })
    }
}

// ---------------------------------------------------------------------------
// DeviceProof
// ---------------------------------------------------------------------------

/// One device's entry and its inclusion path in its account's device set.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct DeviceProof {
    /// `DeviceEntry entry`.
    pub entry: DeviceEntry,
    /// `uint32 index`: the entry's position in the set, sorted by device key.
    pub index: u32,
    /// `uint32 size`: the number of entries in the set.
    pub size: u32,
    /// `HashValue path<0..10>`: sibling values, the leaf's first.
    #[tls_codec(with = "v8")]
    pub path: Vec<HashValue>,
}

impl DeviceProof {
    /// The proof for the device with `device_key` in `set`, if it is there.
    pub fn for_device(
        set: &DeviceSet,
        device_key: &[u8; PUBLIC_KEY_LEN],
    ) -> crate::Result<Option<Self>> {
        let Some(index) = set.position(device_key) else {
            return Ok(None);
        };
        let entry = set
            .entries()
            .get(index)
            .cloned()
            .ok_or(Error::InvalidArgument("device index outside the set"))?;
        let inclusion = set.inclusion(index)?;
        let proof = DeviceProof {
            entry,
            index: u32::try_from(inclusion.index)
                .map_err(|_| Error::InvalidArgument("device set too large"))?,
            size: u32::try_from(inclusion.size)
                .map_err(|_| Error::InvalidArgument("device set too large"))?,
            path: inclusion.path,
        };
        proof.check()?;
        Ok(Some(proof))
    }

    /// The structural bounds: a set of 1 to [`MAX_DEVICE_SET`] entries, an
    /// index inside it, a path no longer than [`MAX_DEVICE_PATH`].
    pub fn check(&self) -> crate::Result<()> {
        let size = usize::try_from(self.size).map_err(|_| Error::MalformedProof("device set"))?;
        if size == 0 || size > MAX_DEVICE_SET {
            return Err(Error::MalformedProof("device set size outside its bounds"));
        }
        if self.index >= self.size {
            return Err(Error::MalformedProof("device index outside the set"));
        }
        if self.path.len() > MAX_DEVICE_PATH {
            return Err(Error::MalformedProof("device path too long"));
        }
        Ok(())
    }

    /// The path as [`DeviceInclusion`] evaluates it.
    pub fn inclusion(&self) -> DeviceInclusion {
        DeviceInclusion {
            index: u64::from(self.index),
            size: u64::from(self.size),
            path: self.path.clone(),
        }
    }

    /// Checks that the entry is in the set whose root is `root`.
    pub fn verify(&self, root: &Hash) -> crate::Result<()> {
        self.check()?;
        self.inclusion().verify(&self.entry, root)
    }
}

// ---------------------------------------------------------------------------
// ProofBundle
// ---------------------------------------------------------------------------

/// A transparency proof bundle (module docs).
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ProofBundle {
    /// `uint32 config_version`: the configuration the proof was made under.
    pub config_version: u32,
    /// `uint8 format`: [`BUNDLE_FORMAT`].
    pub format: u8,
    /// `Credential credential`: the account label's transparency proof.
    pub credential: Credential,
    /// `DeviceProof device`: the presenting device in the account's set.
    pub device: DeviceProof,
}

/// The configuration version a request, response or bundle starts with: its
/// first four bytes, in every version of every one of them.
pub fn config_version_of(bytes: &[u8]) -> crate::Result<u32> {
    let head: [u8; 4] = bytes
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Decode("shorter than a configuration version".into()))?;
    Ok(u32::from_be_bytes(head))
}

impl ProofBundle {
    /// A bundle under this build's configuration version.
    pub fn new(credential: Credential, device: DeviceProof) -> Self {
        ProofBundle {
            config_version: CONFIG_VERSION,
            format: BUNDLE_FORMAT,
            credential,
            device,
        }
    }

    /// Whether the credential is standard (anchored in a distinguished
    /// entry) rather than provisional.
    pub fn is_standard(&self) -> bool {
        matches!(self.credential.body, CredentialBody::Standard { .. })
    }

    /// The bundle's bytes. Refuses one past [`MAX_BUNDLE_BYTES`] or with a
    /// device proof outside its bounds.
    pub fn to_bytes(&self) -> crate::Result<Vec<u8>> {
        self.device.check()?;
        let bytes = encode(self)?;
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(Error::Encode("bundle longer than its bound"));
        }
        Ok(bytes)
    }

    /// Parses a bundle: exactly these bytes, within every bound, under a
    /// configuration version and format this build carries.
    pub fn from_bytes(bytes: &[u8]) -> core::result::Result<Self, BundleError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(BundleError::Malformed(Error::Decode(
                "bundle longer than its bound".into(),
            )));
        }
        let version = config_version_of(bytes).map_err(BundleError::Malformed)?;
        if version != CONFIG_VERSION {
            return Err(BundleError::UnsupportedConfig { version });
        }
        match bytes.get(4) {
            Some(&BUNDLE_FORMAT) => {}
            Some(&format) => return Err(BundleError::UnsupportedFormat { format }),
            None => {
                return Err(BundleError::Malformed(Error::Decode(
                    "shorter than a bundle".into(),
                )))
            }
        }
        let bundle: ProofBundle = decode(bytes).map_err(BundleError::Malformed)?;
        bundle.device.check().map_err(BundleError::Malformed)?;
        Ok(bundle)
    }
}

// ---------------------------------------------------------------------------
// ProofSet
// ---------------------------------------------------------------------------

/// The proof set format this module reads and writes.
pub const PROOF_SET_FORMAT: u8 = 1;

/// The longest proof set a receiver decodes, in bytes.
pub const MAX_PROOF_SET_BYTES: usize = 16 * 1024 * 1024;

/// The longest proof set a sender puts in a sealed transcript frame, in
/// bytes. A set that would pass it is cut down to the accounts that fit.
pub const MAX_TRANSCRIPT_PROOF_SET_BYTES: usize = 16 * 1024;

/// The most devices one [`AccountProofs`] lists: a one-byte count.
const MAX_ACCOUNT_DEVICES: usize = 0xff;

/// One account's transparency proof and the devices of it being vouched
/// for: several bundles that share a credential, written once.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct AccountProofs {
    /// `Credential credential`.
    pub credential: Credential,
    /// `DeviceProof devices<1..2^8-1>`.
    #[tls_codec(with = "v8")]
    pub devices: Vec<DeviceProof>,
}

/// The proofs a frame carries: bundles for any number of devices, grouped
/// by account. It is what the sealed transcript frame's `kt` key holds and
/// what a Welcome frame's proofs block seals.
///
/// ```text
/// struct {
///   Credential credential;
///   DeviceProof devices<1..2^8-1>;
/// } AccountProofs;
///
/// struct {
///   uint32 config_version;              // always the first four bytes
///   uint8 format;                       // 1
///   AccountProofs accounts<0..2^16-1>;
/// } ProofSet;
/// ```
///
/// Each (credential, device) pair is one [`ProofBundle`] and is checked as
/// one ([`verify_bundle`]); a receiver matches it to a leaf by the actor in
/// the credential's label and the entry's device key. The set itself claims
/// nothing: a pair that matches no leaf is ignored, and a leaf no pair
/// matches has no proof.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ProofSet {
    /// `uint32 config_version`.
    pub config_version: u32,
    /// `uint8 format`: [`PROOF_SET_FORMAT`].
    pub format: u8,
    /// `AccountProofs accounts<0..2^16-1>`.
    #[tls_codec(with = "v16")]
    pub accounts: Vec<AccountProofs>,
}

impl ProofSet {
    /// The set of `bundles`, in their order, those with one credential
    /// sharing it. Refuses a bundle under another configuration version or
    /// format than this build's.
    pub fn from_bundles(bundles: &[ProofBundle]) -> crate::Result<Self> {
        let mut accounts: Vec<AccountProofs> = Vec::new();
        for bundle in bundles {
            if bundle.config_version != CONFIG_VERSION || bundle.format != BUNDLE_FORMAT {
                return Err(Error::InvalidArgument(
                    "a bundle under another version or format",
                ));
            }
            bundle.device.check()?;
            let open = accounts.iter_mut().find(|a| {
                a.credential == bundle.credential && a.devices.len() < MAX_ACCOUNT_DEVICES
            });
            match open {
                Some(account) => account.devices.push(bundle.device.clone()),
                None => accounts.push(AccountProofs {
                    credential: bundle.credential.clone(),
                    devices: vec![bundle.device.clone()],
                }),
            }
        }
        Ok(ProofSet {
            config_version: CONFIG_VERSION,
            format: PROOF_SET_FORMAT,
            accounts,
        })
    }

    /// Every bundle in the set, in order.
    pub fn bundles(&self) -> Vec<ProofBundle> {
        self.accounts
            .iter()
            .flat_map(|a| {
                a.devices.iter().map(|d| ProofBundle {
                    config_version: self.config_version,
                    format: BUNDLE_FORMAT,
                    credential: a.credential.clone(),
                    device: d.clone(),
                })
            })
            .collect()
    }

    fn check(&self) -> crate::Result<()> {
        for account in &self.accounts {
            if account.devices.is_empty() {
                return Err(Error::MalformedProof("an account with no device"));
            }
            for device in &account.devices {
                device.check()?;
            }
        }
        Ok(())
    }

    /// The set's bytes, refused past [`MAX_PROOF_SET_BYTES`] or with an
    /// account that lists no device.
    pub fn to_bytes(&self) -> crate::Result<Vec<u8>> {
        self.check()?;
        let bytes = encode(self)?;
        if bytes.len() > MAX_PROOF_SET_BYTES {
            return Err(Error::Encode("proof set longer than its bound"));
        }
        Ok(bytes)
    }

    /// The longest prefix of the set's accounts whose encoding fits
    /// `max_bytes`: what a sender writes where a frame has a budget
    /// ([`MAX_TRANSCRIPT_PROOF_SET_BYTES`]). Put the accounts that matter
    /// most first.
    pub fn fitting(&self, max_bytes: usize) -> crate::Result<Self> {
        let mut out = ProofSet {
            config_version: self.config_version,
            format: self.format,
            accounts: Vec::new(),
        };
        // The header: the version, the format and the two-byte count.
        let mut len = 4 + 1 + 2;
        for account in &self.accounts {
            len += account.tls_serialized_len();
            if len > max_bytes {
                break;
            }
            out.accounts.push(account.clone());
        }
        out.check()?;
        Ok(out)
    }

    /// Parses a set: exactly these bytes, within every bound, under a
    /// configuration version and format this build carries.
    pub fn from_bytes(bytes: &[u8]) -> core::result::Result<Self, BundleError> {
        if bytes.len() > MAX_PROOF_SET_BYTES {
            return Err(BundleError::Malformed(Error::Decode(
                "proof set longer than its bound".into(),
            )));
        }
        let version = config_version_of(bytes).map_err(BundleError::Malformed)?;
        if version != CONFIG_VERSION {
            return Err(BundleError::UnsupportedConfig { version });
        }
        match bytes.get(4) {
            Some(&PROOF_SET_FORMAT) => {}
            Some(&format) => return Err(BundleError::UnsupportedFormat { format }),
            None => {
                return Err(BundleError::Malformed(Error::Decode(
                    "shorter than a proof set".into(),
                )))
            }
        }
        let set: ProofSet = decode(bytes).map_err(BundleError::Malformed)?;
        set.check().map_err(BundleError::Malformed)?;
        Ok(set)
    }
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// What a device presents about itself: the fields of the credential on its
/// leaf or key package that the log must agree with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceClaim<'a> {
    /// The actor the device says it belongs to.
    pub actor_id: [u8; 16],
    /// The account identity key it presents.
    pub account_identity_key: [u8; PUBLIC_KEY_LEN],
    /// Its device id.
    pub device_id: &'a [u8],
    /// Its device key.
    pub device_key: [u8; PUBLIC_KEY_LEN],
}

/// What the receiver does about a bundle that did not verify
/// (docs/transparency.md §Failures).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleAction {
    /// Treat the bundle as missing: wait for the sender's next one or fetch
    /// the proof from the log. Not a verdict on the device.
    Missing,
    /// The bundle is anchored past the newest distinguished entry the
    /// receiver holds (or the receiver holds none yet): refresh the tree
    /// heads, then check it again. An anchor at or before the newest held
    /// entry that is not itself held is [`BundleError::AnchorNotHeld`],
    /// missing.
    NeedDistinguished,
    /// A provisional proof's head is signed for an auditor key the receiver
    /// has not accepted: read the key from the attested auditor, then check
    /// the bundle again.
    NeedAuditorKey,
    /// The proof verified and the log does not hold this device under this
    /// account key: `not_in_log`.
    NotInLog,
    /// The caller's own state or arguments were wrong.
    Usage,
}

/// Everything [`verify_bundle`] refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BundleError {
    /// Bytes that are not a bundle, or one outside its bounds.
    #[error("malformed bundle: {0}")]
    Malformed(Error),
    /// A configuration version this build does not carry.
    #[error("configuration version {version} is not carried")]
    UnsupportedConfig {
        /// The version the bundle names.
        version: u32,
    },
    /// A bundle format this build does not read.
    #[error("bundle format {format} is not read")]
    UnsupportedFormat {
        /// The format the bundle names.
        format: u8,
    },
    /// The proof is for another label than the claimed actor's account.
    #[error("the proof is for another account")]
    WrongAccount,
    /// The device entry is not the presented device.
    #[error("the device entry is for another device")]
    WrongDevice,
    /// The inclusion path does not take the entry to the logged root.
    #[error("the device entry is not in the logged set")]
    DeviceNotInSet,
    /// The credential did not verify.
    #[error("the proof does not verify: {0}")]
    Verify(VerifyError),
    /// The logged value is not an account value.
    #[error("the logged value is not an account value")]
    BadValue,
    /// The log says the account was closed.
    #[error("the account is closed in the log")]
    Closed,
    /// The log holds another account identity key for this actor.
    #[error("the log holds another account key")]
    AccountKeyMismatch,
    /// The logged entry's account certificate does not verify under the
    /// logged account key.
    #[error("the logged device was not signed by the account key")]
    BadAccountSignature,
    /// The proof is anchored at a position no newer than the newest
    /// distinguished entry the receiver holds, and is not one it holds
    /// (older than the oldest it keeps, or between two it keeps). No head
    /// the receiver fetches will ever make it verify, and anyone can name
    /// such a position: treated as missing.
    #[error("the proof is anchored at {position}, a past entry the receiver does not hold")]
    AnchorNotHeld {
        /// The anchor the proof names.
        position: u64,
    },
}

impl BundleError {
    /// What the receiver does next.
    pub fn action(&self) -> BundleAction {
        match self {
            BundleError::Verify(e) => match e.kind() {
                FailureKind::NeedDistinguished => BundleAction::NeedDistinguished,
                FailureKind::NeedAuditorKey => BundleAction::NeedAuditorKey,
                FailureKind::Usage => BundleAction::Usage,
                _ => BundleAction::Missing,
            },
            BundleError::Closed
            | BundleError::AccountKeyMismatch
            | BundleError::BadAccountSignature => BundleAction::NotInLog,
            _ => BundleAction::Missing,
        }
    }
}

/// A device the log vouches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDevice {
    /// The account label's version the proof showed as greatest.
    pub version: u32,
    /// The logged account identity key (equal to the claim's).
    pub account_identity_key: [u8; PUBLIC_KEY_LEN],
    /// The logged device set root.
    pub device_set_root: Hash,
    /// For a provisional proof, what to keep until it is completed by a
    /// `CredentialUpdate` or replaced by a standard bundle; `None` for a
    /// standard one. A provisional result rests on the log's signature
    /// alone and is not auditor-backed: a receiver takes it for its own
    /// proof only (docs/transparency.md §The in-band writer).
    pub pending: Option<PendingCredential>,
    /// The time the proof speaks for, in Unix milliseconds, as the log
    /// stamped it ([`credential_as_of`]): a credential shows the greatest
    /// version as of its anchor, not as of now. The receiver clamps it to
    /// its own clock.
    pub as_of_ms: u64,
}

/// The time a verified credential speaks for (docs/transparency.md
/// §The in-band writer, "How old a proof may be"), in the log's Unix milliseconds: for a
/// standard credential the timestamp of its anchor, the distinguished entry
/// at `credential.position` the receiver holds; for a provisional one the
/// timestamp of the rightmost entry of its signed head (the last of
/// `pending`'s frontier). `None` when neither is at hand: an anchor the
/// receiver does not hold, or a provisional credential without its pending
/// record. Call it only on a credential that verified against `state`.
pub fn credential_as_of(
    state: &ClientState,
    credential: &Credential,
    pending: Option<&PendingCredential>,
) -> Option<u64> {
    match pending {
        Some(pending) => pending.frontier.last().map(|entry| entry.timestamp),
        None => state
            .distinguished_at(credential.position)
            .map(|anchor| anchor.entry.timestamp),
    }
}

/// Steps 4 to 8 of the module's list over a verified account value: the
/// value is live, holds the claimed account key, and `device` proves the
/// claimed device into its set with a good account certificate.
///
/// `account_sig_ok(account_key, device_key, signature)` is the MLS core's
/// check of the account certificate. This is also how a device proof that
/// came with a verified search response (the sessionless fallback) is
/// checked.
pub fn verify_device_in_value<F>(
    value: &[u8],
    claim: &DeviceClaim<'_>,
    device: &DeviceProof,
    account_sig_ok: F,
) -> core::result::Result<(Hash, [u8; PUBLIC_KEY_LEN]), BundleError>
where
    F: Fn(&[u8; PUBLIC_KEY_LEN], &[u8; PUBLIC_KEY_LEN], &[u8; SIGNATURE_LEN]) -> bool,
{
    let (account_identity_key, device_set_root) =
        match AccountValue::from_bytes(value).map_err(|_| BundleError::BadValue)? {
            AccountValue::Live {
                account_identity_key,
                device_set_root,
            } => (account_identity_key, device_set_root),
            AccountValue::Closed => return Err(BundleError::Closed),
        };
    if account_identity_key != claim.account_identity_key {
        return Err(BundleError::AccountKeyMismatch);
    }
    if device.entry.device_key != claim.device_key || device.entry.device_id != claim.device_id {
        return Err(BundleError::WrongDevice);
    }
    device.verify(&device_set_root).map_err(|e| match e {
        Error::ProofMismatch(_) => BundleError::DeviceNotInSet,
        other => BundleError::Malformed(other),
    })?;
    if !account_sig_ok(
        &account_identity_key,
        &device.entry.device_key,
        &device.entry.account_sig,
    ) {
        return Err(BundleError::BadAccountSignature);
    }
    Ok((device_set_root, account_identity_key))
}

/// Verifies `bundle` for the device `claim` describes, against the
/// receiver's own `state` (module docs). Changes nothing: a transparency
/// proof never moves the receiver's view.
pub fn verify_bundle<F>(
    verifier: &Verifier,
    state: &ClientState,
    bundle: &ProofBundle,
    claim: &DeviceClaim<'_>,
    account_sig_ok: F,
) -> core::result::Result<VerifiedDevice, BundleError>
where
    F: Fn(&[u8; PUBLIC_KEY_LEN], &[u8; PUBLIC_KEY_LEN], &[u8; SIGNATURE_LEN]) -> bool,
{
    if bundle.config_version != CONFIG_VERSION {
        return Err(BundleError::UnsupportedConfig {
            version: bundle.config_version,
        });
    }
    if bundle.format != BUNDLE_FORMAT {
        return Err(BundleError::UnsupportedFormat {
            format: bundle.format,
        });
    }
    let label = Label::account(claim.actor_id)
        .to_bytes()
        .map_err(BundleError::Malformed)?;
    if bundle.credential.label != label {
        return Err(BundleError::WrongAccount);
    }
    let position = bundle.credential.position;
    let newest = state.distinguished.last().map(|d| d.position);
    if newest.is_some_and(|newest| position <= newest) && state.distinguished_at(position).is_none()
    {
        return Err(BundleError::AnchorNotHeld { position });
    }
    let result = verifier
        .verify_credential(state, &bundle.credential)
        .map_err(BundleError::Verify)?;
    let as_of_ms = credential_as_of(state, &bundle.credential, result.pending.as_ref()).ok_or(
        BundleError::Malformed(Error::MalformedProof("a verified credential with no time")),
    )?;
    let (device_set_root, account_identity_key) =
        verify_device_in_value(&result.value, claim, &bundle.device, account_sig_ok)?;
    Ok(VerifiedDevice {
        version: result.version,
        account_identity_key,
        device_set_root,
        pending: result.pending,
        as_of_ms,
    })
}

/// Checks the full device list an owner received against a verified account
/// value: the entries are in the set's order (ascending device key, none
/// twice), at most [`MAX_DEVICE_SET`], and hash to the value's
/// `device_set_root`. A closed account has no list.
pub fn verify_device_list(
    value: &[u8],
    entries: &[DeviceEntry],
) -> core::result::Result<DeviceSet, BundleError> {
    let root = match AccountValue::from_bytes(value).map_err(|_| BundleError::BadValue)? {
        AccountValue::Live {
            device_set_root, ..
        } => device_set_root,
        AccountValue::Closed => return Err(BundleError::Closed),
    };
    if entries.len() > MAX_DEVICE_SET {
        return Err(BundleError::Malformed(Error::MalformedProof(
            "device list longer than its bound",
        )));
    }
    if entries
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.device_key >= b.device_key))
    {
        return Err(BundleError::Malformed(Error::MalformedProof(
            "device list out of order",
        )));
    }
    let set = DeviceSet::new(entries.to_vec()).map_err(BundleError::Malformed)?;
    if set.root() != root {
        return Err(BundleError::DeviceNotInSet);
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::device_set::empty_root;

    fn entry(i: u8) -> DeviceEntry {
        DeviceEntry {
            device_id: format!("device-{i}").into_bytes(),
            device_key: [i; 32],
            account_sig: [0x40u8.wrapping_add(i); 64],
        }
    }

    fn set(n: u8) -> DeviceSet {
        DeviceSet::new((0..n).map(entry).collect()).unwrap()
    }

    fn value(key: [u8; 32], set: &DeviceSet) -> Vec<u8> {
        AccountValue::Live {
            account_identity_key: key,
            device_set_root: set.root(),
        }
        .to_bytes()
    }

    fn claim(i: u8) -> ([u8; 32], Vec<u8>) {
        ([i; 32], format!("device-{i}").into_bytes())
    }

    #[test]
    fn device_entry_encodes_as_the_spec_says() {
        let e = entry(3);
        let bytes = encode(&e).unwrap();
        assert_eq!(bytes, e.to_bytes().unwrap());
        assert_eq!(decode::<DeviceEntry>(&bytes).unwrap(), e);
        assert_eq!(bytes.len(), e.tls_serialized_len());
        // An empty id, an id of 65 bytes and a non-ASCII id are refused.
        let mut empty = vec![0u8];
        empty.extend([0u8; 96]);
        assert!(decode::<DeviceEntry>(&empty).is_err());
        let mut long = vec![65u8];
        long.extend([b'a'; 65 + 96]);
        assert!(decode::<DeviceEntry>(&long).is_err());
        let mut high = vec![1u8, 0x80];
        high.extend([0u8; 96]);
        assert!(decode::<DeviceEntry>(&high).is_err());
        let bad = DeviceEntry {
            device_id: Vec::new(),
            ..entry(1)
        };
        assert!(encode(&bad).is_err());
    }

    #[test]
    fn device_proof_round_trips_and_verifies_at_every_size() {
        for n in 1..=9u8 {
            let s = set(n);
            for i in 0..n {
                let proof = DeviceProof::for_device(&s, &[i; 32]).unwrap().unwrap();
                let bytes = encode(&proof).unwrap();
                assert_eq!(decode::<DeviceProof>(&bytes).unwrap(), proof);
                proof.verify(&s.root()).unwrap();
                assert!(proof.verify(&empty_root()).is_err());
            }
            assert!(DeviceProof::for_device(&s, &[0xee; 32]).unwrap().is_none());
        }
    }

    #[test]
    fn device_proof_bounds() {
        let s = set(4);
        let good = DeviceProof::for_device(&s, &[1; 32]).unwrap().unwrap();
        let mut p = good.clone();
        p.size = 0;
        assert!(p.check().is_err());
        let mut p = good.clone();
        p.size = MAX_DEVICE_SET as u32 + 1;
        assert!(p.check().is_err());
        let mut p = good.clone();
        p.index = p.size;
        assert!(p.check().is_err());
        let mut p = good.clone();
        p.path = vec![[0; 32]; MAX_DEVICE_PATH + 1];
        assert!(p.check().is_err());
        let mut p = good;
        p.path = vec![[0; 32]; MAX_DEVICE_PATH];
        p.size = MAX_DEVICE_SET as u32;
        assert!(p.check().is_ok());
    }

    #[test]
    fn device_in_value_accepts_and_refuses() {
        let s = set(5);
        let key = [0xaa; 32];
        let v = value(key, &s);
        let (device_key, device_id) = claim(2);
        let c = DeviceClaim {
            actor_id: [7; 16],
            account_identity_key: key,
            device_id: &device_id,
            device_key,
        };
        let proof = DeviceProof::for_device(&s, &device_key).unwrap().unwrap();
        let yes = |_: &[u8; 32], _: &[u8; 32], _: &[u8; 64]| true;
        let (root, logged) = verify_device_in_value(&v, &c, &proof, yes).unwrap();
        assert_eq!((root, logged), (s.root(), key));

        // The account certificate is checked with the logged key and the
        // entry's own fields.
        let seen = |k: &[u8; 32], d: &[u8; 32], sig: &[u8; 64]| {
            *k == key && *d == device_key && *sig == [0x42; 64]
        };
        verify_device_in_value(&v, &c, &proof, seen).unwrap();
        let err = verify_device_in_value(&v, &c, &proof, |_, _, _| false).unwrap_err();
        assert_eq!(err, BundleError::BadAccountSignature);
        assert_eq!(err.action(), BundleAction::NotInLog);

        // Another account key in the log.
        let other = DeviceClaim {
            account_identity_key: [0xab; 32],
            ..c
        };
        let err = verify_device_in_value(&v, &other, &proof, yes).unwrap_err();
        assert_eq!(err, BundleError::AccountKeyMismatch);
        assert_eq!(err.action(), BundleAction::NotInLog);

        // A closed account.
        let err =
            verify_device_in_value(&AccountValue::Closed.to_bytes(), &c, &proof, yes).unwrap_err();
        assert_eq!(err, BundleError::Closed);
        assert_eq!(err.action(), BundleAction::NotInLog);

        // Bytes that are no account value.
        let err = verify_device_in_value(&[9, 9], &c, &proof, yes).unwrap_err();
        assert_eq!(err, BundleError::BadValue);
        assert_eq!(err.action(), BundleAction::Missing);

        // Another device's proof, by key and by id.
        let sibling = DeviceProof::for_device(&s, &[3; 32]).unwrap().unwrap();
        let err = verify_device_in_value(&v, &c, &sibling, yes).unwrap_err();
        assert_eq!(err, BundleError::WrongDevice);
        assert_eq!(err.action(), BundleAction::Missing);
        let renamed = DeviceClaim {
            device_id: b"device-9",
            ..c
        };
        assert_eq!(
            verify_device_in_value(&v, &renamed, &proof, yes).unwrap_err(),
            BundleError::WrongDevice
        );

        // A path that does not reach the root, and an entry with a changed
        // certificate (another leaf).
        let mut bent = proof.clone();
        bent.path[0][0] ^= 1;
        assert_eq!(
            verify_device_in_value(&v, &c, &bent, yes).unwrap_err(),
            BundleError::DeviceNotInSet
        );
        let mut forged = proof.clone();
        forged.entry.account_sig[0] ^= 1;
        assert_eq!(
            verify_device_in_value(&v, &c, &forged, yes).unwrap_err(),
            BundleError::DeviceNotInSet
        );
        let mut moved = proof;
        moved.index = 4;
        let err = verify_device_in_value(&v, &c, &moved, yes).unwrap_err();
        assert_eq!(err.action(), BundleAction::Missing);
    }

    #[test]
    fn device_lists_must_be_the_logged_set_in_order() {
        let s = set(6);
        let v = value([1; 32], &s);
        let got = verify_device_list(&v, s.entries()).unwrap();
        assert_eq!(got, s);

        let mut reversed = s.entries().to_vec();
        reversed.reverse();
        assert!(matches!(
            verify_device_list(&v, &reversed).unwrap_err(),
            BundleError::Malformed(_)
        ));
        let mut twice = s.entries().to_vec();
        twice.insert(1, twice[0].clone());
        assert!(verify_device_list(&v, &twice).is_err());
        // A device left out, and one slipped in.
        assert_eq!(
            verify_device_list(&v, &s.entries()[1..]).unwrap_err(),
            BundleError::DeviceNotInSet
        );
        let mut more = s.entries().to_vec();
        more.push(entry(200));
        assert_eq!(
            verify_device_list(&v, &more).unwrap_err(),
            BundleError::DeviceNotInSet
        );
        // The empty set has a root of its own.
        let none = DeviceSet::new(Vec::new()).unwrap();
        verify_device_list(&value([1; 32], &none), &[]).unwrap();
        assert_eq!(
            verify_device_list(&AccountValue::Closed.to_bytes(), &[]).unwrap_err(),
            BundleError::Closed
        );
        let many: Vec<DeviceEntry> = (0..=MAX_DEVICE_SET as u32)
            .map(|i| {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_be_bytes());
                DeviceEntry {
                    device_id: format!("d{i}").into_bytes(),
                    device_key: key,
                    account_sig: [0; 64],
                }
            })
            .collect();
        assert!(matches!(
            verify_device_list(&v, &many).unwrap_err(),
            BundleError::Malformed(_)
        ));
    }

    fn credential(actor: u8) -> Credential {
        Credential {
            label: Label::account([actor; 16]).to_bytes().unwrap(),
            version: 2,
            opening: [actor; 16],
            value: crate::wire::UpdateValue {
                value: value([actor; 32], &set(3)),
            },
            binary_ladder: Vec::new(),
            position: 9,
            body: CredentialBody::Standard {
                distinguished: crate::wire::PrefixProof::default(),
            },
        }
    }

    fn bundle(actor: u8, device: u8) -> ProofBundle {
        let proof = DeviceProof::for_device(&set(3), &[device; 32])
            .unwrap()
            .unwrap();
        ProofBundle::new(credential(actor), proof)
    }

    #[test]
    fn a_proof_set_writes_each_credential_once() {
        let bundles = vec![bundle(1, 0), bundle(2, 1), bundle(1, 2), bundle(3, 0)];
        let set = ProofSet::from_bundles(&bundles).unwrap();
        assert_eq!(set.accounts.len(), 3);
        assert_eq!(set.accounts[0].devices.len(), 2);
        let bytes = set.to_bytes().unwrap();
        assert_eq!(&bytes[..5], &[0, 0, 0, 1, PROOF_SET_FORMAT]);
        let read = ProofSet::from_bytes(&bytes).unwrap();
        assert_eq!(read, set);
        // Every bundle comes back, grouped by account.
        let back = read.bundles();
        assert_eq!(back.len(), 4);
        for b in &bundles {
            assert!(back.contains(b));
        }
        // Smaller than the bundles apart.
        let apart: usize = bundles.iter().map(|b| b.to_bytes().unwrap().len()).sum();
        assert!(bytes.len() < apart);

        // The empty set.
        let none = ProofSet::from_bundles(&[]).unwrap();
        let bytes = none.to_bytes().unwrap();
        assert_eq!(hex::encode(&bytes), "00000001010000");
        assert!(ProofSet::from_bytes(&bytes).unwrap().bundles().is_empty());
    }

    #[test]
    fn a_proof_set_is_refused_out_of_bounds() {
        let set = ProofSet::from_bundles(&[bundle(1, 0), bundle(2, 1)]).unwrap();
        let bytes = set.to_bytes().unwrap();
        for n in 0..bytes.len() {
            assert!(ProofSet::from_bytes(&bytes[..n]).is_err(), "prefix {n}");
        }
        let mut long = bytes.clone();
        long.push(0);
        assert!(ProofSet::from_bytes(&long).is_err());
        let mut other = bytes.clone();
        other[3] = 2;
        assert_eq!(
            ProofSet::from_bytes(&other).unwrap_err(),
            BundleError::UnsupportedConfig { version: 2 }
        );
        let mut other = bytes;
        other[4] = 2;
        assert_eq!(
            ProofSet::from_bytes(&other).unwrap_err(),
            BundleError::UnsupportedFormat { format: 2 }
        );
        // An account with no device, and a device proof out of bounds.
        let mut empty = set.clone();
        empty.accounts[0].devices.clear();
        assert!(empty.to_bytes().is_err());
        let raw = encode(&empty).unwrap();
        assert!(ProofSet::from_bytes(&raw).is_err());
        let mut wide = set.clone();
        wide.accounts[1].devices[0].size = MAX_DEVICE_SET as u32 + 1;
        assert!(wide.to_bytes().is_err());
        assert!(ProofSet::from_bytes(&encode(&wide).unwrap()).is_err());
        // A bundle under another version cannot be put in a set.
        let mut foreign = bundle(1, 0);
        foreign.config_version = 2;
        assert!(ProofSet::from_bundles(&[foreign]).is_err());
    }

    #[test]
    fn a_proof_set_is_cut_to_a_budget_by_whole_accounts() {
        let set = ProofSet::from_bundles(&[bundle(1, 0), bundle(2, 1), bundle(3, 2), bundle(1, 1)])
            .unwrap();
        let whole = set.to_bytes().unwrap().len();
        assert_eq!(set.fitting(whole).unwrap(), set);
        assert_eq!(set.fitting(MAX_TRANSCRIPT_PROOF_SET_BYTES).unwrap(), set);
        let cut = set.fitting(whole - 1).unwrap();
        assert_eq!(cut.accounts.len(), 2);
        assert_eq!(cut.accounts, set.accounts[..2]);
        assert!(cut.to_bytes().unwrap().len() < whole);
        assert!(set.fitting(0).unwrap().accounts.is_empty());
    }

    #[test]
    fn config_version_is_the_first_four_bytes() {
        assert_eq!(config_version_of(&[0, 0, 0, 1, 9]).unwrap(), 1);
        assert_eq!(config_version_of(&[1, 2, 3, 4]).unwrap(), 0x0102_0304);
        assert!(config_version_of(&[0, 0, 1]).is_err());
    }
}

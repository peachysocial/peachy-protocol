// SPDX-License-Identifier: MIT
//! LEAF CAPABILITIES: how a device says "I read form X", and how a sender
//! decides whether everyone it writes to can (docs/mls-core.md
//! §Extensions and capabilities).
//!
//! A capability is an RFC 9420 private-use code point (`0xF000`–`0xFFFF`)
//! listed in a leaf's `capabilities.extensions`. It names no extension a group
//! or a key package carries unless its table entry says so: it is a promise
//! in the leaf, signed by the leaf's own key and checked by every peer's core,
//! so a server can neither forge one nor strip one. A build parses a code
//! point it does not know (OpenMLS reads it as `ExtensionType::Unknown` and
//! carries it), so adding one changes no bytes a build that lacks it cannot
//! read.
//!
//! ## The table
//!
//! `mls/fixtures/capabilities.json` is the one list, compiled in here with
//! `include_str!` and replayed by every binding. Each entry has a `code`, a
//! `name`, a `layer` (`core`: this crate reads the form and advertises it
//! itself; `app`: an app parses it and declares it at open through
//! [`crate::Client::declare_app_capabilities`]) and a `status`:
//!
//! - `advertised`: current builds list it; a sender checks coverage first.
//! - `required`: a group-context extension type, so every leaf must list it;
//!   a leaf without it is due a renewal at once.
//! - `floor`: every supported build reads the form; a writer no longer checks
//!   coverage ([`crate::Client::group_supports`] answers true).
//! - `reserved`: no leaf lists it: allocated to a branch that has not
//!   landed, or a GroupInfo-only extension a build writes but no leaf
//!   advertises (`peachy_welcome_pad`, `peachy_welcome_pad_split`). Never
//!   reused, whichever.
//! - `retired`: nothing reads, writes or lists it; the number stays taken.
//!
//! An entry may name a `floorFlag`: the one-way remote flag whose adoption
//! ([`crate::Client::adopt_remote_flags`]) makes every writer of the form
//! unconditional, the way a `floor` status does in a later build.
//!
//! An entry may say `peopleOnly`: coverage then asks people's leaves only,
//! never a bot's (a `pdc3` credential), because a bot's device runs none of
//! the readers the form stands for (the community capabilities).
//!
//! ## Deciding
//!
//! - In a group: [`crate::Client::group_supports`], over every leaf of the
//!   current tree (the sender's own other devices included).
//! - Outside one: [`key_packages_support`], over the recipients' published key
//!   packages, the last-resort one included.
//!
//! No evidence is never coverage: an empty set of key packages, or one that
//! does not verify, answers false, and the old form goes out.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use openmls::prelude::{
    Capabilities, Ciphersuite, ExtensionType, LeafNode, MlsMessageBodyIn, MlsMessageIn,
    ProtocolVersion,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tls_codec::Deserialize as _;

use crate::error::{Error, Result};

/// The table, as committed. One file for every binding and the server's tests.
pub const CAPABILITIES_JSON: &str = include_str!("../../fixtures/capabilities.json");

/// The first code point of RFC 9420's private-use range for extension types.
pub const PRIVATE_FIRST: u16 = 0xF000;
/// The last.
pub const PRIVATE_LAST: u16 = 0xFFFF;

/// `peachy_large_trees`: this device reads a tree up to
/// [`crate::policy::MAX_GROUP_LEAVES`] leaves and
/// [`crate::policy::MAX_GROUP_ACCOUNTS`] accounts. A committer grows a tree
/// past the legacy caps only when every leaf it leaves lists it.
pub const PEACHY_LARGE_TREES: u16 = 0xF1B0;

/// `peachy_kt_proofs`: this device reads key transparency proofs in band, a
/// version 3 or 4 Welcome frame's proofs block ([`crate::welcome_frame`])
/// and a proof set in a transcript frame's `kt` key
/// (docs/transparency.md §Proofs in frames). A writer writes either only when
/// every reader lists it ([`key_packages_support`],
/// [`crate::Client::group_supports`]) and `kt.proofs_in_band` is on; its
/// floor flag is `kt.proofs_in_band.floor`.
pub const PEACHY_KT_PROOFS: u16 = 0xF1B6;

/// `peachy_long_directory`: this core carries a community group's long-form
/// state, up to 64 KiB (`crate::group_meta::MAX_COMMUNITY_META_BYTES`), and
/// every app on it reads a `dir` of up to 200. A core capability, so a bot's
/// leaf lists it too: the long form's writer asks every leaf of the
/// community's group (docs/sealed-messages.md §A long directory).
pub const PEACHY_LONG_DIRECTORY: u16 = 0xF1B7;

/// Who reads a capability's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// This crate reads the form, and advertises it on every leaf it makes.
    Core,
    /// An app reads it, and declares it at open.
    App,
}

/// Where a capability is in its life (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Advertised,
    Required,
    Floor,
    Reserved,
    Retired,
}

impl Status {
    /// Whether a current build lists it on its leaves (its layer permitting).
    pub fn listed(self) -> bool {
        matches!(self, Self::Advertised | Self::Required | Self::Floor)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Advertised => "advertised",
            Self::Required => "required",
            Self::Floor => "floor",
            Self::Reserved => "reserved",
            Self::Retired => "retired",
        }
    }
}

/// One entry of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub code: u16,
    pub name: String,
    pub layer: Layer,
    pub feature: String,
    pub status: Status,
    /// The one-way remote flag that makes every writer of the form
    /// unconditional once adopted.
    pub floor_flag: Option<String>,
    /// Coverage asks people's leaves only (`peopleOnly`): a bot's device
    /// runs none of the readers the form stands for, so a seated bot never
    /// makes a group look as if somebody must update first.
    pub people_only: bool,
}

/// The whole table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityTable {
    /// The next code point to allocate.
    pub next_free: u16,
    /// Every allocated code point, ascending.
    pub capabilities: Vec<Capability>,
}

impl CapabilityTable {
    /// The entry for `code`, when allocated.
    pub fn get(&self, code: u16) -> Option<&Capability> {
        self.capabilities.iter().find(|c| c.code == code)
    }

    /// The core capabilities every leaf of this build lists, ascending.
    pub fn core_listed(&self) -> Vec<u16> {
        self.capabilities
            .iter()
            .filter(|c| c.layer == Layer::Core && c.status.listed())
            .map(|c| c.code)
            .collect()
    }

    /// The code points a group must find on every leaf, ascending.
    pub fn required(&self) -> Vec<u16> {
        self.capabilities
            .iter()
            .filter(|c| c.status == Status::Required)
            .map(|c| c.code)
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TableJson {
    next_free: String,
    capabilities: Vec<EntryJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryJson {
    code: String,
    name: String,
    layer: String,
    feature: String,
    status: String,
    #[serde(default)]
    floor_flag: Option<String>,
    #[serde(default)]
    people_only: bool,
}

/// A code point as the table spells it: `0x` and four hex digits, either case.
pub fn parse_code(text: &str) -> Option<u16> {
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if hex.len() != 4 {
        return None;
    }
    u16::from_str_radix(hex, 16).ok()
}

/// A code point as the table spells it: `0xF1AA`.
pub fn format_code(code: u16) -> String {
    format!("0x{code:04X}")
}

/// Whether `code` is in the private-use range.
pub fn is_private(code: u16) -> bool {
    (PRIVATE_FIRST..=PRIVATE_LAST).contains(&code)
}

/// RFC 9420 §13.5's GREASE values, `0x?A?A` with both nibbles equal.
pub fn is_grease(code: u16) -> bool {
    let high = code >> 12;
    code & 0x0F0F == 0x0A0A && (code >> 4) & 0xF == high
}

/// Parse a table. Refuses anything the server's registry test would: a code
/// outside the private range, a GREASE value, a duplicate code or name, an
/// unknown layer or status, or a next free code at or below one allocated.
pub fn parse_table(json: &str) -> Result<CapabilityTable> {
    let raw: TableJson = serde_json::from_str(json)
        .map_err(|err| Error::invalid(format!("the capability table is not JSON: {err}")))?;
    let next_free = parse_code(&raw.next_free)
        .ok_or_else(|| Error::invalid(format!("nextFree {:?} is not 0xNNNN", raw.next_free)))?;
    let mut capabilities = Vec::with_capacity(raw.capabilities.len());
    let mut names = BTreeSet::new();
    for entry in raw.capabilities {
        let code = parse_code(&entry.code)
            .ok_or_else(|| Error::invalid(format!("{:?} is not 0xNNNN", entry.code)))?;
        if !is_private(code) || is_grease(code) {
            return Err(Error::invalid(format!(
                "{} is outside the private range or a GREASE value",
                entry.code
            )));
        }
        let layer = match entry.layer.as_str() {
            "core" => Layer::Core,
            "app" => Layer::App,
            other => {
                return Err(Error::invalid(format!(
                    "{}: unknown layer {other:?}",
                    entry.code
                )))
            }
        };
        let status = match entry.status.as_str() {
            "advertised" => Status::Advertised,
            "required" => Status::Required,
            "floor" => Status::Floor,
            "reserved" => Status::Reserved,
            "retired" => Status::Retired,
            other => {
                return Err(Error::invalid(format!(
                    "{}: unknown status {other:?}",
                    entry.code
                )))
            }
        };
        if capabilities.iter().any(|c: &Capability| c.code == code)
            || !names.insert(entry.name.clone())
        {
            return Err(Error::invalid(format!("{} is allocated twice", entry.code)));
        }
        if code >= next_free {
            return Err(Error::invalid(format!(
                "{} is at or past nextFree",
                entry.code
            )));
        }
        capabilities.push(Capability {
            code,
            name: entry.name,
            layer,
            feature: entry.feature,
            status,
            floor_flag: entry.floor_flag,
            people_only: entry.people_only,
        });
    }
    capabilities.sort_by_key(|c| c.code);
    Ok(CapabilityTable {
        next_free,
        capabilities,
    })
}

/// This build's table, parsed once from [`CAPABILITIES_JSON`].
pub fn table() -> Result<&'static CapabilityTable> {
    static TABLE: OnceLock<std::result::Result<CapabilityTable, String>> = OnceLock::new();
    TABLE
        .get_or_init(|| parse_table(CAPABILITIES_JSON).map_err(|err| err.to_string()))
        .as_ref()
        .map_err(|err| Error::invalid(err.clone()))
}

/// The app capabilities `codes` names, checked: each in the private range, in
/// this build's table, of the `app` layer, and listed by current builds.
/// Sorted, without duplicates.
pub fn checked_app_capabilities(codes: &[u16]) -> Result<Vec<u16>> {
    let table = table()?;
    let mut out = BTreeSet::new();
    for &code in codes {
        if !is_private(code) {
            return Err(Error::invalid(format!(
                "{} is outside the private range",
                format_code(code)
            )));
        }
        let Some(entry) = table.get(code) else {
            return Err(Error::invalid(format!(
                "{} is not in this build's capability table",
                format_code(code)
            )));
        };
        if entry.layer != Layer::App {
            return Err(Error::invalid(format!(
                "{} is a core capability; the core lists it itself",
                format_code(code)
            )));
        }
        if !entry.status.listed() {
            return Err(Error::invalid(format!(
                "{} is {}; no build lists it",
                format_code(code),
                entry.status.name()
            )));
        }
        out.insert(code);
    }
    Ok(out.into_iter().collect())
}

/// The leaf capabilities for `codes` (ascending private code points): the
/// defaults, `suite` only, and `codes`, plus `last_resort` for a last-resort
/// key package's leaf (RFC 9420 §10.1: a package's own extensions must be
/// listed in its leaf).
pub(crate) fn leaf_capabilities(
    suite: Ciphersuite,
    codes: &[u16],
    last_resort: bool,
) -> Capabilities {
    let mut extensions: Vec<ExtensionType> = codes
        .iter()
        .map(|&code| ExtensionType::Unknown(code))
        .collect();
    if last_resort {
        extensions.push(ExtensionType::LastResort);
    }
    Capabilities::new(None, Some(&[suite]), Some(&extensions), None, None)
}

/// The private-range code points a leaf lists, ascending.
pub fn listed_codes(leaf: &LeafNode) -> Vec<u16> {
    codes_of(leaf.capabilities().extensions())
}

pub(crate) fn codes_of(extensions: &[ExtensionType]) -> Vec<u16> {
    let mut out: Vec<u16> = extensions
        .iter()
        .filter_map(|ext| match ext {
            ExtensionType::Unknown(code) if is_private(*code) => Some(*code),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// A digest of an advertised set, for "has it changed since".
pub(crate) fn set_digest(codes: &[u16]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"peachy capability set\0");
    for code in codes {
        hash.update(code.to_be_bytes());
    }
    hash.finalize().into()
}

/// Whether every one of `packages` (each a serialized `MLSMessage` carrying a
/// KeyPackage, as `FetchKeyPackages` hands them out) lists `cap`: the decision
/// outside any group, for a device link's new device, the account store's
/// records, or own devices before a shared group exists.
///
/// Each package is verified first (its leaf's signature, its own signature,
/// its lifetime on this device's clock): a package that does not verify is no
/// evidence, and answers false, as does an empty set. Bytes that are not a
/// KeyPackage at all are refused, since that is a caller's mistake rather than
/// a recipient's build.
pub fn key_packages_support(packages: &[Vec<u8>], cap: u16) -> Result<bool> {
    if packages.is_empty() {
        return Ok(false);
    }
    if let Some(answer) = settled_by_table(cap)? {
        // A floor needs no evidence; a reserved or retired code point is
        // listed by no build.
        if answer {
            for package in packages {
                incoming_key_package(package)?;
            }
        }
        return Ok(answer);
    }
    let crypto = openmls_rust_crypto::RustCrypto::default();
    let mut all = true;
    for package in packages {
        let incoming = incoming_key_package(package)?;
        let lists = match incoming.validate(&crypto, ProtocolVersion::Mls10) {
            Ok(verified) => verified
                .leaf_node()
                .capabilities()
                .extensions()
                .contains(&ExtensionType::Unknown(cap)),
            Err(_) => false,
        };
        all &= lists;
    }
    Ok(all)
}

fn incoming_key_package(bytes: &[u8]) -> Result<openmls::prelude::KeyPackageIn> {
    let message = MlsMessageIn::tls_deserialize_exact(bytes)?;
    match message.extract() {
        MlsMessageBodyIn::KeyPackage(incoming) => Ok(incoming),
        _ => Err(Error::invalid("that message is not a KeyPackage")),
    }
}

/// What the table alone says about a sender's question for `cap`: `Some(true)`
/// for a floor, `Some(false)` for a reserved or retired code point, `None`
/// when the leaves decide. A code point this build's table lacks is refused.
pub(crate) fn settled_by_table(cap: u16) -> Result<Option<bool>> {
    let Some(entry) = table()?.get(cap) else {
        return Err(Error::invalid(format!(
            "{} is not in this build's capability table",
            format_code(cap)
        )));
    };
    Ok(match entry.status {
        Status::Floor => Some(true),
        Status::Reserved | Status::Retired => Some(false),
        Status::Advertised | Status::Required => None,
    })
}

/// Whether a seated leaf presented a bot's credential (`pdc3`). The prefix
/// alone: every leaf in a tree had its credential verified when it was
/// seated, and this only narrows which leaves a coverage question asks.
fn is_bot_credential(credential: &openmls::prelude::Credential) -> bool {
    openmls::prelude::BasicCredential::try_from(credential.clone()).is_ok_and(|basic| {
        basic
            .identity()
            .starts_with(crate::credential::BOT_TOKEN_PREFIX.as_bytes())
    })
}

/// How this device's own leaf in a group differs from what this build
/// advertises ([`crate::Client::own_leaf_capability_drift`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilityDrift {
    /// Code points this build advertises that the leaf lacks: a sender's
    /// coverage stays false for the group until the leaf is renewed.
    pub missing: Vec<u16>,
    /// Private code points the leaf lists that this build does not advertise:
    /// a downgrade, where peers would send forms this build cannot read.
    pub unknown: Vec<u16>,
    /// The subset of `missing` a group needs on every leaf (a `required`
    /// table entry, or the group's own required capabilities).
    pub required_missing: Vec<u16>,
    /// When the renewal that carries today's capabilities is due, in Unix
    /// seconds: `Some(0)` for a downgrade or a required code point (at once),
    /// the recorded first sight of this build's set plus a per-group jitter
    /// under [`CAPABILITY_RENEWAL_SPREAD_SECONDS`] for one only missing, and
    /// `None` when nothing differs or the set has not been recorded yet.
    pub renewal_due_at: Option<i64>,
    /// Whether the renewal is due now.
    pub renewal_due: bool,
}

impl CapabilityDrift {
    /// Whether the leaf differs from this build at all.
    pub fn drifted(&self) -> bool {
        !self.missing.is_empty() || !self.unknown.is_empty()
    }
}

/// The window a renewal for a capability that is only missing is spread
/// over, from the first time this client's store saw its advertised set: one
/// commit per group per device, at a moment its own key and the group pick.
pub const CAPABILITY_RENEWAL_SPREAD_SECONDS: i64 = 24 * 60 * 60;

/// The jitter for one device in one group, in `[0, spread)`.
pub(crate) fn renewal_jitter(own_key: &[u8], group_id: &[u8], set: &[u8; 32]) -> i64 {
    let mut hash = Sha256::new();
    hash.update(b"peachy capability renewal\0");
    hash.update((own_key.len() as u64).to_be_bytes());
    hash.update(own_key);
    hash.update((group_id.len() as u64).to_be_bytes());
    hash.update(group_id);
    hash.update(set);
    let digest = hash.finalize();
    let mut word = [0u8; 8];
    word.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(word) % CAPABILITY_RENEWAL_SPREAD_SECONDS as u64) as i64
}

/// The drift between `listed` (the leaf's private code points) and
/// `advertised` (this build's), given what the group requires, the recorded
/// anchor of this build's set and the jitter. Pure, for the fixture.
pub fn judge_drift(
    listed: &[u16],
    advertised: &[u16],
    group_required: &[u16],
    anchor: Option<i64>,
    jitter: i64,
    now: i64,
) -> Result<CapabilityDrift> {
    let table = table()?;
    let listed: BTreeSet<u16> = listed.iter().copied().collect();
    let advertised: BTreeSet<u16> = advertised.iter().copied().collect();
    let required: BTreeSet<u16> = table
        .required()
        .into_iter()
        .chain(group_required.iter().copied())
        .collect();
    let missing: Vec<u16> = advertised.difference(&listed).copied().collect();
    let unknown: Vec<u16> = listed.difference(&advertised).copied().collect();
    let required_missing: Vec<u16> = missing
        .iter()
        .copied()
        .filter(|c| required.contains(c))
        .collect();
    let renewal_due_at = if !unknown.is_empty() || !required_missing.is_empty() {
        Some(0)
    } else if !missing.is_empty() {
        anchor.map(|at| at.saturating_add(jitter))
    } else {
        None
    };
    let renewal_due = renewal_due_at.is_some_and(|at| now >= at);
    Ok(CapabilityDrift {
        missing,
        unknown,
        required_missing,
        renewal_due_at,
        renewal_due,
    })
}

impl crate::Client {
    /// Declare the app capabilities this build's app reads, at open and
    /// before anything else (module docs): every key package and leaf this
    /// client makes from then on lists them beside the core's. An app
    /// declares a code point only if THIS build reads the form in every path
    /// that receives it (a notification extension and a push worker
    /// included). Refused, with nothing changed, for a code point outside the
    /// private range, missing from this build's table, of the core layer, or
    /// not listed by current builds. Replaces what was declared before. In
    /// memory, apart from recording the new set's first sighting.
    pub fn declare_app_capabilities(&mut self, codes: &[u16]) -> Result<()> {
        let codes = checked_app_capabilities(codes)?;
        if codes != self.app_capabilities {
            self.app_capabilities = codes;
            self.capability_set_recorded = false;
        }
        Ok(())
    }

    /// Every private code point this client's leaves and key packages list,
    /// ascending: the table's core entries current builds list, and the app
    /// capabilities declared.
    pub fn advertised_capabilities(&self) -> Result<Vec<u16>> {
        let mut set: BTreeSet<u16> = table()?.core_listed().into_iter().collect();
        set.extend(self.app_capabilities.iter().copied());
        #[cfg(any(
            feature = "test-forgery",
            feature = "fixture",
            feature = "capability-stand-in"
        ))]
        {
            let (without, with) = &self.capability_stand_in;
            set.extend(with.iter().copied());
            set.retain(|code| !without.contains(code));
        }
        Ok(set.into_iter().collect())
    }

    /// Whether a sender may write the form `cap` stands for into `group_id`:
    /// every leaf of the current tree lists it (this device's own and its
    /// other devices included), or its floor holds (a `floor` table status,
    /// or its floor flag adopted through [`crate::Client::adopt_remote_flags`]).
    /// A reserved or retired code point answers false; one this build's table
    /// lacks is refused. Asked at seal time, so a commit that seats a capable
    /// or incapable leaf changes the next answer. For a `peopleOnly` entry a
    /// bot's leaf (a `pdc3` credential) is not asked: bots run none of those
    /// readers, so they neither need the form nor stand for a person's device.
    pub fn group_supports(&self, group_id: &[u8], cap: u16) -> Result<bool> {
        let group = self.groups.get(group_id).ok_or(Error::NoSuchGroup)?;
        if let Some(answer) = settled_by_table(cap)? {
            return Ok(answer);
        }
        if self.remote_flags.floor_held(cap) {
            return Ok(true);
        }
        let people_only = table()?.get(cap).is_some_and(|entry| entry.people_only);
        let wanted = ExtensionType::Unknown(cap);
        let public = group.public_group();
        Ok(group.members().all(|member| {
            (people_only && is_bot_credential(&member.credential))
                || public
                    .leaf(member.index)
                    .is_some_and(|leaf| leaf.capabilities().extensions().contains(&wanted))
        }))
    }

    /// How this device's own leaf in `group_id` differs from what this build
    /// advertises, and when the renewal that carries today's capabilities is
    /// due ([`CapabilityDrift`], [`crate::Client::leaf_capabilities_stale`]).
    /// No drift for a group this device is not active in.
    pub fn own_leaf_capability_drift(&self, group_id: &[u8]) -> Result<CapabilityDrift> {
        let group = self.groups.get(group_id).ok_or(Error::NoSuchGroup)?;
        if !group.is_active() {
            return Ok(CapabilityDrift::default());
        }
        let Some(leaf) = group.public_group().leaf(group.own_leaf_index()) else {
            return Err(Error::NotAMember);
        };
        let listed = listed_codes(leaf);
        let advertised = self.advertised_capabilities()?;
        let group_required = group
            .public_group()
            .required_capabilities()
            .map(|required| codes_of(required.extension_types()))
            .unwrap_or_default();
        let digest = set_digest(&advertised);
        let anchor = match self.provider.peachy_storage().capability_set()? {
            Some((recorded, at)) if recorded == digest => Some(at),
            _ => None,
        };
        let jitter = renewal_jitter(
            self.credential_with_key.signature_key.as_slice(),
            group_id,
            &digest,
        );
        judge_drift(
            &listed,
            &advertised,
            &group_required,
            anchor,
            jitter,
            self.identity_provider.now_unix(),
        )
    }

    /// Record this client's advertised set as first seen now, unless the
    /// store already holds it; part of the calling door's transaction. Marks
    /// the set recorded once a door finds it already committed.
    pub(crate) fn record_capability_set(&mut self) -> Result<()> {
        let digest = set_digest(&self.advertised_capabilities()?);
        let storage = self.provider.peachy_storage();
        match storage.capability_set()? {
            Some((recorded, _)) if recorded == digest => self.capability_set_recorded = true,
            _ => storage.set_capability_set(&digest, self.identity_provider.now_unix())?,
        }
        Ok(())
    }

    /// Act as a build that does not advertise `cap`: every leaf and key
    /// package this client makes from now on leaves it off. For tests and
    /// the golden fixture only: how a group proves a member whose build
    /// lacks a capability gets the old form, and how its renewal changes that.
    #[cfg(any(
        feature = "test-forgery",
        feature = "fixture",
        feature = "capability-stand-in"
    ))]
    #[doc(hidden)]
    pub fn act_as_build_without(&mut self, cap: u16) {
        self.capability_stand_in.0.insert(cap);
        self.capability_stand_in.1.remove(&cap);
        self.capability_set_recorded = false;
    }

    /// Act as a build that advertises `cap` beyond this one's set, table or
    /// not: a newer build, as an older one sees it. Tests and fixture only.
    #[cfg(any(
        feature = "test-forgery",
        feature = "fixture",
        feature = "capability-stand-in"
    ))]
    #[doc(hidden)]
    pub fn act_as_build_with(&mut self, cap: u16) {
        self.capability_stand_in.1.insert(cap);
        self.capability_stand_in.0.remove(&cap);
        self.capability_set_recorded = false;
    }

    /// Back to this build's own set. Tests and fixture only.
    #[cfg(any(
        feature = "test-forgery",
        feature = "fixture",
        feature = "capability-stand-in"
    ))]
    #[doc(hidden)]
    pub fn act_as_this_build(&mut self) {
        self.capability_stand_in = Default::default();
        self.capability_set_recorded = false;
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_committed_table_parses_and_lists_what_the_core_always_listed() {
        let table = table().expect("the committed table parses");
        // The code points every leaf carried before the table existed, in the
        // same order, so a leaf's bytes did not move: `peachy_group_meta`,
        // `peachy_reads_epoch_envelopes` and `peachy_bot_aware`.
        assert_eq!(
            table.core_listed(),
            vec![
                0xF1A9,
                0xF1AA,
                0xF1AB,
                0xF1B0,
                0xF1B2,
                PEACHY_KT_PROOFS,
                PEACHY_LONG_DIRECTORY
            ]
        );
        assert_eq!(
            table.get(0xF1AB).map(|c| c.code),
            Some(crate::group_meta::PEACHY_BOT_AWARE)
        );
        assert_eq!(table.required(), vec![0xF1A9]);
        assert!(table.next_free > table.capabilities.last().map_or(0, |c| c.code));
        assert_eq!(
            table.get(0xF1A9).map(|c| c.code),
            Some(crate::group_meta::PEACHY_GROUP_META_EXTENSION_TYPE)
        );
    }

    #[test]
    fn grease_and_the_private_range() {
        assert!(is_grease(0x0A0A) && is_grease(0xEAEA) && is_grease(0x5A5A));
        assert!(!is_grease(0xF1AA) && !is_grease(0xFAFA - 0x10));
        assert!(is_private(0xF000) && is_private(0xFFFF) && !is_private(0xEFFF));
        assert_eq!(parse_code("0xf1aa"), Some(0xF1AA));
        assert_eq!(parse_code("F1AA"), None);
        assert_eq!(format_code(0xF1AC), "0xF1AC");
    }

    #[test]
    fn a_bad_table_is_refused() {
        let one = |code: &str, status: &str| {
            format!(
                r#"{{"nextFree":"0xF1B0","capabilities":[{{"code":"{code}","name":"x","layer":"core","feature":"f","status":"{status}"}}]}}"#
            )
        };
        assert!(parse_table(&one("0xF1AC", "advertised")).is_ok());
        assert!(parse_table(&one("0xE1AC", "advertised")).is_err());
        assert!(parse_table(&one("0xF1B0", "advertised")).is_err());
        assert!(parse_table(&one("0xF1AC", "shipping")).is_err());
    }

    #[test]
    fn app_capabilities_must_be_app_entries_this_build_lists() {
        assert_eq!(
            checked_app_capabilities(&[]).expect("none is fine"),
            Vec::<u16>::new()
        );
        assert!(checked_app_capabilities(&[0x1234]).is_err());
        assert!(checked_app_capabilities(&[0xFFF0]).is_err());
        // A core one: the core lists it itself.
        assert!(checked_app_capabilities(&[0xF1AA]).is_err());
        // Reserved for another branch.
        assert!(checked_app_capabilities(&[0xF1AB]).is_err());
    }

    #[test]
    fn drift_is_due_at_once_for_a_downgrade_or_a_required_code_and_spread_otherwise() {
        let adv = [0xF1A9, 0xF1AA];
        let none = judge_drift(&adv, &adv, &[], None, 10, 100).expect("drift");
        assert!(!none.drifted() && !none.renewal_due && none.renewal_due_at.is_none());

        let missing = judge_drift(&[0xF1A9], &adv, &[], Some(1_000), 500, 1_200).expect("drift");
        assert_eq!(missing.missing, vec![0xF1AA]);
        assert_eq!(missing.renewal_due_at, Some(1_500));
        assert!(!missing.renewal_due);
        let later = judge_drift(&[0xF1A9], &adv, &[], Some(1_000), 500, 1_500).expect("drift");
        assert!(later.renewal_due);
        let unanchored = judge_drift(&[0xF1A9], &adv, &[], None, 500, 9_999).expect("drift");
        assert!(!unanchored.renewal_due && unanchored.renewal_due_at.is_none());

        let required = judge_drift(&[0xF1AA], &adv, &[], None, 500, 1).expect("drift");
        assert_eq!(required.required_missing, vec![0xF1A9]);
        assert!(required.renewal_due);

        let by_group = judge_drift(&[0xF1A9], &adv, &[0xF1AA], None, 500, 1).expect("drift");
        assert_eq!(by_group.required_missing, vec![0xF1AA]);
        assert!(by_group.renewal_due);

        let downgrade =
            judge_drift(&[0xF1A9, 0xF1AA, 0xF1AC], &adv, &[], None, 500, 1).expect("drift");
        assert_eq!(downgrade.unknown, vec![0xF1AC]);
        assert!(downgrade.renewal_due);
    }

    #[test]
    fn the_jitter_stays_in_its_window_and_differs_by_group() {
        let set = set_digest(&[0xF1A9, 0xF1AA]);
        let a = renewal_jitter(b"key", b"group-a", &set);
        let b = renewal_jitter(b"key", b"group-b", &set);
        assert!((0..CAPABILITY_RENEWAL_SPREAD_SECONDS).contains(&a));
        assert!((0..CAPABILITY_RENEWAL_SPREAD_SECONDS).contains(&b));
        assert_ne!(a, b);
    }
}

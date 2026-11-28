// SPDX-License-Identifier: MIT
//! Key transparency's records in the store's `kt` namespace
//! (`crate::storage::PeachyStorage::kt_get`), each key under the pinned set
//! it was verified against.

use std::collections::{BTreeMap, BTreeSet};

use peachy_keytrans::verify::{ClientState, Deployment, OwnerState};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{b64, hex};
use crate::error::{Error, Result};
use crate::storage::PeachyStorage;

/// The `auditor_slots` record: which slots were fresh at the last accepted
/// head, and which are noted behind, since when.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuditorSlots {
    #[serde(default)]
    pub(crate) fresh: BTreeSet<String>,
    #[serde(default)]
    pub(crate) behind: BTreeMap<String, u64>,
}

/// At most this many fault records are kept for a support export.
const MAX_EVIDENCE: usize = 8;
/// At most this many contacts' verified bundles are kept to hand on
/// (docs/transparency.md §The in-band writer); past it the least recently verified
/// goes first.
pub(crate) const MAX_KEPT_BUNDLES: usize = 4096;
/// At most this many bundles wait for a head or an auditor key; past it the
/// one waiting longest goes first.
pub(crate) const MAX_WAITING_BUNDLES: usize = 256;
/// How long a bundle may wait for a head or an auditor key: a day.
pub(crate) const WAITING_MAX_AGE_MS: u64 = peachy_keytrans::profile::params::DAY_MS;
/// At most this many leaves one group owes a bundle for; past it the oldest
/// owed goes first.
pub(crate) const MAX_OWED_LEAVES: usize = 256;
/// How long a leaf stays owed: 7 days, the age bound of a bundle.
pub(crate) const OWED_MAX_AGE_MS: u64 = peachy_keytrans::profile::params::PROOF_MAX_AGE_MS;
/// At most this many leaves a sent bundle is kept as not yet reached; past
/// it the bundle stays owed to every leaf.
pub(crate) const MAX_PENDING_LEAVES: usize = 64;
/// At most this many taken sends carry one bundle into a group: a leaf no
/// send reaches (a device the server no longer delivers to, still in the
/// tree) is not waited on past them.
pub(crate) const MAX_BUNDLE_SENDS: u32 = 4;
/// At most this many findings are remembered as already reported.
const MAX_REPORTED: usize = 512;
/// At most this many replaced account keys are kept per contact
/// ([`PeerRecord::earlier`]).
pub(crate) const MAX_EARLIER: usize = 8;

/// The records of one pinned set.
pub(crate) struct KtStore<'a> {
    kv: &'a PeachyStorage,
    server: String,
    // The set the records are verified under: a view kept at the client
    // state's earlier format opens by its slots (`ClientState::open`).
    deployment: Deployment,
}

/// Where the self-check stands, and what it already said.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct SelfRecord {
    /// This device has verified its own account label at least once.
    pub(crate) ready: bool,
    /// The keys of findings already reported (`Finding::key`).
    pub(crate) reported: Vec<String>,
    /// Consecutive checks that found this device absent from its own set.
    pub(crate) self_missing: u32,
    /// The phone label under the index this device holds answered
    /// `not_found` at init once its account label was verified: which label,
    /// and since when (docs/transparency.md §Your own account, "A label that is not
    /// there").
    pub(crate) phone_absent: Option<PhoneAbsent>,
    /// The siblings of the latest set this device recognizes as its own
    /// account's: the ones it joined (every certified device of the first
    /// verified set that held this device's own entry, less the ones its own
    /// records spoke against), and each one judged recognized since
    /// (docs/transparency.md §Your own account, "The devices a device joins").
    /// `None` until that first set is judged. A device that leaves the set
    /// leaves this record, and so does one this account removed, at the
    /// latest set.
    pub(crate) joined: Option<Vec<PeerDevice>>,
    /// The version of that first set: a version before it is from before
    /// this device's own entry, and its gate is honestly shut to this
    /// device. `None` in a record that holds `joined` without its version:
    /// read as 0.
    pub(crate) joined_version: Option<u32>,
    /// Handles this account holds whose label answered `not_found` at init
    /// once the account label was verified, and since when: the phone
    /// label's two-checks rule, per handle.
    pub(crate) handle_absent: Vec<PhoneAbsent>,
    /// Devices this account removed, found still in the latest set, and
    /// since when: named `unrecognized_device` at a check a day later
    /// (docs/transparency.md §Your own account, "What comes after").
    pub(crate) removed_listed: Vec<RemovedListed>,
    /// Devices this account removed, as the log showed them: the first
    /// version that listed each, and the first after it that did not. One
    /// listed again past its departure is not the device this account had
    /// (docs/transparency.md §Your own account, "A removed device").
    pub(crate) removed_seen: Vec<RemovedSeen>,
    /// When a self-check pass last verified every label.
    pub(crate) checked_at_ms: Option<u64>,
    /// When this device first held evidence its account is in the log (its
    /// own account label verified, or its own proof): from then on a check
    /// that cannot finish is a finding.
    pub(crate) evidence_at_ms: Option<u64>,
}

/// A removed device still in the latest set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemovedListed {
    pub(crate) id: String,
    /// Hex.
    pub(crate) key: String,
    pub(crate) since_ms: u64,
}

/// A removed device's place in the log, as this device verified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemovedSeen {
    pub(crate) id: String,
    /// Hex.
    pub(crate) key: String,
    /// The first version that listed it.
    pub(crate) listed: u32,
    /// The first version after `listed` that did not.
    pub(crate) gone: Option<u32>,
}

/// A label first seen absent (the phone label, a held handle), waiting for a
/// second check a day later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PhoneAbsent {
    /// Hex of the label's bytes: a new index restarts the wait.
    pub(crate) label: String,
    pub(crate) since_ms: u64,
}

/// The log is at fault, since when, and how many times in a row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FaultRecord {
    pub(crate) since_ms: u64,
    pub(crate) count: u32,
}

/// One device of a contact's logged set this client verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PeerDevice {
    pub(crate) id: String,
    /// Hex.
    pub(crate) key: String,
}

/// An account identity key this device verified as a contact's account
/// label's value at an earlier version than the one it holds now: the proof
/// a later door needs that the key was replaced
/// (docs/transparency.md §Require, "A proven mismatch").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EarlierKey {
    /// Hex.
    pub(crate) key: String,
    pub(crate) version: u32,
}

/// The latest verified value of a contact's account label.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct PeerRecord {
    pub(crate) version: u32,
    /// The logged value is `Closed`.
    pub(crate) closed: bool,
    /// The logged account identity key, hex.
    pub(crate) account_key: String,
    /// The logged device set root, hex, once a proof of this version
    /// carried one; empty before (a closed value has none, nor does a record
    /// kept without the field).
    pub(crate) device_set_root: String,
    /// Devices proven into the logged set at `version`.
    pub(crate) devices: Vec<PeerDevice>,
    /// Device keys (hex) the log answered are not in that set.
    pub(crate) absent: Vec<String>,
    /// Device keys (hex) whose logged entry in that set carries an account
    /// certificate that does not verify (check 8 of
    /// docs/transparency.md §The proof bundle). Like `absent`, not published;
    /// neither is a mismatch.
    pub(crate) bad_cert: Vec<String>,
    /// Account keys this device verified at an earlier version than
    /// `version`, each under the version it was verified at, newest first,
    /// at most [`MAX_EARLIER`]. None of them is `account_key`.
    pub(crate) earlier: Vec<EarlierKey>,
    /// When this device verified the value, on its own clock.
    pub(crate) checked_at_ms: u64,
    /// The record was taken from a provisional proof (draft §14, against a
    /// head the log alone signed). Such a record is read as none
    /// ([`KtStore::peer`]), and this core never sets it.
    pub(crate) provisional: bool,
    /// The time the value is known as of (docs/transparency.md §The in-band writer):
    /// the latest the log stamped on a proof of this version (a bundle's
    /// anchor, a search's head), never
    /// later than this device's clock when it was taken. A record that lacks
    /// it reads as `checked_at_ms` ([`Self::as_of`]): one checked within the
    /// age bound does not lapse when it is first read, and one checked longer
    /// ago reads `unverified` at once, as the bound says it should.
    pub(crate) as_of_ms: Option<u64>,
    /// The value came from a search ([`crate::Client::kt_apply_search`]),
    /// which answers from the log's current head, and not only from bundles,
    /// which a member or the server can replay long after the account moved
    /// on.
    pub(crate) from_search: bool,
    /// The time of the head the newest search this device made for this
    /// version verified under (clamped to this device's clock); `None` when
    /// no search verified it. A bundle never sets or moves it, so it alone
    /// says how recently this device asked the log itself
    /// ([`crate::Client::kt_log_proves_signer`]).
    pub(crate) searched_as_of_ms: Option<u64>,
}

/// What folding a verified value into a record did ([`PeerRecord::fold`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Took {
    /// A newer version, or a first one: the record is the new value.
    Replaced,
    /// The same version and the same value: the times move forward.
    Same,
    /// An older version than the record holds: nothing changes.
    Stale,
    /// The same version with another value (closed or live, another account
    /// key, another device set root). Both verified against this device's
    /// own view, so the log answered two values for one version; nothing
    /// changes, and the answer is no proof of anything.
    Conflict,
}

impl Took {
    /// Whether the record holds the value now.
    pub(crate) fn kept(self) -> bool {
        matches!(self, Took::Replaced | Took::Same)
    }
}

/// How one verified value was learned, for [`PeerRecord::take`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Taken {
    /// This device's clock when it verified.
    pub(crate) now: u64,
    /// The time the log stamped on the proof; clamped to `now` when taken.
    pub(crate) as_of_ms: u64,
    /// From a search, not a bundle.
    pub(crate) from_search: bool,
}

impl PeerRecord {
    /// Folds a verified value into the record: a newer version replaces it
    /// (with the new source), the same version adds to it (the later of the
    /// two times, and a search's source if either was one), an older one is
    /// ignored. Returns whether the value was taken.
    ///
    /// A newer version that holds another key, or closes the account, keeps
    /// the key it replaces in `earlier`, under the version it was verified
    /// at; one that holds a key `earlier` lists makes that key current
    /// again, and drops it from `earlier`.
    ///
    /// The same version with another value is not taken ([`Took::Conflict`]).
    pub(crate) fn take(
        &mut self,
        version: u32,
        closed: bool,
        account_key: &[u8],
        taken: Taken,
    ) -> bool {
        self.fold(version, closed, account_key, None, taken).kept()
    }

    /// [`Self::take`], with the value's device set root when the proof
    /// carried one, and what it did: a result for an older version writes
    /// nothing ([`Took::Stale`]), and one for the same version must carry the
    /// same value (the same `closed`, account key and, once both are known,
    /// device set root) or it writes nothing ([`Took::Conflict`]), so neither
    /// moves the record's time nor lends it a search's source
    /// (docs/transparency.md §The in-band writer).
    pub(crate) fn fold(
        &mut self,
        version: u32,
        closed: bool,
        account_key: &[u8],
        root: Option<&[u8; 32]>,
        taken: Taken,
    ) -> Took {
        let as_of_ms = taken.as_of_ms.min(taken.now);
        let fresh = self.checked_at_ms == 0 && self.version == 0 && self.account_key.is_empty();
        let key = if closed {
            String::new()
        } else {
            hex(account_key)
        };
        let root = match root {
            Some(root) if !closed => hex(root),
            _ => String::new(),
        };
        if fresh || version > self.version {
            let mut earlier = std::mem::take(&mut self.earlier);
            if !fresh && !self.closed && !self.account_key.is_empty() && self.account_key != key {
                earlier.retain(|e| e.key != self.account_key);
                earlier.insert(
                    0,
                    EarlierKey {
                        key: self.account_key.clone(),
                        version: self.version,
                    },
                );
            }
            earlier.retain(|e| e.key != key);
            earlier.truncate(MAX_EARLIER);
            *self = PeerRecord {
                version,
                closed,
                account_key: key,
                device_set_root: root,
                devices: Vec::new(),
                absent: Vec::new(),
                bad_cert: Vec::new(),
                earlier,
                checked_at_ms: taken.now,
                provisional: false,
                as_of_ms: Some(as_of_ms),
                from_search: taken.from_search,
                searched_as_of_ms: taken.from_search.then_some(as_of_ms),
            };
            return Took::Replaced;
        }
        if version < self.version {
            return Took::Stale;
        }
        let roots_differ =
            !root.is_empty() && !self.device_set_root.is_empty() && root != self.device_set_root;
        if closed != self.closed || key != self.account_key || roots_differ {
            return Took::Conflict;
        }
        if self.device_set_root.is_empty() {
            self.device_set_root = root;
        }
        self.checked_at_ms = taken.now;
        self.as_of_ms = Some(self.as_of().max(as_of_ms));
        self.from_search |= taken.from_search;
        if taken.from_search {
            self.searched_as_of_ms = Some(self.searched_as_of_ms.unwrap_or(0).max(as_of_ms));
        }
        Took::Same
    }

    /// The time the value is known as of: `checked_at_ms` for a record kept
    /// without one.
    pub(crate) fn as_of(&self) -> u64 {
        self.as_of_ms.unwrap_or(self.checked_at_ms)
    }

    pub(crate) fn add_device(&mut self, id: &str, key: &[u8]) {
        let key = hex(key);
        self.absent.retain(|k| *k != key);
        self.bad_cert.retain(|k| *k != key);
        let device = PeerDevice {
            id: id.to_owned(),
            key,
        };
        if !self.devices.contains(&device) {
            self.devices.push(device);
        }
    }

    /// The log answered that this device key is not in the set.
    pub(crate) fn add_absent(&mut self, key: &[u8]) {
        let key = hex(key);
        self.devices.retain(|d| d.key != key);
        self.bad_cert.retain(|k| *k != key);
        if !self.absent.contains(&key) {
            self.absent.push(key);
        }
    }

    /// The set holds this device key, under a certificate that does not
    /// verify.
    pub(crate) fn add_bad_cert(&mut self, key: &[u8]) {
        let key = hex(key);
        self.devices.retain(|d| d.key != key);
        self.absent.retain(|k| *k != key);
        if !self.bad_cert.contains(&key) {
            self.bad_cert.push(key);
        }
    }

    /// A fixed-version search verified `account_key` as the label's value at
    /// `version`, below the version this record holds: kept in `earlier`
    /// unless it is the current key, or older than every one of the
    /// [`MAX_EARLIER`] it already keeps. Returns whether the record holds it.
    pub(crate) fn add_earlier(&mut self, account_key: &[u8], version: u32) -> bool {
        let key = hex(account_key);
        if version >= self.version || key == self.account_key {
            return false;
        }
        if self
            .earlier
            .iter()
            .any(|e| e.key == key && e.version >= version)
        {
            return true;
        }
        self.earlier.retain(|e| e.key != key);
        let at = self
            .earlier
            .iter()
            .position(|e| e.version < version)
            .unwrap_or(self.earlier.len());
        if at >= MAX_EARLIER {
            return false;
        }
        self.earlier.insert(at, EarlierKey { key, version });
        self.earlier.truncate(MAX_EARLIER);
        true
    }

    /// Whether this device verified `account_key` as the account's at a
    /// version below the one this record holds.
    pub(crate) fn replaced(&self, account_key: &[u8]) -> bool {
        let key = hex(account_key);
        self.earlier
            .iter()
            .any(|e| e.key == key && e.version < self.version)
    }

    /// The device key is one the log left out of the set, or holds under a
    /// certificate that does not verify.
    pub(crate) fn unpublished(&self, device_key: &[u8]) -> bool {
        let key = hex(device_key);
        self.absent.contains(&key) || self.bad_cert.contains(&key)
    }
}

/// One kept bundle, as the `bundles` index lists it; its bytes are under
/// `bundle/<actor>/<device key hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeptBundle {
    pub(crate) actor_id: String,
    /// Hex.
    pub(crate) device_key: String,
    pub(crate) version: u32,
    /// The time the bundle speaks for, clamped to the clock when kept.
    pub(crate) as_of_ms: u64,
    /// When this device verified it.
    pub(crate) verified_at_ms: u64,
}

/// Where a waiting bundle came from: beside a key package the client
/// fetched, or from a frame or a Welcome (kept only for a leaf of a group
/// this client holds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WaitingSource {
    KeyPackage,
    Frame,
}

/// One bundle waiting for a head or an auditor key, as the `waiting` index
/// lists it; its bytes are under `waiting/<actor>/<device key hex>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WaitingBundle {
    pub(crate) actor_id: String,
    /// Hex.
    pub(crate) device_key: String,
    pub(crate) source: WaitingSource,
    pub(crate) since_ms: u64,
}

/// One leaf a commit of this device's added, owed a bundle in the group's
/// next transcript frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwedLeaf {
    pub(crate) actor_id: String,
    /// Hex.
    pub(crate) device_key: String,
    pub(crate) since_ms: u64,
    /// The leaves (tags, the first 8 bytes of each key, hex) the frames
    /// carrying its bundle have not yet reached; `None`: every leaf.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<Vec<String>>,
    /// Taken sends that carried its bundle.
    #[serde(default)]
    pub(crate) sends: u32,
}

/// This device's own bundle as last sent into a group: its SHA-256, the
/// leaves (tags, as [`OwedLeaf::pending`]) the sends that carried it have not
/// yet reached (`None`: every leaf), and how many taken sends carried it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SentOwn {
    /// Hex.
    pub(crate) digest: String,
    #[serde(default)]
    pub(crate) pending: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) sends: u32,
}

/// What a log fault left: the view before it and the answer that conflicts
/// with it (each carries a signed head), for a support export only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Evidence {
    pub(crate) at_ms: u64,
    pub(crate) rpc: String,
    pub(crate) error: String,
    /// `ClientState` bytes, base64.
    pub(crate) view: String,
    /// `KtResponse` bytes, base64.
    pub(crate) response: String,
}

/// One record per account, however its actor id is written: a UUID in any
/// case or hyphenation is keyed by its hyphenated lowercase form, the one
/// bundles and searches already use.
fn peer_key(actor_id: &str) -> String {
    match super::actor_bytes(actor_id) {
        Some(bytes) => format!("peer/{}", super::actor_text(&bytes)),
        None => format!("peer/{actor_id}"),
    }
}

fn kv_err(err: crate::storage::KvError) -> Error {
    Error::from(err)
}

impl<'a> KtStore<'a> {
    pub(crate) fn new(kv: &'a PeachyStorage, server: String, deployment: Deployment) -> Self {
        KtStore {
            kv,
            server,
            deployment,
        }
    }

    fn key(&self, name: &str) -> Vec<u8> {
        format!("{}/{}", self.server, name).into_bytes()
    }

    fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.kv.kt_get(&self.key(name)).map_err(kv_err)
    }

    fn put(&self, name: &str, value: &[u8]) -> Result<()> {
        self.kv.kt_put(&self.key(name), value).map_err(kv_err)
    }

    pub(super) fn delete(&self, name: &str) -> Result<()> {
        self.kv.kt_delete(&self.key(name)).map_err(kv_err)
    }

    pub(super) fn get_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        match self.get(name)? {
            None => Ok(None),
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| Error::invalid("a key transparency record does not parse")),
        }
    }

    pub(super) fn put_json<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let bytes = serde_json::to_vec(value)
            .map_err(|_| Error::invalid("a key transparency record does not encode"))?;
        self.put(name, &bytes)
    }

    /// Every record whose name starts with `prefix`: each name past the
    /// prefix, and its value, or `None` for one that does not parse.
    pub(super) fn scan_json<T: DeserializeOwned>(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Option<T>)>> {
        let full = self.key(prefix);
        Ok(self
            .kv
            .kt_scan(&full)
            .map_err(kv_err)?
            .into_iter()
            .filter_map(|(key, value)| {
                let name = std::str::from_utf8(key.strip_prefix(full.as_slice())?).ok()?;
                Some((name.to_owned(), serde_json::from_slice(&value).ok()))
            })
            .collect())
    }

    /// The verifier's view; a client that has seen nothing when none is kept.
    pub(crate) fn client_state(&self) -> Result<ClientState> {
        match self.get("client")? {
            None => Ok(ClientState::new()),
            Some(bytes) => ClientState::open(&bytes, &self.deployment)
                .map_err(|_| Error::invalid("the kept key transparency view does not parse")),
        }
    }

    pub(crate) fn put_client_state(&self, state: &ClientState) -> Result<()> {
        let bytes = state
            .to_bytes()
            .map_err(|err| Error::invalid(format!("kt view: {err}")))?;
        self.put("client", &bytes)
    }

    pub(crate) fn owner(&self, label: &[u8]) -> Result<Option<OwnerState>> {
        match self.get(&format!("owner/{}", hex(label)))? {
            None => Ok(None),
            Some(bytes) => OwnerState::from_bytes(&bytes)
                .map(Some)
                .map_err(|_| Error::invalid("a kept owner state does not parse")),
        }
    }

    pub(crate) fn put_owner(&self, owner: &OwnerState) -> Result<()> {
        let bytes = owner
            .to_bytes()
            .map_err(|err| Error::invalid(format!("kt owner state: {err}")))?;
        self.put(&format!("owner/{}", hex(&owner.label)), &bytes)
    }

    pub(crate) fn progress<T: DeserializeOwned + Default>(&self, label: &[u8]) -> Result<T> {
        Ok(self
            .get_json(&format!("progress/{}", hex(label)))?
            .unwrap_or_default())
    }

    pub(crate) fn put_progress<T: Serialize>(&self, label: &[u8], progress: &T) -> Result<()> {
        self.put_json(&format!("progress/{}", hex(label)), progress)
    }

    pub(crate) fn self_record(&self) -> Result<SelfRecord> {
        Ok(self.get_json("self")?.unwrap_or_default())
    }

    pub(crate) fn put_self_record(&self, record: &SelfRecord) -> Result<()> {
        let mut record = record.clone();
        let extra = record.reported.len().saturating_sub(MAX_REPORTED);
        record.reported.drain(..extra);
        self.put_json("self", &record)
    }

    /// The record kept for `actor_id`. One taken from a provisional bundle
    /// is no record: a provisional proof's head is signed
    /// by the log alone (docs/transparency.md §The in-band writer), so what it
    /// showed proves nothing, and must not make a later standard proof
    /// stale.
    pub(crate) fn peer(&self, actor_id: &str) -> Result<Option<PeerRecord>> {
        Ok(self
            .get_json::<PeerRecord>(&peer_key(actor_id))?
            .filter(|record| !record.provisional))
    }

    pub(crate) fn put_peer(&self, actor_id: &str, record: &PeerRecord) -> Result<()> {
        self.put_json(&peer_key(actor_id), record)
    }

    pub(crate) fn own_proof(&self) -> Result<Option<Vec<u8>>> {
        self.get("own_proof")
    }

    pub(crate) fn put_own_proof(&self, bundle: &[u8]) -> Result<()> {
        self.put("own_proof", bundle)
    }

    pub(crate) fn delete_own_proof(&self) -> Result<()> {
        self.delete("own_proof")
    }

    /// The attested auditor's key, read from its attested host and not yet
    /// shown logged under the `k` label.
    pub(crate) fn pending_auditor_key(&self) -> Result<Option<[u8; 32]>> {
        Ok(self
            .get("auditor_pending")?
            .and_then(|bytes| bytes.try_into().ok()))
    }

    pub(crate) fn put_pending_auditor_key(&self, key: &[u8; 32]) -> Result<()> {
        self.put("auditor_pending", key)
    }

    pub(crate) fn delete_pending_auditor_key(&self) -> Result<()> {
        self.delete("auditor_pending")
    }

    pub(crate) fn fault(&self) -> Result<Option<FaultRecord>> {
        self.get_json("fault")
    }

    pub(crate) fn put_fault(&self, fault: &FaultRecord) -> Result<()> {
        self.put_json("fault", fault)
    }

    pub(crate) fn clear_fault(&self) -> Result<()> {
        if self.get("fault")?.is_some() {
            self.delete("fault")?;
        }
        Ok(())
    }

    /// Since when (Unix ms) every head ask under `Require` has ended not
    /// ready or waiting for the auditor's key (docs/transparency.md
    /// §Require, "A device that cannot get ready"); `None` when there is no
    /// mark.
    pub(crate) fn waiting_since(&self) -> Result<Option<u64>> {
        Ok(self
            .get("waiting_since")?
            .and_then(|bytes| bytes.try_into().ok())
            .map(u64::from_be_bytes))
    }

    /// Sets the mark, unless one is set.
    pub(crate) fn mark_waiting(&self, now: u64) -> Result<()> {
        if self.waiting_since()?.is_none() {
            self.put("waiting_since", &now.to_be_bytes())?;
        }
        Ok(())
    }

    /// Clears the mark and its report, at a verified head.
    pub(crate) fn clear_waiting(&self) -> Result<()> {
        for name in ["waiting_since", "waiting_reported"] {
            if self.get(name)?.is_some() {
                self.delete(name)?;
            }
        }
        Ok(())
    }

    /// The auditor slots as this device last left them at an accepted head
    /// (`auditor_slots`): the ids that were fresh, and the ids noted behind
    /// in its own log, each with since when (Unix ms). A slot is behind from
    /// the first accepted head it is not fresh in, after one it was, to the
    /// first accepted head it is fresh in again.
    pub(crate) fn auditor_slots(&self) -> Result<AuditorSlots> {
        Ok(self.get_json("auditor_slots")?.unwrap_or_default())
    }

    pub(crate) fn put_auditor_slots(&self, slots: &AuditorSlots) -> Result<()> {
        if slots.fresh.is_empty() && slots.behind.is_empty() {
            if self.get("auditor_slots")?.is_some() {
                self.delete("auditor_slots")?;
            }
            return Ok(());
        }
        self.put_json("auditor_slots", slots)
    }

    /// Whether `not_ready_too_long` was reported for the current mark.
    pub(crate) fn waiting_reported(&self) -> Result<bool> {
        Ok(self.get("waiting_reported")?.is_some())
    }

    pub(crate) fn put_waiting_reported(&self) -> Result<()> {
        self.put("waiting_reported", &[1])
    }

    /// Keeps the view a fault conflicts with and the answer that conflicts,
    /// the newest [`MAX_EVIDENCE`] of them. Nothing reads them but a support
    /// export the person starts.
    pub(crate) fn keep_evidence(
        &self,
        at_ms: u64,
        rpc: &str,
        error: &str,
        view: &ClientState,
        response: &[u8],
    ) -> Result<()> {
        let mut kept: Vec<Evidence> = self.get_json("evidence")?.unwrap_or_default();
        let view = view
            .to_bytes()
            .map_err(|err| Error::invalid(format!("kt view: {err}")))?;
        kept.push(Evidence {
            at_ms,
            rpc: rpc.to_owned(),
            error: error.to_owned(),
            view: b64(&view),
            response: b64(response),
        });
        let extra = kept.len().saturating_sub(MAX_EVIDENCE);
        kept.drain(..extra);
        self.put_json("evidence", &kept)
    }

    pub(crate) fn evidence(&self) -> Result<Vec<Evidence>> {
        Ok(self.get_json("evidence")?.unwrap_or_default())
    }

    // ---- Kept bundles (docs/transparency.md §The in-band writer) ----------------

    /// Every kept bundle's index entry, whatever its age.
    pub(crate) fn kept_index(&self) -> Result<Vec<KeptBundle>> {
        Ok(self.get_json("bundles")?.unwrap_or_default())
    }

    fn put_kept_index(&self, index: &[KeptBundle]) -> Result<()> {
        self.put_json("bundles", &index)
    }

    fn bundle_name(actor_id: &str, device_key: &str) -> String {
        format!("bundle/{actor_id}/{device_key}")
    }

    /// Every kept bundle's entry younger than the age bound at `now`, read
    /// once: for a writer that looks up many leaves.
    pub(crate) fn kept_younger(&self, now: u64) -> Result<Vec<KeptBundle>> {
        let mut index = self.kept_index()?;
        index.retain(|k| !lapsed(k.as_of_ms, now));
        Ok(index)
    }

    /// The bytes kept for `entry`'s device.
    pub(crate) fn kept_bytes(&self, entry: &KeptBundle) -> Result<Option<Vec<u8>>> {
        self.get(&Self::bundle_name(&entry.actor_id, &entry.device_key))
    }

    /// Keeps each of `batch`, bundles that verified for their entries'
    /// devices, in turn, reading and writing the index once.
    /// For each: what is past the age bound at its `verified_at_ms` goes;
    /// it is not kept when it is past the bound itself, or when the account
    /// has a bundle of a newer version kept; else it replaces its device's,
    /// and the account's bundles of older versions go. Past
    /// [`MAX_KEPT_BUNDLES`], the least recently verified go.
    pub(crate) fn keep_bundles(&self, batch: Vec<(KeptBundle, Vec<u8>)>) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let name = |k: &KeptBundle| Self::bundle_name(&k.actor_id, &k.device_key);
        let mut index = self.kept_index()?;
        let mut gone: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut written: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        for (entry, bytes) in batch {
            let now = entry.verified_at_ms;
            index.retain(|k| {
                let past = lapsed(k.as_of_ms, now);
                if past {
                    gone.insert(name(k));
                }
                !past
            });
            if lapsed(entry.as_of_ms, now)
                || index
                    .iter()
                    .any(|k| k.actor_id == entry.actor_id && k.version > entry.version)
            {
                continue;
            }
            index.retain(|k| {
                let same_device = k.actor_id == entry.actor_id && k.device_key == entry.device_key;
                let older = k.actor_id == entry.actor_id && k.version < entry.version;
                if older && !same_device {
                    gone.insert(name(k));
                }
                !(older || same_device)
            });
            written.insert(name(&entry), bytes);
            index.push(entry);
            if index.len() > MAX_KEPT_BUNDLES {
                index.sort_by_key(|k| k.verified_at_ms);
                let extra = index.len() - MAX_KEPT_BUNDLES;
                gone.extend(index.drain(..extra).map(|k| name(&k)));
            }
        }
        let live: std::collections::HashSet<String> = index.iter().map(name).collect();
        for (name, bytes) in &written {
            if live.contains(name) {
                self.put(name, bytes)?;
            }
        }
        for name in gone.difference(&live) {
            self.delete(name)?;
        }
        self.put_kept_index(&index)
    }

    // ---- Waiting bundles -------------------------------------------------

    pub(crate) fn waiting_index(&self) -> Result<Vec<WaitingBundle>> {
        Ok(self.get_json("waiting")?.unwrap_or_default())
    }

    fn waiting_name(actor_id: &str, device_key: &str) -> String {
        format!("waiting/{actor_id}/{device_key}")
    }

    /// Puts `bytes` to wait for a head or an auditor key, replacing what
    /// waits for the same device; drops what waited past
    /// [`WAITING_MAX_AGE_MS`], and past [`MAX_WAITING_BUNDLES`] what waited
    /// longest.
    pub(crate) fn put_waiting(&self, entry: WaitingBundle, bytes: &[u8]) -> Result<()> {
        let now = entry.since_ms;
        let mut index = self.waiting_index()?;
        let mut dropped: Vec<WaitingBundle> = Vec::new();
        index.retain(|w| {
            let same_device = w.actor_id == entry.actor_id && w.device_key == entry.device_key;
            let old = now.saturating_sub(w.since_ms) >= WAITING_MAX_AGE_MS;
            if old && !same_device {
                dropped.push(w.clone());
            }
            !(old || same_device)
        });
        self.put(
            &Self::waiting_name(&entry.actor_id, &entry.device_key),
            bytes,
        )?;
        index.push(entry);
        if index.len() > MAX_WAITING_BUNDLES {
            index.sort_by_key(|w| w.since_ms);
            let extra = index.len() - MAX_WAITING_BUNDLES;
            dropped.extend(index.drain(..extra));
        }
        for w in &dropped {
            self.delete(&Self::waiting_name(&w.actor_id, &w.device_key))?;
        }
        self.put_json("waiting", &index)
    }

    /// Every waiting bundle with its bytes, emptying the waiting store.
    pub(crate) fn take_waiting(&self) -> Result<Vec<(WaitingBundle, Vec<u8>)>> {
        let index = self.waiting_index()?;
        let mut out = Vec::with_capacity(index.len());
        for w in index {
            let name = Self::waiting_name(&w.actor_id, &w.device_key);
            if let Some(bytes) = self.get(&name)? {
                out.push((w, bytes));
            }
            self.delete(&name)?;
        }
        if self.get("waiting")?.is_some() {
            self.delete("waiting")?;
        }
        Ok(out)
    }

    // ---- What a group was sent, and what it is owed ----------------------

    /// What `group_id` was last sent of this device's own bundle; a record
    /// that does not parse reads as none, so the bundle is owed again.
    pub(crate) fn sent(&self, group_id: &[u8]) -> Result<Option<SentOwn>> {
        Ok(self
            .get(&format!("sent/{}", hex(group_id)))?
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }

    pub(crate) fn put_sent(&self, group_id: &[u8], sent: &SentOwn) -> Result<()> {
        self.put_json(&format!("sent/{}", hex(group_id)), sent)
    }

    /// The leaves `group_id` is owed a bundle for, as kept (unfiltered).
    pub(crate) fn owed(&self, group_id: &[u8]) -> Result<Vec<OwedLeaf>> {
        Ok(self
            .get_json(&format!("owed/{}", hex(group_id)))?
            .unwrap_or_default())
    }

    /// Keeps `owed` for `group_id`, the newest [`MAX_OWED_LEAVES`] of them;
    /// an empty list drops the record.
    pub(crate) fn put_owed(&self, group_id: &[u8], owed: &[OwedLeaf]) -> Result<()> {
        let name = format!("owed/{}", hex(group_id));
        if owed.is_empty() {
            if self.get(&name)?.is_some() {
                self.delete(&name)?;
            }
            return Ok(());
        }
        let extra = owed.len().saturating_sub(MAX_OWED_LEAVES);
        self.put_json(&name, &&owed[extra..])
    }

    /// Drops what this device sent into `group_id` and owes it, under every
    /// pinned set: the group is gone from this client.
    pub(crate) fn forget_group(kv: &PeachyStorage, group_id: &[u8]) -> Result<()> {
        for server in [super::KT_PRODUCTION, super::KT_DEVELOPMENT] {
            for name in ["sent", "owed"] {
                let key = format!("{server}/{name}/{}", hex(group_id)).into_bytes();
                if kv.kt_get(&key).map_err(kv_err)?.is_some() {
                    kv.kt_delete(&key).map_err(kv_err)?;
                }
            }
        }
        Ok(())
    }
}

/// Whether a result known as of `as_of_ms` is past the age bound at `now`.
pub(crate) fn lapsed(as_of_ms: u64, now: u64) -> bool {
    now.saturating_sub(as_of_ms) >= peachy_keytrans::profile::params::PROOF_MAX_AGE_MS
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn at(now: u64, as_of_ms: u64, from_search: bool) -> Taken {
        Taken {
            now,
            as_of_ms,
            from_search,
        }
    }

    /// One account is one record, whatever case or hyphenation its actor id
    /// arrives in.
    #[test]
    fn a_peer_is_keyed_by_its_canonical_actor_id() {
        let canonical = "peer/aaaaaaaa-0000-4000-8000-0000000000a1";
        assert_eq!(peer_key("aaaaaaaa-0000-4000-8000-0000000000a1"), canonical);
        assert_eq!(peer_key("AAAAAAAA-0000-4000-8000-0000000000A1"), canonical);
        assert_eq!(peer_key("aaaaaaaa0000400080000000000000a1"), canonical);
        assert_eq!(peer_key("not-a-uuid"), "peer/not-a-uuid");
    }

    /// A self record kept without the newer fields reads with each of them unset.
    #[test]
    fn an_earlier_self_record_opens() {
        let old: SelfRecord =
            serde_json::from_str(r#"{"ready":true,"reported":[],"selfMissing":0,"joined":[]}"#)
                .unwrap();
        assert!(old.ready);
        assert_eq!(old.joined_version, None);
        assert!(old.handle_absent.is_empty() && old.removed_listed.is_empty());
        assert!(old.removed_seen.is_empty());
        assert_eq!((old.checked_at_ms, old.evidence_at_ms), (None, None));
    }

    /// A record kept without a time reads as when it was checked, so a recent
    /// one does not lapse at once.
    #[test]
    fn a_record_without_a_time_reads_as_when_it_was_checked() {
        let old: PeerRecord = serde_json::from_str(
            r#"{"version":2,"closed":false,"accountKey":"aa","devices":[],"absent":[],"checkedAtMs":500,"provisional":false}"#,
        )
        .unwrap();
        assert_eq!(old.as_of_ms, None);
        assert_eq!(old.as_of(), 500);
        assert!(!old.from_search);
    }

    /// A newer version replaces, with its own source; the same version keeps
    /// the later time and a search's source; an older one is not taken. A
    /// time past this device's clock is clamped to it.
    #[test]
    fn take_orders_versions_and_times() {
        let mut record = PeerRecord::default();
        assert!(record.take(3, false, &[1], at(1_000, 900, true)));
        assert_eq!((record.as_of(), record.from_search), (900, true));
        assert!(record.take(3, false, &[1], at(1_100, 800, false)));
        assert_eq!((record.as_of(), record.from_search), (900, true));
        assert_eq!(record.checked_at_ms, 1_100);
        assert!(record.take(3, false, &[1], at(1_200, 5_000, false)));
        assert_eq!(record.as_of(), 1_200, "never later than the clock");
        assert!(!record.take(2, false, &[1], at(1_300, 1_250, false)));
        assert_eq!((record.version, record.as_of()), (3, 1_200));
        assert!(record.take(4, false, &[2], at(1_400, 1_350, false)));
        assert_eq!((record.as_of(), record.from_search), (1_350, false));
    }

    /// An older version is stale and a different value at the same version
    /// is a conflict: neither changes the record, its time or its source.
    #[test]
    fn a_stale_or_conflicting_value_changes_nothing() {
        let mut record = PeerRecord::default();
        let root = [7; 32];
        assert_eq!(
            record.fold(3, false, &[1], Some(&root), at(1_000, 900, false)),
            Took::Replaced
        );
        let kept = serde_json::to_string(&record).unwrap();
        assert_eq!(
            record.fold(2, false, &[1], Some(&root), at(1_100, 1_000, true)),
            Took::Stale
        );
        assert_eq!(
            record.fold(3, false, &[2], Some(&root), at(1_100, 1_000, true)),
            Took::Conflict,
            "another account key"
        );
        assert_eq!(
            record.fold(3, true, &[], None, at(1_100, 1_000, true)),
            Took::Conflict,
            "closed against live"
        );
        assert_eq!(
            record.fold(3, false, &[1], Some(&[8; 32]), at(1_100, 1_000, true)),
            Took::Conflict,
            "another device set"
        );
        assert_eq!(serde_json::to_string(&record).unwrap(), kept);
        assert_eq!(
            record.fold(3, false, &[1], None, at(1_200, 1_100, true)),
            Took::Same,
            "a bundle-less root is no conflict"
        );
        assert_eq!((record.as_of(), record.from_search), (1_100, true));
        assert_eq!(record.searched_as_of_ms, Some(1_100));
        // A bundle at the same version, anchored later, moves the record's
        // time and never the search's.
        assert_eq!(
            record.fold(3, false, &[1], Some(&root), at(9_000, 8_000, false)),
            Took::Same
        );
        assert_eq!(record.as_of(), 8_000);
        assert_eq!(record.searched_as_of_ms, Some(1_100));
    }

    #[test]
    fn the_waiting_mark_is_set_once_and_cleared_whole() {
        let kv = PeachyStorage::in_memory();
        let config = crate::keytrans::pinned_kt_config(crate::keytrans::KT_PRODUCTION)
            .unwrap()
            .unwrap();
        let store = KtStore::new(
            &kv,
            config.server.clone(),
            config.verifier.deployment().clone(),
        );
        assert_eq!(store.waiting_since().unwrap(), None);
        store.mark_waiting(5).unwrap();
        store.mark_waiting(9).unwrap();
        assert_eq!(store.waiting_since().unwrap(), Some(5), "set if unset");
        store.put_waiting_reported().unwrap();
        assert!(store.waiting_reported().unwrap());
        store.clear_waiting().unwrap();
        assert_eq!(store.waiting_since().unwrap(), None);
        assert!(!store.waiting_reported().unwrap());
        store.clear_waiting().unwrap();
    }
}

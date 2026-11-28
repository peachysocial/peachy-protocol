// SPDX-License-Identifier: MIT
//! The log as the host keeps it: an in-memory store hydrated from the host's
//! rows, a staged write per append, and the conversions between the library's
//! records and those rows.
//!
//! # Why a cache, and what it costs
//!
//! The prover reads its storage synchronously ([`Storage`]), and a Node host
//! keeps the log in a database it can only reach asynchronously. So the host
//! loads every row once into this store, then only the rows past the entry
//! count it holds; the prover reads the store, never the database.
//!
//! A write goes the other way round. [`Storage::apply`] does not change the
//! store while a write is staged: the batch is held as pending, handed to the
//! host as rows, and applied only when the host says its own transaction
//! committed ([`KtCore::commit`]). A host that fails to persist discards it
//! ([`KtCore::discard`]), and the store is as it was. So the store never holds
//! anything the database does not.
//!
//! Memory: everything the prover may read is held, and each account
//! version's device list beside it (docs/transparency.md §The rpcs: the
//! owner may ask for it). Per label version that is one [`VersionRecord`]
//! (about 250 bytes with its label and value), one prefix tree leaf and the
//! parents its insertion copies (one per level, about log2(leaves) + 2 of them,
//! each about 120 bytes in the map), and for an account about 170 bytes per
//! device; per entry, a log entry, its added leaves and about one log tree
//! node. At 100,000 versions that is roughly 250 MB, at 10,000 about 25 MB.

use std::collections::BTreeMap;

use peachy_keytrans::codec::{decode, encode, v16};
use peachy_keytrans::head::sign_auditor_tree_head;
use peachy_keytrans::log_tree::{leaf_hash, Subtree};
use peachy_keytrans::prefix_tree::PrefixNode;
use peachy_keytrans::profile::audit::{
    AuditEntry, AuditFeed, AuditHead, AUDIT_FEED_MAX_BYTES, AUDIT_FEED_MAX_ENTRIES,
};
use peachy_keytrans::profile::params::{
    Auditor, Profile, CONFIG_VERSION, REASONABLE_MONITORING_WINDOW_MS,
};
use peachy_keytrans::profile::proof_bundle::MAX_DEVICE_SET;
use peachy_keytrans::profile::{
    AccountValue, AuditorInstance, DeviceEntry, DeviceSet, Label, MappingValue,
};
use peachy_keytrans::prover::{
    Appended, LabelUpdate, MemoryStore, NewEntry, Prover, Storage, VersionRecord, WriteBatch,
};
use peachy_keytrans::suite::{Hash, SecretKey, HASH_LEN, PUBLIC_KEY_LEN};
use peachy_keytrans::vrf::VrfSecretKey;
use peachy_keytrans::wire::{
    AuditorUpdate, KeyedAuditorTreeHead, LogEntry, PrefixLeaf, TreeHead, UpdateValue,
};
use peachy_keytrans::{Error, Result};
use serde::{Deserialize, Serialize};
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};

/// One log entry, as the host stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRow {
    /// Its position.
    pub position: u64,
    /// Its timestamp, milliseconds since the Unix epoch (also inside `entry`).
    pub timestamp: u64,
    /// The `LogEntry` encoding.
    #[serde(with = "serde_bytes")]
    pub entry: Vec<u8>,
    /// The `AuditorUpdate` encoding: what auditors are fed, and the leaves the
    /// entry added.
    #[serde(with = "serde_bytes")]
    pub auditor_update: Vec<u8>,
    /// The `TreeHead` encoding the log signed over the log ending here.
    #[serde(with = "serde_bytes")]
    pub tree_head: Vec<u8>,
}

/// One balanced subtree head of the log tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogNodeRow {
    /// Its leftmost leaf.
    pub start: u64,
    /// Its number of leaves.
    pub size: u64,
    /// Its value.
    #[serde(with = "serde_bytes")]
    pub hash: Vec<u8>,
    /// The entry that completed it.
    pub position: u64,
}

/// One prefix tree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrefixNodeRow {
    /// Its value, the key it is stored under.
    #[serde(with = "serde_bytes")]
    pub hash: Vec<u8>,
    /// `PrefixNode::to_bytes`.
    #[serde(with = "serde_bytes")]
    pub node: Vec<u8>,
    /// The entry that made it.
    pub position: u64,
}

/// One version of one label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRow {
    /// The label.
    #[serde(with = "serde_bytes")]
    pub label: Vec<u8>,
    /// The version.
    pub version: u32,
    /// The entry that added it.
    pub position: u64,
    /// The commitment opening, 16 bytes.
    #[serde(with = "serde_bytes")]
    pub opening: Vec<u8>,
    /// The value's bytes (the profile's `AccountValue`, `MappingValue` or
    /// `AuditorInstance` encoding).
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
    /// Its VRF output, its search key in the prefix tree.
    #[serde(with = "serde_bytes")]
    pub vrf_output: Vec<u8>,
    /// Its commitment.
    #[serde(with = "serde_bytes")]
    pub commitment: Vec<u8>,
    /// A live account value's device list ([`DeviceList`] encoding), whose
    /// root the value carries; absent for every other value.
    #[serde(default, with = "serde_bytes")]
    pub devices: Option<Vec<u8>>,
}

/// An account version's device list as the host stores it:
/// `DeviceEntry entries<0..1024>`, ascending by device key.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct DeviceList {
    /// The entries.
    #[tls_codec(with = "v16")]
    pub entries: Vec<DeviceEntry>,
}

/// Rows of whole entries: what the host hands in to hydrate, and what one
/// staged append hands out to persist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rows {
    /// Log entries, ascending by position.
    pub entries: Vec<EntryRow>,
    /// Log tree nodes, each with the entry that completed it.
    pub log_nodes: Vec<LogNodeRow>,
    /// Prefix tree nodes, each with the entry that made it.
    pub prefix_nodes: Vec<PrefixNodeRow>,
    /// Label versions, each with the entry that added it.
    pub versions: Vec<VersionRow>,
}

/// A staged append: its rows and the version each update became.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Staged {
    /// The new entry's position.
    pub position: u64,
    /// The version each update became, in the order given.
    pub versions_assigned: Vec<u32>,
    /// The rows to persist, all at `position`.
    pub rows: Rows,
}

/// One update for [`KtCore::stage_append`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    /// The label.
    pub label: Vec<u8>,
    /// The value's bytes.
    pub value: Vec<u8>,
    /// The commitment opening, 16 random bytes.
    pub opening: Vec<u8>,
    /// For a live account value: its devices' `DeviceEntry` encodings, in
    /// any order. Absent for every other value.
    pub devices: Option<Vec<Vec<u8>>>,
}

/// The store: the library's in-memory store, plus the one write that may be
/// staged and not yet applied, and each entry's signed tree head.
#[derive(Debug, Default)]
pub(crate) struct CacheStore {
    pub(crate) mem: MemoryStore,
    staging: bool,
    pending: Option<WriteBatch>,
    /// The tree head signed when each entry was appended, by position. The
    /// library's store keeps only the latest; the audit feed hands each
    /// auditor the log's signature at every size ([`KtCore::audit_feed`]),
    /// and only these hold it: a signature made again now would be under
    /// today's auditor set, not the one the entry was appended under. About
    /// 100 bytes per auditor per entry.
    heads: Vec<TreeHead>,
}

impl CacheStore {
    /// Applies `batch` to the store, keeping an appended entry's tree head.
    fn apply_mem(&mut self, batch: WriteBatch) -> Result<()> {
        let head = match (&batch.entry, &batch.tree_head) {
            (Some(e), Some(h)) => {
                if e.position != self.heads.len() as u64 {
                    return Err(Error::Storage(
                        "an entry's tree head is out of order".into(),
                    ));
                }
                Some(h.clone())
            }
            (Some(_), None) => return Err(Error::Storage("an entry without its tree head".into())),
            (None, _) => None,
        };
        self.mem.apply(batch)?;
        if let Some(h) = head {
            self.heads.push(h);
        }
        Ok(())
    }
}

/// The store as the prover borrows it for one call.
pub(crate) struct Borrowed<'a>(&'a mut CacheStore);

impl Storage for Borrowed<'_> {
    fn entry_count(&self) -> Result<u64> {
        self.0.mem.entry_count()
    }
    fn entry(&self, position: u64) -> Result<LogEntry> {
        self.0.mem.entry(position)
    }
    fn entry_added(&self, position: u64) -> Result<Vec<PrefixLeaf>> {
        self.0.mem.entry_added(position)
    }
    fn log_node(&self, subtree: Subtree) -> Result<Hash> {
        self.0.mem.log_node(subtree)
    }
    fn prefix_node(&self, hash: &Hash) -> Result<PrefixNode> {
        self.0.mem.prefix_node(hash)
    }
    fn label_versions(&self, label: &[u8]) -> Result<Vec<VersionRecord>> {
        self.0.mem.label_versions(label)
    }
    fn tree_head(&self) -> Result<Option<TreeHead>> {
        self.0.mem.tree_head()
    }
    fn auditor_heads(&self) -> Result<Vec<KeyedAuditorTreeHead>> {
        self.0.mem.auditor_heads()
    }
    fn apply(&mut self, batch: WriteBatch) -> Result<()> {
        if !self.0.staging {
            return self.0.apply_mem(batch);
        }
        if self.0.pending.is_some() {
            return Err(Error::Storage("a write is already staged".into()));
        }
        self.0.pending = Some(batch);
        Ok(())
    }
}

fn slot(batches: &mut BTreeMap<u64, WriteBatch>, position: u64) -> Result<&mut WriteBatch> {
    batches
        .get_mut(&position)
        .ok_or_else(|| Error::Storage("a stored row names an entry not loaded".into()))
}

fn hash_of(bytes: &[u8], what: &str) -> Result<Hash> {
    bytes
        .try_into()
        .map_err(|_| Error::Decode(format!("{what} is not {HASH_LEN} bytes")))
}

pub(crate) fn seed_of(bytes: &[u8]) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| Error::InvalidArgument("a key seed is 32 bytes"))
}

/// The device set of a live account value, checked against its root.
fn device_set_for(root: &Hash, entries: Vec<DeviceEntry>) -> Result<DeviceSet> {
    if entries.len() > MAX_DEVICE_SET {
        return Err(Error::InvalidArgument("more devices than a set may hold"));
    }
    let set = DeviceSet::new(entries)?;
    if set.root() != *root {
        return Err(Error::InvalidArgument(
            "the devices do not hash to the value's device set root",
        ));
    }
    Ok(set)
}

/// Checks an update's label and value against the profile (a known label
/// kind of the right shape, carrying that kind's value), and a live account
/// value's devices against its root. Returns that device set.
fn check_update(update: &Update) -> Result<Option<DeviceSet>> {
    let no_devices = || match &update.devices {
        None => Ok(None),
        Some(_) => Err(Error::InvalidArgument(
            "devices given for a value without any",
        )),
    };
    match Label::from_bytes(&update.label)? {
        Label::Account { .. } => match AccountValue::from_bytes(&update.value)? {
            AccountValue::Live {
                device_set_root, ..
            } => {
                let list = update.devices.as_ref().ok_or(Error::InvalidArgument(
                    "a live account value needs its devices",
                ))?;
                let entries = list
                    .iter()
                    .map(|b| DeviceEntry::from_bytes(b))
                    .collect::<Result<Vec<_>>>()?;
                device_set_for(&device_set_root, entries).map(Some)
            }
            AccountValue::Closed => no_devices(),
        },
        Label::Handle { .. } | Label::Phone { .. } => {
            MappingValue::from_bytes(&update.value)?;
            no_devices()
        }
        Label::AuditorInstance { .. } => {
            AuditorInstance::from_bytes(&update.value)?;
            no_devices()
        }
    }
}

/// The public half of an Ed25519 seed (the log's signing key, or an
/// auditor's).
pub fn signature_public_key(seed: &[u8]) -> Result<[u8; 32]> {
    Ok(SecretKey::from_seed(&seed_of(seed)?)
        .public_key()
        .to_bytes())
}

/// The public half of a VRF seed.
pub fn vrf_public_key(seed: &[u8]) -> Result<[u8; 32]> {
    Ok(VrfSecretKey::from_seed(&seed_of(seed)?)?
        .public_key()
        .to_bytes())
}

/// A label version: the label and the version.
type VersionKey = (Vec<u8>, u32);

/// The log: its keys, the auditors it signs for, its store, and each account
/// version's device set.
pub struct KtCore {
    pub(crate) store: CacheStore,
    pub(crate) device_sets: BTreeMap<VersionKey, DeviceSet>,
    pending_sets: Vec<(VersionKey, DeviceSet)>,
    log_seed: [u8; 32],
    vrf_seed: [u8; 32],
    log_public: [u8; 32],
    vrf_public: [u8; 32],
    auditors: Vec<Auditor>,
}

impl KtCore {
    /// A log with these key seeds, an empty store and no auditor.
    pub fn new(log_seed: &[u8], vrf_seed: &[u8]) -> Result<Self> {
        let log_seed = seed_of(log_seed)?;
        let vrf_seed = seed_of(vrf_seed)?;
        Ok(KtCore {
            store: CacheStore::default(),
            device_sets: BTreeMap::new(),
            pending_sets: Vec::new(),
            log_public: signature_public_key(&log_seed)?,
            vrf_public: vrf_public_key(&vrf_seed)?,
            log_seed,
            vrf_seed,
            auditors: Vec::new(),
        })
    }

    /// The log's signature public key.
    pub fn log_public_key(&self) -> [u8; 32] {
        self.log_public
    }

    /// The log's VRF public key.
    pub fn vrf_public_key(&self) -> [u8; 32] {
        self.vrf_public
    }

    /// The auditors whose configurations heads are signed under, replacing
    /// the last list. An empty list leaves the log unable to append or
    /// answer until one is set.
    pub fn set_auditors(&mut self, auditors: Vec<Auditor>) -> Result<()> {
        if !auditors.is_empty() {
            Profile::new(self.log_public, self.vrf_public, auditors.clone())?;
        }
        self.auditors = auditors;
        Ok(())
    }

    /// The auditors set.
    pub fn auditors(&self) -> &[Auditor] {
        &self.auditors
    }

    fn profile(&self) -> Result<Profile> {
        Profile::new(self.log_public, self.vrf_public, self.auditors.clone())
    }

    pub(crate) fn prover(&mut self) -> Result<Prover<Borrowed<'_>>> {
        if self.auditors.is_empty() {
            return Err(Error::InvalidArgument(if self.tree_size() == 0 {
                "the log is empty"
            } else {
                "no auditor is configured"
            }));
        }
        let configs = self.profile()?.configurations();
        let log_key = SecretKey::from_seed(&self.log_seed);
        let vrf_key = VrfSecretKey::from_seed(&self.vrf_seed)?;
        Prover::new(Borrowed(&mut self.store), configs, log_key, vrf_key)
    }

    /// The number of entries held.
    pub fn tree_size(&self) -> u64 {
        self.store.mem.entry_count().unwrap_or(0)
    }

    /// The rightmost entry's timestamp.
    pub fn last_timestamp(&self) -> Result<Option<u64>> {
        match self.tree_size() {
            0 => Ok(None),
            n => Ok(Some(self.store.mem.entry(n - 1)?.timestamp)),
        }
    }

    /// Whether an empty entry is due at `now` (milliseconds): the log is
    /// empty or its rightmost entry is a reasonable monitoring window old,
    /// the prover's `heartbeat_due`.
    pub fn heartbeat_due(&self, now: u64) -> Result<bool> {
        Ok(match self.last_timestamp()? {
            None => true,
            Some(last) => now.saturating_sub(last) >= REASONABLE_MONITORING_WINDOW_MS,
        })
    }

    /// Whether a write is staged.
    pub fn has_pending(&self) -> bool {
        self.store.pending.is_some()
    }

    /// Applies stored rows: whole entries, starting at the entry count held,
    /// with every node and version they made. Checks each entry's order, each
    /// node's value, the log tree leaf and each device list's root; refuses
    /// rows for an entry that is not among them. Nothing is applied past the
    /// first refusal, and the entries before it stay.
    pub fn hydrate(&mut self, rows: Rows) -> Result<()> {
        if self.has_pending() {
            return Err(Error::Storage("hydrating while a write is staged".into()));
        }
        let mut entries = rows.entries;
        entries.sort_by_key(|e| e.position);
        let first = self.tree_size();
        let mut batches: BTreeMap<u64, WriteBatch> = BTreeMap::new();
        for (i, row) in entries.into_iter().enumerate() {
            if row.position != first + i as u64 {
                return Err(Error::Storage("stored entries are not contiguous".into()));
            }
            let entry: LogEntry = decode(&row.entry)?;
            if entry.timestamp != row.timestamp {
                return Err(Error::Storage("stored entry timestamp disagrees".into()));
            }
            let update: AuditorUpdate = decode(&row.auditor_update)?;
            let tree_head: TreeHead = decode(&row.tree_head)?;
            if tree_head.tree_size != row.position + 1 {
                return Err(Error::Storage("stored tree head is at another size".into()));
            }
            batches.insert(
                row.position,
                WriteBatch {
                    entry: Some(NewEntry {
                        position: row.position,
                        entry,
                        added: update.added,
                    }),
                    tree_head: Some(tree_head),
                    ..WriteBatch::default()
                },
            );
        }
        for n in rows.log_nodes {
            let subtree = Subtree::new(n.start, n.size)?;
            slot(&mut batches, n.position)?
                .log_nodes
                .push((subtree, hash_of(&n.hash, "a log node")?));
        }
        for n in rows.prefix_nodes {
            let hash = hash_of(&n.hash, "a prefix node's value")?;
            let node = PrefixNode::from_bytes(&n.node)?;
            if node.hash() != hash {
                return Err(Error::Storage(
                    "a stored prefix node has another value".into(),
                ));
            }
            slot(&mut batches, n.position)?
                .prefix_nodes
                .push((hash, node));
        }
        let mut versions = rows.versions;
        versions.sort_by_key(|v| (v.position, v.version));
        let mut sets: BTreeMap<u64, Vec<(VersionKey, DeviceSet)>> = BTreeMap::new();
        for v in versions {
            if let Some(list) = &v.devices {
                let root = match AccountValue::from_bytes(&v.value) {
                    Ok(AccountValue::Live {
                        device_set_root, ..
                    }) => device_set_root,
                    _ => {
                        return Err(Error::Storage(
                            "a device list stored with a value that has none".into(),
                        ))
                    }
                };
                let list: DeviceList = decode(list)?;
                let set = device_set_for(&root, list.entries)
                    .map_err(|_| Error::Storage("a stored device list disagrees".into()))?;
                sets.entry(v.position)
                    .or_default()
                    .push(((v.label.clone(), v.version), set));
            }
            let record = VersionRecord {
                opening: v
                    .opening
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Decode("an opening is not 16 bytes".into()))?,
                vrf_output: hash_of(&v.vrf_output, "a VRF output")?,
                commitment: hash_of(&v.commitment, "a commitment")?,
                value: UpdateValue { value: v.value },
                label: v.label,
                version: v.version,
                position: v.position,
            };
            slot(&mut batches, v.position)?.versions.push(record);
        }
        for (position, batch) in batches {
            let leaf = batch
                .entry
                .as_ref()
                .map(|e| leaf_hash(&e.entry))
                .transpose()?;
            let stored_leaf = batch
                .log_nodes
                .iter()
                .find(|(s, _)| *s == Subtree::leaf(position))
                .map(|(_, v)| *v);
            if leaf.is_none() || leaf != stored_leaf {
                return Err(Error::Storage(
                    "a stored entry's log tree leaf disagrees".into(),
                ));
            }
            let live_accounts = batch
                .versions
                .iter()
                .filter(|v| {
                    matches!(
                        AccountValue::from_bytes(&v.value.value),
                        Ok(AccountValue::Live { .. })
                    ) && matches!(Label::from_bytes(&v.label), Ok(Label::Account { .. }))
                })
                .count();
            let these = sets.remove(&position).unwrap_or_default();
            if these.len() != live_accounts {
                return Err(Error::Storage(
                    "a live account version is stored without its devices".into(),
                ));
            }
            self.store.apply_mem(batch)?;
            self.device_sets.extend(these);
        }
        Ok(())
    }

    /// Keeps an auditor head the host already stored, after the prover's
    /// checks (a configured auditor, a size the log has, its timestamp, its
    /// signature, not older than the one kept). `false` when it is older.
    pub fn keep_auditor_head(&mut self, bytes: &[u8]) -> Result<bool> {
        if self.has_pending() {
            return Err(Error::Storage("a write is staged".into()));
        }
        let head: KeyedAuditorTreeHead = decode(bytes)?;
        let kept_newer = self.store.mem.auditor_heads()?.iter().any(|k| {
            k.auditor_public_key == head.auditor_public_key
                && k.auditor_tree_head.tree_size > head.auditor_tree_head.tree_size
        });
        if kept_newer {
            return Ok(false);
        }
        self.prover()?.add_auditor_head(head)?;
        Ok(true)
    }

    /// Stages an auditor head to persist: checked as
    /// [`KtCore::keep_auditor_head`] checks, applied on [`KtCore::commit`].
    pub fn stage_auditor_head(&mut self, bytes: &[u8]) -> Result<KeyedAuditorTreeHead> {
        let head: KeyedAuditorTreeHead = decode(bytes)?;
        self.staged(|p| p.add_auditor_head(head.clone()))?;
        Ok(head)
    }

    /// Stages a head an outside auditor submitted (the `AuditHead` body of
    /// docs/transparency.md §Outside auditors): decoded as
    /// [`AuditHead::from_bytes`] decodes it (at most 512 bytes, this
    /// `config_version`, a 32-byte key and a 64-byte signature), then
    /// checked as [`KtCore::stage_auditor_head`] checks a head; applied on
    /// [`KtCore::commit`]. A head the same size as the one kept is staged
    /// again, so the host decides whether a byte-identical one is new.
    pub fn stage_audit_head(&mut self, bytes: &[u8]) -> Result<KeyedAuditorTreeHead> {
        let head = AuditHead::from_bytes(bytes)?.head;
        self.staged(|p| p.add_auditor_head(head.clone()))?;
        Ok(head)
    }

    /// The `AuditFeed` (docs/transparency.md §Outside auditors) for the auditor
    /// `auditor_key`: the entries from `from`, at most `limit` (1 to
    /// [`AUDIT_FEED_MAX_ENTRIES`]) of them and [`AUDIT_FEED_MAX_BYTES`] in
    /// all (a first entry is always served whole). Each carries the entry,
    /// its `AuditorUpdate` and the log's signature for `auditor_key` taken
    /// from the tree head signed when the entry was appended, empty where
    /// that head has none (an entry from before the key was signed for).
    /// From past the log: no entries, and the log's size.
    pub fn audit_feed(&mut self, auditor_key: &[u8], from: u64, limit: u64) -> Result<Vec<u8>> {
        self.audit_feed_within(auditor_key, from, limit, AUDIT_FEED_MAX_BYTES)
    }

    /// [`KtCore::audit_feed`] under a byte cap of `max_bytes` (the tests'
    /// way to reach it without megabytes of entries).
    fn audit_feed_within(
        &mut self,
        auditor_key: &[u8],
        from: u64,
        limit: u64,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        if auditor_key.len() != PUBLIC_KEY_LEN {
            return Err(Error::InvalidArgument("an auditor key is 32 bytes"));
        }
        if limit == 0 || limit > AUDIT_FEED_MAX_ENTRIES as u64 {
            return Err(Error::InvalidArgument("a feed takes 1 to 256 entries"));
        }
        let n = self.tree_size();
        let mut feed = AuditFeed {
            config_version: CONFIG_VERSION,
            tree_size: n,
            entries: Vec::new(),
        };
        if from >= n {
            return feed.to_bytes();
        }
        let end = n.min(from.saturating_add(limit));
        let signatures = (from..end)
            .map(|p| {
                let head = usize::try_from(p)
                    .ok()
                    .and_then(|i| self.store.heads.get(i))
                    .ok_or_else(|| Error::Storage("an entry without its tree head".into()))?;
                Ok(head
                    .signatures
                    .iter()
                    .find(|s| s.auditor_public_key == auditor_key)
                    .map(|s| s.signature.clone())
                    .unwrap_or_default())
            })
            .collect::<Result<Vec<_>>>()?;
        let mut size = encode(&feed)?.len();
        let prover = self.prover()?;
        for (position, log_signature) in (from..end).zip(signatures) {
            let e = AuditEntry {
                position,
                entry: prover.store().entry(position)?,
                update: prover.auditor_update(position)?,
                log_signature,
            };
            let len = encode(&e)?.len();
            if !feed.entries.is_empty() && size + len > max_bytes {
                break;
            }
            size += len;
            feed.entries.push(e);
        }
        feed.to_bytes()
    }

    fn staged<T>(&mut self, f: impl FnOnce(&mut Prover<Borrowed<'_>>) -> Result<T>) -> Result<T> {
        if self.has_pending() {
            return Err(Error::Storage("a write is already staged".into()));
        }
        self.store.staging = true;
        let out = self.prover().and_then(|mut p| f(&mut p));
        self.store.staging = false;
        if out.is_err() {
            self.store.pending = None;
        }
        out
    }

    /// Stages one entry at `timestamp` holding `updates`, each checked
    /// against the profile; empty is a heartbeat. Returns the rows to
    /// persist; nothing changes until [`KtCore::commit`].
    pub fn stage_append(&mut self, timestamp: u64, updates: Vec<Update>) -> Result<Staged> {
        let mut list = Vec::with_capacity(updates.len());
        let mut sets = Vec::with_capacity(updates.len());
        for u in updates {
            sets.push(check_update(&u)?);
            list.push(LabelUpdate {
                opening: u
                    .opening
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::InvalidArgument("an opening is 16 bytes"))?,
                value: UpdateValue { value: u.value },
                label: u.label,
            });
        }
        let appended = self.staged(|p| p.append(timestamp, &list))?;
        // Past this point the write is staged: anything that fails before
        // the rows are handed out drops it, or every later append (and every
        // refresh) would find "a write is already staged" while the host,
        // never handed the rows, has nothing to discard (2026-11-23: an
        // entry of more than 255 updates failed to encode its auditor update
        // here and wedged the prod drain).
        match self.rows_for(&list, sets, &appended) {
            Ok((rows, pending_sets)) => {
                self.pending_sets = pending_sets;
                Ok(Staged {
                    position: appended.position,
                    versions_assigned: appended.versions,
                    rows,
                })
            }
            Err(err) => {
                self.discard();
                Err(err)
            }
        }
    }

    /// The staged batch's rows, and the device sets to keep on commit.
    fn rows_for(
        &self,
        list: &[LabelUpdate],
        sets: Vec<Option<DeviceSet>>,
        appended: &Appended,
    ) -> Result<(Rows, Vec<(VersionKey, DeviceSet)>)> {
        let batch = self
            .store
            .pending
            .as_ref()
            .ok_or_else(|| Error::Storage("the append staged nothing".into()))?;
        let mut rows = rows_of(batch, &appended.auditor_update)?;
        let mut pending_sets = Vec::new();
        for ((u, set), version) in list.iter().zip(sets).zip(&appended.versions) {
            let Some(set) = set else { continue };
            let encoded = encode(&DeviceList {
                entries: set.entries().to_vec(),
            })?;
            if let Some(row) = rows
                .versions
                .iter_mut()
                .find(|r| r.label == u.label && r.version == *version)
            {
                row.devices = Some(encoded);
            }
            pending_sets.push(((u.label.clone(), *version), set));
        }
        Ok((rows, pending_sets))
    }

    /// Applies the staged write: the host persisted it.
    pub fn commit(&mut self) -> Result<()> {
        let batch = self
            .store
            .pending
            .take()
            .ok_or_else(|| Error::Storage("nothing is staged".into()))?;
        self.store.apply_mem(batch)?;
        self.device_sets
            .extend(std::mem::take(&mut self.pending_sets));
        Ok(())
    }

    /// Drops the staged write: the host did not persist it.
    pub fn discard(&mut self) {
        self.store.pending = None;
        self.pending_sets.clear();
    }

    /// The log tree's root at `size` entries.
    pub fn root(&mut self, size: u64) -> Result<Hash> {
        self.prover()?.root(size)
    }

    /// The signed head over every entry held.
    pub fn tree_head(&mut self) -> Result<Vec<u8>> {
        encode(&self.prover()?.tree_head()?)
    }

    /// Every distinguished entry, in position order.
    pub fn distinguished_entries(&mut self) -> Result<Vec<u64>> {
        if self.tree_size() == 0 {
            return Ok(Vec::new());
        }
        self.prover()?.distinguished_entries()
    }

    /// The device set stored with `label`'s `version`.
    pub(crate) fn device_set(&self, label: &[u8], version: u32) -> Option<&DeviceSet> {
        self.device_sets.get(&(label.to_vec(), version))
    }

    /// An auditor head over every entry held, signed with `auditor_seed` for
    /// an auditor starting at `start_pos`: the development stand-in auditor
    /// and the tests. The auditor must be one of the configured ones for the
    /// log to keep the head.
    pub fn sign_auditor_head(&mut self, auditor_seed: &[u8], start_pos: u64) -> Result<Vec<u8>> {
        let key = SecretKey::from_seed(&seed_of(auditor_seed)?);
        let auditor = Auditor {
            public_key: key.public_key().to_bytes(),
            start_pos,
        };
        let n = self.tree_size();
        if n == 0 {
            return Err(Error::InvalidArgument("the log is empty"));
        }
        let timestamp = self.store.mem.entry(n - 1)?.timestamp;
        let root = self.root(n)?;
        let config =
            Profile::new(self.log_public, self.vrf_public, vec![auditor])?.configuration(&auditor);
        let head = sign_auditor_tree_head(&key, &config, timestamp, n, &root)?;
        encode(&KeyedAuditorTreeHead {
            auditor_public_key: auditor.public_key.to_vec(),
            auditor_tree_head: head,
        })
    }
}

/// The rows of a staged batch.
fn rows_of(batch: &WriteBatch, update: &AuditorUpdate) -> Result<Rows> {
    let new = batch
        .entry
        .as_ref()
        .ok_or_else(|| Error::Storage("an append without an entry".into()))?;
    let head = batch
        .tree_head
        .as_ref()
        .ok_or_else(|| Error::Storage("an append without a tree head".into()))?;
    let position = new.position;
    Ok(Rows {
        entries: vec![EntryRow {
            position,
            timestamp: new.entry.timestamp,
            entry: encode(&new.entry)?,
            auditor_update: encode(update)?,
            tree_head: encode(head)?,
        }],
        log_nodes: batch
            .log_nodes
            .iter()
            .map(|(s, h)| LogNodeRow {
                start: s.start,
                size: s.size,
                hash: h.to_vec(),
                position,
            })
            .collect(),
        prefix_nodes: batch
            .prefix_nodes
            .iter()
            .map(|(h, n)| PrefixNodeRow {
                hash: h.to_vec(),
                node: n.to_bytes(),
                position,
            })
            .collect(),
        versions: batch
            .versions
            .iter()
            .map(|v| VersionRow {
                label: v.label.clone(),
                version: v.version,
                position: v.position,
                opening: v.opening.to_vec(),
                value: v.value.value.clone(),
                vrf_output: v.vrf_output.to_vec(),
                commitment: v.commitment.to_vec(),
                devices: None,
            })
            .collect(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use peachy_keytrans::profile::params::DAY_MS;

    pub const LOG_SEED: [u8; 32] = [0x10; 32];
    pub const VRF_SEED: [u8; 32] = [0x20; 32];
    pub const AUDITOR_SEED: [u8; 32] = [0x30; 32];

    pub fn auditor() -> Auditor {
        Auditor {
            public_key: signature_public_key(&AUDITOR_SEED).unwrap(),
            start_pos: 0,
        }
    }

    pub fn log() -> KtCore {
        let mut log = KtCore::new(&LOG_SEED, &VRF_SEED).unwrap();
        log.set_auditors(vec![auditor()]).unwrap();
        log
    }

    pub fn device(i: u8) -> DeviceEntry {
        DeviceEntry {
            device_id: format!("device-{i}").into_bytes(),
            device_key: [i; 32],
            account_sig: [i; 64],
        }
    }

    pub fn account_label(i: u8) -> Vec<u8> {
        let mut label = vec![0x61];
        label.extend_from_slice(&[i; 16]);
        label
    }

    /// Account `i` with the devices `devices`, its key `[i; 32]`.
    pub fn account(i: u8, devices: &[u8]) -> Update {
        let entries: Vec<DeviceEntry> = devices.iter().map(|d| device(*d)).collect();
        let set = DeviceSet::new(entries.clone()).unwrap();
        Update {
            label: account_label(i),
            value: AccountValue::Live {
                account_identity_key: [i; 32],
                device_set_root: set.root(),
            }
            .to_bytes(),
            opening: vec![i; 16],
            devices: Some(entries.iter().map(|e| e.to_bytes().unwrap()).collect()),
        }
    }

    pub fn append(log: &mut KtCore, t: u64, updates: Vec<Update>) -> Rows {
        let staged = log.stage_append(t, updates).unwrap();
        log.commit().unwrap();
        staged.rows
    }

    pub fn merge(into: &mut Rows, rows: Rows) {
        into.entries.extend(rows.entries);
        into.log_nodes.extend(rows.log_nodes);
        into.prefix_nodes.extend(rows.prefix_nodes);
        into.versions.extend(rows.versions);
    }

    #[test]
    fn a_staged_append_changes_nothing_until_committed() {
        let mut log = log();
        let staged = log.stage_append(1_000, vec![account(1, &[1])]).unwrap();
        assert_eq!(staged.position, 0);
        assert!(staged.rows.versions[0].devices.is_some());
        assert_eq!(log.tree_size(), 0);
        assert!(
            log.stage_append(1_001, vec![]).is_err(),
            "one write at a time"
        );
        log.discard();
        assert_eq!(log.tree_size(), 0);
        assert!(log.device_set(&account_label(1), 0).is_none());
        let again = log.stage_append(1_000, vec![account(1, &[1])]).unwrap();
        assert_eq!(again.position, 0);
        log.commit().unwrap();
        assert_eq!(log.tree_size(), 1);
        assert!(log.device_set(&account_label(1), 0).is_some());
        assert!(log.commit().is_err());
    }

    #[test]
    fn rows_rehydrate_to_the_same_log() {
        let mut a = log();
        let mut all = Rows::default();
        merge(
            &mut all,
            append(&mut a, 1_000, vec![account(1, &[1, 2]), account(2, &[3])]),
        );
        merge(&mut all, append(&mut a, 2_000, vec![]));
        merge(&mut all, append(&mut a, 3_000, vec![account(1, &[1])]));
        merge(
            &mut all,
            append(&mut a, 3_000 + DAY_MS, vec![account(3, &[])]),
        );

        let mut b = log();
        b.hydrate(all.clone()).unwrap();
        assert_eq!(b.tree_size(), 4);
        assert_eq!(a.tree_head().unwrap(), b.tree_head().unwrap());
        assert_eq!(a.root(3).unwrap(), b.root(3).unwrap());
        assert_eq!(b.device_sets.len(), 4);
        assert_eq!(
            b.device_set(&account_label(1), 0).unwrap().entries().len(),
            2
        );

        // Incrementally: the first two entries, then the rest.
        let mut c = log();
        let (head, tail): (Vec<_>, Vec<_>) =
            all.entries.iter().cloned().partition(|e| e.position < 2);
        let part = |rows: &Rows, keep: &dyn Fn(u64) -> bool, entries: Vec<EntryRow>| Rows {
            entries,
            log_nodes: rows
                .log_nodes
                .iter()
                .filter(|r| keep(r.position))
                .cloned()
                .collect(),
            prefix_nodes: rows
                .prefix_nodes
                .iter()
                .filter(|r| keep(r.position))
                .cloned()
                .collect(),
            versions: rows
                .versions
                .iter()
                .filter(|r| keep(r.position))
                .cloned()
                .collect(),
        };
        c.hydrate(part(&all, &|p| p < 2, head)).unwrap();
        assert_eq!(c.tree_size(), 2);
        c.hydrate(part(&all, &|p| p >= 2, tail)).unwrap();
        assert_eq!(c.tree_head().unwrap(), a.tree_head().unwrap());
        // Then it appends where the original would.
        let next_a = a
            .stage_append(5_000 + DAY_MS, vec![account(4, &[4])])
            .unwrap();
        let next_c = c
            .stage_append(5_000 + DAY_MS, vec![account(4, &[4])])
            .unwrap();
        assert_eq!(next_a.rows, next_c.rows);
    }

    #[test]
    fn hydrate_refuses_gaps_and_tampered_rows() {
        let mut a = log();
        let first = append(&mut a, 1_000, vec![account(1, &[1])]);
        let second = append(&mut a, 2_000, vec![account(2, &[2])]);
        let mut b = log();
        assert!(b.hydrate(second.clone()).is_err(), "entry 1 before entry 0");
        let mut bad = first.clone();
        bad.prefix_nodes[0].node[1] ^= 1;
        assert!(log().hydrate(bad).is_err());
        let mut orphan = first.clone();
        orphan.versions[0].position = 7;
        assert!(log().hydrate(orphan).is_err());
        let mut no_devices = first.clone();
        no_devices.versions[0].devices = None;
        assert!(log().hydrate(no_devices).is_err());
        let mut other_devices = first.clone();
        other_devices.versions[0].devices = Some(
            encode(&DeviceList {
                entries: vec![device(9)],
            })
            .unwrap(),
        );
        assert!(log().hydrate(other_devices).is_err());
        b.hydrate(first).unwrap();
        b.hydrate(second).unwrap();
        assert_eq!(b.tree_size(), 2);
    }

    /// A handle label `h<i>` held by actor `i`.
    fn handle_update(i: u16) -> Update {
        let mut label = vec![0x68];
        label.extend_from_slice(format!("h{i}").as_bytes());
        let mut actor = [0u8; 16];
        actor[..2].copy_from_slice(&i.to_be_bytes());
        Update {
            label,
            value: MappingValue {
                actor_id: Some(actor),
            }
            .to_bytes(),
            opening: vec![7; 16],
            devices: None,
        }
    }

    /// The prod drain of 2026-11-23: an entry of more than 255 updates
    /// stages (the prover bounds `added` at 2^16-1), then its auditor
    /// update cannot encode (`PrefixProof.results<0..2^8-1>`). The failure
    /// must leave nothing staged, or every later append is refused.
    #[test]
    fn an_entry_that_cannot_encode_leaves_nothing_staged() {
        let mut log = log();
        let over: Vec<Update> = (0..256).map(handle_update).collect();
        let err = log.stage_append(1_000, over).unwrap_err();
        assert!(
            err.to_string().contains("length prefixes"),
            "the auditor update's search count overflows: {err}"
        );
        assert!(!log.has_pending(), "the failed append is dropped");
        assert_eq!(log.tree_size(), 0);
        // The next append goes ahead, and 255 updates fit one entry.
        let fits: Vec<Update> = (0..255).map(handle_update).collect();
        let staged = log.stage_append(1_000, fits).unwrap();
        assert_eq!(staged.versions_assigned.len(), 255);
        log.commit().unwrap();
        assert_eq!(log.tree_size(), 1);
    }

    #[test]
    fn updates_are_checked_against_the_profile() {
        let mut log = log();
        let good = account(1, &[1]);
        let with = |f: &dyn Fn(&mut Update)| {
            let mut u = good.clone();
            f(&mut u);
            u
        };
        for bad in [
            with(&|u| u.value = vec![9]),
            with(&|u| u.label = b"zz".to_vec()),
            with(&|u| u.opening = vec![1; 3]),
            with(&|u| u.devices = None),
            with(&|u| u.devices = Some(vec![device(2).to_bytes().unwrap()])),
        ] {
            assert!(log.stage_append(1, vec![bad]).is_err());
            assert!(!log.has_pending());
        }
        let mut handle = vec![0x68];
        handle.extend_from_slice(b"ada");
        let released = MappingValue { actor_id: None }.to_bytes();
        let mut mapping = Update {
            label: handle,
            value: released,
            opening: vec![1; 16],
            devices: Some(Vec::new()),
        };
        assert!(log.stage_append(1, vec![mapping.clone()]).is_err());
        mapping.devices = None;
        log.stage_append(1, vec![mapping]).unwrap();
    }

    #[test]
    fn auditor_heads_are_checked_and_kept() {
        let mut log = log();
        append(&mut log, 1_000, vec![account(1, &[1])]);
        let head = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        append(&mut log, 2_000, vec![account(2, &[2])]);
        log.stage_auditor_head(&head).unwrap();
        log.commit().unwrap();
        let newer = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        assert!(log.keep_auditor_head(&newer).unwrap());
        assert!(
            !log.keep_auditor_head(&head).unwrap(),
            "older than the one kept"
        );
        // Another auditor's head is refused.
        let stranger = log.sign_auditor_head(&[0x31; 32], 0).unwrap();
        assert!(log.keep_auditor_head(&stranger).is_err());
    }

    fn audit_head(keyed: &[u8]) -> Vec<u8> {
        AuditHead {
            config_version: CONFIG_VERSION,
            head: decode(keyed).unwrap(),
        }
        .to_bytes()
        .unwrap()
    }

    fn refusal(log: &mut KtCore, bytes: &[u8]) -> &'static str {
        let err = log.stage_audit_head(bytes).unwrap_err();
        assert!(!log.has_pending(), "a refused head stages nothing");
        crate::audit_head_refusal(&err)
    }

    #[test]
    fn the_audit_feed_carries_each_entry_and_the_signature_made_when_it_was_appended() {
        let other = [0x33; 32];
        let other_key = signature_public_key(&other).unwrap();
        let mut log = log();
        let mut rows = Rows::default();
        merge(&mut rows, append(&mut log, 1_000, vec![account(1, &[1])]));
        merge(&mut rows, append(&mut log, 2_000, vec![]));
        log.set_auditors(vec![
            auditor(),
            Auditor {
                public_key: other_key,
                start_pos: 0,
            },
        ])
        .unwrap();
        merge(&mut rows, append(&mut log, 3_000, vec![account(2, &[2])]));
        merge(&mut rows, append(&mut log, 4_000, vec![]));

        let feed = AuditFeed::from_bytes(&log.audit_feed(&other_key, 0, 256).unwrap()).unwrap();
        assert_eq!(feed.tree_size, 4);
        assert_eq!(feed.entries.len(), 4);
        for (e, row) in feed.entries.iter().zip(&rows.entries) {
            assert_eq!(e.position, row.position);
            assert_eq!(encode(&e.entry).unwrap(), row.entry, "the stored entry");
            assert_eq!(
                encode(&e.update).unwrap(),
                row.auditor_update,
                "the stored update, byte for byte"
            );
            let head: TreeHead = decode(&row.tree_head).unwrap();
            let stored = head
                .signatures
                .iter()
                .find(|s| s.auditor_public_key == other_key)
                .map(|s| s.signature.clone())
                .unwrap_or_default();
            assert_eq!(e.log_signature, stored);
        }
        assert!(feed.entries[0].log_signature.is_empty(), "before the key");
        assert!(feed.entries[1].log_signature.is_empty(), "before the key");
        assert_eq!(feed.entries[2].log_signature.len(), 64, "after it");

        // The first auditor was signed for throughout.
        let first =
            AuditFeed::from_bytes(&log.audit_feed(&auditor().public_key, 1, 2).unwrap()).unwrap();
        assert_eq!(
            first.entries.iter().map(|e| e.position).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(first.entries.iter().all(|e| e.log_signature.len() == 64));

        // Past the log: nothing, and the log's size.
        let past = AuditFeed::from_bytes(&log.audit_feed(&other_key, 9, 64).unwrap()).unwrap();
        assert_eq!((past.tree_size, past.entries.len()), (4, 0));

        // A copy hydrated from the rows serves the same bytes.
        let mut copy = KtCore::new(&LOG_SEED, &VRF_SEED).unwrap();
        copy.set_auditors(log.auditors().to_vec()).unwrap();
        copy.hydrate(rows).unwrap();
        assert_eq!(
            copy.audit_feed(&other_key, 0, 256).unwrap(),
            log.audit_feed(&other_key, 0, 256).unwrap()
        );

        // The byte cap: whole entries up to it, never fewer than one.
        let all = log.audit_feed(&other_key, 0, 256).unwrap();
        let first_two = AuditFeed::from_bytes(&log.audit_feed(&other_key, 0, 2).unwrap())
            .unwrap()
            .to_bytes()
            .unwrap()
            .len();
        let capped = AuditFeed::from_bytes(
            &log.audit_feed_within(&other_key, 0, 256, first_two)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(capped.entries.len(), 2, "exactly the entries that fit");
        assert!(all.len() > first_two);
        let tiny =
            AuditFeed::from_bytes(&log.audit_feed_within(&other_key, 1, 256, 1).unwrap()).unwrap();
        assert_eq!(
            tiny.entries.iter().map(|e| e.position).collect::<Vec<_>>(),
            vec![1],
            "one entry is always served whole"
        );

        assert!(log.audit_feed(&other_key, 0, 0).is_err());
        assert!(log.audit_feed(&other_key, 0, 257).is_err());
        assert!(log.audit_feed(&other_key[..31], 0, 1).is_err());
        let empty = KtCore::new(&LOG_SEED, &VRF_SEED)
            .unwrap()
            .audit_feed(&other_key, 0, 1)
            .unwrap();
        let empty = AuditFeed::from_bytes(&empty).unwrap();
        assert_eq!((empty.tree_size, empty.entries.len()), (0, 0));
    }

    #[test]
    fn a_submitted_head_is_kept_or_refused_with_the_doors_code() {
        let mut log = log();
        append(&mut log, 1_000, vec![account(1, &[1])]);
        let older = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        append(&mut log, 2_000, vec![]);
        let keyed = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        let good = audit_head(&keyed);

        let mut bytes = good.clone();
        bytes.push(0);
        assert_eq!(refusal(&mut log, &bytes), "malformed", "a trailing byte");
        assert_eq!(
            refusal(&mut log, &good[..good.len() - 1]),
            "malformed",
            "truncated"
        );
        let mut bytes = good.clone();
        bytes[3] = 2;
        assert_eq!(refusal(&mut log, &bytes), "malformed", "another version");

        let stranger = audit_head(&log.sign_auditor_head(&[0x31; 32], 0).unwrap());
        assert_eq!(refusal(&mut log, &stranger), "not_your_key");

        let mut head: KeyedAuditorTreeHead = decode(&keyed).unwrap();
        head.auditor_tree_head.timestamp += 1;
        assert_eq!(
            refusal(&mut log, &audit_head(&encode(&head).unwrap())),
            "wrong_timestamp"
        );
        let mut head: KeyedAuditorTreeHead = decode(&keyed).unwrap();
        head.auditor_tree_head.tree_size = 3;
        assert_eq!(
            refusal(&mut log, &audit_head(&encode(&head).unwrap())),
            "outside_log"
        );
        head.auditor_tree_head.tree_size = 0;
        assert_eq!(
            refusal(&mut log, &audit_head(&encode(&head).unwrap())),
            "outside_log"
        );
        let mut head: KeyedAuditorTreeHead = decode(&keyed).unwrap();
        head.auditor_tree_head.signature[0] ^= 1;
        assert_eq!(
            refusal(&mut log, &audit_head(&encode(&head).unwrap())),
            "bad_signature"
        );

        let kept = log.stage_audit_head(&good).unwrap();
        assert_eq!(kept.auditor_tree_head.tree_size, 2);
        log.commit().unwrap();
        assert_eq!(refusal(&mut log, &audit_head(&older)), "stale");
        // The same head again is staged again: the host answers it as kept.
        log.stage_audit_head(&good).unwrap();
        log.discard();

        let mut bare = KtCore::new(&LOG_SEED, &VRF_SEED).unwrap();
        assert_eq!(refusal(&mut bare, &good), "outside_log", "an empty log");
    }

    #[test]
    fn heartbeats_fall_due_a_window_after_the_last_entry() {
        let bare = KtCore::new(&LOG_SEED, &VRF_SEED).unwrap();
        assert!(bare.heartbeat_due(0).unwrap());
        let mut log = log();
        append(&mut log, 1_000, vec![]);
        assert!(!log.heartbeat_due(1_000 + DAY_MS - 1).unwrap());
        assert!(log.heartbeat_due(1_000 + DAY_MS).unwrap());
    }
}

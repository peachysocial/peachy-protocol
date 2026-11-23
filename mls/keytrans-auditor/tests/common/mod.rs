// SPDX-License-Identifier: MIT
//! An in-process log behind the three audit doors, a clock the tests move,
//! and a directory per test. No network.
//!
//! The log is `peachy_keytrans`'s own prover over memory, with the profile's
//! real parameters: one house auditor from the start, and the keys a test
//! registers, each signed for from the next entry on, as the log does.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use peachy_keytrans::auditor::Auditor;
use peachy_keytrans::codec::encode;
use peachy_keytrans::profile::audit::{AuditEntry, AuditFeed, AuditHead};
use peachy_keytrans::profile::params::{Auditor as ProfileAuditor, Profile, CONFIG_VERSION};
use peachy_keytrans::prover::{LabelUpdate, MemoryStore, Prover, Storage};
use peachy_keytrans::suite::SecretKey;
use peachy_keytrans::vrf::VrfSecretKey;
use peachy_keytrans::wire::{Configuration, KeyedAuditorTreeHead, TreeHead, UpdateValue};
use peachy_kt_auditor::api::{ApiError, LogApi, Submitted};
use peachy_kt_auditor::clock::Clock;
use peachy_kt_auditor::config::Config;
use peachy_kt_auditor::store::Published;

/// When the fake log's history starts (ms).
pub const T0: u64 = 1_800_000_000_000;
pub const HOUR: u64 = 3_600_000;
pub const DAY: u64 = 24 * HOUR;

pub const LOG_SEED: [u8; 32] = [1; 32];
pub const VRF_SEED: [u8; 32] = [2; 32];
pub const HOUSE_SEED: [u8; 32] = [3; 32];
/// The auditor under test.
pub const SEED: [u8; 32] = [7; 32];
/// Its second key, in a rotation.
pub const SECOND_SEED: [u8; 32] = [8; 32];
/// Another auditor.
pub const PEER_SEED: [u8; 32] = [9; 32];

pub fn key_of(seed: &[u8; 32]) -> [u8; 32] {
    SecretKey::from_seed(seed).public_key().to_bytes()
}

pub fn log_key() -> [u8; 32] {
    key_of(&LOG_SEED)
}

pub fn vrf_key() -> [u8; 32] {
    VrfSecretKey::from_seed(&VRF_SEED)
        .unwrap()
        .public_key()
        .to_bytes()
}

/// The configuration `key` signs under, with the profile's parameters.
pub fn config_for(key: &[u8; 32]) -> Configuration {
    let a = ProfileAuditor {
        public_key: *key,
        start_pos: 0,
    };
    Profile::new(log_key(), vrf_key(), vec![a])
        .unwrap()
        .configuration(&a)
}

/// The log.
pub struct FakeLog {
    pub prover: Prover<MemoryStore>,
    /// The tree head signed at each append, by position.
    pub heads: Vec<TreeHead>,
    /// Every configured auditor key, the house's first.
    pub auditors: Vec<[u8; 32]>,
    /// The first position signed for each registered key.
    pub first_signed: HashMap<[u8; 32], u64>,
    /// The last entry's timestamp.
    pub now: u64,
    counter: u64,
}

impl FakeLog {
    pub fn new() -> FakeLog {
        let auditors = vec![key_of(&HOUSE_SEED)];
        let prover = Prover::new(
            MemoryStore::new(),
            auditors.iter().map(config_for).collect(),
            SecretKey::from_seed(&LOG_SEED),
            VrfSecretKey::from_seed(&VRF_SEED).unwrap(),
        )
        .unwrap();
        FakeLog {
            prover,
            heads: Vec::new(),
            auditors,
            first_signed: HashMap::new(),
            now: T0,
            counter: 0,
        }
    }

    fn rebuild(&mut self, store: MemoryStore) {
        self.prover = Prover::new(
            store,
            self.auditors.iter().map(config_for).collect(),
            SecretKey::from_seed(&LOG_SEED),
            VrfSecretKey::from_seed(&VRF_SEED).unwrap(),
        )
        .unwrap();
    }

    /// Signs for `key` from the next entry on.
    pub fn register(&mut self, key: [u8; 32]) {
        self.auditors.push(key);
        self.first_signed.insert(key, self.size());
        let store = std::mem::take(self.prover.store_mut());
        self.rebuild(store);
    }

    /// The same history, from here on its own.
    pub fn fork(&self) -> FakeLog {
        let mut f = FakeLog {
            prover: Prover::new(
                MemoryStore::new(),
                vec![config_for(&key_of(&HOUSE_SEED))],
                SecretKey::from_seed(&LOG_SEED),
                VrfSecretKey::from_seed(&VRF_SEED).unwrap(),
            )
            .unwrap(),
            heads: self.heads.clone(),
            auditors: self.auditors.clone(),
            first_signed: self.first_signed.clone(),
            now: self.now,
            counter: self.counter,
        };
        f.rebuild(self.prover.store().clone());
        f
    }

    pub fn size(&self) -> u64 {
        self.prover.tree_size().unwrap()
    }

    /// Appends an entry at `ts` with a new version of each label `tag-i`.
    pub fn append_at(&mut self, ts: u64, tag: &str, labels: &[u64]) -> u64 {
        let updates: Vec<LabelUpdate> = labels
            .iter()
            .map(|i| {
                self.counter += 1;
                let mut opening = [0u8; 16];
                opening[..8].copy_from_slice(&self.counter.to_be_bytes());
                LabelUpdate {
                    label: format!("{tag}-{i}").into_bytes(),
                    value: UpdateValue {
                        value: format!("value-{}", self.counter).into_bytes(),
                    },
                    opening,
                }
            })
            .collect();
        let a = self.prover.append(ts, &updates).unwrap();
        self.heads.push(a.tree_head);
        self.now = ts;
        a.position
    }

    /// Appends `n` entries a second apart, one label each.
    pub fn append_n(&mut self, n: u64, tag: &str) {
        for _ in 0..n {
            let i = self.counter;
            let ts = self.now + 1000;
            self.append_at(ts, tag, &[i]);
        }
    }

    /// The feed for `key` from `from`.
    pub fn feed(&self, key: &[u8; 32], from: u64, limit: usize) -> AuditFeed {
        let n = self.size();
        let end = n.min(from.saturating_add(limit as u64));
        let entries = (from.min(n)..end)
            .map(|p| AuditEntry {
                position: p,
                entry: self.prover.store().entry(p).unwrap(),
                update: self.prover.auditor_update(p).unwrap(),
                log_signature: self.heads[p as usize]
                    .signatures
                    .iter()
                    .find(|s| s.auditor_public_key == key)
                    .map(|s| s.signature.clone())
                    .unwrap_or_default(),
            })
            .collect();
        AuditFeed {
            config_version: CONFIG_VERSION,
            tree_size: n,
            entries,
        }
    }

    /// The head the log keeps for `key`.
    pub fn kept(&self, key: &[u8; 32]) -> Option<KeyedAuditorTreeHead> {
        self.prover
            .store()
            .auditor_heads()
            .unwrap()
            .into_iter()
            .find(|h| h.auditor_public_key == key)
    }

    /// The head door's judgment.
    pub fn keep(&mut self, head: KeyedAuditorTreeHead) -> Submitted {
        if self.kept(&head.auditor_public_key.clone().try_into().unwrap()) == Some(head.clone()) {
            return Submitted::Kept;
        }
        match self.prover.add_auditor_head(head) {
            Ok(()) => Submitted::Kept,
            Err(e) => {
                let m = e.to_string();
                let code = if m.contains("unknown auditor") {
                    "not_your_key"
                } else if m.contains("outside the log") {
                    "outside_log"
                } else if m.contains("wrong timestamp") {
                    "wrong_timestamp"
                } else if m.contains("older than") {
                    "stale"
                } else {
                    "bad_signature"
                };
                Submitted::Refused(code.into())
            }
        }
    }
}

/// A feed rewrite, for the tamper tests.
pub type Tamper = Box<dyn FnMut(&mut AuditFeed)>;

/// Everything the fake doors and clock share with the test.
pub struct Shared {
    pub log: FakeLog,
    pub clock: u64,
    /// The keys the token is registered for.
    pub token_keys: Vec<[u8; 32]>,
    /// Every head submitted, in order.
    pub submissions: Vec<Vec<u8>>,
    /// What `publishDir/head.bin` held at each submission.
    pub published_at_submit: Vec<Option<Vec<u8>>>,
    pub publish_dir: Option<PathBuf>,
    /// Peer URL -> `head.bin`.
    pub peers: HashMap<String, Vec<u8>>,
    pub tamper: Option<Tamper>,
    /// `Some(x)`: `/config` says `lastHead` is `x` whatever the log keeps.
    pub last_head_says: Option<Option<u64>>,
    /// `/config` answers with these log keys instead.
    pub config_log_key: Option<[u8; 32]>,
    /// Each feed request's `key=`.
    pub feed_keys: Vec<Option<[u8; 32]>>,
    /// Each feed request's `wait`.
    pub feed_waits: Vec<u64>,
    /// The head door answers this many submissions with a 503 first.
    pub submit_outages: u32,
}

pub type World = Rc<RefCell<Shared>>;

pub fn world(log: FakeLog, token_keys: Vec<[u8; 32]>) -> World {
    let clock = log.now + 60_000;
    Rc::new(RefCell::new(Shared {
        log,
        clock,
        token_keys,
        submissions: Vec::new(),
        published_at_submit: Vec::new(),
        publish_dir: None,
        peers: HashMap::new(),
        tamper: None,
        last_head_says: None,
        config_log_key: None,
        feed_keys: Vec::new(),
        feed_waits: Vec::new(),
        submit_outages: 0,
    }))
}

/// The three doors and peers' addresses, in process.
pub struct FakeApi(pub World);

impl LogApi for FakeApi {
    fn config(&mut self) -> Result<String, ApiError> {
        let w = self.0.borrow();
        let records: Vec<serde_json::Value> = w
            .token_keys
            .iter()
            .map(|k| {
                let kept = w.log.kept(k).map(|h| h.auditor_tree_head.tree_size);
                let last = match w.last_head_says {
                    Some(x) => x,
                    None => kept,
                };
                serde_json::json!({
                    "id": "test",
                    "publicKey": hex::encode(k),
                    "startPos": 0,
                    "firstSignedPosition": w.log.first_signed.get(k),
                    "lastHead": last.map(|s| serde_json::json!({ "treeSize": s, "timestampMs": 0 })),
                })
            })
            .collect();
        let mut v = serde_json::json!({
            "configVersion": 1,
            "draft": "draft-ietf-keytrans-protocol-05",
            "suite": "0x0002",
            "logSignaturePublicKey": hex::encode(w.config_log_key.unwrap_or(log_key())),
            "vrfPublicKey": hex::encode(vrf_key()),
            "maxAheadMs": DAY,
            "maxBehindMs": DAY,
            "reasonableMonitoringWindowMs": DAY,
            "maximumLifetimeMs": null,
            "maxAuditorLagMs": 7 * DAY,
            "treeSize": w.log.size(),
            "auditors": records,
        });
        if records.len() == 1 {
            v["auditor"] = records[0].clone();
        }
        Ok(v.to_string())
    }

    fn entries(
        &mut self,
        from: u64,
        limit: usize,
        wait_s: u64,
        key: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, ApiError> {
        let mut w = self.0.borrow_mut();
        w.feed_keys.push(key.copied());
        w.feed_waits.push(wait_s);
        let k = match key {
            Some(k) if w.token_keys.contains(k) => *k,
            Some(_) => {
                return Err(ApiError::Refused {
                    status: 403,
                    code: Some("not_your_key".into()),
                })
            }
            None if w.token_keys.len() == 1 => w.token_keys[0],
            None => {
                return Err(ApiError::Refused {
                    status: 400,
                    code: Some("malformed".into()),
                })
            }
        };
        if from >= w.log.size() && wait_s > 0 {
            // The long poll times out.
            w.clock += wait_s * 1000;
        }
        let mut feed = w.log.feed(&k, from, limit);
        if let Some(t) = w.tamper.as_mut() {
            t(&mut feed);
        }
        Ok(encode(&feed).unwrap())
    }

    fn submit(&mut self, head: &[u8]) -> Result<Submitted, ApiError> {
        let mut w = self.0.borrow_mut();
        if w.submit_outages > 0 {
            w.submit_outages -= 1;
            return Err(ApiError::Transient("HTTP 503".into()));
        }
        w.submissions.push(head.to_vec());
        let on_disk = w
            .publish_dir
            .as_ref()
            .and_then(|d| std::fs::read(d.join("head.bin")).ok());
        w.published_at_submit.push(on_disk);
        let Ok(h) = AuditHead::from_bytes(head) else {
            return Ok(Submitted::Refused("malformed".into()));
        };
        let key: [u8; 32] = h.head.auditor_public_key.clone().try_into().unwrap();
        if !w.token_keys.contains(&key) {
            return Ok(Submitted::Refused("not_your_key".into()));
        }
        Ok(w.log.keep(h.head))
    }

    fn fetch_peer(&mut self, url: &str) -> Result<Vec<u8>, ApiError> {
        self.0
            .borrow()
            .peers
            .get(url)
            .cloned()
            .ok_or_else(|| ApiError::Transient("no such peer".into()))
    }
}

/// The world's clock; a sleep moves it.
pub struct FakeClock(pub World);

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.borrow().clock
    }

    fn sleep(&mut self, d: Duration) {
        self.0.borrow_mut().clock += d.as_millis() as u64;
    }
}

/// A directory of its own, removed at the end.
pub struct TestDir(pub PathBuf);

impl TestDir {
    pub fn new(name: &str) -> TestDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "peachy-kt-auditor-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        TestDir(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Every file under the directory, relative to it.
    pub fn files(&self) -> Vec<String> {
        fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(base, &p, out);
                } else {
                    out.push(p.strip_prefix(base).unwrap().display().to_string());
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.0, &self.0, &mut out);
        out.sort();
        out
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a test's configuration file says.
#[derive(Default)]
pub struct Setup {
    pub key: bool,
    pub second_key: bool,
    pub publish: bool,
    /// `firstSignedPosition`; 3 (as [`log_with`]`(3, _)` registers) when
    /// unset. `Some(None)`: not in the file.
    pub first_signed: Option<Option<u64>>,
    pub second_first_signed: Option<u64>,
    pub peers: Vec<(String, [u8; 32], String)>,
    pub log_key: Option<[u8; 32]>,
}

/// Writes the key files, the token and the configuration into `dir`, and
/// loads it.
pub fn configure(dir: &TestDir, s: &Setup) -> Config {
    let d = dir.path();
    std::fs::write(d.join("token"), "test-token\n").unwrap();
    let mut v = serde_json::json!({
        "api": "https://api.example",
        "tokenFile": "token",
        "stateDir": "state",
        "log": {
            "signaturePublicKey": hex::encode(s.log_key.unwrap_or(log_key())),
            "vrfPublicKey": hex::encode(vrf_key()),
        },
        "peers": s.peers.iter().map(|(id, k, url)| serde_json::json!({
            "id": id, "publicKey": hex::encode(k), "startPos": 0, "url": url,
        })).collect::<Vec<_>>(),
    });
    if s.key {
        std::fs::write(d.join("auditor.key"), format!("{}\n", hex::encode(SEED))).unwrap();
        v["keyFile"] = "auditor.key".into();
    }
    if s.second_key {
        std::fs::write(
            d.join("second.key"),
            format!("{}\n", hex::encode(SECOND_SEED)),
        )
        .unwrap();
        v["secondKeyFile"] = "second.key".into();
    }
    if s.publish {
        v["publishDir"] = "public".into();
    }
    if let Some(f) = s.first_signed.unwrap_or(Some(3)) {
        v["firstSignedPosition"] = f.into();
    }
    if let Some(f) = s.second_first_signed {
        v["secondFirstSignedPosition"] = f.into();
    }
    std::fs::write(d.join("auditor.json"), v.to_string()).unwrap();
    Config::load(&d.join("auditor.json")).unwrap()
}

/// A log of `before` entries, the auditor's key registered, then `after`
/// more: every entry from `before` on carries a signature for it.
pub fn log_with(before: u64, after: u64) -> FakeLog {
    let mut log = FakeLog::new();
    log.append_n(before, "a");
    log.register(key_of(&SEED));
    log.append_n(after, "a");
    log
}

/// `head.bin` of another auditor that verified `log` to `size` and signed
/// there.
pub fn peer_head(log: &FakeLog, size: u64) -> Vec<u8> {
    let key = key_of(&PEER_SEED);
    let mut a = Auditor::new(&PEER_SEED, config_for(&key)).unwrap();
    for p in 0..size {
        let e = log.prover.store().entry(p).unwrap();
        a.apply(p, &log.prover.auditor_update(p).unwrap(), Some(&e))
            .unwrap();
    }
    let head = a.sign_head().unwrap();
    Published {
        head: AuditHead {
            config_version: CONFIG_VERSION,
            head,
        },
        root: a.root().unwrap(),
    }
    .to_bytes()
    .unwrap()
}

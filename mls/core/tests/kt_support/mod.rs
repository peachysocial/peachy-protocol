// SPDX-License-Identifier: MIT
//! A key transparency log for the core's door tests: the prover, under the
//! golden fixture's keys (the ones the `development` pinned set carries), on
//! the test clock, answering `KtRequest` bytes as the server's rpcs do.
//!
//! By default it checks no gate: most tests are about what the client
//! verifies and judges, and a gate only ever turns an answer into
//! `not_found`, which they ask for with [`KtLog::refuse`]. A log made
//! [`KtLog::gated`] judges every request's gate as the production log does
//! (`mls/keytrans-node/src/answer.rs`), for a test whose claim rests on
//! what a shut gate keeps from the client: a search naming a key or an
//! actor the label held at neither the gate version nor the one before
//! answers `not_found`, never the log's value.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use peachy_keytrans::head::sign_auditor_tree_head;
use peachy_keytrans::profile::params::{Auditor, Profile, DAY_MS, HOUR_MS};
use peachy_keytrans::profile::proof_bundle::{DeviceProof, ProofBundle, ProofSet};
use peachy_keytrans::profile::rpc::{
    check_gate, GateFacts, KtAnswer, KtDeviceAsk, KtDevices, KtGate, KtOp, KtQuery, KtRequest,
    KtResponse,
};
use peachy_keytrans::profile::{
    AccountValue, AuditorInstance, DeviceEntry, DeviceSet, Label, MappingValue,
};
use peachy_keytrans::prover::{LabelUpdate, MemoryStore, Prover, Recent, Storage};
use peachy_keytrans::suite::SecretKey;
use peachy_keytrans::vrf::VrfSecretKey;
use peachy_keytrans::wire::{Configuration, KeyedAuditorTreeHead, UpdateValue};
use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::{account_identity_public_key, sign_account_device};

/// The test clock's now, in milliseconds (`support::NOW`).
pub const NOW_MS: u64 = 1_789_516_800 * 1000;

/// The prover under the fixture's keys, and what it holds per label.
pub struct KtLog {
    pub prover: Prover<MemoryStore>,
    configs: Vec<Configuration>,
    auditor: SecretKey,
    /// More auditors the log signs for ([`KtLog::with_auditors`]), each
    /// under its own configuration, after the first.
    more: Vec<SecretKey>,
    /// Auditors (by index: 0 the first, 1.. the others) that sign no head
    /// for the entries appended while they are paused ([`KtLog::pause`]).
    paused: Vec<usize>,
    pub now: u64,
    counter: u64,
    /// Each label's values, by version.
    values: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    /// An account label's device set, by version.
    sets: BTreeMap<Vec<u8>, Vec<DeviceSet>>,
    /// Labels the log answers `not_found` for, as a shut gate does.
    refused: Vec<Vec<u8>>,
    /// One operation on one label the log answers `not_found` for
    /// ([`KtLog::withhold`]).
    withheld: Vec<(KtOp, Vec<u8>)>,
    /// Labels whose searches answer with no device list
    /// ([`KtLog::withhold_devices`]).
    listless: Vec<Vec<u8>>,
    /// Actors whose accounts do not let themselves be found by number
    /// ([`KtLog::not_findable`]).
    hidden: Vec<[u8; 16]>,
    /// Whether each request's gate is judged ([`KtLog::gated`]).
    gate: bool,
    /// The gate's clock (the server's): the test clock's now unless a test
    /// moves it with the clients' ([`KtLog::gate_clock`]).
    gate_now: u64,
}

fn seed(byte: u8) -> [u8; 32] {
    [byte; 32]
}

impl KtLog {
    /// An empty log whose clock starts four days before the test clock's now.
    pub fn new() -> Self {
        Self::with_auditor_start(0)
    }

    /// The same, its auditor (the 0x30 key) signing under start position
    /// `start`, as an attested auditor instance does under the one it logs.
    pub fn with_auditor_start(start: u64) -> Self {
        Self::with_auditors(start, &[])
    }

    /// The same, the log also signing for one more auditor per byte of
    /// `more` (each the seed of its key, start position 0), and each of them
    /// signing a head for every entry, as the first does.
    pub fn with_auditors(start: u64, more: &[u8]) -> Self {
        let log_key = SecretKey::from_seed(&seed(0x10));
        let vrf = VrfSecretKey::from_seed(&seed(0x20)).unwrap();
        let auditor = SecretKey::from_seed(&seed(0x30));
        let more: Vec<SecretKey> = more
            .iter()
            .map(|b| SecretKey::from_seed(&seed(*b)))
            .collect();
        let mut auditors = vec![Auditor {
            public_key: auditor.public_key().to_bytes(),
            start_pos: start,
        }];
        auditors.extend(more.iter().map(|key| Auditor {
            public_key: key.public_key().to_bytes(),
            start_pos: 0,
        }));
        let profile = Profile::new(
            log_key.public_key().to_bytes(),
            vrf.public_key().to_bytes(),
            auditors,
        )
        .unwrap();
        let configs = profile.configurations();
        let prover = Prover::new(MemoryStore::new(), configs.clone(), log_key, vrf).unwrap();
        KtLog {
            prover,
            configs,
            auditor,
            more,
            paused: Vec::new(),
            now: NOW_MS - 4 * DAY_MS,
            counter: 0,
            values: BTreeMap::new(),
            sets: BTreeMap::new(),
            refused: Vec::new(),
            withheld: Vec::new(),
            listless: Vec::new(),
            hidden: Vec::new(),
            gate: false,
            gate_now: NOW_MS,
        }
    }

    /// The same log, from now on judging every request's gate as the
    /// production log does before it answers: `check_gate` on the facts
    /// built from this log's own values (and device sets) at the request's
    /// gate version and the version before it, and `not_found` on any
    /// refusal. The gate's clock is the test clock's now, the device's, as
    /// the server's and the device's agree in production; the prover's own
    /// clock may run ahead of it to cover what was appended. As in
    /// production, an empty log answers `no_log` before any gate is judged. Every phone
    /// label's account counts as findable by number but the ones
    /// [`KtLog::not_findable`] names; a phone search signed by a device of
    /// the account the number maps to opens either way, as in production.
    pub fn gated(mut self) -> Self {
        self.gate = true;
        self
    }

    /// Appends one entry `gap` milliseconds on, and has the auditor sign it.
    pub fn append_at(&mut self, gap: u64, updates: &[(Vec<u8>, Vec<u8>)]) {
        self.now += gap;
        let updates: Vec<LabelUpdate> = updates
            .iter()
            .map(|(label, value)| {
                self.counter += 1;
                let mut opening = [0u8; 16];
                opening[..8].copy_from_slice(&self.counter.to_be_bytes());
                self.values
                    .entry(label.clone())
                    .or_default()
                    .push(value.clone());
                LabelUpdate {
                    label: label.clone(),
                    value: UpdateValue {
                        value: value.clone(),
                    },
                    opening,
                }
            })
            .collect();
        self.prover.append(self.now, &updates).unwrap();
        let size = self.prover.tree_size().unwrap();
        let root = self.prover.root(size).unwrap();
        let signers = std::iter::once(&self.auditor).chain(self.more.iter());
        for (i, auditor) in signers.enumerate() {
            if self.paused.contains(&i) {
                continue;
            }
            let head =
                sign_auditor_tree_head(auditor, &self.configs[i], self.now, size, &root).unwrap();
            self.prover
                .add_auditor_head(KeyedAuditorTreeHead {
                    auditor_public_key: auditor.public_key().to_bytes().to_vec(),
                    auditor_tree_head: head,
                })
                .unwrap();
        }
    }

    /// Auditor `index` (0 the first) signs no head from now on, or signs
    /// again (`paused` false): the log keeps serving the last head it
    /// signed, which falls behind as entries are appended.
    pub fn pause(&mut self, index: usize, paused: bool) {
        self.paused.retain(|i| *i != index);
        if paused {
            self.paused.push(index);
        }
    }

    /// The public key of auditor `index` (0 the first).
    pub fn auditor_public_at(&self, index: usize) -> [u8; 32] {
        if index == 0 {
            return self.auditor_public();
        }
        self.more[index - 1].public_key().to_bytes()
    }

    /// Appends one entry six hours on.
    pub fn append(&mut self, updates: &[(Vec<u8>, Vec<u8>)]) {
        self.append_at(6 * HOUR_MS, updates);
    }

    /// Heartbeats until the clock is `before` short of the test clock's now,
    /// so distinguished entries cover everything appended.
    pub fn settle(&mut self, before: u64) {
        while self.now + 6 * HOUR_MS + before <= NOW_MS {
            self.append(&[]);
        }
        if self.now + before < NOW_MS {
            self.append_at(NOW_MS - before - self.now, &[]);
        }
    }

    /// Logs a new version of `actor`'s account: `account_key` (the identity
    /// public key) over `set`.
    pub fn put_account(&mut self, actor: &str, account_key: [u8; 32], set: DeviceSet) {
        let label = account_label(actor);
        let value = AccountValue::Live {
            account_identity_key: account_key,
            device_set_root: set.root(),
        }
        .to_bytes();
        self.sets.entry(label.clone()).or_default().push(set);
        self.append(&[(label, value)]);
    }

    /// Logs `accounts` (actor, account key, device set) in one entry
    /// `gap` milliseconds on: how a test fills a log with many labels.
    pub fn put_accounts_at(&mut self, gap: u64, accounts: Vec<(String, [u8; 32], DeviceSet)>) {
        let mut updates = Vec::with_capacity(accounts.len());
        for (actor, account_key, set) in accounts {
            let label = account_label(&actor);
            let value = AccountValue::Live {
                account_identity_key: account_key,
                device_set_root: set.root(),
            }
            .to_bytes();
            self.sets.entry(label.clone()).or_default().push(set);
            updates.push((label, value));
        }
        self.append_at(gap, &updates);
    }

    /// The auditor's public key.
    pub fn auditor_public(&self) -> [u8; 32] {
        self.auditor.public_key().to_bytes()
    }

    /// Logs the auditor as an instance (the `k` label,
    /// docs/transparency.md §The auditor) with `start_position`.
    pub fn put_auditor_instance(&mut self, start_position: u64) {
        let label = Label::auditor_instance(self.auditor_public())
            .to_bytes()
            .unwrap();
        let value = AuditorInstance {
            boot_time: self.now,
            start_position,
            predecessor_key: None,
            handoff_sig: None,
        }
        .to_bytes()
        .unwrap();
        self.append(&[(label, value)]);
    }

    /// Logs `actor`'s account as closed.
    pub fn close_account(&mut self, actor: &str) {
        let label = account_label(actor);
        let value = AccountValue::Closed.to_bytes();
        self.sets
            .entry(label.clone())
            .or_default()
            .push(DeviceSet::new(Vec::new()).unwrap());
        self.append(&[(label, value)]);
    }

    /// Logs `handle` as held by `actor` (`None`: released).
    pub fn put_handle(&mut self, handle: &str, actor: Option<&str>) {
        let label = Label::handle(handle).unwrap().to_bytes().unwrap();
        self.append(&[(label, mapping(actor))]);
    }

    /// Logs the phone `lookup` as held by `actor`.
    pub fn put_phone(&mut self, lookup: [u8; 32], actor: Option<&str>) {
        let label = Label::phone(lookup).to_bytes().unwrap();
        self.append(&[(label, mapping(actor))]);
    }

    /// From now on, answers `not_found` for `label`.
    pub fn refuse(&mut self, label: Vec<u8>) {
        self.refused.push(label);
    }

    /// From now on, answers `not_found` to `op` on `label` only, as a server
    /// that singles out one kind of request does.
    pub fn withhold(&mut self, op: KtOp, label: Vec<u8>) {
        self.withheld.push((op, label));
    }

    /// From now on, answers searches of `label` with no device list, even
    /// when the gate grants it.
    pub fn withhold_devices(&mut self, label: Vec<u8>) {
        self.listless.push(label);
    }

    /// Marks `actor`'s account as not findable by number (Nobody), for a
    /// [`KtLog::gated`] log.
    pub fn not_findable(&mut self, actor: &str) {
        self.hidden.push(actor_bytes(actor));
    }

    /// Sets the gate's clock, for a test that moves the clients' clock on.
    pub fn gate_clock(&mut self, now_ms: u64) {
        self.gate_now = now_ms;
    }

    /// Takes back every [`KtLog::withhold`] and [`KtLog::withhold_devices`].
    pub fn answer_everything(&mut self) {
        self.withheld.clear();
        self.listless.clear();
    }

    fn set_at(&self, label: &[u8], version: Option<u32>) -> Option<&DeviceSet> {
        let sets = self.sets.get(label)?;
        match version {
            Some(v) => sets.get(v as usize),
            None => sets.last(),
        }
    }

    /// The log's answer to `request`, as the rpcs give it.
    pub fn answer(&self, request: &[u8]) -> Vec<u8> {
        let request = KtRequest::from_bytes(request).expect("a kt request");
        self.answer_request(&request).to_bytes().unwrap()
    }

    pub fn answer_request(&self, request: &KtRequest) -> KtResponse {
        if self.gate {
            if self.prover.tree_size().unwrap() == 0 {
                return KtResponse::no_log();
            }
            if !self.gate_opens(request) {
                return KtResponse::not_found();
            }
        }
        if let Some(label) = request.query.label() {
            if self.refused.iter().any(|l| l == label)
                || self
                    .withheld
                    .iter()
                    .any(|(op, l)| *op == request.op() && l == label)
                || !self.values.contains_key(label)
            {
                return KtResponse::not_found();
            }
        }
        let answer = match &request.query {
            KtQuery::Distinguished { request } => KtAnswer::Distinguished(
                self.prover
                    .distinguished(request, Recent::Within(7 * DAY_MS))
                    .unwrap(),
            ),
            KtQuery::Search { request, devices } => {
                let Some(response) = self.prover.search(request).unwrap() else {
                    return KtResponse::not_found();
                };
                let set = self.set_at(&request.label, request.version);
                let listless = self.listless.contains(&request.label);
                let devices = match (devices, set) {
                    _ if listless => KtDevices::None,
                    (KtDeviceAsk::All, Some(set)) => KtDevices::All {
                        entries: set.entries().to_vec(),
                    },
                    (KtDeviceAsk::One { device_key }, Some(set)) => {
                        match DeviceProof::for_device(set, device_key).unwrap() {
                            Some(proof) => KtDevices::One { proof },
                            None => KtDevices::None,
                        }
                    }
                    _ => KtDevices::None,
                };
                KtAnswer::Search { devices, response }
            }
            KtQuery::ContactMonitor { request } => {
                KtAnswer::ContactMonitor(self.prover.contact_monitor(request).unwrap())
            }
            KtQuery::OwnerInit { request } => {
                KtAnswer::OwnerInit(self.prover.owner_init(request).unwrap())
            }
            KtQuery::OwnerMonitor { request } => {
                KtAnswer::OwnerMonitor(self.prover.owner_monitor(request, 8).unwrap())
            }
            KtQuery::Update { request } => {
                KtAnswer::Update(self.prover.update(request, 8).unwrap())
            }
            KtQuery::Proof { request } => {
                let Some(credential) = self
                    .prover
                    .credential(&request.label, request.position)
                    .unwrap()
                else {
                    return KtResponse::not_found();
                };
                let device = self
                    .set_at(&request.label, Some(credential.version))
                    .and_then(|set| DeviceProof::for_device(set, &request.device_key).unwrap());
                KtAnswer::Proof { credential, device }
            }
            KtQuery::ProofUpdate { .. } => return KtResponse::not_found(),
        };
        KtResponse::ok(answer)
    }

    /// Whether `request`'s gate opens on what this log holds, judged as
    /// `mls/keytrans-node/src/answer.rs` judges it.
    fn gate_opens(&self, request: &KtRequest) -> bool {
        let label = request.query.label();
        let values: &[Vec<u8>] = label
            .and_then(|l| self.values.get(l))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let greatest = values
            .len()
            .checked_sub(1)
            .map(|v| u32::try_from(v).unwrap());
        let at = request.gate_version(greatest);
        let before = at.and_then(|v| v.checked_sub(1));
        let value = move |v: Option<u32>| v.and_then(|v| values.get(v as usize)).map(Vec::as_slice);
        let devices = |v: Option<u32>| -> Vec<_> {
            match (label, v) {
                (Some(l), Some(v)) => self
                    .set_at(l, Some(v))
                    .map(|s| s.entries().to_vec())
                    .unwrap_or_default(),
                _ => Vec::new(),
            }
        };
        let (devices_asked, devices_before) = (devices(at), devices(before));
        let index = match (label, at) {
            (Some(l), Some(v)) => self
                .prover
                .store()
                .label_versions(l)
                .unwrap()
                .into_iter()
                .find(|r| r.version == v)
                .map(|r| r.vrf_output),
            _ => None,
        };
        // A phone label: the actors it maps to at either version, and their
        // accounts' latest two device sets.
        let mapped: Vec<[u8; 16]> = [value(at), value(before)]
            .into_iter()
            .flatten()
            .filter_map(|v| MappingValue::from_bytes(v).ok()?.actor_id)
            .collect();
        let is_phone =
            label.is_some_and(|l| matches!(Label::from_bytes(l), Ok(Label::Phone { .. })));
        let mut phone_owner_devices = Vec::new();
        if is_phone {
            for actor in &mapped {
                let account = Label::account(*actor).to_bytes().unwrap();
                if let Some(sets) = self.sets.get(&account) {
                    for set in sets.iter().rev().take(2) {
                        phone_owner_devices.extend(set.entries().iter().cloned());
                    }
                }
            }
        }
        // As the server reads it: the account the actor gate names.
        let findable = match request.gate {
            KtGate::Actor { actor_id } => !self.hidden.contains(&actor_id),
            _ => false,
        };
        let facts = GateFacts {
            now: self.gate_now,
            asked: value(at),
            before: value(before),
            devices_asked: &devices_asked,
            devices_before: &devices_before,
            index,
            findable_by_phone: findable,
            phone_owner_devices: &phone_owner_devices,
        };
        check_gate(request, &facts).is_ok()
    }

    /// A proof bundle for `device_key` of `actor`'s account, anchored at the
    /// rightmost distinguished entry.
    pub fn bundle(&self, actor: &str, device_key: [u8; 32]) -> Vec<u8> {
        self.bundle_struct(actor, device_key).to_bytes().unwrap()
    }

    pub fn bundle_struct(&self, actor: &str, device_key: [u8; 32]) -> ProofBundle {
        let label = account_label(actor);
        let position = self.prover.rightmost_distinguished().unwrap().unwrap();
        let credential = self.prover.credential(&label, position).unwrap().unwrap();
        let set = self.set_at(&label, Some(credential.version)).unwrap();
        let device = DeviceProof::for_device(set, &device_key).unwrap().unwrap();
        ProofBundle::new(credential, device)
    }

    /// The log's timestamp of the entry at `position`, in milliseconds.
    pub fn entry_ms(&self, position: u64) -> u64 {
        self.prover.store().entry(position).unwrap().timestamp
    }

    /// The time a standard bundle speaks for: its anchor's timestamp.
    pub fn anchor_ms(&self, bundle: &[u8]) -> u64 {
        let bundle = ProofBundle::from_bytes(bundle).unwrap();
        self.entry_ms(bundle.credential.position)
    }

    /// A proof set of these bundles.
    pub fn proof_set(&self, bundles: &[ProofBundle]) -> Vec<u8> {
        ProofSet::from_bundles(bundles).unwrap().to_bytes().unwrap()
    }
}

fn mapping(actor: Option<&str>) -> Vec<u8> {
    MappingValue {
        actor_id: actor.map(actor_bytes),
    }
    .to_bytes()
}

/// A UUID's 16 bytes.
pub fn actor_bytes(actor: &str) -> [u8; 16] {
    let hex: String = actor.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

pub fn account_label(actor: &str) -> Vec<u8> {
    Label::account(actor_bytes(actor)).to_bytes().unwrap()
}

pub fn handle_label(handle: &str) -> Vec<u8> {
    Label::handle(handle).unwrap().to_bytes().unwrap()
}

/// The device key of the test device `tag` (`support::device_seed`).
pub fn device_key(tag: u8) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[0] = tag;
    seed[1] = 0xA5;
    device_key_pair(&seed).1
}

/// `actor`'s account identity public key, as test clients hold it.
pub fn account_key(actor: &str) -> [u8; 32] {
    account_identity_public_key(&TestIssuer::test_account_key(actor)).unwrap()
}

/// The device entry of test device `tag`, `device_id`, certified by
/// `actor`'s account key.
pub fn entry(actor: &str, tag: u8, device_id: &str) -> DeviceEntry {
    let key = device_key(tag);
    let sig = sign_account_device(&TestIssuer::test_account_key(actor), &key).unwrap();
    DeviceEntry {
        device_id: device_id.as_bytes().to_vec(),
        device_key: key,
        account_sig: sig,
    }
}

pub fn set(entries: Vec<DeviceEntry>) -> DeviceSet {
    DeviceSet::new(entries).unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn unb64(text: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap()
}

/// The JSON a door returned.
pub fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

/// Brings `client`'s view of the log up to date: one head request and
/// answer. Returns the door's JSON.
pub fn head(client: &mut peachy_mls_core::Client, log: &KtLog) -> serde_json::Value {
    let request = client.kt_head_request().unwrap();
    let response = log.answer(&request);
    json(&client.kt_apply_head(&request, &response).unwrap())
}

/// Runs the self-check to the end of a pass. Returns every finding and the
/// last outcome.
pub fn self_check(
    client: &mut peachy_mls_core::Client,
    log: &KtLog,
    input: &serde_json::Value,
) -> (Vec<serde_json::Value>, serde_json::Value) {
    let input = input.to_string();
    let mut findings = Vec::new();
    let mut last = serde_json::Value::Null;
    for _ in 0..64 {
        let asked = json(&client.kt_self_check_request(&input).unwrap());
        let requests = asked["requests"].as_array().unwrap().clone();
        if requests.is_empty() {
            break;
        }
        let exchange: Vec<serde_json::Value> = requests
            .iter()
            .map(|r| {
                let request = unb64(r["request"].as_str().unwrap());
                serde_json::json!({
                    "request": r["request"],
                    "response": b64(&log.answer(&request)),
                })
            })
            .collect();
        last = json(
            &client
                .kt_apply_self_check(&input, &serde_json::Value::Array(exchange).to_string())
                .unwrap(),
        );
        findings.extend(last["findings"].as_array().unwrap().iter().cloned());
        if last["done"] == true {
            break;
        }
    }
    (findings, last)
}

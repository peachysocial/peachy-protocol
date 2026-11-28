// SPDX-License-Identifier: MIT
//! Writes `mls/fixtures/keytrans.json`, the golden fixture for key
//! transparency: the profile's configuration, labels and values, device
//! sets, commitments, VRF outputs, tree heads, a small log with log tree and
//! prefix tree proofs, and the log's responses to every client operation,
//! every one computed by this crate.
//!
//! From `mls/`:
//!
//! ```text
//! cargo run -p peachy-keytrans --features prover,auditor --bin gen_fixture
//! cargo run -p peachy-keytrans --features prover,auditor --bin gen_fixture -- --check
//! ```
//!
//! The first writes the file, the second exits 1 if the committed file is not
//! what this generator makes. The test at the bottom does the same check, so
//! `cargo test --workspace --all-features` fails when anything the fixture
//! pins changes without the fixture being regenerated.
//!
//! # The cases, and the door that replays them
//!
//! The file follows the other golden fixtures: a list of cases, each with an
//! `id`, `kind` (`"keytrans"`), a `call` naming the question, the inputs
//! whole, and either `expect` or `expectError`. Every case is written as a
//! VERIFIER's question: it carries what a client would receive (keys,
//! proofs, signatures, responses) and expects what a client must compute or
//! refuse. Nothing in a case needs a private key, so every binding can
//! replay it through one JSON-in, JSON-out door;
//! `mls/keytrans/tests/fixture_replay.rs` is that door for Rust, and the
//! template the core and the bindings copy.
//!
//! Two families of call:
//!
//! - **Encodings and proofs** (`label`, `prefix_proof`, `tree_head`, ...):
//!   `expectError` names the crate's [`Error`] kind.
//! - **Responses** (`verify_*`): one of the verifier's methods
//!   ([`Verifier`]) over the file's `verifier` deployment, with the client
//!   state before (`input.state`, and the owner, monitor or pending record
//!   the method takes) and after (`expect.state`, ...), each as its
//!   `to_bytes`. `expectError` names the [`FailureKind`], and a refused
//!   response leaves every state as it was.
//! - **The wire** (`kt_request`, `kt_response`, `check_gate`,
//!   `verify_bundle`, `proof_bundle`, `proof_set`, ...): the rpc envelope,
//!   its gates, proof bundles and proof sets. `expectError` names the
//!   [`RpcError`] or [`GateRefusal`], or for a bundle or set is an object
//!   naming the [`BundleError`], the failure kind behind it and its
//!   [`BundleAction`].
//!
//! Nothing here is random: keys come from recognizable 32-byte seeds,
//! commitment openings from a hash of the label and version, timestamps and
//! the clock each response is checked at are fixed, and Ed25519 and the VRF
//! are deterministic. The log is the crate's [`Prover`] over its in-memory
//! storage, and the log tree proofs come from
//! [`peachy_keytrans::log_tree::MemoryLog`], checked against the prover's
//! roots. The generator checks its own output as it goes (every proof
//! verifies, every refusal refuses with the kind its case names) and fails
//! rather than write a fixture that disagrees with the crate.

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use peachy_keytrans::auditor::{sign_rotation, AuditError, Auditor as KtAuditor, RecentRoot};
use peachy_keytrans::codec::{decode, encode};
use peachy_keytrans::commitment::commit;
use peachy_keytrans::head::{
    auditor_key, auditor_tree_head_tbs, sign_auditor_tree_head, sign_tree_head, tree_head_tbs,
    verify_auditor_tree_head, verify_tree_head,
};
use peachy_keytrans::implicit::{distinguished_entries, rightmost_distinguished};
use peachy_keytrans::log_tree::{leaf_hash as log_leaf_hash, verify_batch, BatchSpec, MemoryLog};
use peachy_keytrans::prefix_proof::{evaluate, PrefixSearch, EMPTY};
use peachy_keytrans::prefix_tree::{prove as prefix_prove, NodeSource, PrefixNode};
use peachy_keytrans::profile::audit::{AuditEntry, AuditFeed, AuditHead};
use peachy_keytrans::profile::device_set::empty_root;
use peachy_keytrans::profile::params::{
    check_configuration, label_kind, Auditor, Profile, ATTESTED_AUDITOR_START_POS, CIPHER_SUITE,
    CONFIG_VERSION, DAY_MS, DEPLOYMENT_MODE, DRAFT_REVISION, HOUR_MS, LABEL_KINDS,
    MAXIMUM_LIFETIME_MS, MAX_AHEAD_MS, MAX_AUDITOR_LAG_MS, MAX_BEHIND_MS, MIN_LIFETIME_WINDOWS,
    REASONABLE_MONITORING_WINDOW_MS,
};
use peachy_keytrans::profile::proof_bundle::{
    verify_bundle, BundleAction, BundleError, DeviceClaim, DeviceProof, ProofBundle, ProofSet,
    MAX_TRANSCRIPT_PROOF_SET_BYTES,
};
use peachy_keytrans::profile::rpc::{
    check_gate, GateFacts, GateRefusal, KtAnswer, KtDeviceAsk, KtDevices, KtGate, KtOp, KtOutcome,
    KtQuery, KtRequest, KtResponse, ProofRequest, ProofUpdateRequest, RpcError,
    DEVICE_SIGNATURE_WINDOW_MS,
};
use peachy_keytrans::profile::{
    AccountValue, AuditorInstance, DeviceEntry, DeviceInclusion, DeviceSet, Label, MappingValue,
};
use peachy_keytrans::prover::{LabelUpdate, MemoryStore, Prover, Recent, Storage};
use peachy_keytrans::suite::{hash, Hash, PublicKey, SecretKey, VrfOutput, OPENING_LEN};
use peachy_keytrans::verify::{
    rotation_message, AuditorKey, AuditorSlot, ClientState, ContactMonitor,
    Deployment as VerifierDeployment, FailureKind, OwnerState, PendingCredential, PinnedKey,
    Recency, Verifier, VerifyResult,
};
use peachy_keytrans::vrf::{vrf_input, VrfPublicKey, VrfSecretKey};
use peachy_keytrans::wire::{
    AuditorTreeHead, Configuration, ContactMonitorRequest, ContactMonitorResponse, Credential,
    CredentialBody, CredentialUpdate, DistinguishedRequest, DistinguishedResponse, FullTreeHead,
    KeyedAuditorTreeHead, LogEntry, ModeConfig, OwnerInitRequest, OwnerInitResponse,
    OwnerMonitorRequest, OwnerMonitorResponse, PrefixLeaf, PrefixProof, PrefixSearchOutcome,
    PrefixSearchResult, SearchRequest, SearchResponse, TreeHead, UpdateRequest, UpdateResponse,
    UpdateValue,
};
use peachy_keytrans::Error;

/// Where the fixture lives, from this crate's manifest.
const FIXTURE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/keytrans.json");

type Gen<T> = std::result::Result<T, String>;

// ---------------------------------------------------------------------------
// The inputs: seeds, actors, a clock
// ---------------------------------------------------------------------------

/// The log's tree head signing key.
const LOG_SEED: [u8; 32] = [0x10; 32];
/// The log's VRF key.
const VRF_SEED: [u8; 32] = [0x20; 32];
/// Two auditors: the attested one (it processed the log from entry 0) and an
/// independent one that started at entry 4.
const AUDITOR_SEEDS: [([u8; 32], u64); 2] =
    [([0x30; 32], ATTESTED_AUDITOR_START_POS), ([0x31; 32], 4)];
/// An auditor no configuration names.
const STRANGER_AUDITOR_SEED: [u8; 32] = [0x3f; 32];
/// Ada's and Grace's account identity keys.
const ADA_ACCOUNT_SEED: [u8; 32] = [0x41; 32];
const GRACE_ACCOUNT_SEED: [u8; 32] = [0x42; 32];
/// The account that holds the 64-device set.
const MANY_ACCOUNT_SEED: [u8; 32] = [0x43; 32];
const ADA_ACTOR: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const GRACE_ACTOR: [u8; 16] = [
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
];
/// Eve's account identity key, and the actors of the accounts the wire
/// cases add: Eve's, and one whose logged value is not an account value.
const EVE_ACCOUNT_SEED: [u8; 32] = [0x44; 32];
const EVE_ACTOR: [u8; 16] = [0xe5; 16];
const ODD_ACTOR: [u8; 16] = [0x0d; 16];
/// A key no account certified: it signs the device planted in a fork and
/// the device in Eve's set her account key never signed.
const INTRUDER_SEED: [u8; 32] = [0xee; 32];
/// The first log entry's timestamp, milliseconds since the Unix epoch.
const T0: u64 = 1_800_000_000_000;
/// The domain of the account certificate a device entry carries (the MLS
/// core's account identity format).
const ACCOUNT_DEVICE_DOMAIN: &[u8] = b"peachy-account-device-v1";

// ---------------------------------------------------------------------------
// A small JSON writer, laid out as `JSON.stringify(value, null, 2)` does
// ---------------------------------------------------------------------------

enum J {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

macro_rules! obj {
    ($($k:expr => $v:expr),* $(,)?) => {
        J::Obj(vec![$(($k.to_string(), $v)),*])
    };
}

fn s(text: &str) -> J {
    J::Str(text.to_string())
}

fn n(value: u64) -> J {
    J::Num(value)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

fn h(bytes: &[u8]) -> J {
    J::Str(hex(bytes))
}

fn hashes(values: &[Hash]) -> J {
    J::Arr(values.iter().map(|v| h(v)).collect())
}

fn nums(values: &[u64]) -> J {
    J::Arr(values.iter().map(|&v| n(v)).collect())
}

impl J {
    fn write(&self, out: &mut String, indent: usize) {
        let pad = |out: &mut String, depth: usize| out.push_str(&"  ".repeat(depth));
        match self {
            J::Null => out.push_str("null"),
            J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            J::Num(v) => out.push_str(&v.to_string()),
            J::Str(text) => {
                out.push('"');
                for c in text.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        c if u32::from(c) < 0x20 => {
                            out.push_str(&format!("\\u{:04x}", u32::from(c)))
                        }
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            J::Arr(items) if items.is_empty() => out.push_str("[]"),
            J::Arr(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    pad(out, indent + 1);
                    item.write(out, indent + 1);
                    out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push(']');
            }
            J::Obj(fields) if fields.is_empty() => out.push_str("{}"),
            J::Obj(fields) => {
                out.push_str("{\n");
                for (i, (key, value)) in fields.iter().enumerate() {
                    pad(out, indent + 1);
                    J::Str(key.clone()).write(out, indent + 1);
                    out.push_str(": ");
                    value.write(out, indent + 1);
                    out.push_str(if i + 1 < fields.len() { ",\n" } else { "\n" });
                }
                pad(out, indent);
                out.push('}');
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// The crate's error kinds, by the names the fixture uses.
fn error_name(err: &Error) -> &'static str {
    match err {
        Error::Decode(_) => "decode",
        Error::Encode(_) => "encode",
        Error::InvalidKey => "invalid_key",
        Error::BadSignature => "bad_signature",
        Error::BadVrfProof => "bad_vrf_proof",
        Error::MalformedProof(_) => "malformed_proof",
        Error::ProofMismatch(_) => "proof_mismatch",
        Error::InvalidArgument(_) => "invalid_argument",
        _ => "other",
    }
}

/// A crate result, or the generator's failure naming what it was computing.
fn g<T>(result: peachy_keytrans::Result<T>, what: &str) -> Gen<T> {
    result.map_err(|err| format!("{what}: {err}"))
}

#[derive(Default)]
struct Cases {
    list: Vec<J>,
    ids: BTreeSet<String>,
}

impl Cases {
    fn push(&mut self, id: &str, call: &str, why: &str, input: J, outcome: (&str, J)) -> Gen<()> {
        if !self.ids.insert(id.to_string()) {
            return Err(format!("two cases share the id {id}"));
        }
        self.list.push(obj! {
            "id" => s(id),
            "kind" => s("keytrans"),
            "call" => s(call),
            "why" => s(why),
            "input" => input,
            outcome.0 => outcome.1,
        });
        Ok(())
    }

    /// A case the crate answers with `expect`.
    fn ok(&mut self, id: &str, call: &str, why: &str, input: J, expect: J) -> Gen<()> {
        self.push(id, call, why, input, ("expect", expect))
    }

    /// A case the crate must refuse; `outcome` is the crate's own answer.
    fn refuse<T>(
        &mut self,
        id: &str,
        call: &str,
        why: &str,
        input: J,
        outcome: peachy_keytrans::Result<T>,
    ) -> Gen<()> {
        match outcome {
            Ok(_) => Err(format!("{id}: the crate accepted what the fixture refuses")),
            Err(err) => self.push(id, call, why, input, ("expectError", s(error_name(&err)))),
        }
    }
}

// ---------------------------------------------------------------------------
// The log: the prover over its in-memory storage
// ---------------------------------------------------------------------------

/// The prover's prefix tree nodes, for proofs in any entry's tree.
struct Nodes<'a>(&'a MemoryStore);

impl NodeSource for Nodes<'_> {
    fn prefix_node(&self, hash: &Hash) -> peachy_keytrans::Result<PrefixNode> {
        self.0.prefix_node(hash)
    }
}

type Log = Prover<MemoryStore>;

/// An empty log with the deployment's keys.
fn empty_log(d: &Deployment) -> Gen<Log> {
    g(
        Prover::new(
            MemoryStore::new(),
            d.configs.clone(),
            SecretKey::from_seed(&LOG_SEED),
            g(VrfSecretKey::from_seed(&VRF_SEED), "VRF key")?,
        ),
        "prover",
    )
}

/// Appends one entry, each update with the opening [`opening`] draws for its
/// label and version. Returns each update's label and version.
fn append(log: &mut Log, timestamp: u64, updates: &[Update]) -> Gen<Vec<(Vec<u8>, u32)>> {
    let mut next: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut batch = Vec::new();
    let mut made = Vec::new();
    for u in updates {
        let label = g(u.label.to_bytes(), "label")?;
        let version = match next.get(&label) {
            Some(v) => *v,
            None => {
                let have = g(log.store().label_versions(&label), "label versions")?.len();
                u32::try_from(have).map_err(|_| "too many versions".to_string())?
            }
        };
        next.insert(label.clone(), version + 1);
        batch.push(LabelUpdate {
            label: label.clone(),
            value: UpdateValue {
                value: u.value.clone(),
            },
            opening: opening(&label, version),
        });
        made.push((label, version));
    }
    let appended = g(log.append(timestamp, &batch), "append")?;
    if appended.versions != made.iter().map(|(_, v)| *v).collect::<Vec<_>>() {
        return Err("the prover numbered versions differently".into());
    }
    Ok(made)
}

/// A log holding `entries`, in order.
fn replay(d: &Deployment, entries: &[(u64, Vec<Update>)]) -> Gen<Log> {
    let mut log = empty_log(d)?;
    for (timestamp, updates) in entries {
        append(&mut log, *timestamp, updates)?;
    }
    Ok(log)
}

/// Auditor `which` signs the log's head at `size`, and the log keeps it.
fn audit(d: &Deployment, log: &mut Log, which: usize, size: u64) -> Gen<KeyedAuditorTreeHead> {
    let key = &d.auditor_keys[which];
    let config = &d.configs[which];
    let root = g(log.root(size), "log root")?;
    let timestamp = g(log.store().entry(size - 1), "log entry")?.timestamp;
    let head = KeyedAuditorTreeHead {
        auditor_public_key: key.public_key().to_bytes().to_vec(),
        auditor_tree_head: g(
            sign_auditor_tree_head(key, config, timestamp, size, &root),
            "auditor head",
        )?,
    };
    g(log.add_auditor_head(head.clone()), "auditor head")?;
    Ok(head)
}

// ---------------------------------------------------------------------------
// Helpers for the profile's structures
// ---------------------------------------------------------------------------

fn public(seed: &[u8; 32]) -> [u8; 32] {
    SecretKey::from_seed(seed).public_key().to_bytes()
}

/// A device entry whose certificate `account` really signed.
fn device(id: &str, seed: &[u8; 32], account: &SecretKey) -> Gen<DeviceEntry> {
    let device_key = public(seed);
    let mut message = ACCOUNT_DEVICE_DOMAIN.to_vec();
    message.push(0x00);
    message.extend_from_slice(&device_key);
    let account_sig = account.sign(&message);
    g(
        account.public_key().verify(&message, &account_sig),
        "account certificate",
    )?;
    Ok(DeviceEntry {
        device_id: id.as_bytes().to_vec(),
        device_key,
        account_sig,
    })
}

fn device_json(entry: &DeviceEntry) -> J {
    obj! {
        "deviceId" => J::Str(String::from_utf8_lossy(&entry.device_id).into_owned()),
        "deviceKey" => h(&entry.device_key),
        "accountSig" => h(&entry.account_sig),
    }
}

fn inclusion_json(inclusion: &DeviceInclusion) -> J {
    obj! {
        "index" => n(inclusion.index),
        "size" => n(inclusion.size),
        "path" => hashes(&inclusion.path),
    }
}

fn label_input(label: &Label) -> J {
    match label {
        Label::Account { actor_id } => obj! { "type" => s("account"), "actorId" => h(actor_id) },
        Label::Handle { handle } => obj! { "type" => s("handle"), "handle" => s(handle) },
        Label::Phone { lookup } => obj! { "type" => s("phone"), "lookup" => h(lookup) },
        Label::AuditorInstance { instance_key } => {
            obj! { "type" => s("auditor_instance"), "instanceKey" => h(instance_key) }
        }
    }
}

fn account_value_input(value: &AccountValue) -> J {
    match value {
        AccountValue::Live {
            account_identity_key,
            device_set_root,
        } => obj! {
            "type" => s("live"),
            "accountIdentityKey" => h(account_identity_key),
            "deviceSetRoot" => h(device_set_root),
        },
        AccountValue::Closed => obj! { "type" => s("closed") },
    }
}

fn mapping_value_input(value: &MappingValue) -> J {
    match &value.actor_id {
        Some(id) => obj! { "actorId" => h(id) },
        None => obj! { "actorId" => J::Null },
    }
}

fn auditor_instance_input(value: &AuditorInstance) -> J {
    obj! {
        "bootTime" => n(value.boot_time),
        "startPosition" => n(value.start_position),
        "predecessorKey" => value.predecessor_key.as_ref().map_or(J::Null, |k| h(k)),
        "handoffSig" => value.handoff_sig.as_ref().map_or(J::Null, |k| h(k)),
    }
}

fn result_json(result: &PrefixSearchResult) -> J {
    match result.outcome {
        PrefixSearchOutcome::Inclusion => {
            obj! { "type" => s("inclusion"), "depth" => n(u64::from(result.depth)) }
        }
        PrefixSearchOutcome::NonInclusionLeaf { leaf } => obj! {
            "type" => s("nonInclusionLeaf"),
            "depth" => n(u64::from(result.depth)),
            "leaf" => obj! { "vrfOutput" => h(&leaf.vrf_output), "commitment" => h(&leaf.commitment) },
        },
        PrefixSearchOutcome::NonInclusionParent => {
            obj! { "type" => s("nonInclusionParent"), "depth" => n(u64::from(result.depth)) }
        }
    }
}

fn searches_json(searches: &[PrefixSearch]) -> J {
    J::Arr(
        searches
            .iter()
            .map(|q| {
                obj! {
                    "vrfOutput" => h(&q.vrf_output),
                    "commitment" => q.commitment.as_ref().map_or(J::Null, |c| h(c)),
                }
            })
            .collect(),
    )
}

/// The opening the log "drew" for a label's version: deterministic here, so
/// the fixture regenerates byte for byte. A real log draws 16 random bytes.
fn opening(label: &[u8], version: u32) -> [u8; OPENING_LEN] {
    let digest = hash(&[
        b"peachy-kt-fixture-opening",
        &[0x00],
        label,
        &version.to_be_bytes(),
    ]);
    let mut out = [0u8; OPENING_LEN];
    out.copy_from_slice(&digest[..OPENING_LEN]);
    out
}

// ---------------------------------------------------------------------------
// The fixture
// ---------------------------------------------------------------------------

struct Deployment {
    log_key: SecretKey,
    vrf: VrfSecretKey,
    auditor_keys: Vec<SecretKey>,
    profile: Profile,
    configs: Vec<Configuration>,
}

fn deployment() -> Gen<Deployment> {
    let log_key = SecretKey::from_seed(&LOG_SEED);
    let vrf = g(VrfSecretKey::from_seed(&VRF_SEED), "VRF key")?;
    let auditor_keys: Vec<SecretKey> = AUDITOR_SEEDS
        .iter()
        .map(|(seed, _)| SecretKey::from_seed(seed))
        .collect();
    let auditors = AUDITOR_SEEDS
        .iter()
        .map(|(seed, start_pos)| Auditor {
            public_key: public(seed),
            start_pos: *start_pos,
        })
        .collect();
    let profile = g(
        Profile::new(
            log_key.public_key().to_bytes(),
            vrf.public_key().to_bytes(),
            auditors,
        ),
        "profile",
    )?;
    let configs = profile.configurations();
    Ok(Deployment {
        log_key,
        vrf,
        auditor_keys,
        profile,
        configs,
    })
}

fn configuration_cases(cases: &mut Cases, d: &Deployment) -> Gen<()> {
    for (i, (config, auditor)) in d.configs.iter().zip(d.profile.auditors()).enumerate() {
        g(check_configuration(config), "profile configuration")?;
        let bytes = g(encode(config), "configuration")?;
        cases.ok(
            &format!("configuration/auditor-{i}"),
            "configuration",
            "The draft's Configuration with the profile's parameters, one per auditor: what every tree head signature and auditor head signature covers",
            obj! {
                "signaturePublicKey" => h(d.profile.signature_public_key()),
                "vrfPublicKey" => h(d.profile.vrf_public_key()),
                "auditorPublicKey" => h(&auditor.public_key),
                "auditorStartPos" => n(auditor.start_pos),
            },
            obj! { "bytes" => h(&bytes) },
        )?;
    }
    let good = &d.configs[0];
    let good_bytes = g(encode(good), "configuration")?;
    cases.ok(
        "configuration-check/the-profile",
        "configuration_check",
        "A configuration carrying exactly the profile's parameters",
        obj! { "bytes" => h(&good_bytes) },
        obj! { "accepted" => J::Bool(true) },
    )?;
    let mut off: Vec<(&str, &str, Configuration)> = Vec::new();
    let mut c = good.clone();
    c.reasonable_monitoring_window = 14 * DAY_MS;
    off.push((
        "fourteen-day-window",
        "A fourteen-day monitoring window is the draft's example, not the profile's day",
        c,
    ));
    let mut c = good.clone();
    c.maximum_lifetime = Some(365 * DAY_MS);
    off.push((
        "a-lifetime",
        "The profile keeps every entry: a maximum lifetime is a new configuration version",
        c,
    ));
    let mut c = good.clone();
    c.max_ahead = 2 * DAY_MS;
    off.push((
        "wider-clock",
        "A head 48 hours ahead is outside the profile's clock window",
        c,
    ));
    let mut c = good.clone();
    c.mode = ModeConfig::ThirdPartyAuditing {
        max_auditor_lag: 30 * DAY_MS,
        auditor_start_pos: 0,
        auditor_public_key: d.profile.auditors()[0].public_key.to_vec(),
    };
    off.push((
        "lazy-auditor",
        "An auditor allowed thirty days of lag would let a split view last a month",
        c,
    ));
    let mut c = good.clone();
    c.mode = ModeConfig::ContactMonitoring {
        leaf_public_key: d.profile.auditors()[0].public_key.to_vec(),
    };
    off.push((
        "contact-monitoring",
        "The profile runs in third-party auditing mode only",
        c,
    ));
    for (name, why, config) in off {
        let bytes = g(encode(&config), "configuration")?;
        cases.refuse(
            &format!("configuration-check/{name}"),
            "configuration_check",
            why,
            obj! { "bytes" => h(&bytes) },
            check_configuration(&config),
        )?;
    }
    Ok(())
}

fn label_cases(cases: &mut Cases) -> Gen<()> {
    let good: Vec<(&str, &str, Label)> = vec![
        (
            "account",
            "0x61 followed by the actor id's 16 raw bytes",
            Label::account(ADA_ACTOR),
        ),
        (
            "handle",
            "0x68 followed by the handle as stored: lowercase UTF-8, no @",
            g(Label::handle("ada"), "label")?,
        ),
        (
            "handle-non-ascii",
            "A lowercase non-ASCII handle is carried as its UTF-8 bytes",
            g(Label::handle("zoë"), "label")?,
        ),
        (
            "handle-longest",
            "254 bytes is the longest handle: the label is opaque<0..255> and the kind takes one",
            g(Label::handle(&"a".repeat(254)), "label")?,
        ),
        (
            "phone",
            "0x70 followed by the 32-byte blind index of the number, never the number",
            Label::phone(phone_lookup()),
        ),
        (
            "auditor-instance",
            "0x6b followed by an auditor instance's Ed25519 key",
            Label::auditor_instance(public(&AUDITOR_SEEDS[0].0)),
        ),
    ];
    for (name, why, label) in good {
        let bytes = g(label.to_bytes(), "label")?;
        if g(Label::from_bytes(&bytes), "label")? != label {
            return Err(format!("label {name} does not round-trip"));
        }
        let kind = g(label_kind(&bytes), "label kind")?;
        cases.ok(
            &format!("label/{name}"),
            "label",
            why,
            label_input(&label),
            obj! { "bytes" => h(&bytes), "kind" => J::Str(char::from(kind).to_string()) },
        )?;
    }
    cases.refuse(
        "label/handle-uppercase",
        "label",
        "A handle label is built from the stored, lowercase handle; an uppercase one is a caller's bug",
        obj! { "type" => s("handle"), "handle" => s("Ada") },
        Label::handle("Ada"),
    )?;
    cases.refuse(
        "label/handle-too-long",
        "label",
        "255 bytes of handle plus the kind byte would not fit opaque label<0..255>",
        obj! { "type" => s("handle"), "handle" => J::Str("a".repeat(255)) },
        Label::handle(&"a".repeat(255)),
    )?;
    let bad: Vec<(&str, &str, Vec<u8>)> = vec![
        ("empty", "No kind byte", vec![]),
        (
            "unknown-kind",
            "A kind the profile does not define",
            b"zebra".to_vec(),
        ),
        (
            "account-short",
            "An actor id is exactly 16 bytes",
            [&[0x61][..], &[0x01; 15]].concat(),
        ),
        (
            "account-long",
            "An actor id is exactly 16 bytes",
            [&[0x61][..], &[0x01; 17]].concat(),
        ),
        (
            "phone-short",
            "A blind index is exactly 32 bytes",
            [&[0x70][..], &[0x11; 31]].concat(),
        ),
        (
            "auditor-instance-long",
            "An instance key is exactly 32 bytes",
            [&[0x6b][..], &[0x22; 33]].concat(),
        ),
        ("handle-empty", "A handle has at least one byte", vec![0x68]),
        ("handle-not-utf8", "A handle is UTF-8", vec![0x68, 0xff]),
        (
            "handle-uppercase",
            "A logged handle is lowercase",
            b"hAda".to_vec(),
        ),
    ];
    for (name, why, bytes) in bad {
        cases.refuse(
            &format!("label-decode/{name}"),
            "label_decode",
            why,
            obj! { "bytes" => h(&bytes) },
            Label::from_bytes(&bytes),
        )?;
    }
    Ok(())
}

fn phone_lookup() -> [u8; 32] {
    // A stand-in for the keyed blind index of an E.164 number: the real one
    // is an HMAC under a key only the contact-matching service holds.
    hash(&[b"peachy-kt-fixture-phone-lookup"])
}

fn value_cases(cases: &mut Cases) -> Gen<()> {
    let ada = SecretKey::from_seed(&ADA_ACCOUNT_SEED);
    let set = g(
        DeviceSet::new(vec![device("ada-phone", &[0xa1; 32], &ada)?]),
        "device set",
    )?;
    let live = AccountValue::Live {
        account_identity_key: ada.public_key().to_bytes(),
        device_set_root: set.root(),
    };
    for (name, why, value) in [
        (
            "live",
            "kind 1, the account identity key, the device set's root",
            live,
        ),
        (
            "closed",
            "kind 0 and nothing else: the account was deleted",
            AccountValue::Closed,
        ),
    ] {
        let bytes = value.to_bytes();
        if g(AccountValue::from_bytes(&bytes), "account value")? != value {
            return Err(format!("account value {name} does not round-trip"));
        }
        cases.ok(
            &format!("account-value/{name}"),
            "account_value",
            why,
            account_value_input(&value),
            obj! { "bytes" => h(&bytes) },
        )?;
    }
    let live_bytes = live.to_bytes();
    let bad: Vec<(&str, &str, Vec<u8>)> = vec![
        ("empty", "No kind", vec![]),
        ("unknown-kind", "Kind 2 is not defined", vec![2]),
        (
            "closed-with-data",
            "A closed value carries nothing after its kind",
            vec![0, 0],
        ),
        (
            "live-truncated",
            "A live value is exactly 65 bytes",
            live_bytes[..64].to_vec(),
        ),
        (
            "live-trailing",
            "Trailing bytes are refused",
            [&live_bytes[..], &[0]].concat(),
        ),
    ];
    for (name, why, bytes) in bad {
        cases.refuse(
            &format!("account-value-decode/{name}"),
            "account_value_decode",
            why,
            obj! { "bytes" => h(&bytes) },
            AccountValue::from_bytes(&bytes),
        )?;
    }

    for (name, why, value) in [
        (
            "held",
            "opaque actor_id<0..16> holding the 16-byte actor id",
            MappingValue {
                actor_id: Some(ADA_ACTOR),
            },
        ),
        (
            "released",
            "An empty actor id: the address was released",
            MappingValue { actor_id: None },
        ),
    ] {
        let bytes = value.to_bytes();
        if g(MappingValue::from_bytes(&bytes), "mapping value")? != value {
            return Err(format!("mapping value {name} does not round-trip"));
        }
        cases.ok(
            &format!("mapping-value/{name}"),
            "mapping_value",
            why,
            mapping_value_input(&value),
            obj! { "bytes" => h(&bytes) },
        )?;
    }
    let bad: Vec<(&str, &str, Vec<u8>)> = vec![
        ("empty", "No length", vec![]),
        ("one-byte-id", "An actor id is 0 or 16 bytes", vec![1, 7]),
        (
            "seventeen-bytes",
            "Longer than the vector allows",
            [&[17][..], &[0x01; 17]].concat(),
        ),
        ("trailing", "Trailing bytes are refused", vec![0, 0]),
    ];
    for (name, why, bytes) in bad {
        cases.refuse(
            &format!("mapping-value-decode/{name}"),
            "mapping_value_decode",
            why,
            obj! { "bytes" => h(&bytes) },
            MappingValue::from_bytes(&bytes),
        )?;
    }

    let predecessor = SecretKey::from_seed(&AUDITOR_SEEDS[0].0);
    let successor = public(&[0x32; 32]);
    let mut handoff_message = b"peachy-kt-fixture-handoff".to_vec();
    handoff_message.extend_from_slice(&successor);
    let first = AuditorInstance {
        boot_time: T0 - HOUR_MS,
        start_position: 0,
        predecessor_key: None,
        handoff_sig: None,
    };
    let handoff = AuditorInstance {
        boot_time: T0 + 3 * DAY_MS,
        start_position: 7,
        predecessor_key: Some(predecessor.public_key().to_bytes()),
        handoff_sig: Some(predecessor.sign(&handoff_message)),
    };
    let cold = AuditorInstance {
        handoff_sig: None,
        ..handoff
    };
    for (name, why, value) in [
        (
            "first",
            "The first instance: no predecessor, no handoff",
            first,
        ),
        (
            "handoff",
            "A relaunch the predecessor signed over (the signature's bytes are opaque here)",
            handoff,
        ),
        (
            "cold-start",
            "A predecessor but no handoff signature: a cold start, shown publicly as one",
            cold,
        ),
    ] {
        let bytes = g(value.to_bytes(), "auditor instance")?;
        if g(AuditorInstance::from_bytes(&bytes), "auditor instance")? != value {
            return Err(format!("auditor instance {name} does not round-trip"));
        }
        cases.ok(
            &format!("auditor-instance/{name}"),
            "auditor_instance",
            why,
            auditor_instance_input(&value),
            obj! { "bytes" => h(&bytes) },
        )?;
    }
    let orphan = AuditorInstance {
        predecessor_key: None,
        ..handoff
    };
    cases.refuse(
        "auditor-instance/orphan-signature",
        "auditor_instance",
        "A handoff signature needs the predecessor key it was made with",
        auditor_instance_input(&orphan),
        orphan.to_bytes(),
    )?;
    let first_bytes = g(first.to_bytes(), "auditor instance")?;
    let mut orphan_bytes = first_bytes[..17].to_vec();
    orphan_bytes.push(64);
    orphan_bytes.extend([0x44; 64]);
    let mut short_key = first_bytes[..16].to_vec();
    short_key.push(31);
    short_key.extend([0x33; 31]);
    short_key.push(0);
    let mut short_sig = first_bytes[..16].to_vec();
    short_sig.push(32);
    short_sig.extend([0x33; 32]);
    short_sig.push(63);
    short_sig.extend([0x44; 63]);
    for (name, why, bytes) in [
        (
            "orphan-signature",
            "A signature with no predecessor key",
            orphan_bytes,
        ),
        ("short-key", "A predecessor key is 0 or 32 bytes", short_key),
        (
            "short-signature",
            "A handoff signature is 0 or 64 bytes",
            short_sig,
        ),
        (
            "trailing",
            "Trailing bytes are refused",
            [&first_bytes[..], &[0]].concat(),
        ),
    ] {
        cases.refuse(
            &format!("auditor-instance-decode/{name}"),
            "auditor_instance_decode",
            why,
            obj! { "bytes" => h(&bytes) },
            AuditorInstance::from_bytes(&bytes),
        )?;
    }
    Ok(())
}

/// A device set case: name, why, the account that certified the devices,
/// the devices in the order given, the indexes to prove.
type SetCase<'a> = (String, &'a str, &'a SecretKey, Vec<DeviceEntry>, Vec<usize>);

fn device_set_cases(cases: &mut Cases) -> Gen<()> {
    let ada = SecretKey::from_seed(&ADA_ACCOUNT_SEED);
    let many = SecretKey::from_seed(&MANY_ACCOUNT_SEED);
    let mut sets: Vec<SetCase> = Vec::new();
    sets.push((
        "empty".into(),
        "The empty set's root is a fixed hash, not zeros",
        &ada,
        vec![],
        vec![],
    ));
    let phone = device("ada-phone", &[0xa1; 32], &ada)?;
    let laptop = device("ada-laptop", &[0xa2; 32], &ada)?;
    let tablet = device("ada-tablet", &[0xa3; 32], &ada)?;
    sets.push((
        "one".into(),
        "One device: the root is its leaf",
        &ada,
        vec![phone.clone()],
        vec![0],
    ));
    sets.push((
        "two".into(),
        "Two devices, given out of key order: entries are sorted by device key",
        &ada,
        vec![laptop.clone(), phone.clone()],
        vec![0, 1],
    ));
    sets.push((
        "three".into(),
        "Three devices: the left subtree holds the largest power of two below the count",
        &ada,
        vec![phone.clone(), laptop.clone(), tablet.clone()],
        vec![0, 1, 2],
    ));
    let mut sixty_four = Vec::new();
    for i in 0..64u8 {
        let mut seed = [0x5d; 32];
        seed[0] = i;
        sixty_four.push(device(&format!("device-{i:02}"), &seed, &many)?);
    }
    sets.push((
        "sixty-four".into(),
        "Sixty-four devices, a full tree six levels deep",
        &many,
        sixty_four,
        vec![0, 1, 31, 32, 62, 63],
    ));
    for (name, why, account, entries, indexes) in sets {
        let set = g(DeviceSet::new(entries.clone()), "device set")?;
        let root = set.root();
        if entries.is_empty() && root != empty_root() {
            return Err("the empty set's root".into());
        }
        let mut inclusions = Vec::new();
        for &i in &indexes {
            let inclusion = g(set.inclusion(i), "device inclusion")?;
            g(
                inclusion.verify(&set.entries()[i], &root),
                "device inclusion",
            )?;
            inclusions.push(inclusion_json(&inclusion));
        }
        cases.ok(
            &format!("device-set/{name}"),
            "device_set",
            why,
            obj! {
                "accountIdentityKey" => h(&account.public_key().to_bytes()),
                "devices" => J::Arr(entries.iter().map(device_json).collect()),
                "inclusionIndexes" => J::Arr(indexes.iter().map(|&i| n(i as u64)).collect()),
            },
            obj! {
                "root" => h(&root),
                "sortedDeviceKeys" => J::Arr(set.entries().iter().map(|e| h(&e.device_key)).collect()),
                "leafHashes" => J::Arr(set.entries().iter().map(|e| e.leaf_hash().map(|v| h(&v))).collect::<peachy_keytrans::Result<Vec<_>>>().map_err(|e| e.to_string())?),
                "inclusions" => J::Arr(inclusions),
            },
        )?;
    }

    let twin = DeviceEntry {
        device_id: b"ada-twin".to_vec(),
        ..phone.clone()
    };
    cases.refuse(
        "device-set/one-key-twice",
        "device_set",
        "Two entries with one device key",
        obj! { "accountIdentityKey" => h(&ada.public_key().to_bytes()), "devices" => J::Arr(vec![device_json(&phone), device_json(&twin)]), "inclusionIndexes" => J::Arr(vec![]) },
        DeviceSet::new(vec![phone.clone(), twin]),
    )?;
    let namesake = device("ada-phone", &[0xa4; 32], &ada)?;
    cases.refuse(
        "device-set/one-id-twice",
        "device_set",
        "Two entries with one device id",
        obj! { "accountIdentityKey" => h(&ada.public_key().to_bytes()), "devices" => J::Arr(vec![device_json(&phone), device_json(&namesake)]), "inclusionIndexes" => J::Arr(vec![]) },
        DeviceSet::new(vec![phone.clone(), namesake]),
    )?;
    let long_id = device(&"d".repeat(65), &[0xa5; 32], &ada)?;
    cases.refuse(
        "device-set/id-too-long",
        "device_set",
        "A device id is 1 to 64 ASCII bytes",
        obj! { "accountIdentityKey" => h(&ada.public_key().to_bytes()), "devices" => J::Arr(vec![device_json(&long_id)]), "inclusionIndexes" => J::Arr(vec![]) },
        DeviceSet::new(vec![long_id]),
    )?;

    let set = g(
        DeviceSet::new(vec![phone.clone(), laptop.clone(), tablet.clone()]),
        "device set",
    )?;
    let root = set.root();
    let at = |i: usize| -> Gen<(DeviceEntry, DeviceInclusion)> {
        Ok((
            set.entries()[i].clone(),
            g(set.inclusion(i), "device inclusion")?,
        ))
    };
    let (entry, good) = at(2)?;
    cases.ok(
        "device-inclusion/three-last",
        "device_inclusion",
        "The last of three devices proves its membership with one sibling, the left pair's node",
        obj! { "entry" => device_json(&entry), "inclusion" => inclusion_json(&good), "root" => h(&root) },
        obj! { "verified" => J::Bool(true) },
    )?;
    let (other, _) = at(0)?;
    let mut negatives: Vec<(&str, &str, DeviceEntry, DeviceInclusion, Hash)> = vec![
        (
            "another-device",
            "A path proves its own entry, not a sibling's",
            other,
            good.clone(),
            root,
        ),
        (
            "another-root",
            "The empty set's root is not this set's",
            entry.clone(),
            good.clone(),
            empty_root(),
        ),
    ];
    let mut outside = good.clone();
    outside.index = 3;
    negatives.push((
        "index-outside",
        "An index at or beyond the size",
        entry.clone(),
        outside,
        root,
    ));
    let mut long = good.clone();
    long.path.push([0; 32]);
    negatives.push((
        "path-too-long",
        "A sibling more than the tree has",
        entry.clone(),
        long,
        root,
    ));
    let mut short = good.clone();
    short.path.clear();
    negatives.push((
        "path-too-short",
        "A sibling fewer than the tree has",
        entry.clone(),
        short,
        root,
    ));
    let mut moved = good.clone();
    moved.index = 1;
    negatives.push((
        "wrong-index",
        "The same siblings at another position compute another root",
        entry,
        moved,
        root,
    ));
    for (name, why, entry, inclusion, root) in negatives {
        cases.refuse(
            &format!("device-inclusion/{name}"),
            "device_inclusion",
            why,
            obj! { "entry" => device_json(&entry), "inclusion" => inclusion_json(&inclusion), "root" => h(&root) },
            inclusion.verify(&entry, &root),
        )?;
    }
    Ok(())
}

fn commitment_cases(cases: &mut Cases) -> Gen<()> {
    let value = UpdateValue { value: vec![0xcc] };
    let c = g(commit(&[0x0f; 16], b"ab", 1, &value), "commitment")?;
    cases.ok(
        "commitment/independent",
        "commitment",
        "HMAC-SHA256 under Kc = d821f8790d97709796b4d7903357c3f5 over opening || label<1> || version<4> || value<4>, checked against openssl",
        obj! {
            "opening" => h(&[0x0f; 16]),
            "label" => h(b"ab"),
            "version" => n(1),
            "value" => h(&value.value),
        },
        obj! { "commitment" => h(&c) },
    )
}

/// One update in the log: a label's next version and its value.
#[derive(Clone)]
struct Update {
    label: Label,
    value: Vec<u8>,
}

/// One version of a label as the log holds it.
#[derive(Clone)]
struct Logged {
    label: Vec<u8>,
    version: u32,
    leaf: PrefixLeaf,
}

struct History {
    timestamps: Vec<u64>,
    prefix_roots: Vec<Hash>,
    logged: Vec<Logged>,
    log: MemoryLog,
    /// The log itself, holding exactly the entries above.
    prover: Log,
    /// The entries, to build other logs from.
    entries: Vec<(u64, Vec<Update>)>,
}

/// A live account value: `key`'s identity key and its devices' set root.
fn account(key: &[u8; 32], devices: Vec<DeviceEntry>) -> Gen<Vec<u8>> {
    let set = g(DeviceSet::new(devices), "device set")?;
    Ok(AccountValue::Live {
        account_identity_key: *key,
        device_set_root: set.root(),
    }
    .to_bytes())
}

/// The log's history: who changed what, entry by entry.
fn history_updates() -> Gen<Vec<(u64, Vec<Update>)>> {
    let ada = SecretKey::from_seed(&ADA_ACCOUNT_SEED);
    let grace = SecretKey::from_seed(&GRACE_ACCOUNT_SEED);
    let phone = device("ada-phone", &[0xa1; 32], &ada)?;
    let laptop = device("ada-laptop", &[0xa2; 32], &ada)?;
    let grace_phone = device("grace-phone", &[0xb1; 32], &grace)?;
    let account = |key: &SecretKey, devices: Vec<DeviceEntry>| -> Gen<Vec<u8>> {
        account(&key.public_key().to_bytes(), devices)
    };
    let held = |actor: [u8; 16]| {
        MappingValue {
            actor_id: Some(actor),
        }
        .to_bytes()
    };
    let released = MappingValue { actor_id: None }.to_bytes();
    let attested = AuditorInstance {
        boot_time: T0 - HOUR_MS,
        start_position: 0,
        predecessor_key: None,
        handoff_sig: None,
    };
    let up = |label: Label, value: Vec<u8>| Update { label, value };
    Ok(vec![
        (
            T0,
            vec![
                up(
                    Label::account(ADA_ACTOR),
                    account(&ada, vec![phone.clone()])?,
                ),
                up(g(Label::handle("ada"), "label")?, held(ADA_ACTOR)),
            ],
        ),
        (
            T0 + 6 * HOUR_MS,
            vec![
                up(
                    Label::account(GRACE_ACTOR),
                    account(&grace, vec![grace_phone])?,
                ),
                up(g(Label::handle("grace"), "label")?, held(GRACE_ACTOR)),
            ],
        ),
        (
            T0 + 12 * HOUR_MS,
            vec![up(
                Label::auditor_instance(public(&AUDITOR_SEEDS[0].0)),
                g(attested.to_bytes(), "auditor instance")?,
            )],
        ),
        (
            T0 + DAY_MS,
            vec![up(
                Label::account(ADA_ACTOR),
                account(&ada, vec![phone, laptop.clone()])?,
            )],
        ),
        (
            T0 + DAY_MS + 6 * HOUR_MS,
            vec![up(Label::phone(phone_lookup()), held(GRACE_ACTOR))],
        ),
        (
            T0 + 2 * DAY_MS,
            vec![
                up(g(Label::handle("ada"), "label")?, released.clone()),
                up(g(Label::handle("lovelace"), "label")?, held(ADA_ACTOR)),
            ],
        ),
        (
            T0 + 2 * DAY_MS + HOUR_MS,
            vec![
                up(Label::account(GRACE_ACTOR), AccountValue::Closed.to_bytes()),
                up(g(Label::handle("grace"), "label")?, released.clone()),
                up(Label::phone(phone_lookup()), released),
            ],
        ),
        (
            T0 + 3 * DAY_MS,
            vec![up(Label::account(ADA_ACTOR), account(&ada, vec![laptop])?)],
        ),
        // An entry that changes nothing: the log still appends on its
        // cadence, and it may be distinguished.
        (T0 + 3 * DAY_MS + 12 * HOUR_MS, vec![]),
    ])
}

fn update_why(label: &Label, version: u32, value: &[u8]) -> String {
    let what = match label {
        Label::Account { .. } if value == [0] => "the account closed".to_string(),
        Label::Account { .. } => "the account's identity key and device set".to_string(),
        Label::Handle { handle } if value == [0] => format!("the handle {handle} released"),
        Label::Handle { handle } => format!("who holds the handle {handle}"),
        Label::Phone { .. } if value == [0] => "the phone number released".to_string(),
        Label::Phone { .. } => "who holds a phone number, by its blind index".to_string(),
        Label::AuditorInstance { .. } => "the attested auditor's first instance".to_string(),
    };
    format!("Version {version}: {what}. The VRF proof gives the prefix tree's search key; the opening gives the commitment")
}

fn log_cases(cases: &mut Cases, d: &Deployment) -> Gen<History> {
    let vrf_public = d.vrf.public_key();
    let mut versions: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut history = History {
        timestamps: Vec::new(),
        prefix_roots: Vec::new(),
        logged: Vec::new(),
        log: MemoryLog::new(),
        prover: empty_log(d)?,
        entries: history_updates()?,
    };
    for (entry, (timestamp, updates)) in history.entries.clone().into_iter().enumerate() {
        for (i, update) in updates.iter().enumerate() {
            let label = g(update.label.to_bytes(), "label")?;
            let version = *versions.get(&label).unwrap_or(&0);
            versions.insert(label.clone(), version + 1);
            let open = opening(&label, version);
            let value = UpdateValue {
                value: update.value.clone(),
            };
            let commitment = g(commit(&open, &label, version, &value), "commitment")?;
            let (proof, vrf_output) = g(d.vrf.prove_label(&label, version), "VRF")?;
            if g(vrf_public.verify_label(&label, version, &proof), "VRF")? != vrf_output {
                return Err("the VRF disagrees with itself".into());
            }
            let leaf = PrefixLeaf {
                vrf_output,
                commitment,
            };
            history.logged.push(Logged {
                label: label.clone(),
                version,
                leaf,
            });
            cases.ok(
                &format!("update/entry-{entry}-{i}"),
                "update",
                &update_why(&update.label, version, &update.value),
                obj! {
                    "vrfPublicKey" => h(&vrf_public.to_bytes()),
                    "label" => h(&label),
                    "version" => n(u64::from(version)),
                    "value" => h(&update.value),
                    "opening" => h(&open),
                    "vrfProof" => h(&proof),
                },
                obj! {
                    "vrfInput" => h(&g(vrf_input(&label, version), "VRF input")?),
                    "vrfOutput" => h(&vrf_output),
                    "commitment" => h(&commitment),
                },
            )?;
        }
        // The prover appends the same entry; its records must be the ones
        // computed above, and its prefix tree's root is the entry's.
        let made = append(&mut history.prover, timestamp, &updates)?;
        for (label, version) in &made {
            let logged = history
                .logged
                .iter()
                .find(|l| l.label == *label && l.version == *version)
                .ok_or("the prover logged a version the fixture did not")?;
            let records = g(history.prover.store().label_versions(label), "versions")?;
            let record = records
                .get(*version as usize)
                .ok_or("the prover lost a version")?;
            if record.leaf() != logged.leaf || record.position != entry as u64 {
                return Err(format!("the prover logged {entry}'s update differently"));
            }
        }
        let logged_entry = g(history.prover.store().entry(entry as u64), "log entry")?;
        if logged_entry.timestamp != timestamp {
            return Err("the prover logged another timestamp".into());
        }
        let root = logged_entry.prefix_tree;
        let leaves: Vec<PrefixLeaf> = history.logged.iter().map(|l| l.leaf).collect();
        cases.ok(
            &format!("prefix-tree/entry-{entry}"),
            "prefix_tree",
            "The prefix tree's root over every label version logged so far: 0x02 leaves, 0x03 parents, a leaf at the shallowest depth no other key shares",
            obj! {
                "leaves" => J::Arr(leaves.iter().map(|l| obj! { "vrfOutput" => h(&l.vrf_output), "commitment" => h(&l.commitment) }).collect()),
            },
            obj! { "root" => h(&root) },
        )?;
        history.log.push(g(
            log_leaf_hash(&LogEntry {
                timestamp,
                prefix_tree: root,
            }),
            "log leaf",
        )?);
        history.timestamps.push(timestamp);
        history.prefix_roots.push(root);
    }

    let size = history.log.len();
    let mut roots = Vec::new();
    for m in 1..=size {
        let root = g(history.log.root(m), "log root")?;
        if root != g(history.prover.root(m), "log root")? {
            return Err(format!("the prover's log root at {m} differs"));
        }
        roots.push(root);
    }
    let leaf_hashes: Vec<Hash> = (0..size)
        .map(|i| g(history.log.leaf(i), "log leaf"))
        .collect::<Gen<_>>()?;
    let timestamps = history.timestamps.clone();
    let ts = |i: u64| -> peachy_keytrans::Result<u64> {
        usize::try_from(i)
            .ok()
            .and_then(|i| timestamps.get(i))
            .copied()
            .ok_or(Error::InvalidArgument("entry outside the log"))
    };
    let distinguished = g(
        distinguished_entries(size, REASONABLE_MONITORING_WINDOW_MS, ts),
        "distinguished entries",
    )?;
    let rightmost = g(
        rightmost_distinguished(size, REASONABLE_MONITORING_WINDOW_MS, ts),
        "rightmost distinguished",
    )?;
    if rightmost != distinguished.last().copied() {
        return Err("the rightmost distinguished entry is not the last one".into());
    }
    if g(history.prover.distinguished_entries(), "distinguished")? != distinguished {
        return Err("the prover's distinguished entries differ".into());
    }
    cases.ok(
        "log/history",
        "log",
        "Nine entries over three and a half days: each leaf is the hash of its LogEntry (timestamp, prefix root); roots at every size; the distinguished entries for a one-day window",
        obj! {
            "entries" => J::Arr(
                history
                    .timestamps
                    .iter()
                    .zip(&history.prefix_roots)
                    .map(|(t, r)| obj! { "timestamp" => n(*t), "prefixRoot" => h(r) })
                    .collect(),
            ),
            "reasonableMonitoringWindow" => n(REASONABLE_MONITORING_WINDOW_MS),
        },
        obj! {
            "leafHashes" => hashes(&leaf_hashes),
            "roots" => hashes(&roots),
            "distinguished" => nums(&distinguished),
            "rightmostDistinguished" => rightmost.map_or(J::Null, n),
        },
    )?;
    Ok(history)
}

fn prefix_proof_cases(cases: &mut Cases, d: &Deployment, history: &History) -> Gen<()> {
    let find = |label: &[u8], version: u32| -> Gen<PrefixSearch> {
        let logged = history
            .logged
            .iter()
            .find(|l| l.label == label && l.version == version)
            .ok_or_else(|| "no such logged version".to_string())?;
        Ok(PrefixSearch {
            vrf_output: logged.leaf.vrf_output,
            commitment: Some(logged.leaf.commitment),
        })
    };
    let absent = |label: &[u8], version: u32| -> Gen<PrefixSearch> {
        let (_, vrf_output) = g(d.vrf.prove_label(label, version), "VRF")?;
        Ok(PrefixSearch {
            vrf_output,
            commitment: None,
        })
    };
    let ada_account = g(Label::account(ADA_ACTOR).to_bytes(), "label")?;
    let ada_handle = g(g(Label::handle("ada"), "label")?.to_bytes(), "label")?;
    let nobody = g(g(Label::handle("nobody"), "label")?.to_bytes(), "label")?;
    let last = history.prefix_roots.len() - 1;
    let batches: Vec<(&str, &str, Hash, Vec<PrefixSearch>)> = vec![
        (
            "empty-tree",
            "A search in an empty tree ends at the missing root, depth 0; the root is 32 zero bytes",
            EMPTY,
            vec![absent(&ada_account, 0)?],
        ),
        (
            "entry-0-inclusion",
            "One inclusion in a two-leaf tree",
            history.prefix_roots[0],
            vec![find(&ada_account, 0)?],
        ),
        (
            "entry-8-batch",
            "A batch in the last entry's tree: two versions present, the next account version and an unknown handle absent",
            history.prefix_roots[last],
            vec![
                find(&ada_account, 2)?,
                absent(&ada_account, 3)?,
                find(&ada_handle, 1)?,
                absent(&nobody, 0)?,
            ],
        ),
    ];
    for (name, why, tree_root, searches) in batches {
        let keys: Vec<VrfOutput> = searches.iter().map(|q| q.vrf_output).collect();
        let proof = g(
            prefix_prove(&Nodes(history.prover.store()), &tree_root, &keys),
            "prefix proof",
        )?;
        let root = g(evaluate(&searches, &proof), "prefix proof")?;
        if root != tree_root {
            return Err(format!("prefix proof {name} evaluates to another root"));
        }
        let bytes = g(encode(&proof), "prefix proof")?;
        if g(decode::<PrefixProof>(&bytes), "prefix proof")? != proof {
            return Err(format!("prefix proof {name} does not round-trip"));
        }
        cases.ok(
            &format!("prefix-proof/{name}"),
            "prefix_proof",
            why,
            obj! { "searches" => searches_json(&searches), "proof" => h(&bytes) },
            obj! {
                "root" => h(&root),
                "results" => J::Arr(proof.results.iter().map(result_json).collect()),
                "elementCount" => n(proof.elements.len() as u64),
            },
        )?;
        if name != "entry-8-batch" {
            continue;
        }
        let mut short = proof.clone();
        short.elements.pop();
        let mut long = proof.clone();
        long.elements.push([0x55; 32]);
        let mut blind = searches.clone();
        blind[0].commitment = None;
        for (bad, why, searches, proof) in [
            (
                "too-few-elements",
                "A copath value missing",
                searches.clone(),
                short,
            ),
            (
                "too-many-elements",
                "A copath value left over",
                searches.clone(),
                long,
            ),
            (
                "inclusion-without-commitment",
                "An inclusion result for a search that supplied no commitment",
                blind,
                proof.clone(),
            ),
        ] {
            let bytes = g(encode(&proof), "prefix proof")?;
            cases.refuse(
                &format!("prefix-proof/{name}-{bad}"),
                "prefix_proof",
                why,
                obj! { "searches" => searches_json(&searches), "proof" => h(&bytes) },
                evaluate(&searches, &proof),
            )?;
        }
    }
    Ok(())
}

fn log_proof_cases(cases: &mut Cases, history: &mut History) -> Gen<()> {
    let specs: Vec<(&str, &str, BatchSpec)> = vec![
        (
            "first-head",
            "A client with no head: the newest entry, the root, and the roots at both auditors' heads (sizes 9 and 7)",
            BatchSpec { tree_size: 9, leaves: vec![8], retained_size: None, extra_sizes: vec![9, 7] },
        ),
        (
            "refresh",
            "A client that verified size 5 and retains its full subtrees: consistency, two entries, both auditor roots",
            BatchSpec { tree_size: 9, leaves: vec![3, 8], retained_size: Some(5), extra_sizes: vec![9, 7] },
        ),
        (
            "several-entries",
            "Inclusion of three entries a search touched, no head retained",
            BatchSpec { tree_size: 9, leaves: vec![0, 2, 5], retained_size: None, extra_sizes: vec![] },
        ),
        (
            "consistency",
            "A balanced tree of 8 from a retained size of 3, with an auditor at 6",
            BatchSpec { tree_size: 8, leaves: vec![7], retained_size: Some(3), extra_sizes: vec![6] },
        ),
    ];
    let mut first = None;
    let mut refresh = None;
    for (name, why, spec) in specs {
        let proof = g(history.log.prove(&spec), "log proof")?;
        let leaf_values: Vec<(u64, Hash)> = spec
            .leaves
            .iter()
            .map(|&i| g(history.log.leaf(i), "log leaf").map(|v| (i, v)))
            .collect::<Gen<_>>()?;
        let retained = match spec.retained_size {
            Some(m) => g(history.log.full_subtree_values(m), "retained")?,
            None => Vec::new(),
        };
        let roots = g(
            verify_batch(&spec, &leaf_values, &retained, &proof),
            "log proof",
        )?;
        if roots.root != g(history.log.root(spec.tree_size), "log root")? {
            return Err(format!("log proof {name} reaches another root"));
        }
        for (&m, r) in spec.extra_sizes.iter().zip(&roots.extra_roots) {
            if *r != g(history.log.root(m), "log root")? {
                return Err(format!("log proof {name} reaches another extra root"));
            }
        }
        let input = |proof: &[Hash], retained: &[Hash]| {
            obj! {
                "treeSize" => n(spec.tree_size),
                "leaves" => nums(&spec.leaves),
                "retainedSize" => spec.retained_size.map_or(J::Null, n),
                "extraSizes" => nums(&spec.extra_sizes),
                "leafValues" => J::Arr(leaf_values.iter().map(|(i, v)| obj! { "index" => n(*i), "value" => h(v) }).collect()),
                "retained" => hashes(retained),
                "proof" => hashes(proof),
            }
        };
        cases.ok(
            &format!("log-proof/{name}"),
            "log_proof",
            why,
            input(&proof.elements, &retained),
            obj! {
                "root" => h(&roots.root),
                "extraRoots" => hashes(&roots.extra_roots),
                "fullSubtrees" => hashes(&roots.full_subtrees),
            },
        )?;
        if name == "first-head" {
            first = Some((spec.clone(), leaf_values.clone(), proof.elements.clone()));
        }
        if name == "refresh" {
            refresh = Some((
                spec.clone(),
                leaf_values.clone(),
                retained.clone(),
                proof.elements.clone(),
            ));
        }
        // The same proof in its wire encoding, once.
        if name == "refresh" {
            let bytes = g(encode(&proof), "inclusion proof")?;
            cases.ok(
                "log-proof/refresh-encoding",
                "inclusion_proof_decode",
                "The refresh proof as InclusionProof's bytes: a two-byte element count, then the hashes",
                obj! { "bytes" => h(&bytes) },
                obj! { "elements" => hashes(&proof.elements) },
            )?;
        }
    }
    let (spec, leaf_values, elements) = first.ok_or("no first-head proof")?;
    let mut short = elements.clone();
    short.pop();
    let proof = peachy_keytrans::wire::InclusionProof {
        elements: short.clone(),
    };
    cases.refuse(
        "log-proof/first-head-element-missing",
        "log_proof",
        "One subtree head fewer than the spec calls for",
        obj! {
            "treeSize" => n(spec.tree_size),
            "leaves" => nums(&spec.leaves),
            "retainedSize" => J::Null,
            "extraSizes" => nums(&spec.extra_sizes),
            "leafValues" => J::Arr(leaf_values.iter().map(|(i, v)| obj! { "index" => n(*i), "value" => h(v) }).collect()),
            "retained" => J::Arr(vec![]),
            "proof" => hashes(&short),
        },
        verify_batch(&spec, &leaf_values, &[], &proof),
    )?;
    let (spec, leaf_values, mut retained, elements) = refresh.ok_or("no refresh proof")?;
    // Retained values a forked log would have given this client.
    if let Some(first) = retained.first_mut() {
        first[0] ^= 1;
    }
    let proof = peachy_keytrans::wire::InclusionProof {
        elements: elements.clone(),
    };
    cases.refuse(
        "log-proof/refresh-forked-view",
        "log_proof",
        "The client's retained head disagrees with the tree the proof shows: a fork",
        obj! {
            "treeSize" => n(spec.tree_size),
            "leaves" => nums(&spec.leaves),
            "retainedSize" => spec.retained_size.map_or(J::Null, n),
            "extraSizes" => nums(&spec.extra_sizes),
            "leafValues" => J::Arr(leaf_values.iter().map(|(i, v)| obj! { "index" => n(*i), "value" => h(v) }).collect()),
            "retained" => hashes(&retained),
            "proof" => hashes(&elements),
        },
        verify_batch(&spec, &leaf_values, &retained, &proof),
    )?;
    Ok(())
}

fn head_cases(cases: &mut Cases, d: &Deployment, history: &mut History) -> Gen<()> {
    let size = history.log.len();
    let root = g(history.log.root(size), "log root")?;
    let head = g(
        sign_tree_head(&d.log_key, &d.configs, size, &root),
        "tree head",
    )?;
    if g(history.prover.tree_head(), "tree head")? != head {
        return Err("the prover signed another tree head".into());
    }
    let head_bytes = g(encode(&head), "tree head")?;
    if g(decode::<TreeHead>(&head_bytes), "tree head")? != head {
        return Err("the tree head does not round-trip".into());
    }
    for (i, config) in d.configs.iter().enumerate() {
        g(verify_tree_head(&head, config, &root), "tree head")?;
        let config_bytes = g(encode(config), "configuration")?;
        cases.ok(
            &format!("tree-head/auditor-{i}"),
            "tree_head",
            "The log signs one TreeHeadTBS per auditor's configuration; this is the signature naming that auditor",
            obj! { "configuration" => h(&config_bytes), "root" => h(&root), "head" => h(&head_bytes) },
            obj! { "tbs" => h(&g(tree_head_tbs(config, size, &root), "tree head TBS")?), "treeSize" => n(size) },
        )?;
    }
    let config0 = g(encode(&d.configs[0]), "configuration")?;
    let older_root = g(history.log.root(size - 1), "log root")?;
    cases.refuse(
        "tree-head/another-root",
        "tree_head",
        "The signature covers the root: the previous size's root does not verify",
        obj! { "configuration" => h(&config0), "root" => h(&older_root), "head" => h(&head_bytes) },
        verify_tree_head(&head, &d.configs[0], &older_root),
    )?;
    let mut resized = head.clone();
    resized.tree_size -= 1;
    cases.refuse(
        "tree-head/another-size",
        "tree_head",
        "The signature covers the tree size",
        obj! { "configuration" => h(&config0), "root" => h(&root), "head" => h(&g(encode(&resized), "tree head")?) },
        verify_tree_head(&resized, &d.configs[0], &root),
    )?;
    let stranger = d.profile.configuration(&Auditor {
        public_key: public(&STRANGER_AUDITOR_SEED),
        start_pos: 0,
    });
    cases.refuse(
        "tree-head/uncovered-auditor",
        "tree_head",
        "A head with no signature for an auditor the client carries is refused",
        obj! { "configuration" => h(&g(encode(&stranger), "configuration")?), "root" => h(&root), "head" => h(&head_bytes) },
        verify_tree_head(&head, &stranger, &root),
    )?;
    let mut swapped = head.clone();
    if swapped.signatures.len() == 2 {
        let first = swapped.signatures[0].signature.clone();
        swapped.signatures[0].signature = swapped.signatures[1].signature.clone();
        swapped.signatures[1].signature = first;
    }
    cases.refuse(
        "tree-head/signatures-swapped",
        "tree_head",
        "Each signature binds its own configuration: the other auditor's signature does not verify under this one's",
        obj! { "configuration" => h(&config0), "root" => h(&root), "head" => h(&g(encode(&swapped), "tree head")?) },
        verify_tree_head(&swapped, &d.configs[0], &root),
    )?;

    // Auditor heads: the attested auditor is current, the independent one
    // two entries behind. Each signs the timestamp of the rightmost entry
    // of the size it signs.
    let mut keyed = Vec::new();
    for (i, (key, config)) in d.auditor_keys.iter().zip(&d.configs).enumerate() {
        let at_size = size - 2 * i as u64;
        let at_root = g(history.log.root(at_size), "log root")?;
        let timestamp = history.timestamps[(at_size - 1) as usize];
        let ah = g(
            sign_auditor_tree_head(key, config, timestamp, at_size, &at_root),
            "auditor head",
        )?;
        g(
            verify_auditor_tree_head(&ah, config, &at_root),
            "auditor head",
        )?;
        let config_bytes = g(encode(config), "configuration")?;
        let ah_bytes = g(encode(&ah), "auditor head")?;
        cases.ok(
            &format!("auditor-tree-head/auditor-{i}"),
            "auditor_tree_head",
            "An auditor's signature over the configuration naming it, the rightmost entry's timestamp, the size and the root",
            obj! { "configuration" => h(&config_bytes), "root" => h(&at_root), "head" => h(&ah_bytes) },
            obj! {
                "tbs" => h(&g(auditor_tree_head_tbs(config, timestamp, at_size, &at_root), "auditor TBS")?),
                "timestamp" => n(timestamp),
                "treeSize" => n(at_size),
            },
        )?;
        if i == 0 {
            let mut later = ah.clone();
            later.timestamp += 1;
            cases.refuse(
                "auditor-tree-head/another-timestamp",
                "auditor_tree_head",
                "The signature covers the timestamp the lag bound is measured from",
                obj! { "configuration" => h(&config_bytes), "root" => h(&at_root), "head" => h(&g(encode(&later), "auditor head")?) },
                verify_auditor_tree_head(&later, config, &at_root),
            )?;
            let log_signed = g(
                sign_auditor_tree_head(key, config, timestamp, at_size, &at_root).map(|mut h| {
                    h.signature = d.log_key.sign(&h.signature).to_vec();
                    h
                }),
                "auditor head",
            )?;
            cases.refuse(
                "auditor-tree-head/not-the-auditors-key",
                "auditor_tree_head",
                "A signature by the log's key is not the auditor's",
                obj! { "configuration" => h(&config_bytes), "root" => h(&at_root), "head" => h(&g(encode(&log_signed), "auditor head")?) },
                verify_auditor_tree_head(&log_signed, config, &at_root),
            )?;
        }
        let kept = audit(d, &mut history.prover, i, at_size)?;
        if kept.auditor_tree_head != ah {
            return Err("the auditor signed another head for the log".into());
        }
        keyed.push(kept);
    }
    let full = FullTreeHead::Updated {
        tree_head: head.clone(),
        auditor_tree_heads: keyed.clone(),
    };
    let full_bytes = g(encode(&full), "full tree head")?;
    if g(decode::<FullTreeHead>(&full_bytes), "full tree head")? != full {
        return Err("the full tree head does not round-trip".into());
    }
    cases.ok(
        "full-tree-head/updated",
        "full_tree_head_decode",
        "head_type updated (2), the tree head with one signature per auditor, then one keyed auditor head per auditor",
        obj! { "bytes" => h(&full_bytes) },
        obj! {
            "headType" => s("updated"),
            "treeSize" => n(head.tree_size),
            "signatureAuditors" => J::Arr(head.signatures.iter().map(|sig| h(&sig.auditor_public_key)).collect()),
            "auditorHeads" => J::Arr(keyed.iter().map(|k| obj! {
                "auditorPublicKey" => h(&k.auditor_public_key),
                "timestamp" => n(k.auditor_tree_head.timestamp),
                "treeSize" => n(k.auditor_tree_head.tree_size),
            }).collect()),
        },
    )?;
    let same = g(encode(&FullTreeHead::Same), "full tree head")?;
    cases.ok(
        "full-tree-head/same",
        "full_tree_head_decode",
        "head_type same (1): the head the client advertised still stands, and nothing follows",
        obj! { "bytes" => h(&same) },
        obj! { "headType" => s("same") },
    )?;
    let mut trailing = full_bytes.clone();
    trailing.push(0);
    cases.refuse(
        "full-tree-head/trailing",
        "full_tree_head_decode",
        "Trailing bytes are refused",
        obj! { "bytes" => h(&trailing) },
        decode::<FullTreeHead>(&trailing),
    )?;
    let unknown = vec![3u8];
    cases.refuse(
        "full-tree-head/unknown-type",
        "full_tree_head_decode",
        "head_type 3 is not defined",
        obj! { "bytes" => h(&unknown) },
        decode::<FullTreeHead>(&unknown),
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Responses: the log answering each client operation (draft §13, §14), and
// the client verifying each answer
// ---------------------------------------------------------------------------

/// Which distinguished entries count as recent (draft §10.1) for this
/// fixture's client and log: those less than a week older than the log's
/// newest entry, the auditors' lag bound. The fixture's own choice, carried
/// in its `verifier` deployment; the profile leaves it to the client build.
const RECENT_MS: u64 = 7 * DAY_MS;

/// The deployment a client build of this fixture's log carries: the
/// attested auditor's key is read at run time (live), the independent
/// auditor's is pinned with its start position, and both must be fresh.
fn verifier_deployment(d: &Deployment) -> VerifierDeployment {
    let independent = &d.profile.auditors()[1];
    VerifierDeployment {
        signature_public_key: *d.profile.signature_public_key(),
        vrf_public_key: *d.profile.vrf_public_key(),
        max_ahead: MAX_AHEAD_MS,
        max_behind: MAX_BEHIND_MS,
        reasonable_monitoring_window: REASONABLE_MONITORING_WINDOW_MS,
        maximum_lifetime: MAXIMUM_LIFETIME_MS,
        recency: Recency::Window(RECENT_MS),
        auditors: vec![
            AuditorSlot {
                id: "enclave".into(),
                independent: false,
                max_auditor_lag: MAX_AUDITOR_LAG_MS,
                key: AuditorKey::Live,
            },
            AuditorSlot {
                id: "example".into(),
                independent: true,
                max_auditor_lag: MAX_AUDITOR_LAG_MS,
                key: AuditorKey::Pinned {
                    keys: vec![PinnedKey {
                        public_key: independent.public_key,
                        start_position: independent.start_pos,
                        rotation_sig: None,
                    }],
                },
            },
        ],
        quorum: 2,
    }
}

fn verifier_json(v: &VerifierDeployment) -> J {
    obj! {
        "signaturePublicKey" => h(&v.signature_public_key),
        "vrfPublicKey" => h(&v.vrf_public_key),
        "maxAheadMs" => n(v.max_ahead),
        "maxBehindMs" => n(v.max_behind),
        "reasonableMonitoringWindowMs" => n(v.reasonable_monitoring_window),
        "maximumLifetimeMs" => v.maximum_lifetime.map_or(J::Null, n),
        "recency" => match v.recency {
            Recency::Window(ms) => obj! { "type" => s("window"), "ms" => n(ms) },
            Recency::Count(count) => obj! { "type" => s("count"), "count" => n(u64::from(count)) },
        },
        "quorum" => n(u64::from(v.quorum)),
        "auditors" => J::Arr(v.auditors.iter().map(|slot| obj! {
            "id" => s(&slot.id),
            "independent" => J::Bool(slot.independent),
            "maxAuditorLagMs" => n(slot.max_auditor_lag),
            "key" => match &slot.key {
                AuditorKey::Pinned { keys } => obj! {
                    "type" => s("pinned"),
                    "keys" => J::Arr(keys.iter().map(|k| obj! {
                        "publicKey" => h(&k.public_key),
                        "startPosition" => n(k.start_position),
                        "rotationSig" => k.rotation_sig.map_or(J::Null, |sig| h(&sig)),
                    }).collect()),
                },
                AuditorKey::Live => obj! { "type" => s("live") },
            },
        }).collect()),
    }
}

/// What a response case expects of the verifier.
#[derive(Clone, Copy)]
enum Want {
    Accept,
    Refuse(FailureKind),
}

const ACCEPT: Want = Want::Accept;
const LOG_FAULT: Want = Want::Refuse(FailureKind::LogFault);
const BAD_PROOF: Want = Want::Refuse(FailureKind::BadProof);
const NEED_AUDITOR_KEY: Want = Want::Refuse(FailureKind::NeedAuditorKey);
const NEED_DISTINGUISHED: Want = Want::Refuse(FailureKind::NeedDistinguished);
const USAGE: Want = Want::Refuse(FailureKind::Usage);

/// The verifier's failure kinds, by the names the fixture uses.
fn failure_name(kind: FailureKind) -> &'static str {
    match kind {
        FailureKind::LogFault => "log_fault",
        FailureKind::BadProof => "bad_proof",
        FailureKind::NotFound => "not_found",
        FailureKind::Expired => "expired",
        FailureKind::NeedAuditorKey => "need_auditor_key",
        FailureKind::NeedDistinguished => "need_distinguished",
        FailureKind::Usage => "usage",
    }
}

impl Cases {
    /// A response case: the verifier's `result` must be what `want` says,
    /// and `expect` describes an accepted one.
    #[allow(clippy::too_many_arguments)]
    fn verdict<T>(
        &mut self,
        id: &str,
        call: &str,
        why: &str,
        input: J,
        result: &VerifyResult<T>,
        want: Want,
        expect: impl FnOnce(&T) -> Gen<J>,
    ) -> Gen<()> {
        match (want, result) {
            (Want::Accept, Ok(value)) => {
                let e = expect(value)?;
                self.ok(id, call, why, input, e)
            }
            (Want::Refuse(kind), Err(err)) if err.kind() == kind => {
                self.push(id, call, why, input, ("expectError", s(failure_name(kind))))
            }
            (Want::Accept, Err(err)) => Err(format!("{id}: the verifier refused it: {err}")),
            (Want::Refuse(kind), Err(err)) => Err(format!(
                "{id}: refused as {:?} ({err}), not {kind:?}",
                err.kind()
            )),
            (Want::Refuse(_), Ok(_)) => Err(format!(
                "{id}: the verifier accepted what the fixture refuses"
            )),
        }
    }
}

/// A verifier result, or the generator's failure naming what it was doing.
fn vg<T>(result: VerifyResult<T>, what: &str) -> Gen<T> {
    result.map_err(|err| format!("{what}: {err}"))
}

/// A refusal must leave the client's state as it was.
fn unchanged(id: &str, refused: bool, same: bool) -> Gen<()> {
    if refused && !same {
        return Err(format!(
            "{id}: a refused response changed the client's state"
        ));
    }
    Ok(())
}

fn need<T>(value: Option<T>, id: &str) -> Gen<T> {
    value.ok_or_else(|| format!("{id}: no outcome to go on with"))
}

/// Flips one bit of the first byte.
#[track_caller]
fn flip(bytes: &mut [u8]) -> Gen<()> {
    let at = std::panic::Location::caller();
    let b = bytes
        .first_mut()
        .ok_or_else(|| format!("nothing to tamper with at line {}", at.line()))?;
    *b ^= 1;
    Ok(())
}

#[track_caller]
fn first_mut<T>(items: &mut [T]) -> Gen<&mut T> {
    let at = std::panic::Location::caller();
    items
        .first_mut()
        .ok_or_else(|| format!("nothing to tamper with at line {}", at.line()))
}

/// The log's first signature in an updated head, flipped.
fn tamper_head_signature(head: &mut TreeHead) -> Gen<()> {
    flip(&mut first_mut(&mut head.signatures)?.signature)
}

fn updated_parts(head: &mut FullTreeHead) -> Gen<(&mut TreeHead, &mut Vec<KeyedAuditorTreeHead>)> {
    match head {
        FullTreeHead::Updated {
            tree_head,
            auditor_tree_heads,
        } => Ok((tree_head, auditor_tree_heads)),
        FullTreeHead::Same => Err("a `same` head has nothing to tamper with".into()),
    }
}

/// A client verifying responses, and writing each as a case.
struct Client<'a> {
    cases: &'a mut Cases,
    v: &'a Verifier,
}

fn state_hex(state: &ClientState) -> Gen<J> {
    Ok(h(&vg(state.to_bytes(), "client state")?))
}

impl Client<'_> {
    #[allow(clippy::too_many_arguments)]
    fn distinguished(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        request: &DistinguishedRequest,
        response: &DistinguishedResponse,
        now: u64,
        want: Want,
    ) -> Gen<Option<ClientState>> {
        let mut after = state.clone();
        let result = self
            .v
            .verify_distinguished(&mut after, request, response, now);
        unchanged(id, result.is_err(), after == *state)?;
        let input = obj! {
            "state" => state_hex(state)?,
            "request" => h(&g(encode(request), "request")?),
            "response" => h(&g(encode(response), "response")?),
            "now" => n(now),
        };
        let after_hex = state_hex(&after)?;
        self.cases.verdict(
            id,
            "verify_distinguished",
            why,
            input,
            &result,
            want,
            |found| Ok(obj! { "state" => after_hex, "found" => nums(found) }),
        )?;
        Ok(result.ok().map(|_| after))
    }

    #[allow(clippy::too_many_arguments)]
    fn search(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        request: &SearchRequest,
        response: &SearchResponse,
        now: u64,
        want: Want,
    ) -> Gen<Option<(ClientState, ContactMonitor)>> {
        let mut after = state.clone();
        let result = self.v.verify_search(&mut after, request, response, now);
        unchanged(id, result.is_err(), after == *state)?;
        let input = obj! {
            "state" => state_hex(state)?,
            "request" => h(&g(encode(request), "request")?),
            "response" => h(&g(response.encode(), "response")?),
            "now" => n(now),
        };
        let after_hex = state_hex(&after)?;
        self.cases
            .verdict(id, "verify_search", why, input, &result, want, |r| {
                Ok(obj! {
                    "state" => after_hex,
                    "version" => n(u64::from(r.version)),
                    "value" => h(&r.value),
                    "terminal" => n(r.terminal),
                    "monitor" => h(&vg(r.monitor.to_bytes(), "monitor")?),
                })
            })?;
        Ok(result.ok().map(|r| (after, r.monitor)))
    }

    #[allow(clippy::too_many_arguments)]
    fn contact_monitor(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        monitor: &ContactMonitor,
        request: &ContactMonitorRequest,
        response: &ContactMonitorResponse,
        now: u64,
        want: Want,
    ) -> Gen<Option<(ClientState, ContactMonitor)>> {
        let mut after = state.clone();
        let mut monitor_after = monitor.clone();
        let result =
            self.v
                .verify_contact_monitor(&mut after, &mut monitor_after, request, response, now);
        unchanged(
            id,
            result.is_err(),
            after == *state && monitor_after == *monitor,
        )?;
        let input = obj! {
            "state" => state_hex(state)?,
            "monitor" => h(&vg(monitor.to_bytes(), "monitor")?),
            "request" => h(&g(encode(request), "request")?),
            "response" => h(&g(encode(response), "response")?),
            "now" => n(now),
        };
        let after_hex = state_hex(&after)?;
        let monitor_hex = h(&vg(monitor_after.to_bytes(), "monitor")?);
        self.cases.verdict(
            id,
            "verify_contact_monitor",
            why,
            input,
            &result,
            want,
            |_| Ok(obj! { "state" => after_hex, "monitor" => monitor_hex }),
        )?;
        Ok(result.ok().map(|_| (after, monitor_after)))
    }

    #[allow(clippy::too_many_arguments)]
    fn owner_init(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        request: &OwnerInitRequest,
        response: &OwnerInitResponse,
        now: u64,
        want: Want,
    ) -> Gen<Option<(ClientState, OwnerState)>> {
        let mut after = state.clone();
        let result = self.v.verify_owner_init(&mut after, request, response, now);
        unchanged(id, result.is_err(), after == *state)?;
        let input = obj! {
            "state" => state_hex(state)?,
            "request" => h(&g(encode(request), "request")?),
            "response" => h(&g(encode(response), "response")?),
            "now" => n(now),
        };
        let after_hex = state_hex(&after)?;
        self.cases.verdict(
            id,
            "verify_owner_init",
            why,
            input,
            &result,
            want,
            |owner| {
                Ok(obj! {
                    "state" => after_hex,
                    "owner" => h(&vg(owner.to_bytes(), "owner state")?),
                })
            },
        )?;
        Ok(result.ok().map(|owner| (after, owner)))
    }

    #[allow(clippy::too_many_arguments)]
    fn owner_monitor(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        owner: &OwnerState,
        request: &OwnerMonitorRequest,
        response: &OwnerMonitorResponse,
        now: u64,
        want: Want,
    ) -> Gen<Option<(ClientState, OwnerState)>> {
        let mut after = state.clone();
        let mut owner_after = owner.clone();
        let result =
            self.v
                .verify_owner_monitor(&mut after, &mut owner_after, request, response, now);
        unchanged(
            id,
            result.is_err(),
            after == *state && owner_after == *owner,
        )?;
        let input = obj! {
            "state" => state_hex(state)?,
            "owner" => h(&vg(owner.to_bytes(), "owner state")?),
            "request" => h(&g(encode(request), "request")?),
            "response" => h(&g(encode(response), "response")?),
            "now" => n(now),
        };
        let after_hex = state_hex(&after)?;
        let owner_hex = h(&vg(owner_after.to_bytes(), "owner state")?);
        self.cases
            .verdict(id, "verify_owner_monitor", why, input, &result, want, |r| {
                Ok(obj! {
                    "state" => after_hex,
                    "owner" => owner_hex,
                    "verified" => nums(&r.verified),
                    "caughtUp" => J::Bool(r.caught_up),
                })
            })?;
        Ok(result.ok().map(|_| (after, owner_after)))
    }

    #[allow(clippy::too_many_arguments)]
    fn update(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        owner: &OwnerState,
        request: &UpdateRequest,
        response: &UpdateResponse,
        now: u64,
        want: Want,
    ) -> Gen<Option<(ClientState, OwnerState)>> {
        let mut after = state.clone();
        let mut owner_after = owner.clone();
        let result = self
            .v
            .verify_update(&mut after, &mut owner_after, request, response, now);
        unchanged(
            id,
            result.is_err(),
            after == *state && owner_after == *owner,
        )?;
        let input = obj! {
            "state" => state_hex(state)?,
            "owner" => h(&vg(owner.to_bytes(), "owner state")?),
            "request" => h(&g(encode(request), "request")?),
            "response" => h(&g(encode(response), "response")?),
            "now" => n(now),
        };
        let after_hex = state_hex(&after)?;
        let owner_hex = h(&vg(owner_after.to_bytes(), "owner state")?);
        self.cases
            .verdict(id, "verify_update", why, input, &result, want, |r| {
                Ok(obj! {
                    "state" => after_hex,
                    "owner" => owner_hex,
                    "position" => n(r.position),
                    "created" => J::Arr(r.created.iter().map(|(version, value)| obj! {
                        "version" => n(u64::from(*version)),
                        "value" => h(value),
                    }).collect()),
                    "applied" => J::Bool(r.applied),
                })
            })?;
        Ok(result.ok().map(|_| (after, owner_after)))
    }

    fn credential(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        credential: &Credential,
        want: Want,
    ) -> Gen<Option<Option<PendingCredential>>> {
        let result = self.v.verify_credential(state, credential);
        let input = obj! {
            "state" => state_hex(state)?,
            "credential" => h(&g(encode(credential), "credential")?),
        };
        self.cases
            .verdict(id, "verify_credential", why, input, &result, want, |r| {
                Ok(obj! {
                    "label" => h(&r.label),
                    "version" => n(u64::from(r.version)),
                    "value" => h(&r.value),
                    "pending" => match &r.pending {
                        Some(p) => h(&vg(p.to_bytes(), "pending credential")?),
                        None => J::Null,
                    },
                })
            })?;
        Ok(result.ok().map(|r| r.pending))
    }

    fn credential_update(
        &mut self,
        id: &str,
        why: &str,
        state: &ClientState,
        pending: &PendingCredential,
        update: &CredentialUpdate,
        want: Want,
    ) -> Gen<()> {
        let result = self.v.verify_credential_update(state, pending, update);
        let input = obj! {
            "state" => state_hex(state)?,
            "pending" => h(&vg(pending.to_bytes(), "pending credential")?),
            "update" => h(&g(encode(update), "credential update")?),
        };
        self.cases.verdict(
            id,
            "verify_credential_update",
            why,
            input,
            &result,
            want,
            |_| Ok(obj! { "verified" => J::Bool(true) }),
        )
    }
}

/// The log's answer to a search it must be able to answer.
fn answered(response: peachy_keytrans::Result<Option<SearchResponse>>) -> Gen<SearchResponse> {
    g(response, "search")?.ok_or_else(|| "the log found nothing".to_string())
}

/// The log's response cases. The main log is the history above, and grows
/// by three phases, each checked at its own clock: A at nine entries, B
/// after Ada adds a tablet, C after a heartbeat makes a new distinguished
/// entry. Other logs built from the same history show what a client
/// refuses: one an auditor never signed, one whose auditor fell behind, a
/// fork, and one that dropped Ada's newer versions. Returns the verifier
/// deployment the cases are checked under, and what the wire cases go on
/// with.
fn response_cases(cases: &mut Cases, d: &Deployment, history: &mut History) -> Gen<(J, Later)> {
    let dep = verifier_deployment(d);
    let verifier = vg(Verifier::new(dep.clone()), "verifier")?;
    let mut cl = Client {
        cases,
        v: &verifier,
    };
    let recent = Recent::Within(RECENT_MS);
    let ada = SecretKey::from_seed(&ADA_ACCOUNT_SEED);
    let ada_key = ada.public_key().to_bytes();
    let ada_label = Label::account(ADA_ACTOR);
    let ada_account = g(ada_label.to_bytes(), "label")?;
    let lovelace = g(g(Label::handle("lovelace"), "label")?.to_bytes(), "label")?;
    let mut entries = history.entries.clone();
    let m = &mut history.prover;

    // A client that has seen nothing yet, holding the attested auditor's
    // key read from its attested host.
    let mut fresh = ClientState::new();
    vg(
        fresh.accept_auditor_key(
            &dep,
            0,
            public(&AUDITOR_SEEDS[0].0),
            ATTESTED_AUDITOR_START_POS,
        ),
        "auditor key",
    )?;

    // ---- Phase A: nine entries.
    let size = g(m.tree_size(), "tree size")?;
    let rightmost = g(m.store().entry(size - 1), "log entry")?.timestamp;
    let now = rightmost + HOUR_MS;

    let req = fresh.distinguished_request();
    let first = g(m.distinguished(&req, recent), "distinguished")?;
    let id = "distinguished/first-head";
    let state = need(
        cl.distinguished(
            id,
            "A client with no head walks the recent distinguished entries (§13.6): it verifies the tree head and both auditors' heads, and keeps the log tree as it stood at each distinguished entry",
            &fresh,
            &req,
            &first,
            now,
            ACCEPT,
        )?,
        id,
    )?;
    let state_first = state.clone();
    cl.distinguished(
        "distinguished/no-auditor-key",
        "A client that has not read the attested auditor's key cannot accept a head that key signed: it reads the key from the auditor's attested host, accepts it, and asks again",
        &ClientState::new(),
        &req,
        &first,
        now,
        NEED_AUDITOR_KEY,
    )?;
    cl.distinguished(
        "distinguished/clock-behind",
        "The log's newest entry is more than a day older than the device clock",
        &fresh,
        &req,
        &first,
        rightmost + MAX_BEHIND_MS + 1,
        LOG_FAULT,
    )?;
    cl.distinguished(
        "distinguished/clock-ahead",
        "The log's newest entry is more than a day newer than the device clock",
        &fresh,
        &req,
        &first,
        rightmost - MAX_AHEAD_MS - 1,
        LOG_FAULT,
    )?;
    let mut bad = first.clone();
    tamper_head_signature(updated_parts(&mut bad.full_tree_head)?.0)?;
    cl.distinguished(
        "distinguished/bad-tree-head-signature",
        "The log's signature under the attested auditor's configuration does not verify",
        &fresh,
        &req,
        &bad,
        now,
        LOG_FAULT,
    )?;
    let mut bad = first.clone();
    flip(
        &mut first_mut(updated_parts(&mut bad.full_tree_head)?.1)?
            .auditor_tree_head
            .signature,
    )?;
    cl.distinguished(
        "distinguished/bad-auditor-signature",
        "The attested auditor's head does not verify under its key",
        &fresh,
        &req,
        &bad,
        now,
        LOG_FAULT,
    )?;
    let mut bad = first.clone();
    flip(first_mut(&mut bad.distinguished.inclusion.elements)?)?;
    cl.distinguished(
        "distinguished/tampered-inclusion",
        "One hash of the inclusion proof altered: the proof reaches another root, which the log's signature does not cover",
        &fresh,
        &req,
        &bad,
        now,
        LOG_FAULT,
    )?;
    let mut bad = first.clone();
    bad.distinguished.inclusion.elements.pop();
    cl.distinguished(
        "distinguished/inclusion-hash-missing",
        "An inclusion proof one hash short of what the tree size and the listed entries call for",
        &fresh,
        &req,
        &bad,
        now,
        BAD_PROOF,
    )?;

    // The same nine entries, but the independent auditor never signed a
    // head of them.
    let mut unaudited = replay(d, &entries)?;
    audit(d, &mut unaudited, 0, size)?;
    let resp = g(unaudited.distinguished(&req, recent), "distinguished")?;
    cl.distinguished(
        "distinguished/missing-auditor-head",
        "A head without a head from the independent auditor: every head must carry one from each auditor the build carries",
        &fresh,
        &req,
        &resp,
        now,
        LOG_FAULT,
    )?;
    // The same nine entries and a heartbeat eight days on, which only the
    // attested auditor has signed.
    let mut stale = replay(d, &entries)?;
    audit(d, &mut stale, 1, size - 2)?;
    let late = T0 + 11 * DAY_MS;
    append(&mut stale, late, &[])?;
    audit(d, &mut stale, 0, size + 1)?;
    let resp = g(stale.distinguished(&req, recent), "distinguished")?;
    cl.distinguished(
        "distinguished/stale-auditor-head",
        "The independent auditor's newest head is more than seven days behind the log's newest entry",
        &fresh,
        &req,
        &resp,
        late + HOUR_MS,
        LOG_FAULT,
    )?;

    let req = SearchRequest {
        last: state.last(),
        label: ada_account.clone(),
        version: None,
    };
    let resp = answered(m.search(&req))?;
    let id = "search/greatest-same-head";
    let (state, ada_monitor) = need(
        cl.search(
            id,
            "Ada's account, greatest version (§13.1), for a client already at the log's size: the head is `same`, and the client starts a monitoring map at the search's terminal entry",
            &state,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;
    let unadvertised = SearchRequest {
        last: None,
        ..req.clone()
    };
    cl.search(
        "search/same-head-unadvertised",
        "A `same` head for a client that advertised no head: there is nothing for it to be the same as",
        &fresh,
        &unadvertised,
        &resp,
        now,
        LOG_FAULT,
    )?;
    cl.search(
        "search/request-not-from-this-state",
        "The request advertised no head though the client holds one: the caller's mistake, not evidence about the log",
        &state,
        &unadvertised,
        &resp,
        now,
        USAGE,
    )?;
    let mut bad = resp.clone();
    flip(&mut first_mut(&mut bad.binary_ladder)?.proof)?;
    cl.search(
        "search/tampered-vrf-proof",
        "A VRF proof in the binary ladder altered",
        &state,
        &req,
        &bad,
        now,
        BAD_PROOF,
    )?;
    let mut bad = resp.clone();
    flip(&mut bad.value.value)?;
    cl.search(
        "search/another-value",
        "A value the log never committed to: its commitment is not the one in the prefix tree, so the prefix proofs reach other roots than the entries this client kept",
        &state,
        &req,
        &bad,
        now,
        LOG_FAULT,
    )?;
    let req = SearchRequest {
        last: None,
        label: lovelace.clone(),
        version: None,
    };
    let resp = answered(m.search(&req))?;
    cl.search(
        "search/greatest-first-head",
        "A client with no head looks up the handle lovelace: an updated head, then the greatest-version search",
        &fresh,
        &req,
        &resp,
        now,
        ACCEPT,
    )?;
    let req = SearchRequest {
        last: state.last(),
        label: ada_account.clone(),
        version: Some(1),
    };
    let resp = answered(m.search(&req))?;
    let id = "search/fixed-version";
    let (state, _) = need(
        cl.search(
            id,
            "Version 1 of Ada's account, no longer the greatest: the fixed-version search (§7.2)",
            &state,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;
    let mut bad = resp.clone();
    let proof = bad
        .search
        .prefix_proofs
        .iter_mut()
        .find(|p| !p.elements.is_empty())
        .ok_or("no prefix proof to tamper with")?;
    proof.elements.pop();
    cl.search(
        "search/prefix-proof-hash-missing",
        "A prefix proof one copath hash short of what its search results call for",
        &state,
        &req,
        &bad,
        now,
        BAD_PROOF,
    )?;

    let start = *g(m.distinguished_entries(), "distinguished")?
        .first()
        .ok_or("no distinguished entry")?;
    let req = OwnerInitRequest {
        last: state.last(),
        label: ada_account.clone(),
        start,
    };
    let resp = g(m.owner_init(&req), "owner init")?;
    let id = "owner-init/ada";
    let (mut state, mut owner) = need(
        cl.owner_init(
            id,
            "Ada's device starts monitoring her account (§13.3) from the first distinguished entry: the greatest version there and at its ancestors to the left",
            &state,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;

    let mut req = owner.update_request(&state, Vec::new());
    let resps = g(m.update(&req, 255), "update")?;
    if resps.is_empty() {
        return Err("no update after the owner's start".into());
    }
    for (i, resp) in resps.iter().enumerate() {
        if i == 0 {
            let mut bad = resp.clone();
            bad.info.pop();
            cl.update(
                "update/info-missing",
                "An update with fewer openings than the versions it reports",
                &state,
                &owner,
                &req,
                &bad,
                now,
                BAD_PROOF,
            )?;
        }
        let id = format!("update/catch-up-{i}");
        let (s, o) = need(
            cl.update(
                &id,
                "The owner learns, in series (§13.5), each version created after the one it knows: one response per entry that created any",
                &state,
                &owner,
                &req,
                resp,
                now,
                ACCEPT,
            )?,
            &id,
        )?;
        req = o.follow_on_request(&s, &req, resp);
        state = s;
        owner = o;
    }

    // A log that dropped Ada's newest account version: the same entries,
    // timestamps and auditors without it. Its answer to Ada's device, which
    // learned that version above, is what an honest log of that history
    // would give a device that never had it.
    let mut dropped_entries = entries.clone();
    for (_, updates) in dropped_entries.iter_mut().skip(7) {
        updates.retain(|u| u.label != ada_label);
    }
    let mut dropped = replay(d, &dropped_entries)?;
    audit(d, &mut dropped, 0, size)?;
    audit(d, &mut dropped, 1, size - 2)?;
    let req = owner.monitor_request(&fresh);
    let kept = g(dropped.store().label_versions(&ada_account), "versions")?.len();
    let kept = u32::try_from(kept).map_err(|_| "too many versions")?;
    let asked = OwnerMonitorRequest {
        greatest_version: kept.checked_sub(1),
        entries: req
            .entries
            .iter()
            .copied()
            .filter(|e| e.version < kept)
            .collect(),
        ..req.clone()
    };
    let resp = g(dropped.owner_monitor(&asked, usize::MAX), "owner monitor")?;
    cl.owner_monitor(
        "owner-monitor/dropped-version",
        "A log that dropped Ada's newest version answers her device: its ladders show the version absent where the device knows it was created",
        &fresh,
        &owner,
        &req,
        &resp,
        now,
        BAD_PROOF,
    )?;

    let req = owner.monitor_request(&state);
    let resp = g(m.owner_monitor(&req, usize::MAX), "owner monitor")?;
    let id = "owner-monitor/ada";
    let (state, owner) = need(
        cl.owner_monitor(
            id,
            "Ada's device monitors her account (§13.4): every entry from its start shows the version it expects",
            &state,
            &owner,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;

    let anchor =
        g(m.rightmost_distinguished(), "distinguished")?.ok_or("no distinguished entry")?;
    let mut standard = None;
    for (name, label) in [("lovelace", &lovelace), ("ada-account", &ada_account)] {
        let credential = g(m.credential(label, anchor), "credential")?.ok_or("no credential")?;
        let kind = match credential.body {
            CredentialBody::Standard { .. } => "standard",
            CredentialBody::Provisional { .. } => "provisional",
        };
        cl.credential(
            &format!("credential/{name}-{kind}"),
            "A transparency proof (§14) for the greatest version, anchored at the newest distinguished entry the client holds",
            &state,
            &credential,
            ACCEPT,
        )?;
        if standard.is_none() && kind == "standard" {
            standard = Some(credential);
        }
    }
    let standard = standard.ok_or("no standard credential")?;
    cl.credential(
        "credential/unknown-anchor",
        "A transparency proof anchored at a distinguished entry this client does not hold: it waits, or asks the sender for a newer one; it never fetches a head for it",
        &fresh,
        &standard,
        NEED_DISTINGUISHED,
    )?;
    let mut bad = standard.clone();
    if let CredentialBody::Standard { distinguished } = &mut bad.body {
        flip(first_mut(&mut distinguished.elements)?)?;
    }
    cl.credential(
        "credential/tampered",
        "A standard transparency proof whose prefix proof was altered",
        &state,
        &bad,
        BAD_PROOF,
    )?;

    // ---- Phase B: Ada adds a tablet.
    let laptop = device("ada-laptop", &[0xa2; 32], &ada)?;
    let tablet = device("ada-tablet", &[0xa3; 32], &ada)?;
    let tablet_entry = (
        T0 + 3 * DAY_MS + 18 * HOUR_MS,
        vec![Update {
            label: ada_label.clone(),
            value: account(&ada_key, vec![laptop.clone(), tablet])?,
        }],
    );
    // A fork: a log that put a device of someone else's into Ada's account
    // at entry 8, then carried on as the real one did.
    let intruder = SecretKey::from_seed(&INTRUDER_SEED);
    let planted = device("ada-phone", &[0xe1; 32], &intruder)?;
    let mut fork_entries = entries.clone();
    fork_entries.last_mut().ok_or("no entries")?.1.push(Update {
        label: ada_label.clone(),
        value: account(&ada_key, vec![laptop, planted])?,
    });
    fork_entries.push(tablet_entry.clone());
    let mut fork = replay(d, &fork_entries)?;
    audit(d, &mut fork, 1, size - 2)?;
    audit(d, &mut fork, 0, size + 1)?;

    append(m, tablet_entry.0, &tablet_entry.1)?;
    entries.push(tablet_entry.clone());
    audit(d, m, 0, size + 1)?;
    let now = tablet_entry.0 + HOUR_MS;
    let state_at_nine = state.clone();

    let req = ada_monitor.request(&state);
    let resp = g(m.contact_monitor(&req), "contact monitor")?;
    let id = "contact-monitor/ada";
    let (state, _) = need(
        cl.contact_monitor(
            id,
            "The client that looked up Ada's account monitors the version it found (§13.2) at a newer head",
            &state,
            &ada_monitor,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;
    let mut bad = resp.clone();
    let proof = bad
        .monitor
        .prefix_proofs
        .iter_mut()
        .find(|p| !p.elements.is_empty());
    match proof {
        Some(proof) => proof.elements.pop(),
        None => bad.monitor.inclusion.elements.pop(),
    };
    cl.contact_monitor(
        "contact-monitor/hash-missing",
        "A contact monitoring proof one hash short",
        &state_at_nine,
        &ada_monitor,
        &req,
        &bad,
        now,
        BAD_PROOF,
    )?;

    let req = state.distinguished_request();
    let resp = g(m.distinguished(&req, recent), "distinguished")?;
    let id = "distinguished/refresh";
    let state = need(
        cl.distinguished(
            id,
            "The client walks the distinguished entries newer than the newest it holds, at a head it already has",
            &state,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;
    let req_nine = state_at_nine.distinguished_request();
    let resp = g(fork.distinguished(&req_nine, recent), "distinguished")?;
    cl.distinguished(
        "distinguished/fork",
        "A forked log, whose entry 8 differs from the one this client verified: read against the subtrees the client kept, its proof reaches a root it never signed, and the client keeps its last good view",
        &state_at_nine,
        &req_nine,
        &resp,
        now,
        LOG_FAULT,
    )?;
    let req_first = state_first.distinguished_request();
    let next = g(m.distinguished(&req_first, recent), "distinguished")?;
    let forked = g(fork.distinguished(&req_first, recent), "distinguished")?;
    format_1_cases(cl.cases, &verifier, &dep, &state_first, &next, &forked, now)?;
    let req = state.distinguished_request();
    cl.distinguished(
        "distinguished/rolled-back-head",
        "A head over nine entries to a client that holds ten: a log never shrinks",
        &state,
        &req,
        &first,
        now,
        LOG_FAULT,
    )?;

    let anchor =
        g(m.rightmost_distinguished(), "distinguished")?.ok_or("no distinguished entry")?;
    let provisional =
        g(m.credential(&ada_account, anchor), "credential")?.ok_or("no credential")?;
    if !matches!(provisional.body, CredentialBody::Provisional { .. }) {
        return Err("Ada's new version is already in a distinguished entry".into());
    }
    // While no distinguished entry covers the new version, the log has no
    // update for the provisional proof.
    if g(m.credential_update(&provisional), "credential update")?.is_some() {
        return Err("a provisional proof already has its update".into());
    }
    let state_b = state.clone();
    let id = "credential/provisional";
    let pending = need(
        need(
            cl.credential(
                id,
                "Ada's new version is newer than every distinguished entry: a provisional transparency proof (§14.2), kept until its update",
                &state,
                &provisional,
                ACCEPT,
            )?,
            id,
        )?,
        id,
    )?;
    let mut bad = provisional.clone();
    if let CredentialBody::Provisional { tree_head, .. } = &mut bad.body {
        tamper_head_signature(tree_head)?;
    }
    cl.credential(
        "credential/provisional-bad-signature",
        "A provisional proof whose tree head signature does not verify: the sender's fault until the log says otherwise",
        &state,
        &bad,
        BAD_PROOF,
    )?;

    let req = owner.update_request(&state, Vec::new());
    let resps = g(m.update(&req, 255), "update")?;
    let resp = resps.first().ok_or("no update for the tablet")?;
    let tablet_update = (req.clone(), resps.clone());
    let id = "update/tablet";
    let (state, owner) = need(
        cl.update(
            id,
            "Ada's device learns the version that added her tablet",
            &state,
            &owner,
            &req,
            resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;

    // ---- Phase C: heartbeats until a distinguished entry follows the
    // tablet's.
    let mut credential_update = None;
    for _ in 0..4 {
        let t = entries.last().ok_or("no entries")?.0 + DAY_MS + 2 * HOUR_MS;
        append(m, t, &[])?;
        entries.push((t, Vec::new()));
        let size = g(m.tree_size(), "tree size")?;
        audit(d, m, 0, size)?;
        audit(d, m, 1, size)?;
        if let Some(u) = g(m.credential_update(&provisional), "credential update")? {
            credential_update = Some(u);
            break;
        }
    }
    let credential_update = credential_update.ok_or("no distinguished entry came")?;
    let now = entries.last().ok_or("no entries")?.0 + HOUR_MS;
    let state_before = state.clone();

    let req = state.distinguished_request();
    let resp = g(m.distinguished(&req, recent), "distinguished")?;
    let id = "distinguished/next-day";
    let state = need(
        cl.distinguished(
            id,
            "A day later: a new head, and the distinguished entry that came with it",
            &state,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;
    cl.credential_update(
        "credential-update/ada",
        "The update that completes the provisional proof (§14.2): contact monitoring of its version up to the first distinguished entry after it",
        &state,
        &pending,
        &credential_update,
        ACCEPT,
    )?;
    cl.credential_update(
        "credential-update/unknown-anchor",
        "An update anchored at a distinguished entry this client has not walked to yet",
        &state_before,
        &pending,
        &credential_update,
        NEED_DISTINGUISHED,
    )?;
    let mut bad = credential_update.clone();
    bad.monitor.inclusion.elements.push([0x55; 32]);
    cl.credential_update(
        "credential-update/extra-hash",
        "A proof update whose inclusion proof carries a hash more than it calls for",
        &state,
        &pending,
        &bad,
        BAD_PROOF,
    )?;

    let req = owner.monitor_request(&state);
    let resp = g(m.owner_monitor(&req, usize::MAX), "owner monitor")?;
    let id = "owner-monitor/after-tablet";
    let (state, owner) = need(
        cl.owner_monitor(
            id,
            "Ada's device monitors again after the tablet's version, a day on",
            &state,
            &owner,
            &req,
            &resp,
            now,
            ACCEPT,
        )?,
        id,
    )?;

    let later = Later {
        fresh,
        state_b,
        state,
        owner,
        provisional,
        pending,
        credential_update,
        tablet_update,
        entries,
    };
    Ok((verifier_json(&dep), later))
}

// ---------------------------------------------------------------------------
// Auditor sets (docs/transparency.md §Tree heads, §The core's doors, §Outside auditors): which
// heads a build carrying a set accepts, which sets a build may carry, and a
// client state kept before slots had ids
// ---------------------------------------------------------------------------

/// A relaunch of the attested auditor: a new instance key.
const NEW_INSTANCE_SEED: [u8; 32] = [0x51; 32];
/// Three independent auditors.
const INDEPENDENT_SEEDS: [[u8; 32]; 3] = [[0x52; 32], [0x53; 32], [0x54; 32]];
/// The key the first independent auditor rotates to.
const ROTATED_SEED: [u8; 32] = [0x56; 32];
/// An external auditor reading the feed (the auditor API cases).
const EXTERNAL_SEED: [u8; 32] = [0x57; 32];
/// A client state at format 1, as the builds before auditor sets kept it:
/// the state `distinguished/first-head` expected under them, captured from
/// the fixture they shipped with. Slots by index: 0 the attested auditor, 1
/// the independent one.
const VIEW_FORMAT_1: &str = include_str!("view_format_1.hex");

fn unhex(text: &str) -> Gen<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err("odd hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|e| format!("hex: {e}")))
        .collect()
}

/// A pinned slot holding `seeds`' keys, each at start 0; a second key
/// carries the first's rotation statement.
fn pin_slot(id: &str, independent: bool, seeds: &[[u8; 32]]) -> AuditorSlot {
    let first = seeds.first().copied().unwrap_or([0; 32]);
    AuditorSlot {
        id: id.into(),
        independent,
        max_auditor_lag: MAX_AUDITOR_LAG_MS,
        key: AuditorKey::Pinned {
            keys: seeds
                .iter()
                .enumerate()
                .map(|(i, seed)| PinnedKey {
                    public_key: public(seed),
                    start_position: 0,
                    rotation_sig: (i > 0).then(|| {
                        SecretKey::from_seed(&first).sign(&rotation_message(id, &public(seed)))
                    }),
                })
                .collect(),
        },
    }
}

/// The attested auditor's slot.
fn live_slot() -> AuditorSlot {
    AuditorSlot {
        id: "enclave".into(),
        independent: false,
        max_auditor_lag: MAX_AUDITOR_LAG_MS,
        key: AuditorKey::Live,
    }
}

/// A deployment of the fixture's log carrying `auditors` and `quorum`, as
/// written: some cases are sets [`VerifierDeployment::validate`] refuses.
fn set_deployment(d: &Deployment, auditors: Vec<AuditorSlot>, quorum: u8) -> VerifierDeployment {
    VerifierDeployment {
        auditors,
        quorum,
        ..verifier_deployment(d)
    }
}

/// The fixture's log keys, signing for every key made from `signers`, each
/// at start 0, holding `entries`.
fn set_log(d: &Deployment, signers: &[[u8; 32]], entries: &[(u64, Vec<Update>)]) -> Gen<Log> {
    let auditors = signers
        .iter()
        .map(|seed| Auditor {
            public_key: public(seed),
            start_pos: 0,
        })
        .collect();
    let profile = g(
        Profile::new(
            *d.profile.signature_public_key(),
            *d.profile.vrf_public_key(),
            auditors,
        ),
        "set profile",
    )?;
    let mut log = g(
        Prover::new(
            MemoryStore::new(),
            profile.configurations(),
            SecretKey::from_seed(&LOG_SEED),
            g(VrfSecretKey::from_seed(&VRF_SEED), "VRF key")?,
        ),
        "prover",
    )?;
    for (timestamp, updates) in entries {
        append(&mut log, *timestamp, updates)?;
    }
    Ok(log)
}

/// The key made from `seed` signs `log`'s head at `size`, and the log keeps
/// it.
fn set_audit(log: &mut Log, seed: &[u8; 32], size: u64) -> Gen<KeyedAuditorTreeHead> {
    let key = SecretKey::from_seed(seed);
    let public_key = key.public_key().to_bytes();
    let config = log
        .configs()
        .iter()
        .find(|c| auditor_key(c).is_ok_and(|k| k == public_key))
        .cloned()
        .ok_or("the log does not sign for that auditor")?;
    let root = g(log.root(size), "log root")?;
    let timestamp = g(log.store().entry(size - 1), "log entry")?.timestamp;
    let head = KeyedAuditorTreeHead {
        auditor_public_key: public_key.to_vec(),
        auditor_tree_head: g(
            sign_auditor_tree_head(&key, &config, timestamp, size, &root),
            "auditor head",
        )?,
    };
    g(log.add_auditor_head(head.clone()), "auditor head")?;
    Ok(head)
}

/// The attested auditor instance `seed` as the log's `k` label holds it.
fn instance_update(seed: &[u8; 32], boot_time: u64) -> Gen<Update> {
    Ok(Update {
        label: Label::auditor_instance(public(seed)),
        value: g(
            AuditorInstance {
                boot_time,
                start_position: 0,
                predecessor_key: None,
                handoff_sig: None,
            }
            .to_bytes(),
            "auditor instance",
        )?,
    })
}

/// The set cases' log: the attested auditor's first instance logged, and
/// two heartbeats an hour apart.
fn set_entries() -> Gen<Vec<(u64, Vec<Update>)>> {
    Ok(vec![
        (
            T0,
            vec![instance_update(&AUDITOR_SEEDS[0].0, T0 - HOUR_MS)?],
        ),
        (T0 + HOUR_MS, Vec::new()),
        (T0 + 2 * HOUR_MS, Vec::new()),
    ])
}

/// A `verify_distinguished` case. `deployment` is written into the input
/// when the case carries its own set; `state_input` is what the input holds
/// as the client's state (its `to_bytes`, or a kept format 1 state that
/// opens as `state`).
#[allow(clippy::too_many_arguments)]
fn distinguished_case(
    cases: &mut Cases,
    v: &Verifier,
    deployment: Option<&VerifierDeployment>,
    id: &str,
    why: &str,
    state_input: J,
    state: &ClientState,
    request: &DistinguishedRequest,
    response: &DistinguishedResponse,
    now: u64,
    want: Want,
) -> Gen<Option<ClientState>> {
    let mut after = state.clone();
    let result = v.verify_distinguished(&mut after, request, response, now);
    unchanged(id, result.is_err(), after == *state)?;
    let mut fields = vec![];
    if let Some(dep) = deployment {
        fields.push(("deployment".to_string(), verifier_json(dep)));
    }
    fields.extend([
        ("state".to_string(), state_input),
        ("request".to_string(), h(&g(encode(request), "request")?)),
        ("response".to_string(), h(&g(encode(response), "response")?)),
        ("now".to_string(), n(now)),
    ]);
    let after_hex = state_hex(&after)?;
    cases.verdict(
        id,
        "verify_distinguished",
        why,
        J::Obj(fields),
        &result,
        want,
        |found| Ok(obj! { "state" => after_hex, "found" => nums(found) }),
    )?;
    Ok(result.ok().map(|_| after))
}

/// A head case: a client with `state`, carrying `dep`, asks `log` for the
/// distinguished entries, and `tamper` may alter the answer first.
#[allow(clippy::too_many_arguments)]
fn head_case(
    cases: &mut Cases,
    dep: &VerifierDeployment,
    id: &str,
    why: &str,
    state: &ClientState,
    log: &Log,
    tamper: impl FnOnce(&mut DistinguishedResponse) -> Gen<()>,
    want: Want,
) -> Gen<Option<ClientState>> {
    let v = vg(Verifier::new(dep.clone()), id)?;
    let size = g(log.tree_size(), "tree size")?;
    let now = g(log.store().entry(size - 1), "log entry")?.timestamp + HOUR_MS;
    let request = state.distinguished_request();
    let mut response = g(
        log.distinguished(&request, Recent::Within(RECENT_MS)),
        "distinguished",
    )?;
    tamper(&mut response)?;
    distinguished_case(
        cases,
        &v,
        Some(dep),
        id,
        why,
        state_hex(state)?,
        state,
        &request,
        &response,
        now,
        want,
    )
}

/// `state` with `seed`'s key accepted for `dep`'s live slot.
fn accepting(dep: &VerifierDeployment, state: &ClientState, seed: &[u8; 32]) -> Gen<ClientState> {
    let slot = dep.live_slot().ok_or("the set has no live slot")?;
    let mut out = state.clone();
    vg(
        out.accept_auditor_key(dep, slot, public(seed), 0),
        "auditor key",
    )?;
    Ok(out)
}

/// Flips the log's signature under `seed`'s key in a distinguished answer.
fn flip_log_signature(response: &mut DistinguishedResponse, seed: &[u8; 32]) -> Gen<()> {
    let key = public(seed);
    let (tree_head, _) = updated_parts(&mut response.full_tree_head)?;
    let sig = tree_head
        .signatures
        .iter_mut()
        .find(|s| s.auditor_public_key == key)
        .ok_or("no signature under that key")?;
    flip(&mut sig.signature)
}

/// Flips the auditor head signed by `seed`'s key in a distinguished answer.
fn flip_auditor_head(response: &mut DistinguishedResponse, seed: &[u8; 32]) -> Gen<()> {
    let key = public(seed);
    let (_, heads) = updated_parts(&mut response.full_tree_head)?;
    let head = heads
        .iter_mut()
        .find(|h| h.auditor_public_key == key)
        .ok_or("no head under that key")?;
    flip(&mut head.auditor_tree_head.signature)
}

/// Each slot of the view in `state`, by id, with the size it was fresh at.
fn slots_json(state: &ClientState) -> J {
    J::Arr(
        state
            .view
            .iter()
            .flat_map(|v| v.slots.iter())
            .map(|slot| {
                obj! {
                    "id" => J::Str(String::from_utf8_lossy(&slot.id).into_owned()),
                    "treeSize" => slot.head.as_ref().map_or(J::Null, |h| n(h.tree_size)),
                }
            })
            .collect(),
    )
}

/// A `deployment_validate` case: `want` says whether the set loads.
fn validate_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    dep: &VerifierDeployment,
    accept: bool,
) -> Gen<()> {
    let input = obj! { "deployment" => verifier_json(dep) };
    match (accept, dep.validate()) {
        (true, Ok(())) => cases.ok(
            id,
            "deployment_validate",
            why,
            input,
            obj! { "accepted" => J::Bool(true) },
        ),
        (false, Err(err)) => cases.push(
            id,
            "deployment_validate",
            why,
            input,
            ("expectError", s(failure_name(err.kind()))),
        ),
        (true, Err(err)) => Err(format!("{id}: the set is refused: {err}")),
        (false, Ok(())) => Err(format!("{id}: the set loads")),
    }
}

fn set_cases(cases: &mut Cases, d: &Deployment, later: &Later) -> Gen<()> {
    let e0 = AUDITOR_SEEDS[0].0;
    let e1 = NEW_INSTANCE_SEED;
    let stranger = STRANGER_AUDITOR_SEED;
    let [p1, p2, p3] = INDEPENDENT_SEEDS;
    let base = set_entries()?;
    let size = base.len() as u64;
    let fresh = ClientState::new();
    let none = |_: &mut DistinguishedResponse| Ok(());

    // ---- An auditor the build does not carry is skipped (KT-A1).
    let dev = set_deployment(d, vec![pin_slot("fixture", false, &[e0])], 1);
    let mut log = set_log(d, &[e0], &base)?;
    set_audit(&mut log, &e0, size)?;
    let baseline = head_case(
        cases,
        &dev,
        "head/unknown-auditor-baseline",
        "The development set (one pinned auditor, quorum 1): a head its auditor signed",
        &fresh,
        &log,
        none,
        ACCEPT,
    )?;
    let mut log = set_log(d, &[e0, stranger], &base)?;
    set_audit(&mut log, &e0, size)?;
    set_audit(&mut log, &stranger, size)?;
    let skipped = head_case(
        cases,
        &dev,
        "head/unknown-auditor-skipped",
        "The same head with the log's signature and a head from an auditor the build does not carry, as the log serves them once it signs for a new auditor: both are ignored, and the client keeps exactly the view it keeps without them",
        &fresh,
        &log,
        none,
        ACCEPT,
    )?;
    if baseline != skipped {
        return Err("a skipped auditor changed the view".into());
    }
    let prod = set_deployment(d, vec![live_slot()], 1);
    let accepted = accepting(&prod, &fresh, &e0)?;
    head_case(
        cases,
        &prod,
        "head/unknown-auditor-skipped-live",
        "The production set (the attested auditor, quorum 1), its key accepted: a head that also carries another auditor's signature and head is accepted on the attested auditor's alone",
        &accepted,
        &log,
        none,
        ACCEPT,
    )?;
    // The attested auditor relaunched: its new instance is logged, the old
    // one retired, and the other auditor is still signed for.
    let t3 = T0 + 3 * HOUR_MS;
    let mut relaunched_entries = base.clone();
    relaunched_entries.push((t3, vec![instance_update(&e1, t3 - 60_000)?]));
    let mut relaunched = set_log(d, &[e1, stranger], &relaunched_entries)?;
    set_audit(&mut relaunched, &e1, size + 1)?;
    set_audit(&mut relaunched, &stranger, size + 1)?;
    head_case(
        cases,
        &prod,
        "head/unknown-auditor-skipped-live-new-instance",
        "The production set with the old instance's key accepted, and a head signed for a new instance and for another auditor: the client reads the attested auditor's key (need_auditor_key), whatever else the head names",
        &accepted,
        &relaunched,
        none,
        NEED_AUDITOR_KEY,
    )?;
    // The key it reads is checked against the log's `k` label on a copy
    // with the key accepted, then the head is accepted.
    let both = accepting(&prod, &accepted, &e1)?;
    let v = vg(Verifier::new(prod.clone()), "production set")?;
    let req = SearchRequest {
        last: both.last(),
        label: g(Label::auditor_instance(public(&e1)).to_bytes(), "label")?,
        version: None,
    };
    let resp = answered(relaunched.search(&req))?;
    let now = t3 + HOUR_MS;
    let mut after = both.clone();
    let result = v.verify_search(&mut after, &req, &resp, now);
    let input = obj! {
        "deployment" => verifier_json(&prod),
        "state" => state_hex(&both)?,
        "request" => h(&g(encode(&req), "request")?),
        "response" => h(&g(resp.encode(), "response")?),
        "now" => n(now),
    };
    let after_hex = state_hex(&after)?;
    cases.verdict(
        "head/unknown-auditor-skipped-live-new-instance-check",
        "verify_search",
        "The new instance's `k` label, searched with its key accepted on a copy: the log holds it at start 0, so the key is kept",
        input,
        &result,
        ACCEPT,
        |r| {
            Ok(obj! {
                "state" => after_hex,
                "version" => n(u64::from(r.version)),
                "value" => h(&r.value),
                "terminal" => n(r.terminal),
                "monitor" => h(&vg(r.monitor.to_bytes(), "monitor")?),
            })
        },
    )?;
    head_case(
        cases,
        &prod,
        "head/unknown-auditor-skipped-live-new-instance-accepted",
        "The same head once the new instance's key is accepted: accepted, the other auditor's signature and head ignored",
        &both,
        &relaunched,
        none,
        ACCEPT,
    )?;

    // ---- The quorum.
    let late = T0 + 2 * HOUR_MS + 8 * DAY_MS;
    let mut late_entries = base.clone();
    late_entries.push((late, Vec::new()));
    let live_and_one = set_deployment(d, vec![live_slot(), pin_slot("p1", true, &[p1])], 2);
    let mut behind = set_log(d, &[e0, p1, stranger], &late_entries)?;
    set_audit(&mut behind, &e0, size)?;
    set_audit(&mut behind, &p1, size + 1)?;
    set_audit(&mut behind, &stranger, size + 1)?;
    head_case(
        cases,
        &live_and_one,
        "head/live-accepted-behind-not-need-key",
        "The attested auditor and one independent, quorum 2, the attested key accepted: its head is eight days behind while the log signs for it, and another auditor is present. Not a key to read: the quorum is not met, a log fault",
        &accepting(&live_and_one, &fresh, &e0)?,
        &behind,
        none,
        LOG_FAULT,
    )?;
    let four = set_deployment(
        d,
        vec![
            pin_slot("fixture", false, &[e0]),
            pin_slot("p1", true, &[p1]),
            pin_slot("p2", true, &[p2]),
            pin_slot("p3", true, &[p3]),
        ],
        3,
    );
    let mut three_of_four = set_log(d, &[e0, p1, p2, p3], &base)?;
    for seed in [&e0, &p1, &p2] {
        set_audit(&mut three_of_four, seed, size)?;
    }
    head_case(
        cases,
        &four,
        "head/carried-key-bad-log-signature",
        "Four slots, quorum 3: three fresh, and the fourth auditor's log signature does not verify though it has no head. Present and wrong is a fault whatever the count",
        &fresh,
        &three_of_four,
        |r| flip_log_signature(r, &p3),
        LOG_FAULT,
    )?;
    let met = head_case(
        cases,
        &four,
        "head/quorum-met-one-absent",
        "Four slots, one of them Peachy's, quorum 3: three auditors' heads and none from the fourth. Accepted; the fourth slot is not fresh",
        &fresh,
        &three_of_four,
        none,
        ACCEPT,
    )?
    .ok_or("head/quorum-met-one-absent")?;
    if met.view.as_ref().map(|v| v.behind_slots()) != Some(vec![3]) {
        return Err("the absent auditor's slot is counted".into());
    }
    let mut all_four = set_log(d, &[e0, p1, p2, p3], &base)?;
    for seed in [&e0, &p1, &p2, &p3] {
        set_audit(&mut all_four, seed, size)?;
    }
    head_case(
        cases,
        &four,
        "head/carried-key-bad-signature",
        "Four slots, quorum 3: four heads, one whose auditor signature does not verify. A log fault although three are fresh",
        &fresh,
        &all_four,
        |r| flip_auditor_head(r, &p3),
        LOG_FAULT,
    )?;
    let mut one_behind = set_log(d, &[e0, p1, p2, p3], &late_entries)?;
    set_audit(&mut one_behind, &p3, size)?;
    for seed in [&e0, &p1, &p2] {
        set_audit(&mut one_behind, seed, size + 1)?;
    }
    head_case(
        cases,
        &four,
        "head/quorum-met-one-behind",
        "Four slots, quorum 3: four heads, one eight days behind the log's newest entry. Accepted; that slot is not fresh",
        &fresh,
        &one_behind,
        none,
        ACCEPT,
    )?;
    let two = set_deployment(
        d,
        vec![
            pin_slot("fixture", false, &[e0]),
            pin_slot("p1", true, &[p1]),
        ],
        2,
    );
    let mut one_of_two = set_log(d, &[e0, p1], &base)?;
    set_audit(&mut one_of_two, &e0, size)?;
    head_case(
        cases,
        &two,
        "head/quorum-short",
        "Two slots, quorum 2: only one auditor's head. Below the quorum, a log fault",
        &fresh,
        &one_of_two,
        none,
        LOG_FAULT,
    )?;
    let mut short_behind = set_log(d, &[e0, p1], &late_entries)?;
    set_audit(&mut short_behind, &p1, size)?;
    set_audit(&mut short_behind, &e0, size + 1)?;
    head_case(
        cases,
        &two,
        "head/quorum-short-behind",
        "Two slots, quorum 2: the second auditor's head is eight days behind. Below the quorum, a log fault",
        &fresh,
        &short_behind,
        none,
        LOG_FAULT,
    )?;
    let rotating = set_deployment(d, vec![pin_slot("example", true, &[p1, ROTATED_SEED])], 1);
    for (id, seed, why) in [
        (
            "head/two-key-slot-old",
            p1,
            "One slot carrying an auditor's key and the key it rotates to: a head under the old key",
        ),
        (
            "head/two-key-slot-new",
            ROTATED_SEED,
            "The same slot: a head under the new key",
        ),
    ] {
        let mut log = set_log(d, &[seed], &base)?;
        set_audit(&mut log, &seed, size)?;
        head_case(cases, &rotating, id, why, &fresh, &log, none, ACCEPT)?;
    }
    let live_and_three = set_deployment(
        d,
        vec![
            live_slot(),
            pin_slot("p1", true, &[p1]),
            pin_slot("p2", true, &[p2]),
            pin_slot("p3", true, &[p3]),
        ],
        3,
    );
    let mut unknown_live = set_log(d, &[e1, p1, p2, p3], &relaunched_entries)?;
    for seed in [&e1, &p1, &p2, &p3] {
        set_audit(&mut unknown_live, seed, size + 1)?;
    }
    let met = head_case(
        cases,
        &live_and_three,
        "head/live-unknown-quorum-met",
        "The attested auditor and three independents, quorum 3, no attested key accepted: the three make the quorum, so the head is accepted (the client reads the attested key before its next refresh)",
        &fresh,
        &unknown_live,
        none,
        ACCEPT,
    )?
    .ok_or("head/live-unknown-quorum-met")?;
    let v = vg(Verifier::new(live_and_three.clone()), "set")?;
    let req = met.distinguished_request();
    let head = g(
        unknown_live.distinguished(&fresh.distinguished_request(), Recent::Within(RECENT_MS)),
        "distinguished",
    )?
    .full_tree_head;
    if v.unknown_auditor_keys(&met, &head) != vec![public(&e1)] || req.last.is_none() {
        return Err("the unread attested key is not named".into());
    }
    let mut unknown_short = set_log(d, &[e1, p1], &relaunched_entries)?;
    set_audit(&mut unknown_short, &e1, size + 1)?;
    set_audit(&mut unknown_short, &p1, size + 1)?;
    head_case(
        cases,
        &live_and_one,
        "head/live-unknown-quorum-short",
        "The attested auditor and one independent, quorum 2, no attested key accepted: the attested slot would complete the quorum, so the client reads its key",
        &fresh,
        &unknown_short,
        none,
        NEED_AUDITOR_KEY,
    )?;

    // ---- A provisional proof's bare head counts log signatures.
    let pinned_two = set_deployment(
        d,
        vec![
            pin_slot("fixture", false, &[e0]),
            AuditorSlot {
                id: "example".into(),
                independent: true,
                max_auditor_lag: MAX_AUDITOR_LAG_MS,
                key: AuditorKey::Pinned {
                    keys: vec![PinnedKey {
                        public_key: public(&AUDITOR_SEEDS[1].0),
                        start_position: AUDITOR_SEEDS[1].1,
                        rotation_sig: None,
                    }],
                },
            },
        ],
        2,
    );
    let v = vg(Verifier::new(pinned_two.clone()), "set")?;
    let mut one_signature = later.provisional.clone();
    if let CredentialBody::Provisional { tree_head, .. } = &mut one_signature.body {
        let key = public(&AUDITOR_SEEDS[1].0);
        tree_head.signatures.retain(|s| s.auditor_public_key != key);
    }
    for (id, why, credential, want) in [
        (
            "credential/provisional-quorum",
            "Two pinned slots, quorum 2: a provisional proof whose bare head carries the log's signature under both keys counts both",
            &later.provisional,
            ACCEPT,
        ),
        (
            "credential/provisional-quorum-one",
            "The same proof with one of the two signatures removed: one slot counted, below the quorum, so the proof is treated as missing",
            &one_signature,
            BAD_PROOF,
        ),
    ] {
        let result = v.verify_credential(&later.state_b, credential);
        let input = obj! {
            "deployment" => verifier_json(&pinned_two),
            "state" => state_hex(&later.state_b)?,
            "credential" => h(&g(encode(credential), "credential")?),
        };
        cases.verdict(id, "verify_credential", why, input, &result, want, |r| {
            Ok(obj! {
                "label" => h(&r.label),
                "version" => n(u64::from(r.version)),
                "value" => h(&r.value),
                "pending" => match &r.pending {
                    Some(p) => h(&vg(p.to_bytes(), "pending credential")?),
                    None => J::Null,
                },
            })
        })?;
    }

    // ---- Which sets a build may carry.
    let ext_keys = |count: usize| -> Vec<AuditorSlot> {
        (0..count)
            .map(|i| pin_slot(&format!("ext-{i}"), true, &[[0x60 + i as u8; 32]]))
            .collect()
    };
    for (id, why, externals, quorum) in [
        (
            "set/accepted-enclave-only",
            "The attested auditor alone, quorum 1 (today's set)",
            0usize,
            1u8,
        ),
        (
            "set/accepted-one-external",
            "The attested auditor and one independent, quorum 2",
            1,
            2,
        ),
        (
            "set/accepted-two-external",
            "The attested auditor and two independents, quorum 3",
            2,
            3,
        ),
        (
            "set/accepted-three-external",
            "The attested auditor and three independents, quorum 3: any one may be out",
            3,
            3,
        ),
        (
            "set/accepted-four-external",
            "The attested auditor and four independents, quorum 4: any one may be out",
            4,
            4,
        ),
    ] {
        let mut slots = vec![live_slot()];
        slots.extend(ext_keys(externals));
        validate_case(cases, id, why, &set_deployment(d, slots, quorum), true)?;
    }
    let mut three = vec![live_slot()];
    three.extend(ext_keys(2));
    validate_case(
        cases,
        "set/refused-split-quorum",
        "Three slots, one Peachy's, quorum 2: two quorums may share only Peachy's slot",
        &set_deployment(d, three, 2),
        false,
    )?;
    let mut pair = vec![live_slot()];
    pair.extend(ext_keys(1));
    validate_case(
        cases,
        "set/refused-one-of-two",
        "The attested auditor and one independent, quorum 1: either alone would do",
        &set_deployment(d, pair.clone(), 1),
        false,
    )?;
    validate_case(
        cases,
        "set/refused-quorum-zero",
        "A quorum of 0",
        &set_deployment(d, pair.clone(), 0),
        false,
    )?;
    validate_case(
        cases,
        "set/refused-quorum-above-slots",
        "A quorum above the number of slots",
        &set_deployment(d, pair, 3),
        false,
    )?;
    validate_case(
        cases,
        "set/refused-duplicate-key",
        "One auditor key in two slots",
        &set_deployment(
            d,
            vec![pin_slot("a", true, &[p1]), pin_slot("b", true, &[p1])],
            2,
        ),
        false,
    )?;
    let mut three_keys = pin_slot("example", true, &[p1, ROTATED_SEED]);
    if let AuditorKey::Pinned { keys } = &mut three_keys.key {
        keys.push(PinnedKey {
            public_key: public(&p2),
            start_position: 0,
            rotation_sig: Some(
                SecretKey::from_seed(&p1).sign(&rotation_message("example", &public(&p2))),
            ),
        });
    }
    validate_case(
        cases,
        "set/refused-three-keys",
        "A slot carrying three keys",
        &set_deployment(d, vec![three_keys], 1),
        false,
    )?;
    let mut independent_live = live_slot();
    independent_live.independent = true;
    validate_case(
        cases,
        "set/refused-independent-live",
        "The attested auditor marked independent: Peachy deploys it",
        &set_deployment(d, vec![independent_live], 1),
        false,
    )?;
    let mut second_live = live_slot();
    second_live.id = "enclave-2".into();
    validate_case(
        cases,
        "set/refused-two-live",
        "Two attested slots",
        &set_deployment(d, vec![live_slot(), second_live], 2),
        false,
    )?;
    validate_case(
        cases,
        "set/refused-bad-id",
        "A slot id outside [a-z0-9-]",
        &set_deployment(d, vec![pin_slot("Example", true, &[p1])], 1),
        false,
    )?;
    validate_case(
        cases,
        "set/refused-duplicate-id",
        "One slot id twice",
        &set_deployment(
            d,
            vec![pin_slot("a", true, &[p1]), pin_slot("a", true, &[p2])],
            2,
        ),
        false,
    )?;
    // Rotation statements.
    let new_key = public(&ROTATED_SEED);
    let with_statement = |statement: Option<[u8; 64]>| {
        let mut slot = pin_slot("example", true, &[p1]);
        if let AuditorKey::Pinned { keys } = &mut slot.key {
            keys.push(PinnedKey {
                public_key: new_key,
                start_position: 0,
                rotation_sig: statement,
            });
        }
        set_deployment(d, vec![live_slot(), slot], 2)
    };
    let statement = |seed: &[u8; 32], id: &str| {
        SecretKey::from_seed(seed).sign(&rotation_message(id, &new_key))
    };
    validate_case(
        cases,
        "set/rotation-valid",
        "A slot's second key with the first key's statement naming it for this slot",
        &with_statement(Some(statement(&p1, "example"))),
        true,
    )?;
    validate_case(
        cases,
        "set/rotation-missing",
        "A slot's second key with no statement",
        &with_statement(None),
        false,
    )?;
    validate_case(
        cases,
        "set/rotation-another-key",
        "A statement signed by a key that is not the slot's first",
        &with_statement(Some(statement(&p2, "example"))),
        false,
    )?;
    validate_case(
        cases,
        "set/rotation-another-id",
        "A statement naming the key for another slot",
        &with_statement(Some(statement(&p1, "another"))),
        false,
    )?;
    Ok(())
}

/// The format 1 cases, in phase B of the response timeline: the captured
/// state opens as the view `distinguished/first-head` keeps now, and the
/// next head is checked for consistency against it.
#[allow(clippy::too_many_arguments)]
fn format_1_cases(
    cases: &mut Cases,
    v: &Verifier,
    dep: &VerifierDeployment,
    first: &ClientState,
    next: &DistinguishedResponse,
    forked: &DistinguishedResponse,
    now: u64,
) -> Gen<()> {
    let bytes = unhex(VIEW_FORMAT_1)?;
    let opened = vg(ClientState::open(&bytes, dep), "format 1 state")?;
    if opened != *first {
        return Err("the format 1 state does not open as the view it was".into());
    }
    cases.ok(
        "state/view-format-1",
        "client_state_open",
        "A client state kept by a build before auditor sets (format 1, each slot by index) opens under the set it was written with: each slot's head under that slot's id, the accepted key under the attested slot's id, written back at format 2",
        obj! {
            "deployment" => verifier_json(dep),
            "state" => h(&bytes),
        },
        obj! {
            "state" => state_hex(&opened)?,
            "slots" => slots_json(&opened),
        },
    )?;
    let request = opened.distinguished_request();
    distinguished_case(
        cases,
        v,
        None,
        "state/view-format-1-next-head",
        "The next head, verified against the format 1 view: consistent with it, and kept at format 2",
        h(&bytes),
        &opened,
        &request,
        next,
        now,
        ACCEPT,
    )?;
    distinguished_case(
        cases,
        v,
        None,
        "state/view-format-1-fork",
        "A forked log's head against the format 1 view: its entry 8 differs from the one that view holds, a log fault",
        h(&bytes),
        &opened,
        &request,
        forked,
        now,
        LOG_FAULT,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The external auditor API (docs/transparency.md §Outside auditors): the feed
// and head bodies, and an auditor's checks. Not a client's: written to
// `auditorCases`, which the bindings do not replay
// ---------------------------------------------------------------------------

/// The auditor's refusals, by the names the fixture uses.
fn audit_error_name(err: &AuditError) -> &'static str {
    match err {
        AuditError::Configuration(_) => "configuration",
        AuditError::Retired => "retired",
        AuditError::WrongPosition { .. } => "wrong_position",
        AuditError::TimestampBackwards => "timestamp_backwards",
        AuditError::AddedNotSorted => "added_not_sorted",
        AuditError::RemovalNotAllowed => "removal_not_allowed",
        AuditError::AddedAlreadyPresent => "added_already_present",
        AuditError::PreviousRootMismatch => "previous_root_mismatch",
        AuditError::ClaimedEntryMismatch => "claimed_entry_mismatch",
        AuditError::Malformed(_) => "malformed",
        AuditError::Empty => "empty",
        AuditError::Checkpoint(_) => "checkpoint",
        AuditError::PredecessorHead(_) => "predecessor_head",
        AuditError::Handoff(_) => "handoff",
        AuditError::LogSignature => "log_signature",
        AuditError::NoLogSignature => "no_log_signature",
        AuditError::OwnHead(_) => "own_head",
        AuditError::PeerFork => "peer_fork",
        _ => "other",
    }
}

/// An auditor refusal as `expectError` holds it.
fn audit_refusal(err: &AuditError, position: Option<u64>) -> J {
    obj! {
        "error" => s(audit_error_name(err)),
        "position" => position.map_or(J::Null, n),
    }
}

/// The external auditor's configuration (start 0).
fn external_config(d: &Deployment, seed: &[u8; 32]) -> Gen<Configuration> {
    let auditor = Auditor {
        public_key: public(seed),
        start_pos: 0,
    };
    let profile = g(
        Profile::new(
            *d.profile.signature_public_key(),
            *d.profile.vrf_public_key(),
            vec![auditor],
        ),
        "external profile",
    )?;
    Ok(profile.configuration(&auditor))
}

/// The feed of `log` from `from` to `to` (exclusive) for `config`: the log
/// signs from `first_signed` on.
fn feed_of(
    log: &Log,
    config: &Configuration,
    from: u64,
    to: u64,
    first_signed: u64,
) -> Gen<AuditFeed> {
    let log_key = SecretKey::from_seed(&LOG_SEED);
    let mut entries = Vec::new();
    for x in from..to {
        let log_signature = if x >= first_signed {
            let head = g(
                sign_tree_head(
                    &log_key,
                    std::slice::from_ref(config),
                    x + 1,
                    &g(log.root(x + 1), "root")?,
                ),
                "log signature",
            )?;
            head.signatures
                .first()
                .ok_or("no log signature")?
                .signature
                .clone()
        } else {
            Vec::new()
        };
        entries.push(AuditEntry {
            position: x,
            entry: g(log.store().entry(x), "log entry")?,
            update: g(log.auditor_update(x), "auditor update")?,
            log_signature,
        });
    }
    Ok(AuditFeed {
        config_version: CONFIG_VERSION,
        tree_size: g(log.tree_size(), "tree size")?,
        entries,
    })
}

/// Applies the feed to `a`; the position of the first refusal.
fn run_feed(a: &mut KtAuditor, feed: &AuditFeed) -> Result<(), (AuditError, u64)> {
    for e in &feed.entries {
        a.apply_signed(e.position, &e.update, &e.entry, &e.log_signature)
            .map_err(|err| (err, e.position))?;
    }
    Ok(())
}

/// What an auditor that applied a feed holds, and the head it signed.
fn auditor_outcome(a: &KtAuditor, head: Option<&AuditorTreeHead>) -> Gen<J> {
    Ok(obj! {
        "treeSize" => n(a.tree_size()),
        "root" => h(&a.root().map_err(|e| format!("root: {e}"))?),
        "head" => match head {
            Some(h0) => h(&g(encode(h0), "auditor head")?),
            None => J::Null,
        },
    })
}

fn recent_json(roots: &[RecentRoot]) -> J {
    J::Arr(
        roots
            .iter()
            .map(|r| {
                obj! {
                    "treeSize" => n(r.tree_size),
                    "timestamp" => n(r.timestamp),
                    "root" => h(&r.root),
                }
            })
            .collect(),
    )
}

fn auditor_cases(d: &Deployment) -> Gen<Vec<J>> {
    let mut cases = Cases::default();
    let config = external_config(d, &EXTERNAL_SEED)?;
    let mut entries = set_entries()?;
    entries.push((T0 + 3 * HOUR_MS, Vec::new()));
    entries.push((T0 + 4 * HOUR_MS, Vec::new()));
    let log = set_log(d, &[AUDITOR_SEEDS[0].0], &entries)?;
    let n_entries = entries.len() as u64;
    // A fork: the same first three entries, then another fourth.
    let mut fork_entries = entries.clone();
    fork_entries[3].1 = vec![instance_update(&NEW_INSTANCE_SEED, T0 + 3 * HOUR_MS)?];
    let fork = set_log(d, &[AUDITOR_SEEDS[0].0], &fork_entries)?;

    // ---- The bodies.
    let feed = feed_of(&log, &config, 0, n_entries, 1)?;
    let feed_bytes = g(feed.to_bytes(), "audit feed")?;
    if g(AuditFeed::from_bytes(&feed_bytes), "audit feed")? != feed {
        return Err("the audit feed does not read back".into());
    }
    cases.ok(
        "audit/feed",
        "audit_feed",
        "Five entries from position 0 as the feed door answers an auditor registered at entry 1: the first carries no log signature, the rest the log's signature under the auditor's configuration",
        obj! { "bytes" => h(&feed_bytes) },
        obj! {
            "configVersion" => n(u64::from(CONFIG_VERSION)),
            "treeSize" => n(feed.tree_size),
            "positions" => nums(&feed.entries.iter().map(|e| e.position).collect::<Vec<_>>()),
            "logSignatures" => J::Arr(feed.entries.iter().map(|e| h(&e.log_signature)).collect()),
        },
    )?;
    let mut auditor = KtAuditor::new(&EXTERNAL_SEED, config.clone())
        .map_err(|e| format!("auditor: {e}"))?
        .with_first_signed(1);
    run_feed(&mut auditor, &feed).map_err(|(e, x)| format!("auditor at {x}: {e}"))?;
    let keyed = auditor
        .sign_head_attested()
        .map_err(|e| format!("auditor head: {e}"))?;
    let audit_head = AuditHead {
        config_version: CONFIG_VERSION,
        head: keyed.clone(),
    };
    let head_bytes = g(audit_head.to_bytes(), "audit head")?;
    cases.ok(
        "audit/head",
        "audit_head",
        "The head the auditor submits after verifying the feed",
        obj! { "bytes" => h(&head_bytes) },
        obj! {
            "configVersion" => n(u64::from(CONFIG_VERSION)),
            "auditorPublicKey" => h(&keyed.auditor_public_key),
            "treeSize" => n(keyed.auditor_tree_head.tree_size),
            "timestamp" => n(keyed.auditor_tree_head.timestamp),
        },
    )?;
    let mut refusals: Vec<(&str, &str, Vec<u8>, bool)> = Vec::new();
    let mut trailing = feed_bytes.clone();
    trailing.push(0);
    refusals.push((
        "audit/feed-trailing-byte",
        "A feed with a byte after it",
        trailing,
        true,
    ));
    let mut gap = feed.clone();
    gap.entries.remove(2);
    refusals.push((
        "audit/feed-gap",
        "A feed that skips a position",
        g(encode(&gap), "feed")?,
        true,
    ));
    let mut many = feed.clone();
    many.tree_size = 300;
    many.entries = (0..257u64)
        .map(|x| AuditEntry {
            position: x,
            ..feed.entries[1].clone()
        })
        .collect();
    refusals.push((
        "audit/feed-257-entries",
        "A feed of more than 256 entries",
        g(encode(&many), "feed")?,
        true,
    ));
    let mut short = feed.clone();
    short.entries[1].log_signature.pop();
    refusals.push((
        "audit/feed-short-signature",
        "A log signature of 63 bytes",
        g(encode(&short), "feed")?,
        true,
    ));
    let mut version = feed.clone();
    version.config_version = CONFIG_VERSION + 1;
    refusals.push((
        "audit/feed-another-config-version",
        "A feed under a configuration version this build does not serve",
        g(encode(&version), "feed")?,
        true,
    ));
    let mut past = feed.clone();
    past.tree_size = 4;
    refusals.push((
        "audit/feed-past-the-log",
        "An entry at or past the size the feed states",
        g(encode(&past), "feed")?,
        true,
    ));
    let mut trailing = head_bytes.clone();
    trailing.push(0);
    refusals.push((
        "audit/head-trailing-byte",
        "A head with a byte after it",
        trailing,
        false,
    ));
    let mut version = audit_head.clone();
    version.config_version = CONFIG_VERSION + 1;
    refusals.push((
        "audit/head-another-config-version",
        "A head under a configuration version this build does not serve",
        g(encode(&version), "head")?,
        false,
    ));
    let mut short_key = audit_head.clone();
    short_key.head.auditor_public_key.pop();
    refusals.push((
        "audit/head-short-key",
        "A head naming a key of 31 bytes",
        g(encode(&short_key), "head")?,
        false,
    ));
    for (id, why, bytes, is_feed) in refusals {
        let (call, outcome) = if is_feed {
            ("audit_feed", AuditFeed::from_bytes(&bytes).map(|_| ()))
        } else {
            ("audit_head", AuditHead::from_bytes(&bytes).map(|_| ()))
        };
        cases.refuse(id, call, why, obj! { "bytes" => h(&bytes) }, outcome)?;
    }

    // ---- Running the checks.
    let run_input = |feed: &AuditFeed, first_signed: Option<u64>, sign: bool| -> Gen<J> {
        Ok(obj! {
            "seed" => h(&EXTERNAL_SEED),
            "config" => config_hex_clone(&config)?,
            "firstSigned" => first_signed.map_or(J::Null, n),
            "feed" => h(&g(feed.to_bytes(), "feed")?),
            "sign" => J::Bool(sign),
        })
    };
    cases.ok(
        "auditor/run",
        "auditor_run",
        "An external auditor registered at entry 1 verifies the feed, every log signature from there on, and signs a head at the last size",
        run_input(&feed, Some(1), true)?,
        auditor_outcome(&auditor, Some(&keyed.auditor_tree_head))?,
    )?;
    let run_refusal = |cases: &mut Cases,
                       id: &str,
                       why: &str,
                       feed: &AuditFeed,
                       first_signed: Option<u64>,
                       sign: bool,
                       want: &str|
     -> Gen<()> {
        let mut a =
            KtAuditor::new(&EXTERNAL_SEED, config.clone()).map_err(|e| format!("auditor: {e}"))?;
        if let Some(f) = first_signed {
            a = a.with_first_signed(f);
        }
        let refusal = match run_feed(&mut a, feed) {
            Err((err, x)) => (err, Some(x)),
            Ok(()) if sign => match a.sign_head_attested() {
                Err(err) => (err, None),
                Ok(_) => return Err(format!("{id}: the auditor signed")),
            },
            Ok(()) => return Err(format!("{id}: the auditor took the feed")),
        };
        if audit_error_name(&refusal.0) != want {
            return Err(format!("{id}: refused as {:?}, not {want}", refusal.0));
        }
        let input = run_input(feed, first_signed, sign)?;
        cases.push(
            id,
            "auditor_run",
            why,
            input,
            ("expectError", audit_refusal(&refusal.0, refusal.1)),
        )
    };
    let mut bad = feed.clone();
    flip(&mut bad.entries[2].log_signature)?;
    run_refusal(
        &mut cases,
        "auditor/log-signature-bad",
        "The log's signature at entry 2 does not verify over the root the auditor computed: a failed check, and nothing is applied from there",
        &bad,
        Some(1),
        true,
        "log_signature",
    )?;
    let mut unsigned = feed.clone();
    unsigned.entries[3].log_signature.clear();
    run_refusal(
        &mut cases,
        "auditor/unsigned-after-first-signed",
        "Entry 3 comes without the log's signature, after the first signed position: a failed check",
        &unsigned,
        Some(1),
        true,
        "no_log_signature",
    )?;
    let mut last_unsigned = feed.clone();
    if let Some(e) = last_unsigned.entries.last_mut() {
        e.log_signature.clear();
    }
    run_refusal(
        &mut cases,
        "auditor/sign-without-log-signature",
        "With no first signed position set, an unsigned entry is applied, but the auditor signs no head at a size the log did not sign",
        &last_unsigned,
        None,
        true,
        "no_log_signature",
    )?;

    // ---- Its own state.
    let mut early = KtAuditor::new(&EXTERNAL_SEED, config.clone())
        .map_err(|e| format!("auditor: {e}"))?
        .with_first_signed(1);
    run_feed(&mut early, &feed_of(&log, &config, 0, 3, 1)?)
        .map_err(|(e, x)| format!("auditor at {x}: {e}"))?;
    let early_head = early
        .sign_head_attested()
        .map_err(|e| format!("auditor head: {e}"))?
        .auditor_tree_head;
    let checkpoint = early.checkpoint().map_err(|e| format!("checkpoint: {e}"))?;
    let recent = early.recent_roots().to_vec();
    let rest = feed_of(&log, &config, 3, n_entries, 1)?;
    let mut restored = KtAuditor::restore(
        &EXTERNAL_SEED,
        config.clone(),
        &checkpoint,
        &early_head,
        &recent,
    )
    .map_err(|e| format!("restore: {e}"))?;
    run_feed(&mut restored, &rest).map_err(|(e, x)| format!("restored at {x}: {e}"))?;
    let restored_head = restored
        .sign_head_attested()
        .map_err(|e| format!("restored head: {e}"))?
        .auditor_tree_head;
    if restored_head != keyed.auditor_tree_head {
        return Err("a restored auditor signs another head".into());
    }
    let restore_input = |last_signed: &AuditorTreeHead| -> Gen<J> {
        Ok(obj! {
            "seed" => h(&EXTERNAL_SEED),
            "config" => config_hex_clone(&config)?,
            "checkpoint" => h(&checkpoint.to_bytes().map_err(|e| format!("checkpoint: {e}"))?),
            "lastSigned" => h(&g(encode(last_signed), "head")?),
            "recent" => recent_json(&recent),
            "feed" => h(&g(rest.to_bytes(), "feed")?),
            "sign" => J::Bool(true),
        })
    };
    cases.ok(
        "auditor/restore",
        "auditor_restore",
        "A long-lived auditor resumes from its own checkpoint at three entries, the head it signed there and its recent roots, verifies the rest, and signs the same head as one that never stopped",
        restore_input(&early_head)?,
        auditor_outcome(&restored, Some(&restored_head))?,
    )?;
    let mut two = KtAuditor::new(&EXTERNAL_SEED, config.clone())
        .map_err(|e| format!("auditor: {e}"))?
        .with_first_signed(1);
    run_feed(&mut two, &feed_of(&log, &config, 0, 2, 1)?)
        .map_err(|(e, x)| format!("auditor at {x}: {e}"))?;
    let two_head = two
        .sign_head_attested()
        .map_err(|e| format!("auditor head: {e}"))?
        .auditor_tree_head;
    match KtAuditor::restore(&EXTERNAL_SEED, config.clone(), &checkpoint, &two_head, &recent) {
        Ok(_) => return Err("restored under another head".into()),
        Err(err) => cases.push(
            "auditor/restore-wrong-head",
            "auditor_restore",
            "The checkpoint at three entries with the head signed at two: the head does not cover the state, so the auditor does not resume",
            restore_input(&two_head)?,
            ("expectError", audit_refusal(&err, None)),
        )?,
    }
    let confirm = |cases: &mut Cases, id: &str, why: &str, feed: &AuditFeed| -> Gen<()> {
        let mut a =
            KtAuditor::new(&EXTERNAL_SEED, config.clone()).map_err(|e| format!("auditor: {e}"))?;
        run_feed(&mut a, feed).map_err(|(e, x)| format!("{id} at {x}: {e}"))?;
        let input = obj! {
            "seed" => h(&EXTERNAL_SEED),
            "config" => config_hex_clone(&config)?,
            "feed" => h(&g(feed.to_bytes(), "feed")?),
            "head" => h(&g(encode(&keyed.auditor_tree_head), "head")?),
        };
        match a.confirm_own_head(&keyed.auditor_tree_head) {
            Ok(()) => cases.ok(
                id,
                "auditor_confirm_own_head",
                why,
                input,
                obj! { "confirmed" => J::Bool(true) },
            ),
            Err(err) => cases.push(
                id,
                "auditor_confirm_own_head",
                why,
                input,
                ("expectError", audit_refusal(&err, None)),
            ),
        }
    };
    confirm(
        &mut cases,
        "auditor/confirm-own-head",
        "An auditor that lost its state replays from the first entry to exactly the size of the last head it published, and checks that head over the root it computed before it signs again",
        &feed,
    )?;
    confirm(
        &mut cases,
        "auditor/confirm-own-head-fork",
        "The same, fed a log whose fourth entry differs, though every entry carries the log's signature: its own head does not verify over the root it computed, so it must not sign",
        &feed_of(&fork, &config, 0, n_entries, 1)?,
    )?;

    // ---- Other auditors' heads.
    let peer_seed = INDEPENDENT_SEEDS[0];
    let peer_config = external_config(d, &peer_seed)?;
    let peer_key = SecretKey::from_seed(&peer_seed);
    let peer_head = |log: &Log, size: u64| -> Gen<(AuditorTreeHead, Hash)> {
        let root = g(log.root(size), "root")?;
        let timestamp = g(log.store().entry(size - 1), "log entry")?.timestamp;
        Ok((
            g(
                sign_auditor_tree_head(&peer_key, &peer_config, timestamp, size, &root),
                "peer head",
            )?,
            root,
        ))
    };
    let (agrees, agrees_root) = peer_head(&log, 4)?;
    let (forked_head, forked_root) = peer_head(&fork, 4)?;
    let mut garbage = agrees.clone();
    flip(&mut garbage.signature)?;
    for (id, why, head, root) in [
        (
            "auditor/peer-agrees",
            "Another auditor's published head at four entries, over the root this auditor holds there",
            &agrees,
            agrees_root,
        ),
        (
            "auditor/peer-fork",
            "Another auditor's head, signed under its key, over another root at a size this auditor holds: the two heads prove the log showed them two histories",
            &forked_head,
            forked_root,
        ),
        (
            "auditor/peer-garbage",
            "A published file whose signature does not verify over the root it states: a broken host, no verdict",
            &garbage,
            agrees_root,
        ),
    ] {
        let input = obj! {
            "seed" => h(&EXTERNAL_SEED),
            "config" => config_hex_clone(&config)?,
            "feed" => h(&feed_bytes),
            "peerKey" => h(&public(&peer_seed)),
            "peerStart" => n(0),
            "head" => h(&g(encode(head), "head")?),
            "statedRoot" => h(&root),
        };
        match auditor.check_peer_head(&public(&peer_seed), 0, head, &root) {
            Ok(verdict) => cases.ok(
                id,
                "auditor_check_peer",
                why,
                input,
                obj! { "verdict" => s(if verdict.is_some() { "agrees" } else { "none" }) },
            )?,
            Err(err) => cases.push(
                id,
                "auditor_check_peer",
                why,
                input,
                ("expectError", audit_refusal(&err, None)),
            )?,
        }
    }
    let statement = sign_rotation(&peer_seed, "example", &public(&ROTATED_SEED));
    cases.ok(
        "auditor/rotation",
        "auditor_sign_rotation",
        "The rotation statement: the old key's signature over \"peachy keytrans auditor rotation v1\" 0x00 id 0x00 new key",
        obj! {
            "seed" => h(&peer_seed),
            "id" => s("example"),
            "newKey" => h(&public(&ROTATED_SEED)),
        },
        obj! { "statement" => h(&statement) },
    )?;
    Ok(cases.list)
}

/// The configuration's bytes, as hex.
fn config_hex_clone(config: &Configuration) -> Gen<J> {
    Ok(h(&g(encode(config), "configuration")?))
}

// ---------------------------------------------------------------------------
// The wire: the rpc envelope and its gates, proof bundles and proof sets
// (docs/transparency.md §The rpcs, §The proof bundle, §Proofs in frames)
// ---------------------------------------------------------------------------

/// What the wire cases take from the response timeline.
struct Later {
    /// A client holding only the attested auditor's key.
    fresh: ClientState,
    /// The client as it verified Ada's provisional proof (phase B).
    state_b: ClientState,
    /// The client, and Ada's device, at the end of phase C.
    state: ClientState,
    owner: OwnerState,
    /// Ada's provisional proof, its pending record, and the update that
    /// completed it.
    provisional: Credential,
    pending: PendingCredential,
    credential_update: CredentialUpdate,
    /// Ada's device learning of her tablet: its request and the log's answer.
    tablet_update: (UpdateRequest, Vec<UpdateResponse>),
    entries: Vec<(u64, Vec<Update>)>,
}

impl Cases {
    /// A case the crate decides: `want` is `None` for an accepted call, or
    /// the refusal's name; `refusal` names a refusal and writes what
    /// `expectError` holds.
    #[allow(clippy::too_many_arguments)]
    fn decided<T, E: std::fmt::Debug>(
        &mut self,
        id: &str,
        call: &str,
        why: &str,
        input: J,
        result: &Result<T, E>,
        want: Option<&str>,
        refusal: impl Fn(&E) -> (&'static str, J),
        expect: impl FnOnce(&T) -> Gen<J>,
    ) -> Gen<()> {
        match (want, result) {
            (None, Ok(value)) => {
                let e = expect(value)?;
                self.ok(id, call, why, input, e)
            }
            (Some(w), Err(err)) => {
                let (name, written) = refusal(err);
                if name != w {
                    return Err(format!("{id}: refused as {name} ({err:?}), not {w}"));
                }
                self.push(id, call, why, input, ("expectError", written))
            }
            (None, Err(err)) => Err(format!("{id}: the crate refused it: {err:?}")),
            (Some(_), Ok(_)) => Err(format!("{id}: the crate accepted what the fixture refuses")),
        }
    }
}

fn op_name(op: KtOp) -> &'static str {
    match op {
        KtOp::Distinguished => "distinguished",
        KtOp::Search => "search",
        KtOp::ContactMonitor => "contact_monitor",
        KtOp::OwnerInit => "owner_init",
        KtOp::OwnerMonitor => "owner_monitor",
        KtOp::Update => "update",
        KtOp::Proof => "proof",
        KtOp::ProofUpdate => "proof_update",
    }
}

fn gate_name(gate: &KtGate) -> &'static str {
    match gate {
        KtGate::None => "none",
        KtGate::AccountKey { .. } => "account_key",
        KtGate::DeviceSignature { .. } => "device_signature",
        KtGate::Actor { .. } => "actor",
        KtGate::CommitmentIndex { .. } => "commitment_index",
    }
}

fn rpc_refusal(err: &RpcError) -> (&'static str, J) {
    let name = match err {
        RpcError::Malformed(_) => "malformed",
        RpcError::UnsupportedConfig { .. } => "unsupported_config",
        RpcError::Mismatch(_) => "mismatch",
        _ => "other",
    };
    (name, s(name))
}

fn gate_refusal(refusal: &GateRefusal) -> (&'static str, J) {
    let name = match refusal {
        GateRefusal::WrongGate => "wrong_gate",
        GateRefusal::AccountKey => "account_key",
        GateRefusal::Actor => "actor",
        GateRefusal::NotFindable => "not_findable",
        GateRefusal::NotADevice => "not_a_device",
        GateRefusal::Stale => "stale",
        GateRefusal::BadSignature => "bad_signature",
        GateRefusal::CommitmentIndex => "commitment_index",
    };
    (name, s(name))
}

fn action_name(action: BundleAction) -> &'static str {
    match action {
        BundleAction::Missing => "missing",
        BundleAction::NeedDistinguished => "need_distinguished",
        BundleAction::NeedAuditorKey => "need_auditor_key",
        BundleAction::NotInLog => "not_in_log",
        BundleAction::Usage => "usage",
    }
}

/// A bundle or set refusal: its name, the verifier's failure kind when the
/// credential did not verify, and what the receiver does next.
fn bundle_refusal(err: &BundleError) -> (&'static str, J) {
    let name = match err {
        BundleError::Malformed(_) => "malformed",
        BundleError::UnsupportedConfig { .. } => "unsupported_config",
        BundleError::UnsupportedFormat { .. } => "unsupported_format",
        BundleError::WrongAccount => "wrong_account",
        BundleError::WrongDevice => "wrong_device",
        BundleError::DeviceNotInSet => "device_not_in_set",
        BundleError::Verify(_) => "verify",
        BundleError::BadValue => "bad_value",
        BundleError::Closed => "closed",
        BundleError::AccountKeyMismatch => "account_key_mismatch",
        BundleError::BadAccountSignature => "bad_account_signature",
        BundleError::AnchorNotHeld { .. } => "anchor_not_held",
        _ => "other",
    };
    let action = s(action_name(err.action()));
    let written = match err {
        BundleError::Verify(v) => obj! {
            "error" => s(name),
            "failure" => s(failure_name(v.kind())),
            "action" => action,
        },
        _ => obj! { "error" => s(name), "action" => action },
    };
    (name, written)
}

fn opt_n(value: Option<u32>) -> J {
    value.map_or(J::Null, |v| n(u64::from(v)))
}

fn count(len: usize) -> J {
    J::Num(len as u64)
}

/// The log's greatest versions each request case asks `gate_version` about.
const GREATEST: [Option<u32>; 3] = [None, Some(0), Some(3)];

fn request_json(request: &KtRequest) -> Gen<J> {
    let mut fields = vec![
        ("configVersion", n(u64::from(request.config_version))),
        ("op", s(op_name(request.op()))),
        ("label", request.query.label().map_or(J::Null, h)),
        ("gate", s(gate_name(&request.gate))),
        (
            "gateVersions",
            J::Arr(
                GREATEST
                    .iter()
                    .map(|&v| obj! { "greatest" => opt_n(v), "version" => opt_n(request.gate_version(v)) })
                    .collect(),
            ),
        ),
    ];
    if let KtGate::DeviceSignature {
        device_key,
        signed_at,
        signature,
    } = &request.gate
    {
        let message = g(
            request.device_signature_message(device_key, *signed_at),
            "signature message",
        )?;
        let valid = PublicKey::from_bytes(device_key)
            .and_then(|k| k.verify(&message, signature))
            .is_ok();
        fields.push(("signatureMessage", h(&message)));
        fields.push(("signatureValid", J::Bool(valid)));
    }
    Ok(J::Obj(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    ))
}

fn hex_list<T>(items: &[T], bytes: impl Fn(&T) -> peachy_keytrans::Result<Vec<u8>>) -> Gen<J> {
    Ok(J::Arr(
        items
            .iter()
            .map(|item| Ok(h(&g(bytes(item), "encoding")?)))
            .collect::<Gen<Vec<_>>>()?,
    ))
}

fn devices_json(devices: &KtDevices) -> Gen<J> {
    Ok(match devices {
        KtDevices::None => obj! { "type" => s("none") },
        KtDevices::One { proof } => obj! {
            "type" => s("one"),
            "proof" => h(&g(encode(proof), "device proof")?),
        },
        KtDevices::All { entries } => obj! {
            "type" => s("all"),
            "entries" => J::Arr(entries.iter().map(device_json).collect()),
        },
    })
}

fn answer_json(answer: &KtAnswer) -> Gen<J> {
    let op = s(op_name(answer.op()));
    Ok(match answer {
        KtAnswer::Distinguished(r) => {
            obj! { "op" => op, "response" => h(&g(encode(r), "response")?) }
        }
        KtAnswer::Search { devices, response } => obj! {
            "op" => op,
            "devices" => devices_json(devices)?,
            "response" => h(&g(response.encode(), "response")?),
        },
        KtAnswer::ContactMonitor(r) => {
            obj! { "op" => op, "response" => h(&g(encode(r), "response")?) }
        }
        KtAnswer::OwnerInit(r) => obj! { "op" => op, "response" => h(&g(encode(r), "response")?) },
        KtAnswer::OwnerMonitor(r) => {
            obj! { "op" => op, "response" => h(&g(encode(r), "response")?) }
        }
        KtAnswer::Update(responses) => obj! {
            "op" => op,
            "responses" => hex_list(responses, encode)?,
        },
        KtAnswer::Proof { credential, device } => obj! {
            "op" => op,
            "credential" => h(&g(encode(credential), "credential")?),
            "device" => match device {
                Some(p) => h(&g(encode(p), "device proof")?),
                None => J::Null,
            },
            "bundle" => match answer.clone().into_bundle() {
                Some(b) => h(&g(b.to_bytes(), "bundle")?),
                None => J::Null,
            },
        },
        KtAnswer::ProofUpdate(update) => obj! {
            "op" => op,
            "update" => match update {
                Some(u) => h(&g(encode(u), "credential update")?),
                None => J::Null,
            },
        },
    })
}

fn response_json(response: &KtResponse) -> Gen<J> {
    let status = match &response.outcome {
        KtOutcome::Ok(_) => "ok",
        KtOutcome::NotFound => "not_found",
        KtOutcome::UnsupportedConfig => "unsupported_config",
        KtOutcome::NoLog => "no_log",
    };
    let mut fields = vec![
        (
            "configVersion".to_string(),
            n(u64::from(response.config_version)),
        ),
        ("status".to_string(), s(status)),
    ];
    if let KtOutcome::Ok(answer) = &response.outcome {
        fields.push(("answer".to_string(), answer_json(answer)?));
    }
    Ok(J::Obj(fields))
}

/// What the log loaded to judge a gate ([`GateFacts`]), owned.
#[derive(Clone, Default)]
struct Facts {
    now: u64,
    asked: Option<Vec<u8>>,
    before: Option<Vec<u8>>,
    devices_asked: Vec<DeviceEntry>,
    devices_before: Vec<DeviceEntry>,
    index: Option<VrfOutput>,
    findable: bool,
    phone_owner_devices: Vec<DeviceEntry>,
}

impl Facts {
    fn json(&self) -> J {
        let mut json = obj! {
            "now" => n(self.now),
            "asked" => self.asked.as_deref().map_or(J::Null, h),
            "before" => self.before.as_deref().map_or(J::Null, h),
            "devicesAsked" => J::Arr(self.devices_asked.iter().map(device_json).collect()),
            "devicesBefore" => J::Arr(self.devices_before.iter().map(device_json).collect()),
            "index" => self.index.as_ref().map_or(J::Null, |i| h(i)),
            "findableByPhone" => J::Bool(self.findable),
        };
        // Only a phone label's facts name its owner's devices.
        if let (false, J::Obj(fields)) = (self.phone_owner_devices.is_empty(), &mut json) {
            fields.push((
                "phoneOwnerDevices".to_string(),
                J::Arr(self.phone_owner_devices.iter().map(device_json).collect()),
            ));
        }
        json
    }

    fn gate(&self) -> GateFacts<'_> {
        GateFacts {
            now: self.now,
            asked: self.asked.as_deref(),
            before: self.before.as_deref(),
            devices_asked: &self.devices_asked,
            devices_before: &self.devices_before,
            index: self.index,
            findable_by_phone: self.findable,
            phone_owner_devices: &self.phone_owner_devices,
        }
    }
}

fn greatest_input() -> J {
    J::Arr(GREATEST.iter().map(|&v| opt_n(v)).collect())
}

/// A request the crate reads back as itself.
fn request_case(cases: &mut Cases, id: &str, why: &str, request: &KtRequest) -> Gen<()> {
    let bytes = g(request.to_bytes(), "request")?;
    if KtRequest::from_bytes(&bytes).as_ref() != Ok(request) {
        return Err(format!("{id}: the request does not read back"));
    }
    let input = obj! { "request" => h(&bytes), "greatest" => greatest_input() };
    cases.ok(id, "kt_request", why, input, request_json(request)?)
}

/// Request bytes the crate refuses with `want`.
fn request_refusal(cases: &mut Cases, id: &str, why: &str, bytes: &[u8], want: &str) -> Gen<()> {
    let result = KtRequest::from_bytes(bytes);
    let input = obj! { "request" => h(bytes), "greatest" => greatest_input() };
    cases.decided(
        id,
        "kt_request",
        why,
        input,
        &result,
        Some(want),
        rpc_refusal,
        |_| Ok(J::Null),
    )
}

/// Response bytes read as the answer to `request`.
fn response_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    request: &KtRequest,
    bytes: &[u8],
    want: Option<&str>,
) -> Gen<()> {
    let result = KtResponse::from_bytes(bytes, request);
    if let Ok(read) = &result {
        if g(read.to_bytes(), "response")? != bytes {
            return Err(format!("{id}: the response does not write back"));
        }
    }
    let input = obj! {
        "request" => h(&g(request.to_bytes(), "request")?),
        "response" => h(bytes),
    };
    cases.decided(
        id,
        "kt_response",
        why,
        input,
        &result,
        want,
        rpc_refusal,
        response_json,
    )
}

/// The log's `ok` answer to `request`, read back by the requester.
fn answer_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    request: &KtRequest,
    answer: KtAnswer,
) -> Gen<Vec<u8>> {
    let bytes = g(KtResponse::ok(answer).to_bytes(), "response")?;
    response_case(cases, id, why, request, &bytes, None)?;
    Ok(bytes)
}

fn gate_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    request: &KtRequest,
    facts: &Facts,
    want: Option<&str>,
) -> Gen<()> {
    let result = check_gate(request, &facts.gate());
    let input = obj! {
        "request" => h(&g(request.to_bytes(), "request")?),
        "facts" => facts.json(),
    };
    cases.decided(
        id,
        "check_gate",
        why,
        input,
        &result,
        want,
        gate_refusal,
        |grant| Ok(obj! { "deviceList" => J::Bool(grant.device_list) }),
    )
}

/// `request` with a device's signature as its gate.
fn signed(query: KtQuery, seed: &[u8; 32], signed_at: u64) -> Gen<KtRequest> {
    let mut request = KtRequest::new(query, KtGate::None);
    let key = SecretKey::from_seed(seed);
    let device_key = key.public_key().to_bytes();
    let message = g(
        request.device_signature_message(&device_key, signed_at),
        "signature message",
    )?;
    request.gate = KtGate::DeviceSignature {
        device_key,
        signed_at,
        signature: key.sign(&message),
    };
    Ok(request)
}

/// The account certificate check the bundle cases use: Ed25519 under the
/// account key over `"peachy-account-device-v1" || 0x00 || device_key`, the
/// MLS core's account identity format.
fn account_certified(account: &[u8; 32], device_key: &[u8; 32], sig: &[u8; 64]) -> bool {
    let mut message = ACCOUNT_DEVICE_DOMAIN.to_vec();
    message.push(0x00);
    message.extend_from_slice(device_key);
    PublicKey::from_bytes(account)
        .and_then(|k| k.verify(&message, sig))
        .is_ok()
}

fn claim_json(claim: &DeviceClaim<'_>) -> J {
    obj! {
        "actorId" => h(&claim.actor_id),
        "accountIdentityKey" => h(&claim.account_identity_key),
        "deviceId" => J::Str(String::from_utf8_lossy(claim.device_id).into_owned()),
        "deviceKey" => h(&claim.device_key),
    }
}

/// The claim of `entry`'s device of the account `actor` with `key`.
fn claim(actor: [u8; 16], key: [u8; 32], entry: &DeviceEntry) -> DeviceClaim<'_> {
    DeviceClaim {
        actor_id: actor,
        account_identity_key: key,
        device_id: &entry.device_id,
        device_key: entry.device_key,
    }
}

/// One receiver check: id, why, the receiver's state, the bundle, the
/// device's claim, and the refusal expected.
type BundleCase<'a> = (
    &'a str,
    &'a str,
    &'a ClientState,
    &'a ProofBundle,
    DeviceClaim<'a>,
    Option<&'a str>,
);

#[allow(clippy::too_many_arguments)]
fn bundle_case(
    cases: &mut Cases,
    v: &Verifier,
    id: &str,
    why: &str,
    state: &ClientState,
    bundle: &ProofBundle,
    claim: &DeviceClaim<'_>,
    want: Option<&str>,
) -> Gen<()> {
    let bytes = g(bundle.to_bytes(), "bundle")?;
    if ProofBundle::from_bytes(&bytes).as_ref() != Ok(bundle) {
        return Err(format!("{id}: the bundle does not read back"));
    }
    let result = verify_bundle(v, state, bundle, claim, account_certified);
    let input = obj! {
        "state" => state_hex(state)?,
        "bundle" => h(&bytes),
        "claim" => claim_json(claim),
    };
    cases.decided(
        id,
        "verify_bundle",
        why,
        input,
        &result,
        want,
        bundle_refusal,
        |r| {
            Ok(obj! {
                "version" => n(u64::from(r.version)),
                "accountIdentityKey" => h(&r.account_identity_key),
                "deviceSetRoot" => h(&r.device_set_root),
                "pending" => match &r.pending {
                    Some(p) => h(&vg(p.to_bytes(), "pending credential")?),
                    None => J::Null,
                },
                "asOfMs" => n(r.as_of_ms),
            })
        },
    )
}

fn bundle_bytes_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    bytes: &[u8],
    want: Option<&str>,
) -> Gen<()> {
    let result = ProofBundle::from_bytes(bytes);
    if let Ok(read) = &result {
        if g(read.to_bytes(), "bundle")? != bytes {
            return Err(format!("{id}: the bundle does not write back"));
        }
    }
    cases.decided(
        id,
        "proof_bundle",
        why,
        obj! { "bundle" => h(bytes) },
        &result,
        want,
        bundle_refusal,
        |b| {
            Ok(obj! {
                "configVersion" => n(u64::from(b.config_version)),
                "format" => n(u64::from(b.format)),
                "standard" => J::Bool(b.is_standard()),
                "credential" => h(&g(encode(&b.credential), "credential")?),
                "device" => h(&g(encode(&b.device), "device proof")?),
            })
        },
    )
}

fn set_bytes_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    bytes: &[u8],
    want: Option<&str>,
) -> Gen<()> {
    let result = ProofSet::from_bytes(bytes);
    if let Ok(read) = &result {
        if g(read.to_bytes(), "proof set")? != bytes {
            return Err(format!("{id}: the set does not write back"));
        }
    }
    cases.decided(
        id,
        "proof_set",
        why,
        obj! { "set" => h(bytes) },
        &result,
        want,
        bundle_refusal,
        |set| Ok(obj! { "bundles" => hex_list(&set.bundles(), ProofBundle::to_bytes)? }),
    )
}

fn set_from_bundles_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    bundles: &[ProofBundle],
) -> Gen<ProofSet> {
    let set = g(ProofSet::from_bundles(bundles), "proof set")?;
    let input = obj! { "bundles" => hex_list(bundles, ProofBundle::to_bytes)? };
    let expect = obj! {
        "set" => h(&g(set.to_bytes(), "proof set")?),
        "devices" => J::Arr(set.accounts.iter().map(|a| count(a.devices.len())).collect()),
    };
    cases.ok(id, "proof_set_from_bundles", why, input, expect)?;
    Ok(set)
}

fn set_fitting_case(
    cases: &mut Cases,
    id: &str,
    why: &str,
    set: &ProofSet,
    max_bytes: usize,
) -> Gen<()> {
    let cut = g(set.fitting(max_bytes), "fitting")?;
    let input = obj! {
        "set" => h(&g(set.to_bytes(), "proof set")?),
        "maxBytes" => count(max_bytes),
    };
    let expect = obj! {
        "set" => h(&g(cut.to_bytes(), "proof set")?),
        "accounts" => count(cut.accounts.len()),
    };
    cases.ok(id, "proof_set_fitting", why, input, expect)
}

/// One more phase of the log, then the wire cases: requests per operation
/// and gate, the log's answers, the gates the log judges, and the bundles
/// and sets devices hand each other.
fn wire_cases(cases: &mut Cases, d: &Deployment, history: &mut History, later: Later) -> Gen<()> {
    let verifier = vg(Verifier::new(verifier_deployment(d)), "verifier")?;
    let recent = Recent::Within(RECENT_MS);
    let m = &mut history.prover;
    let mut entries = later.entries;

    let ada = SecretKey::from_seed(&ADA_ACCOUNT_SEED);
    let ada_key = ada.public_key().to_bytes();
    let grace = SecretKey::from_seed(&GRACE_ACCOUNT_SEED);
    let grace_key = grace.public_key().to_bytes();
    let eve = SecretKey::from_seed(&EVE_ACCOUNT_SEED);
    let eve_key = eve.public_key().to_bytes();
    let intruder = SecretKey::from_seed(&INTRUDER_SEED);
    let phone_seed = [0xa1; 32];
    let laptop_seed = [0xa2; 32];
    let phone = device("ada-phone", &phone_seed, &ada)?;
    let laptop = device("ada-laptop", &laptop_seed, &ada)?;
    let tablet = device("ada-tablet", &[0xa3; 32], &ada)?;
    let planted = device("ada-phone", &[0xe1; 32], &intruder)?;
    let grace_phone = device("grace-phone", &[0xb1; 32], &grace)?;
    let eve_phone = device("eve-phone", &[0xc1; 32], &eve)?;
    let eve_laptop = device("eve-laptop", &[0xc2; 32], &intruder)?;
    let ada_set = g(
        DeviceSet::new(vec![laptop.clone(), tablet.clone()]),
        "device set",
    )?;
    let grace_set = g(DeviceSet::new(vec![grace_phone.clone()]), "device set")?;
    let eve_set = g(
        DeviceSet::new(vec![eve_phone.clone(), eve_laptop.clone()]),
        "device set",
    )?;
    let label = |l: Label| g(l.to_bytes(), "label");
    let ada_account = label(Label::account(ADA_ACTOR))?;
    let grace_account = label(Label::account(GRACE_ACTOR))?;
    let eve_account = label(Label::account(EVE_ACTOR))?;
    let odd_account = label(Label::account(ODD_ACTOR))?;
    let lovelace = label(g(Label::handle("lovelace"), "label")?)?;
    let ada_handle = label(g(Label::handle("ada"), "label")?)?;
    let phone_label = label(Label::phone(phone_lookup()))?;
    let auditor_label = label(Label::auditor_instance(public(&AUDITOR_SEEDS[0].0)))?;
    let index_of = |l: &[u8], version: u32| -> Gen<VrfOutput> {
        Ok(g(d.vrf.prove_label(l, version), "VRF")?.1)
    };

    // ---- Phase D: Eve's account, whose set holds a device her account key
    // never certified, and an account label holding bytes that are no
    // account value; then heartbeats until a distinguished entry covers
    // them, and the client walks to it.
    let t = entries.last().ok_or("no entries")?.0 + 2 * HOUR_MS;
    let added = (
        t,
        vec![
            Update {
                label: Label::account(EVE_ACTOR),
                value: account(&eve_key, vec![eve_phone.clone(), eve_laptop.clone()])?,
            },
            Update {
                label: Label::account(ODD_ACTOR),
                value: vec![0x09, 0x09],
            },
        ],
    );
    append(m, added.0, &added.1)?;
    entries.push(added);
    let covered = g(m.tree_size(), "tree size")? - 1;
    for _ in 0..5 {
        let size = g(m.tree_size(), "tree size")?;
        audit(d, m, 0, size)?;
        audit(d, m, 1, size)?;
        if g(m.rightmost_distinguished(), "distinguished")?.is_some_and(|r| r >= covered) {
            break;
        }
        let t = entries.last().ok_or("no entries")?.0 + DAY_MS + 2 * HOUR_MS;
        append(m, t, &[])?;
        entries.push((t, Vec::new()));
    }
    let anchor =
        g(m.rightmost_distinguished(), "distinguished")?.ok_or("no distinguished entry")?;
    if anchor < covered {
        return Err("no distinguished entry came after Eve's".into());
    }
    let now = entries.last().ok_or("no entries")?.0 + HOUR_MS;
    let mut state = later.state.clone();
    let req = state.distinguished_request();
    let resp = g(m.distinguished(&req, recent), "distinguished")?;
    vg(
        verifier.verify_distinguished(&mut state, &req, &resp, now),
        "distinguished",
    )?;
    if state.distinguished_at(anchor).is_none() {
        return Err("the client did not walk to the newest distinguished entry".into());
    }
    let last = state.last();

    // ---- Requests, and the log's `ok` answer to each operation.
    let dist_request = state.distinguished_request();
    let distinguished = KtRequest::new(
        KtQuery::Distinguished {
            request: dist_request.clone(),
        },
        KtGate::None,
    );
    request_case(
        cases,
        "kt-request/distinguished",
        "The distinguished rpc (§6.6): the draft's request, no gate (it names no label)",
        &distinguished,
    )?;
    let dist_ok = answer_case(
        cases,
        "kt-response/distinguished",
        "The log's answer to the distinguished request: its op, then the draft's DistinguishedResponse",
        &distinguished,
        KtAnswer::Distinguished(g(m.distinguished(&dist_request, recent), "distinguished")?),
    )?;

    let ada_search = SearchRequest {
        last,
        label: ada_account.clone(),
        version: None,
    };
    let found = answered(m.search(&ada_search))?;
    let laptop_proof = DeviceProof::for_device(&ada_set, &laptop.device_key)
        .map_err(|e| format!("device proof: {e}"))?
        .ok_or("the laptop is not in Ada's set")?;
    let tablet_proof = DeviceProof::for_device(&ada_set, &tablet.device_key)
        .map_err(|e| format!("device proof: {e}"))?
        .ok_or("the tablet is not in Ada's set")?;
    let search_one = KtRequest::new(
        KtQuery::Search {
            request: ada_search.clone(),
            devices: KtDeviceAsk::One {
                device_key: laptop.device_key,
            },
        },
        KtGate::AccountKey {
            account_identity_key: ada_key,
        },
    );
    request_case(
        cases,
        "kt-request/search-one-account-key",
        "A search of Ada's account asking for one device's proof, gated by the account key the requester holds",
        &search_one,
    )?;
    let search_one_ok = answer_case(
        cases,
        "kt-response/search-one",
        "The answer: the laptop's entry and inclusion path in Ada's device set, then the search response",
        &search_one,
        KtAnswer::Search {
            devices: KtDevices::One {
                proof: laptop_proof.clone(),
            },
            response: found.clone(),
        },
    )?;
    let search_all = signed(
        KtQuery::Search {
            request: ada_search.clone(),
            devices: KtDeviceAsk::All,
        },
        &laptop_seed,
        now,
    )?;
    request_case(
        cases,
        "kt-request/search-all-device-signature",
        "Ada's laptop asks for her full device list: only a device of the account may, so it signs the request (the message is the request up to its gate, then the key and the time)",
        &search_all,
    )?;
    answer_case(
        cases,
        "kt-response/search-all",
        "The answer: every entry of the set, in the set's order",
        &search_all,
        KtAnswer::Search {
            devices: KtDevices::All {
                entries: ada_set.entries().to_vec(),
            },
            response: found.clone(),
        },
    )?;
    let auditor_search = SearchRequest {
        last,
        label: auditor_label.clone(),
        version: None,
    };
    let search_auditor = KtRequest::new(
        KtQuery::Search {
            request: auditor_search.clone(),
            devices: KtDeviceAsk::None,
        },
        KtGate::None,
    );
    request_case(
        cases,
        "kt-request/search-auditor-instance",
        "A search of the attested auditor's instance label: public, so no gate",
        &search_auditor,
    )?;
    let auditor_found = answered(m.search(&auditor_search))?;
    answer_case(
        cases,
        "kt-response/search-none",
        "The answer to a search that asked for no device",
        &search_auditor,
        KtAnswer::Search {
            devices: KtDevices::None,
            response: auditor_found.clone(),
        },
    )?;

    let mut looked = state.clone();
    let result = vg(
        verifier.verify_search(&mut looked, &ada_search, &found, now),
        "search",
    )?;
    let monitor_request = result.monitor.request(&looked);
    let monitored = monitor_request
        .entries
        .first()
        .ok_or("the search left nothing to monitor")?
        .version;
    let contact = KtRequest::new(
        KtQuery::ContactMonitor {
            request: monitor_request.clone(),
        },
        KtGate::CommitmentIndex {
            version: monitored,
            index: index_of(&ada_account, monitored)?,
        },
    );
    request_case(
        cases,
        "kt-request/contact-monitor-commitment-index",
        "Contact monitoring of the version a search found, gated by that version's VRF output, which only the search gave",
        &contact,
    )?;
    answer_case(
        cases,
        "kt-response/contact-monitor",
        "The log's contact monitoring answer",
        &contact,
        KtAnswer::ContactMonitor(g(m.contact_monitor(&monitor_request), "contact monitor")?),
    )?;

    let start = *g(m.distinguished_entries(), "distinguished")?
        .first()
        .ok_or("no distinguished entry")?;
    let init_request = OwnerInitRequest {
        last,
        label: ada_account.clone(),
        start,
    };
    let owner_init = KtRequest::new(
        KtQuery::OwnerInit {
            request: init_request.clone(),
        },
        KtGate::AccountKey {
            account_identity_key: ada_key,
        },
    );
    request_case(
        cases,
        "kt-request/owner-init-account-key",
        "Ada's device starts monitoring her account, gated by her account key",
        &owner_init,
    )?;
    answer_case(
        cases,
        "kt-response/owner-init",
        "The log's owner initialization answer",
        &owner_init,
        KtAnswer::OwnerInit(g(m.owner_init(&init_request), "owner init")?),
    )?;

    let owner_request = later.owner.monitor_request(&state);
    let greatest = owner_request
        .greatest_version
        .ok_or("the owner knows no version")?;
    let owner_monitor = KtRequest::new(
        KtQuery::OwnerMonitor {
            request: owner_request.clone(),
        },
        KtGate::CommitmentIndex {
            version: greatest,
            index: index_of(&ada_account, greatest)?,
        },
    );
    request_case(
        cases,
        "kt-request/owner-monitor-commitment-index",
        "Owner monitoring, gated by the VRF output of the greatest version the owner advertises",
        &owner_monitor,
    )?;
    answer_case(
        cases,
        "kt-response/owner-monitor",
        "The log's owner monitoring answer",
        &owner_monitor,
        KtAnswer::OwnerMonitor(g(
            m.owner_monitor(&owner_request, usize::MAX),
            "owner monitor",
        )?),
    )?;

    let (tablet_request, tablet_responses) = later.tablet_update;
    let update = KtRequest::new(
        KtQuery::Update {
            request: tablet_request,
        },
        KtGate::AccountKey {
            account_identity_key: ada_key,
        },
    );
    request_case(
        cases,
        "kt-request/update-account-key",
        "Ada's device asks what changed after the version it knows, gated by her account key",
        &update,
    )?;
    answer_case(
        cases,
        "kt-response/update",
        "The answer that told Ada's device of her tablet: one UpdateResponse per entry that created a version",
        &update,
        KtAnswer::Update(tablet_responses),
    )?;
    let current = KtRequest::new(
        KtQuery::Update {
            request: later.owner.update_request(&state, Vec::new()),
        },
        KtGate::AccountKey {
            account_identity_key: ada_key,
        },
    );
    let none_new = match &current.query {
        KtQuery::Update { request } => g(m.update(request, 255), "update")?,
        _ => return Err("not an update".into()),
    };
    if !none_new.is_empty() {
        return Err("Ada's device is not up to date".into());
    }
    answer_case(
        cases,
        "kt-response/update-up-to-date",
        "An owner already up to date: no responses",
        &current,
        KtAnswer::Update(none_new),
    )?;

    let ada_credential =
        g(m.credential(&ada_account, anchor), "credential")?.ok_or("no credential")?;
    if !matches!(ada_credential.body, CredentialBody::Standard { .. }) {
        return Err("Ada's proof is not standard".into());
    }
    let proof_request = |device_key: [u8; 32]| KtQuery::Proof {
        request: ProofRequest {
            label: ada_account.clone(),
            position: anchor,
            device_key,
        },
    };
    let proof = KtRequest::new(
        proof_request(laptop.device_key),
        KtGate::AccountKey {
            account_identity_key: ada_key,
        },
    );
    request_case(
        cases,
        "kt-request/proof-account-key",
        "Ada's laptop asks for its transparency proof bundle anchored at the newest distinguished entry",
        &proof,
    )?;
    let proof_ok = answer_case(
        cases,
        "kt-response/proof-with-device",
        "The answer: the standard credential and the laptop's device proof, which together are its bundle",
        &proof,
        KtAnswer::Proof {
            credential: ada_credential.clone(),
            device: Some(laptop_proof.clone()),
        },
    )?;
    let proof_absent = signed(proof_request(planted.device_key), &laptop_seed, now)?;
    request_case(
        cases,
        "kt-request/proof-device-signature",
        "A proof request signed by Ada's laptop, for a device key not in her set",
        &proof_absent,
    )?;
    answer_case(
        cases,
        "kt-response/proof-without-device",
        "The device is not in the set: the credential alone, and no bundle",
        &proof_absent,
        KtAnswer::Proof {
            credential: ada_credential.clone(),
            device: None,
        },
    )?;
    let proof_update = KtRequest::new(
        KtQuery::ProofUpdate {
            request: ProofUpdateRequest::for_pending(&later.pending),
        },
        KtGate::AccountKey {
            account_identity_key: ada_key,
        },
    );
    request_case(
        cases,
        "kt-request/proof-update-account-key",
        "The update for Ada's provisional proof, named by its label, version and tree size",
        &proof_update,
    )?;
    answer_case(
        cases,
        "kt-response/proof-update-absent",
        "Asked before any distinguished entry covered the version: absent",
        &proof_update,
        KtAnswer::ProofUpdate(None),
    )?;
    answer_case(
        cases,
        "kt-response/proof-update-present",
        "Asked after one did: the CredentialUpdate",
        &proof_update,
        KtAnswer::ProofUpdate(Some(later.credential_update.clone())),
    )?;

    // ---- The constant responses, and responses that are not read.
    let not_found = g(KtResponse::not_found().to_bytes(), "response")?;
    let unsupported = g(KtResponse::unsupported_config().to_bytes(), "response")?;
    let no_log = g(KtResponse::no_log().to_bytes(), "response")?;
    if (
        not_found.as_slice(),
        unsupported.as_slice(),
        no_log.as_slice(),
    ) != (
        &[0, 0, 0, 1, 2][..],
        &[0, 0, 0, 1, 3][..],
        &[0, 0, 0, 1, 4][..],
    ) {
        return Err("the constant responses moved".into());
    }
    cases.ok(
        "kt-response/constants",
        "kt_response_constants",
        "The three responses that carry nothing: not_found (an absent label or version, a shut gate, a request the log cannot answer, all alike), unsupported_config, and no_log (no entry yet)",
        obj! {},
        obj! {
            "notFound" => h(&not_found),
            "unsupportedConfig" => h(&unsupported),
            "noLog" => h(&no_log),
        },
    )?;
    response_case(
        cases,
        "kt-response/not-found",
        "not_found read as the answer to a search",
        &search_one,
        &not_found,
        None,
    )?;
    response_case(
        cases,
        "kt-response/unsupported-config",
        "unsupported_config, under the version the log serves",
        &search_one,
        &unsupported,
        None,
    )?;
    response_case(
        cases,
        "kt-response/unsupported-config-any-version",
        "unsupported_config is read whatever version it names: it says which one the log serves",
        &search_one,
        &[0, 0, 0, 2, 3],
        None,
    )?;
    response_case(
        cases,
        "kt-response/no-log",
        "no_log, for any request",
        &distinguished,
        &no_log,
        None,
    )?;
    let with = |bytes: &[u8], extra: &[u8]| [bytes, extra].concat();
    let rejections: [(&str, &str, &KtRequest, Vec<u8>, &str); 11] = [
        (
            "kt-response/shorter-than-a-version",
            "Three bytes",
            &search_one,
            vec![0, 0, 1],
            "malformed",
        ),
        (
            "kt-response/no-status",
            "A version and nothing after it",
            &search_one,
            vec![0, 0, 0, 1],
            "malformed",
        ),
        (
            "kt-response/unknown-status",
            "Status 5",
            &search_one,
            vec![0, 0, 0, 1, 5],
            "malformed",
        ),
        (
            "kt-response/not-found-trailing-byte",
            "not_found and one byte more",
            &search_one,
            with(&not_found, &[0]),
            "malformed",
        ),
        (
            "kt-response/another-version",
            "not_found under a version the request was not made in",
            &search_one,
            vec![0, 0, 0, 2, 2],
            "unsupported_config",
        ),
        (
            "kt-response/unknown-op",
            "ok, then op 9",
            &search_one,
            vec![0, 0, 0, 1, 1, 9],
            "malformed",
        ),
        (
            "kt-response/ok-truncated",
            "The search answer one byte short",
            &search_one,
            search_one_ok[..search_one_ok.len() - 1].to_vec(),
            "malformed",
        ),
        (
            "kt-response/ok-trailing-byte",
            "The search answer and one byte more",
            &search_one,
            with(&search_one_ok, &[0]),
            "malformed",
        ),
        (
            "kt-response/another-operation",
            "The distinguished answer to a search request",
            &search_one,
            dist_ok.clone(),
            "mismatch",
        ),
        (
            "kt-response/devices-not-asked",
            "A device proof the search did not ask for",
            &search_auditor,
            g(
                KtResponse::ok(KtAnswer::Search {
                    devices: KtDevices::One {
                        proof: laptop_proof.clone(),
                    },
                    response: auditor_found,
                })
                .to_bytes(),
                "response",
            )?,
            "mismatch",
        ),
        (
            "kt-response/another-device",
            "The laptop's proof to a request for the tablet's",
            &KtRequest::new(
                proof_request(tablet.device_key),
                KtGate::AccountKey {
                    account_identity_key: ada_key,
                },
            ),
            proof_ok.clone(),
            "mismatch",
        ),
    ];
    for (id, why, request, bytes, want) in &rejections {
        response_case(cases, id, why, request, bytes, Some(want))?;
    }

    // ---- Requests that are not read.
    let dist_bytes = g(distinguished.to_bytes(), "request")?;
    let mut other_version = dist_bytes.clone();
    other_version[3] = 2;
    let mut unknown_op = dist_bytes.clone();
    unknown_op[4] = 9;
    let mut unknown_gate = dist_bytes.clone();
    *unknown_gate.last_mut().ok_or("an empty request")? = 5;
    let odd_label = g(
        KtRequest::new(
            KtQuery::Search {
                request: SearchRequest {
                    last,
                    label: vec![b'?', 1, 2, 3],
                    version: None,
                },
                devices: KtDeviceAsk::None,
            },
            KtGate::None,
        )
        .to_bytes(),
        "request",
    )?;
    let refused: [(&str, &str, Vec<u8>, &str); 7] = [
        (
            "kt-request/shorter-than-a-version",
            "Three bytes",
            vec![0, 0, 1],
            "malformed",
        ),
        (
            "kt-request/truncated",
            "The distinguished request one byte short",
            dist_bytes[..dist_bytes.len() - 1].to_vec(),
            "malformed",
        ),
        (
            "kt-request/trailing-byte",
            "The distinguished request and one byte more",
            with(&dist_bytes, &[0]),
            "malformed",
        ),
        (
            "kt-request/another-version",
            "A configuration version this build does not carry: the log answers unsupported_config",
            other_version,
            "unsupported_config",
        ),
        ("kt-request/unknown-op", "Op 9", unknown_op, "malformed"),
        (
            "kt-request/unknown-gate",
            "Gate 5",
            unknown_gate,
            "malformed",
        ),
        (
            "kt-request/unknown-label-kind",
            "A search for a label of no kind the profile has",
            odd_label,
            "malformed",
        ),
    ];
    for (id, why, bytes, want) in &refused {
        request_refusal(cases, id, why, bytes, want)?;
    }

    // ---- The gates (docs/transparency.md §The rpcs), judged against facts
    // the log loaded.
    let ada_now = account(&ada_key, ada_set.entries().to_vec())?;
    let ada_before = account(&ada_key, vec![laptop.clone()])?;
    let held = |actor: [u8; 16]| {
        MappingValue {
            actor_id: Some(actor),
        }
        .to_bytes()
    };
    let released = MappingValue { actor_id: None }.to_bytes();
    let base = Facts {
        now,
        ..Facts::default()
    };
    let ada_facts = Facts {
        asked: Some(ada_now.clone()),
        before: Some(ada_before.clone()),
        devices_asked: ada_set.entries().to_vec(),
        devices_before: vec![laptop.clone()],
        ..base.clone()
    };
    let with_gate = |request: &KtRequest, gate: KtGate| KtRequest {
        gate,
        ..request.clone()
    };
    let search_for = |label: &[u8], devices: KtDeviceAsk, gate: KtGate| {
        KtRequest::new(
            KtQuery::Search {
                request: SearchRequest {
                    last,
                    label: label.to_vec(),
                    version: None,
                },
                devices,
            },
            gate,
        )
    };
    let ada_gate = KtGate::AccountKey {
        account_identity_key: ada_key,
    };
    let actor = |id: [u8; 16]| KtGate::Actor { actor_id: id };
    let laptop_one = KtDeviceAsk::One {
        device_key: laptop.device_key,
    };
    let phone_before = Facts {
        asked: Some(ada_before.clone()),
        before: Some(account(&ada_key, vec![phone.clone(), laptop.clone()])?),
        devices_asked: vec![laptop.clone()],
        devices_before: vec![phone.clone(), laptop.clone()],
        ..base.clone()
    };
    let search_all_query = search_all.query.clone();
    let mut forged = search_all.clone();
    if let KtGate::DeviceSignature { signature, .. } = &mut forged.gate {
        flip(signature)?;
    }
    let mut misused = search_all.clone();
    misused.gate = signed(search_one.query.clone(), &laptop_seed, now)?.gate;
    let handle_facts = |asked: Vec<u8>, before: Option<Vec<u8>>| Facts {
        asked: Some(asked),
        before,
        ..base.clone()
    };
    let phone_facts = |findable: bool| Facts {
        asked: Some(held(GRACE_ACTOR)),
        findable,
        ..base.clone()
    };
    // The number maps to Ada, whose account's latest set holds her laptop;
    // the account is not findable by number.
    let phone_owner_facts = Facts {
        asked: Some(held(ADA_ACTOR)),
        findable: false,
        phone_owner_devices: ada_set.entries().to_vec(),
        ..base.clone()
    };
    let phone_init = KtRequest::new(
        KtQuery::OwnerInit {
            request: OwnerInitRequest {
                last,
                label: phone_label.clone(),
                start,
            },
        },
        actor(GRACE_ACTOR),
    );
    request_case(
        cases,
        "kt-request/owner-init-actor",
        "Grace's device starts monitoring her phone number's label, gated by the actor it maps to",
        &phone_init,
    )?;
    let lovelace_actor = search_for(&lovelace, KtDeviceAsk::None, actor(ADA_ACTOR));
    request_case(
        cases,
        "kt-request/search-handle-actor",
        "A search of the handle lovelace, gated by the actor the requester believes holds it",
        &lovelace_actor,
    )?;
    let unmonitored = (0..u32::MAX)
        .find(|v| !monitor_request.entries.iter().any(|e| e.version == *v))
        .ok_or("every version monitored")?;
    let index_facts = |version: u32| -> Gen<Facts> {
        Ok(Facts {
            index: Some(index_of(&ada_account, version)?),
            ..base.clone()
        })
    };
    let gates: Vec<(&str, &str, KtRequest, Facts, Option<&str>)> = vec![
        ("check-gate/distinguished", "distinguished names no label and takes no gate", distinguished.clone(), base.clone(), None),
        ("check-gate/distinguished-with-a-gate", "A gate on a request that names no label", with_gate(&distinguished, ada_gate), base.clone(), Some("wrong_gate")),
        ("check-gate/auditor-search", "An auditor instance label is public: no gate, no devices", search_auditor.clone(), Facts { asked: Some(g(AuditorInstance { boot_time: T0 - HOUR_MS, start_position: 0, predecessor_key: None, handoff_sig: None }.to_bytes(), "auditor instance")?), ..base.clone() }, None),
        ("check-gate/auditor-search-asks-a-device", "No gate opens a device ask", search_for(&auditor_label, laptop_one, KtGate::None), base.clone(), Some("wrong_gate")),
        ("check-gate/account-search-no-gate", "An account label is never searched without a gate", search_for(&ada_account, KtDeviceAsk::None, KtGate::None), ada_facts.clone(), Some("wrong_gate")),
        ("check-gate/account-key", "The requester holds the account key at the version asked", search_one.clone(), ada_facts.clone(), None),
        ("check-gate/account-key-before", "The account closed at the version asked; the requester held its key at the version before", search_one.clone(), Facts { asked: Some(AccountValue::Closed.to_bytes()), before: Some(ada_now.clone()), ..base.clone() }, None),
        ("check-gate/account-key-not-held", "Another account's key", with_gate(&search_one, KtGate::AccountKey { account_identity_key: grace_key }), ada_facts.clone(), Some("account_key")),
        ("check-gate/account-key-asks-all", "The account key does not open the full device list", with_gate(&search_all, ada_gate), ada_facts.clone(), Some("wrong_gate")),
        ("check-gate/device-signature", "A device of the account signed the request: the full list may be returned", search_all.clone(), ada_facts.clone(), None),
        ("check-gate/device-signature-before", "Signed by Ada's phone, in her set only at the version before (the version asked removed it)", signed(search_all_query.clone(), &phone_seed, now)?, phone_before, None),
        ("check-gate/device-signature-window-edge", "Signed five minutes before the log's clock: still fresh", signed(search_all_query.clone(), &laptop_seed, now - DEVICE_SIGNATURE_WINDOW_MS)?, ada_facts.clone(), None),
        ("check-gate/device-signature-stale", "Signed five minutes and a millisecond before the log's clock", signed(search_all_query.clone(), &laptop_seed, now - DEVICE_SIGNATURE_WINDOW_MS - 1)?, ada_facts.clone(), Some("stale")),
        ("check-gate/device-signature-ahead", "Signed more than five minutes after the log's clock", signed(search_all_query.clone(), &laptop_seed, now + DEVICE_SIGNATURE_WINDOW_MS + 1)?, ada_facts.clone(), Some("stale")),
        ("check-gate/device-signature-not-a-device", "Signed by a key in neither device set", signed(search_all_query.clone(), &[0xe1; 32], now)?, ada_facts.clone(), Some("not_a_device")),
        ("check-gate/device-signature-forged", "A signature that does not verify", forged, ada_facts.clone(), Some("bad_signature")),
        ("check-gate/device-signature-another-request", "A good signature over another request (one device, not all)", misused, ada_facts.clone(), Some("bad_signature")),
        ("check-gate/device-signature-on-contact-monitor", "A device signature does not open contact monitoring", signed(contact.query.clone(), &laptop_seed, now)?, ada_facts.clone(), Some("wrong_gate")),
        ("check-gate/actor", "The handle maps to the actor named", lovelace_actor.clone(), handle_facts(held(ADA_ACTOR), None), None),
        ("check-gate/actor-before", "The handle ada was released at the version asked; it mapped to the actor at the version before", search_for(&ada_handle, KtDeviceAsk::None, actor(ADA_ACTOR)), handle_facts(released.clone(), Some(held(ADA_ACTOR))), None),
        ("check-gate/actor-other", "The handle maps to another actor", search_for(&lovelace, KtDeviceAsk::None, actor(GRACE_ACTOR)), handle_facts(held(ADA_ACTOR), None), Some("actor")),
        ("check-gate/actor-asks-a-device", "An address search returns no devices", search_for(&lovelace, laptop_one, actor(ADA_ACTOR)), handle_facts(held(ADA_ACTOR), None), Some("wrong_gate")),
        ("check-gate/actor-phone-findable", "A phone label, whose account lets itself be found by number", search_for(&phone_label, KtDeviceAsk::None, actor(GRACE_ACTOR)), phone_facts(true), None),
        ("check-gate/actor-phone-not-findable", "A phone label, whose account does not let itself be found by number: answered as not_found", search_for(&phone_label, KtDeviceAsk::None, actor(GRACE_ACTOR)), phone_facts(false), Some("not_findable")),
        ("check-gate/actor-phone-owner-init", "Findability limits searches only: the number's owner still monitors it", phone_init.clone(), phone_facts(false), None),
        ("check-gate/device-signature-phone-owner", "The number's owner searches it, signed by one of its devices: open though the account is not findable by number, with no device list", signed(search_for(&phone_label, KtDeviceAsk::None, KtGate::None).query, &laptop_seed, now)?, phone_owner_facts.clone(), None),
        ("check-gate/device-signature-phone-stranger", "A phone search signed by a device of no account the number maps to", signed(search_for(&phone_label, KtDeviceAsk::None, KtGate::None).query, &[0xe1; 32], now)?, phone_owner_facts.clone(), Some("not_a_device")),
        ("check-gate/device-signature-phone-stale", "The owner's phone search, signed more than five minutes before the log's clock", signed(search_for(&phone_label, KtDeviceAsk::None, KtGate::None).query, &laptop_seed, now - DEVICE_SIGNATURE_WINDOW_MS - 1)?, phone_owner_facts.clone(), Some("stale")),
        ("check-gate/device-signature-phone-asks-all", "A device signature opens no device list on a phone label", signed(search_for(&phone_label, KtDeviceAsk::All, KtGate::None).query, &laptop_seed, now)?, phone_owner_facts.clone(), Some("wrong_gate")),
        ("check-gate/actor-on-an-account", "The actor gate opens addresses, not accounts", search_for(&ada_account, KtDeviceAsk::None, actor(ADA_ACTOR)), ada_facts.clone(), Some("wrong_gate")),
        ("check-gate/commitment-index", "Contact monitoring with the VRF output of the version it monitors", contact.clone(), index_facts(monitored)?, None),
        ("check-gate/commitment-index-wrong", "A VRF output that is not the label's at that version", contact.clone(), index_facts(monitored + 1)?, Some("commitment_index")),
        ("check-gate/commitment-index-unmonitored", "The right VRF output, of a version the request does not monitor", with_gate(&contact, KtGate::CommitmentIndex { version: unmonitored, index: index_of(&ada_account, unmonitored)? }), index_facts(unmonitored)?, Some("commitment_index")),
        ("check-gate/commitment-index-owner", "Owner monitoring with the VRF output of the greatest version it advertises", owner_monitor.clone(), index_facts(greatest)?, None),
        ("check-gate/commitment-index-on-search", "A commitment index does not open a search", with_gate(&lovelace_actor, KtGate::CommitmentIndex { version: 0, index: index_of(&lovelace, 0)? }), base.clone(), Some("wrong_gate")),
        ("check-gate/update-account-key", "update, gated by the account key", update.clone(), ada_facts.clone(), None),
        ("check-gate/proof-device-signature", "proof, gated by a device signature", proof_absent.clone(), ada_facts.clone(), None),
        ("check-gate/proof-update-account-key", "proof_update, gated by the account key", proof_update.clone(), ada_facts.clone(), None),
        ("check-gate/proof-update-device-signature", "A device signature does not open proof_update", signed(proof_update.query.clone(), &laptop_seed, now)?, ada_facts.clone(), Some("wrong_gate")),
    ];
    for (id, why, request, facts, want) in &gates {
        gate_case(cases, id, why, request, facts, *want)?;
    }

    // ---- Proof bundles (docs/transparency.md §The proof bundle), checked by a
    // receiver.
    let standard = ProofBundle::new(ada_credential.clone(), laptop_proof.clone());
    let standard_tablet = ProofBundle::new(ada_credential.clone(), tablet_proof.clone());
    let provisional = ProofBundle::new(later.provisional.clone(), tablet_proof.clone());
    if provisional.is_standard() {
        return Err("the provisional bundle is standard".into());
    }
    let credential_of = |l: &[u8]| -> Gen<Credential> {
        g(m.credential(l, anchor), "credential")?.ok_or_else(|| "no credential".to_string())
    };
    let proof_in = |set: &DeviceSet, entry: &DeviceEntry| -> Gen<DeviceProof> {
        DeviceProof::for_device(set, &entry.device_key)
            .map_err(|e| format!("device proof: {e}"))?
            .ok_or_else(|| "not in the set".to_string())
    };
    let grace_closed = ProofBundle::new(
        credential_of(&grace_account)?,
        proof_in(&grace_set, &grace_phone)?,
    );
    let eve_credential = credential_of(&eve_account)?;
    let eve_good = ProofBundle::new(eve_credential.clone(), proof_in(&eve_set, &eve_phone)?);
    let eve_bad = ProofBundle::new(eve_credential, proof_in(&eve_set, &eve_laptop)?);
    let odd = ProofBundle::new(credential_of(&odd_account)?, laptop_proof.clone());
    let mut bent = standard.clone();
    flip(first_mut(&mut bent.device.path)?)?;
    let mut tampered = standard.clone();
    if let CredentialBody::Standard { distinguished } = &mut tampered.credential.body {
        flip(first_mut(&mut distinguished.elements)?)?;
    }
    let ada_laptop = claim(ADA_ACTOR, ada_key, &laptop);
    let ada_tablet = claim(ADA_ACTOR, ada_key, &tablet);
    let fresh = &later.fresh;
    let bundles: Vec<BundleCase<'_>> = vec![
        ("verify-bundle/standard", "Ada's laptop's bundle: a standard proof anchored at a distinguished entry the receiver holds, checked without asking the log", &state, &standard, ada_laptop, None),
        ("verify-bundle/provisional", "Ada's tablet's bundle while its version is newer than every distinguished entry: provisional, with the record to keep until its update", &later.state_b, &provisional, ada_tablet, None),
        ("verify-bundle/eve-phone", "Eve's phone, which her account key certified", &state, &eve_good, claim(EVE_ACTOR, eve_key, &eve_phone), None),
        ("verify-bundle/wrong-account", "The proof is for Ada's account; the device says it is Grace's", &state, &standard, claim(GRACE_ACTOR, ada_key, &laptop), Some("wrong_account")),
        ("verify-bundle/wrong-device", "The laptop's proof under the tablet's claim", &state, &standard, ada_tablet, Some("wrong_device")),
        ("verify-bundle/device-not-in-set", "An inclusion path that does not reach the logged set's root", &state, &bent, ada_laptop, Some("device_not_in_set")),
        ("verify-bundle/unknown-anchor", "Anchored at a distinguished entry the receiver does not hold: refresh the heads, then check again", fresh, &standard, ada_laptop, Some("verify")),
        ("verify-bundle/tampered", "A prefix proof altered: treated as missing", &state, &tampered, ada_laptop, Some("verify")),
        ("verify-bundle/not-an-account-value", "The log holds bytes under the account label that are no account value", &state, &odd, claim(ODD_ACTOR, ada_key, &laptop), Some("bad_value")),
        ("verify-bundle/closed", "Grace's account is closed in the log: her phone is not in it", &state, &grace_closed, claim(GRACE_ACTOR, grace_key, &grace_phone), Some("closed")),
        ("verify-bundle/another-account-key", "The device presents an account key the log does not hold", &state, &standard, claim(ADA_ACTOR, grace_key, &laptop), Some("account_key_mismatch")),
        ("verify-bundle/uncertified-device", "Eve's set holds a device her account key never signed", &state, &eve_bad, claim(EVE_ACTOR, eve_key, &eve_laptop), Some("bad_account_signature")),
    ];
    for (id, why, st, bundle, c, want) in &bundles {
        bundle_case(cases, &verifier, id, why, st, bundle, c, *want)?;
    }

    let standard_bytes = g(standard.to_bytes(), "bundle")?;
    let mut bundle_other_version = standard_bytes.clone();
    bundle_other_version[3] = 2;
    let mut bundle_other_format = standard_bytes.clone();
    bundle_other_format[4] = 2;
    let mut no_set = standard.clone();
    no_set.device.size = 0;
    let bundle_bytes: Vec<(&str, &str, Vec<u8>, Option<&str>)> = vec![
        (
            "proof-bundle/standard",
            "A standard bundle's bytes",
            standard_bytes.clone(),
            None,
        ),
        (
            "proof-bundle/provisional",
            "A provisional bundle's bytes",
            g(provisional.to_bytes(), "bundle")?,
            None,
        ),
        (
            "proof-bundle/another-version",
            "A configuration version this build does not carry",
            bundle_other_version,
            Some("unsupported_config"),
        ),
        (
            "proof-bundle/another-format",
            "Bundle format 2",
            bundle_other_format,
            Some("unsupported_format"),
        ),
        (
            "proof-bundle/shorter-than-a-bundle",
            "A version and nothing after it",
            vec![0, 0, 0, 1],
            Some("malformed"),
        ),
        (
            "proof-bundle/truncated",
            "One byte short",
            standard_bytes[..standard_bytes.len() - 1].to_vec(),
            Some("malformed"),
        ),
        (
            "proof-bundle/trailing-byte",
            "One byte more",
            with(&standard_bytes, &[0]),
            Some("malformed"),
        ),
        (
            "proof-bundle/empty-device-set",
            "A device proof in a set of no entries",
            g(encode(&no_set), "bundle")?,
            Some("malformed"),
        ),
    ];
    for (id, why, bytes, want) in &bundle_bytes {
        bundle_bytes_case(cases, id, why, bytes, *want)?;
    }

    // ---- Proof sets (docs/transparency.md §Proofs in frames).
    let set = set_from_bundles_case(
        cases,
        "proof-set/grouped",
        "Ada's laptop, Grace's phone and Ada's tablet: the two of Ada's share one credential, written once, in the order first seen",
        &[standard.clone(), grace_closed.clone(), standard_tablet],
    )?;
    if set
        .accounts
        .iter()
        .map(|a| a.devices.len())
        .collect::<Vec<_>>()
        != [2, 1]
    {
        return Err("the set did not group Ada's devices".into());
    }
    let empty = set_from_bundles_case(cases, "proof-set/empty", "No bundles", &[])?;
    let empty_bytes = g(empty.to_bytes(), "proof set")?;
    if empty_bytes != [0, 0, 0, 1, 1, 0, 0] {
        return Err("the empty set moved".into());
    }
    let mut foreign = standard.clone();
    foreign.config_version = 2;
    cases.refuse(
        "proof-set/from-a-foreign-bundle",
        "proof_set_from_bundles",
        "A bundle under another configuration version cannot be put in a set",
        obj! { "bundles" => hex_list(&[foreign.clone()], ProofBundle::to_bytes)? },
        ProofSet::from_bundles(&[foreign]),
    )?;
    let set_bytes = g(set.to_bytes(), "proof set")?;
    let mut set_other_version = set_bytes.clone();
    set_other_version[3] = 2;
    let mut set_other_format = set_bytes.clone();
    set_other_format[4] = 2;
    let mut hollow = set.clone();
    first_mut(&mut hollow.accounts)?.devices.clear();
    let sets: Vec<(&str, &str, Vec<u8>, Option<&str>)> = vec![
        (
            "proof-set/read",
            "The grouped set read back: every bundle, account by account",
            set_bytes.clone(),
            None,
        ),
        ("proof-set/read-empty", "The empty set", empty_bytes, None),
        (
            "proof-set/another-version",
            "A configuration version this build does not carry",
            set_other_version,
            Some("unsupported_config"),
        ),
        (
            "proof-set/another-format",
            "Proof set format 2",
            set_other_format,
            Some("unsupported_format"),
        ),
        (
            "proof-set/truncated",
            "One byte short",
            set_bytes[..set_bytes.len() - 1].to_vec(),
            Some("malformed"),
        ),
        (
            "proof-set/trailing-byte",
            "One byte more",
            with(&set_bytes, &[0]),
            Some("malformed"),
        ),
        (
            "proof-set/account-without-devices",
            "An account that lists no device",
            g(encode(&hollow), "proof set")?,
            Some("malformed"),
        ),
    ];
    for (id, why, bytes, want) in &sets {
        set_bytes_case(cases, id, why, bytes, *want)?;
    }
    let whole = set_bytes.len();
    for (id, why, max) in [
        (
            "proof-set/fitting-whole",
            "A budget the whole set fits",
            whole,
        ),
        (
            "proof-set/fitting-transcript",
            "The sealed transcript frame's budget",
            MAX_TRANSCRIPT_PROOF_SET_BYTES,
        ),
        (
            "proof-set/fitting-cut",
            "A byte short of the whole set: whole accounts only, the first kept",
            whole - 1,
        ),
        ("proof-set/fitting-nothing", "No budget: the empty set", 0),
    ] {
        set_fitting_case(cases, id, why, &set, max)?;
    }
    Ok(())
}

/// The door's verdict (docs/transparency.md §Require), one case per
/// row of its table: the MLS core's rule, written here as data so every
/// binding replays it through the core's fixture door. This crate holds no
/// door and computes none of it; its replay skips them.
fn door_cases(cases: &mut Cases) -> Gen<()> {
    const K1: [u8; 32] = [0x11; 32];
    const K2: [u8; 32] = [0x22; 32];
    const DEVICE: [u8; 32] = [0xd1; 32];
    let take = |version: u64, key: &[u8; 32]| obj! { "take" => obj! { "version" => n(version), "accountKey" => h(key) } };
    let closed = |version: u64| obj! { "take" => obj! { "version" => n(version), "closed" => J::Bool(true) } };
    let device = || obj! { "device" => obj! { "id" => s("phone"), "key" => h(&DEVICE) } };
    let claim = |key: &[u8; 32]| obj! { "accountKey" => h(key), "deviceId" => s("phone"), "deviceKey" => h(&DEVICE) };
    let input = |mode: &str, ready: bool, fault: bool, history: Vec<J>, key: &[u8; 32]| {
        obj! {
            "mode" => s(mode),
            "ready" => J::Bool(ready),
            "fault" => J::Bool(fault),
            "history" => J::Arr(history),
            "claim" => claim(key),
        }
    };
    let want = |state: &str, door: &str| obj! { "state" => s(state), "door" => s(door) };
    let rows: Vec<(&str, &str, J, J)> = vec![
        ("door_verdict/closed", "The newest verified value closes the account: the proven mismatch, refused under Require",
            input("require", true, false, vec![take(0, &K1), device(), closed(1)], &K1), want("not_in_log", "refuse")),
        ("door_verdict/replaced", "The newest verified version holds another key, and this device verified the claimed key at an earlier one: refused",
            input("require", true, false, vec![take(0, &K1), device(), take(1, &K2)], &K1), want("not_in_log", "refuse")),
        ("door_verdict/replaced-by-fixed-search", "A fixed-version search proved the claimed key at the version before: refused",
            input("require", true, false, vec![take(1, &K2), obj! { "earlier" => obj! { "version" => n(0), "accountKey" => h(&K1) } }], &K1), want("not_in_log", "refuse")),
        ("door_verdict/replaced-with-fault", "The same record while this device's view of the log is at fault: unverified, seated",
            input("require", true, true, vec![take(0, &K1), device(), take(1, &K2)], &K1), want("unverified", "seat")),
        ("door_verdict/closed-with-fault", "A closed account while the view is at fault: unverified, seated",
            input("require", true, true, vec![take(0, &K1), closed(1)], &K1), want("unverified", "seat")),
        ("door_verdict/other-key-no-earlier-proof", "Another key than the claim's, with no proof the claimed key was ever the account's: unverified, seated",
            input("require", true, false, vec![take(1, &K2)], &K1), want("unverified", "seat")),
        ("door_verdict/absent", "The log answered the device is not in the account's set: not published, never a mismatch",
            input("require", true, false, vec![take(0, &K1), obj! { "absent" => h(&DEVICE) }], &K1),
            obj! { "state" => s("unverified"), "door" => s("seat"), "unpublished" => J::Bool(true) }),
        ("door_verdict/bad-cert", "The set holds the device under a certificate that does not verify: not published, never a mismatch",
            input("require", true, false, vec![take(0, &K1), obj! { "badCert" => h(&DEVICE) }], &K1),
            obj! { "state" => s("unverified"), "door" => s("seat"), "unpublished" => J::Bool(true) }),
        ("door_verdict/no-record", "No proof of the account at all: unverified, seated",
            input("require", true, false, vec![], &K1), want("unverified", "seat")),
        ("door_verdict/not-ready", "No verified head yet: not ready, seated, whatever the record says",
            input("require", false, false, vec![take(0, &K1), device(), closed(1)], &K1), want("not_ready", "seat")),
        ("door_verdict/key-back", "A newer version holds the claimed key again: current, and verified with its device",
            input("require", true, false, vec![take(0, &K1), take(1, &K2), take(2, &K1), device()], &K1), want("verified", "seat")),
        ("door_verdict/verified", "The newest verified value holds the claimed key and device: verified",
            input("require", true, false, vec![take(0, &K1), device()], &K1), want("verified", "seat")),
        ("door_verdict/search-shows-other-key", "A search showed another key than the claim's, with no proof the claimed key was ever the account's: unverified, seated",
            input("require", true, false, vec![obj! { "take" => obj! { "version" => n(1), "accountKey" => h(&K2), "fromSearch" => J::Bool(true) } }], &K1), want("unverified", "seat")),
        ("door_verdict/lapsed", "A verified device whose proof is PROOF_MAX_AGE_MS older than this device's clock: unverified, seated",
            { let mut i = input("require", true, false, vec![obj! { "take" => obj! { "version" => n(0), "accountKey" => h(&K1), "asOfMs" => n(1) } }, device()], &K1);
              if let J::Obj(fields) = &mut i { fields.push(("now".into(), n(1 + peachy_keytrans::profile::params::PROOF_MAX_AGE_MS))); } i },
            want("unverified", "seat")),
        ("door_verdict/mismatch-does-not-lapse", "A proven mismatch stands whatever the clock says: refused",
            { let mut i = input("require", true, false, vec![obj! { "take" => obj! { "version" => n(0), "accountKey" => h(&K1), "asOfMs" => n(1) } }, device(), obj! { "take" => obj! { "version" => n(1), "accountKey" => h(&K2), "asOfMs" => n(1) } }], &K1);
              if let J::Obj(fields) = &mut i { fields.push(("now".into(), n(1 + peachy_keytrans::profile::params::PROOF_MAX_AGE_MS))); } i },
            want("not_in_log", "refuse")),
        ("door_verdict/compare-admits", "Compare refuses nothing: the proven mismatch is seated, and still reads not_in_log",
            input("compare", true, false, vec![take(0, &K1), device(), take(1, &K2)], &K1), want("not_in_log", "seat")),
        ("door_verdict/same-version-conflict", "Another value at a version the record holds changes nothing, not even the time: the proof stays as old as it was, and lapses",
            { let mut i = input("require", true, false, vec![obj! { "take" => obj! { "version" => n(0), "accountKey" => h(&K1), "asOfMs" => n(1) } }, device(), take(0, &K2)], &K1);
              if let J::Obj(fields) = &mut i { fields.push(("now".into(), n(1 + peachy_keytrans::profile::params::PROOF_MAX_AGE_MS))); } i },
            want("unverified", "seat")),
    ];
    for (id, why, input, expect) in rows {
        cases.ok(id, "door_verdict", why, input, expect)?;
    }
    Ok(())
}

fn about() -> J {
    J::Arr(
        [
            "The golden fixture for key transparency: the Peachy profile of",
            "draft-ietf-keytrans-protocol-05 in mls/keytrans (crate peachy-keytrans).",
            "GENERATED by mls/keytrans/src/bin/gen_fixture.rs; do not edit by hand.",
            "Regenerate from mls/ with",
            "  cargo run -p peachy-keytrans --features prover,auditor --bin gen_fixture",
            "and the crate's tests fail until the committed file matches.",
            "",
            "Every case is a verifier's question: it carries what a client would receive",
            "(keys, VRF proofs, signatures, Merkle proofs, the log's responses) and expects",
            "what the client must compute, or the kind of error it must refuse with",
            "(`expectError`). No case needs a private key. Seeds in `keys` are recognizable",
            "test seeds, never real keys. Byte strings are lowercase hex.",
            "",
            "Calls: configuration, configuration_check (the profile's parameters);",
            "label, label_decode, account_value(_decode), mapping_value(_decode),",
            "auditor_instance(_decode) (the profile's encodings); device_set and",
            "device_inclusion (the device-set Merkle root and paths); commitment and update",
            "(VRF output and commitment of one label version); prefix_tree and prefix_proof;",
            "log (leaf hashes, roots, distinguished entries); log_proof and",
            "inclusion_proof_decode (batch inclusion and consistency); tree_head,",
            "auditor_tree_head, full_tree_head_decode (signatures, one per auditor). For",
            "these, `expectError` names the crate's error kind.",
            "",
            "Responses: verify_distinguished (13.6), verify_search (13.1),",
            "verify_contact_monitor (13.2), verify_owner_init (13.3), verify_owner_monitor",
            "(13.4), verify_update (13.5), verify_credential (14) and",
            "verify_credential_update (14.2), each run by a client built from `verifier`.",
            "Inputs: `state` (the client's state, as its to_bytes), the owner, monitor or",
            "pending record the call takes (to_bytes), `request` and `response` (the",
            "draft's TLS encodings), `now` (the device clock, ms). `expect` holds the",
            "state and records after, and what the call returned; `expectError` names the",
            "failure kind (log_fault, bad_proof, not_found, expired, need_auditor_key,",
            "need_distinguished, usage), and a refused response changes no state.",
            "",
            "The wire (docs/transparency.md §The rpcs, §The proof bundle, §Proofs in frames): kt_request (a",
            "KtRequest's op, label, gate, gate_version per `greatest`, and a device",
            "signature's message and validity),",
            "kt_response (a KtResponse read as the answer to `request`: status, and an ok",
            "answer's parts), kt_response_constants, check_gate (a request's gate against",
            "the `facts` the log loaded: `deviceList`, or the refusal), verify_bundle (a",
            "proof bundle for a device's `claim` against `state`; the account certificate",
            "is Ed25519 under the logged account key over \"peachy-account-device-v1\" 0x00",
            "device_key), proof_bundle, proof_set, proof_set_from_bundles and",
            "proof_set_fitting. kt_* refusals name malformed, unsupported_config or",
            "mismatch; bundle and set refusals are {error, failure (for verify), action}.",
            "A verified bundle's asOfMs is the time its proof speaks for: a standard",
            "credential's anchor, a provisional one's the rightmost entry of the head it",
            "verified under.",
            "What is read must write back as the same bytes.",
            "",
            "The log is the crate's prover. Its first nine entries: two accounts, their",
            "handles, a phone label, the attested auditor's first instance, a device added",
            "and removed, a handle renamed, an account closed. The responses then follow it",
            "as Ada adds a tablet and a day passes; other logs built from the same history",
            "show a missing auditor head, a stale one, a fork and a dropped version. Then",
            "Eve's account (one device her key never certified) and an account label",
            "holding no account value are logged for the wire cases.",
            "",
            "Auditor sets (docs/transparency.md §Tree heads, §The core's doors, §Outside auditors): `verifier` is one",
            "set (slots by id: a `live` key read at run time, or `pinned` keys, at most two,",
            "the second with the first's rotation statement; `independent`; `quorum`). A",
            "case whose input holds its own `deployment` is run by a client built from it",
            "instead. deployment_validate says whether a build may carry a set",
            "({accepted: true}, or usage); client_state_open opens a kept state under the",
            "set it was written with ({state, slots: [{id, treeSize}]}), format 1 included.",
            "A head is accepted when the log signs it under a key of at least `quorum`",
            "slots and each such slot's auditor head is fresh; keys in no slot are ignored.",
            "",
            "`auditorCases` is the external auditor's API (6.7), which no client replays:",
            "audit_feed and audit_head (the bodies, read and refused), auditor_run,",
            "auditor_restore, auditor_confirm_own_head, auditor_check_peer and",
            "auditor_sign_rotation. Their refusals are {error, position}.",
            "",
            "door_verdict (docs/transparency.md §Require) is the MLS core's rule,",
            "not this crate's, so the crate's own replay skips it: a contact's record",
            "built from `history` (take: a verified value; device, absent, badCert: what",
            "a proof showed of one device; earlier: a fixed-version search's key below",
            "the record's version), then the verdict a door gives `claim` in `mode`,",
            "with or without a `fault`, `ready` or not. `expect` is {state, door: seat",
            "or refuse, unpublished?}. A Require door refuses only the proven mismatch.",
        ]
        .iter()
        .map(|line| s(line))
        .collect(),
    )
}

fn build() -> Gen<String> {
    let d = deployment()?;
    let mut cases = Cases::default();
    configuration_cases(&mut cases, &d)?;
    label_cases(&mut cases)?;
    value_cases(&mut cases)?;
    device_set_cases(&mut cases)?;
    commitment_cases(&mut cases)?;
    let mut history = log_cases(&mut cases, &d)?;
    prefix_proof_cases(&mut cases, &d, &history)?;
    log_proof_cases(&mut cases, &mut history)?;
    head_cases(&mut cases, &d, &mut history)?;
    let (verifier, later) = response_cases(&mut cases, &d, &mut history)?;
    set_cases(&mut cases, &d, &later)?;
    let auditor = auditor_cases(&d)?;
    wire_cases(&mut cases, &d, &mut history, later)?;
    door_cases(&mut cases)?;

    let fixture = obj! {
        "version" => n(1),
        "about" => about(),
        "configVersion" => n(u64::from(CONFIG_VERSION)),
        "draft" => s(DRAFT_REVISION),
        "params" => obj! {
            "cipherSuite" => n(CIPHER_SUITE as u64),
            "deploymentMode" => n(DEPLOYMENT_MODE as u64),
            "maxAuditorLagMs" => n(MAX_AUDITOR_LAG_MS),
            "maxAheadMs" => n(MAX_AHEAD_MS),
            "maxBehindMs" => n(MAX_BEHIND_MS),
            "reasonableMonitoringWindowMs" => n(REASONABLE_MONITORING_WINDOW_MS),
            "maximumLifetimeMs" => MAXIMUM_LIFETIME_MS.map_or(J::Null, n),
            "minLifetimeWindows" => n(MIN_LIFETIME_WINDOWS),
            "labelKinds" => J::Arr(LABEL_KINDS.iter().map(|&k| obj! {
                "kind" => J::Str(char::from(k).to_string()),
                "byte" => n(u64::from(k)),
            }).collect()),
        },
        "keys" => obj! {
            "logSignatureSeed" => h(&LOG_SEED),
            "logSignaturePublicKey" => h(d.profile.signature_public_key()),
            "vrfSeed" => h(&VRF_SEED),
            "vrfPublicKey" => h(d.profile.vrf_public_key()),
            "auditors" => J::Arr(AUDITOR_SEEDS.iter().zip(d.profile.auditors()).map(|((seed, _), a)| obj! {
                "seed" => h(seed),
                "publicKey" => h(&a.public_key),
                "startPos" => n(a.start_pos),
            }).collect()),
            "accounts" => J::Arr(vec![
                obj! { "name" => s("ada"), "actorId" => h(&ADA_ACTOR), "seed" => h(&ADA_ACCOUNT_SEED), "publicKey" => h(&public(&ADA_ACCOUNT_SEED)) },
                obj! { "name" => s("grace"), "actorId" => h(&GRACE_ACTOR), "seed" => h(&GRACE_ACCOUNT_SEED), "publicKey" => h(&public(&GRACE_ACCOUNT_SEED)) },
            ]),
        },
        "verifier" => verifier,
        "cases" => J::Arr(cases.list),
        "auditorCases" => J::Arr(auditor),
    };
    let mut out = String::new();
    fixture.write(&mut out, 0);
    out.push('\n');
    // Every public key the file names parses as one.
    for seed in [LOG_SEED, ADA_ACCOUNT_SEED, GRACE_ACCOUNT_SEED] {
        g(PublicKey::from_bytes(&public(&seed)), "public key")?;
    }
    g(
        VrfPublicKey::from_bytes(d.profile.vrf_public_key()),
        "VRF key",
    )?;
    Ok(out)
}

fn main() -> ExitCode {
    let check = std::env::args().any(|a| a == "--check");
    let text = match build() {
        Ok(text) => text,
        Err(err) => {
            eprintln!("gen_fixture: {err}");
            return ExitCode::FAILURE;
        }
    };
    if check {
        return match std::fs::read_to_string(FIXTURE_PATH) {
            Ok(committed) if committed == text => ExitCode::SUCCESS,
            Ok(_) => {
                eprintln!(
                    "gen_fixture: {FIXTURE_PATH} is not what the generator makes; regenerate it"
                );
                ExitCode::FAILURE
            }
            Err(err) => {
                eprintln!("gen_fixture: {FIXTURE_PATH}: {err}");
                ExitCode::FAILURE
            }
        };
    }
    match std::fs::write(FIXTURE_PATH, &text) {
        Ok(()) => {
            eprintln!("gen_fixture: wrote {FIXTURE_PATH} ({} bytes)", text.len());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("gen_fixture: {FIXTURE_PATH}: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_committed_fixture_is_what_the_generator_makes() {
        let built = build().unwrap_or_else(|err| panic!("{err}"));
        assert!(
            built == include_str!("../../../fixtures/keytrans.json"),
            "mls/fixtures/keytrans.json is stale: regenerate it with \
             `cargo run -p peachy-keytrans --features prover,auditor --bin gen_fixture` from mls/"
        );
    }

    #[test]
    fn the_generator_is_deterministic() {
        assert!(
            build().unwrap_or_else(|err| panic!("{err}"))
                == build().unwrap_or_else(|err| panic!("{err}"))
        );
    }
}

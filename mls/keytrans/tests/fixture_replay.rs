// SPDX-License-Identifier: MIT
//! Replays `mls/fixtures/keytrans.json` through the crate's client side:
//! every case, by its `call`, with no prover and no private key.
//!
//! This is the template the MLS core and the four bindings copy (plan C1,
//! C2): read the file's `verifier` deployment once, then for each case
//! decode `input` (byte strings are lowercase hex), make the one call the
//! case names, and compare what comes back with `expect`, field for field,
//! or the refusal with `expectError`.
//!
//! - Encodings and proofs (`label`, `prefix_proof`, `tree_head`, ...):
//!   `expectError` is the crate's error kind ([`error_name`]).
//! - Responses (`verify_*`): `expectError` is the verifier's
//!   [`FailureKind`] ([`failure_name`]); a refused call must leave every
//!   state it was given as it was, and an accepted one's request must be
//!   the one the client's state builds, where the state builds it.
//! - The wire (`kt_request`, `kt_response`, `check_gate`, `verify_bundle`,
//!   `proof_bundle`, `proof_set`, ...): `expectError` names the rpc error or
//!   gate refusal, or for a bundle or set is `{error, failure, action}`
//!   ([`bundle_refusal`]); whatever is read must write back as the same
//!   bytes.
//!
//! `door_verdict` is the MLS core's door rule, not this crate's: it is
//! skipped here and replayed by the core and the bindings.
//!
//! `prefix_tree` builds a log's prefix tree, the log's job, so it is
//! replayed only with the `prover` feature (as CI builds the crate);
//! a client binding skips it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{json, Value};

use peachy_keytrans::codec::{decode, encode};
use peachy_keytrans::commitment::commit;
use peachy_keytrans::head::{
    auditor_tree_head_tbs, tree_head_tbs, verify_auditor_tree_head, verify_tree_head,
};
use peachy_keytrans::implicit::{distinguished_entries, rightmost_distinguished};
use peachy_keytrans::log_tree::{leaf_hash, verify_batch, BatchSpec, MemoryLog};
use peachy_keytrans::prefix_proof::{evaluate, PrefixSearch};
use peachy_keytrans::profile::params::{check_configuration, label_kind, Auditor, Profile};
use peachy_keytrans::profile::proof_bundle::{
    verify_bundle, BundleAction, BundleError, DeviceClaim, ProofBundle, ProofSet,
};
use peachy_keytrans::profile::rpc::{
    check_gate, GateFacts, GateRefusal, KtAnswer, KtDevices, KtGate, KtOp, KtOutcome, KtRequest,
    KtResponse, RpcError,
};
use peachy_keytrans::profile::{
    AccountValue, AuditorInstance, DeviceEntry, DeviceInclusion, DeviceSet, Label, MappingValue,
};
use peachy_keytrans::suite::{Hash, PublicKey};
use peachy_keytrans::verify::{
    AuditorKey, AuditorSlot, ClientState, ContactMonitor, Deployment, FailureKind, OwnerState,
    PendingCredential, PinnedKey, Recency, Verifier, VerifyError,
};
use peachy_keytrans::vrf::{vrf_input, VrfPublicKey};
use peachy_keytrans::wire::{
    AuditorTreeHead, Configuration, ContactMonitorRequest, ContactMonitorResponse, Credential,
    CredentialUpdate, DistinguishedRequest, DistinguishedResponse, FullTreeHead, InclusionProof,
    LogEntry, OwnerInitRequest, OwnerInitResponse, OwnerMonitorRequest, OwnerMonitorResponse,
    PrefixProof, PrefixSearchOutcome, SearchRequest, SearchResponse, TreeHead, UpdateRequest,
    UpdateResponse, UpdateValue,
};
use peachy_keytrans::Error;

const FIXTURE: &str = include_str!("../../fixtures/keytrans.json");

// ---------------------------------------------------------------------------
// Reading the JSON
// ---------------------------------------------------------------------------

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("a hex string")).expect("hex")
}

fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().expect("32 bytes")
}

fn b16(v: &Value) -> [u8; 16] {
    bytes(v).try_into().expect("16 bytes")
}

fn num(v: &Value) -> u64 {
    v.as_u64().expect("a number")
}

fn opt_num(v: &Value) -> Option<u64> {
    v.as_u64()
}

fn nums(v: &Value) -> Vec<u64> {
    v.as_array().expect("an array").iter().map(num).collect()
}

fn hashes(v: &Value) -> Vec<Hash> {
    v.as_array().expect("an array").iter().map(b32).collect()
}

fn hx(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}

fn hxs(values: &[Hash]) -> Value {
    Value::Array(values.iter().map(|v| hx(v)).collect())
}

// ---------------------------------------------------------------------------
// Outcomes
// ---------------------------------------------------------------------------

/// What a case's call returned: `expect`'s value, or `expectError`'s name.
type Outcome = Result<Value, Value>;

/// The crate's error kinds, as the fixture names them.
fn error_name(err: &Error) -> Value {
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
    .into()
}

/// The verifier's failure kinds, as the fixture names them.
fn failure_name(err: &VerifyError) -> Value {
    match err.kind() {
        FailureKind::LogFault => "log_fault",
        FailureKind::BadProof => "bad_proof",
        FailureKind::NotFound => "not_found",
        FailureKind::Expired => "expired",
        FailureKind::NeedAuditorKey => "need_auditor_key",
        FailureKind::NeedDistinguished => "need_distinguished",
        FailureKind::Usage => "usage",
    }
    .into()
}

/// A crate call's result as an outcome.
fn crate_outcome<T>(result: peachy_keytrans::Result<T>, ok: impl FnOnce(T) -> Value) -> Outcome {
    result.map(ok).map_err(|e| error_name(&e))
}

// ---------------------------------------------------------------------------
// Encodings and proofs
// ---------------------------------------------------------------------------

fn label_from(input: &Value) -> peachy_keytrans::Result<Label> {
    match input["type"].as_str().expect("a label type") {
        "account" => Ok(Label::account(b16(&input["actorId"]))),
        "handle" => Label::handle(input["handle"].as_str().expect("a handle")),
        "phone" => Ok(Label::phone(b32(&input["lookup"]))),
        "auditor_instance" => Ok(Label::auditor_instance(b32(&input["instanceKey"]))),
        other => panic!("unknown label type {other}"),
    }
}

fn device_from(v: &Value) -> DeviceEntry {
    DeviceEntry {
        device_id: v["deviceId"]
            .as_str()
            .expect("a device id")
            .as_bytes()
            .to_vec(),
        device_key: b32(&v["deviceKey"]),
        account_sig: bytes(&v["accountSig"]).try_into().expect("64 bytes"),
    }
}

fn inclusion_from(v: &Value) -> DeviceInclusion {
    DeviceInclusion {
        index: num(&v["index"]),
        size: num(&v["size"]),
        path: hashes(&v["path"]),
    }
}

fn result_json(r: &peachy_keytrans::wire::PrefixSearchResult) -> Value {
    let depth = u64::from(r.depth);
    match r.outcome {
        PrefixSearchOutcome::Inclusion => json!({ "type": "inclusion", "depth": depth }),
        PrefixSearchOutcome::NonInclusionLeaf { leaf } => json!({
            "type": "nonInclusionLeaf",
            "depth": depth,
            "leaf": { "vrfOutput": hx(&leaf.vrf_output), "commitment": hx(&leaf.commitment) },
        }),
        PrefixSearchOutcome::NonInclusionParent => {
            json!({ "type": "nonInclusionParent", "depth": depth })
        }
    }
}

fn encodings(call: &str, input: &Value) -> Option<Outcome> {
    Some(match call {
        "configuration" => {
            let auditor = Auditor {
                public_key: b32(&input["auditorPublicKey"]),
                start_pos: num(&input["auditorStartPos"]),
            };
            let profile = Profile::new(
                b32(&input["signaturePublicKey"]),
                b32(&input["vrfPublicKey"]),
                vec![auditor],
            )
            .expect("profile");
            crate_outcome(
                encode(&profile.configuration(&auditor)),
                |b| json!({ "bytes": hx(&b) }),
            )
        }
        "configuration_check" => crate_outcome(
            decode::<Configuration>(&bytes(&input["bytes"])).and_then(|c| check_configuration(&c)),
            |()| json!({ "accepted": true }),
        ),
        "label" => crate_outcome(
            label_from(input).and_then(|l| {
                let b = l.to_bytes()?;
                let kind = label_kind(&b)?;
                Ok((b, kind))
            }),
            |(b, kind)| json!({ "bytes": hx(&b), "kind": char::from(kind).to_string() }),
        ),
        "label_decode" => crate_outcome(
            Label::from_bytes(&bytes(&input["bytes"])),
            |_| json!({ "accepted": true }),
        ),
        "account_value" => {
            let value = match input["type"].as_str().expect("a value type") {
                "live" => AccountValue::Live {
                    account_identity_key: b32(&input["accountIdentityKey"]),
                    device_set_root: b32(&input["deviceSetRoot"]),
                },
                "closed" => AccountValue::Closed,
                other => panic!("unknown account value {other}"),
            };
            Ok(json!({ "bytes": hx(&value.to_bytes()) }))
        }
        "account_value_decode" => crate_outcome(
            AccountValue::from_bytes(&bytes(&input["bytes"])),
            |_| json!({ "accepted": true }),
        ),
        "mapping_value" => {
            let value = MappingValue {
                actor_id: (!input["actorId"].is_null()).then(|| b16(&input["actorId"])),
            };
            Ok(json!({ "bytes": hx(&value.to_bytes()) }))
        }
        "mapping_value_decode" => crate_outcome(
            MappingValue::from_bytes(&bytes(&input["bytes"])),
            |_| json!({ "accepted": true }),
        ),
        "auditor_instance" => {
            let value = AuditorInstance {
                boot_time: num(&input["bootTime"]),
                start_position: num(&input["startPosition"]),
                predecessor_key: (!input["predecessorKey"].is_null())
                    .then(|| b32(&input["predecessorKey"])),
                handoff_sig: (!input["handoffSig"].is_null())
                    .then(|| bytes(&input["handoffSig"]).try_into().expect("64 bytes")),
            };
            crate_outcome(value.to_bytes(), |b| json!({ "bytes": hx(&b) }))
        }
        "auditor_instance_decode" => crate_outcome(
            AuditorInstance::from_bytes(&bytes(&input["bytes"])),
            |_| json!({ "accepted": true }),
        ),
        "device_set" => {
            let entries: Vec<DeviceEntry> = input["devices"]
                .as_array()
                .expect("devices")
                .iter()
                .map(device_from)
                .collect();
            crate_outcome(DeviceSet::new(entries), |set| {
                let inclusions: Vec<Value> = nums(&input["inclusionIndexes"])
                    .into_iter()
                    .map(|i| {
                        let inc = set.inclusion(i as usize).expect("inclusion");
                        json!({ "index": inc.index, "size": inc.size, "path": hxs(&inc.path) })
                    })
                    .collect();
                json!({
                    "root": hx(&set.root()),
                    "sortedDeviceKeys": set.entries().iter().map(|e| hx(&e.device_key)).collect::<Vec<_>>(),
                    "leafHashes": set.entries().iter().map(|e| hx(&e.leaf_hash().expect("leaf"))).collect::<Vec<_>>(),
                    "inclusions": inclusions,
                })
            })
        }
        "device_inclusion" => crate_outcome(
            inclusion_from(&input["inclusion"])
                .verify(&device_from(&input["entry"]), &b32(&input["root"])),
            |()| json!({ "verified": true }),
        ),
        "commitment" => crate_outcome(
            commit(
                &bytes(&input["opening"]).try_into().expect("16 bytes"),
                &bytes(&input["label"]),
                num(&input["version"]) as u32,
                &UpdateValue {
                    value: bytes(&input["value"]),
                },
            ),
            |c| json!({ "commitment": hx(&c) }),
        ),
        "update" => {
            let label = bytes(&input["label"]);
            let version = num(&input["version"]) as u32;
            crate_outcome(
                (|| {
                    let vrf = VrfPublicKey::from_bytes(&b32(&input["vrfPublicKey"]))?;
                    let output = vrf.verify_label(&label, version, &bytes(&input["vrfProof"]))?;
                    let c = commit(
                        &bytes(&input["opening"]).try_into().expect("16 bytes"),
                        &label,
                        version,
                        &UpdateValue {
                            value: bytes(&input["value"]),
                        },
                    )?;
                    Ok((vrf_input(&label, version)?, output, c))
                })(),
                |(i, o, c)| json!({ "vrfInput": hx(&i), "vrfOutput": hx(&o), "commitment": hx(&c) }),
            )
        }
        "prefix_tree" => return prefix_tree(input),
        "prefix_proof" => {
            let searches: Vec<PrefixSearch> = input["searches"]
                .as_array()
                .expect("searches")
                .iter()
                .map(|q| PrefixSearch {
                    vrf_output: b32(&q["vrfOutput"]),
                    commitment: (!q["commitment"].is_null()).then(|| b32(&q["commitment"])),
                })
                .collect();
            crate_outcome(
                decode::<PrefixProof>(&bytes(&input["proof"]))
                    .and_then(|p| evaluate(&searches, &p).map(|root| (root, p))),
                |(root, p)| {
                    json!({
                        "root": hx(&root),
                        "results": p.results.iter().map(result_json).collect::<Vec<_>>(),
                        "elementCount": p.elements.len(),
                    })
                },
            )
        }
        "log" => {
            let entries: Vec<LogEntry> = input["entries"]
                .as_array()
                .expect("entries")
                .iter()
                .map(|e| LogEntry {
                    timestamp: num(&e["timestamp"]),
                    prefix_tree: b32(&e["prefixRoot"]),
                })
                .collect();
            let window = num(&input["reasonableMonitoringWindow"]);
            let mut log = MemoryLog::new();
            let mut leaves = Vec::new();
            for e in &entries {
                let leaf = leaf_hash(e).expect("leaf");
                log.push(leaf);
                leaves.push(leaf);
            }
            let n = entries.len() as u64;
            let roots: Vec<Hash> = (1..=n).map(|m| log.root(m).expect("root")).collect();
            let ts = |i: u64| -> peachy_keytrans::Result<u64> { Ok(entries[i as usize].timestamp) };
            let distinguished = distinguished_entries(n, window, ts).expect("distinguished");
            let rightmost = rightmost_distinguished(n, window, ts).expect("rightmost");
            Ok(json!({
                "leafHashes": hxs(&leaves),
                "roots": hxs(&roots),
                "distinguished": distinguished,
                "rightmostDistinguished": rightmost,
            }))
        }
        "log_proof" => {
            let spec = BatchSpec {
                tree_size: num(&input["treeSize"]),
                leaves: nums(&input["leaves"]),
                retained_size: opt_num(&input["retainedSize"]),
                extra_sizes: nums(&input["extraSizes"]),
            };
            let leaf_values: Vec<(u64, Hash)> = input["leafValues"]
                .as_array()
                .expect("leaf values")
                .iter()
                .map(|v| (num(&v["index"]), b32(&v["value"])))
                .collect();
            let proof = InclusionProof {
                elements: hashes(&input["proof"]),
            };
            crate_outcome(
                verify_batch(&spec, &leaf_values, &hashes(&input["retained"]), &proof),
                |r| {
                    json!({
                        "root": hx(&r.root),
                        "extraRoots": hxs(&r.extra_roots),
                        "fullSubtrees": hxs(&r.full_subtrees),
                    })
                },
            )
        }
        "inclusion_proof_decode" => crate_outcome(
            decode::<InclusionProof>(&bytes(&input["bytes"])),
            |p| json!({ "elements": hxs(&p.elements) }),
        ),
        "tree_head" => {
            let config = decode::<Configuration>(&bytes(&input["configuration"])).expect("config");
            let root = b32(&input["root"]);
            crate_outcome(
                decode::<TreeHead>(&bytes(&input["head"])).and_then(|head| {
                    verify_tree_head(&head, &config, &root)?;
                    Ok((
                        tree_head_tbs(&config, head.tree_size, &root)?,
                        head.tree_size,
                    ))
                }),
                |(tbs, size)| json!({ "tbs": hx(&tbs), "treeSize": size }),
            )
        }
        "auditor_tree_head" => {
            let config = decode::<Configuration>(&bytes(&input["configuration"])).expect("config");
            let root = b32(&input["root"]);
            crate_outcome(
                decode::<AuditorTreeHead>(&bytes(&input["head"])).and_then(|head| {
                    verify_auditor_tree_head(&head, &config, &root)?;
                    let tbs =
                        auditor_tree_head_tbs(&config, head.timestamp, head.tree_size, &root)?;
                    Ok((tbs, head))
                }),
                |(tbs, head)| {
                    json!({
                        "tbs": hx(&tbs),
                        "timestamp": head.timestamp,
                        "treeSize": head.tree_size,
                    })
                },
            )
        }
        "full_tree_head_decode" => crate_outcome(
            decode::<FullTreeHead>(&bytes(&input["bytes"])),
            |head| match head {
                FullTreeHead::Same => json!({ "headType": "same" }),
                FullTreeHead::Updated {
                    tree_head,
                    auditor_tree_heads,
                } => json!({
                    "headType": "updated",
                    "treeSize": tree_head.tree_size,
                    "signatureAuditors": tree_head.signatures.iter().map(|s| hx(&s.auditor_public_key)).collect::<Vec<_>>(),
                    "auditorHeads": auditor_tree_heads.iter().map(|k| json!({
                        "auditorPublicKey": hx(&k.auditor_public_key),
                        "timestamp": k.auditor_tree_head.timestamp,
                        "treeSize": k.auditor_tree_head.tree_size,
                    })).collect::<Vec<_>>(),
                }),
            },
        ),
        _ => return None,
    })
}

#[cfg(feature = "prover")]
fn prefix_tree(input: &Value) -> Option<Outcome> {
    use peachy_keytrans::prefix_proof::EMPTY;
    use peachy_keytrans::prefix_tree::{insert, PrefixNode};
    use peachy_keytrans::wire::PrefixLeaf;
    let leaves: Vec<PrefixLeaf> = input["leaves"]
        .as_array()
        .expect("leaves")
        .iter()
        .map(|l| PrefixLeaf {
            vrf_output: b32(&l["vrfOutput"]),
            commitment: b32(&l["commitment"]),
        })
        .collect();
    let none: std::collections::BTreeMap<Hash, PrefixNode> = std::collections::BTreeMap::new();
    Some(crate_outcome(
        insert(&none, &EMPTY, &leaves),
        |i| json!({ "root": hx(&i.root) }),
    ))
}

/// A client does not build prefix trees.
#[cfg(not(feature = "prover"))]
fn prefix_tree(_input: &Value) -> Option<Outcome> {
    Some(Err("skipped".into()))
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

fn deployment(v: &Value) -> Deployment {
    let recency = match v["recency"]["type"].as_str().expect("a recency type") {
        "window" => Recency::Window(num(&v["recency"]["ms"])),
        "count" => Recency::Count(num(&v["recency"]["count"]) as u32),
        other => panic!("unknown recency {other}"),
    };
    let auditors = v["auditors"]
        .as_array()
        .expect("auditors")
        .iter()
        .map(|a| AuditorSlot {
            id: a["id"].as_str().expect("a slot id").to_string(),
            independent: a["independent"].as_bool().expect("independent"),
            max_auditor_lag: num(&a["maxAuditorLagMs"]),
            key: match a["key"]["type"].as_str().expect("a key type") {
                "live" => AuditorKey::Live,
                "pinned" => AuditorKey::Pinned {
                    keys: a["key"]["keys"]
                        .as_array()
                        .expect("keys")
                        .iter()
                        .map(|k| PinnedKey {
                            public_key: b32(&k["publicKey"]),
                            start_position: num(&k["startPosition"]),
                            rotation_sig: (!k["rotationSig"].is_null())
                                .then(|| bytes(&k["rotationSig"]).try_into().expect("64 bytes")),
                        })
                        .collect(),
                },
                other => panic!("unknown auditor key {other}"),
            },
        })
        .collect();
    Deployment {
        signature_public_key: b32(&v["signaturePublicKey"]),
        vrf_public_key: b32(&v["vrfPublicKey"]),
        max_ahead: num(&v["maxAheadMs"]),
        max_behind: num(&v["maxBehindMs"]),
        reasonable_monitoring_window: num(&v["reasonableMonitoringWindowMs"]),
        maximum_lifetime: opt_num(&v["maximumLifetimeMs"]),
        recency,
        auditors,
        quorum: u8::try_from(num(&v["quorum"])).expect("a quorum"),
    }
}

/// The auditor set's own questions: whether a deployment loads, and how a
/// kept client state opens under one. Each carries `input.deployment`.
fn set_calls(call: &str, input: &Value) -> Option<Outcome> {
    Some(match call {
        "deployment_validate" => match deployment(&input["deployment"]).validate() {
            Ok(()) => Ok(json!({ "accepted": true })),
            Err(e) => Err(failure_name(&e)),
        },
        "client_state_open" => {
            let d = deployment(&input["deployment"]);
            match ClientState::open(&bytes(&input["state"]), &d) {
                Ok(state) => {
                    let slots: Vec<Value> = state
                        .view
                        .as_ref()
                        .map(|v| {
                            v.slots
                                .iter()
                                .map(|s| {
                                    json!({
                                        "id": String::from_utf8_lossy(&s.id),
                                        "treeSize": s.head.as_ref().map(|h| h.tree_size),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    Ok(json!({
                        "state": hex_of(state.to_bytes()),
                        "slots": slots,
                    }))
                }
                Err(e) => Err(failure_name(&e)),
            }
        }
        _ => return None,
    })
}

fn wire<T: tls_like::Decode>(v: &Value) -> T {
    T::from_hex(v)
}

/// Decoding the draft's structures from a case's hex.
mod tls_like {
    use super::*;

    pub trait Decode: Sized {
        fn from_hex(v: &Value) -> Self;
    }

    macro_rules! tls {
        ($($t:ty),*) => {$(
            impl Decode for $t {
                fn from_hex(v: &Value) -> Self {
                    decode::<$t>(&bytes(v)).expect(stringify!($t))
                }
            }
        )*};
    }

    tls!(
        DistinguishedRequest,
        DistinguishedResponse,
        SearchRequest,
        ContactMonitorRequest,
        ContactMonitorResponse,
        OwnerInitRequest,
        OwnerInitResponse,
        OwnerMonitorRequest,
        OwnerMonitorResponse,
        UpdateRequest,
        UpdateResponse,
        Credential,
        CredentialUpdate
    );
}

/// A client state at either format, opened under the case's deployment.
fn client(d: &Deployment, v: &Value) -> ClientState {
    ClientState::open(&bytes(v), d).expect("client state")
}

fn hex_of(b: peachy_keytrans::verify::VerifyResult<Vec<u8>>) -> Value {
    hx(&b.expect("encodes"))
}

/// A response case's outcome; panics if a refusal changed a state, or an
/// accepted request is not the one the state builds.
fn responses(v: &Verifier, call: &str, input: &Value) -> Option<Outcome> {
    // Every response call but the transparency proofs' takes the clock.
    let now = opt_num(&input["now"])?;
    Some(match call {
        "verify_distinguished" => {
            let before = client(v.deployment(), &input["state"]);
            let request: DistinguishedRequest = wire(&input["request"]);
            let response: DistinguishedResponse = wire(&input["response"]);
            let mut state = before.clone();
            match v.verify_distinguished(&mut state, &request, &response, now) {
                Ok(found) => {
                    assert_eq!(request, before.distinguished_request());
                    Ok(json!({ "state": hex_of(state.to_bytes()), "found": found }))
                }
                Err(e) => {
                    assert_eq!(state, before);
                    Err(failure_name(&e))
                }
            }
        }
        "verify_search" => {
            let before = client(v.deployment(), &input["state"]);
            let request: SearchRequest = wire(&input["request"]);
            let response =
                SearchResponse::decode(&bytes(&input["response"]), request.version.is_some())
                    .expect("search response");
            let mut state = before.clone();
            match v.verify_search(&mut state, &request, &response, now) {
                Ok(r) => Ok(json!({
                    "state": hex_of(state.to_bytes()),
                    "version": r.version,
                    "value": hx(&r.value),
                    "terminal": r.terminal,
                    "monitor": hex_of(r.monitor.to_bytes()),
                })),
                Err(e) => {
                    assert_eq!(state, before);
                    Err(failure_name(&e))
                }
            }
        }
        "verify_contact_monitor" => {
            let before = client(v.deployment(), &input["state"]);
            let monitor_before =
                ContactMonitor::from_bytes(&bytes(&input["monitor"])).expect("monitor");
            let request: ContactMonitorRequest = wire(&input["request"]);
            let response: ContactMonitorResponse = wire(&input["response"]);
            let (mut state, mut monitor) = (before.clone(), monitor_before.clone());
            match v.verify_contact_monitor(&mut state, &mut monitor, &request, &response, now) {
                Ok(()) => {
                    assert_eq!(request, monitor_before.request(&before));
                    Ok(json!({
                        "state": hex_of(state.to_bytes()),
                        "monitor": hex_of(monitor.to_bytes()),
                    }))
                }
                Err(e) => {
                    assert_eq!((state, monitor), (before, monitor_before));
                    Err(failure_name(&e))
                }
            }
        }
        "verify_owner_init" => {
            let before = client(v.deployment(), &input["state"]);
            let request: OwnerInitRequest = wire(&input["request"]);
            let response: OwnerInitResponse = wire(&input["response"]);
            let mut state = before.clone();
            match v.verify_owner_init(&mut state, &request, &response, now) {
                Ok(owner) => Ok(json!({
                    "state": hex_of(state.to_bytes()),
                    "owner": hex_of(owner.to_bytes()),
                })),
                Err(e) => {
                    assert_eq!(state, before);
                    Err(failure_name(&e))
                }
            }
        }
        "verify_owner_monitor" => {
            let before = client(v.deployment(), &input["state"]);
            let owner_before = OwnerState::from_bytes(&bytes(&input["owner"])).expect("owner");
            let request: OwnerMonitorRequest = wire(&input["request"]);
            let response: OwnerMonitorResponse = wire(&input["response"]);
            let (mut state, mut owner) = (before.clone(), owner_before.clone());
            match v.verify_owner_monitor(&mut state, &mut owner, &request, &response, now) {
                Ok(r) => {
                    assert_eq!(request, owner_before.monitor_request(&before));
                    Ok(json!({
                        "state": hex_of(state.to_bytes()),
                        "owner": hex_of(owner.to_bytes()),
                        "verified": r.verified,
                        "caughtUp": r.caught_up,
                    }))
                }
                Err(e) => {
                    assert_eq!((state, owner), (before, owner_before));
                    Err(failure_name(&e))
                }
            }
        }
        "verify_update" => {
            let before = client(v.deployment(), &input["state"]);
            let owner_before = OwnerState::from_bytes(&bytes(&input["owner"])).expect("owner");
            let request: UpdateRequest = wire(&input["request"]);
            let response: UpdateResponse = wire(&input["response"]);
            let (mut state, mut owner) = (before.clone(), owner_before.clone());
            match v.verify_update(&mut state, &mut owner, &request, &response, now) {
                Ok(r) => {
                    assert_eq!(
                        request,
                        owner_before.update_request(&before, request.values.clone())
                    );
                    Ok(json!({
                        "state": hex_of(state.to_bytes()),
                        "owner": hex_of(owner.to_bytes()),
                        "position": r.position,
                        "created": r.created.iter().map(|(version, value)| json!({
                            "version": version,
                            "value": hx(value),
                        })).collect::<Vec<_>>(),
                        "applied": r.applied,
                    }))
                }
                Err(e) => {
                    assert_eq!((state, owner), (before, owner_before));
                    Err(failure_name(&e))
                }
            }
        }
        _ => return None,
    })
}

/// Transparency proofs: no clock, and the state is read, never changed.
fn proofs(v: &Verifier, call: &str, input: &Value) -> Option<Outcome> {
    Some(match call {
        "verify_credential" => {
            let state = client(v.deployment(), &input["state"]);
            let credential: Credential = wire(&input["credential"]);
            match v.verify_credential(&state, &credential) {
                Ok(r) => Ok(json!({
                    "label": hx(&r.label),
                    "version": r.version,
                    "value": hx(&r.value),
                    "pending": match &r.pending {
                        Some(p) => hex_of(p.to_bytes()),
                        None => Value::Null,
                    },
                })),
                Err(e) => Err(failure_name(&e)),
            }
        }
        "verify_credential_update" => {
            let state = client(v.deployment(), &input["state"]);
            let pending =
                PendingCredential::from_bytes(&bytes(&input["pending"])).expect("pending");
            let update: CredentialUpdate = wire(&input["update"]);
            match v.verify_credential_update(&state, &pending, &update) {
                Ok(()) => Ok(json!({ "verified": true })),
                Err(e) => Err(failure_name(&e)),
            }
        }
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// The wire: the rpc envelope and its gates, proof bundles and proof sets
// ---------------------------------------------------------------------------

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

fn rpc_error(err: &RpcError) -> Value {
    match err {
        RpcError::Malformed(_) => "malformed",
        RpcError::UnsupportedConfig { .. } => "unsupported_config",
        RpcError::Mismatch(_) => "mismatch",
        _ => "other",
    }
    .into()
}

fn gate_refusal(refusal: &GateRefusal) -> Value {
    match refusal {
        GateRefusal::WrongGate => "wrong_gate",
        GateRefusal::AccountKey => "account_key",
        GateRefusal::Actor => "actor",
        GateRefusal::NotFindable => "not_findable",
        GateRefusal::NotADevice => "not_a_device",
        GateRefusal::Stale => "stale",
        GateRefusal::BadSignature => "bad_signature",
        GateRefusal::CommitmentIndex => "commitment_index",
    }
    .into()
}

/// A bundle or set refusal: its name, the verifier's failure kind when the
/// credential did not verify, and what the receiver does next.
fn bundle_refusal(err: &BundleError) -> Value {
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
        _ => "other",
    };
    let action = match err.action() {
        BundleAction::Missing => "missing",
        BundleAction::NeedDistinguished => "need_distinguished",
        BundleAction::NeedAuditorKey => "need_auditor_key",
        BundleAction::NotInLog => "not_in_log",
        BundleAction::Usage => "usage",
    };
    match err {
        BundleError::Verify(v) => {
            json!({ "error": name, "failure": failure_name(v), "action": action })
        }
        _ => json!({ "error": name, "action": action }),
    }
}

fn tls_hex<T: tls_codec::Serialize>(value: &T) -> Value {
    hx(&encode(value).expect("encodes"))
}

fn request_from(v: &Value) -> KtRequest {
    KtRequest::from_bytes(&bytes(v)).expect("a request")
}

fn kt_request_json(request: &KtRequest, greatest: &Value) -> Value {
    let gate_versions: Vec<Value> = greatest
        .as_array()
        .expect("greatest versions")
        .iter()
        .map(|g| {
            let g = g.as_u64().map(|g| g as u32);
            json!({ "greatest": g, "version": request.gate_version(g) })
        })
        .collect();
    let mut out = json!({
        "configVersion": request.config_version,
        "op": op_name(request.op()),
        "label": request.query.label().map_or(Value::Null, hx),
        "gate": gate_name(&request.gate),
        "gateVersions": gate_versions,
    });
    if let KtGate::DeviceSignature {
        device_key,
        signed_at,
        signature,
    } = &request.gate
    {
        let message = request
            .device_signature_message(device_key, *signed_at)
            .expect("the message");
        let valid = PublicKey::from_bytes(device_key)
            .and_then(|k| k.verify(&message, signature))
            .is_ok();
        out["signatureMessage"] = hx(&message);
        out["signatureValid"] = Value::Bool(valid);
    }
    out
}

fn devices_json(devices: &KtDevices) -> Value {
    match devices {
        KtDevices::None => json!({ "type": "none" }),
        KtDevices::One { proof } => json!({ "type": "one", "proof": tls_hex(proof) }),
        KtDevices::All { entries } => json!({
            "type": "all",
            "entries": entries.iter().map(|e| json!({
                "deviceId": String::from_utf8_lossy(&e.device_id),
                "deviceKey": hx(&e.device_key),
                "accountSig": hx(&e.account_sig),
            })).collect::<Vec<_>>(),
        }),
    }
}

fn kt_response_json(response: &KtResponse) -> Value {
    let status = match &response.outcome {
        KtOutcome::Ok(_) => "ok",
        KtOutcome::NotFound => "not_found",
        KtOutcome::UnsupportedConfig => "unsupported_config",
        KtOutcome::NoLog => "no_log",
    };
    let mut out = json!({ "configVersion": response.config_version, "status": status });
    let KtOutcome::Ok(answer) = &response.outcome else {
        return out;
    };
    let op = op_name(answer.op());
    out["answer"] = match &**answer {
        KtAnswer::Distinguished(r) => json!({ "op": op, "response": tls_hex(r) }),
        KtAnswer::Search { devices, response } => json!({
            "op": op,
            "devices": devices_json(devices),
            "response": hx(&response.encode().expect("encodes")),
        }),
        KtAnswer::ContactMonitor(r) => json!({ "op": op, "response": tls_hex(r) }),
        KtAnswer::OwnerInit(r) => json!({ "op": op, "response": tls_hex(r) }),
        KtAnswer::OwnerMonitor(r) => json!({ "op": op, "response": tls_hex(r) }),
        KtAnswer::Update(rs) => {
            json!({ "op": op, "responses": rs.iter().map(tls_hex).collect::<Vec<_>>() })
        }
        KtAnswer::Proof { credential, device } => json!({
            "op": op,
            "credential": tls_hex(credential),
            "device": device.as_ref().map_or(Value::Null, tls_hex),
            "bundle": (**answer)
                .clone()
                .into_bundle()
                .map_or(Value::Null, |b| hx(&b.to_bytes().expect("encodes"))),
        }),
        KtAnswer::ProofUpdate(u) => {
            json!({ "op": op, "update": u.as_ref().map_or(Value::Null, tls_hex) })
        }
    };
    out
}

fn entries_from(v: &Value) -> Vec<DeviceEntry> {
    v.as_array()
        .expect("device entries")
        .iter()
        .map(device_from)
        .collect()
}

fn opt_bytes(v: &Value) -> Option<Vec<u8>> {
    (!v.is_null()).then(|| bytes(v))
}

/// The account certificate check every bundle case uses: Ed25519 under the
/// account key over `"peachy-account-device-v1" || 0x00 || device_key`.
fn account_certified(account: &[u8; 32], device_key: &[u8; 32], sig: &[u8; 64]) -> bool {
    let mut message = b"peachy-account-device-v1".to_vec();
    message.push(0x00);
    message.extend_from_slice(device_key);
    PublicKey::from_bytes(account)
        .and_then(|k| k.verify(&message, sig))
        .is_ok()
}

fn bundles_json(bundles: &[ProofBundle]) -> Value {
    Value::Array(
        bundles
            .iter()
            .map(|b| hx(&b.to_bytes().expect("encodes")))
            .collect(),
    )
}

fn set_from(v: &Value) -> ProofSet {
    ProofSet::from_bytes(&bytes(v)).expect("a proof set")
}

/// The wire calls; panics if what was read does not write back as the same
/// bytes.
fn wire_calls(v: &Verifier, call: &str, input: &Value) -> Option<Outcome> {
    Some(match call {
        "kt_request" => {
            let raw = bytes(&input["request"]);
            match KtRequest::from_bytes(&raw) {
                Ok(request) => {
                    assert_eq!(request.to_bytes().expect("encodes"), raw);
                    Ok(kt_request_json(&request, &input["greatest"]))
                }
                Err(e) => Err(rpc_error(&e)),
            }
        }
        "kt_response" => {
            let request = request_from(&input["request"]);
            let raw = bytes(&input["response"]);
            match KtResponse::from_bytes(&raw, &request) {
                Ok(response) => {
                    assert_eq!(response.to_bytes().expect("encodes"), raw);
                    Ok(kt_response_json(&response))
                }
                Err(e) => Err(rpc_error(&e)),
            }
        }
        "kt_response_constants" => Ok(json!({
            "notFound": hx(&KtResponse::not_found().to_bytes().expect("encodes")),
            "unsupportedConfig": hx(&KtResponse::unsupported_config().to_bytes().expect("encodes")),
            "noLog": hx(&KtResponse::no_log().to_bytes().expect("encodes")),
        })),
        "check_gate" => {
            let request = request_from(&input["request"]);
            let f = &input["facts"];
            let (asked, before) = (opt_bytes(&f["asked"]), opt_bytes(&f["before"]));
            let (devices_asked, devices_before) = (
                entries_from(&f["devicesAsked"]),
                entries_from(&f["devicesBefore"]),
            );
            let phone_owner_devices = if f["phoneOwnerDevices"].is_null() {
                Vec::new()
            } else {
                entries_from(&f["phoneOwnerDevices"])
            };
            let facts = GateFacts {
                now: num(&f["now"]),
                asked: asked.as_deref(),
                before: before.as_deref(),
                devices_asked: &devices_asked,
                devices_before: &devices_before,
                index: opt_bytes(&f["index"]).map(|i| i.try_into().expect("32 bytes")),
                findable_by_phone: f["findableByPhone"].as_bool().expect("a bool"),
                phone_owner_devices: &phone_owner_devices,
            };
            match check_gate(&request, &facts) {
                Ok(grant) => Ok(json!({ "deviceList": grant.device_list })),
                Err(refusal) => Err(gate_refusal(&refusal)),
            }
        }
        "verify_bundle" => {
            let state = client(v.deployment(), &input["state"]);
            let raw = bytes(&input["bundle"]);
            let bundle = ProofBundle::from_bytes(&raw).expect("a bundle");
            assert_eq!(bundle.to_bytes().expect("encodes"), raw);
            let c = &input["claim"];
            let device_id = c["deviceId"].as_str().expect("a device id").as_bytes();
            let claim = DeviceClaim {
                actor_id: b16(&c["actorId"]),
                account_identity_key: b32(&c["accountIdentityKey"]),
                device_id,
                device_key: b32(&c["deviceKey"]),
            };
            match verify_bundle(v, &state, &bundle, &claim, account_certified) {
                Ok(r) => Ok(json!({
                    "version": r.version,
                    "accountIdentityKey": hx(&r.account_identity_key),
                    "deviceSetRoot": hx(&r.device_set_root),
                    "pending": r.pending.as_ref().map_or(Value::Null, |p| hex_of(p.to_bytes())),
                    "asOfMs": r.as_of_ms,
                })),
                Err(e) => Err(bundle_refusal(&e)),
            }
        }
        "proof_bundle" => {
            let raw = bytes(&input["bundle"]);
            match ProofBundle::from_bytes(&raw) {
                Ok(b) => {
                    assert_eq!(b.to_bytes().expect("encodes"), raw);
                    Ok(json!({
                        "configVersion": b.config_version,
                        "format": b.format,
                        "standard": b.is_standard(),
                        "credential": tls_hex(&b.credential),
                        "device": tls_hex(&b.device),
                    }))
                }
                Err(e) => Err(bundle_refusal(&e)),
            }
        }
        "proof_set_from_bundles" => {
            // Each bundle's plain encoding: one case holds a bundle under a
            // version this build would not read, to show a set refuses it.
            let bundles: Vec<ProofBundle> = input["bundles"]
                .as_array()
                .expect("bundles")
                .iter()
                .map(|b| decode::<ProofBundle>(&bytes(b)).expect("a bundle"))
                .collect();
            match ProofSet::from_bundles(&bundles) {
                Ok(set) => Ok(json!({
                    "set": hx(&set.to_bytes().expect("encodes")),
                    "devices": set.accounts.iter().map(|a| a.devices.len()).collect::<Vec<_>>(),
                })),
                Err(e) => Err(error_name(&e)),
            }
        }
        "proof_set" => {
            let raw = bytes(&input["set"]);
            match ProofSet::from_bytes(&raw) {
                Ok(set) => {
                    assert_eq!(set.to_bytes().expect("encodes"), raw);
                    Ok(json!({ "bundles": bundles_json(&set.bundles()) }))
                }
                Err(e) => Err(bundle_refusal(&e)),
            }
        }
        "proof_set_fitting" => {
            let set = set_from(&input["set"]);
            let max = usize::try_from(num(&input["maxBytes"])).expect("a size");
            let cut = set.fitting(max).expect("fits");
            Ok(json!({
                "set": hx(&cut.to_bytes().expect("encodes")),
                "accounts": cut.accounts.len(),
            }))
        }
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// The replay
// ---------------------------------------------------------------------------

#[test]
fn every_case_replays() {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(fixture["version"], 1);
    let verifier = Verifier::new(deployment(&fixture["verifier"])).expect("the deployment");
    let mut sets_seen = 0;
    let cases = fixture["cases"].as_array().expect("cases");
    let mut failures = Vec::new();
    let mut skipped = 0;
    let mut responses_seen = 0;
    let mut wire_seen = 0;
    for case in cases {
        let id = case["id"].as_str().expect("an id");
        assert_eq!(case["kind"], "keytrans", "{id}");
        let call = case["call"].as_str().expect("a call");
        let input = &case["input"];
        // The MLS core's door rule (docs/transparency.md §Require),
        // which this crate does not hold: the core and the bindings replay it.
        if call == "door_verdict" {
            continue;
        }
        // A case about one auditor set carries it in `input.deployment`.
        let own;
        let v = if input["deployment"].is_object() {
            sets_seen += 1;
            own = Verifier::new(deployment(&input["deployment"]));
            match &own {
                Ok(v) => v,
                Err(_) => &verifier,
            }
        } else {
            &verifier
        };
        let outcome = encodings(call, input)
            .or_else(|| set_calls(call, input))
            .or_else(|| responses(v, call, input))
            .or_else(|| proofs(v, call, input))
            .or_else(|| wire_calls(v, call, input))
            .unwrap_or_else(|| panic!("{id}: no replay for the call {call}"));
        if call.starts_with("verify_") {
            responses_seen += 1;
        }
        if call.starts_with("kt_") || call.starts_with("proof_") || call == "check_gate" {
            wire_seen += 1;
        }
        if outcome.as_ref().err().is_some_and(|e| *e == "skipped") {
            skipped += 1;
            continue;
        }
        let ok = match (case.get("expect"), case.get("expectError"), &outcome) {
            (Some(want), None, Ok(got)) => want == got,
            (None, Some(want), Err(got)) => want == got,
            _ => false,
        };
        if !ok {
            failures.push(format!("{id} ({call}): got {outcome:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(responses_seen > 30, "the fixture lost its response cases");
    assert!(wire_seen > 80, "the fixture lost its wire cases");
    assert!(sets_seen > 20, "the fixture lost its auditor set cases");
    if cfg!(feature = "prover") {
        assert_eq!(skipped, 0);
    }
}

// ---------------------------------------------------------------------------
// The external auditor's API (`auditorCases`): no client replays these. The
// bodies are read with any features; the auditor's checks need `auditor`.
// ---------------------------------------------------------------------------

fn audit_bodies(call: &str, input: &Value) -> Option<Outcome> {
    use peachy_keytrans::profile::audit::{AuditFeed, AuditHead};
    if !call.starts_with("audit_") {
        return None;
    }
    let raw = bytes(&input["bytes"]);
    Some(match call {
        "audit_feed" => crate_outcome(AuditFeed::from_bytes(&raw), |feed| {
            assert_eq!(feed.to_bytes().expect("writes back"), raw);
            json!({
                "configVersion": feed.config_version,
                "treeSize": feed.tree_size,
                "positions": feed.entries.iter().map(|e| e.position).collect::<Vec<_>>(),
                "logSignatures": feed.entries.iter().map(|e| hx(&e.log_signature)).collect::<Vec<_>>(),
            })
        }),
        "audit_head" => crate_outcome(AuditHead::from_bytes(&raw), |head| {
            assert_eq!(head.to_bytes().expect("writes back"), raw);
            json!({
                "configVersion": head.config_version,
                "auditorPublicKey": hx(&head.head.auditor_public_key),
                "treeSize": head.head.auditor_tree_head.tree_size,
                "timestamp": head.head.auditor_tree_head.timestamp,
            })
        }),
        _ => return None,
    })
}

#[cfg(feature = "auditor")]
mod auditor_replay {
    use super::*;
    use peachy_keytrans::auditor::{sign_rotation, AuditError, Auditor, Checkpoint, RecentRoot};
    use peachy_keytrans::profile::audit::AuditFeed;
    use peachy_keytrans::wire::{AuditorTreeHead, Configuration};

    fn name(err: &AuditError) -> &'static str {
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

    fn refusal(err: &AuditError, position: Option<u64>) -> Value {
        json!({ "error": name(err), "position": position })
    }

    fn feed(a: &mut Auditor, input: &Value) -> Result<(), Value> {
        let feed = AuditFeed::from_bytes(&bytes(&input["feed"])).expect("a feed");
        for e in &feed.entries {
            a.apply_signed(e.position, &e.update, &e.entry, &e.log_signature)
                .map_err(|err| refusal(&err, Some(e.position)))?;
        }
        Ok(())
    }

    fn signed(a: &mut Auditor, input: &Value) -> Outcome {
        feed(a, input)?;
        let head = if input["sign"].as_bool().unwrap_or(false) {
            Some(
                a.sign_head_attested()
                    .map_err(|err| refusal(&err, None))?
                    .auditor_tree_head,
            )
        } else {
            None
        };
        Ok(json!({
            "treeSize": a.tree_size(),
            "root": hx(&a.root().expect("a root")),
            "head": head.map(|h| hx(&encode(&h).expect("a head"))),
        }))
    }

    pub fn calls(call: &str, input: &Value) -> Option<Outcome> {
        let seed = || b32(&input["seed"]);
        let config = || decode::<Configuration>(&bytes(&input["config"])).expect("a configuration");
        let head = |v: &Value| decode::<AuditorTreeHead>(&bytes(v)).expect("a head");
        Some(match call {
            "auditor_run" => {
                let mut a = Auditor::new(&seed(), config()).expect("an auditor");
                if let Some(first) = opt_num(&input["firstSigned"]) {
                    a = a.with_first_signed(first);
                }
                signed(&mut a, input)
            }
            "auditor_restore" => {
                let checkpoint =
                    Checkpoint::from_bytes(&bytes(&input["checkpoint"])).expect("a checkpoint");
                let recent: Vec<RecentRoot> = input["recent"]
                    .as_array()
                    .expect("recent roots")
                    .iter()
                    .map(|r| RecentRoot {
                        tree_size: num(&r["treeSize"]),
                        timestamp: num(&r["timestamp"]),
                        root: b32(&r["root"]),
                    })
                    .collect();
                match Auditor::restore(
                    &seed(),
                    config(),
                    &checkpoint,
                    &head(&input["lastSigned"]),
                    &recent,
                ) {
                    Ok(mut a) => signed(&mut a, input),
                    Err(err) => Err(refusal(&err, None)),
                }
            }
            "auditor_confirm_own_head" => {
                let mut a = Auditor::new(&seed(), config()).expect("an auditor");
                feed(&mut a, input).expect("the feed applies");
                match a.confirm_own_head(&head(&input["head"])) {
                    Ok(()) => Ok(json!({ "confirmed": true })),
                    Err(err) => Err(refusal(&err, None)),
                }
            }
            "auditor_check_peer" => {
                let mut a = Auditor::new(&seed(), config()).expect("an auditor");
                feed(&mut a, input).expect("the feed applies");
                match a.check_peer_head(
                    &b32(&input["peerKey"]),
                    num(&input["peerStart"]),
                    &head(&input["head"]),
                    &b32(&input["statedRoot"]),
                ) {
                    Ok(verdict) => Ok(json!({
                        "verdict": if verdict.is_some() { "agrees" } else { "none" }
                    })),
                    Err(err) => Err(refusal(&err, None)),
                }
            }
            "auditor_sign_rotation" => Ok(json!({
                "statement": hx(&sign_rotation(
                    &seed(),
                    input["id"].as_str().expect("an id"),
                    &b32(&input["newKey"]),
                )),
            })),
            _ => return None,
        })
    }
}

#[test]
fn every_auditor_case_replays() {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    let cases = fixture["auditorCases"].as_array().expect("auditorCases");
    let mut failures = Vec::new();
    let mut checks = 0;
    for case in cases {
        let id = case["id"].as_str().expect("an id");
        let call = case["call"].as_str().expect("a call");
        let input = &case["input"];
        let outcome = match audit_bodies(call, input) {
            Some(outcome) => outcome,
            None => {
                #[cfg(feature = "auditor")]
                {
                    checks += 1;
                    auditor_replay::calls(call, input)
                        .unwrap_or_else(|| panic!("{id}: no replay for the call {call}"))
                }
                #[cfg(not(feature = "auditor"))]
                {
                    assert!(call.starts_with("auditor_"), "{id}: no replay for {call}");
                    continue;
                }
            }
        };
        let ok = match (case.get("expect"), case.get("expectError"), &outcome) {
            (Some(want), None, Ok(got)) => want == got,
            (None, Some(want), Err(got)) => want == got,
            _ => false,
        };
        if !ok {
            failures.push(format!("{id} ({call}): got {outcome:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(cases.len() > 20, "the fixture lost its auditor cases");
    if cfg!(feature = "auditor") {
        assert!(checks > 10, "the fixture lost the auditor's checks");
    }
}

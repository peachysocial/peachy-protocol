// SPDX-License-Identifier: MIT
//! `mls/fixtures/keytrans.json`, the `"keytrans"` kind: the key transparency
//! crate's client side (`peachy-keytrans`, docs/transparency.md
//! §The log), replayed through the one fixture door so every binding checks the
//! verifier it ships. A port of `mls/keytrans/tests/fixture_replay.rs`.
//!
//! The case is passed whole, with one field added by the binding: `verifier`,
//! the file's top-level `verifier` deployment, which response cases are
//! verified under. A case about one auditor set (a quorum, a rotation, an
//! auditor the build does not carry) names its own in `input.deployment`,
//! which takes the place of `verifier`; `deployment_validate` and
//! `client_state_open` ask only about that set. A client state opens at
//! either of its formats. The door returns the case's own answer shape, for the
//! binding to compare with the case as it stands:
//!
//! - `{"expect": {...}}`: what the call returned, field for field;
//! - `{"expectError": ...}`: the refusal, named as the fixture names it
//!   (the crate's error kind for encodings and proofs, the verifier's
//!   failure kind for `verify_*`, the rpc error or gate refusal for the
//!   wire, and `{error, failure?, action}` for a bundle or set);
//! - `{"skipped": true}`: `prefix_tree`, which builds a log's tree, the
//!   log's job, and which no client replays.
//!
//! `door_verdict` is the core's own rule, not the crate's: the verdict a
//! door gives a claim from the record proofs built
//! (docs/transparency.md §Require), and whether a door in that mode
//! seats or refuses it. It needs no `verifier`.
//!
//! An `Err` is a malformed case, or a broken invariant the replay checks
//! beside the answer: a refused `verify_*` left a state changed, an
//! accepted request is not the one the state builds, or a request, response,
//! bundle or set that was read does not write back as the same bytes.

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

use super::{hex_bytes, to_hex};
use crate::error::{Error, Result};

/// The outcome of a call no client replays.
const SKIPPED: &str = "skipped";

/// What a case's call returned: `expect`'s value, or `expectError`'s.
type Outcome = std::result::Result<Value, Value>;

// ---------------------------------------------------------------------------
// Reading the JSON
// ---------------------------------------------------------------------------

fn bytes(v: &Value) -> Result<Vec<u8>> {
    let text = v
        .as_str()
        .ok_or_else(|| Error::invalid("a keytrans case field is not a hex string"))?;
    hex_bytes(text, "a keytrans case field")
}

fn fixed<const N: usize>(v: &Value) -> Result<[u8; N]> {
    bytes(v)?
        .try_into()
        .map_err(|_| Error::invalid(format!("a keytrans case field is not {N} bytes")))
}

fn b32(v: &Value) -> Result<[u8; 32]> {
    fixed::<32>(v)
}

fn opt_b32(v: &Value) -> Result<Option<[u8; 32]>> {
    if v.is_null() {
        Ok(None)
    } else {
        b32(v).map(Some)
    }
}

fn num(v: &Value) -> Result<u64> {
    v.as_u64()
        .ok_or_else(|| Error::invalid("a keytrans case field is not a number"))
}

fn num32(v: &Value) -> Result<u32> {
    u32::try_from(num(v)?).map_err(|_| Error::invalid("a keytrans case field is not a u32"))
}

fn array(v: &Value) -> Result<&Vec<Value>> {
    v.as_array()
        .ok_or_else(|| Error::invalid("a keytrans case field is not a list"))
}

fn nums(v: &Value) -> Result<Vec<u64>> {
    array(v)?.iter().map(num).collect()
}

fn hashes(v: &Value) -> Result<Vec<Hash>> {
    array(v)?.iter().map(b32).collect()
}

fn text(v: &Value) -> Result<&str> {
    v.as_str()
        .ok_or_else(|| Error::invalid("a keytrans case field is not a string"))
}

fn hx(b: &[u8]) -> Value {
    Value::String(to_hex(b))
}

fn hxs(values: &[Hash]) -> Value {
    Value::Array(values.iter().map(|v| hx(v)).collect())
}

/// One of the draft's structures, from a case's hex.
fn wire<T: tls_codec::Deserialize>(v: &Value) -> Result<T> {
    decode::<T>(&bytes(v)?)
        .map_err(|err| Error::invalid(format!("a keytrans case structure: {err}")))
}

/// A client state at either format, opened under the case's deployment.
fn client(d: &Deployment, v: &Value) -> Result<ClientState> {
    ClientState::open(&bytes(v)?, d)
        .map_err(|_| Error::invalid("a keytrans case's client state does not parse"))
}

fn encoded(b: peachy_keytrans::verify::VerifyResult<Vec<u8>>) -> Result<Value> {
    b.map(|b| hx(&b))
        .map_err(|_| Error::invalid("a verified state does not encode"))
}

/// A replay invariant, beside the answer.
fn hold(holds: bool, what: &str) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(Error::invalid(format!("keytrans replay: {what}")))
    }
}

// ---------------------------------------------------------------------------
// Outcomes
// ---------------------------------------------------------------------------

/// The crate's error kinds, as the fixture names them.
fn error_name(err: &peachy_keytrans::Error) -> Value {
    use peachy_keytrans::Error as E;
    match err {
        E::Decode(_) => "decode",
        E::Encode(_) => "encode",
        E::InvalidKey => "invalid_key",
        E::BadSignature => "bad_signature",
        E::BadVrfProof => "bad_vrf_proof",
        E::MalformedProof(_) => "malformed_proof",
        E::ProofMismatch(_) => "proof_mismatch",
        E::InvalidArgument(_) => "invalid_argument",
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

fn crate_outcome<T>(
    result: peachy_keytrans::Result<T>,
    ok: impl FnOnce(T) -> Result<Value>,
) -> Result<Outcome> {
    match result {
        Ok(value) => ok(value).map(Ok),
        Err(err) => Ok(Err(error_name(&err))),
    }
}

// ---------------------------------------------------------------------------
// Encodings and proofs
// ---------------------------------------------------------------------------

fn label_from(input: &Value) -> Result<peachy_keytrans::Result<Label>> {
    Ok(match text(&input["type"])? {
        "account" => Ok(Label::account(fixed::<16>(&input["actorId"])?)),
        "handle" => Label::handle(text(&input["handle"])?),
        "phone" => Ok(Label::phone(b32(&input["lookup"])?)),
        "auditor_instance" => Ok(Label::auditor_instance(b32(&input["instanceKey"])?)),
        other => return Err(Error::invalid(format!("unknown label type {other}"))),
    })
}

fn device_from(v: &Value) -> Result<DeviceEntry> {
    Ok(DeviceEntry {
        device_id: text(&v["deviceId"])?.as_bytes().to_vec(),
        device_key: b32(&v["deviceKey"])?,
        account_sig: fixed::<64>(&v["accountSig"])?,
    })
}

fn inclusion_from(v: &Value) -> Result<DeviceInclusion> {
    Ok(DeviceInclusion {
        index: num(&v["index"])?,
        size: num(&v["size"])?,
        path: hashes(&v["path"])?,
    })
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

fn encodings(call: &str, input: &Value) -> Result<Option<Outcome>> {
    let outcome = match call {
        "configuration" => {
            let auditor = Auditor {
                public_key: b32(&input["auditorPublicKey"])?,
                start_pos: num(&input["auditorStartPos"])?,
            };
            let profile = Profile::new(
                b32(&input["signaturePublicKey"])?,
                b32(&input["vrfPublicKey"])?,
                vec![auditor],
            )
            .map_err(|err| Error::invalid(format!("a keytrans profile: {err}")))?;
            crate_outcome(encode(&profile.configuration(&auditor)), |b| {
                Ok(json!({ "bytes": hx(&b) }))
            })?
        }
        "configuration_check" => crate_outcome(
            decode::<Configuration>(&bytes(&input["bytes"])?).and_then(|c| check_configuration(&c)),
            |()| Ok(json!({ "accepted": true })),
        )?,
        "label" => crate_outcome(
            label_from(input)?.and_then(|l| {
                let b = l.to_bytes()?;
                let kind = label_kind(&b)?;
                Ok((b, kind))
            }),
            |(b, kind)| Ok(json!({ "bytes": hx(&b), "kind": char::from(kind).to_string() })),
        )?,
        "label_decode" => crate_outcome(Label::from_bytes(&bytes(&input["bytes"])?), |_| {
            Ok(json!({ "accepted": true }))
        })?,
        "account_value" => {
            let value = match text(&input["type"])? {
                "live" => AccountValue::Live {
                    account_identity_key: b32(&input["accountIdentityKey"])?,
                    device_set_root: b32(&input["deviceSetRoot"])?,
                },
                "closed" => AccountValue::Closed,
                other => return Err(Error::invalid(format!("unknown account value {other}"))),
            };
            Ok(json!({ "bytes": hx(&value.to_bytes()) }))
        }
        "account_value_decode" => {
            crate_outcome(AccountValue::from_bytes(&bytes(&input["bytes"])?), |_| {
                Ok(json!({ "accepted": true }))
            })?
        }
        "mapping_value" => {
            let actor_id = if input["actorId"].is_null() {
                None
            } else {
                Some(fixed::<16>(&input["actorId"])?)
            };
            Ok(json!({ "bytes": hx(&MappingValue { actor_id }.to_bytes()) }))
        }
        "mapping_value_decode" => {
            crate_outcome(MappingValue::from_bytes(&bytes(&input["bytes"])?), |_| {
                Ok(json!({ "accepted": true }))
            })?
        }
        "auditor_instance" => {
            let handoff_sig = if input["handoffSig"].is_null() {
                None
            } else {
                Some(fixed::<64>(&input["handoffSig"])?)
            };
            let value = AuditorInstance {
                boot_time: num(&input["bootTime"])?,
                start_position: num(&input["startPosition"])?,
                predecessor_key: opt_b32(&input["predecessorKey"])?,
                handoff_sig,
            };
            crate_outcome(value.to_bytes(), |b| Ok(json!({ "bytes": hx(&b) })))?
        }
        "auditor_instance_decode" => crate_outcome(
            AuditorInstance::from_bytes(&bytes(&input["bytes"])?),
            |_| Ok(json!({ "accepted": true })),
        )?,
        "device_set" => {
            let entries = array(&input["devices"])?
                .iter()
                .map(device_from)
                .collect::<Result<Vec<_>>>()?;
            let indexes = nums(&input["inclusionIndexes"])?;
            crate_outcome(DeviceSet::new(entries), |set| {
                let mut inclusions = Vec::new();
                for i in indexes {
                    let i = usize::try_from(i)
                        .map_err(|_| Error::invalid("an inclusion index does not fit"))?;
                    let inc = set
                        .inclusion(i)
                        .map_err(|err| Error::invalid(format!("an inclusion: {err}")))?;
                    inclusions.push(
                        json!({ "index": inc.index, "size": inc.size, "path": hxs(&inc.path) }),
                    );
                }
                let mut leaf_hashes = Vec::new();
                for e in set.entries() {
                    let leaf = e
                        .leaf_hash()
                        .map_err(|err| Error::invalid(format!("a device leaf: {err}")))?;
                    leaf_hashes.push(hx(&leaf));
                }
                Ok(json!({
                    "root": hx(&set.root()),
                    "sortedDeviceKeys": set.entries().iter().map(|e| hx(&e.device_key)).collect::<Vec<_>>(),
                    "leafHashes": leaf_hashes,
                    "inclusions": inclusions,
                }))
            })?
        }
        "device_inclusion" => crate_outcome(
            inclusion_from(&input["inclusion"])?
                .verify(&device_from(&input["entry"])?, &b32(&input["root"])?),
            |()| Ok(json!({ "verified": true })),
        )?,
        "commitment" => crate_outcome(
            commit(
                &fixed::<16>(&input["opening"])?,
                &bytes(&input["label"])?,
                num32(&input["version"])?,
                &UpdateValue {
                    value: bytes(&input["value"])?,
                },
            ),
            |c| Ok(json!({ "commitment": hx(&c) })),
        )?,
        "update" => {
            let label = bytes(&input["label"])?;
            let version = num32(&input["version"])?;
            let vrf_key = b32(&input["vrfPublicKey"])?;
            let vrf_proof = bytes(&input["vrfProof"])?;
            let opening = fixed::<16>(&input["opening"])?;
            let value = bytes(&input["value"])?;
            crate_outcome(
                (|| {
                    let vrf = VrfPublicKey::from_bytes(&vrf_key)?;
                    let output = vrf.verify_label(&label, version, &vrf_proof)?;
                    let c = commit(&opening, &label, version, &UpdateValue { value })?;
                    Ok((vrf_input(&label, version)?, output, c))
                })(),
                |(i, o, c)| {
                    Ok(json!({ "vrfInput": hx(&i), "vrfOutput": hx(&o), "commitment": hx(&c) }))
                },
            )?
        }
        // The log's job: a client does not build prefix trees.
        "prefix_tree" => return Ok(Some(Err(SKIPPED.into()))),
        "prefix_proof" => {
            let mut searches = Vec::new();
            for q in array(&input["searches"])? {
                searches.push(PrefixSearch {
                    vrf_output: b32(&q["vrfOutput"])?,
                    commitment: opt_b32(&q["commitment"])?,
                });
            }
            crate_outcome(
                decode::<PrefixProof>(&bytes(&input["proof"])?)
                    .and_then(|p| evaluate(&searches, &p).map(|root| (root, p))),
                |(root, p)| {
                    Ok(json!({
                        "root": hx(&root),
                        "results": p.results.iter().map(result_json).collect::<Vec<_>>(),
                        "elementCount": p.elements.len(),
                    }))
                },
            )?
        }
        "log" => {
            let mut entries = Vec::new();
            for e in array(&input["entries"])? {
                entries.push(LogEntry {
                    timestamp: num(&e["timestamp"])?,
                    prefix_tree: b32(&e["prefixRoot"])?,
                });
            }
            let window = num(&input["reasonableMonitoringWindow"])?;
            let bad =
                |err: peachy_keytrans::Error| Error::invalid(format!("a keytrans log: {err}"));
            let mut log = MemoryLog::new();
            let mut leaves = Vec::new();
            for e in &entries {
                let leaf = leaf_hash(e).map_err(bad)?;
                log.push(leaf);
                leaves.push(leaf);
            }
            let n = u64::try_from(entries.len()).map_err(|_| Error::invalid("a long log"))?;
            let mut roots = Vec::new();
            for m in 1..=n {
                roots.push(log.root(m).map_err(bad)?);
            }
            let ts = |i: u64| -> peachy_keytrans::Result<u64> {
                usize::try_from(i)
                    .ok()
                    .and_then(|i| entries.get(i))
                    .map(|e| e.timestamp)
                    .ok_or(peachy_keytrans::Error::InvalidArgument("no such entry"))
            };
            let distinguished = distinguished_entries(n, window, ts).map_err(bad)?;
            let rightmost = rightmost_distinguished(n, window, ts).map_err(bad)?;
            Ok(json!({
                "leafHashes": hxs(&leaves),
                "roots": hxs(&roots),
                "distinguished": distinguished,
                "rightmostDistinguished": rightmost,
            }))
        }
        "log_proof" => {
            let spec = BatchSpec {
                tree_size: num(&input["treeSize"])?,
                leaves: nums(&input["leaves"])?,
                retained_size: input["retainedSize"].as_u64(),
                extra_sizes: nums(&input["extraSizes"])?,
            };
            let mut leaf_values = Vec::new();
            for v in array(&input["leafValues"])? {
                leaf_values.push((num(&v["index"])?, b32(&v["value"])?));
            }
            let proof = InclusionProof {
                elements: hashes(&input["proof"])?,
            };
            crate_outcome(
                verify_batch(&spec, &leaf_values, &hashes(&input["retained"])?, &proof),
                |r| {
                    Ok(json!({
                        "root": hx(&r.root),
                        "extraRoots": hxs(&r.extra_roots),
                        "fullSubtrees": hxs(&r.full_subtrees),
                    }))
                },
            )?
        }
        "inclusion_proof_decode" => {
            crate_outcome(decode::<InclusionProof>(&bytes(&input["bytes"])?), |p| {
                Ok(json!({ "elements": hxs(&p.elements) }))
            })?
        }
        "tree_head" => {
            let config: Configuration = wire(&input["configuration"])?;
            let root = b32(&input["root"])?;
            crate_outcome(
                decode::<TreeHead>(&bytes(&input["head"])?).and_then(|head| {
                    verify_tree_head(&head, &config, &root)?;
                    Ok((
                        tree_head_tbs(&config, head.tree_size, &root)?,
                        head.tree_size,
                    ))
                }),
                |(tbs, size)| Ok(json!({ "tbs": hx(&tbs), "treeSize": size })),
            )?
        }
        "auditor_tree_head" => {
            let config: Configuration = wire(&input["configuration"])?;
            let root = b32(&input["root"])?;
            crate_outcome(
                decode::<AuditorTreeHead>(&bytes(&input["head"])?).and_then(|head| {
                    verify_auditor_tree_head(&head, &config, &root)?;
                    let tbs =
                        auditor_tree_head_tbs(&config, head.timestamp, head.tree_size, &root)?;
                    Ok((tbs, head))
                }),
                |(tbs, head)| {
                    Ok(json!({
                        "tbs": hx(&tbs),
                        "timestamp": head.timestamp,
                        "treeSize": head.tree_size,
                    }))
                },
            )?
        }
        "full_tree_head_decode" => {
            crate_outcome(decode::<FullTreeHead>(&bytes(&input["bytes"])?), |head| {
                Ok(match head {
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
                })
            })?
        }
        _ => return Ok(None),
    };
    Ok(Some(outcome))
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

fn deployment(v: &Value) -> Result<Deployment> {
    let recency = match text(&v["recency"]["type"])? {
        "window" => Recency::Window(num(&v["recency"]["ms"])?),
        "count" => Recency::Count(num32(&v["recency"]["count"])?),
        other => return Err(Error::invalid(format!("unknown recency {other}"))),
    };
    let mut auditors = Vec::new();
    for a in array(&v["auditors"])? {
        auditors.push(AuditorSlot {
            id: text(&a["id"])?.to_owned(),
            independent: a["independent"]
                .as_bool()
                .ok_or_else(|| Error::invalid("a keytrans slot's independent is not a bool"))?,
            max_auditor_lag: num(&a["maxAuditorLagMs"])?,
            key: match text(&a["key"]["type"])? {
                "live" => AuditorKey::Live,
                "pinned" => {
                    let mut keys = Vec::new();
                    for k in array(&a["key"]["keys"])? {
                        keys.push(PinnedKey {
                            public_key: b32(&k["publicKey"])?,
                            start_position: num(&k["startPosition"])?,
                            rotation_sig: if k["rotationSig"].is_null() {
                                None
                            } else {
                                Some(fixed::<64>(&k["rotationSig"])?)
                            },
                        });
                    }
                    AuditorKey::Pinned { keys }
                }
                other => return Err(Error::invalid(format!("unknown auditor key {other}"))),
            },
        });
    }
    Ok(Deployment {
        signature_public_key: b32(&v["signaturePublicKey"])?,
        vrf_public_key: b32(&v["vrfPublicKey"])?,
        max_ahead: num(&v["maxAheadMs"])?,
        max_behind: num(&v["maxBehindMs"])?,
        reasonable_monitoring_window: num(&v["reasonableMonitoringWindowMs"])?,
        maximum_lifetime: v["maximumLifetimeMs"].as_u64(),
        recency,
        auditors,
        quorum: u8::try_from(num(&v["quorum"])?)
            .map_err(|_| Error::invalid("a keytrans quorum is not a u8"))?,
    })
}

/// The auditor set's own questions
/// (docs/transparency.md §Tree heads, §The core's doors): whether a deployment loads,
/// and how a kept client state opens under one. Each case carries its
/// deployment in `input.deployment`.
fn set_calls(call: &str, input: &Value) -> Result<Option<Outcome>> {
    let outcome = match call {
        "deployment_validate" => match deployment(&input["deployment"])?.validate() {
            Ok(()) => Ok(json!({ "accepted": true })),
            Err(e) => Err(failure_name(&e)),
        },
        "client_state_open" => {
            let d = deployment(&input["deployment"])?;
            match ClientState::open(&bytes(&input["state"])?, &d) {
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
                    let encoded = state
                        .to_bytes()
                        .map_err(|err| Error::invalid(format!("a client state: {err}")))?;
                    Ok(json!({ "state": hx(&encoded), "slots": slots }))
                }
                Err(e) => Err(failure_name(&e)),
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(outcome))
}

fn owner(v: &Value) -> Result<OwnerState> {
    OwnerState::from_bytes(&bytes(v)?)
        .map_err(|_| Error::invalid("a keytrans case's owner state does not parse"))
}

/// A response case's outcome.
fn responses(v: &Verifier, call: &str, input: &Value) -> Result<Option<Outcome>> {
    // Every response call but the transparency proofs' takes the clock.
    let Some(now) = input["now"].as_u64() else {
        return Ok(None);
    };
    let unchanged = "a refused call changed a state";
    let built = "an accepted request is not the one the state builds";
    let outcome = match call {
        "verify_distinguished" => {
            let before = client(v.deployment(), &input["state"])?;
            let request: DistinguishedRequest = wire(&input["request"])?;
            let response: DistinguishedResponse = wire(&input["response"])?;
            let mut state = before.clone();
            match v.verify_distinguished(&mut state, &request, &response, now) {
                Ok(found) => {
                    hold(request == before.distinguished_request(), built)?;
                    Ok(json!({ "state": encoded(state.to_bytes())?, "found": found }))
                }
                Err(e) => {
                    hold(state == before, unchanged)?;
                    Err(failure_name(&e))
                }
            }
        }
        "verify_search" => {
            let before = client(v.deployment(), &input["state"])?;
            let request: SearchRequest = wire(&input["request"])?;
            let response =
                SearchResponse::decode(&bytes(&input["response"])?, request.version.is_some())
                    .map_err(|err| Error::invalid(format!("a search response: {err}")))?;
            let mut state = before.clone();
            match v.verify_search(&mut state, &request, &response, now) {
                Ok(r) => Ok(json!({
                    "state": encoded(state.to_bytes())?,
                    "version": r.version,
                    "value": hx(&r.value),
                    "terminal": r.terminal,
                    "monitor": encoded(r.monitor.to_bytes())?,
                })),
                Err(e) => {
                    hold(state == before, unchanged)?;
                    Err(failure_name(&e))
                }
            }
        }
        "verify_contact_monitor" => {
            let before = client(v.deployment(), &input["state"])?;
            let monitor_before = ContactMonitor::from_bytes(&bytes(&input["monitor"])?)
                .map_err(|_| Error::invalid("a keytrans case's monitor does not parse"))?;
            let request: ContactMonitorRequest = wire(&input["request"])?;
            let response: ContactMonitorResponse = wire(&input["response"])?;
            let (mut state, mut monitor) = (before.clone(), monitor_before.clone());
            match v.verify_contact_monitor(&mut state, &mut monitor, &request, &response, now) {
                Ok(()) => {
                    hold(request == monitor_before.request(&before), built)?;
                    Ok(json!({
                        "state": encoded(state.to_bytes())?,
                        "monitor": encoded(monitor.to_bytes())?,
                    }))
                }
                Err(e) => {
                    hold(state == before && monitor == monitor_before, unchanged)?;
                    Err(failure_name(&e))
                }
            }
        }
        "verify_owner_init" => {
            let before = client(v.deployment(), &input["state"])?;
            let request: OwnerInitRequest = wire(&input["request"])?;
            let response: OwnerInitResponse = wire(&input["response"])?;
            let mut state = before.clone();
            match v.verify_owner_init(&mut state, &request, &response, now) {
                Ok(owner) => Ok(json!({
                    "state": encoded(state.to_bytes())?,
                    "owner": encoded(owner.to_bytes())?,
                })),
                Err(e) => {
                    hold(state == before, unchanged)?;
                    Err(failure_name(&e))
                }
            }
        }
        "verify_owner_monitor" => {
            let before = client(v.deployment(), &input["state"])?;
            let owner_before = owner(&input["owner"])?;
            let request: OwnerMonitorRequest = wire(&input["request"])?;
            let response: OwnerMonitorResponse = wire(&input["response"])?;
            let (mut state, mut owner) = (before.clone(), owner_before.clone());
            match v.verify_owner_monitor(&mut state, &mut owner, &request, &response, now) {
                Ok(r) => {
                    hold(request == owner_before.monitor_request(&before), built)?;
                    Ok(json!({
                        "state": encoded(state.to_bytes())?,
                        "owner": encoded(owner.to_bytes())?,
                        "verified": r.verified,
                        "caughtUp": r.caught_up,
                    }))
                }
                Err(e) => {
                    hold(state == before && owner == owner_before, unchanged)?;
                    Err(failure_name(&e))
                }
            }
        }
        "verify_update" => {
            let before = client(v.deployment(), &input["state"])?;
            let owner_before = owner(&input["owner"])?;
            let request: UpdateRequest = wire(&input["request"])?;
            let response: UpdateResponse = wire(&input["response"])?;
            let (mut state, mut owner) = (before.clone(), owner_before.clone());
            match v.verify_update(&mut state, &mut owner, &request, &response, now) {
                Ok(r) => {
                    hold(
                        request == owner_before.update_request(&before, request.values.clone()),
                        built,
                    )?;
                    Ok(json!({
                        "state": encoded(state.to_bytes())?,
                        "owner": encoded(owner.to_bytes())?,
                        "position": r.position,
                        "created": r.created.iter().map(|(version, value)| json!({
                            "version": version,
                            "value": hx(value),
                        })).collect::<Vec<_>>(),
                        "applied": r.applied,
                    }))
                }
                Err(e) => {
                    hold(state == before && owner == owner_before, unchanged)?;
                    Err(failure_name(&e))
                }
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(outcome))
}

/// Transparency proofs: no clock, and the state is read, never changed.
fn proofs(v: &Verifier, call: &str, input: &Value) -> Result<Option<Outcome>> {
    let outcome = match call {
        "verify_credential" => {
            let state = client(v.deployment(), &input["state"])?;
            let credential: Credential = wire(&input["credential"])?;
            match v.verify_credential(&state, &credential) {
                Ok(r) => Ok(json!({
                    "label": hx(&r.label),
                    "version": r.version,
                    "value": hx(&r.value),
                    "pending": match &r.pending {
                        Some(p) => encoded(p.to_bytes())?,
                        None => Value::Null,
                    },
                })),
                Err(e) => Err(failure_name(&e)),
            }
        }
        "verify_credential_update" => {
            let state = client(v.deployment(), &input["state"])?;
            let pending = PendingCredential::from_bytes(&bytes(&input["pending"])?)
                .map_err(|_| Error::invalid("a keytrans case's pending record does not parse"))?;
            let update: CredentialUpdate = wire(&input["update"])?;
            match v.verify_credential_update(&state, &pending, &update) {
                Ok(()) => Ok(json!({ "verified": true })),
                Err(e) => Err(failure_name(&e)),
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(outcome))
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
        BundleError::AnchorNotHeld { .. } => "anchor_not_held",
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

fn written<E>(result: std::result::Result<Vec<u8>, E>) -> Result<Vec<u8>> {
    result.map_err(|_| Error::invalid("keytrans replay: a value does not encode"))
}

fn tls_hex<T: tls_codec::Serialize>(value: &T) -> Result<Value> {
    Ok(hx(&written(encode(value))?))
}

fn opt_tls_hex<T: tls_codec::Serialize>(value: Option<&T>) -> Result<Value> {
    value.map_or(Ok(Value::Null), tls_hex)
}

fn request_from(v: &Value) -> Result<KtRequest> {
    KtRequest::from_bytes(&bytes(v)?)
        .map_err(|err| Error::invalid(format!("a keytrans case's request: {err}")))
}

fn kt_request_json(request: &KtRequest, greatest: &Value) -> Result<Value> {
    let mut gate_versions = Vec::new();
    for g in array(greatest)? {
        let g = match g.as_u64() {
            Some(g) => Some(u32::try_from(g).map_err(|_| Error::invalid("a u32 version"))?),
            None => None,
        };
        gate_versions.push(json!({ "greatest": g, "version": request.gate_version(g) }));
    }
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
            .map_err(|err| Error::invalid(format!("a signature message: {err}")))?;
        let valid = PublicKey::from_bytes(device_key)
            .and_then(|k| k.verify(&message, signature))
            .is_ok();
        out["signatureMessage"] = hx(&message);
        out["signatureValid"] = Value::Bool(valid);
    }
    Ok(out)
}

fn devices_json(devices: &KtDevices) -> Result<Value> {
    Ok(match devices {
        KtDevices::None => json!({ "type": "none" }),
        KtDevices::One { proof } => json!({ "type": "one", "proof": tls_hex(proof)? }),
        KtDevices::All { entries } => json!({
            "type": "all",
            "entries": entries.iter().map(|e| json!({
                "deviceId": String::from_utf8_lossy(&e.device_id),
                "deviceKey": hx(&e.device_key),
                "accountSig": hx(&e.account_sig),
            })).collect::<Vec<_>>(),
        }),
    })
}

fn kt_response_json(response: &KtResponse) -> Result<Value> {
    let status = match &response.outcome {
        KtOutcome::Ok(_) => "ok",
        KtOutcome::NotFound => "not_found",
        KtOutcome::UnsupportedConfig => "unsupported_config",
        KtOutcome::NoLog => "no_log",
    };
    let mut out = json!({ "configVersion": response.config_version, "status": status });
    let KtOutcome::Ok(answer) = &response.outcome else {
        return Ok(out);
    };
    let op = op_name(answer.op());
    out["answer"] = match &**answer {
        KtAnswer::Distinguished(r) => json!({ "op": op, "response": tls_hex(r)? }),
        KtAnswer::Search { devices, response } => json!({
            "op": op,
            "devices": devices_json(devices)?,
            "response": hx(&written(response.encode())?),
        }),
        KtAnswer::ContactMonitor(r) => json!({ "op": op, "response": tls_hex(r)? }),
        KtAnswer::OwnerInit(r) => json!({ "op": op, "response": tls_hex(r)? }),
        KtAnswer::OwnerMonitor(r) => json!({ "op": op, "response": tls_hex(r)? }),
        KtAnswer::Update(rs) => {
            let responses = rs.iter().map(tls_hex).collect::<Result<Vec<_>>>()?;
            json!({ "op": op, "responses": responses })
        }
        KtAnswer::Proof { credential, device } => {
            let bundle = match (**answer).clone().into_bundle() {
                Some(b) => hx(&written(b.to_bytes())?),
                None => Value::Null,
            };
            json!({
                "op": op,
                "credential": tls_hex(credential)?,
                "device": opt_tls_hex(device.as_ref())?,
                "bundle": bundle,
            })
        }
        KtAnswer::ProofUpdate(u) => json!({ "op": op, "update": opt_tls_hex(u.as_ref())? }),
    };
    Ok(out)
}

fn entries_from(v: &Value) -> Result<Vec<DeviceEntry>> {
    array(v)?.iter().map(device_from).collect()
}

fn opt_bytes(v: &Value) -> Result<Option<Vec<u8>>> {
    if v.is_null() {
        Ok(None)
    } else {
        bytes(v).map(Some)
    }
}

fn bundles_json(bundles: &[ProofBundle]) -> Result<Value> {
    let mut out = Vec::new();
    for b in bundles {
        out.push(hx(&written(b.to_bytes())?));
    }
    Ok(Value::Array(out))
}

fn round_trip(again: Result<Vec<u8>>, raw: &[u8]) -> Result<()> {
    hold(
        again? == raw,
        "what was read does not write back as the same bytes",
    )
}

/// The wire calls.
fn wire_calls(v: &Verifier, call: &str, input: &Value) -> Result<Option<Outcome>> {
    let outcome = match call {
        "kt_request" => {
            let raw = bytes(&input["request"])?;
            match KtRequest::from_bytes(&raw) {
                Ok(request) => {
                    round_trip(written(request.to_bytes()), &raw)?;
                    Ok(kt_request_json(&request, &input["greatest"])?)
                }
                Err(e) => Err(rpc_error(&e)),
            }
        }
        "kt_response" => {
            let request = request_from(&input["request"])?;
            let raw = bytes(&input["response"])?;
            match KtResponse::from_bytes(&raw, &request) {
                Ok(response) => {
                    round_trip(written(response.to_bytes()), &raw)?;
                    Ok(kt_response_json(&response)?)
                }
                Err(e) => Err(rpc_error(&e)),
            }
        }
        "kt_response_constants" => Ok(json!({
            "notFound": hx(&written(KtResponse::not_found().to_bytes())?),
            "unsupportedConfig": hx(&written(KtResponse::unsupported_config().to_bytes())?),
            "noLog": hx(&written(KtResponse::no_log().to_bytes())?),
        })),
        "check_gate" => {
            let request = request_from(&input["request"])?;
            let f = &input["facts"];
            let (asked, before) = (opt_bytes(&f["asked"])?, opt_bytes(&f["before"])?);
            let (devices_asked, devices_before) = (
                entries_from(&f["devicesAsked"])?,
                entries_from(&f["devicesBefore"])?,
            );
            let phone_owner_devices = if f["phoneOwnerDevices"].is_null() {
                Vec::new()
            } else {
                entries_from(&f["phoneOwnerDevices"])?
            };
            let index = match opt_bytes(&f["index"])? {
                Some(i) => Some(
                    i.try_into()
                        .map_err(|_| Error::invalid("a gate's index is 32 bytes"))?,
                ),
                None => None,
            };
            let facts = GateFacts {
                now: num(&f["now"])?,
                asked: asked.as_deref(),
                before: before.as_deref(),
                devices_asked: &devices_asked,
                devices_before: &devices_before,
                index,
                findable_by_phone: f["findableByPhone"]
                    .as_bool()
                    .ok_or_else(|| Error::invalid("`findableByPhone` is a bool"))?,
                phone_owner_devices: &phone_owner_devices,
            };
            match check_gate(&request, &facts) {
                Ok(grant) => Ok(json!({ "deviceList": grant.device_list })),
                Err(refusal) => Err(gate_refusal(&refusal)),
            }
        }
        "verify_bundle" => {
            let state = client(v.deployment(), &input["state"])?;
            let raw = bytes(&input["bundle"])?;
            let bundle = ProofBundle::from_bytes(&raw)
                .map_err(|err| Error::invalid(format!("a keytrans case's bundle: {err}")))?;
            round_trip(written(bundle.to_bytes()), &raw)?;
            let c = &input["claim"];
            let claim = DeviceClaim {
                actor_id: fixed::<16>(&c["actorId"])?,
                account_identity_key: b32(&c["accountIdentityKey"])?,
                device_id: text(&c["deviceId"])?.as_bytes(),
                device_key: b32(&c["deviceKey"])?,
            };
            // The account certificate is the core's own check.
            let certified = |account: &[u8; 32], device: &[u8; 32], sig: &[u8; 64]| {
                crate::verify_account_device(account, device, sig)
            };
            match verify_bundle(v, &state, &bundle, &claim, certified) {
                Ok(r) => {
                    let pending = match r.pending.as_ref() {
                        Some(p) => encoded(p.to_bytes())?,
                        None => Value::Null,
                    };
                    Ok(json!({
                        "version": r.version,
                        "accountIdentityKey": hx(&r.account_identity_key),
                        "deviceSetRoot": hx(&r.device_set_root),
                        "pending": pending,
                        "asOfMs": r.as_of_ms,
                    }))
                }
                Err(e) => Err(bundle_refusal(&e)),
            }
        }
        "proof_bundle" => {
            let raw = bytes(&input["bundle"])?;
            match ProofBundle::from_bytes(&raw) {
                Ok(b) => {
                    round_trip(written(b.to_bytes()), &raw)?;
                    Ok(json!({
                        "configVersion": b.config_version,
                        "format": b.format,
                        "standard": b.is_standard(),
                        "credential": tls_hex(&b.credential)?,
                        "device": tls_hex(&b.device)?,
                    }))
                }
                Err(e) => Err(bundle_refusal(&e)),
            }
        }
        "proof_set_from_bundles" => {
            // Each bundle's plain encoding: one case holds a bundle under a
            // version this build would not read, to show a set refuses it.
            let mut bundles = Vec::new();
            for b in array(&input["bundles"])? {
                bundles.push(wire::<ProofBundle>(b)?);
            }
            match ProofSet::from_bundles(&bundles) {
                Ok(set) => Ok(json!({
                    "set": hx(&written(set.to_bytes())?),
                    "devices": set.accounts.iter().map(|a| a.devices.len()).collect::<Vec<_>>(),
                })),
                Err(e) => Err(error_name(&e)),
            }
        }
        "proof_set" => {
            let raw = bytes(&input["set"])?;
            match ProofSet::from_bytes(&raw) {
                Ok(set) => {
                    round_trip(written(set.to_bytes()), &raw)?;
                    Ok(json!({ "bundles": bundles_json(&set.bundles())? }))
                }
                Err(e) => Err(bundle_refusal(&e)),
            }
        }
        "proof_set_fitting" => {
            let set = ProofSet::from_bytes(&bytes(&input["set"])?)
                .map_err(|err| Error::invalid(format!("a keytrans case's set: {err}")))?;
            let max = usize::try_from(num(&input["maxBytes"])?)
                .map_err(|_| Error::invalid("`maxBytes` does not fit"))?;
            let cut = set
                .fitting(max)
                .map_err(|err| Error::invalid(format!("a set that does not fit: {err}")))?;
            Ok(json!({
                "set": hx(&written(cut.to_bytes())?),
                "accounts": cut.accounts.len(),
            }))
        }
        _ => return Ok(None),
    };
    Ok(Some(outcome))
}

/// One `"keytrans"` case, with the file's `verifier` beside it.
pub(super) fn evaluate_keytrans_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the keytrans case: {err}")))?;
    let call = text(&case["call"])?;
    let input = &case["input"];
    // The door's verdict (docs/transparency.md §Require): the core's
    // own rule, which the crate does not hold.
    if call == "door_verdict" {
        let expect = crate::keytrans::door_verdict_case(input)?;
        return Ok(json!({ "expect": expect }).to_string());
    }
    let mut outcome = encodings(call, input)?;
    if outcome.is_none() {
        outcome = set_calls(call, input)?;
    }
    if outcome.is_none() {
        // A case about one auditor set carries it; the rest are verified
        // under the file's.
        let set = if input["deployment"].is_object() {
            &input["deployment"]
        } else {
            &case["verifier"]
        };
        let deployment = deployment(set)
            .map_err(|err| Error::invalid(format!("a keytrans case's `verifier`: {err}")))?;
        let verifier = Verifier::new(deployment)
            .map_err(|err| Error::invalid(format!("a keytrans deployment: {err}")))?;
        outcome = responses(&verifier, call, input)?;
        if outcome.is_none() {
            outcome = proofs(&verifier, call, input)?;
        }
        if outcome.is_none() {
            outcome = wire_calls(&verifier, call, input)?;
        }
    }
    let answer = match outcome {
        None => return Err(Error::invalid(format!("no keytrans call {call}"))),
        Some(Err(skipped)) if skipped == SKIPPED => json!({ "skipped": true }),
        Some(Ok(expect)) => json!({ "expect": expect }),
        Some(Err(kind)) => json!({ "expectError": kind }),
    };
    Ok(answer.to_string())
}

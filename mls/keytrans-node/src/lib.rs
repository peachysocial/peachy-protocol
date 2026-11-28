// SPDX-License-Identifier: MIT
//! # peachy-keytrans-node
//!
//! The key transparency log for Node: [`peachy_keytrans`]'s prover (feature
//! `prover`) over a store the host hydrates from its own rows, the rpc
//! envelope's answers (`peachy_keytrans::profile::rpc`), the library's
//! verifier for the host's tests, and the auditor (feature `auditor`,
//! [`auditor::KtAuditor`]) that the attested auditor runs from this same
//! bundle.
//!
//! ## The shape at the JS edge
//!
//! - **Bytes cross as `Uint8Array`**, copied both ways. Requests and
//!   responses are the rpc envelope's `KtRequest` and `KtResponse`
//!   (docs/transparency.md §The rpcs), opaque to the host.
//! - **Rows are plain objects** ([`cache::Rows`]), built and read by
//!   `serde-wasm-bindgen`. Positions, sizes and timestamps are JS numbers;
//!   none reaches 2^53.
//! - **Every failure throws** an `Error` whose message starts with
//!   `kt/<kind>: `, the kind being one of `empty` (the log has no entry),
//!   `invalid_argument`, `decode`, `encode`, `invalid_key`, `bad_signature`,
//!   `bad_vrf_proof`, `malformed_proof`, `proof_mismatch`, `storage` or
//!   `verify`.
//!
//! ## Writing
//!
//! A write is staged, persisted by the host, then committed:
//!
//! ```js
//! const staged = log.stageAppend(now, updates); // rows for one entry
//! try {
//!   await persist(staged.rows);                 // one transaction
//! } catch (err) {
//!   log.discard();                              // as if never staged
//!   throw err;
//! }
//! log.commit();
//! ```
//!
//! Nothing staged is visible to a read before `commit`, and nothing is
//! committed that the host did not persist ([`cache`] has the reasoning and
//! the memory this costs).
//!
//! ## Reading
//!
//! `log.answer(rpc, request, now, findableByPhone)` is the whole read
//! surface ([`answer`]): the host moves bytes, applies its own per-IP
//! limits, and looks up one fact the log does not hold (whether the
//! account a phone search names is findable by number, [`phoneGateActor`]).

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod answer;
pub mod auditor;
pub mod cache;

use cache::{KtCore, Rows, Update};
use peachy_keytrans::auditor::sign_rotation;
use peachy_keytrans::profile::params::{
    Auditor, Profile, MAX_AUDITOR_LAG_MS, REASONABLE_MONITORING_WINDOW_MS,
};
use peachy_keytrans::profile::proof_bundle::verify_device_list;
use peachy_keytrans::profile::rpc::{
    KtAnswer, KtDevices, KtOutcome, KtQuery, KtRequest, KtResponse, KtRpc,
};
use peachy_keytrans::verify::{
    verify_rotation, AuditorKey, AuditorSlot, ClientState, Deployment, PinnedKey, Recency,
    Verifier, VerifyError,
};
use peachy_keytrans::Error;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// The `kt/<kind>` prefix of an error's message.
pub fn error_kind(err: &Error) -> &'static str {
    match err {
        Error::InvalidArgument("the log is empty") => "empty",
        Error::InvalidArgument(_) => "invalid_argument",
        Error::Decode(_) => "decode",
        Error::Encode(_) => "encode",
        Error::InvalidKey => "invalid_key",
        Error::BadSignature => "bad_signature",
        Error::BadVrfProof => "bad_vrf_proof",
        Error::MalformedProof(_) => "malformed_proof",
        Error::ProofMismatch(_) => "proof_mismatch",
        Error::Storage(_) => "storage",
        _ => "error",
    }
}

/// The door's code for a head an outside auditor submitted and the log
/// refused (docs/transparency.md §Outside auditors): `malformed` (bytes that do
/// not decode, another `config_version`), `not_your_key` (a key the log
/// does not sign for), `outside_log` (size 0 or past the log),
/// `wrong_timestamp`, `bad_signature` (not over the log's root at that
/// size), `stale` (older than the head kept); otherwise [`error_kind`]'s.
/// The messages matched are `Prover::add_auditor_head`'s and
/// [`cache::KtCore::prover`]'s; the tests in `cache.rs` hold each one.
pub fn audit_head_refusal(err: &Error) -> &'static str {
    match err {
        Error::Decode(_) => "malformed",
        Error::InvalidArgument("head from an unknown auditor")
        | Error::InvalidArgument("no auditor is configured") => "not_your_key",
        Error::InvalidArgument("auditor head outside the log")
        | Error::InvalidArgument("the log is empty") => "outside_log",
        Error::InvalidArgument("auditor head has the wrong timestamp") => "wrong_timestamp",
        Error::BadSignature => "bad_signature",
        Error::InvalidArgument("auditor head older than the one kept") => "stale",
        other => error_kind(other),
    }
}

fn throw(err: Error) -> JsError {
    JsError::new(&format!("kt/{}: {err}", error_kind(&err)))
}

fn throw_verify(err: VerifyError) -> JsError {
    JsError::new(&format!("kt/verify: {err:?}"))
}

fn bad_arg(what: &str) -> JsError {
    JsError::new(&format!("kt/invalid_argument: {what}"))
}

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsError> {
    serde_wasm_bindgen::to_value(value).map_err(|e| bad_arg(&e.to_string()))
}

fn from_js<T: for<'de> Deserialize<'de>>(value: JsValue) -> Result<T, JsError> {
    serde_wasm_bindgen::from_value(value).map_err(|e| bad_arg(&e.to_string()))
}

fn count(n: f64, what: &str) -> Result<u64, JsError> {
    if n.is_finite() && n >= 0.0 && n.fract() == 0.0 && n <= 9_007_199_254_740_991.0 {
        Ok(n as u64)
    } else {
        Err(bad_arg(what))
    }
}

/// One auditor, as the host names it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditorJs {
    #[serde(with = "serde_bytes")]
    public_key: Vec<u8>,
    start_pos: u64,
}

fn auditors_from_js(value: JsValue) -> Result<Vec<Auditor>, JsError> {
    let list: Vec<AuditorJs> = from_js(value)?;
    list.into_iter()
        .map(|a| {
            Ok(Auditor {
                public_key: a
                    .public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| bad_arg("an auditor key is 32 bytes"))?,
                start_pos: a.start_pos,
            })
        })
        .collect()
}

/// One device entry's encoding, as the host hands it in.
#[derive(Debug, Clone, Deserialize)]
struct BytesJs(#[serde(with = "serde_bytes")] Vec<u8>);

/// One update to append, as the host names it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateJs {
    #[serde(with = "serde_bytes")]
    label: Vec<u8>,
    #[serde(with = "serde_bytes")]
    value: Vec<u8>,
    #[serde(with = "serde_bytes")]
    opening: Vec<u8>,
    #[serde(default)]
    devices: Option<Vec<BytesJs>>,
}

/// The public half of an Ed25519 seed: the log's signature key, or an
/// auditor's.
#[wasm_bindgen(js_name = signaturePublicKey)]
pub fn signature_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    cache::signature_public_key(seed)
        .map(|k| k.to_vec())
        .map_err(throw)
}

/// The public half of a VRF seed.
#[wasm_bindgen(js_name = vrfPublicKey)]
pub fn vrf_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    cache::vrf_public_key(seed)
        .map(|k| k.to_vec())
        .map_err(throw)
}

/// The profile's reasonable monitoring window, in milliseconds.
#[wasm_bindgen(js_name = monitoringWindowMs)]
pub fn monitoring_window_ms() -> f64 {
    REASONABLE_MONITORING_WINDOW_MS as f64
}

/// What "recent" means for the distinguished walk, in milliseconds.
#[wasm_bindgen(js_name = recentWindowMs)]
pub fn recent_window_ms() -> f64 {
    answer::RECENT_WINDOW_MS as f64
}

/// The actor a phone search's `actor` gate names (16 bytes), for the host
/// to look up whether that account is findable by number before it calls
/// `answer`; undefined for any other request.
#[wasm_bindgen(js_name = phoneGateActor)]
pub fn phone_gate_actor(request: &[u8]) -> Option<Vec<u8>> {
    answer::phone_gate_actor(request).map(|a| a.to_vec())
}

/// What a proof bundle claims, unverified: `{ label, deviceKey }`, its
/// credential's label and its device entry's key, for the host to check a
/// published bundle is the caller's own. Throws `kt/invalid_argument` for
/// bytes that are not a bundle under the configuration version and format
/// the log serves.
#[wasm_bindgen(js_name = bundleClaim)]
pub fn bundle_claim(bundle: &[u8]) -> Result<JsValue, JsError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Out {
        #[serde(with = "serde_bytes")]
        label: Vec<u8>,
        #[serde(with = "serde_bytes")]
        device_key: Vec<u8>,
    }
    let (label, key) = answer::bundle_claim(bundle).map_err(throw)?;
    to_js(&Out {
        label,
        device_key: key.to_vec(),
    })
}

/// Whether `sig` is `oldKey`'s rotation statement naming `newKey` for the
/// auditor `id` (docs/transparency.md §The core's doors): the check the ops
/// script's `add-key` makes before a second key joins an auditor id.
#[wasm_bindgen(js_name = verifyAuditorRotation)]
pub fn verify_auditor_rotation(old_key: &[u8], id: &str, new_key: &[u8], sig: &[u8]) -> bool {
    match (<[u8; 32]>::try_from(old_key), <[u8; 32]>::try_from(new_key)) {
        (Ok(old), Ok(new)) => verify_rotation(&old, id, &new, sig),
        _ => false,
    }
}

/// The rotation statement the auditor key made from `seed` signs for
/// `newKey` under the auditor `id` (tests, and the reference auditor's
/// `rotate`).
#[wasm_bindgen(js_name = signAuditorRotation)]
pub fn sign_auditor_rotation(seed: &[u8], id: &str, new_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let seed = cache::seed_of(seed).map_err(throw)?;
    let new: [u8; 32] = new_key
        .try_into()
        .map_err(|_| bad_arg("a public key is 32 bytes"))?;
    Ok(sign_rotation(&seed, id, &new).to_vec())
}

fn rpc_named(name: &str) -> Result<KtRpc, JsError> {
    [
        KtRpc::Distinguished,
        KtRpc::Search,
        KtRpc::Monitor,
        KtRpc::Proof,
        KtRpc::ProofUpdate,
    ]
    .into_iter()
    .find(|r| r.name() == name)
    .ok_or_else(|| bad_arg("not a log rpc"))
}

/// The log.
#[wasm_bindgen]
pub struct KtLog {
    core: KtCore,
}

#[wasm_bindgen]
impl KtLog {
    /// A log with these 32-byte key seeds, empty and with no auditor.
    #[wasm_bindgen(constructor)]
    pub fn new(log_seed: &[u8], vrf_seed: &[u8]) -> Result<KtLog, JsError> {
        Ok(KtLog {
            core: KtCore::new(log_seed, vrf_seed).map_err(throw)?,
        })
    }

    /// The log's signature public key.
    #[wasm_bindgen(js_name = logPublicKey)]
    pub fn log_public_key(&self) -> Vec<u8> {
        self.core.log_public_key().to_vec()
    }

    /// The log's VRF public key.
    #[wasm_bindgen(js_name = vrfPublicKey)]
    pub fn vrf_public_key(&self) -> Vec<u8> {
        self.core.vrf_public_key().to_vec()
    }

    /// Sets the auditors heads are signed for: `[{ publicKey, startPos }]`.
    #[wasm_bindgen(js_name = setAuditors)]
    pub fn set_auditors(&mut self, auditors: JsValue) -> Result<(), JsError> {
        let list = auditors_from_js(auditors)?;
        self.core.set_auditors(list).map_err(throw)
    }

    /// The number of entries held.
    #[wasm_bindgen(js_name = treeSize)]
    pub fn tree_size(&self) -> f64 {
        self.core.tree_size() as f64
    }

    /// The rightmost entry's timestamp, or undefined.
    #[wasm_bindgen(js_name = lastTimestamp)]
    pub fn last_timestamp(&self) -> Result<Option<f64>, JsError> {
        Ok(self.core.last_timestamp().map_err(throw)?.map(|t| t as f64))
    }

    /// Whether an empty entry is due at `now` (milliseconds).
    #[wasm_bindgen(js_name = heartbeatDue)]
    pub fn heartbeat_due(&self, now: f64) -> Result<bool, JsError> {
        self.core.heartbeat_due(count(now, "now")?).map_err(throw)
    }

    /// Whether a write is staged.
    #[wasm_bindgen(js_name = hasPending)]
    pub fn has_pending(&self) -> bool {
        self.core.has_pending()
    }

    /// Applies stored rows of whole entries, from the entry count held on.
    pub fn hydrate(&mut self, rows: JsValue) -> Result<(), JsError> {
        let rows: Rows = from_js(rows)?;
        self.core.hydrate(rows).map_err(throw)
    }

    /// Keeps a stored auditor head after checking it; false when older than
    /// the one kept.
    #[wasm_bindgen(js_name = keepAuditorHead)]
    pub fn keep_auditor_head(&mut self, head: &[u8]) -> Result<bool, JsError> {
        self.core.keep_auditor_head(head).map_err(throw)
    }

    /// Stages an auditor head to persist; returns `{ auditorKey, treeSize }`.
    #[wasm_bindgen(js_name = stageAuditorHead)]
    pub fn stage_auditor_head(&mut self, head: &[u8]) -> Result<JsValue, JsError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Out {
            #[serde(with = "serde_bytes")]
            auditor_key: Vec<u8>,
            tree_size: u64,
        }
        let h = self.core.stage_auditor_head(head).map_err(throw)?;
        to_js(&Out {
            auditor_key: h.auditor_public_key,
            tree_size: h.auditor_tree_head.tree_size,
        })
    }

    /// Stages a head an outside auditor submitted (an `AuditHead`,
    /// docs/transparency.md §Outside auditors) to persist, after the checks
    /// `stageAuditorHead` makes; returns `{ auditorKey, treeSize }`. A
    /// refusal throws `kt/<code>: ` with the door's code: `malformed`,
    /// `not_your_key`, `outside_log`, `wrong_timestamp`, `bad_signature` or
    /// `stale` ([`audit_head_refusal`]).
    #[wasm_bindgen(js_name = checkAuditHead)]
    pub fn check_audit_head(&mut self, head: &[u8]) -> Result<JsValue, JsError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Out {
            #[serde(with = "serde_bytes")]
            auditor_key: Vec<u8>,
            tree_size: u64,
        }
        let h = self
            .core
            .stage_audit_head(head)
            .map_err(|e| JsError::new(&format!("kt/{}: {e}", audit_head_refusal(&e))))?;
        to_js(&Out {
            auditor_key: h.auditor_public_key,
            tree_size: h.auditor_tree_head.tree_size,
        })
    }

    /// An `AuditFeed`'s bytes (docs/transparency.md §Outside auditors) for the
    /// auditor `auditorKey`: the entries from `from`, at most `limit` (1 to
    /// 256) and 4 MiB, each with the log's signature for that key from the
    /// tree head signed when it was appended, empty before the key was
    /// signed for.
    #[wasm_bindgen(js_name = auditFeed)]
    pub fn audit_feed(
        &mut self,
        auditor_key: &[u8],
        from: f64,
        limit: f64,
    ) -> Result<Vec<u8>, JsError> {
        self.core
            .audit_feed(auditor_key, count(from, "from")?, count(limit, "limit")?)
            .map_err(throw)
    }

    /// Stages one entry at `timestamp` holding `updates`
    /// (`[{ label, value, opening, devices? }]`, `devices` being a live
    /// account value's `DeviceEntry` encodings); returns
    /// `{ position, versionsAssigned, rows }`.
    #[wasm_bindgen(js_name = stageAppend)]
    pub fn stage_append(&mut self, timestamp: f64, updates: JsValue) -> Result<JsValue, JsError> {
        let list: Vec<UpdateJs> = from_js(updates)?;
        let staged = self
            .core
            .stage_append(
                count(timestamp, "timestamp")?,
                list.into_iter()
                    .map(|u| Update {
                        label: u.label,
                        value: u.value,
                        opening: u.opening,
                        devices: u.devices.map(|d| d.into_iter().map(|b| b.0).collect()),
                    })
                    .collect(),
            )
            .map_err(throw)?;
        to_js(&staged)
    }

    /// Applies the staged write.
    pub fn commit(&mut self) -> Result<(), JsError> {
        self.core.commit().map_err(throw)
    }

    /// Drops the staged write.
    pub fn discard(&mut self) {
        self.core.discard()
    }

    /// The log tree's root at `size` entries.
    pub fn root(&mut self, size: f64) -> Result<Vec<u8>, JsError> {
        Ok(self
            .core
            .root(count(size, "size")?)
            .map_err(throw)?
            .to_vec())
    }

    /// The `TreeHead` over every entry held.
    #[wasm_bindgen(js_name = treeHead)]
    pub fn tree_head(&mut self) -> Result<Vec<u8>, JsError> {
        self.core.tree_head().map_err(throw)
    }

    /// Every distinguished entry's position, ascending.
    #[wasm_bindgen(js_name = distinguishedEntries)]
    pub fn distinguished_entries(&mut self) -> Result<Vec<f64>, JsError> {
        Ok(self
            .core
            .distinguished_entries()
            .map_err(throw)?
            .into_iter()
            .map(|p| p as f64)
            .collect())
    }

    /// A `KeyedAuditorTreeHead` over every entry held, signed with
    /// `auditorSeed` (the development stand-in auditor, and tests).
    #[wasm_bindgen(js_name = signAuditorHead)]
    pub fn sign_auditor_head(
        &mut self,
        auditor_seed: &[u8],
        start_pos: f64,
    ) -> Result<Vec<u8>, JsError> {
        self.core
            .sign_auditor_head(auditor_seed, count(start_pos, "startPos")?)
            .map_err(throw)
    }

    /// The answer to one rpc: `rpc` is the method's name (`KtDistinguished`,
    /// `KtSearch`, `KtMonitor`, `KtProof`, `KtProofUpdate`), `request` a
    /// `KtRequest`'s bytes, `now` the log's clock in milliseconds, and
    /// `findableByPhone` whether the account `phoneGateActor` names lets
    /// itself be found by number (read only for such a search). Returns a
    /// `KtResponse`'s bytes: `no_log`, `unsupported_config`, the one constant
    /// `not_found`, or the answer. Throws `kt/invalid_argument` for bytes
    /// that are not a request or another rpc's operation.
    pub fn answer(
        &mut self,
        rpc: &str,
        request: &[u8],
        now: f64,
        findable_by_phone: bool,
    ) -> Result<Vec<u8>, JsError> {
        let rpc = rpc_named(rpc)?;
        self.core
            .answer(rpc, request, count(now, "now")?, findable_by_phone)
            .map_err(throw)
    }
}

// ---- The verifier, for the host's tests -------------------------------------

/// A deployment with the profile's parameters, these keys and one slot per
/// auditor, each pinning that auditor's key (none independent, so the
/// quorum is every slot), and the client state given.
fn client(
    log_public_key: &[u8],
    vrf_public_key: &[u8],
    auditors: &[Auditor],
    state: &[u8],
    recency: Recency,
) -> Result<(Verifier, Deployment, ClientState), JsError> {
    let slots = auditors
        .iter()
        .enumerate()
        .map(|(i, a)| AuditorSlot {
            id: format!("auditor-{i}"),
            independent: false,
            max_auditor_lag: MAX_AUDITOR_LAG_MS,
            key: AuditorKey::Pinned {
                keys: vec![PinnedKey {
                    public_key: a.public_key,
                    start_position: a.start_pos,
                    rotation_sig: None,
                }],
            },
        })
        .collect::<Vec<_>>();
    let quorum = u8::try_from(slots.len()).map_err(|_| bad_arg("too many auditors"))?;
    let deployment = Profile::deployment(
        log_public_key
            .try_into()
            .map_err(|_| bad_arg("the log key is 32 bytes"))?,
        vrf_public_key
            .try_into()
            .map_err(|_| bad_arg("the VRF key is 32 bytes"))?,
        slots,
        quorum,
        recency,
    )
    .map_err(throw_verify)?;
    let verifier = Verifier::new(deployment.clone()).map_err(throw_verify)?;
    let state = if state.is_empty() {
        ClientState::new()
    } else {
        ClientState::open(state, &deployment).map_err(throw_verify)?
    };
    Ok((verifier, deployment, state))
}

/// A response read against its request.
fn read_response(request: &[u8], response: &[u8]) -> Result<(KtRequest, KtOutcome), JsError> {
    let request = KtRequest::from_bytes(request).map_err(|e| bad_arg(&format!("request: {e}")))?;
    let response = KtResponse::from_bytes(response, &request)
        .map_err(|e| bad_arg(&format!("response: {e}")))?;
    Ok((request, response.outcome))
}

/// A response's status, read against its request: `ok`, `not_found`,
/// `unsupported_config` or `no_log`.
#[wasm_bindgen(js_name = responseStatus)]
pub fn response_status(request: &[u8], response: &[u8]) -> Result<String, JsError> {
    let (_, outcome) = read_response(request, response)?;
    Ok(match outcome {
        KtOutcome::Ok(_) => "ok",
        KtOutcome::NotFound => "not_found",
        KtOutcome::UnsupportedConfig => "unsupported_config",
        KtOutcome::NoLog => "no_log",
    }
    .into())
}

/// Verifies a `KtSearch` answer as a client would (the profile's
/// parameters, one live auditor slot per auditor in `auditors`), from
/// client `state` (empty for a new client), and a full device list against
/// the value found. Returns `{ state, version, value, devices }`, `devices`
/// being the number of entries returned (0 for none, 1 for one device's
/// proof).
#[wasm_bindgen(js_name = verifySearch)]
pub fn verify_search(
    log_public_key: &[u8],
    vrf_public_key: &[u8],
    auditors: JsValue,
    state: &[u8],
    request: &[u8],
    response: &[u8],
    now: f64,
) -> Result<JsValue, JsError> {
    #[derive(Serialize)]
    struct Out {
        #[serde(with = "serde_bytes")]
        state: Vec<u8>,
        version: u32,
        #[serde(with = "serde_bytes")]
        value: Vec<u8>,
        devices: usize,
    }
    let auditors = auditors_from_js(auditors)?;
    let (verifier, _, mut state) = client(
        log_public_key,
        vrf_public_key,
        &auditors,
        state,
        Recency::Window(REASONABLE_MONITORING_WINDOW_MS),
    )?;
    let (request, outcome) = read_response(request, response)?;
    let KtQuery::Search {
        request: search, ..
    } = request.query
    else {
        return Err(bad_arg("not a search"));
    };
    let KtOutcome::Ok(answer) = outcome else {
        return Err(bad_arg("the response is not an answer"));
    };
    let KtAnswer::Search { devices, response } = *answer else {
        return Err(bad_arg("not a search answer"));
    };
    let found = verifier
        .verify_search(&mut state, &search, &response, count(now, "now")?)
        .map_err(throw_verify)?;
    let devices = match devices {
        KtDevices::None => 0,
        KtDevices::One { .. } => 1,
        KtDevices::All { entries } => {
            verify_device_list(&found.value, &entries)
                .map_err(|e| JsError::new(&format!("kt/verify: {e:?}")))?;
            entries.len()
        }
    };
    to_js(&Out {
        state: state.to_bytes().map_err(throw_verify)?,
        version: found.version,
        value: found.value,
        devices,
    })
}

/// Verifies a `KtDistinguished` answer as a client would, recent meaning
/// within `windowMs` of the rightmost entry. Returns `{ state, found }`.
#[wasm_bindgen(js_name = verifyDistinguished)]
#[allow(clippy::too_many_arguments)]
pub fn verify_distinguished(
    log_public_key: &[u8],
    vrf_public_key: &[u8],
    auditors: JsValue,
    state: &[u8],
    request: &[u8],
    response: &[u8],
    window_ms: f64,
    now: f64,
) -> Result<JsValue, JsError> {
    #[derive(Serialize)]
    struct Out {
        #[serde(with = "serde_bytes")]
        state: Vec<u8>,
        found: Vec<u64>,
    }
    let auditors = auditors_from_js(auditors)?;
    let (verifier, _, mut state) = client(
        log_public_key,
        vrf_public_key,
        &auditors,
        state,
        Recency::Window(count(window_ms, "windowMs")?),
    )?;
    let (request, outcome) = read_response(request, response)?;
    let KtQuery::Distinguished { request } = request.query else {
        return Err(bad_arg("not a distinguished walk"));
    };
    let KtOutcome::Ok(answer) = outcome else {
        return Err(bad_arg("the response is not an answer"));
    };
    let KtAnswer::Distinguished(response) = *answer else {
        return Err(bad_arg("not a distinguished answer"));
    };
    let found = verifier
        .verify_distinguished(&mut state, &request, &response, count(now, "now")?)
        .map_err(throw_verify)?;
    to_js(&Out {
        state: state.to_bytes().map_err(throw_verify)?,
        found,
    })
}

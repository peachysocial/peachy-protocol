// SPDX-License-Identifier: MIT
//! Your own account: self-monitoring (docs/transparency.md §Your own account).
//!
//! Every device of an account is the owner of its account label, its handle
//! labels and its phone label, and runs the draft's owner algorithm (draft
//! §8.3) over them. Per label, one pass is:
//!
//! 1. `init` (`KtOwnerInit`), once: start monitoring at the rightmost
//!    distinguished entry this client verified;
//! 2. `fetch`: a fixed-version search for each version the owner has not
//!    judged yet (the account label's with the full device list), so a device
//!    added and removed between two checks is still seen;
//! 3. `update` (`KtUpdate` with no values): learn every version created since
//!    the last one, each placed after everything already monitored; then
//!    `fetch` again for those;
//! 4. `monitor` (`KtOwnerMonitor`) until caught up with the rightmost
//!    distinguished entry. A response that verifies nothing new while not
//!    caught up means the log holds a version the owner was not told of: the
//!    pass learns once more, and a second time is a `log_fault`.
//!
//! The doors go one request at a time: every answer moves the view, and the
//! next request must advertise the size it moved to. A pass ends when every
//! label is done; the next [`crate::Client::kt_self_check_request`] starts a
//! new one. A version learned and not yet judged stays queued across passes
//! until an answer judges it: a pass that ends early, a head applied between
//! a request and its answer, or a second answer to one request never drops
//! one.
//!
//! An answer that says nothing (`not_found`, or a search that holds back the
//! device list it was asked for) is a `log_fault`, unless this device's own
//! records show the gate it sent is honestly shut there
//! (docs/transparency.md §Your own account, "An answer that says nothing"): a
//! version from before this device's own entry, a released handle someone
//! else took, a value this device already judged as not opening that gate.

use peachy_keytrans::profile::params::DAY_MS;
use peachy_keytrans::profile::proof_bundle::verify_device_list;
use peachy_keytrans::profile::rpc::{KtAnswer, KtDeviceAsk, KtDevices, KtGate, KtQuery, KtRequest};
use peachy_keytrans::profile::{AccountValue, DeviceEntry, Label, MappingValue};
use peachy_keytrans::verify::{ClientState, OwnerState};
use peachy_keytrans::wire::{OwnerInitRequest, SearchRequest};
use serde::{Deserialize, Serialize};

use super::store::{KtStore, PeerDevice, PhoneAbsent, RemovedListed, RemovedSeen, SelfRecord};
use super::{
    b64, hex, label_bytes, open_response, parse_request, request_bytes, unb64, unhex, Finding,
    KtConfig, Opened, Report,
};
use crate::error::{Error, Result};
use base64::Engine;

/// What the device knows of its own account, from its own session: the
/// facts the self-check judges the log against.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SelfInput {
    /// The handles this account holds now.
    handles: Vec<String>,
    /// Handles it gave up, and when: the log must stop naming this account
    /// for each within a day.
    released_handles: Vec<Released>,
    /// The phone label's 32-byte blind index, hex or base64, when the
    /// account has a number: the `ownLookup` contact discovery sealed to this
    /// device (docs/transparency.md §The phone label), never one the API named.
    phone_lookup: Option<String>,
    /// The server's device list for this account: the approval evidence and
    /// the platform of each device. Revoked rows too, with their approval:
    /// a device added and removed between two checks is still in a version
    /// the walk judges, and its row is the only evidence of who added it.
    /// Extra fields of a row (such as `revoked`) are ignored.
    devices: Vec<Listed>,
    /// The server lists this device as live.
    server_lists_self_live: bool,
    /// How this device was signed out, if it was: `"claim_sole_device"` or
    /// `"pin_restore"`.
    signed_out_by: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Released {
    handle: String,
    released_at_ms: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Listed {
    device_id: String,
    approved_by_device_id: String,
    /// Base64.
    approval_signature: String,
    platform: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Exchange {
    /// Base64 of the request [`crate::Client::kt_self_check_request`] gave.
    request: String,
    /// Base64 of the log's answer.
    response: String,
}

#[derive(Debug, Clone)]
enum Owned {
    Account,
    Handle {
        handle: String,
        released_at_ms: Option<u64>,
    },
    Phone,
}

#[derive(Debug, Clone)]
struct OwnedLabel {
    what: Owned,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    #[default]
    Init,
    Fetch,
    Update,
    Monitor,
    Done,
}

/// How long the owner's check may go without a pass that verified, while
/// heads verify, before that is a `log_fault` of its own
/// (docs/transparency.md §Your own account, "A check that cannot finish").
pub(crate) const OWNER_CHECK_STALE_MS: u64 = 2 * DAY_MS;

/// What the owner judged at one version of one of its labels: whether the
/// gate its own requests carry for that label opens there (for the account
/// label, the account key it holds, or with none held this device's own
/// entry; for a handle or the phone label, this account as the actor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Judged {
    version: u32,
    opens: bool,
}

/// How many judged versions a label keeps: the gate is judged at a version
/// and the one before it, and an update at the one after the greatest.
const MAX_JUDGED: usize = 4;

/// Where a label's pass stands (`progress/<label hex>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Progress {
    phase: Phase,
    /// Versions to fetch and judge, in order. Kept across passes: a version
    /// leaves only when an answer judged it.
    fetch: Vec<u32>,
    /// This pass has asked for updates.
    learned: bool,
    /// Monitoring stalled once this pass.
    stuck: u32,
    /// This pass has judged the label's greatest version.
    judged_latest: bool,
    /// A fetch this pass ended with nothing decided (a head applied between
    /// the request and its answer, say), and was asked again.
    retried: bool,
    /// This pass ended this label on a fault, or with a version unjudged.
    faulted: bool,
    /// This pass's monitoring caught up with the rightmost distinguished
    /// entry.
    caught_up: bool,
    /// Versions an answer withheld this pass (a log fault each): fetched
    /// again first in the next pass, not again in this one.
    deferred: Vec<u32>,
    /// Kept across passes: what was judged at the label's latest versions.
    judged: Vec<Judged>,
    /// Kept across passes: the greatest version when `OwnerInit` opened for
    /// a handle or the phone label. Its gate is the one a search of that
    /// version carries, judged at the same two versions.
    init_opened: Option<u32>,
    /// The label's greatest version the owner knew when this pass began:
    /// every version at or below it was learned in an earlier pass.
    started_at: Option<u32>,
}

impl Progress {
    /// A new pass, keeping what outlives one.
    fn next_pass(&self, phase: Phase) -> Progress {
        let mut fetch = self.deferred.clone();
        for version in &self.fetch {
            if !fetch.contains(version) {
                fetch.push(*version);
            }
        }
        Progress {
            phase,
            fetch,
            judged: self.judged.clone(),
            init_opened: self.init_opened,
            ..Progress::default()
        }
    }

    /// A version an answer withheld: a fault this pass, asked for again in
    /// the next.
    fn defer(&mut self, version: u32) {
        self.fetch.retain(|v| *v != version);
        if !self.deferred.contains(&version) {
            self.deferred.push(version);
        }
        self.faulted = true;
    }

    fn queue(&mut self, version: u32) {
        if !self.fetch.contains(&version) {
            self.fetch.push(version);
        }
    }

    fn opened_at(&self, version: u32) -> Option<bool> {
        self.judged
            .iter()
            .find(|j| j.version == version)
            .map(|j| j.opens)
    }

    fn note_judged(&mut self, version: u32, opens: Option<bool>) {
        let Some(opens) = opens else {
            return;
        };
        self.judged.retain(|j| j.version != version);
        self.judged.push(Judged { version, opens });
        self.judged.sort_by_key(|j| j.version);
        let extra = self.judged.len().saturating_sub(MAX_JUDGED);
        self.judged.drain(..extra);
    }

    /// Whether a gate this label's requests carry, judged at `version` and
    /// the version before it, opens on what this device has judged.
    fn gate_opens_at(&self, version: u32) -> bool {
        self.init_opened == Some(version)
            || self.opened_at(version) == Some(true)
            || version
                .checked_sub(1)
                .is_some_and(|before| self.opened_at(before) == Some(true))
    }
}

/// One label's pass, as loaded.
struct Pass {
    label: OwnedLabel,
    progress: Progress,
    owner: Option<OwnerState>,
}

/// Moves a pass past phases that have nothing to ask.
fn settle(progress: &mut Progress, owner: Option<&OwnerState>) {
    loop {
        match progress.phase {
            Phase::Fetch | Phase::Update | Phase::Monitor if owner.is_none() => {
                *progress = Progress::default();
                return;
            }
            Phase::Fetch if progress.fetch.is_empty() => {
                progress.phase = if progress.learned {
                    Phase::Monitor
                } else {
                    Phase::Update
                };
            }
            Phase::Monitor if owner.and_then(OwnerState::greatest).is_none() => {
                progress.phase = Phase::Done;
            }
            _ => return,
        }
    }
}

impl crate::Client {
    /// The next request of this account's self-check
    /// (docs/transparency.md §Your own account), as JSON, for the facts in
    /// `input_json`:
    ///
    /// ```json
    /// {"handles": ["ada"], "releasedHandles": [{"handle": "old", "releasedAtMs": 0}],
    ///  "phoneLookup": "<hex|b64>", "serverListsSelfLive": true,
    ///  "signedOutBy": null | "claim_sole_device" | "pin_restore",
    ///  "devices": [{"deviceId": "…", "approvedByDeviceId": "…",
    ///               "approvalSignature": "<b64>", "platform": "ios",
    ///               "revoked": false}]}
    /// ```
    ///
    /// `devices` holds every row the server lists for the account, revoked
    /// ones included, each with its approval.
    ///
    /// Returns `{"ready": bool, "requests": [{"rpc": "KtSearch", "request":
    /// "<b64>"}]}`: send each to the named rpc and hand the answers to
    /// [`Self::kt_apply_self_check`]. At most one request today (each answer
    /// moves the view the next request advertises). No requests: nothing to
    /// ask until a head is verified.
    pub fn kt_self_check_request(&self, input_json: &str) -> Result<String> {
        let (_, store) = self.kt_on()?;
        let input = parse_input(input_json)?;
        let ready = store.self_record()?.ready;
        let state = store.client_state()?;
        let mut requests = Vec::new();
        if state.view.is_some() && !state.distinguished.is_empty() {
            let passes = self.kt_passes(&store, &input)?;
            if let Some(pass) = passes.iter().find(|p| p.progress.phase != Phase::Done) {
                let request = self.kt_owner_request(&state, pass)?;
                requests.push(serde_json::json!({
                    "rpc": peachy_keytrans::profile::rpc::KtRpc::of(request.op()).name(),
                    "request": b64(&request_bytes(&request)?),
                }));
            }
        }
        Ok(serde_json::json!({ "ready": ready, "requests": requests }).to_string())
    }

    /// Verify the answers to [`Self::kt_self_check_request`]
    /// (`exchange_json`: `[{"request": "<b64>", "response": "<b64>"}]`) and
    /// return the outcome, with only its new findings
    /// (docs/transparency.md §Your own account, its table):
    ///
    /// ```json
    /// {"outcome": "ok" | "not_ready" | "log_fault" | "need_auditor_key" |
    ///             "unsupported_config" | "retry",
    ///  "ready": true, "done": false,
    ///  "findings": [{"kind": "unrecognized_device", "atMs": 0,
    ///                "deviceId": "…", "deviceKey": "<standard base64>",
    ///                "platform": "android", "version": 4}]}
    /// ```
    ///
    /// An `unrecognized_device` is a sibling that was not in the account
    /// when this device joined it (the first verified set holding this
    /// device's own entry), that is not on this device's approval chain,
    /// and whose approval does not verify under a device it recognizes and
    /// has not removed; or a device this account removed, still in the
    /// latest set a day after this device first found it there. It is
    /// reported once per device id and key, whatever the version (`version`
    /// says where it was first seen). Before this device's own entry is in
    /// the log, while the server lists it live, no device is reported.
    ///
    /// `retry`: an answer decided nothing (a head applied between the
    /// request and its answer); ask again. The version stays queued.
    ///
    /// Kinds: `unrecognized_device`, `foreign_account_key`,
    /// `account_started_over`, `self_missing`, `handle_mismatch` (with
    /// `handle`), `phone_mismatch`, `log_fault`. Each is reported once
    /// (`log_fault` each time it happens); none before `ready`. A
    /// `not_found`, or a search that holds back the device list it was
    /// asked for, is a `log_fault` unless this device's own records show the
    /// gate honestly shut (docs/transparency.md §Your own account, "An answer
    /// that says nothing"). `done`: stop asking for now (the pass ended, or
    /// the log is not ready).
    pub fn kt_apply_self_check(&mut self, input_json: &str, exchange_json: &str) -> Result<String> {
        self.synced(|client| {
            let answer = client.kt_apply_self_check_now(input_json, exchange_json)?;
            client.kt_findings_counted(Some(&answer))?;
            Ok(answer)
        })
    }

    fn kt_apply_self_check_now(&self, input_json: &str, exchange_json: &str) -> Result<String> {
        let (config, store) = self.kt_on()?;
        let input = parse_input(input_json)?;
        let exchanges: Vec<Exchange> = serde_json::from_str(exchange_json)
            .map_err(|err| Error::invalid(format!("self-check exchange: {err}")))?;
        let mut record = store.self_record()?;
        let mut report = Report::new(record.ready);
        let mut passes = self.kt_passes(&store, &input)?;
        if !passes.iter().any(|p| matches!(p.label.what, Owned::Phone)) {
            // No index held (none yet, or the number is changing): no phone
            // label is watched, and nothing about one is kept
            // (docs/transparency.md §Your own account, "No index yet is not
            // ready").
            forget_phone_absent(&mut record);
        }
        let mut outcome = "ok";
        let mut stop = false;
        for exchange in exchanges {
            let request_raw =
                unb64(&exchange.request).ok_or_else(|| Error::invalid("request is not base64"))?;
            let response = unb64(&exchange.response)
                .ok_or_else(|| Error::invalid("response is not base64"))?;
            let request = parse_request(&request_raw)?;
            let Some(pass) = request
                .query
                .label()
                .and_then(|label| passes.iter_mut().find(|p| p.label.bytes == label))
            else {
                continue;
            };
            let step = OwnerStep {
                config: &config,
                store: &store,
                input: &input,
            };
            match self.kt_owner_apply(&step, pass, &request, &response, &mut record, &mut report)? {
                "ok" => {}
                quiet @ ("not_ready" | "unsupported_config") => {
                    outcome = quiet;
                    stop = true;
                }
                other => outcome = other,
            }
            settle(&mut pass.progress, pass.owner.as_ref());
        }
        if record.ready && record.evidence_at_ms.is_none() {
            // Its own account label verified: the log holds the account.
            record.evidence_at_ms = Some(self.kt_now());
        }
        // A handle no longer held keeps no absence record.
        let held: Vec<String> = passes
            .iter()
            .filter(|p| {
                matches!(
                    p.label.what,
                    Owned::Handle {
                        released_at_ms: None,
                        ..
                    }
                )
            })
            .map(|p| hex(&p.label.bytes))
            .collect();
        record.handle_absent.retain(|a| held.contains(&a.label));
        // A pass that verified every label, the account's monitoring caught
        // up, ends a check that could not finish (`kt_owner_stale`).
        let verified = passes.iter().all(|p| {
            p.progress.phase == Phase::Done
                && !p.progress.faulted
                && (p.progress.caught_up || !matches!(p.label.what, Owned::Account))
        });
        if verified {
            record.checked_at_ms = Some(self.kt_now());
        }
        // Every label's, not only the ones answered: a new pass starts every
        // label at once, and must be kept as started.
        for pass in &passes {
            store.put_progress(&pass.label.bytes, &pass.progress)?;
        }
        store.put_self_record(&record)?;
        let done = stop || passes.iter().all(|p| p.progress.phase == Phase::Done);
        Ok(serde_json::json!({
            "outcome": outcome,
            "ready": report.ready,
            "done": done,
            "findings": report.findings,
        })
        .to_string())
    }

    /// This account's labels, in the order a pass checks them.
    fn kt_owned_labels(&self, input: &SelfInput) -> Result<Vec<OwnedLabel>> {
        let mut labels = vec![OwnedLabel {
            what: Owned::Account,
            bytes: label_bytes(&Label::account(self.kt_own_actor()?))?,
        }];
        let held = input.handles.iter().map(|h| (h, None));
        let released = input
            .released_handles
            .iter()
            .map(|r| (&r.handle, Some(r.released_at_ms)));
        for (handle, released_at_ms) in held.chain(released) {
            let Ok(label) = Label::handle(handle) else {
                continue;
            };
            let bytes = label_bytes(&label)?;
            if labels.iter().any(|l| l.bytes == bytes) {
                continue;
            }
            labels.push(OwnedLabel {
                what: Owned::Handle {
                    handle: handle.clone(),
                    released_at_ms,
                },
                bytes,
            });
        }
        if let Some(lookup) = input.phone_lookup.as_deref().and_then(super::key32) {
            labels.push(OwnedLabel {
                what: Owned::Phone,
                bytes: label_bytes(&Label::phone(lookup))?,
            });
        }
        Ok(labels)
    }

    /// Every label's pass, settled; a new pass for every label when the last
    /// one ended.
    fn kt_passes(&self, store: &KtStore<'_>, input: &SelfInput) -> Result<Vec<Pass>> {
        let mut passes = Vec::new();
        for label in self.kt_owned_labels(input)? {
            let owner = store.owner(&label.bytes)?;
            let mut progress: Progress = store.progress(&label.bytes)?;
            settle(&mut progress, owner.as_ref());
            passes.push(Pass {
                label,
                progress,
                owner,
            });
        }
        if passes.iter().all(|p| p.progress.phase == Phase::Done) {
            for pass in &mut passes {
                // Versions a pass left unjudged are fetched first.
                let unjudged = pass.progress.fetch.is_empty() && pass.progress.deferred.is_empty();
                let phase = match (&pass.owner, unjudged) {
                    (None, _) => Phase::Init,
                    (Some(_), true) => Phase::Update,
                    (Some(_), false) => Phase::Fetch,
                };
                pass.progress = pass.progress.next_pass(phase);
                pass.progress.started_at = pass.owner.as_ref().and_then(OwnerState::greatest);
                settle(&mut pass.progress, pass.owner.as_ref());
            }
        }
        Ok(passes)
    }

    /// The gate for a request about one of this account's own labels. A
    /// search of the account label signs, so the full device list comes
    /// back; so does a search of the phone label, which a signature by one of
    /// the account's own devices opens whether or not the account lets
    /// itself be found by number (docs/transparency.md §The search gates).
    fn kt_owner_gate(&self, label: &OwnedLabel, query: &KtQuery) -> Result<KtGate> {
        let search = matches!(query, KtQuery::Search { .. });
        match label.what {
            Owned::Account => self.kt_account_gate(query, search),
            Owned::Phone if search => self.kt_account_gate(query, true),
            Owned::Handle { .. } | Owned::Phone => Ok(KtGate::Actor {
                actor_id: self.kt_own_actor()?,
            }),
        }
    }

    fn kt_owner_request(&self, state: &ClientState, pass: &Pass) -> Result<KtRequest> {
        let label = pass.label.bytes.clone();
        let account = matches!(pass.label.what, Owned::Account);
        let query = match (pass.progress.phase, pass.owner.as_ref()) {
            (Phase::Init, _) => KtQuery::OwnerInit {
                request: OwnerInitRequest {
                    last: state.last(),
                    label,
                    start: state
                        .distinguished
                        .last()
                        .map(|d| d.position)
                        .ok_or_else(|| Error::invalid("no distinguished entry yet"))?,
                },
            },
            (Phase::Fetch, Some(_)) => KtQuery::Search {
                request: SearchRequest {
                    last: state.last(),
                    label,
                    version: pass.progress.fetch.first().copied(),
                },
                devices: if account {
                    KtDeviceAsk::All
                } else {
                    KtDeviceAsk::None
                },
            },
            (Phase::Update, Some(owner)) => KtQuery::Update {
                request: owner.update_request(state, Vec::new()),
            },
            (Phase::Monitor, Some(owner)) => {
                let request = owner.monitor_request(state);
                let known = owner
                    .greatest()
                    .and_then(|g| owner.versions.get(g))
                    .ok_or_else(|| Error::invalid("monitoring a label with no version"))?;
                let gate = KtGate::CommitmentIndex {
                    version: known.version,
                    index: known.vrf_output,
                };
                return Ok(KtRequest::new(KtQuery::OwnerMonitor { request }, gate));
            }
            _ => return Err(Error::invalid("nothing to ask for that label")),
        };
        let gate = self.kt_owner_gate(&pass.label, &query)?;
        Ok(KtRequest::new(query, gate))
    }

    /// One answer of the self-check: verifies it, moves the label's pass on
    /// and judges what it shows. Returns the outcome.
    fn kt_owner_apply(
        &self,
        step: &OwnerStep<'_>,
        pass: &mut Pass,
        request: &KtRequest,
        response: &[u8],
        record: &mut SelfRecord,
        report: &mut Report,
    ) -> Result<&'static str> {
        let expected = match pass.progress.phase {
            Phase::Init => matches!(request.query, KtQuery::OwnerInit { .. }),
            Phase::Fetch => match &request.query {
                // An answer about a version no longer queued (a second answer
                // to one request, say) is one this pass has moved past.
                KtQuery::Search { request: asked, .. } => asked
                    .version
                    .is_some_and(|v| pass.progress.fetch.contains(&v)),
                _ => false,
            },
            Phase::Update => matches!(request.query, KtQuery::Update { .. }),
            Phase::Monitor => matches!(request.query, KtQuery::OwnerMonitor { .. }),
            Phase::Done => false,
        };
        if !expected {
            // An answer to a request this pass has moved past.
            return Ok("ok");
        }
        let answer = match open_response(response, request)? {
            Opened::Answer(answer) => answer,
            Opened::Quiet("not_found") => {
                return self.kt_owner_refused(step, pass, request, response, record, report);
            }
            Opened::Quiet(outcome) => return Ok(outcome),
        };
        let store = step.store;
        let verifier = &step.config.verifier;
        let mut state = store.client_state()?;
        let before = state.clone();
        let now = self.kt_now();
        let fail =
            |this: &Self, err: &peachy_keytrans::verify::VerifyError, report: &mut Report| {
                this.kt_failed(store, &before, report, "owner", err, response)
            };
        let account = matches!(pass.label.what, Owned::Account);
        match (&request.query, *answer) {
            (KtQuery::OwnerInit { request: asked }, KtAnswer::OwnerInit(answered)) => {
                match verifier.verify_owner_init(&mut state, asked, &answered, now) {
                    Ok(owner) => {
                        store.put_owner(&owner)?;
                        store.put_client_state(&state)?;
                        if account && !record.ready {
                            record.ready = true;
                            report.ready = true;
                        }
                        match &pass.label.what {
                            // The label is there: whatever it maps to is
                            // judged from here on, version by version.
                            Owned::Phone => forget_phone_absent(record),
                            Owned::Handle { handle, .. } => {
                                forget_handle_absent(record, &pass.label, handle);
                            }
                            Owned::Account => {}
                        }
                        let greatest = owner.greatest();
                        let mut progress = pass.progress.next_pass(Phase::Fetch);
                        if let Some(greatest) = greatest {
                            progress.queue(greatest);
                        }
                        if !account {
                            progress.init_opened = greatest;
                        }
                        pass.progress = progress;
                        pass.owner = Some(owner);
                    }
                    Err(err) => {
                        pass.progress.phase = Phase::Done;
                        pass.progress.faulted = true;
                        return fail(self, &err, report);
                    }
                }
            }
            (
                KtQuery::Search { request: asked, .. },
                KtAnswer::Search {
                    devices,
                    response: answered,
                },
            ) => match verifier.verify_search(&mut state, asked, &answered, now) {
                Ok(found) => {
                    store.put_client_state(&state)?;
                    pass.progress.fetch.retain(|v| *v != found.version);
                    let entries = match devices {
                        KtDevices::All { entries } => Some(entries),
                        _ => None,
                    };
                    let latest =
                        pass.owner.as_ref().and_then(OwnerState::greatest) == Some(found.version);
                    if account && entries.is_none() {
                        // The gate this search carried grants the list, and
                        // an honest log holds one for every live value
                        // (docs/transparency.md §Your own account, "An answer
                        // that says nothing"): the key is judged, the
                        // devices wait for an answer that shows them.
                        let shown = Shown {
                            version: found.version,
                            value: &found.value,
                            entries: None,
                            latest: false,
                            known_before: None,
                        };
                        let opens = self.kt_judge(step, &pass.label, &shown, record, report)?;
                        pass.progress.note_judged(found.version, opens);
                        pass.progress.defer(found.version);
                        return self.kt_fault(
                            store,
                            &before,
                            report,
                            "owner",
                            "a search of this account's own label held back its device list",
                            response,
                        );
                    }
                    pass.progress.judged_latest |= latest;
                    let shown = Shown {
                        version: found.version,
                        value: &found.value,
                        entries: entries.as_deref(),
                        latest,
                        known_before: pass.progress.started_at,
                    };
                    let opens = self.kt_judge(step, &pass.label, &shown, record, report)?;
                    pass.progress.note_judged(found.version, opens);
                }
                Err(err) => {
                    let outcome = fail(self, &err, report)?;
                    // The version stays queued. Nothing decided (a head
                    // applied between the request and its answer): asked
                    // again once this pass, then left for the next.
                    if outcome == "retry" && !pass.progress.retried {
                        pass.progress.retried = true;
                    } else {
                        pass.progress.phase = Phase::Done;
                        pass.progress.faulted = true;
                    }
                    return Ok(outcome);
                }
            },
            (KtQuery::Update { request: asked }, KtAnswer::Update(answered)) => {
                let Some(mut owner) = pass.owner.clone() else {
                    return Ok("ok");
                };
                let mut asked = asked.clone();
                let mut created = Vec::new();
                for one in &answered {
                    match verifier.verify_update(&mut state, &mut owner, &asked, one, now) {
                        Ok(result) => created.extend(result.created),
                        Err(err) => {
                            pass.progress.phase = Phase::Done;
                            pass.progress.faulted = true;
                            return fail(self, &err, report);
                        }
                    }
                    asked = owner.follow_on_request(&state, &asked, one);
                }
                store.put_owner(&owner)?;
                store.put_client_state(&state)?;
                pass.progress.learned = true;
                pass.progress.phase = Phase::Fetch;
                let greatest = owner.greatest();
                pass.owner = Some(owner);
                if created.is_empty() && !pass.progress.judged_latest {
                    if let Some(greatest) = greatest.filter(|g| !pass.progress.deferred.contains(g))
                    {
                        // Nothing new: the greatest version is judged again,
                        // once per pass, so this device missing from it
                        // counts each pass (docs/transparency.md §Your own account:
                        // twice in a row is a log fault), and a released handle
                        // still naming this account is caught once its day is
                        // up.
                        pass.progress.queue(greatest);
                    }
                }
                for (version, value) in created {
                    let latest = greatest == Some(version);
                    if account {
                        // Its key judged now, from the value the update
                        // proved; its device list with the fetch that
                        // follows, which keeps it queued until it answers.
                        let shown = Shown {
                            version,
                            value: &value,
                            entries: None,
                            latest: false,
                            known_before: None,
                        };
                        let opens = self.kt_judge(step, &pass.label, &shown, record, report)?;
                        pass.progress.note_judged(version, opens);
                        pass.progress.queue(version);
                    } else {
                        pass.progress.judged_latest |= latest;
                        let shown = Shown {
                            version,
                            value: &value,
                            entries: None,
                            latest,
                            known_before: None,
                        };
                        let opens = self.kt_judge(step, &pass.label, &shown, record, report)?;
                        pass.progress.note_judged(version, opens);
                    }
                }
            }
            (KtQuery::OwnerMonitor { request: asked }, KtAnswer::OwnerMonitor(answered)) => {
                let Some(mut owner) = pass.owner.clone() else {
                    return Ok("ok");
                };
                match verifier.verify_owner_monitor(&mut state, &mut owner, asked, &answered, now) {
                    Ok(result) => {
                        store.put_owner(&owner)?;
                        store.put_client_state(&state)?;
                        pass.owner = Some(owner);
                        if result.caught_up {
                            pass.progress.phase = Phase::Done;
                            pass.progress.caught_up = true;
                        } else if result.verified.is_empty() {
                            if pass.progress.stuck == 0 {
                                pass.progress.stuck = 1;
                                pass.progress.learned = false;
                                pass.progress.phase = Phase::Update;
                            } else {
                                // The log holds a version it does not hand
                                // its owner.
                                pass.progress.phase = Phase::Done;
                                pass.progress.faulted = true;
                                report.finding(Finding::at("log_fault", now));
                                return Ok("log_fault");
                            }
                        }
                    }
                    Err(err) => {
                        pass.progress.phase = Phase::Done;
                        pass.progress.faulted = true;
                        return fail(self, &err, report);
                    }
                }
            }
            _ => return Err(Error::invalid("the log answered another operation")),
        }
        Ok("ok")
    }

    /// The log answered `not_found` to one of the self-check's requests
    /// (docs/transparency.md §Your own account, "An answer that says nothing").
    /// The gates answer a refused request and an absent label alike, and
    /// after `OwnerInit` every gate the owner sends is judged at versions it
    /// verified itself, so an honest log refuses one only where this
    /// device's own records say the gate is shut: a version from before this
    /// device's own entry, an address whose version asked and the one before
    /// it were judged as mapping elsewhere, a value already judged as not
    /// opening it. Where the records cannot tell yet (this device's own
    /// entry not seen, the server saying it is not live) nothing is said
    /// and nothing is verified: the version is asked again. Anything else
    /// is a `log_fault`, and the version it was about stays queued.
    fn kt_owner_refused(
        &self,
        step: &OwnerStep<'_>,
        pass: &mut Pass,
        request: &KtRequest,
        response: &[u8],
        record: &mut SelfRecord,
        report: &mut Report,
    ) -> Result<&'static str> {
        let state = step.store.client_state()?;
        let withheld = |this: &Self, pass: &mut Pass, report: &mut Report, why: &str| {
            pass.progress.phase = Phase::Done;
            pass.progress.faulted = true;
            this.kt_fault(step.store, &state, report, "owner", why, response)
        };
        match pass.progress.phase {
            Phase::Init => {
                // The label is not in the log, or not this account's: nothing
                // to monitor yet. For the account label that is the state
                // before it is logged (only a check that cannot finish says
                // more, `kt_owner_stale`). For the phone label and a held
                // handle, once the account label is verified, it starts the
                // two-checks rule.
                pass.progress.phase = Phase::Done;
                match &pass.label.what {
                    Owned::Account => pass.progress.faulted = true,
                    Owned::Phone => self.kt_phone_absent(&pass.label, record, report),
                    Owned::Handle {
                        handle,
                        released_at_ms: None,
                    } => self.kt_handle_absent(&pass.label, handle, record, report),
                    Owned::Handle { .. } => {}
                }
                Ok("ok")
            }
            Phase::Fetch => {
                let KtQuery::Search { request: asked, .. } = &request.query else {
                    return Ok("ok");
                };
                let Some(version) = asked.version else {
                    return Ok("ok");
                };
                let latest = pass.owner.as_ref().and_then(OwnerState::greatest) == Some(version);
                let honest = |pass: &mut Pass| {
                    pass.progress.fetch.retain(|v| *v != version);
                    pass.progress.judged_latest |= latest;
                };
                let live = step.input.server_lists_self_live;
                match &pass.label.what {
                    Owned::Account => {
                        // Signed by this device: refused only where this
                        // device is in neither the version asked nor the one
                        // before it.
                        let joined_at = record
                            .joined_version
                            .or_else(|| record.joined.as_ref().map(|_| 0));
                        // What the gate is at this version, as far as this
                        // device can tell: a held account key opens it
                        // whether or not this device is listed.
                        let opens = Some(self.held_account_identity().is_some());
                        if joined_at.is_some_and(|joined| version < joined) {
                            // Before this device's own entry: nothing in it
                            // is this device's to judge.
                            honest(pass);
                            pass.progress.note_judged(version, opens);
                            Ok("ok")
                        } else if joined_at.is_none() || !live {
                            // Its own entry not seen yet, or the server says
                            // this device is not live while it still answers
                            // it: nothing to say from the answer, and nothing
                            // verified either. Asked again next pass; a check
                            // that cannot finish says so (`kt_owner_stale`).
                            pass.progress.defer(version);
                            pass.progress.note_judged(version, opens);
                            Ok("ok")
                        } else if latest {
                            // Counted toward `self_missing`, as a set that
                            // shows this device absent is.
                            honest(pass);
                            pass.progress.note_judged(version, opens);
                            Ok(self.kt_self_missing(version, record, report))
                        } else {
                            // Absent from two versions in a row after it
                            // joined, while listed live: the second
                            // consecutive `self_missing`. The versions after
                            // it are still fetched this pass.
                            pass.progress.defer(version);
                            self.kt_fault(
                                step.store,
                                &state,
                                report,
                                "owner",
                                "a version of this account's own label withheld from this device",
                                response,
                            )
                        }
                    }
                    // A search of the phone label is signed by this device,
                    // and opens only while it is in its account's latest
                    // logged sets: not while it is missing from them (counted
                    // there), and not before its own entry or while the
                    // server says it is not live, where nothing is verified
                    // and the version is asked for again next pass.
                    Owned::Phone if record.self_missing > 0 => {
                        honest(pass);
                        Ok("ok")
                    }
                    Owned::Phone if record.joined.is_none() || !live => {
                        pass.progress.defer(version);
                        Ok("ok")
                    }
                    _ => {
                        if pass.progress.gate_opens_at(version) {
                            withheld(
                                self,
                                pass,
                                report,
                                "a version of this account's own address withheld from it",
                            )
                        } else {
                            // Already judged as mapping elsewhere at both:
                            // reported then.
                            honest(pass);
                            Ok("ok")
                        }
                    }
                }
            }
            Phase::Update => {
                // Judged at the version after the greatest and the greatest.
                let greatest = pass.owner.as_ref().and_then(OwnerState::greatest);
                let shut = greatest.is_some_and(|g| pass.progress.opened_at(g) == Some(false));
                if shut {
                    pass.progress.learned = true;
                    pass.progress.phase = Phase::Monitor;
                    Ok("ok")
                } else {
                    withheld(
                        self,
                        pass,
                        report,
                        "updates to this account's own label withheld",
                    )
                }
            }
            // A commitment index only a verified answer gave: never shut.
            Phase::Monitor => withheld(self, pass, report, "owner monitoring refused"),
            Phase::Done => Ok("ok"),
        }
    }

    /// This device absent from its own account's latest set, while the
    /// server lists it live: counted, and a log fault the second time in a
    /// row (docs/transparency.md §Your own account).
    fn kt_self_missing(
        &self,
        version: u32,
        record: &mut SelfRecord,
        report: &mut Report,
    ) -> &'static str {
        let now = self.kt_now();
        record.self_missing = record.self_missing.saturating_add(1);
        found_once(
            record,
            report,
            Finding {
                version: Some(version),
                ..Finding::at("self_missing", now)
            },
        );
        if record.self_missing >= 2 {
            report.finding(Finding::at("log_fault", now));
            return "log_fault";
        }
        "ok"
    }

    /// A check that cannot finish (docs/transparency.md §Your own account): once
    /// this device holds evidence its account is in the log (it verified
    /// its own account label, or its own proof), a verified head while no
    /// self-check pass has verified for [`OWNER_CHECK_STALE_MS`] is a
    /// `log_fault` with `"reason": "owner_check_stale"`, on every such head
    /// (the clients show it once per run); the next pass that verifies ends
    /// it. In every mode. The evidence is kept once held, so a later answer
    /// that drops the proof does not take it back. It needs no
    /// ready self-check, which is what a device the server keeps from its
    /// own label lacks. A device with no such evidence (a log that does not
    /// hold its account yet: empty, or before the backfill reaches it) says
    /// nothing. Called after a head verified.
    pub(super) fn kt_owner_stale(&self, store: &KtStore<'_>, report: &mut Report) -> Result<()> {
        let mut record = store.self_record()?;
        if !record.ready && record.evidence_at_ms.is_none() && store.own_proof()?.is_none() {
            return Ok(());
        }
        let now = self.kt_now();
        if record.evidence_at_ms.is_none() {
            record.evidence_at_ms = Some(now);
            store.put_self_record(&record)?;
        }
        let evidence_at = record.evidence_at_ms.unwrap_or(now);
        let since = record
            .checked_at_ms
            .map_or(evidence_at, |c| c.max(evidence_at));
        // Every verified head says it while it lasts; the clients show it
        // once per run.
        if now.saturating_sub(since) >= OWNER_CHECK_STALE_MS {
            report.finding_always(Finding {
                reason: Some("owner_check_stale"),
                ..Finding::at("log_fault", now)
            });
        }
        Ok(())
    }

    /// Judges one verified version of one of this account's labels against
    /// what the device knows (docs/transparency.md §Your own account, its table).
    /// Returns whether the gate this device's own requests carry for the
    /// label opens at that version, when it can tell: the account key it
    /// holds is the value's (with none held, its own entry is in the set
    /// shown); the value maps a handle or number to this account.
    fn kt_judge(
        &self,
        step: &OwnerStep<'_>,
        label: &OwnedLabel,
        shown: &Shown<'_>,
        record: &mut SelfRecord,
        report: &mut Report,
    ) -> Result<Option<bool>> {
        let now = self.kt_now();
        let version = shown.version;
        let found = |finding: Finding, record: &mut SelfRecord, report: &mut Report| {
            found_once(record, report, finding);
        };
        let fault = Finding::at("log_fault", now);
        let at = |kind: &'static str| Finding {
            version: Some(version),
            ..Finding::at(kind, now)
        };
        let me = self.identity();
        let own_actor = self.kt_own_actor()?;
        match &label.what {
            Owned::Account => {
                let value = match AccountValue::from_bytes(shown.value) {
                    Ok(value) => value,
                    Err(_) => {
                        found(fault, record, report);
                        return Ok(None);
                    }
                };
                let taken_over = if step.input.signed_out_by.is_some() {
                    "account_started_over"
                } else {
                    "foreign_account_key"
                };
                let account_key = match value {
                    AccountValue::Closed => {
                        found(at(taken_over), record, report);
                        return Ok(Some(false));
                    }
                    AccountValue::Live {
                        account_identity_key,
                        ..
                    } => account_identity_key,
                };
                let held = self.held_account_identity();
                if held.is_some_and(|held| held != account_key) {
                    found(at(taken_over), record, report);
                    return Ok(Some(false));
                }
                let Some(entries) = shown.entries else {
                    return Ok(held.map(|_| true));
                };
                let Ok(set) = verify_device_list(shown.value, entries) else {
                    found(fault, record, report);
                    return Ok(held.map(|_| true));
                };
                let mut own_present = false;
                let mut peer = step.store.peer(&me.actor_id)?.unwrap_or_default();
                // The owner's own monitoring answers from the head it
                // verified under, as a search does: the value is known as
                // of that head, and may speak against another account key.
                let taken = super::store::Taken {
                    now,
                    as_of_ms: step
                        .store
                        .client_state()?
                        .view
                        .as_ref()
                        .and_then(|view| view.frontier.last())
                        .map_or(0, |entry| entry.timestamp),
                    from_search: true,
                };
                let keep = shown.latest && peer.take(version, false, &account_key, taken);
                let mut siblings: Vec<(String, [u8; 32])> = Vec::new();
                for entry in set.entries() {
                    if !crate::verify_account_device(
                        &account_key,
                        &entry.device_key,
                        &entry.account_sig,
                    ) {
                        found(fault.clone(), record, report);
                        continue;
                    }
                    let id = String::from_utf8_lossy(&entry.device_id).into_owned();
                    if keep {
                        peer.add_device(&id, &entry.device_key);
                    }
                    if id == me.device_id && entry.device_key == me.device_key {
                        own_present = true;
                        continue;
                    }
                    siblings.push((id, entry.device_key));
                }
                if record.joined.is_none() && own_present {
                    record.joined = Some(self.kt_joined(&siblings));
                    record.joined_version = Some(version);
                }
                // Not joined yet, and about to be: this set is from before
                // this device's own entry reached the log, and the first set
                // that holds it says which devices it joined. Nothing in
                // this one is judged against a record not taken yet.
                let waiting = record.joined.is_none() && step.input.server_lists_self_live;
                let joined = record.joined.clone().unwrap_or_default();
                // A device this account removed: never an approver, and
                // never recognized in the latest set (docs/transparency.md
                // §Your own account, "What comes after").
                let forgotten: Vec<(String, [u8; 32])> = siblings
                    .iter()
                    .filter(|(id, key)| self.is_forgotten_own_device(id, key))
                    .cloned()
                    .collect();
                let is_forgotten =
                    |id: &str, key: &[u8; 32]| forgotten.iter().any(|(i, k)| i == id && k == key);
                let recognized =
                    self.kt_recognized(step.input, &siblings, &joined, &forgotten, shown.latest);
                // Where the log listed each removed device, and where it
                // stopped: one listed again after its departure is not the
                // device this account had, at any version (§7.2, "A removed
                // device").
                note_removed_seen(
                    record,
                    version,
                    shown.known_before,
                    &siblings,
                    &forgotten,
                    &|id: &str, key: &[u8]| self.is_forgotten_own_device(id, key),
                );
                let returned = |id: &str, key: &[u8; 32], record: &SelfRecord| {
                    is_forgotten(id, key)
                        && record.removed_seen.iter().any(|r| {
                            r.id == id && r.key == hex(key) && r.gone.is_some_and(|g| g < version)
                        })
                };
                if let Some(joined) = record.joined.as_mut() {
                    // Recognized once, recognized while it stays: a sibling
                    // whose approver is removed later has no key left in the
                    // set to verify its approval under.
                    for (id, key) in &siblings {
                        let key_hex = hex(key);
                        if recognized.contains(&(id.clone(), key.to_vec()))
                            && !is_forgotten(id, key)
                            && !joined.iter().any(|d| d.id == *id && d.key == key_hex)
                        {
                            joined.push(PeerDevice {
                                id: id.clone(),
                                key: key_hex,
                            });
                        }
                    }
                    if shown.latest {
                        joined.retain(|d| {
                            siblings.iter().any(|(id, key)| {
                                d.id == *id && d.key == hex(key) && !is_forgotten(id, key)
                            })
                        });
                    }
                }
                // A removed device's wait starts once and is not restarted by
                // a version that leaves it out: one listed in every other
                // latest version is named all the same.
                record.removed_listed.retain(|r| {
                    unhex(&r.key).is_some_and(|key| self.is_forgotten_own_device(&r.id, &key))
                });
                for (id, key) in siblings {
                    if waiting
                        || (recognized.contains(&(id.clone(), key.to_vec()))
                            && !returned(&id, &key, record))
                    {
                        continue;
                    }
                    if shown.latest && is_forgotten(&id, &key) {
                        // The removal can reach this device before the log's
                        // next version does: the first check that finds it
                        // still listed waits, and a check a day later names
                        // it.
                        let key_hex = hex(&key);
                        match record
                            .removed_listed
                            .iter()
                            .find(|r| r.id == id && r.key == key_hex)
                        {
                            None => {
                                record.removed_listed.push(RemovedListed {
                                    id: id.clone(),
                                    key: key_hex,
                                    since_ms: now,
                                });
                                continue;
                            }
                            Some(r) if now < r.since_ms.saturating_add(DAY_MS) => continue,
                            Some(_) => {}
                        }
                    }
                    let platform = step
                        .input
                        .devices
                        .iter()
                        .find(|d| d.device_id == id && d.platform.is_some())
                        .and_then(|d| d.platform.clone());
                    found(
                        Finding {
                            device_id: Some(id),
                            device_key: Some(base64::engine::general_purpose::STANDARD.encode(key)),
                            platform,
                            ..at("unrecognized_device")
                        },
                        record,
                        report,
                    );
                }
                if keep {
                    step.store.put_peer(&me.actor_id, &peer)?;
                }
                if shown.latest {
                    if own_present {
                        record.self_missing = 0;
                    } else if step.input.server_lists_self_live {
                        self.kt_self_missing(version, record, report);
                    }
                }
                Ok(Some(held.is_some() || own_present))
            }
            Owned::Handle {
                handle,
                released_at_ms,
            } => {
                let Ok(MappingValue { actor_id }) = MappingValue::from_bytes(shown.value) else {
                    found(fault, record, report);
                    return Ok(None);
                };
                let mismatch = match released_at_ms {
                    None => actor_id != Some(own_actor),
                    Some(released) => {
                        shown.latest
                            && actor_id == Some(own_actor)
                            && now >= released.saturating_add(DAY_MS)
                    }
                };
                if mismatch {
                    found(
                        Finding {
                            handle: Some(handle.clone()),
                            ..at("handle_mismatch")
                        },
                        record,
                        report,
                    );
                }
                Ok(Some(actor_id == Some(own_actor)))
            }
            Owned::Phone => {
                let Ok(MappingValue { actor_id }) = MappingValue::from_bytes(shown.value) else {
                    found(fault, record, report);
                    return Ok(None);
                };
                if actor_id != Some(own_actor) {
                    found(at("phone_mismatch"), record, report);
                }
                Ok(Some(actor_id == Some(own_actor)))
            }
        }
    }

    /// The phone label under its blind index answered `not_found` at init
    /// (docs/transparency.md §Your own account, "A label that is not there"). The
    /// gate answers so both for a label the log lacks and for one mapping to
    /// someone else, so one answer proves nothing: once this device has
    /// verified its own account label, the first is recorded, and the same
    /// label still absent at a check a day or more later is `phone_mismatch`.
    /// Another label (a new index: the number changed, or the index key did)
    /// starts the wait over, with nothing reported.
    fn kt_phone_absent(&self, label: &OwnedLabel, record: &mut SelfRecord, report: &mut Report) {
        if !record.ready {
            return;
        }
        let now = self.kt_now();
        let label = hex(&label.bytes);
        match &record.phone_absent {
            Some(absent) if absent.label == label => {
                if now >= absent.since_ms.saturating_add(DAY_MS) {
                    let finding = Finding::at("phone_mismatch", now);
                    let key = finding.key();
                    if !record.reported.contains(&key) {
                        record.reported.push(key);
                        report.finding(finding);
                    }
                }
            }
            _ => {
                forget_phone_absent(record);
                record.phone_absent = Some(PhoneAbsent {
                    label,
                    since_ms: now,
                });
            }
        }
    }

    /// A handle this account holds answered `not_found` at init: the same
    /// rule as the phone label's ([`Self::kt_phone_absent`]). Once this
    /// device has verified its own account label, the first is recorded, and
    /// the handle still absent at a check a day or more later is
    /// `handle_mismatch`.
    fn kt_handle_absent(
        &self,
        label: &OwnedLabel,
        handle: &str,
        record: &mut SelfRecord,
        report: &mut Report,
    ) {
        if !record.ready {
            return;
        }
        let now = self.kt_now();
        let label = hex(&label.bytes);
        match record.handle_absent.iter().find(|a| a.label == label) {
            Some(absent) => {
                if now >= absent.since_ms.saturating_add(DAY_MS) {
                    found_once(
                        record,
                        report,
                        Finding {
                            handle: Some(handle.to_owned()),
                            ..Finding::at("handle_mismatch", now)
                        },
                    );
                }
            }
            None => record.handle_absent.push(PhoneAbsent {
                label,
                since_ms: now,
            }),
        }
    }

    /// The siblings of one logged set this device recognizes
    /// (docs/transparency.md §Your own account, "The devices a device joins", and
    /// row 2). It starts from:
    ///
    /// - its approval chain (`own_device_anchors`: itself, the device that
    ///   let it in, and every device whose approval it verified under one on
    ///   the chain, less the devices it forgot);
    /// - every pair it JOINED (`joined`: the certified devices of the first
    ///   verified set that held its own entry, and each sibling recognized
    ///   at a version since);
    ///
    /// and grows, one approval at a time, by every sibling whose approval
    /// verifies under a pair already recognized that this account has not
    /// removed (`forgotten`: a removed device's approvals vouch for nobody).
    /// The approval is read from any of the server's rows for that id,
    /// revoked ones included: a device added and removed between two checks
    /// is still in the version the walk judges, and at a version that is not
    /// the latest it keeps that standing once removed. In the `latest` set a
    /// removed device is never recognized. A leaf seen only in a group's tree
    /// (a Welcome's, or one seated by a device merely seen) recognizes
    /// nothing on its own: a removed device that kept the account key can
    /// certify a key and found a group with it. This device's key under
    /// another id, and another key under this device's id, never are.
    ///
    /// Nothing here reads a conversation for a device that was there when
    /// this one joined: the phone that approved this device's approver, a
    /// sibling under another branch and a row with no approval at all are
    /// recognized by a device seated nowhere.
    fn kt_recognized(
        &self,
        input: &SelfInput,
        siblings: &[(String, [u8; 32])],
        joined: &[PeerDevice],
        forgotten: &[(String, [u8; 32])],
        latest: bool,
    ) -> Vec<(String, Vec<u8>)> {
        let me = self.identity();
        let removed = |id: &str, key: &[u8]| {
            forgotten
                .iter()
                .any(|(i, k)| i == id && k.as_slice() == key)
                || self.is_forgotten_own_device(id, key)
        };
        let mut known = self.own_device_anchors().unwrap_or_default();
        known.retain(|(id, key)| *id != me.device_id && key.as_slice() != me.device_key.as_slice());
        known.push((me.device_id.clone(), me.device_key.to_vec()));
        // Read against this set's own entries: an approver's key is only
        // ever taken from a pair recognized in the set being judged, or
        // from the chain.
        for (id, key) in siblings {
            let pair = (id.clone(), key.to_vec());
            if joined.iter().any(|d| d.id == *id && d.key == hex(key))
                && *id != me.device_id
                && key.as_slice() != me.device_key.as_slice()
                && !(latest && removed(id, key))
                && !known.contains(&pair)
            {
                known.push(pair);
            }
        }
        loop {
            let mut grew = false;
            for (id, key) in siblings {
                if key.as_slice() == me.device_key.as_slice()
                    || *id == me.device_id
                    || (latest && removed(id, key))
                    || known
                        .iter()
                        .any(|(i, k)| i == id && k.as_slice() == key.as_slice())
                {
                    continue;
                }
                let approved = input
                    .devices
                    .iter()
                    .filter(|row| row.device_id == *id && row.approved_by_device_id != *id)
                    .any(|row| {
                        let Some(signature) = unb64(&row.approval_signature) else {
                            return false;
                        };
                        !signature.is_empty()
                            && known.iter().any(|(approver, approver_key)| {
                                *approver == row.approved_by_device_id
                                    && !removed(approver, approver_key)
                                    && crate::device_link::verify_device_approval(
                                        approver_key,
                                        id,
                                        key,
                                        &signature,
                                    )
                            })
                    });
                if approved {
                    known.push((id.clone(), key.to_vec()));
                    grew = true;
                }
            }
            if !grew {
                return known;
            }
        }
    }

    /// The devices this one joined (docs/transparency.md §Your own account, "The
    /// devices a device joins"): the certified siblings of the first verified
    /// set that holds this device's own entry. They were in the account before
    /// this device could witness anything, so this device has nothing to judge
    /// them by: the devices that were there when each was added are its
    /// witnesses, and this device is one for every device added from here on.
    ///
    /// Left out, and so still judged by what this device has seen and by
    /// its approval: an id this device has seen holding ANOTHER key, the one
    /// thing a new device can know against an entry. A device it was told
    /// to forget is recorded too, and is never recognized in a latest set
    /// (`kt_judge` waits a day for the log to catch up with the removal
    /// before naming it).
    fn kt_joined(&self, siblings: &[(String, [u8; 32])]) -> Vec<PeerDevice> {
        let seen = self.own_devices_seen().unwrap_or_default();
        siblings
            .iter()
            .filter(|(id, key)| {
                !seen
                    .iter()
                    .any(|(i, k)| i == id && k.as_slice() != key.as_slice())
            })
            .map(|(id, key)| PeerDevice {
                id: id.clone(),
                key: hex(key),
            })
            .collect()
    }
}

/// Reports `finding` once: a `log_fault` each time, anything else once per
/// [`Finding::key`], and nothing before the self-check is ready.
fn found_once(record: &mut SelfRecord, report: &mut Report, finding: Finding) {
    let key = finding.key();
    if finding.kind == "log_fault" {
        report.finding(finding);
    } else if report.ready && !record.reported.contains(&key) {
        record.reported.push(key);
        report.finding(finding);
    }
}

/// What one owner step reads.
struct OwnerStep<'a> {
    config: &'a KtConfig,
    store: &'a KtStore<'a>,
    input: &'a SelfInput,
}

/// One verified version of a label.
struct Shown<'a> {
    version: u32,
    value: &'a [u8],
    /// The account's full device list at that version, when fetched.
    entries: Option<&'a [DeviceEntry]>,
    /// It is the label's greatest version the owner knows.
    latest: bool,
    /// The greatest version known when this pass began ([`Progress`]).
    known_before: Option<u32>,
}

/// Keeps where the log listed each removed device of this account, and the
/// first version after that which left it out (`SelfRecord::removed_seen`).
/// A device recorded as joined was listed in an earlier pass, so it counts
/// as listed up to the greatest version known when this pass began
/// (`known_before`): a version left over from before then says nothing of
/// its departure.
fn note_removed_seen(
    record: &mut SelfRecord,
    version: u32,
    known_before: Option<u32>,
    siblings: &[(String, [u8; 32])],
    forgotten: &[(String, [u8; 32])],
    is_forgotten: &dyn Fn(&str, &[u8]) -> bool,
) {
    let listed = |id: &str, key: &str| siblings.iter().any(|(i, k)| i == id && hex(k) == key);
    for (id, key) in forgotten {
        let key = hex(key);
        match record
            .removed_seen
            .iter_mut()
            .find(|r| r.id == *id && r.key == key)
        {
            Some(seen) => seen.listed = seen.listed.min(version),
            None => record.removed_seen.push(RemovedSeen {
                id: id.clone(),
                key,
                listed: version,
                gone: None,
            }),
        }
    }
    let joined_at = record.joined_version.unwrap_or(0);
    let listed_until = known_before.map_or(joined_at, |known| known.max(joined_at));
    for d in record.joined.iter().flatten() {
        let removed = unhex(&d.key).is_some_and(|key| is_forgotten(&d.id, &key));
        if removed
            && !record
                .removed_seen
                .iter()
                .any(|r| r.id == d.id && r.key == d.key)
        {
            record.removed_seen.push(RemovedSeen {
                id: d.id.clone(),
                key: d.key.clone(),
                listed: listed_until,
                gone: None,
            });
        }
    }
    for seen in &mut record.removed_seen {
        if version > seen.listed && !listed(&seen.id, &seen.key) {
            seen.gone = Some(seen.gone.map_or(version, |g| g.min(version)));
        }
    }
}

/// Drops the phone label's absence record, and lets a `phone_mismatch` it
/// reported be reported again for whatever is watched next.
fn forget_phone_absent(record: &mut SelfRecord) {
    if record.phone_absent.take().is_some() {
        let key = Finding::at("phone_mismatch", 0).key();
        record.reported.retain(|reported| *reported != key);
    }
}

/// Drops a held handle's absence record once its label answers, and lets a
/// `handle_mismatch` it reported be reported again.
fn forget_handle_absent(record: &mut SelfRecord, label: &OwnedLabel, handle: &str) {
    let label = hex(&label.bytes);
    let before = record.handle_absent.len();
    record.handle_absent.retain(|a| a.label != label);
    if record.handle_absent.len() != before {
        let key = Finding {
            handle: Some(handle.to_owned()),
            ..Finding::at("handle_mismatch", 0)
        }
        .key();
        record.reported.retain(|reported| *reported != key);
    }
}

fn parse_input(input_json: &str) -> Result<SelfInput> {
    serde_json::from_str(input_json)
        .map_err(|err| Error::invalid(format!("self-check input: {err}")))
}

// SPDX-License-Identifier: MIT
//! Key transparency on the client: the core's doors over `peachy-keytrans`
//! (docs/transparency.md §What a client checks).
//!
//! The core verifies; it never fetches. Each door takes and returns bytes or
//! JSON, and the client's networking carries the requests to the log's
//! sessionless rpcs and the answers back, as it carries the server key list
//! today. Nothing here makes a network call, reads a clock other than the
//! client's own, or reads anything a server says about which mode to run in.
//!
//! # Modes
//!
//! [`KtMode`] is set by the client from its build ([`crate::Client::set_kt_mode`]),
//! never from a server and never from a remote flag, like
//! [`crate::server_key_pins::PinMode`]:
//!
//! - [`KtMode::Off`], the core's default: every door is as it was before key
//!   transparency existed, and the `kt_*` request and apply doors refuse.
//! - [`KtMode::Compare`]: heads, proofs and self-checks are verified and
//!   recorded under the store's `kt` namespace, and a seat whose keys are not
//!   verified goes to the device's own log. No MLS door changes what it does:
//!   the same commits, the same Welcomes, the same refusals and the same pins
//!   as in `Off`.
//! - [`KtMode::Require`]: the adder, the founder and the joiner (the
//!   Welcome's committer only) refuse a proven mismatch
//!   ([`crate::CredentialRejection::NotInLog`]): a key the log shows was
//!   replaced after this device verified it, or a closed account, while this
//!   device's view is not at fault (docs/transparency.md §Require).
//!   Everything else is seated unverified, and pins are as in `Compare`.
//!   Development builds run it; production stays `Compare` until KT-R4
//!   (docs/transparency.md §Modes).
//!
//! A received commit never refuses, in any mode
//! (docs/transparency.md §A contact's keys).
//!
//! A build whose pinned configuration has no set for the server it talks to
//! (the development set, in a build without the `development-keys` feature)
//! runs every door as `Off`, whatever mode it asked for.
//!
//! # Not ready
//!
//! Until this client has verified a head, nothing can be judged: every
//! status is `not_ready` and no door reports a finding. A log that answers
//! `no_log` (it holds no entry yet) keeps the client there, and only there:
//! a log never empties, so once this client has verified a head, `no_log`
//! in answer to a head request is a fault like any other head that fails
//! (docs/transparency.md §Tree heads), not a wait a server can claim forever.
//! Findings of the self-check (docs/transparency.md §Your own account) wait one
//! step longer, for this device to have verified its own account label once
//! (`ready` in the JSON the doors return); before that, a failure is not a
//! finding, `log_fault` included.
//!
//! # Store
//!
//! Everything verified lives in the store's `kt` namespace, each key prefixed
//! with the pinned set it was verified against (`production/`,
//! `development/`), so state from one log is never read against another:
//!
//! | Key | Holds |
//! |---|---|
//! | `client` | The verifier's view: last head, distinguished entries, accepted auditor keys |
//! | `auditor_pending` | The attested auditor's key, read from its attested host and not yet shown logged under `k` (32 bytes) |
//! | `auditor_slots` | The auditor slots fresh at the last accepted head, and those noted behind in the device's own log with since when (Unix ms), by slot id (JSON) |
//! | `owner/<label hex>` | The owner's monitoring state for one of this account's labels |
//! | `progress/<label hex>` | Where the self-check is for that label (JSON) |
//! | `self` | Whether the self-check is ready, and which findings it already reported (JSON) |
//! | `peer/<actor id>` | The latest verified value of a contact's account (JSON) |
//! | `own_proof` | This device's own proof bundle (`ProofBundle` bytes) |
//! | `fault` | Since when the log is at fault (JSON) |
//! | `waiting_since` | Under `Require`, since when every head ask ended not ready or waiting for the auditor's key (Unix ms, 8 bytes) |
//! | `waiting_reported` | `not_ready_too_long` was reported for that mark |
//! | `evidence` | The conflicting heads a log fault left, for a support export (JSON) |
//! | `seat/<actor id>/<device key hex>` | Under `Require`, one leaf of another person judged `unverified`: since when, which door, the cause first counted, when a transcript frame was first heard from it, which age marks were counted (JSON) |
//! | `counts` | The door tallies, each an event name and its fixed words, to a count (JSON) |
//! | `search_miss/<actor id>` | The last search for that account label answered `not_found` (JSON) |
//! | `door_head` | When a key package's bundle last needed a head, so the next head asked counts as a door's (Unix ms, JSON) |
//! | `bundles` | The index of contacts' bundles kept to hand on (JSON: actor, device key, version, as-of, verified-at) |
//! | `bundle/<actor id>/<device key hex>` | One kept bundle (`ProofBundle` bytes) |
//! | `waiting` | The index of bundles waiting for a head or an auditor key (JSON) |
//! | `waiting/<actor id>/<device key hex>` | One waiting bundle (`ProofBundle` bytes) |
//! | `sent/<group id hex>` | This device's own bundle as last sent into the group: its SHA-256, the leaves the sends have not yet reached, and how many sends carried it (JSON) |
//! | `owed/<group id hex>` | Leaves this device's own commits added whose bundle the group's next frame owes, each with the leaves it has not yet reached (JSON) |
//!
//! [`crate::Client::kt_wipe`] drops all of it, under every set, and turns
//! key transparency off, at sign-out and on a removed device.

mod config;
mod in_band;
mod owner;
mod peers;
mod seats;
mod store;
mod verdict;

pub use config::{pinned_kt_config, KtConfig, KT_DEVELOPMENT, KT_PRODUCTION};
pub(crate) use in_band::{empty_proof_set, InBand};
pub(crate) use seats::{lists_kt_proofs, Count, Door};
pub use seats::{KT_HEALTHY_HEAD_MS, KT_SEAT_D30_MS, KT_STALE_UNVERIFIED_MS};

/// How long a search this device made proves an order's signer, from the
/// log time it answered under: one reasonable monitoring window, the cadence
/// owners check their own accounts at. Authority needs proof
/// (docs/transparency.md §A contact's keys and §Require); after it the pair is
/// searched again.
pub(crate) const SIGNER_PROOF_MAX_AGE_MS: u64 =
    peachy_keytrans::profile::params::REASONABLE_MONITORING_WINDOW_MS;
#[cfg(feature = "fixture")]
pub(crate) use verdict::door_verdict_case;

use base64::Engine;
use peachy_keytrans::profile::params::MAX_AUDITOR_LAG_MS;
use peachy_keytrans::profile::rpc::{KtGate, KtQuery, KtRequest, KtResponse};
use peachy_keytrans::profile::Label;
use peachy_keytrans::verify::{ClientState, FailureKind, VerifyError};

use crate::error::{Error, Result};
use store::{FaultRecord, KtStore};

/// What the client asked key transparency to do. Set from the build, never
/// from a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum KtMode {
    /// Nothing is verified and no door changes. The default.
    #[default]
    Off = 0,
    /// Verify and record; change no MLS outcome.
    Compare = 1,
    /// The adder, the founder and the joiner refuse a proven mismatch.
    Require = 2,
}

impl KtMode {
    /// Every mode, in code order.
    pub const ALL: [KtMode; 3] = [KtMode::Off, KtMode::Compare, KtMode::Require];

    /// The number every binding carries.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// The mode for `code`, if there is one.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.code() == code)
    }

    /// A stable name, for logs.
    pub fn name(self) -> &'static str {
        match self {
            KtMode::Off => "off",
            KtMode::Compare => "compare",
            KtMode::Require => "require",
        }
    }
}

/// What the log is known to say about one device of one account
/// ([`crate::Client::kt_status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum KtStatus {
    /// A proof verified that the account's current logged value holds this
    /// account key and this device.
    Verified = 0,
    /// Nothing proven either way: no verified proof for it yet, another key
    /// with no proof the claimed one was ever the account's, a device the
    /// log left out, or a record read while the view is at fault. Seated in
    /// every mode.
    Unverified = 1,
    /// The proven mismatch (docs/transparency.md §Require): proofs this
    /// device verified show the account closed, or this account key
    /// replaced after this device verified it, and its view is not at fault.
    /// The one status a `Require` door refuses.
    NotInLog = 2,
    /// This client has no verified view of the log yet (no head, no auditor
    /// key, or the log answered that it is empty): nothing can be judged,
    /// and nothing is a finding.
    NotReady = 3,
}

impl KtStatus {
    /// Every status, in code order.
    pub const ALL: [KtStatus; 4] = [
        KtStatus::Verified,
        KtStatus::Unverified,
        KtStatus::NotInLog,
        KtStatus::NotReady,
    ];

    /// The number every binding carries.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// A stable name, for logs and JSON.
    pub fn name(self) -> &'static str {
        match self {
            KtStatus::Verified => "verified",
            KtStatus::Unverified => "unverified",
            KtStatus::NotInLog => "not_in_log",
            KtStatus::NotReady => "not_ready",
        }
    }
}

/// The client's key transparency settings, in memory: the mode and the
/// pinned set it chose. The verified state itself is in the store.
#[derive(Debug, Default)]
pub(crate) struct KtBook {
    pub(crate) mode: KtMode,
    pub(crate) config: Option<KtConfig>,
}

/// What the request and apply doors refuse with while key transparency is
/// off (asked for, or for want of a pinned set).
const OFF: &str = "key transparency is off";

impl crate::Client {
    /// The mode key transparency runs in on this client: the one asked for
    /// with [`Self::set_kt_mode`], or `Off` while the build carries no pinned
    /// set for the server.
    pub fn kt_mode(&self) -> KtMode {
        match self.kt.config {
            Some(_) => self.kt.mode,
            None => KtMode::Off,
        }
    }

    /// Set the mode from the build, and the pinned set by the server this
    /// client talks to: `"production"` for the production API,
    /// `"development"` for anything else (empty without the
    /// `development-keys` feature). Never from anything a server says.
    /// A set the build does not carry leaves every door `Off`.
    ///
    /// The first time the mode in force is `Require`, the store records it
    /// once, with every key it pins then as predating `Require`
    /// (docs/transparency.md §Require, "Authority needs proof"); a
    /// mode set later, a wipe or a sign-out does not clear that mark.
    /// A mark that cannot be written leaves the mode as it was, and fails.
    pub fn set_kt_mode(&mut self, mode: KtMode, server: &str) -> Result<()> {
        let config = pinned_kt_config(server)?;
        let before = std::mem::replace(&mut self.kt, KtBook { mode, config });
        if let Err(err) = self.kt_mark_require() {
            self.kt = before;
            return Err(err);
        }
        Ok(())
    }

    /// Writes the `Require` mark if the mode in force is `Require`
    /// ([`crate::storage::PeachyStorage::mark_account_pins_require`]).
    fn kt_mark_require(&mut self) -> Result<()> {
        if self.kt_mode() != KtMode::Require
            || self
                .peachy_storage()
                .account_pins_require_since()?
                .is_some()
        {
            return Ok(());
        }
        self.synced(|client| {
            let now = client.kt_now();
            client.peachy_storage().mark_account_pins_require(now)?;
            Ok(())
        })
    }

    /// Stop key transparency and forget everything it kept for this
    /// account: every record under the store's `kt` namespace, under every
    /// pinned set (the view of the log, the owner's monitoring and the
    /// self-check's state, contacts' verified values, this device's own
    /// proof, a pending auditor key, a fault and its evidence), and the mode
    /// goes back to `Off`, so an answer to a request sent before the wipe,
    /// a proof received after it, or a Welcome's proofs write nothing back.
    /// Nothing outside the namespace is touched: groups, pins and every
    /// other record stay as they are. The client calls it at sign-out and
    /// when this device was removed from the account; a client that runs
    /// key transparency again sets its mode ([`Self::set_kt_mode`]) and
    /// starts from nothing, as a new device does. Works in every mode, and
    /// calling it again changes nothing.
    pub fn kt_wipe(&mut self) -> Result<()> {
        self.synced(|client| {
            client.kt = KtBook::default();
            client.peachy_storage().kt_wipe()?;
            Ok(())
        })
    }

    /// Tests only: run key transparency in `mode` against `config`, a set no
    /// build carries (a log whose seeds a test holds, with an attested
    /// auditor slot, say). Behind `test-issuer`, so no shipped build has it.
    #[cfg(feature = "test-issuer")]
    pub fn set_kt_config_for_tests(&mut self, mode: KtMode, config: KtConfig) {
        self.kt = KtBook {
            mode,
            config: Some(config),
        };
        if let Err(err) = self.kt_mark_require() {
            log::warn!("key transparency: could not mark Require: {err}");
        }
    }

    /// The request that refreshes this client's view of the log: a
    /// `KtDistinguished` request (docs/transparency.md §Tree heads), as
    /// `KtRequest` bytes.
    pub fn kt_head_request(&self) -> Result<Vec<u8>> {
        let (config, store) = self.kt_on()?;
        let _ = config;
        let state = store.client_state()?;
        request_bytes(&KtRequest::new(
            KtQuery::Distinguished {
                request: state.distinguished_request(),
            },
            KtGate::None,
        ))
    }

    /// Verify the answer to [`Self::kt_head_request`] and keep it
    /// (docs/transparency.md §Tree heads). Returns JSON:
    ///
    /// ```json
    /// {"outcome": "ok" | "not_ready" | "log_fault" | "need_auditor_key" |
    ///             "not_ready_too_long",
    ///  "ready": true,
    ///  "findings": [{"kind": "log_fault", "atMs": 0, "reason"?: "below_quorum"}],
    ///  "rechecked"?: 0, "readAuditorKey"?: true,
    ///  "auditorLog"?: [{"line": "auditor_behind" | "auditor_back",
    ///                   "auditorSet": 1, "slot": "fixture", "sinceMs": 0}],
    ///  "auditorSet": 1,
    ///  "auditors": [{"id": "fixture", "fresh": true,
    ///                "treeSize"?: 0, "timestampMs"?: 0}]}
    /// ```
    ///
    /// `auditorSet` and `auditors` name the pinned set and each slot, in its
    /// order, as the kept view holds it after this answer: on `ok` the head
    /// just accepted, on any other outcome the view as it was (the last head
    /// this door or a search or self-check accepted; none yet: every slot
    /// `fresh: false`). A fresh slot carries the tree size and timestamp of
    /// the head it signed. `reason: "below_quorum"` on a `log_fault`: too
    /// few slots were fresh for the quorum. `readAuditorKey` on `ok`: the
    /// head was accepted with the live slot not fresh, carries the log's
    /// signature under no live key this client accepted, and names a key no
    /// slot carries; read the live auditor's key in the background, as on
    /// `need_auditor_key`. `auditorLog` on `ok`: the `auditor_behind` and
    /// `auditor_back` lines this head wrote to the device's own log, for the
    /// client's diagnostics; never a finding, never shown.
    ///
    /// `not_ready_too_long`, under `Require` only: this device has asked for
    /// a head for 7 days (`max_auditor_lag`) and every answer ended not
    /// ready or waiting for the auditor's key (docs/transparency.md
    /// §Require, "A device that cannot get ready"). It needs no verified head
    /// and no ready self-check. The outcome repeats while the device stays
    /// there; its finding, `{"kind": "not_ready_too_long", "atMs", "sinceMs"}`,
    /// comes once, and is shown once with `log_fault`'s copy. Doors never
    /// wait on it. It stands in for `not_ready` and `need_auditor_key`
    /// alike, and only a verified head clears it, so on it every client
    /// writes its finding first, then reads the auditor's key once (as on
    /// `need_auditor_key`) and, when the core took it, asks for the head
    /// again.
    ///
    /// A verified head can also carry `{"kind": "log_fault", "atMs": now,
    /// "reason": "owner_check_stale"}`, in every mode, while it lasts: this
    /// device holds evidence its account is in the log (it verified its own
    /// account label, or its own proof), and no self-check pass has verified
    /// for two days while heads verify (docs/transparency.md §Your own account,
    /// "A check that cannot finish"). Like `not_ready_too_long` it does not
    /// wait for `ready`; the clients show it at once, once per run. The
    /// next pass that verifies ends it.
    ///
    /// `rechecked`, on `ok`: how many bundles that waited for a head
    /// (`need_head`, `need_auditor_key`) verified against this one; when it
    /// is not zero, read the statuses again (docs/transparency.md
    /// §The in-band writer).
    ///
    /// `need_auditor_key`: the head is signed for the attested auditor under
    /// a key this client has not accepted; read it from its host, hand it
    /// to [`Self::kt_accept_auditor_key`], check it is logged
    /// ([`Self::kt_auditor_check_request`], the `KtSearch` rpc,
    /// [`Self::kt_apply_auditor_check`]), and on `ok` ask again. A key that
    /// is only pending answers `need_auditor_key` still.
    ///
    /// Each ask is counted (`kt_head_asked`, [`Self::kt_counts_take`]), a
    /// refused one as `fetch_failed`: a client whose fetch failed may hand an
    /// empty `response`, which is refused as any bytes that are not the
    /// log's answer, and counted.
    pub fn kt_apply_head(&mut self, request: &[u8], response: &[u8]) -> Result<String> {
        self.synced(|client| {
            let answer = client.kt_apply_head_now(request, response);
            let counted = client.kt_head_counted(answer.as_deref().ok());
            let answer = answer?;
            counted?;
            Ok(answer)
        })
    }

    fn kt_apply_head_now(&self, request: &[u8], response: &[u8]) -> Result<String> {
        let (config, store) = self.kt_on()?;
        let (report, outcome) = self.kt_judge_head(&config, &store, request, response)?;
        let answer = if outcome == "ok" {
            store.clear_waiting()?;
            let rechecked = self.kt_recheck_waiting_logged();
            report.json_rechecked(outcome, rechecked)
        } else if let Some(since) = matches!(outcome, "not_ready" | "need_auditor_key")
            .then(|| self.kt_mark_waiting(&store))
            .transpose()?
            .flatten()
        {
            self.kt_not_ready_too_long(&store, since)?
        } else {
            report.json(outcome)
        };
        with_auditors(&answer, &config, &store.client_state()?)
    }

    /// THE 7-DAY MARK (docs/transparency.md §Require, "A device that
    /// cannot get ready"), under `Require` only: an ask that ended not ready
    /// or waiting for the auditor's key sets the mark if none is set, and
    /// once it is `max_auditor_lag` old this returns since when. `Compare`
    /// keeps no mark: a build before KT-R4 may meet a log that is not live
    /// yet.
    fn kt_mark_waiting(&self, store: &KtStore<'_>) -> Result<Option<u64>> {
        if self.kt_mode() != KtMode::Require {
            return Ok(None);
        }
        let now = self.kt_now();
        store.mark_waiting(now)?;
        Ok(store
            .waiting_since()?
            .filter(|since| now.saturating_sub(*since) >= MAX_AUDITOR_LAG_MS))
    }

    /// `not_ready_too_long`, answered directly: it needs no verified head and
    /// no ready self-check, which are what such a device lacks, so it passes
    /// through neither `kt_fault` nor [`Report`]. Its finding comes once per
    /// mark; the outcome repeats while the device stays there.
    fn kt_not_ready_too_long(&self, store: &KtStore<'_>, since: u64) -> Result<String> {
        let ready = store.self_record()?.ready;
        let findings = if store.waiting_reported()? {
            Vec::new()
        } else {
            store.put_waiting_reported()?;
            log::warn!("key transparency: this device has not been ready for 7 days");
            vec![serde_json::json!({
                "kind": "not_ready_too_long",
                "atMs": self.kt_now(),
                "sinceMs": since,
            })]
        };
        Ok(serde_json::json!({
            "outcome": "not_ready_too_long",
            "ready": ready,
            "findings": findings,
        })
        .to_string())
    }

    /// The head's answer, verified and kept: what it reports, and its outcome.
    fn kt_judge_head(
        &self,
        config: &KtConfig,
        store: &KtStore<'_>,
        request: &[u8],
        response: &[u8],
    ) -> Result<(Report, &'static str)> {
        let request = parse_request(request)?;
        let KtQuery::Distinguished { request: asked } = &request.query else {
            return Err(Error::invalid("that is not a head request"));
        };
        let mut state = store.client_state()?;
        let mut report = Report::new(store.self_record()?.ready);
        let answer = match open_response(response, &request)? {
            Opened::Answer(answer) => answer,
            // `no_log` from a log this client has verified a head of. A log
            // never empties, so this is not the not-ready state.
            Opened::Quiet("not_ready") if state.view.is_some() => {
                let outcome = self.kt_fault(
                    store,
                    &state,
                    &mut report,
                    "distinguished",
                    "the log answered no_log after a verified head",
                    response,
                )?;
                return Ok((report, outcome));
            }
            Opened::Quiet(outcome) => return Ok((report, outcome)),
        };
        let peachy_keytrans::profile::rpc::KtAnswer::Distinguished(answered) = *answer else {
            return Err(Error::invalid("the log answered another operation"));
        };
        let before = state.clone();
        let now = self.kt_now();
        match config
            .verifier
            .verify_distinguished(&mut state, asked, &answered, now)
        {
            Ok(_) => {
                store.put_client_state(&state)?;
                store.clear_fault()?;
                self.kt_owner_stale(store, &mut report)?;
                // Accepted with the live slot not fresh, and signed for a key
                // no slot carries: read the live auditor's key, in the
                // background, through the same doors `need_auditor_key`
                // sends a client to (docs/transparency.md §Tree heads).
                // An accepted live key the log signed under is only behind,
                // not unknown: nothing to read.
                let live_stale = config.live_slot().is_some_and(|i| {
                    let id = config.verifier.deployment().auditors[i].id.as_bytes();
                    let fresh = state
                        .view
                        .as_ref()
                        .is_some_and(|view| view.slot_head(id).is_some());
                    let signed = match &answered.full_tree_head {
                        peachy_keytrans::wire::FullTreeHead::Updated { tree_head, .. } => {
                            state.accepted.iter().any(|accepted| {
                                accepted.slot == id
                                    && tree_head.signatures.iter().any(|s| {
                                        s.auditor_public_key[..] == accepted.public_key[..]
                                    })
                            })
                        }
                        peachy_keytrans::wire::FullTreeHead::Same => false,
                    };
                    !fresh && !signed
                });
                report.read_auditor_key = live_stale
                    && !config
                        .verifier
                        .unknown_auditor_keys(&state, &answered.full_tree_head)
                        .is_empty();
                report.auditor_log = note_auditors_behind(config, store, &before, &state, now)?;
                Ok((report, "ok"))
            }
            Err(err) => {
                let outcome =
                    self.kt_failed(store, &before, &mut report, "distinguished", &err, response)?;
                Ok((report, outcome))
            }
        }
    }

    /// Hold the attested auditor's key, read by the client from the attested
    /// host's `/healthz/config` after verifying its attestation
    /// (docs/transparency.md §The auditor), as PENDING: no head is verified
    /// with it until [`Self::kt_apply_auditor_check`] has shown it logged under
    /// the `k` label (the second condition the design sets on an auditor's key).
    /// One key is pending at a time; a new one replaces it, and a key already
    /// accepted is left as it is. Refused when the pinned set has no attested
    /// auditor (a set that pins its auditor's key needs none).
    pub fn kt_accept_auditor_key(&mut self, public_key: &[u8]) -> Result<()> {
        self.synced(|client| {
            let (config, store) = client.kt_on()?;
            let slot = config
                .live_slot()
                .ok_or_else(|| Error::invalid("this log has no attested auditor"))?;
            let key: [u8; 32] = public_key
                .try_into()
                .map_err(|_| Error::invalid("an auditor key is 32 bytes"))?;
            let state = store.client_state()?;
            // The same checks the acceptance itself makes, on a copy.
            state
                .clone()
                .accept_auditor_key(config.verifier.deployment(), slot, key, 0)
                .map_err(|err| Error::invalid(format!("auditor key refused: {err}")))?;
            if state.is_accepted(config.verifier.deployment(), slot, &key) {
                return Ok(());
            }
            store.put_pending_auditor_key(&key)
        })
    }

    /// The request that checks the pending auditor key
    /// ([`Self::kt_accept_auditor_key`]) is in the log: a `KtSearch` (no
    /// gate, the label is public) for its `k` label, `0x6B || key`, as
    /// `KtRequest` bytes. Empty when no key is pending.
    pub fn kt_auditor_check_request(&self) -> Result<Vec<u8>> {
        let (_, store) = self.kt_on()?;
        let Some(key) = store.pending_auditor_key()? else {
            return Ok(Vec::new());
        };
        let state = store.client_state()?;
        request_bytes(&KtRequest::new(
            KtQuery::Search {
                request: peachy_keytrans::wire::SearchRequest {
                    last: state.last(),
                    label: label_bytes(&Label::auditor_instance(key))?,
                    version: None,
                },
                devices: peachy_keytrans::profile::rpc::KtDeviceAsk::None,
            },
            KtGate::None,
        ))
    }

    /// Verify the answer to [`Self::kt_auditor_check_request`]. Returns
    /// `{"outcome": "ok" | "not_in_log" | "retry" | "log_fault" |
    /// "not_ready" | "unsupported_config", "rechecked"?: 0}`; `rechecked`, on
    /// `ok`, as [`Self::kt_apply_head`]'s.
    ///
    /// - `ok`: the key is logged as an auditor instance, and is accepted
    ///   with the start position its logged `AuditorInstance` names; ask for
    ///   the head again.
    /// - `not_in_log`: the log holds no such instance; the key is dropped
    ///   and nothing is judged with it.
    /// - `retry`: nothing was decided (the answer is about a key no longer
    ///   pending, or its head is signed by a key this client holds neither
    ///   live nor pending); the key stays pending.
    /// - `log_fault`: the answer did not verify, against a view this client
    ///   already holds (recorded as any log fault is).
    /// - `not_ready`: the log is empty, or the answer did not verify and
    ///   there is no view yet to be at fault against; the key stays pending.
    ///
    /// The check is sound before any head is trusted: the search is verified
    /// in full (the log's pinned signature, and every auditor head) on a copy
    /// of the client's state in which the pending key is accepted at the
    /// start position the answer claims, and that copy is kept only when
    /// the verified value is an auditor instance with that start position.
    ///
    /// Under `Require`, an answer that ends anything but `ok` sets the 7-day
    /// mark if none is set (docs/transparency.md §Require); the next
    /// head ask reports it once it is due.
    pub fn kt_apply_auditor_check(&mut self, request: &[u8], response: &[u8]) -> Result<String> {
        self.synced(|client| {
            let out = client.kt_apply_auditor_check_now(request, response)?;
            let accepted = serde_json::from_str::<serde_json::Value>(&out)
                .is_ok_and(|answer| answer["outcome"] == "ok");
            if !accepted {
                if let Some((_, store)) = client.kt_any() {
                    client.kt_mark_waiting(&store)?;
                }
            }
            Ok(out)
        })
    }

    fn kt_apply_auditor_check_now(&self, request: &[u8], response: &[u8]) -> Result<String> {
        use peachy_keytrans::profile::rpc::KtAnswer;
        use peachy_keytrans::profile::AuditorInstance;
        let outcome = |outcome: &str| serde_json::json!({ "outcome": outcome }).to_string();
        let (config, store) = self.kt_on()?;
        let request = parse_request(request)?;
        let KtQuery::Search { request: asked, .. } = &request.query else {
            return Err(Error::invalid("that is not an auditor check"));
        };
        let Ok(Label::AuditorInstance { instance_key }) = Label::from_bytes(&asked.label) else {
            return Err(Error::invalid("that is not an auditor check"));
        };
        let slot = config
            .live_slot()
            .ok_or_else(|| Error::invalid("this log has no attested auditor"))?;
        let mut state = store.client_state()?;
        let ok = || -> Result<String> {
            let rechecked = self.kt_recheck_waiting_logged();
            Ok(serde_json::json!({ "outcome": "ok", "rechecked": rechecked }).to_string())
        };
        if state.is_accepted(config.verifier.deployment(), slot, &instance_key) {
            return ok();
        }
        if store.pending_auditor_key()? != Some(instance_key) {
            return Ok(outcome("retry"));
        }
        let answer = match open_response(response, &request)? {
            Opened::Answer(answer) => answer,
            Opened::Quiet("not_found") => {
                store.delete_pending_auditor_key()?;
                return Ok(outcome("not_in_log"));
            }
            Opened::Quiet(quiet) => return Ok(outcome(quiet)),
        };
        let KtAnswer::Search {
            response: answered, ..
        } = *answer
        else {
            return Err(Error::invalid("the log answered another operation"));
        };
        // The start position the answer claims; verified below, since the
        // auditor signs its heads under a configuration that names it.
        let claimed = AuditorInstance::from_bytes(&answered.value.value)
            .map(|instance| instance.start_position)
            .unwrap_or(0);
        let before = state.clone();
        state
            .accept_auditor_key(config.verifier.deployment(), slot, instance_key, claimed)
            .map_err(|err| Error::invalid(format!("auditor key refused: {err}")))?;
        let now = self.kt_now();
        match config
            .verifier
            .verify_search(&mut state, asked, &answered, now)
        {
            Ok(found) => match AuditorInstance::from_bytes(&found.value) {
                Ok(instance) if instance.start_position == claimed => {
                    store.put_client_state(&state)?;
                    store.delete_pending_auditor_key()?;
                    ok()
                }
                // Logged under the label, but not an instance.
                _ => {
                    store.delete_pending_auditor_key()?;
                    Ok(outcome("not_in_log"))
                }
            },
            Err(err) if err.kind() == FailureKind::NotFound => {
                store.delete_pending_auditor_key()?;
                Ok(outcome("not_in_log"))
            }
            Err(err) => {
                let mut report = Report::new(store.self_record()?.ready);
                let failed =
                    self.kt_failed(&store, &before, &mut report, "auditor", &err, response)?;
                Ok(outcome(match failed {
                    "need_auditor_key" => "retry",
                    other => other,
                }))
            }
        }
    }

    /// The pinned set and the store over it, or a refusal while key
    /// transparency is off.
    fn kt_on(&self) -> Result<(KtConfig, KtStore<'_>)> {
        if self.kt.mode == KtMode::Off {
            return Err(Error::Unsupported(OFF));
        }
        let config = self.kt.config.clone().ok_or(Error::Unsupported(OFF))?;
        let store = KtStore::new(
            self.peachy_storage(),
            config.server.clone(),
            config.verifier.deployment().clone(),
        );
        Ok((config, store))
    }

    /// The pinned set and its store, whatever the mode: for the read-only
    /// doors, which answer `not_ready` rather than refuse.
    fn kt_any(&self) -> Option<(KtConfig, KtStore<'_>)> {
        let config = self.kt.config.clone()?;
        if self.kt.mode == KtMode::Off {
            return None;
        }
        let store = KtStore::new(
            self.peachy_storage(),
            config.server.clone(),
            config.verifier.deployment().clone(),
        );
        Some((config, store))
    }

    /// The device's clock, in Unix milliseconds.
    fn kt_now(&self) -> u64 {
        u64::try_from(self.identity_provider.now_unix_ms()).unwrap_or(0)
    }

    /// This device's own actor id, as the log's 16 bytes.
    fn kt_own_actor(&self) -> Result<[u8; 16]> {
        actor_bytes(&self.identity().actor_id)
            .ok_or_else(|| Error::invalid("this device's actor id is not a UUID"))
    }

    /// The gate that opens an owner's request about its own account label:
    /// the account identity key while the device holds it, else (and with
    /// `sign`, always) a signature by this device's key over the request
    /// (docs/transparency.md §The search gates). A signature also opens the
    /// owner's search of its own phone label.
    fn kt_account_gate(&self, query: &KtQuery, sign: bool) -> Result<KtGate> {
        if !sign {
            if let Some(key) = self.held_account_identity() {
                return Ok(KtGate::AccountKey {
                    account_identity_key: key,
                });
            }
        }
        let device_key = self.identity().device_key;
        // The server's clock, as this device knows it: the log judges the
        // signature fresh against its own, within five minutes.
        let signed_at = self.now_unix_ms();
        let unsigned = KtRequest::new(query.clone(), KtGate::None);
        let message = unsigned
            .device_signature_message(&device_key, signed_at)
            .map_err(|err| Error::invalid(format!("kt request: {err}")))?;
        let signature: [u8; 64] = self
            .sign_with_own_leaf(&message)?
            .try_into()
            .map_err(|_| Error::invalid("the leaf key's signature is not 64 bytes"))?;
        Ok(KtGate::DeviceSignature {
            device_key,
            signed_at,
            signature,
        })
    }

    /// The log is at fault against the view this client holds: counted,
    /// its evidence kept, and a finding once the self-check is ready.
    /// Before a first verified head there is nothing to be at fault
    /// against, and the answer is `not_ready`.
    fn kt_fault(
        &self,
        store: &KtStore<'_>,
        before: &ClientState,
        report: &mut Report,
        rpc: &str,
        why: &str,
        response: &[u8],
    ) -> Result<&'static str> {
        if before.view.is_none() {
            return Ok("not_ready");
        }
        let now = self.kt_now();
        let mut fault = store.fault()?.unwrap_or(FaultRecord {
            since_ms: now,
            count: 0,
        });
        fault.count = fault.count.saturating_add(1);
        store.put_fault(&fault)?;
        store.keep_evidence(now, rpc, why, before, response)?;
        log::warn!("key transparency: the log's answer did not verify");
        report.finding(Finding::at("log_fault", now));
        Ok("log_fault")
    }

    /// A failed verification of the log's answer: what it means, and what it
    /// leaves. A fault (a proof or head against the log) is recorded once
    /// this client has a verified view, with the evidence of a fork kept for
    /// a support export, and is a finding once the self-check is ready.
    /// Returns the outcome to report.
    fn kt_failed(
        &self,
        store: &KtStore<'_>,
        before: &ClientState,
        report: &mut Report,
        rpc: &str,
        err: &VerifyError,
        response: &[u8],
    ) -> Result<&'static str> {
        let kind = err.kind();
        match kind {
            FailureKind::NeedAuditorKey => Ok("need_auditor_key"),
            FailureKind::LogFault | FailureKind::BadProof => {
                let from = report.findings.len();
                let outcome =
                    self.kt_fault(store, before, report, rpc, &err.to_string(), response)?;
                // Fewer slots fresh than the quorum: named, so a device's
                // log can tell it from a head that did not verify (§7.1).
                if matches!(err, VerifyError::BelowQuorum { .. }) {
                    report.name_reason(from, "log_fault", "below_quorum");
                }
                Ok(outcome)
            }
            // A version that expired, an anchor this client does not hold, a
            // request that no longer fits the view (a head applied between
            // the request and its answer): not a verdict on the log.
            FailureKind::NotFound
            | FailureKind::Expired
            | FailureKind::NeedDistinguished
            | FailureKind::Usage => Ok("retry"),
        }
    }
}

/// One finding of the self-check or of a head
/// (docs/transparency.md §Your own account), as the doors return it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Finding {
    kind: &'static str,
    at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    /// The device's 32-byte signing key, standard base64, on an
    /// `unrecognized_device`: with `device_id`, the device it is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    device_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    /// Why, on a `log_fault` whose cause the doors name
    /// (`"owner_check_stale"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<&'static str>,
}

impl Finding {
    pub(crate) fn at(kind: &'static str, at_ms: u64) -> Self {
        Finding {
            kind,
            at_ms,
            device_id: None,
            device_key: None,
            platform: None,
            handle: None,
            version: None,
            reason: None,
        }
    }

    /// What makes two reports of it the same finding. A device is one
    /// finding at every version of the account that lists it: its id and
    /// key, never the version.
    pub(crate) fn key(&self) -> String {
        if self.kind == "unrecognized_device" {
            return format!(
                "{}/{}/{}",
                self.kind,
                self.device_id.as_deref().unwrap_or(""),
                self.device_key.as_deref().unwrap_or("")
            );
        }
        format!(
            "{}/{}/{}/{}",
            self.kind,
            self.device_id.as_deref().unwrap_or(""),
            self.handle.as_deref().unwrap_or(""),
            self.version.map(|v| v.to_string()).unwrap_or_default()
        )
    }
}

/// What one door call reports: its findings, and whether the self-check is ready
/// (before it is, nothing is a finding).
pub(crate) struct Report {
    ready: bool,
    findings: Vec<Finding>,
    /// `readAuditorKey` on an accepted head: read the live auditor's key in
    /// the background ([`crate::Client::kt_apply_head`]).
    pub(crate) read_auditor_key: bool,
    /// `auditorLog` on an accepted head: the lines this head added to the
    /// device's own log (`auditor_behind`, `auditor_back`), for a client to
    /// keep in its diagnostics. Never a finding.
    pub(crate) auditor_log: Vec<serde_json::Value>,
}

impl Report {
    pub(crate) fn new(ready: bool) -> Self {
        Report {
            ready,
            findings: Vec::new(),
            read_auditor_key: false,
            auditor_log: Vec::new(),
        }
    }

    /// Names why on the `kind` findings added from index `from` on that name
    /// no reason yet: an earlier finding had a cause of its own.
    pub(crate) fn name_reason(&mut self, from: usize, kind: &str, reason: &'static str) {
        for finding in self.findings.iter_mut().skip(from) {
            if finding.kind == kind && finding.reason.is_none() {
                finding.reason = Some(reason);
            }
        }
    }

    pub(crate) fn finding(&mut self, finding: Finding) {
        if self.ready {
            self.finding_always(finding);
        }
    }

    /// A finding that does not wait for the self-check to be ready: one
    /// about a device that cannot get there.
    pub(crate) fn finding_always(&mut self, finding: Finding) {
        if !self.findings.iter().any(|f| f.key() == finding.key()) {
            self.findings.push(finding);
        }
    }

    pub(crate) fn json(&self, outcome: &str) -> String {
        let mut out = serde_json::json!({
            "outcome": outcome,
            "ready": self.ready,
            "findings": self.findings,
        });
        if self.read_auditor_key {
            out["readAuditorKey"] = true.into();
        }
        if !self.auditor_log.is_empty() {
            out["auditorLog"] = self.auditor_log.clone().into();
        }
        out.to_string()
    }

    /// [`Self::json`] with `rechecked`: how many waiting bundles verified
    /// once the call's head or key was taken.
    pub(crate) fn json_rechecked(&self, outcome: &str, rechecked: usize) -> String {
        let mut out = serde_json::json!({
            "outcome": outcome,
            "ready": self.ready,
            "findings": self.findings,
            "rechecked": rechecked,
        });
        if self.read_auditor_key {
            out["readAuditorKey"] = true.into();
        }
        if !self.auditor_log.is_empty() {
            out["auditorLog"] = self.auditor_log.clone().into();
        }
        out.to_string()
    }
}

/// A head door's answer with the auditor set it was judged under
/// (docs/transparency.md §Tree heads): `"auditorSet": n` and, per
/// slot of the set, `{"id", "fresh"}`, with the `treeSize` and `timestampMs`
/// of the auditor head it was fresh with in the view this device keeps.
/// Additive keys: a reader that knows none of them reads the answer as
/// before.
fn with_auditors(answer: &str, config: &KtConfig, state: &ClientState) -> Result<String> {
    let mut out: serde_json::Value = serde_json::from_str(answer)
        .map_err(|_| Error::invalid("a head door's answer does not parse"))?;
    let auditors: Vec<serde_json::Value> = config
        .verifier
        .deployment()
        .auditors
        .iter()
        .map(|slot| {
            let head = state
                .view
                .as_ref()
                .and_then(|view| view.slot_head(slot.id.as_bytes()));
            let mut one = serde_json::json!({ "id": slot.id, "fresh": head.is_some() });
            if let Some(head) = head {
                one["treeSize"] = head.tree_size.into();
                one["timestampMs"] = head.timestamp.into();
            }
            one
        })
        .collect();
    out["auditorSet"] = config.auditor_set.into();
    out["auditors"] = auditors.into();
    Ok(out.to_string())
}

/// THE DEVICE'S OWN LOG (docs/transparency.md §Tree heads), at an accepted
/// head: `auditor_behind` (the set, the slot's id, since when) the first
/// time a slot that was fresh is not, and `auditor_back` when it is fresh
/// again. Not a finding and never shown: the head met its quorum. A slot
/// "was fresh" when it was in the view this head replaced or at the last
/// head this door accepted (kept in `auditor_slots`), so a view another door
/// moved past it still notes it. Kept by slot id, so a slot noted once is not noted again
/// at every head it stays behind, nor after a restart; an id the pinned set
/// no longer names is dropped. A record that does not decode is started
/// over; a store that cannot write it fails the door, as any lost step does.
/// Returns the lines, which the head's answer carries as `auditorLog` for
/// the client's diagnostics.
fn note_auditors_behind(
    config: &KtConfig,
    store: &KtStore<'_>,
    before: &ClientState,
    after: &ClientState,
    now: u64,
) -> Result<Vec<serde_json::Value>> {
    let fresh = |state: &ClientState, id: &str| {
        state
            .view
            .as_ref()
            .is_some_and(|view| view.slot_head(id.as_bytes()).is_some())
    };
    // Bookkeeping for the device's log only: a record that does not read is
    // started over rather than stopping the head.
    let kept = store.auditor_slots().unwrap_or_else(|_| {
        log::warn!("key transparency: auditor_slots unreadable, started over");
        store::AuditorSlots::default()
    });
    let set = config.auditor_set;
    let mut lines = Vec::new();
    let mut note = |line: &str, id: &str, since: u64| {
        let fields = serde_json::json!({ "auditorSet": set, "slot": id, "sinceMs": since });
        log::info!("key transparency: {line} {fields}");
        lines.push(serde_json::json!({
            "line": line, "auditorSet": set, "slot": id, "sinceMs": since,
        }));
    };
    let mut next = store::AuditorSlots::default();
    for slot in &config.verifier.deployment().auditors {
        let id = slot.id.as_str();
        let since = kept.behind.get(id).copied();
        if fresh(after, id) {
            next.fresh.insert(id.to_owned());
            if let Some(since) = since {
                note("auditor_back", id, since);
            }
        } else if let Some(since) = since {
            next.behind.insert(id.to_owned(), since);
        } else if fresh(before, id) || kept.fresh.contains(id) {
            next.behind.insert(id.to_owned(), now);
            note("auditor_behind", id, now);
        }
    }
    // One transaction with the head: a store that refuses this write has
    // lost a step, so the whole door rolls back, head included
    // (crate::storage, a step that fails), and the next head asks again.
    if next != kept {
        store.put_auditor_slots(&next)?;
    }
    Ok(lines)
}

/// A response the doors read, past its envelope.
pub(crate) enum Opened {
    /// The log answered.
    Answer(Box<peachy_keytrans::profile::rpc::KtAnswer>),
    /// It did not, and says nothing: `not_ready` (`no_log`), `not_found`,
    /// `unsupported_config`.
    Quiet(&'static str),
}

/// Reads the response to `request`. Bytes that do not parse as an answer to
/// it are refused as a bad argument: they are not the log's, or not this
/// request's.
pub(crate) fn open_response(response: &[u8], request: &KtRequest) -> Result<Opened> {
    use peachy_keytrans::profile::rpc::KtOutcome;
    let response = KtResponse::from_bytes(response, request)
        .map_err(|err| Error::invalid(format!("not the log's answer to that request: {err}")))?;
    Ok(match response.outcome {
        KtOutcome::Ok(answer) => Opened::Answer(answer),
        KtOutcome::NotFound => Opened::Quiet("not_found"),
        KtOutcome::UnsupportedConfig => Opened::Quiet("unsupported_config"),
        KtOutcome::NoLog => Opened::Quiet("not_ready"),
    })
}

pub(crate) fn parse_request(bytes: &[u8]) -> Result<KtRequest> {
    KtRequest::from_bytes(bytes).map_err(|err| Error::invalid(format!("not a kt request: {err}")))
}

pub(crate) fn request_bytes(request: &KtRequest) -> Result<Vec<u8>> {
    request
        .to_bytes()
        .map_err(|err| Error::invalid(format!("kt request: {err}")))
}

pub(crate) fn label_bytes(label: &Label) -> Result<Vec<u8>> {
    label
        .to_bytes()
        .map_err(|err| Error::invalid(format!("kt label: {err}")))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    out
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Base64, URL-safe or standard, padded or not.
pub(crate) fn unb64(text: &str) -> Option<Vec<u8>> {
    let normal: String = text
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(normal)
        .ok()
}

/// 32 bytes, from hex or base64.
pub(crate) fn key32(text: &str) -> Option<[u8; 32]> {
    let bytes = if text.len() == 64 {
        unhex(text)?
    } else {
        unb64(text)?
    };
    bytes.try_into().ok()
}

/// A UUID's 16 bytes (`users.actor_id` as the log's labels carry it).
pub(crate) fn actor_bytes(actor_id: &str) -> Option<[u8; 16]> {
    let digits: String = actor_id.chars().filter(|c| *c != '-').collect();
    if digits.len() != 32 {
        return None;
    }
    unhex(&digits)?.try_into().ok()
}

/// The hyphenated lowercase form of a UUID's 16 bytes.
pub(crate) fn actor_text(actor: &[u8; 16]) -> String {
    let h = hex(actor);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_pinned() {
        assert_eq!(KtMode::ALL.map(KtMode::code), [0, 1, 2]);
        assert_eq!(KtStatus::ALL.map(KtStatus::code), [0, 1, 2, 3]);
        for mode in KtMode::ALL {
            assert_eq!(KtMode::from_code(mode.code()), Some(mode));
        }
        assert_eq!(KtMode::from_code(3), None);
    }

    #[test]
    fn encodings_round_trip() {
        let actor = "aaaaaaaa-0000-4000-8000-000000000001";
        let bytes = actor_bytes(actor).unwrap();
        assert_eq!(actor_text(&bytes), actor);
        assert_eq!(actor_bytes("not-a-uuid"), None);
        assert_eq!(
            unhex(&hex(&[0, 1, 0xfe, 0xff])).unwrap(),
            vec![0, 1, 0xfe, 0xff]
        );
        assert_eq!(unhex("0g"), None);
        assert_eq!(unb64(&b64(&[0xfb, 0xff])).unwrap(), vec![0xfb, 0xff]);
        assert_eq!(unb64("+/8=").unwrap(), vec![0xfb, 0xff]);
        assert_eq!(key32(&hex(&[7; 32])), Some([7; 32]));
        assert_eq!(key32(&b64(&[7; 32])), Some([7; 32]));
    }
}

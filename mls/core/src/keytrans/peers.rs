// SPDX-License-Identifier: MIT
//! A contact's keys (docs/transparency.md §A contact's keys) and this device's own
//! proof (docs/transparency.md §Your own proof): proofs received from any
//! channel, the sessionless search that stands in for a missing one, what the
//! log is known to say about a seat, and the seat gate the adder, the founder
//! and the joiner call.

use peachy_keytrans::profile::proof_bundle::{
    credential_as_of, verify_bundle, verify_device_in_value, BundleAction, BundleError,
    DeviceClaim, ProofBundle, ProofSet, MAX_BUNDLE_BYTES, MAX_TRANSCRIPT_PROOF_SET_BYTES,
};
use peachy_keytrans::profile::rpc::{
    KtAnswer, KtDeviceAsk, KtDevices, KtGate, KtQuery, KtRequest, ProofRequest,
};
use peachy_keytrans::profile::{AccountValue, Label, MappingValue};
use peachy_keytrans::verify::{ClientState, Verifier};
use peachy_keytrans::wire::{Credential, CredentialBody, SearchRequest};
use serde::Deserialize;
use tls_codec::Size;

use super::seats::{lists_kt_proofs, Count, Door, Judged};
use super::store::{
    KeptBundle, PeerRecord, Taken, Took, WaitingBundle, WaitingSource, WAITING_MAX_AGE_MS,
};
use super::verdict::{refuses, unpublished, verdict, Claim};
use super::{
    actor_bytes, actor_text, b64, hex, key32, label_bytes, open_response, parse_request,
    request_bytes, KtMode, KtStatus, Opened, Report,
};
use crate::error::{CredentialRejection, Error, Result};
use crate::identity::PeachyIdentity;
use crate::welcome_frame::WELCOME_PROOFS_MAX_ACCOUNTS;

/// The account certificate check every proof makes (check 8 of
/// docs/transparency.md §The proof bundle).
fn account_sig_ok(account_key: &[u8; 32], device_key: &[u8; 32], sig: &[u8; 64]) -> bool {
    crate::verify_account_device(account_key, device_key, sig)
}

/// `kt_search_request`'s argument.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SearchFor {
    /// A contact's account: its leaf's account key opens the gate, and a
    /// device key asks for that device's proof of membership. A version asks
    /// for the label's value at that version instead of its greatest (the
    /// fixed-version search that proves a key was replaced,
    /// docs/transparency.md §Require), under the same gate.
    #[serde(rename_all = "camelCase")]
    Account {
        actor_id: String,
        account_key: String,
        #[serde(default)]
        device_key: Option<String>,
        #[serde(default)]
        version: Option<u32>,
    },
    /// Who holds a handle, as the server answered it. Always the greatest
    /// version: a `version` here is refused, not dropped.
    #[serde(rename_all = "camelCase")]
    Handle {
        handle: String,
        actor_id: String,
        #[serde(default)]
        version: Option<u32>,
    },
    /// Who holds a phone number, under contact discovery's blind index.
    /// Always the greatest version, like a handle.
    #[serde(rename_all = "camelCase")]
    Phone {
        lookup: String,
        actor_id: String,
        #[serde(default)]
        version: Option<u32>,
    },
}

impl crate::Client {
    /// The request for this device's own transparency proof (`KtProof`,
    /// docs/transparency.md §Your own proof), anchored at the newest
    /// distinguished entry this client holds. Refused before the first verified
    /// head.
    pub fn kt_proof_request(&self) -> Result<Vec<u8>> {
        let (_, store) = self.kt_on()?;
        let state = store.client_state()?;
        let position = state
            .distinguished
            .last()
            .map(|d| d.position)
            .ok_or_else(|| Error::invalid("no verified head yet: apply a head first"))?;
        let label = label_bytes(&Label::account(self.kt_own_actor()?))?;
        let query = KtQuery::Proof {
            request: ProofRequest {
                label,
                position,
                device_key: self.identity().device_key,
            },
        };
        let gate = self.kt_account_gate(&query, false)?;
        request_bytes(&KtRequest::new(query, gate))
    }

    /// Verify the answer to [`Self::kt_proof_request`] and keep it as this
    /// device's own proof. Returns JSON:
    ///
    /// ```json
    /// {"outcome": "ok" | "not_in_set" | "not_in_log" | "missing" |
    ///             "need_head" | "need_auditor_key" | "not_found" |
    ///             "not_ready" | "unsupported_config",
    ///  "version": 3, "provisional": false}
    /// ```
    ///
    /// `not_in_set`: the log's set does not hold this device yet (the proof
    /// it held is dropped). `need_head`: the proof is anchored at an entry
    /// this client does not hold; apply a head and ask again.
    pub fn kt_apply_proof(&mut self, request: &[u8], response: &[u8]) -> Result<String> {
        self.synced(|client| client.kt_apply_proof_now(request, response))
    }

    fn kt_apply_proof_now(&self, request: &[u8], response: &[u8]) -> Result<String> {
        let (config, store) = self.kt_on()?;
        let request = parse_request(request)?;
        if !matches!(request.query, KtQuery::Proof { .. }) {
            return Err(Error::invalid("that is not a proof request"));
        }
        let answer = match open_response(response, &request)? {
            Opened::Answer(answer) => answer,
            Opened::Quiet(outcome) => return Ok(outcome_json(outcome)),
        };
        if !matches!(*answer, KtAnswer::Proof { .. }) {
            return Err(Error::invalid("the log answered another operation"));
        }
        let Some(bundle) = answer.into_bundle() else {
            store.delete_own_proof()?;
            return Ok(outcome_json("not_in_set"));
        };
        let me = self.identity();
        let actor_id = self.kt_own_actor()?;
        let account_identity_key = me
            .account_key
            .or_else(|| self.held_account_identity())
            .ok_or_else(|| Error::invalid("this device holds no account key"))?;
        let claim = DeviceClaim {
            actor_id,
            account_identity_key,
            device_id: me.device_id.as_bytes(),
            device_key: me.device_key,
        };
        let state = store.client_state()?;
        match verify_bundle(&config.verifier, &state, &bundle, &claim, account_sig_ok) {
            Ok(verified) => {
                let bytes = bundle
                    .to_bytes()
                    .map_err(|err| Error::invalid(format!("proof bundle: {err}")))?;
                let mut record = store.peer(&me.actor_id)?.unwrap_or_default();
                let taken = Taken {
                    now: self.kt_now(),
                    as_of_ms: verified.as_of_ms,
                    from_search: false,
                };
                let took = record.fold(
                    verified.version,
                    false,
                    &verified.account_identity_key,
                    Some(&verified.device_set_root),
                    taken,
                );
                if !took.kept() {
                    // An older version than this device holds, or another
                    // value at the same one: not a proof to publish.
                    return Ok(outcome_json("missing"));
                }
                store.put_own_proof(&bytes)?;
                // Evidence the log holds this account: from here on a
                // self-check that cannot finish is named (`kt_owner_stale`),
                // whatever later answers do to the proof kept.
                let mut own = store.self_record()?;
                if own.evidence_at_ms.is_none() {
                    own.evidence_at_ms = Some(self.kt_now());
                    store.put_self_record(&own)?;
                }
                // A provisional proof is this device's to publish until its
                // standard one comes, and proves nothing to a reader, this
                // device included: the own record is written from a
                // standard proof only.
                if verified.pending.is_none() {
                    record.add_device(&me.device_id, &me.device_key);
                    store.put_peer(&me.actor_id, &record)?;
                }
                Ok(serde_json::json!({
                    "outcome": "ok",
                    "version": verified.version,
                    "provisional": verified.pending.is_some(),
                })
                .to_string())
            }
            Err(err) => Ok(outcome_json(bundle_outcome(&err))),
        }
    }

    /// This device's own verified transparency proof, for publishing beside
    /// its key packages and framing; empty, and no error, when it holds none
    /// (and while key transparency is off).
    pub fn kt_own_proof(&self) -> Result<Vec<u8>> {
        match self.kt_any() {
            None => Ok(Vec::new()),
            Some((_, store)) => Ok(store.own_proof()?.unwrap_or_default()),
        }
    }

    /// Verify a contact's transparency proof bundle from any channel (beside
    /// a key package, in a transcript frame, in a Welcome frame) and keep
    /// what it shows (docs/transparency.md §The proof bundle). Verifying never
    /// changes this client's view of the log. Returns JSON:
    ///
    /// ```json
    /// {"outcome": "verified" | "not_in_log" | "unpublished" | "missing" |
    ///             "need_head" | "need_auditor_key" | "stale",
    ///  "actorId": "…", "deviceId": "…", "version": 3, "asOfMs"?: 0}
    /// ```
    ///
    /// `missing`: the bundle says nothing (wait for the sender's next one,
    /// or fetch with [`Self::kt_search_request`]); so is a provisional
    /// bundle, whose head only the log signed. `stale`: it verified, for
    /// an older version than one already kept. `asOfMs`, on `verified`: the
    /// time the proof speaks for (docs/transparency.md §The in-band writer), never
    /// later than this device's clock.
    /// `not_in_log` is the log's answer to this bundle: the account closed.
    /// `unpublished`: the set holds the device under a certificate that
    /// does not verify, which is not a mismatch. `stale`: a version older
    /// than the one this device holds, which writes nothing; `missing` also
    /// for another value at the version it holds. What a door reads is
    /// [`Self::kt_status`].
    ///
    /// This is the channel of the bundles beside key packages: one that
    /// answers `need_head` or `need_auditor_key` marks the head asked next,
    /// within a minute, as a door's (the `kt_head_asked` tally).
    pub fn kt_receive_proof(&mut self, proof: &[u8]) -> Result<String> {
        self.synced(|client| {
            let now = client.kt_now();
            let mut keep = Vec::new();
            let shown = client.kt_receive_proof_now(
                proof,
                ProofSource::KeyPackage,
                &HeldLeaves::none(),
                now,
                &mut keep,
            )?;
            client.kt_keep(keep)?;
            let shown = shown.to_string();
            client.kt_door_bundle(&shown)?;
            Ok(shown)
        })
    }

    /// Verify every bundle of a proof set (docs/transparency.md §Proofs in frames:
    /// a transcript frame's `kt` key, base64-decoded by the client) as
    /// [`Self::kt_receive_proof`] does one. Returns a JSON array of its
    /// results, in the set's order; an empty array when the bytes are no set
    /// this build reads (a set never decides whether a message is shown).
    /// Pairs past the 128th account, those of an account whose credential
    /// cannot verify, and a pair repeated, are `missing` unread; bytes past
    /// [`MAX_TRANSCRIPT_PROOF_SET_BYTES`], more than any writer puts in a
    /// frame, are no set.
    pub fn kt_receive_proof_set(&mut self, set: &[u8]) -> Result<String> {
        self.synced(|client| {
            let _ = client.kt_on()?;
            // No writer puts more in a frame, and no client hands on more.
            if set.len() > MAX_TRANSCRIPT_PROOF_SET_BYTES {
                return Ok("[]".to_owned());
            }
            let Ok(set) = ProofSet::from_bytes(set) else {
                return Ok("[]".to_owned());
            };
            let held = client.kt_held_leaves(&[]);
            let now = client.kt_now();
            let mut keep = Vec::new();
            let results = client.kt_receive_set(
                &set,
                ProofSource::Frame,
                &held,
                now,
                |_, _| true,
                &mut keep,
            )?;
            client.kt_keep(keep)?;
            Ok(serde_json::Value::Array(results).to_string())
        })
    }

    /// Verify the proofs a Welcome frame carried
    /// (docs/transparency.md §Proofs in frames), matched to the leaves of the group
    /// just joined, keeping what verifies. Called by the join itself, which
    /// logs an error from here and goes on: nothing here refuses the
    /// Welcome.
    ///
    /// `joining`: the device keys of the leaves of the group being joined,
    /// which this client does not hold yet, so that their bundles are kept
    /// (or wait for a head) as a held group's are.
    pub(crate) fn kt_receive_welcome_proofs(
        &self,
        set: &ProofSet,
        joining: &[(String, [u8; 32])],
    ) -> Result<()> {
        if self.kt_any().is_none() {
            return Ok(());
        }
        let keys: Vec<[u8; 32]> = joining.iter().map(|(_, key)| *key).collect();
        let held = self.kt_held_leaves(&keys);
        let now = self.kt_now();
        let mut keep = Vec::new();
        // Only the pairs for a leaf of the tree being joined are read.
        self.kt_receive_set(
            set,
            ProofSource::Welcome,
            &held,
            now,
            |actor, key| joining.iter().any(|(a, k)| a == actor && k == key),
            &mut keep,
        )?;
        self.kt_keep(keep)
    }

    /// The device keys of every leaf of every group this client holds, and
    /// `also`: the leaves whose bundles are kept from a frame or a Welcome.
    pub(crate) fn kt_held_leaves(&self, also: &[[u8; 32]]) -> HeldLeaves {
        let mut keys: std::collections::HashSet<[u8; 32]> = also.iter().copied().collect();
        for group in self.groups.values() {
            for member in group.members() {
                if let Ok(key) = <[u8; 32]>::try_from(member.signature_key.as_slice()) {
                    keys.insert(key);
                }
            }
        }
        HeldLeaves(keys)
    }

    /// Verify the bundles that waited for a head or an auditor key again
    /// (docs/transparency.md §The in-band writer), after a head or an auditor key
    /// was taken: each that verifies is kept, each that still waits and
    /// still qualifies waits on (from when it first did), and the rest go,
    /// with any that waited [`WAITING_MAX_AGE_MS`]. Returns how many
    /// verified.
    pub(crate) fn kt_recheck_waiting(&self) -> Result<usize> {
        let Some((_, store)) = self.kt_any() else {
            return Ok(0);
        };
        let waiting = store.take_waiting()?;
        if waiting.is_empty() {
            return Ok(0);
        }
        let now = self.kt_now();
        let held = self.kt_held_leaves(&[]);
        let mut verified = 0;
        let mut keep = Vec::new();
        for (entry, bytes) in waiting {
            if now.saturating_sub(entry.since_ms) >= WAITING_MAX_AGE_MS {
                continue;
            }
            let source = match entry.source {
                WaitingSource::KeyPackage => ProofSource::KeyPackage,
                WaitingSource::Frame => ProofSource::Frame,
            };
            let shown =
                self.kt_receive_proof_now(&bytes, source, &held, entry.since_ms, &mut keep)?;
            if shown["outcome"] == "verified" {
                verified += 1;
            }
        }
        self.kt_keep(keep)?;
        Ok(verified)
    }

    /// [`Self::kt_recheck_waiting`] after a head or an auditor key that
    /// verified and is already stored: a failure here is logged, and does
    /// not undo what verified.
    pub(crate) fn kt_recheck_waiting_logged(&self) -> usize {
        self.kt_recheck_waiting().unwrap_or_else(|err| {
            log::warn!("key transparency: waiting bundles not checked again: {err}");
            0
        })
    }

    /// Keeps what [`Self::kt_receive_proof_now`] verified for keeping, in one
    /// pass over the index.
    fn kt_keep(&self, keep: Vec<(KeptBundle, Vec<u8>)>) -> Result<()> {
        match self.kt_any() {
            Some((_, store)) if !keep.is_empty() => store.keep_bundles(keep),
            _ => Ok(()),
        }
    }

    /// One bundle from `source`. `held`: the leaves a frame's or a Welcome's
    /// bundle is kept for. `since`: when the bundle first arrived, for one
    /// that waits. A bundle to keep goes on `keep`, for the caller to keep
    /// with the rest of its batch ([`Self::kt_keep`]).
    fn kt_receive_proof_now(
        &self,
        proof: &[u8],
        source: ProofSource,
        held: &HeldLeaves,
        since: u64,
        keep: &mut Vec<(KeptBundle, Vec<u8>)>,
    ) -> Result<serde_json::Value> {
        let _ = self.kt_on()?;
        let Ok(bundle) = ProofBundle::from_bytes(proof) else {
            return Ok(outcome_value("missing"));
        };
        self.kt_receive_bundle_now(&bundle, source, held, since, keep)
    }

    /// Reads `set`'s pairs one at a time (docs/transparency.md §The in-band writer)
    /// with work bounded whatever its sender wrote: at most
    /// [`WELCOME_PROOFS_MAX_ACCOUNTS`] accounts; an account skipped whole
    /// when its credential is provisional, past a bundle's bound, names no
    /// account or holds no account value, or does not verify for any reason
    /// but a head or an auditor key this client lacks; of each account only
    /// the (actor, device key) pairs `wanted` accepts, each once. Each pair's bundle is built when it is
    /// read and dropped after: no credential is copied per device up front.
    /// One result per pair, in the set's order, `missing` for one not read.
    fn kt_receive_set(
        &self,
        set: &ProofSet,
        source: ProofSource,
        held: &HeldLeaves,
        since: u64,
        wanted: impl Fn(&str, &[u8; 32]) -> bool,
        keep: &mut Vec<(KeptBundle, Vec<u8>)>,
    ) -> Result<Vec<serde_json::Value>> {
        let (config, store) = self.kt_on()?;
        let state = store.client_state()?;
        let mut results = Vec::new();
        let mut seen: std::collections::HashSet<(String, [u8; 32])> =
            std::collections::HashSet::new();
        for (index, account) in set.accounts.iter().enumerate() {
            let actor = match Label::from_bytes(&account.credential.label) {
                Ok(Label::Account { actor_id }) => Some(actor_text(&actor_id)),
                _ => None,
            };
            let read = index < WELCOME_PROOFS_MAX_ACCOUNTS
                && actor.as_deref().is_some_and(|actor| {
                    account
                        .devices
                        .iter()
                        .any(|device| wanted(actor, &device.entry.device_key))
                })
                && account_readable(&config.verifier, &state, &account.credential);
            for device in &account.devices {
                let pair = actor
                    .as_deref()
                    .filter(|actor| read && wanted(actor, &device.entry.device_key))
                    .map(|actor| (actor.to_owned(), device.entry.device_key));
                // A pair not read, or read once already, is missing.
                if !pair.is_some_and(|pair| seen.insert(pair)) {
                    results.push(outcome_value("missing"));
                    continue;
                }
                let bundle = ProofBundle::new(account.credential.clone(), device.clone());
                results.push(self.kt_receive_bundle_now(&bundle, source, held, since, keep)?);
            }
        }
        Ok(results)
    }

    /// [`Self::kt_receive_proof_now`] for a bundle already read.
    fn kt_receive_bundle_now(
        &self,
        bundle: &ProofBundle,
        source: ProofSource,
        held: &HeldLeaves,
        since: u64,
        keep: &mut Vec<(KeptBundle, Vec<u8>)>,
    ) -> Result<serde_json::Value> {
        let (config, store) = self.kt_on()?;
        // Another device's provisional bundle proves nothing
        // (docs/transparency.md §The in-band writer): its head is signed by the log
        // alone, and a bundle cannot carry its consistency with this device's
        // auditor-backed view. Missing, with nothing written, kept or put to
        // wait.
        if !bundle.is_standard() {
            return Ok(outcome_value("missing"));
        }
        let Ok(Label::Account { actor_id }) = Label::from_bytes(&bundle.credential.label) else {
            return Ok(outcome_value("missing"));
        };
        // The claim is the bundle's own: the receiver compares the account
        // key with the leaf's at `kt_status`.
        let (account_identity_key, closed) =
            match AccountValue::from_bytes(&bundle.credential.value.value) {
                Ok(AccountValue::Live {
                    account_identity_key,
                    ..
                }) => (account_identity_key, false),
                Ok(AccountValue::Closed) => ([0; 32], true),
                Err(_) => return Ok(outcome_value("missing")),
            };
        let Ok(device_id) = std::str::from_utf8(&bundle.device.entry.device_id) else {
            return Ok(outcome_value("missing"));
        };
        let device_key = bundle.device.entry.device_key;
        let claim = DeviceClaim {
            actor_id,
            account_identity_key,
            device_id: device_id.as_bytes(),
            device_key,
        };
        let actor = actor_text(&actor_id);
        let state = store.client_state()?;
        let now = self.kt_now();
        let version = bundle.credential.version;
        let shown = |outcome: &str| {
            serde_json::json!({
                "outcome": outcome,
                "actorId": actor,
                "deviceId": device_id,
                "version": version,
            })
        };
        // Kept (or put to wait) only from a key package the client fetched,
        // or for a leaf of a group this client holds: a frame's bundle for
        // anybody else is read and let go.
        let keeps = source == ProofSource::KeyPackage || held.0.contains(&device_key);
        // A proof that verified and speaks against the device: the time it
        // speaks for, from its credential (verified again: these refusals
        // come only after the credential verified).
        let refused_as_of = || {
            config
                .verifier
                .verify_credential(&state, &bundle.credential)
                .ok()
                .and_then(|result| {
                    credential_as_of(&state, &bundle.credential, result.pending.as_ref())
                })
                .unwrap_or(0)
        };
        let mut record = store.peer(&actor)?.unwrap_or_default();
        match verify_bundle(&config.verifier, &state, bundle, &claim, account_sig_ok) {
            Ok(verified) => {
                let taken = Taken {
                    now,
                    as_of_ms: verified.as_of_ms,
                    from_search: false,
                };
                match record.fold(
                    verified.version,
                    false,
                    &verified.account_identity_key,
                    Some(&verified.device_set_root),
                    taken,
                ) {
                    Took::Replaced | Took::Same => {}
                    Took::Stale => return Ok(shown("stale")),
                    // Another value for a version this device holds: no
                    // proof of anything (docs/transparency.md §The in-band writer).
                    Took::Conflict => return Ok(shown("missing")),
                }
                record.add_device(device_id, &device_key);
                store.put_peer(&actor, &record)?;
                let as_of_ms = verified.as_of_ms.min(now);
                if keeps {
                    if let Ok(bytes) = bundle.to_bytes() {
                        keep.push((
                            KeptBundle {
                                actor_id: actor.clone(),
                                device_key: hex(&device_key),
                                version: verified.version,
                                as_of_ms,
                                verified_at_ms: now,
                            },
                            bytes,
                        ));
                    }
                }
                let mut out = shown("verified");
                out["asOfMs"] = as_of_ms.into();
                Ok(out)
            }
            Err(BundleError::Closed) if closed => {
                let taken = Taken {
                    now,
                    as_of_ms: refused_as_of(),
                    from_search: false,
                };
                match record.fold(version, true, &[], None, taken) {
                    Took::Replaced | Took::Same => {
                        store.put_peer(&actor, &record)?;
                        Ok(shown("not_in_log"))
                    }
                    Took::Stale => Ok(shown("stale")),
                    Took::Conflict => Ok(shown("missing")),
                }
            }
            // Check 8: the set holds this device under a certificate that
            // does not verify. Not published, never a mismatch.
            Err(BundleError::BadAccountSignature) => {
                let taken = Taken {
                    now,
                    as_of_ms: refused_as_of(),
                    from_search: false,
                };
                match record.fold(version, false, &account_identity_key, None, taken) {
                    Took::Replaced | Took::Same => {
                        record.add_bad_cert(&device_key);
                        store.put_peer(&actor, &record)?;
                        Ok(shown("unpublished"))
                    }
                    Took::Stale => Ok(shown("stale")),
                    Took::Conflict => Ok(shown("missing")),
                }
            }
            Err(err) => {
                let waits = matches!(
                    err.action(),
                    BundleAction::NeedDistinguished | BundleAction::NeedAuditorKey
                );
                let wait = if waits && keeps {
                    bundle.to_bytes().ok()
                } else {
                    None
                };
                if let Some(bytes) = wait {
                    store.put_waiting(
                        WaitingBundle {
                            actor_id: actor.clone(),
                            device_key: hex(&device_key),
                            source: match source {
                                ProofSource::KeyPackage => WaitingSource::KeyPackage,
                                // A Welcome's bundle waits as a held leaf's:
                                // the group is held once the join is done.
                                ProofSource::Frame | ProofSource::Welcome => WaitingSource::Frame,
                            },
                            since_ms: since.min(now),
                        },
                        &bytes,
                    )?;
                }
                Ok(shown(bundle_outcome(&err)))
            }
        }
    }

    /// A sessionless `KtSearch` (docs/transparency.md §A contact's keys) for the
    /// label `label_json` names:
    ///
    /// ```json
    /// {"kind": "account", "actorId": "…", "accountKey": "<hex|b64>", "deviceKey"?: "<hex|b64>", "version"?: 3}
    /// {"kind": "handle", "handle": "ada", "actorId": "…"}
    /// {"kind": "phone", "lookup": "<hex|b64>", "actorId": "…"}
    /// ```
    ///
    /// The account key is the one the contact's leaf carries; the actor is
    /// the one the server answered for the handle or number.
    ///
    /// `version` (accounts only) asks for the label's value at that version
    /// rather than its greatest: the asked-for check sends it once, for the
    /// version before the one a search answered, when that answer held
    /// another key or a closed account (docs/transparency.md
    /// §Require). Its answer proves the leaf's key was the account's there, so
    /// the next door reads the key as replaced, `not_in_log`.
    ///
    /// The request is gated on what it names (`KtGate::AccountKey` with
    /// that account key, `KtGate::Actor` with that actor), and the log
    /// checks the gate before it answers (`check_gate`): it opens only if
    /// the label held that key or actor at its current version or the one
    /// before. So a search for a key the log never held for the account
    /// (one a member minted and certified under the person's name), or
    /// held only two or more versions back, answers `not_found`, and
    /// [`Self::kt_apply_search`] stores nothing for it: a device learns
    /// nothing about the person from a forged pair, and the person's real
    /// key is proven only by a search of its own.
    pub fn kt_search_request(&self, label_json: &str) -> Result<Vec<u8>> {
        let (_, store) = self.kt_on()?;
        let state = store.client_state()?;
        let asked: SearchFor = serde_json::from_str(label_json)
            .map_err(|err| Error::invalid(format!("search label: {err}")))?;
        let actor =
            |text: &str| actor_bytes(text).ok_or_else(|| Error::invalid("actorId is not a UUID"));
        let mut fixed = None;
        let (label, devices, gate) = match asked {
            SearchFor::Account {
                actor_id,
                account_key,
                device_key,
                version,
            } => {
                fixed = version;
                let account_identity_key = key32(&account_key)
                    .ok_or_else(|| Error::invalid("accountKey is not 32 bytes"))?;
                let devices = match device_key {
                    None => KtDeviceAsk::None,
                    Some(key) => KtDeviceAsk::One {
                        device_key: key32(&key)
                            .ok_or_else(|| Error::invalid("deviceKey is not 32 bytes"))?,
                    },
                };
                (
                    Label::account(actor(&actor_id)?),
                    devices,
                    KtGate::AccountKey {
                        account_identity_key,
                    },
                )
            }
            SearchFor::Handle {
                version: Some(_), ..
            }
            | SearchFor::Phone {
                version: Some(_), ..
            } => return Err(Error::invalid("only an account search names a version")),
            SearchFor::Handle {
                handle, actor_id, ..
            } => (
                Label::handle(&handle).map_err(|err| Error::invalid(format!("handle: {err}")))?,
                KtDeviceAsk::None,
                KtGate::Actor {
                    actor_id: actor(&actor_id)?,
                },
            ),
            SearchFor::Phone {
                lookup, actor_id, ..
            } => (
                Label::phone(
                    key32(&lookup).ok_or_else(|| Error::invalid("lookup is not 32 bytes"))?,
                ),
                KtDeviceAsk::None,
                KtGate::Actor {
                    actor_id: actor(&actor_id)?,
                },
            ),
        };
        let query = KtQuery::Search {
            request: SearchRequest {
                last: state.last(),
                label: label_bytes(&label)?,
                version: fixed,
            },
            devices,
        };
        request_bytes(&KtRequest::new(query, gate))
    }

    /// Verify the answer to [`Self::kt_search_request`] and keep what it
    /// shows. Returns JSON:
    ///
    /// ```json
    /// {"outcome": "verified" | "not_in_log" | "unpublished" | "not_found" |
    ///             "not_ready" | "log_fault" | "need_auditor_key" | "retry" |
    ///             "unsupported_config" | "stale",
    ///  "version": 3}
    /// ```
    ///
    /// `unpublished`: an account search's value holds the leaf's key, and
    /// the log left the asked device out of the set, or holds it under a
    /// certificate that does not verify. Not a mismatch: a peer cannot be
    /// shown that a device is absent, and one the log has not reached yet
    /// looks the same (docs/transparency.md §Failures). `not_in_log`
    /// means the value holds another key or a closed account, and the
    /// asked-for check follows with one fixed-version search for
    /// `version - 1` under the same gate. `stale`: an answer for a version
    /// older than the one this device holds, which writes nothing; `retry`
    /// also for another value at the version it holds, which proves
    /// nothing and writes nothing (docs/transparency.md §The in-band writer).
    ///
    /// A fixed-version search (`"version"` in the label) answered below the
    /// version this device holds says nothing about the newest: when its
    /// value holds the gate's key and the newest does not, the key is kept
    /// as replaced and the answer is `not_in_log` (the next door refuses
    /// it); otherwise `stale`. Answered at or above it, its value is kept
    /// as an unversioned search's is, but it is never kept as a search's
    /// proof: it shows the value at that version, not that no version is
    /// above it, so only an unversioned search proves a signer.
    ///
    /// `verified`: the log's current value holds the account key (and the
    /// device, when one was asked), or maps the handle or number to the
    /// actor. `not_in_log`: it verified, and does not. `not_found`: the log
    /// says nothing, which for a handle or a number includes "held by
    /// someone else" (its gate shuts on the wrong actor).
    ///
    /// An account search for a key the account's label held at neither its
    /// current version nor the one before (a key the log never held, above
    /// all) is `not_found` too: the gate shuts, and nothing is stored (no
    /// value, no version, nothing under `peer/<actor>`), so it proves
    /// nothing for any other key of that person. The one thing kept is that
    /// the last search for the account missed (`search_miss/<actor>`), which
    /// only the door tallies read, as a cause. A stored value comes only from an
    /// answer the gate let through, so `not_in_log` for an account key the
    /// current value doesn't hold means the label held it a version back
    /// and has moved on since (to a new key, or closed).
    pub fn kt_apply_search(&mut self, request: &[u8], response: &[u8]) -> Result<String> {
        self.synced(|client| client.kt_apply_search_now(request, response))
    }

    fn kt_apply_search_now(&self, request_bytes: &[u8], response: &[u8]) -> Result<String> {
        let (config, store) = self.kt_on()?;
        let request = parse_request(request_bytes)?;
        let KtQuery::Search {
            request: asked,
            devices: asked_devices,
        } = &request.query
        else {
            return Err(Error::invalid("that is not a search request"));
        };
        let answer = match open_response(response, &request)? {
            Opened::Answer(answer) => answer,
            Opened::Quiet(outcome) => {
                self.kt_search_answered(&store, &asked.label, outcome == "not_found")?;
                return Ok(outcome_json(outcome));
            }
        };
        let KtAnswer::Search {
            devices,
            response: answered,
        } = *answer
        else {
            return Err(Error::invalid("the log answered another operation"));
        };
        let mut state = store.client_state()?;
        let before = state.clone();
        let now = self.kt_now();
        let found = match config
            .verifier
            .verify_search(&mut state, asked, &answered, now)
        {
            Ok(found) => {
                self.kt_search_answered(&store, &asked.label, false)?;
                found
            }
            Err(err) => {
                let mut report = Report::new(store.self_record()?.ready);
                let outcome =
                    self.kt_failed(&store, &before, &mut report, "search", &err, response)?;
                return Ok(outcome_json(outcome));
            }
        };
        store.put_client_state(&state)?;
        // A search answers from the head it verified under: the value is
        // known as of that head's rightmost entry. Only a greatest-version
        // search shows the value is the newest, so only it is a search's
        // proof.
        let taken = Taken {
            now,
            as_of_ms: state
                .view
                .as_ref()
                .and_then(|view| view.frontier.last())
                .map_or(0, |entry| entry.timestamp),
            from_search: asked.version.is_none(),
        };
        let version = found.version;
        let label = Label::from_bytes(&asked.label)
            .map_err(|err| Error::invalid(format!("kt label: {err}")))?;
        let outcome = match label {
            Label::Account { actor_id } => {
                let actor = actor_text(&actor_id);
                let KtGate::AccountKey {
                    account_identity_key: leaf_key,
                } = request.gate
                else {
                    // Only a request this client built is read here.
                    return Err(Error::invalid("an account search without its account key"));
                };
                let mut record = store.peer(&actor)?.unwrap_or_default();
                // A fixed-version search (docs/transparency.md
                // §Require) answered below the version this device holds.
                let below = asked.version.is_some() && version < record.version;
                let outcome = match AccountValue::from_bytes(&found.value) {
                    Err(_) => "not_in_log",
                    // Below the version this device holds: the value there,
                    // and nothing about the newest. A live value holding the
                    // gate's key proves the key was the account's then, so
                    // the newest, which holds another key or is closed,
                    // replaced it.
                    Ok(AccountValue::Live {
                        account_identity_key,
                        ..
                    }) if below => {
                        if account_identity_key == leaf_key
                            && record.add_earlier(&account_identity_key, version)
                        {
                            "not_in_log"
                        } else {
                            "stale"
                        }
                    }
                    Ok(_) if below => "stale",
                    Ok(AccountValue::Closed) => {
                        match record.fold(version, true, &[], None, taken) {
                            Took::Replaced | Took::Same => "not_in_log",
                            Took::Stale => "stale",
                            Took::Conflict => "retry",
                        }
                    }
                    Ok(AccountValue::Live {
                        account_identity_key,
                        device_set_root,
                    }) => {
                        // An older version than this device holds writes
                        // nothing, and another value at the version it holds
                        // proves nothing (docs/transparency.md
                        // §The in-band writer): neither touches the record's devices.
                        let took = record.fold(
                            version,
                            false,
                            &account_identity_key,
                            Some(&device_set_root),
                            taken,
                        );
                        if took == Took::Stale {
                            "stale"
                        } else if took == Took::Conflict {
                            "retry"
                        } else if account_identity_key != leaf_key {
                            "not_in_log"
                        } else {
                            match (asked_devices, devices) {
                                (KtDeviceAsk::One { device_key }, KtDevices::One { proof }) => {
                                    let id = String::from_utf8_lossy(&proof.entry.device_id)
                                        .into_owned();
                                    let claim = DeviceClaim {
                                        actor_id,
                                        account_identity_key,
                                        device_id: &proof.entry.device_id,
                                        device_key: *device_key,
                                    };
                                    match verify_device_in_value(
                                        &found.value,
                                        &claim,
                                        &proof,
                                        account_sig_ok,
                                    ) {
                                        Ok(_) => {
                                            record.add_device(&id, device_key);
                                            "verified"
                                        }
                                        // The account key is the leaf's and
                                        // live, so only check 8 is left: a
                                        // certificate that does not verify.
                                        Err(err) if err.action() == BundleAction::NotInLog => {
                                            record.add_bad_cert(device_key);
                                            "unpublished"
                                        }
                                        Err(_) => "retry",
                                    }
                                }
                                (KtDeviceAsk::One { device_key }, _) => {
                                    // The log's answer: that device is not in
                                    // the set its verified value commits to.
                                    record.add_absent(device_key);
                                    "unpublished"
                                }
                                _ => "verified",
                            }
                        }
                    }
                };
                if !matches!(outcome, "stale" | "retry") {
                    store.put_peer(&actor, &record)?;
                }
                outcome
            }
            Label::Handle { .. } | Label::Phone { .. } => {
                let KtGate::Actor { actor_id } = request.gate else {
                    return Err(Error::invalid("a mapping search without its actor"));
                };
                match MappingValue::from_bytes(&found.value) {
                    Ok(MappingValue {
                        actor_id: Some(logged),
                    }) if logged == actor_id => "verified",
                    _ => "not_in_log",
                }
            }
            Label::AuditorInstance { .. } => "verified",
        };
        Ok(serde_json::json!({ "outcome": outcome, "version": version }).to_string())
    }

    /// What the log is known to say about `device_id` under `device_key`, of
    /// `actor_id` under `account_key` (docs/transparency.md §A contact's keys), as
    /// JSON: `{"state": "verified" | "unverified" | "not_in_log" | "not_ready",
    /// "checkedAtMs"?: n, "asOfMs"?: n, "unpublished"?: true}`. Never fails: anything this client cannot
    /// answer from what it verified is `unverified`, or `not_ready` before
    /// its first verified head (and while key transparency is off).
    /// `checkedAtMs` is when this device verified, `asOfMs` the time the
    /// proof speaks for; a `verified` result lapses to `unverified`
    /// `PROOF_MAX_AGE_MS` after its `asOfMs` (docs/transparency.md
    /// §The in-band writer).
    ///
    /// `not_in_log` is the proven mismatch of docs/transparency.md
    /// §Require and nothing else: the account is closed, or its key was replaced
    /// after this device verified the claimed one, while this device's view
    /// is not at fault. The one state a `Require` door refuses.
    /// `unpublished` rides on `unverified`: the account's value holds the
    /// claimed key, and the log answered that the device is not in its set,
    /// or that its logged certificate does not verify (the unpublished-device
    /// notice's input, never a refusal).
    pub fn kt_status(
        &self,
        actor_id: &str,
        account_key: &[u8],
        device_id: &str,
        device_key: &[u8],
    ) -> String {
        let claim = Claim {
            account_key,
            device_id,
            device_key,
        };
        let (status, record) = self.kt_verdict(actor_id, &claim);
        let mut out = serde_json::json!({ "state": status.name() });
        if let Some(record) = &record {
            if status != KtStatus::NotReady && status != KtStatus::Unverified {
                out["checkedAtMs"] = record.checked_at_ms.into();
                out["asOfMs"] = record.as_of().into();
            }
        }
        if status == KtStatus::Unverified && unpublished(record.as_ref(), &claim) {
            out["unpublished"] = true.into();
        }
        out.to_string()
    }

    /// THE VERDICT (docs/transparency.md §Require) a door and the status
    /// read for one claim of `actor_id`: `Verified`, `NotInLog` (the proven
    /// mismatch: the account closed, or the claimed key replaced after this
    /// device verified it, and this device's view not at fault),
    /// `Unverified` for everything else, or `NotReady` before a first
    /// verified head (which a door reads as unverified). Reads only, and
    /// sends nothing.
    pub(crate) fn kt_verdict(
        &self,
        actor_id: &str,
        claim: &Claim<'_>,
    ) -> (KtStatus, Option<PeerRecord>) {
        let Some((_, store)) = self.kt_any() else {
            return (KtStatus::NotReady, None);
        };
        match store.client_state() {
            Ok(state) if state.view.is_some() => {}
            _ => return (KtStatus::NotReady, None),
        }
        let Ok(Some(record)) = store.peer(actor_id) else {
            return (KtStatus::Unverified, None);
        };
        // A fault that cannot be read is a fault: no mismatch is proven.
        let faulted = !matches!(store.fault(), Ok(None));
        let status = verdict(Some(&record), faulted, claim, self.kt_now());
        (status, Some(record))
    }

    /// What this client should fetch, and what it should say, as JSON:
    ///
    /// ```json
    /// {"fetch": ["<actor id>", …],
    ///  "notices": [{"groupId": "…", "actorId": "…", "deviceId": "…",
    ///               "kind": "unpublished_device"},
    ///              {"groupId": "…", "actorId": "…",
    ///               "accountKey": "<standard base64>",
    ///               "kind": "unverified_stale"}]}
    /// ```
    ///
    /// `fetch`: actors seated in a group this client holds whose keys no
    /// verified proof covers (or covers under another account key): fetch
    /// with [`Self::kt_search_request`] after the spec's random delay.
    /// `notices`: leaves the log answered are not among their person's
    /// published devices, or holds under a certificate that does not verify
    /// (`unpublished_device`, `unpublished` in [`Self::kt_status`]); the
    /// conversation says so (docs/transparency.md §A contact's keys), and the
    /// person's own devices and the group's admins may remove them. Read from
    /// the trees as they stand: a received commit refuses nothing. Both empty
    /// while key transparency is off or not ready.
    ///
    /// Under `Require`, each leaf of another person `unverified` for 7 days
    /// adds `unverified_stale`, once per group that holds it, when the view
    /// is healthy, the floor `kt.proofs_in_band.floor` is held, the leaf lists
    /// `peachy_kt_proofs` and this device opened a transcript frame from it
    /// since (docs/transparency.md §Require, "A seat that stays
    /// unverified"); the client writes "Couldn't verify {name}'s keys"
    /// once per conversation, person and account key. Read from state on
    /// every call, like `unpublished_device`. The same pass keeps each
    /// unverified leaf's seat row (a leaf no door of this device judged gets
    /// one, door `commit`), ends the row of one that verified, drops the rows
    /// of leaves no group holds, and counts the seats' tallies
    /// ([`Self::kt_counts_take`]). It refuses nothing and asks nothing.
    pub fn kt_pending_checks(&mut self) -> Result<String> {
        self.synced(|client| {
            let (fetch, notices) = client.kt_pending_walk()?;
            Ok(serde_json::json!({ "fetch": fetch, "notices": notices }).to_string())
        })
    }

    /// The pending pass ([`Self::kt_pending_checks`]): what to fetch and say,
    /// with the seat rows kept on the way.
    pub(crate) fn kt_pending_walk(&self) -> Result<(Vec<String>, Vec<serde_json::Value>)> {
        let mut fetch: Vec<String> = Vec::new();
        let mut notices: Vec<serde_json::Value> = Vec::new();
        let Some((_, store)) = self.kt_any() else {
            return Ok((fetch, notices));
        };
        let state = store.client_state().ok();
        let ready = state.as_ref().is_some_and(|state| state.view.is_some());
        let mut pass = self.kt_seat_pass(&store, state.as_ref());
        self.kt_seat_staged(&mut pass);
        let me = self.identity();
        for (group_id, group) in &self.groups {
            let group_text = group_text(group_id);
            let public = group.public_group();
            for member in group.members() {
                let Ok((identity, _)) = self.identity_provider.validate_seated_credential(
                    &member.credential,
                    &member.signature_key,
                    crate::identity::EXPIRED_LEAF_GRACE_SECONDS,
                ) else {
                    continue;
                };
                // This device: its own id under its own key only. Another key
                // under its id is judged like any leaf.
                if identity.actor_id == me.actor_id
                    && identity.device_id == me.device_id
                    && identity.device_key == me.device_key
                {
                    continue;
                }
                let account_key = identity.account_key.unwrap_or_default();
                let claim = Claim {
                    account_key: &account_key,
                    device_id: &identity.device_id,
                    device_key: &identity.device_key,
                };
                let (status, record) = self.kt_verdict(&identity.actor_id, &claim);
                if ready {
                    match status {
                        KtStatus::Verified | KtStatus::NotReady => {}
                        KtStatus::Unverified if unpublished(record.as_ref(), &claim) => {
                            notices.push(serde_json::json!({
                                "groupId": group_text,
                                "actorId": identity.actor_id,
                                "deviceId": identity.device_id,
                                "kind": "unpublished_device",
                            }));
                        }
                        KtStatus::Unverified | KtStatus::NotInLog => {
                            if !fetch.contains(&identity.actor_id) {
                                fetch.push(identity.actor_id.clone());
                            }
                        }
                    }
                }
                let judged = Judged {
                    actor_id: &identity.actor_id,
                    claim,
                    status,
                    record,
                    lists_proofs: public.leaf(member.index).is_some_and(lists_kt_proofs),
                };
                self.kt_seat_see(&store, &mut pass, &group_text, &judged, &mut notices)?;
            }
        }
        self.kt_seat_sweep(&store, &pass)?;
        Ok((fetch, notices))
    }

    /// THE SEAT GATE (docs/transparency.md §Require): called by the
    /// adder and the founder for every device it would seat, and by the
    /// joiner for the Welcome's committer, after the credential checks.
    /// `door`: which of them; `lists_proofs`: the key package's or the
    /// leaf's capabilities list `peachy_kt_proofs`. Reads the log's records
    /// only; sends nothing and waits for nothing. `Off`: nothing.
    /// `Compare`: a seat whose keys are not verified goes to the device's
    /// log, and nothing changes. `Require`: the proven mismatch
    /// ([`Self::kt_verdict`]'s `NotInLog`) is refused as `not_in_log`;
    /// anything else is seated, an unverified one written to the device's
    /// log. No door produces `log_fault` (code 15 is reserved).
    ///
    /// `count` says what is counted (`kt_door_seat`, and under `Require` an
    /// unverified seat's row, [`Self::kt_pending_checks`]): every claim, only
    /// a claim this call refuses (a door of several packages counts the rest
    /// once they all passed, [`Self::kt_seats_counted`]), or nothing. A count
    /// that cannot be written is logged here, and the store's transaction
    /// then refuses the door's own writes, as for any failed step.
    pub(crate) fn kt_seat_gate(
        &self,
        joining: &PeachyIdentity,
        door: Door,
        lists_proofs: bool,
        count: Count,
    ) -> Result<()> {
        let mode = self.kt_mode();
        if mode == KtMode::Off {
            return Ok(());
        }
        let me = self.identity();
        if joining.actor_id == me.actor_id
            && joining.device_id == me.device_id
            && joining.device_key == me.device_key
        {
            return Ok(());
        }
        let account_key = joining.account_key.unwrap_or_default();
        let claim = Claim {
            account_key: &account_key,
            device_id: &joining.device_id,
            device_key: &joining.device_key,
        };
        let (status, record) = self.kt_verdict(&joining.actor_id, &claim);
        let refused = refuses(mode, status);
        let counted = match count {
            Count::All => true,
            Count::Refusals => refused,
            Count::Nothing => false,
        };
        if counted {
            let judged = Judged {
                actor_id: &joining.actor_id,
                claim,
                status,
                record,
                lists_proofs,
            };
            if let Err(err) = self.kt_seat_judged(door, &judged) {
                log::warn!("key transparency: could not count a seat: {err}");
            }
        }
        if refused {
            log::warn!("key transparency: refused a key the log shows is no longer the account's");
            return Err(Error::CredentialRejected(CredentialRejection::NotInLog));
        }
        if status != KtStatus::Verified {
            log::info!("key transparency: a seat's keys are not verified in the log");
        }
        Ok(())
    }

    /// Whether the log proves `account_key` as `actor_id`'s order signer
    /// (docs/transparency.md §A contact's keys, §Require "Authority needs proof";
    /// `docs/sealed-messages.md` §Guest orders step 5b): this
    /// device's kept value for the account label (`peer/<actor>`) holds the
    /// key, live, from a search this device made, and the time of the head
    /// that search verified under is less than
    /// [`super::SIGNER_PROOF_MAX_AGE_MS`] old. Never while the mode is
    /// `Off`.
    ///
    /// A proof bundle never proves a signer, from any channel (a key
    /// package's, a frame's, a Welcome's): it proves only that its version
    /// was the greatest at an anchor up to 7 days old, so one kept from
    /// before a PIN restore still verifies after it, showing the key the
    /// person left. Status, seats and notices still read bundles; authority
    /// needs this device's own recent question to the log. The time is the
    /// search's own (`searched_as_of_ms`), never when the record was checked
    /// nor its `asOfMs`, which a later bundle at the same version moves. A
    /// lapsed proof makes the pair one the signer search offers again.
    pub(crate) fn kt_log_proves_signer(&self, actor_id: &str, account_key: &[u8; 32]) -> bool {
        let Some((_, store)) = self.kt_any() else {
            return false;
        };
        let now = self.kt_now();
        matches!(
            store.peer(actor_id),
            Ok(Some(record)) if !record.closed
                && record.account_key == hex(account_key)
                && record
                    .searched_as_of_ms
                    .is_some_and(|at| now.saturating_sub(at) < super::SIGNER_PROOF_MAX_AGE_MS)
        )
    }

    /// Whether this device holds a proven mismatch for `account_key` as
    /// `actor_id`'s (docs/transparency.md §Require): the kept value
    /// is closed, or holds another key and this device verified this one at
    /// an earlier version, while its view of the log is not at fault. No
    /// proof of any kind lets such a key speak for the person.
    pub(crate) fn kt_account_mismatch(&self, actor_id: &str, account_key: &[u8; 32]) -> bool {
        let Some((_, store)) = self.kt_any() else {
            return false;
        };
        if !matches!(store.fault(), Ok(None)) {
            return false;
        }
        matches!(
            store.peer(actor_id),
            Ok(Some(record)) if record.closed
                || (record.account_key != hex(account_key) && record.replaced(account_key))
        )
    }

    /// The conflicting heads log faults left, newest last, for a support
    /// export the person starts, as JSON: `[{"atMs", "rpc", "error", "view",
    /// "response"}]` (`view`: the kept `ClientState` bytes, `response`: the
    /// log's answer, both base64). Nothing is sent anywhere by the core.
    pub fn kt_evidence(&self) -> Result<String> {
        let kept = match self.kt_any() {
            None => Vec::new(),
            Some((_, store)) => store.evidence()?,
        };
        serde_json::to_string(&kept).map_err(|_| Error::invalid("kt evidence does not encode"))
    }
}

/// Whether an account of a proof set is worth reading pair by pair
/// ([`crate::Client::kt_receive_set`]): its credential is standard, within a
/// bundle's bound, names an account and holds an account value, and
/// verifies, or would once this client holds a newer head or an auditor
/// key.
fn account_readable(verifier: &Verifier, state: &ClientState, credential: &Credential) -> bool {
    if !matches!(credential.body, CredentialBody::Standard { .. }) {
        return false;
    }
    if credential.tls_serialized_len() >= MAX_BUNDLE_BYTES {
        return false;
    }
    if !matches!(
        Label::from_bytes(&credential.label),
        Ok(Label::Account { .. })
    ) || AccountValue::from_bytes(&credential.value.value).is_err()
    {
        return false;
    }
    match verifier.verify_credential(state, credential) {
        Ok(_) => true,
        Err(err) => matches!(
            BundleError::Verify(err).action(),
            BundleAction::NeedDistinguished | BundleAction::NeedAuditorKey
        ),
    }
}

/// What a proof that did not verify means, for the JSON.
fn bundle_outcome(err: &BundleError) -> &'static str {
    match err.action() {
        BundleAction::NotInLog => "not_in_log",
        BundleAction::NeedDistinguished => "need_head",
        BundleAction::NeedAuditorKey => "need_auditor_key",
        BundleAction::Missing | BundleAction::Usage => "missing",
    }
}

fn outcome_json(outcome: &str) -> String {
    outcome_value(outcome).to_string()
}

fn outcome_value(outcome: &str) -> serde_json::Value {
    serde_json::json!({ "outcome": outcome })
}

/// Where a bundle came from (docs/transparency.md §The in-band writer): beside a
/// key package the client fetched, in a transcript frame, or in a Welcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProofSource {
    KeyPackage,
    Frame,
    Welcome,
}

/// The device keys whose bundles a frame or a Welcome may leave kept
/// ([`crate::Client::kt_held_leaves`]).
pub(crate) struct HeldLeaves(std::collections::HashSet<[u8; 32]>);

impl HeldLeaves {
    /// None: for a key package's bundle, which is kept whoever it is for.
    pub(crate) fn none() -> Self {
        HeldLeaves(std::collections::HashSet::new())
    }
}

/// A group id as the JSON names it: its text (every Peachy group id is a
/// UUID's text), or its bytes in base64 when it is not UTF-8.
fn group_text(group_id: &[u8]) -> String {
    match std::str::from_utf8(group_id) {
        Ok(text) => text.to_owned(),
        Err(_) => b64(group_id),
    }
}

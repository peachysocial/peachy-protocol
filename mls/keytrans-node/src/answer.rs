// SPDX-License-Identifier: MIT
//! The log's answer to one rpc: a `KtRequest`'s bytes in, a `KtResponse`'s
//! bytes out (`mls/keytrans/src/profile/rpc.rs`,
//! docs/transparency.md §The rpcs), the search gates judged on the way
//! (docs/transparency.md §The search gates).
//!
//! In order: the bytes are read (another configuration version is answered
//! `unsupported_config`; bytes that are not a request, or another rpc's
//! operation, are an error the host turns into `invalid_argument`); an
//! empty log answers `no_log` before any gate is looked at; the label's
//! rows are loaded from the store; the gate is judged; the prover answers.
//! A gate that stays shut, an absent label or version, and a request the
//! trees cannot answer all give the one constant `not_found`, and every
//! request that names a label loads the same rows before it is decided.

use peachy_keytrans::profile::params::DAY_MS;
use peachy_keytrans::profile::proof_bundle::{ProofBundle, MAX_DEVICE_SET};
use peachy_keytrans::profile::rpc::{
    check_gate, GateFacts, KtAnswer, KtDeviceAsk, KtDevices, KtGate, KtQuery, KtRequest,
    KtResponse, KtRpc, RpcError, MAX_RESPONSE_BYTES,
};
use peachy_keytrans::profile::{DeviceEntry, DeviceProof, Label, MappingValue};
use peachy_keytrans::prover::{Recent, Storage, VersionRecord};
use peachy_keytrans::{Error, Result};

use crate::cache::KtCore;

/// What "recent" means for the distinguished walk: an entry less than seven
/// days before the rightmost one. Every client's pinned configuration names
/// the same window (`recencyWindowMs` in the MLS core's pinned log
/// configuration), so the walk the log gives is the walk a client accepts.
pub const RECENT_WINDOW_MS: u64 = 7 * DAY_MS;

/// The most ladders one owner monitoring answer starts with; halved until
/// the answer fits [`MAX_RESPONSE_BYTES`]. The owner asks again for the rest.
const MAX_LADDERS: usize = 1024;

/// The most update responses one answer starts with: the count the
/// `responses<0..2^8-1>` vector holds. Halved until the answer fits.
const MAX_UPDATES: usize = 255;

/// An error answering, as opposed to an answer.
fn bad_request(what: &'static str) -> Error {
    Error::InvalidArgument(what)
}

/// Whether an error from the prover means "the trees cannot answer this":
/// a position off the version's path, a start outside the log, a version
/// that is not there. Those are `not_found`; anything else (a storage
/// fault) is the host's error.
fn unanswerable(err: &Error) -> bool {
    matches!(
        err,
        Error::InvalidArgument(_) | Error::ProofMismatch(_) | Error::MalformedProof(_)
    )
}

/// The rows a request's gate is judged on.
struct Loaded {
    asked: Option<VersionRecord>,
    before: Option<VersionRecord>,
}

fn version_of(versions: &[VersionRecord], version: Option<u32>) -> Option<VersionRecord> {
    let v = version?;
    versions.iter().find(|r| r.version == v).cloned()
}

/// What a proof bundle claims, unverified: its credential's label and its
/// device entry's key. The host checks a published bundle is the caller's own
/// (docs/transparency.md §The server's side) before it stores
/// it; whether it verifies is every reader's to judge. Refuses bytes that are
/// not a bundle under the configuration version and format the log serves.
pub fn bundle_claim(bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let bundle = ProofBundle::from_bytes(bytes)
        .map_err(|_| bad_request("the bytes are not a proof bundle the log serves"))?;
    Ok((bundle.credential.label, bundle.device.entry.device_key))
}

/// The actor a phone search's `actor` gate names: the account whose
/// "findable by number" setting the host looks up before it calls
/// [`KtCore::answer`]. `None` for any other request, including bytes that
/// are not one (the answer then refuses them).
pub fn phone_gate_actor(request: &[u8]) -> Option<[u8; 16]> {
    let request = KtRequest::from_bytes(request).ok()?;
    let KtQuery::Search {
        request: search, ..
    } = &request.query
    else {
        return None;
    };
    match (Label::from_bytes(&search.label).ok()?, request.gate) {
        (Label::Phone { .. }, KtGate::Actor { actor_id }) => Some(actor_id),
        _ => None,
    }
}

impl KtCore {
    /// The answer to `request` arriving on `rpc`, at the log's clock `now`
    /// (milliseconds). `findable_by_phone` is whether the account a phone
    /// search's gate names ([`phone_gate_actor`]) lets itself be found by
    /// number; it is read only for such a search.
    pub fn answer(
        &mut self,
        rpc: KtRpc,
        request: &[u8],
        now: u64,
        findable_by_phone: bool,
    ) -> Result<Vec<u8>> {
        let request = match KtRequest::from_bytes(request) {
            Ok(r) => r,
            Err(RpcError::UnsupportedConfig { .. }) => {
                return KtResponse::unsupported_config().to_bytes()
            }
            Err(_) => return Err(bad_request("the bytes are not a KtRequest")),
        };
        if !rpc.allows(request.op()) {
            return Err(bad_request("the request is another rpc's operation"));
        }
        if self.tree_size() == 0 {
            return KtResponse::no_log().to_bytes();
        }

        // Load what the gate is judged on, the same rows for every request
        // about a label, before anything is decided.
        let label = request.query.label().map(<[u8]>::to_vec);
        let versions = match &label {
            Some(l) => self.store.mem.label_versions(l)?,
            None => Vec::new(),
        };
        let greatest = versions.iter().map(|v| v.version).max();
        let gate_version = request.gate_version(greatest);
        let loaded = Loaded {
            asked: version_of(&versions, gate_version),
            before: version_of(&versions, gate_version.and_then(|v| v.checked_sub(1))),
        };
        let devices = |r: &Option<VersionRecord>| -> Vec<DeviceEntry> {
            match (r, &label) {
                (Some(r), Some(l)) => self
                    .device_set(l, r.version)
                    .map(|s| s.entries().to_vec())
                    .unwrap_or_default(),
                _ => Vec::new(),
            }
        };
        let devices_asked = devices(&loaded.asked);
        let devices_before = devices(&loaded.before);
        let phone_owner_devices = match &label {
            Some(l) if matches!(Label::from_bytes(l), Ok(Label::Phone { .. })) => {
                self.phone_owner_devices(&loaded)?
            }
            _ => Vec::new(),
        };
        let facts = GateFacts {
            now,
            asked: loaded.asked.as_ref().map(|r| r.value.value.as_slice()),
            before: loaded.before.as_ref().map(|r| r.value.value.as_slice()),
            devices_asked: &devices_asked,
            devices_before: &devices_before,
            index: loaded.asked.as_ref().map(|r| r.vrf_output),
            findable_by_phone,
            phone_owner_devices: &phone_owner_devices,
        };
        let grant = match check_gate(&request, &facts) {
            Ok(grant) => grant,
            Err(_) => return KtResponse::not_found().to_bytes(),
        };

        let answered = self.answer_query(&request.query, gate_version, grant.device_list);
        match answered {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => KtResponse::not_found().to_bytes(),
            Err(err) if unanswerable(&err) => KtResponse::not_found().to_bytes(),
            Err(err) => Err(err),
        }
    }

    /// For a phone label's gate: the device sets, at their account label's
    /// greatest version and the one before, of the accounts the label maps
    /// to at the two versions loaded. A signature by one of those devices
    /// opens the owner's own search of its number, findable or not
    /// (docs/transparency.md §The search gates). Loaded for every phone request,
    /// so a request is decided on the same rows whatever its gate.
    fn phone_owner_devices(&self, loaded: &Loaded) -> Result<Vec<DeviceEntry>> {
        let mut out: Vec<DeviceEntry> = Vec::new();
        let mut actors: Vec<[u8; 16]> = Vec::new();
        for record in [&loaded.asked, &loaded.before].into_iter().flatten() {
            if let Ok(MappingValue {
                actor_id: Some(actor),
            }) = MappingValue::from_bytes(&record.value.value)
            {
                if !actors.contains(&actor) {
                    actors.push(actor);
                }
            }
        }
        for actor in actors {
            let account = Label::account(actor).to_bytes()?;
            let versions = self.store.mem.label_versions(&account)?;
            let Some(greatest) = versions.iter().map(|v| v.version).max() else {
                continue;
            };
            for version in [Some(greatest), greatest.checked_sub(1)]
                .into_iter()
                .flatten()
            {
                if let Some(set) = self.device_set(&account, version) {
                    out.extend(set.entries().iter().cloned());
                }
            }
        }
        Ok(out)
    }

    /// The prover's answer to a request whose gate opened, encoded; `None`
    /// for nothing to say.
    fn answer_query(
        &mut self,
        query: &KtQuery,
        gate_version: Option<u32>,
        device_list: bool,
    ) -> Result<Option<Vec<u8>>> {
        let ok = |answer: KtAnswer| KtResponse::ok(answer).to_bytes();
        match query {
            KtQuery::Distinguished { request } => {
                let response = self
                    .prover()?
                    .distinguished(request, Recent::Within(RECENT_WINDOW_MS))?;
                ok(KtAnswer::Distinguished(response)).map(Some)
            }
            KtQuery::Search { request, devices } => {
                let Some(response) = self.prover()?.search(request)? else {
                    return Ok(None);
                };
                // The set stored with the version found: the version asked,
                // else the greatest, which is the search's gate version.
                let set = gate_version.and_then(|v| self.device_set(&request.label, v));
                let devices = match (devices, set) {
                    (KtDeviceAsk::None, _) | (_, None) => KtDevices::None,
                    (KtDeviceAsk::One { device_key }, Some(set)) => {
                        match DeviceProof::for_device(set, device_key)? {
                            Some(proof) => KtDevices::One { proof },
                            None => KtDevices::None,
                        }
                    }
                    (KtDeviceAsk::All, Some(set)) => {
                        if !device_list || set.entries().len() > MAX_DEVICE_SET {
                            return Ok(None);
                        }
                        KtDevices::All {
                            entries: set.entries().to_vec(),
                        }
                    }
                };
                ok(KtAnswer::Search { devices, response }).map(Some)
            }
            KtQuery::ContactMonitor { request } => {
                let response = self.prover()?.contact_monitor(request)?;
                ok(KtAnswer::ContactMonitor(response)).map(Some)
            }
            KtQuery::OwnerInit { request } => {
                let response = self.prover()?.owner_init(request)?;
                ok(KtAnswer::OwnerInit(response)).map(Some)
            }
            KtQuery::OwnerMonitor { request } => {
                let mut cap = MAX_LADDERS;
                loop {
                    let response = self.prover()?.owner_monitor(request, cap)?;
                    match fits(ok(KtAnswer::OwnerMonitor(response)))? {
                        Some(bytes) => return Ok(Some(bytes)),
                        None if cap > 1 => cap /= 2,
                        None => return Ok(None),
                    }
                }
            }
            KtQuery::Update { request } => {
                if !request.values.is_empty() {
                    return Ok(None);
                }
                let mut cap = MAX_UPDATES;
                loop {
                    let responses = self.prover()?.update(request, cap)?;
                    match fits(ok(KtAnswer::Update(responses)))? {
                        Some(bytes) => return Ok(Some(bytes)),
                        None if cap > 1 => cap /= 2,
                        None => return Ok(None),
                    }
                }
            }
            KtQuery::Proof { request } => {
                let Some(credential) = self
                    .prover()?
                    .credential(&request.label, request.position)?
                else {
                    return Ok(None);
                };
                let device = match self.device_set(&request.label, credential.version) {
                    Some(set) => DeviceProof::for_device(set, &request.device_key)?,
                    None => None,
                };
                ok(KtAnswer::Proof { credential, device }).map(Some)
            }
            KtQuery::ProofUpdate { request } => {
                let update = self.prover()?.credential_update_at(
                    &request.label,
                    request.version,
                    request.tree_size,
                )?;
                ok(KtAnswer::ProofUpdate(update)).map(Some)
            }
        }
    }
}

/// An encoded answer, or `None` when it did not fit the response bound and
/// a smaller one should be tried.
fn fits(encoded: Result<Vec<u8>>) -> Result<Option<Vec<u8>>> {
    match encoded {
        Ok(bytes) if bytes.len() <= MAX_RESPONSE_BYTES => Ok(Some(bytes)),
        Ok(_) | Err(Error::Encode(_)) => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::tests::{account, account_label, append, device, log, AUDITOR_SEED};
    use peachy_keytrans::profile::rpc::{KtOutcome, KtResponse, ProofRequest};
    use peachy_keytrans::profile::{AccountValue, DeviceSet, MappingValue};
    use peachy_keytrans::suite::SecretKey;
    use peachy_keytrans::wire::{DistinguishedRequest, SearchRequest};

    const NOW: u64 = 10_000;

    fn search(label: Vec<u8>, devices: KtDeviceAsk, gate: KtGate) -> Vec<u8> {
        KtRequest::new(
            KtQuery::Search {
                request: SearchRequest {
                    last: None,
                    label,
                    version: None,
                },
                devices,
            },
            gate,
        )
        .to_bytes()
        .unwrap()
    }

    fn read(bytes: &[u8], request: &[u8]) -> KtOutcome {
        let request = KtRequest::from_bytes(request).unwrap();
        KtResponse::from_bytes(bytes, &request).unwrap().outcome
    }

    fn not_found() -> Vec<u8> {
        KtResponse::not_found().to_bytes().unwrap()
    }

    fn audited() -> KtCore {
        let mut log = log();
        append(&mut log, 1_000, vec![account(1, &[1, 2]), account(2, &[3])]);
        let head = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        assert!(log.keep_auditor_head(&head).unwrap());
        log
    }

    #[test]
    fn an_empty_log_answers_no_log_before_any_gate() {
        let mut log = log();
        let req = search(account_label(1), KtDeviceAsk::None, KtGate::None);
        let bytes = log.answer(KtRpc::Search, &req, NOW, false).unwrap();
        assert_eq!(read(&bytes, &req), KtOutcome::NoLog);
    }

    #[test]
    fn wrong_rpc_and_garbage_are_errors_and_other_versions_unsupported() {
        let mut log = audited();
        let req = search(account_label(1), KtDeviceAsk::None, KtGate::None);
        assert!(log.answer(KtRpc::Proof, &req, NOW, false).is_err());
        assert!(log.answer(KtRpc::Search, &[1, 2, 3], NOW, false).is_err());
        let mut other = req.clone();
        other[3] ^= 0x40;
        let bytes = log.answer(KtRpc::Search, &other, NOW, false).unwrap();
        assert_eq!(bytes, KtResponse::unsupported_config().to_bytes().unwrap());
    }

    #[test]
    fn a_shut_gate_and_an_absent_label_answer_the_same_bytes() {
        let mut log = audited();
        let wrong_key = search(
            account_label(1),
            KtDeviceAsk::None,
            KtGate::AccountKey {
                account_identity_key: [9; 32],
            },
        );
        let absent = search(
            account_label(7),
            KtDeviceAsk::None,
            KtGate::AccountKey {
                account_identity_key: [7; 32],
            },
        );
        let no_gate = search(account_label(1), KtDeviceAsk::None, KtGate::None);
        for req in [wrong_key, absent, no_gate] {
            assert_eq!(
                log.answer(KtRpc::Search, &req, NOW, false).unwrap(),
                not_found()
            );
        }
    }

    #[test]
    fn a_holder_gets_the_value_and_one_device_proof() {
        let mut log = audited();
        let req = search(
            account_label(1),
            KtDeviceAsk::One {
                device_key: [2; 32],
            },
            KtGate::AccountKey {
                account_identity_key: [1; 32],
            },
        );
        let bytes = log.answer(KtRpc::Search, &req, NOW, false).unwrap();
        let KtOutcome::Ok(answer) = read(&bytes, &req) else {
            panic!("not ok")
        };
        let KtAnswer::Search { devices, .. } = *answer else {
            panic!("not a search")
        };
        let KtDevices::One { proof } = devices else {
            panic!("no device proof")
        };
        assert_eq!(proof.entry, device(2));
        // The full list needs the owner's device signature.
        let all = search(
            account_label(1),
            KtDeviceAsk::All,
            KtGate::AccountKey {
                account_identity_key: [1; 32],
            },
        );
        assert_eq!(
            log.answer(KtRpc::Search, &all, NOW, false).unwrap(),
            not_found()
        );
    }

    #[test]
    fn the_owner_gets_the_full_list_under_a_device_signature() {
        // A device whose key signs: the set holds its real public key.
        let key = SecretKey::from_seed(&[0x44; 32]);
        let entry = DeviceEntry {
            device_id: b"phone".to_vec(),
            device_key: key.public_key().to_bytes(),
            account_sig: [0; 64],
        };
        let set = DeviceSet::new(vec![entry.clone(), device(5)]).unwrap();
        let mut log = log();
        append(
            &mut log,
            1_000,
            vec![crate::cache::Update {
                label: account_label(1),
                value: AccountValue::Live {
                    account_identity_key: [1; 32],
                    device_set_root: set.root(),
                }
                .to_bytes(),
                opening: vec![1; 16],
                devices: Some(
                    set.entries()
                        .iter()
                        .map(|e| e.to_bytes().unwrap())
                        .collect(),
                ),
            }],
        );
        let head = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        log.keep_auditor_head(&head).unwrap();

        let query = KtQuery::Search {
            request: SearchRequest {
                last: None,
                label: account_label(1),
                version: None,
            },
            devices: KtDeviceAsk::All,
        };
        let unsigned = KtRequest::new(query.clone(), KtGate::None);
        let message = unsigned
            .device_signature_message(&entry.device_key, NOW)
            .unwrap();
        let signature = key.sign(&message);
        let req = KtRequest::new(
            query,
            KtGate::DeviceSignature {
                device_key: entry.device_key,
                signed_at: NOW,
                signature,
            },
        )
        .to_bytes()
        .unwrap();
        let bytes = log.answer(KtRpc::Search, &req, NOW, false).unwrap();
        let KtOutcome::Ok(answer) = read(&bytes, &req) else {
            panic!("not ok")
        };
        let KtAnswer::Search { devices, .. } = *answer else {
            panic!("not a search")
        };
        assert_eq!(
            devices,
            KtDevices::All {
                entries: set.entries().to_vec()
            }
        );
        // Stale: outside the five-minute window.
        let late = NOW + 6 * 60 * 1000;
        assert_eq!(
            log.answer(KtRpc::Search, &req, late, false).unwrap(),
            not_found()
        );
    }

    #[test]
    fn a_phone_search_needs_the_account_to_be_findable() {
        let mut log = log();
        let actor = [0xab; 16];
        let mut label = vec![0x70];
        label.extend_from_slice(&[3; 32]);
        append(
            &mut log,
            1_000,
            vec![crate::cache::Update {
                label: label.clone(),
                value: MappingValue {
                    actor_id: Some(actor),
                }
                .to_bytes(),
                opening: vec![2; 16],
                devices: None,
            }],
        );
        let head = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        log.keep_auditor_head(&head).unwrap();
        let req = search(label, KtDeviceAsk::None, KtGate::Actor { actor_id: actor });
        assert_eq!(phone_gate_actor(&req), Some(actor));
        assert_eq!(
            log.answer(KtRpc::Search, &req, NOW, false).unwrap(),
            not_found()
        );
        let bytes = log.answer(KtRpc::Search, &req, NOW, true).unwrap();
        assert!(matches!(read(&bytes, &req), KtOutcome::Ok(_)));
        let other = search(account_label(1), KtDeviceAsk::None, KtGate::None);
        assert_eq!(phone_gate_actor(&other), None);
    }

    /// The owner's own search of its number, signed by one of its devices,
    /// opens though the account is not findable by number; a device of
    /// another account, or a stale signature, does not.
    #[test]
    fn the_owner_searches_its_own_number_by_device_signature() {
        let key = SecretKey::from_seed(&[0x45; 32]);
        let entry = DeviceEntry {
            device_id: b"phone".to_vec(),
            device_key: key.public_key().to_bytes(),
            account_sig: [0; 64],
        };
        let set = DeviceSet::new(vec![entry.clone()]).unwrap();
        let actor = [1; 16];
        let mut label = vec![0x70];
        label.extend_from_slice(&[4; 32]);
        let mut log = log();
        append(
            &mut log,
            1_000,
            vec![
                crate::cache::Update {
                    label: account_label(1),
                    value: AccountValue::Live {
                        account_identity_key: [1; 32],
                        device_set_root: set.root(),
                    }
                    .to_bytes(),
                    opening: vec![1; 16],
                    devices: Some(
                        set.entries()
                            .iter()
                            .map(|e| e.to_bytes().unwrap())
                            .collect(),
                    ),
                },
                crate::cache::Update {
                    label: label.clone(),
                    value: MappingValue {
                        actor_id: Some(actor),
                    }
                    .to_bytes(),
                    opening: vec![2; 16],
                    devices: None,
                },
            ],
        );
        let head = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        log.keep_auditor_head(&head).unwrap();
        let signed = |key: &SecretKey, device_key: [u8; 32], at: u64| {
            let query = KtQuery::Search {
                request: SearchRequest {
                    last: None,
                    label: label.clone(),
                    version: None,
                },
                devices: KtDeviceAsk::None,
            };
            let message = KtRequest::new(query.clone(), KtGate::None)
                .device_signature_message(&device_key, at)
                .unwrap();
            KtRequest::new(
                query,
                KtGate::DeviceSignature {
                    device_key,
                    signed_at: at,
                    signature: key.sign(&message),
                },
            )
            .to_bytes()
            .unwrap()
        };
        let own = signed(&key, entry.device_key, NOW);
        // Not findable by number: the host passes false, and never reads it
        // for this gate.
        assert_eq!(phone_gate_actor(&own), None);
        let bytes = log.answer(KtRpc::Search, &own, NOW, false).unwrap();
        let KtOutcome::Ok(answer) = read(&bytes, &own) else {
            panic!("not ok")
        };
        let KtAnswer::Search { devices, .. } = *answer else {
            panic!("not a search")
        };
        assert_eq!(devices, KtDevices::None);
        // Another account's device.
        let stranger = SecretKey::from_seed(&[0x46; 32]);
        let other = signed(&stranger, stranger.public_key().to_bytes(), NOW);
        assert_eq!(
            log.answer(KtRpc::Search, &other, NOW, false).unwrap(),
            not_found()
        );
        // Stale.
        let late = NOW + 6 * 60 * 1000;
        assert_eq!(
            log.answer(KtRpc::Search, &own, late, false).unwrap(),
            not_found()
        );
    }

    #[test]
    fn distinguished_answers_with_no_gate() {
        let mut log = audited();
        let req = KtRequest::new(
            KtQuery::Distinguished {
                request: DistinguishedRequest {
                    last: None,
                    stop: None,
                },
            },
            KtGate::None,
        )
        .to_bytes()
        .unwrap();
        let bytes = log.answer(KtRpc::Distinguished, &req, NOW, false).unwrap();
        assert!(matches!(read(&bytes, &req), KtOutcome::Ok(_)));
    }

    #[test]
    fn a_bundle_claims_its_label_and_device_key() {
        // A log a few days long, so it has a distinguished entry to anchor at.
        let mut log = log();
        append(&mut log, 1_000, vec![account(1, &[1, 2])]);
        for day in 1..=3 {
            append(&mut log, 1_000 + day * DAY_MS, vec![]);
        }
        let head = log.sign_auditor_head(&AUDITOR_SEED, 0).unwrap();
        assert!(log.keep_auditor_head(&head).unwrap());
        let position = *log.distinguished_entries().unwrap().first().unwrap();
        let req = KtRequest::new(
            KtQuery::Proof {
                request: ProofRequest {
                    label: account_label(1),
                    position,
                    device_key: [2; 32],
                },
            },
            KtGate::AccountKey {
                account_identity_key: [1; 32],
            },
        )
        .to_bytes()
        .unwrap();
        let bytes = log.answer(KtRpc::Proof, &req, NOW, false).unwrap();
        let KtOutcome::Ok(answer) = read(&bytes, &req) else {
            panic!("not ok")
        };
        let bundle = answer.into_bundle().unwrap().to_bytes().unwrap();
        assert_eq!(bundle_claim(&bundle).unwrap(), (account_label(1), [2; 32]));
        let mut other = bundle.clone();
        other[3] ^= 0x40;
        assert!(
            bundle_claim(&other).is_err(),
            "another configuration version"
        );
        assert!(bundle_claim(&bundle[..bundle.len() - 1]).is_err());
    }
}

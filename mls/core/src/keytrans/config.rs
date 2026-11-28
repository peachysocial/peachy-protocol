// SPDX-License-Identifier: MIT
//! The log a build carries (`mls/core/pinned-kt-config.json`), read like the
//! server keys it carries (`crate::server_key_pins`).
//!
//! A set is `null` when the build carries no log for that server, and the
//! `development` set reads as `null` in a build without the
//! `development-keys` feature: either way the client gets no configuration
//! and every key transparency door runs as `Off`.

use std::collections::BTreeMap;

use peachy_keytrans::profile::params;
use peachy_keytrans::verify::{AuditorKey, AuditorSlot, Deployment, PinnedKey, Recency, Verifier};

use crate::error::{Error, Result};

/// The file, compiled in.
const PINNED_JSON: &str = include_str!("../../pinned-kt-config.json");

/// The set for the production API.
pub const KT_PRODUCTION: &str = "production";
/// The set for every other server.
pub const KT_DEVELOPMENT: &str = "development";

#[derive(serde::Deserialize)]
struct PinnedFile {
    servers: BTreeMap<String, Option<PinnedSet>>,
}

// Every field is named, and none is left to a default: the file is compiled
// in, so a set in another shape is a build bug, refused by name.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinnedSet {
    config_version: u32,
    draft: String,
    log_signature_public_key: String,
    vrf_public_key: String,
    max_ahead_ms: u64,
    max_behind_ms: u64,
    reasonable_monitoring_window_ms: u64,
    maximum_lifetime_ms: Option<u64>,
    recency_window_ms: u64,
    // The auditor set's version: not on the wire, named by the head doors and
    // the device's log.
    auditor_set: u32,
    // How many slots must be fresh for a head to be accepted (§7.1).
    auditor_quorum: u8,
    auditors: Vec<PinnedAuditor>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinnedAuditor {
    // The slot's id: the auditor's name, and what the device keeps per slot
    // under.
    id: String,
    // True only for an auditor Peachy neither runs nor deploys.
    independent: bool,
    kind: String,
    // A pinned slot's keys, the first with no statement and a second with
    // the first key's rotation statement over it.
    #[serde(default)]
    keys: Vec<PinnedAuditorKey>,
    max_auditor_lag_ms: u64,
    // The attested auditor's identity (host, config repos) is the client's
    // to verify; the core only learns the key it read
    // (`kt_accept_auditor_key`), and holds that the set names one.
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    config_repos: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinnedAuditorKey {
    public_key: String,
    start_pos: u64,
    #[serde(default)]
    rotation_sig: Option<String>,
}

/// One pinned log: the verifier for it, and what names it.
#[derive(Debug, Clone)]
pub struct KtConfig {
    /// `production` or `development`: the key prefix its state lives under.
    pub server: String,
    /// The profile revision this set verifies.
    pub config_version: u32,
    /// The auditor set's version (`auditorSet`): it rises with every change to
    /// the slots or the quorum.
    pub auditor_set: u32,
    /// The verifier, over the set's keys, its auditor slots and quorum, and
    /// the profile's parameters.
    pub verifier: Verifier,
}

impl KtConfig {
    /// The index of the attested (live) auditor slot, if the set has one.
    pub fn live_slot(&self) -> Option<usize> {
        self.verifier.deployment().live_slot()
    }
}

fn refused(what: impl std::fmt::Display) -> Error {
    Error::invalid(format!("pinned kt config: {what}"))
}

fn key32(hex_text: &str, what: &str) -> Result<[u8; 32]> {
    let bytes = super::unhex(hex_text).ok_or_else(|| refused(format!("{what} is not hex")))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| refused(format!("{what} is not 32 bytes")))
}

fn sig64(hex_text: &str) -> Result<[u8; 64]> {
    let bytes = super::unhex(hex_text).ok_or_else(|| refused("a rotation statement is not hex"))?;
    <[u8; 64]>::try_from(bytes.as_slice())
        .map_err(|_| refused("a rotation statement is not 64 bytes"))
}

/// The set this build carries for `server`, or `None` when it carries none.
/// Refuses a set whose parameters are not the profile's, whose keys do not
/// parse, or whose auditor set the quorum or slot rules refuse
/// (`Deployment::validate`): a build that ships such a file is a build bug,
/// not a log.
pub fn pinned_kt_config(server: &str) -> Result<Option<KtConfig>> {
    load(PINNED_JSON, server, cfg!(feature = "development-keys"))
}

/// [`pinned_kt_config`] over `text`, as a build with or without
/// `development-keys` reads it.
fn load(text: &str, server: &str, development_keys: bool) -> Result<Option<KtConfig>> {
    if server != KT_PRODUCTION && server != KT_DEVELOPMENT {
        return Err(Error::invalid(format!(
            "no pinned key transparency set named {server:?}"
        )));
    }
    if server == KT_DEVELOPMENT && !development_keys {
        return Ok(None);
    }
    let file: PinnedFile =
        serde_json::from_str(text).map_err(|err| refused(format!("not this format: {err}")))?;
    let Some(Some(set)) = file.servers.get(server) else {
        return Ok(None);
    };
    if set.config_version != params::CONFIG_VERSION || set.draft != params::DRAFT_REVISION {
        return Err(refused("names a profile version this build does not carry"));
    }
    if set.max_ahead_ms != params::MAX_AHEAD_MS
        || set.max_behind_ms != params::MAX_BEHIND_MS
        || set.reasonable_monitoring_window_ms != params::REASONABLE_MONITORING_WINDOW_MS
        || set.maximum_lifetime_ms != params::MAXIMUM_LIFETIME_MS
    {
        return Err(refused("its parameters are not the profile's"));
    }
    if set.auditor_set == 0 {
        return Err(refused("an auditor set's version starts at 1"));
    }
    let mut auditors = Vec::with_capacity(set.auditors.len());
    for auditor in &set.auditors {
        if auditor.max_auditor_lag_ms != params::MAX_AUDITOR_LAG_MS {
            return Err(refused("an auditor's lag is not the profile's"));
        }
        let key = match auditor.kind.as_str() {
            "pinned" => {
                if auditor.host.is_some() || !auditor.config_repos.is_empty() {
                    return Err(refused("a pinned auditor names no host"));
                }
                let mut keys = Vec::with_capacity(auditor.keys.len());
                for key in &auditor.keys {
                    keys.push(PinnedKey {
                        public_key: key32(&key.public_key, "an auditor key")?,
                        start_position: key.start_pos,
                        rotation_sig: key.rotation_sig.as_deref().map(sig64).transpose()?,
                    });
                }
                AuditorKey::Pinned { keys }
            }
            "attested" => {
                if auditor.host.as_deref().unwrap_or_default().is_empty()
                    || auditor.config_repos.is_empty()
                {
                    return Err(refused(
                        "an attested auditor names its host and config repos",
                    ));
                }
                if !auditor.keys.is_empty() {
                    return Err(refused(
                        "an attested auditor's key is read live, not pinned",
                    ));
                }
                AuditorKey::Live
            }
            other => return Err(refused(format!("unknown auditor kind {other:?}"))),
        };
        auditors.push(AuditorSlot {
            id: auditor.id.clone(),
            independent: auditor.independent,
            max_auditor_lag: auditor.max_auditor_lag_ms,
            key,
        });
    }
    let deployment = Deployment {
        signature_public_key: key32(&set.log_signature_public_key, "the log's signature key")?,
        vrf_public_key: key32(&set.vrf_public_key, "the log's VRF key")?,
        max_ahead: set.max_ahead_ms,
        max_behind: set.max_behind_ms,
        reasonable_monitoring_window: set.reasonable_monitoring_window_ms,
        maximum_lifetime: set.maximum_lifetime_ms,
        recency: Recency::Window(set.recency_window_ms),
        auditors,
        quorum: set.auditor_quorum,
    };
    // Every refusal of the set's own rules (the quorum rule, ids, keys,
    // rotation statements) is the verifier's.
    let verifier = Verifier::new(deployment).map_err(|err| refused(format!("refused: {err}")))?;
    Ok(Some(KtConfig {
        server: server.to_owned(),
        config_version: set.config_version,
        auditor_set: set.auditor_set,
        verifier,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const PRODUCTION_SIGNATURE: &str =
        "839da56d1e318b554c14dd3d60bcda51d7cd226f83932d048d58f8cc48b708e6";
    const PRODUCTION_VRF: &str = "0d6874811bc0bc979de4c88002e5a53978a9182548d97fc76e7df8af32d4d77b";

    /// The production set: the production log's public keys, the profile's
    /// parameters, and one auditor, the attested one, whose key is read live.
    /// In every build, with or without development keys.
    #[test]
    fn the_production_set_is_the_production_log() {
        let config = pinned_kt_config(KT_PRODUCTION).unwrap().expect("a set");
        assert_eq!(config.config_version, params::CONFIG_VERSION);
        let deployment = config.verifier.deployment();
        deployment.validate().unwrap();
        assert_eq!(
            deployment.signature_public_key,
            key32(PRODUCTION_SIGNATURE, "").unwrap()
        );
        assert_eq!(
            deployment.vrf_public_key,
            key32(PRODUCTION_VRF, "").unwrap()
        );
        // The attested auditor alone, live, not independent: set 1, quorum 1.
        assert_eq!(deployment.auditors.len(), 1);
        assert_eq!(deployment.auditors[0].id, "enclave");
        assert_eq!(deployment.auditors[0].key, AuditorKey::Live);
        assert!(!deployment.auditors[0].independent);
        assert_eq!(deployment.quorum, 1);
        assert_eq!(config.auditor_set, 1);
        assert_eq!(config.live_slot(), Some(0));
        assert_eq!(deployment.recency, Recency::Window(7 * params::DAY_MS));
    }

    /// A contact's verified result lapses when its proof could no longer be
    /// checked: the age bound is every pinned set's recency window.
    #[test]
    fn the_proof_age_bound_is_the_pinned_recency_window() {
        let file: serde_json::Value = serde_json::from_str(PINNED_JSON).unwrap();
        let servers = file["servers"].as_object().unwrap();
        assert!(!servers.is_empty());
        for (name, set) in servers {
            assert_eq!(
                set["recencyWindowMs"].as_u64(),
                Some(params::PROOF_MAX_AGE_MS),
                "{name}"
            );
        }
    }

    /// The fixture's keys, whose seeds are public, never reach production.
    #[test]
    fn production_pins_none_of_the_development_keys() {
        let file: serde_json::Value = serde_json::from_str(PINNED_JSON).unwrap();
        let production = file["servers"]["production"].to_string();
        let development = &file["servers"]["development"];
        for key in [
            &development["logSignaturePublicKey"],
            &development["vrfPublicKey"],
            &development["auditors"][0]["keys"][0]["publicKey"],
        ] {
            assert!(!production.contains(key.as_str().unwrap()));
        }
    }

    #[test]
    fn an_attested_auditor_names_its_host() {
        let file: serde_json::Value = serde_json::from_str(PINNED_JSON).unwrap();
        let auditor = &file["servers"]["production"]["auditors"][0];
        assert_eq!(auditor["kind"], "attested");
        assert_eq!(
            auditor["host"],
            "peachy-auditor-1.attested-host.example.invalid"
        );
        assert_eq!(
            auditor["configRepos"],
            serde_json::json!(["peachy/attested-auditor-cfg", "peachy/auditor-config-2"])
        );
    }

    /// The development set: the fixture's one pinned auditor, not
    /// independent, set 1, quorum 1. A build without development keys reads
    /// it as no set.
    #[test]
    fn the_development_set_is_the_fixtures_one_pinned_auditor() {
        let config = load(PINNED_JSON, KT_DEVELOPMENT, true)
            .unwrap()
            .expect("a set");
        let deployment = config.verifier.deployment();
        assert_eq!(deployment.auditors.len(), 1);
        let slot = &deployment.auditors[0];
        assert_eq!(slot.id, "fixture");
        assert!(!slot.independent);
        let AuditorKey::Pinned { keys } = &slot.key else {
            panic!("a pinned slot");
        };
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].start_position, 0);
        assert_eq!(keys[0].rotation_sig, None);
        assert_eq!(deployment.quorum, 1);
        assert_eq!(config.auditor_set, 1);
        assert_eq!(config.live_slot(), None);
        assert!(load(PINNED_JSON, KT_DEVELOPMENT, false).unwrap().is_none());
    }

    /// The file with `edit` applied to one of its sets, loaded as a build
    /// with development keys loads it.
    fn edited(server: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Result<Option<KtConfig>> {
        let mut file: serde_json::Value = serde_json::from_str(PINNED_JSON).unwrap();
        edit(&mut file["servers"][server]);
        load(&file.to_string(), server, true)
    }

    /// `result` is refused as the pinned config, for `reason`: each case
    /// proves its own rule, not only that something refused it.
    fn assert_refused(what: &str, reason: &str, result: Result<Option<KtConfig>>) {
        match result {
            Err(err) => {
                let text = err.to_string();
                assert!(
                    text.contains("pinned kt config"),
                    "{what}: refused as {text}, not as the pinned config"
                );
                assert!(
                    text.contains(reason),
                    "{what}: refused as {text}, not for {reason:?}"
                );
            }
            Ok(_) => panic!("{what}: loaded"),
        }
    }

    /// A second, independent pinned slot (the external auditor's shape),
    /// keyed as the fixture's but with another key.
    fn external(id: &str, byte: u8) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "kind": "pinned",
            "independent": true,
            "keys": [{ "publicKey": hex_of(byte), "startPos": 0 }],
            "maxAuditorLagMs": params::MAX_AUDITOR_LAG_MS,
        })
    }

    fn hex_of(byte: u8) -> String {
        peachy_keytrans::suite::SecretKey::from_seed(&[byte; 32])
            .public_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn a_set_of_the_live_auditor_and_one_independent_auditor_at_quorum_two_loads() {
        let config = edited(KT_PRODUCTION, |set| {
            set["auditorSet"] = 2.into();
            set["auditorQuorum"] = 2.into();
            set["auditors"]
                .as_array_mut()
                .unwrap()
                .push(external("example", 0x51));
        })
        .unwrap()
        .expect("a set");
        let deployment = config.verifier.deployment();
        assert_eq!(config.auditor_set, 2);
        assert_eq!(deployment.quorum, 2);
        assert_eq!(deployment.auditors[1].id, "example");
        assert!(deployment.auditors[1].independent);
        assert_eq!(config.live_slot(), Some(0));
    }

    /// Every way a set can be wrong is refused as the pinned config (a build
    /// bug), never loaded and never read as no set.
    #[test]
    fn every_malformed_set_is_refused_as_the_pinned_config() {
        let dev = KT_DEVELOPMENT;
        let prod = KT_PRODUCTION;
        let auditor = |set: &mut serde_json::Value| set["auditors"][0].clone();
        assert_refused(
            "the old shape, a pinned key on the auditor itself",
            "unknown field `publicKey`",
            edited(dev, |set| {
                let a = &mut set["auditors"][0];
                let key = a["keys"][0].clone();
                a.as_object_mut().unwrap().remove("keys");
                a["publicKey"] = key["publicKey"].clone();
                a["startPos"] = key["startPos"].clone();
            }),
        );
        assert_refused(
            "no auditorSet",
            "missing field `auditorSet`",
            edited(dev, |set| {
                set.as_object_mut().unwrap().remove("auditorSet");
            }),
        );
        assert_refused(
            "auditorSet 0",
            "an auditor set's version starts at 1",
            edited(dev, |set| set["auditorSet"] = 0.into()),
        );
        assert_refused(
            "no auditorQuorum",
            "missing field `auditorQuorum`",
            edited(dev, |set| {
                set.as_object_mut().unwrap().remove("auditorQuorum");
            }),
        );
        assert_refused(
            "quorum 0",
            "a quorum the rule does not allow",
            edited(dev, |set| set["auditorQuorum"] = 0.into()),
        );
        assert_refused(
            "a quorum above the slots",
            "a quorum the rule does not allow",
            edited(dev, |set| set["auditorQuorum"] = 2.into()),
        );
        assert_refused(
            "a quorum the rule refuses (one of two, one not independent)",
            "a quorum the rule does not allow",
            edited(prod, |set| {
                set["auditors"]
                    .as_array_mut()
                    .unwrap()
                    .push(external("example", 0x51));
            }),
        );
        assert_refused(
            "no id",
            "missing field `id`",
            edited(dev, |set| {
                set["auditors"][0].as_object_mut().unwrap().remove("id");
            }),
        );
        assert_refused(
            "an id outside [a-z0-9-]",
            "a slot id is 1 to 32 bytes of [a-z0-9-]",
            edited(dev, |set| set["auditors"][0]["id"] = "Fixture".into()),
        );
        assert_refused(
            "one id twice",
            "one slot id twice",
            edited(dev, |set| {
                set["auditorQuorum"] = 2.into();
                set["auditors"]
                    .as_array_mut()
                    .unwrap()
                    .push(external("fixture", 0x51));
            }),
        );
        assert_refused(
            "one key in two slots",
            "one auditor key twice",
            edited(dev, |set| {
                set["auditorQuorum"] = 2.into();
                let mut twin = auditor(set);
                twin["id"] = "twin".into();
                set["auditors"].as_array_mut().unwrap().push(twin);
            }),
        );
        assert_refused(
            "no independent",
            "missing field `independent`",
            edited(dev, |set| {
                set["auditors"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("independent");
            }),
        );
        assert_refused(
            "an independent live slot",
            "a live auditor is not independent",
            edited(prod, |set| set["auditors"][0]["independent"] = true.into()),
        );
        assert_refused(
            "two live slots",
            "two live auditor slots",
            edited(prod, |set| {
                set["auditorQuorum"] = 2.into();
                let mut twin = auditor(set);
                twin["id"] = "enclave-2".into();
                set["auditors"].as_array_mut().unwrap().push(twin);
            }),
        );
        assert_refused(
            "a pinned slot with no key",
            "a pinned slot carries one or two keys",
            edited(dev, |set| {
                set["auditors"][0]["keys"] = serde_json::json!([])
            }),
        );
        assert_refused(
            "a pinned slot with three keys",
            "a pinned slot carries one or two keys",
            edited(dev, |set| {
                let first = set["auditors"][0]["keys"][0].clone();
                set["auditors"][0]["keys"] = serde_json::json!([
                    first,
                    { "publicKey": hex_of(0x52), "startPos": 0, "rotationSig": "00".repeat(64) },
                    { "publicKey": hex_of(0x53), "startPos": 0, "rotationSig": "00".repeat(64) },
                ]);
            }),
        );
        assert_refused(
            "a second key with no rotation statement",
            "a slot's second key carries the first's rotation statement",
            edited(dev, |set| {
                set["auditors"][0]["keys"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({ "publicKey": hex_of(0x52), "startPos": 0 }));
            }),
        );
        assert_refused(
            "a second key whose statement does not verify",
            "a rotation statement that does not verify",
            edited(dev, |set| {
                set["auditors"][0]["keys"].as_array_mut().unwrap().push(
                    serde_json::json!({ "publicKey": hex_of(0x52), "startPos": 0, "rotationSig": "00".repeat(64) }),
                );
            }),
        );
        assert_refused(
            "a rotation statement that is not 64 bytes",
            "a rotation statement is not 64 bytes",
            edited(dev, |set| {
                set["auditors"][0]["keys"].as_array_mut().unwrap().push(
                    serde_json::json!({ "publicKey": hex_of(0x52), "startPos": 0, "rotationSig": "00" }),
                );
            }),
        );
        assert_refused(
            "an attested slot with pinned keys",
            "an attested auditor's key is read live, not pinned",
            edited(prod, |set| {
                set["auditors"][0]["keys"] =
                    serde_json::json!([{ "publicKey": hex_of(0x51), "startPos": 0 }]);
            }),
        );
        assert_refused(
            "an attested slot with no host",
            "an attested auditor names its host and config repos",
            edited(prod, |set| {
                set["auditors"][0].as_object_mut().unwrap().remove("host");
            }),
        );
        assert_refused(
            "a pinned slot with a host",
            "a pinned auditor names no host",
            edited(dev, |set| {
                set["auditors"][0]["host"] = "example.invalid".into()
            }),
        );
        assert_refused(
            "an unknown kind",
            "unknown auditor kind \"trusted\"",
            edited(dev, |set| set["auditors"][0]["kind"] = "trusted".into()),
        );
        assert_refused(
            "an unknown field on a slot",
            "unknown field `weight`",
            edited(dev, |set| set["auditors"][0]["weight"] = 2.into()),
        );
        assert_refused(
            "an unknown field on a set",
            "unknown field `auditorSets`",
            edited(dev, |set| set["auditorSets"] = 1.into()),
        );
        assert_refused(
            "an auditor lag that is not the profile's",
            "an auditor's lag is not the profile's",
            edited(dev, |set| set["auditors"][0]["maxAuditorLagMs"] = 1.into()),
        );
    }
}

// SPDX-License-Identifier: MIT
//! The auditor's configuration file, and the log's `/config` answer checked
//! against it.
//!
//! ```json
//! {
//!   "api": "https://api.example",
//!   "tokenFile": "token",
//!   "keyFile": "auditor.key",
//!   "stateDir": "state",
//!   "publishDir": "public",
//!   "log": { "signaturePublicKey": "<hex>", "vrfPublicKey": "<hex>" },
//!   "firstSignedPosition": 1234,
//!   "peers": [{ "id": "other", "publicKey": "<hex>", "startPos": 0,
//!               "url": "https://other.example/kt/head.bin" }],
//!   "secondKeyFile": "next.key",
//!   "secondFirstSignedPosition": 5678
//! }
//! ```
//!
//! Relative paths are read from the configuration file's directory. The
//! log's two keys are the ones the apps are built with, never the ones the
//! log's `/config` states: a `/config` answer that disagrees with them, or
//! with the profile's parameters, stops the auditor before it reads an
//! entry. `firstSignedPosition` (and `secondFirstSignedPosition` for the
//! second key) is the position the log first signed for the key, from its
//! registration. When it is absent the log's `/config` supplies it, and when
//! both are present they must agree; a key with no state, no head of its own
//! and no signed marker starts only with it set here, never on the log's
//! word. A
//! peer's `url` is the address of its published `head.bin`.

use std::path::{Path, PathBuf};

use peachy_keytrans::profile::params::{
    CONFIG_VERSION, DRAFT_REVISION, MAXIMUM_LIFETIME_MS, MAX_AHEAD_MS, MAX_AUDITOR_LAG_MS,
    MAX_BEHIND_MS, REASONABLE_MONITORING_WINDOW_MS,
};
use peachy_keytrans::suite::PUBLIC_KEY_LEN;
use serde::Deserialize;

/// The cipher suite as `/config` names it.
pub const SUITE: &str = "0x0002";

/// The configuration file, as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawConfig {
    api: String,
    token_file: PathBuf,
    #[serde(default)]
    key_file: Option<PathBuf>,
    state_dir: PathBuf,
    log: RawLogKeys,
    #[serde(default)]
    first_signed_position: Option<u64>,
    #[serde(default)]
    publish_dir: Option<PathBuf>,
    #[serde(default)]
    peers: Vec<RawPeer>,
    #[serde(default)]
    second_key_file: Option<PathBuf>,
    #[serde(default)]
    second_first_signed_position: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawLogKeys {
    signature_public_key: String,
    vrf_public_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPeer {
    id: String,
    public_key: String,
    #[serde(default)]
    start_pos: u64,
    url: String,
}

/// Another auditor whose published heads this one compares with its own
/// roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Its id, for the log lines.
    pub id: String,
    /// Its public key.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// Its `auditor_start_pos`.
    pub start_pos: u64,
    /// Where its `head.bin` is published.
    pub url: String,
}

/// The configuration file, checked, with its paths resolved.
#[derive(Debug, Clone)]
pub struct Config {
    /// The log's API, `https://` (plain `http://` only to this machine).
    pub api: String,
    /// The file holding the API token.
    pub token_file: PathBuf,
    /// The signing key's file (`run`, `status`).
    pub key_file: Option<PathBuf>,
    /// Where the state is kept.
    pub state_dir: PathBuf,
    /// The log's tree head signature key, as the apps carry it.
    pub log_signature_key: [u8; PUBLIC_KEY_LEN],
    /// The log's VRF key, as the apps carry it.
    pub log_vrf_key: [u8; PUBLIC_KEY_LEN],
    /// The first position the log signs for `key_file`'s key, if known.
    pub first_signed_position: Option<u64>,
    /// Where signed heads are published (`run`).
    pub publish_dir: Option<PathBuf>,
    /// The other auditors.
    pub peers: Vec<Peer>,
    /// A second key, while the auditor rotates to it.
    pub second_key_file: Option<PathBuf>,
    /// The first position the log signs for the second key, if known.
    pub second_first_signed_position: Option<u64>,
}

/// A 32-byte key from lowercase or uppercase hex.
pub fn parse_key(hex_key: &str, what: &str) -> Result<[u8; PUBLIC_KEY_LEN], String> {
    let bytes = hex::decode(hex_key.trim()).map_err(|_| format!("{what} is not hex"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{what} is not 32 bytes"))
}

/// Whether `url` may carry the token: `https://`, or `http://` to this
/// machine (a test or a local proxy).
fn token_safe(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = match host.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host,
    };
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

impl Config {
    /// Reads and checks the configuration file at `path`.
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        Config::parse(&text, base)
    }

    /// Checks a configuration file's text; relative paths are taken from
    /// `base`.
    pub fn parse(text: &str, base: &Path) -> Result<Config, String> {
        let raw: RawConfig =
            serde_json::from_str(text).map_err(|e| format!("configuration: {e}"))?;
        let api = raw.api.trim_end_matches('/').to_string();
        if !token_safe(&api) {
            return Err("configuration: `api` must be an https:// address".into());
        }
        let resolve = |p: PathBuf| if p.is_absolute() { p } else { base.join(p) };
        let mut peers = Vec::with_capacity(raw.peers.len());
        for p in raw.peers {
            if !(p.url.starts_with("https://") || p.url.starts_with("http://")) {
                return Err(format!("configuration: peer {} has no http(s) url", p.id));
            }
            peers.push(Peer {
                public_key: parse_key(&p.public_key, &format!("peer {}'s publicKey", p.id))?,
                id: p.id,
                start_pos: p.start_pos,
                url: p.url,
            });
        }
        Ok(Config {
            api,
            token_file: resolve(raw.token_file),
            key_file: raw.key_file.map(resolve),
            state_dir: resolve(raw.state_dir),
            log_signature_key: parse_key(&raw.log.signature_public_key, "log.signaturePublicKey")?,
            log_vrf_key: parse_key(&raw.log.vrf_public_key, "log.vrfPublicKey")?,
            first_signed_position: raw.first_signed_position,
            publish_dir: raw.publish_dir.map(resolve),
            peers,
            second_key_file: raw.second_key_file.map(resolve),
            second_first_signed_position: raw.second_first_signed_position,
        })
    }

    /// The API token, from `token_file`.
    pub fn token(&self) -> Result<String, String> {
        let text = std::fs::read_to_string(&self.token_file)
            .map_err(|e| format!("cannot read {}: {e}", self.token_file.display()))?;
        let token = text.trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("{} holds no token", self.token_file.display()));
        }
        Ok(token.to_string())
    }
}

/// The log's `/config` answer.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigAnswer {
    /// The profile revision.
    pub config_version: u32,
    /// The draft revision.
    pub draft: String,
    /// The cipher suite, `"0x0002"`.
    pub suite: String,
    /// The log's tree head signature key, hex.
    pub log_signature_public_key: String,
    /// The log's VRF key, hex.
    pub vrf_public_key: String,
    /// `max_ahead`.
    pub max_ahead_ms: u64,
    /// `max_behind`.
    pub max_behind_ms: u64,
    /// `reasonable_monitoring_window`.
    pub reasonable_monitoring_window_ms: u64,
    /// `maximum_lifetime`, null when unset.
    #[serde(default)]
    pub maximum_lifetime_ms: Option<u64>,
    /// `max_auditor_lag`.
    pub max_auditor_lag_ms: u64,
    /// The log's size.
    pub tree_size: u64,
    /// The caller's record, when the token has one active key.
    #[serde(default)]
    pub auditor: Option<AuditorRecord>,
    /// The caller's records, one per active key.
    #[serde(default)]
    pub auditors: Vec<AuditorRecord>,
}

/// One of the caller's keys as the log holds it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditorRecord {
    /// The auditor's id.
    pub id: String,
    /// The key, hex.
    pub public_key: String,
    /// Its start position.
    pub start_pos: u64,
    /// The first entry the log signed for it, if any.
    #[serde(default)]
    pub first_signed_position: Option<u64>,
    /// The latest head the log keeps for it. For display only: never a
    /// head to resume from.
    #[serde(default)]
    pub last_head: Option<LastHead>,
}

/// `lastHead` of an [`AuditorRecord`].
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastHead {
    /// Its tree size.
    pub tree_size: u64,
    /// Its timestamp.
    #[serde(default)]
    pub timestamp_ms: Option<u64>,
}

impl ConfigAnswer {
    /// Parses the answer's JSON.
    pub fn parse(text: &str) -> Result<ConfigAnswer, String> {
        serde_json::from_str(text).map_err(|e| format!("the log's /config answer: {e}"))
    }

    /// Refuses an answer that disagrees with the log's keys as the apps
    /// carry them or with any of the profile's parameters.
    pub fn check(&self, config: &Config) -> Result<(), String> {
        let mut wrong = Vec::new();
        if self.config_version != CONFIG_VERSION {
            wrong.push(format!("configVersion {}", self.config_version));
        }
        if self.draft != DRAFT_REVISION {
            wrong.push(format!("draft {}", self.draft));
        }
        if self.suite != SUITE {
            wrong.push(format!("suite {}", self.suite));
        }
        if parse_key(&self.log_signature_public_key, "").ok() != Some(config.log_signature_key) {
            wrong.push("logSignaturePublicKey".into());
        }
        if parse_key(&self.vrf_public_key, "").ok() != Some(config.log_vrf_key) {
            wrong.push("vrfPublicKey".into());
        }
        if self.max_ahead_ms != MAX_AHEAD_MS {
            wrong.push("maxAheadMs".into());
        }
        if self.max_behind_ms != MAX_BEHIND_MS {
            wrong.push("maxBehindMs".into());
        }
        if self.reasonable_monitoring_window_ms != REASONABLE_MONITORING_WINDOW_MS {
            wrong.push("reasonableMonitoringWindowMs".into());
        }
        if self.maximum_lifetime_ms != MAXIMUM_LIFETIME_MS {
            wrong.push("maximumLifetimeMs".into());
        }
        if self.max_auditor_lag_ms != MAX_AUDITOR_LAG_MS {
            wrong.push("maxAuditorLagMs".into());
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the log's /config disagrees with the configuration this auditor carries: {}",
                wrong.join(", ")
            ))
        }
    }

    /// The caller's records.
    pub fn records(&self) -> Vec<&AuditorRecord> {
        if self.auditors.is_empty() {
            self.auditor.iter().collect()
        } else {
            self.auditors.iter().collect()
        }
    }

    /// The caller's record for `key`.
    pub fn record_for(&self, key: &[u8; PUBLIC_KEY_LEN]) -> Option<&AuditorRecord> {
        self.records()
            .into_iter()
            .find(|r| parse_key(&r.public_key, "").ok().as_ref() == Some(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_this_machine_carries_the_token() {
        assert!(token_safe("https://api.example"));
        assert!(token_safe("http://127.0.0.1:9/x"));
        assert!(token_safe("http://localhost"));
        assert!(token_safe("http://[::1]:9"));
        assert!(!token_safe("http://api.example"));
        assert!(!token_safe("http://127.0.0.1.example"));
        assert!(!token_safe("ftp://127.0.0.1"));
    }
}

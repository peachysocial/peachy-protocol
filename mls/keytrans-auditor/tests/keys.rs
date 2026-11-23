// SPDX-License-Identifier: MIT
//! The key file, the rotation statement, and the configuration file.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::os::unix::fs::PermissionsExt;

use common::{key_of, TestDir, SECOND_SEED, SEED};
use peachy_keytrans::verify::verify_rotation;
use peachy_kt_auditor::config::Config;
use peachy_kt_auditor::keys;

#[test]
fn keygen_writes_an_owner_only_key_and_never_overwrites_one() {
    let dir = TestDir::new("keygen");
    let path = dir.path().join("auditor.key");
    let public = keys::keygen(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let seed = keys::read_seed(&path).unwrap();
    assert_eq!(keys::public_key(&seed), public);
    assert!(keys::keygen(&path).is_err());
    assert_eq!(keys::read_seed(&path).unwrap(), seed, "unchanged");
    // Two keys are two keys.
    let other = keys::keygen(&dir.path().join("other.key")).unwrap();
    assert_ne!(other, public);
}

#[test]
fn the_rotation_statement_verifies_under_the_old_key_for_that_id_only() {
    let new = key_of(&SECOND_SEED);
    let sig = keys::rotation(&SEED, "auditor-one", &new).unwrap();
    assert!(verify_rotation(&key_of(&SEED), "auditor-one", &new, &sig));
    assert!(!verify_rotation(&key_of(&SEED), "auditor-two", &new, &sig));
    assert!(keys::rotation(&SEED, "Not An Id", &new).is_err());
    assert!(keys::rotation(&SEED, "auditor-one", &key_of(&SEED)).is_err());
}

#[test]
fn the_configuration_file_is_checked() {
    let dir = TestDir::new("config");
    let key = hex::encode([5u8; 32]);
    let good = format!(
        r#"{{"api": "https://api.example/", "tokenFile": "t", "stateDir": "/var/s",
            "log": {{"signaturePublicKey": "{key}", "vrfPublicKey": "{key}"}}}}"#
    );
    let c = Config::parse(&good, dir.path()).unwrap();
    assert_eq!(c.api, "https://api.example");
    assert_eq!(c.token_file, dir.path().join("t"));
    assert_eq!(c.state_dir, std::path::PathBuf::from("/var/s"));
    assert!(c.peers.is_empty());
    for bad in [
        good.replace("https://api.example/", "http://api.example"),
        good.replace(&key, "abcd"),
        good.replace("\"tokenFile\"", "\"tokenfile\""),
        good.replace("\"stateDir\": \"/var/s\",", ""),
    ] {
        assert!(Config::parse(&bad, dir.path()).is_err(), "{bad}");
    }
}

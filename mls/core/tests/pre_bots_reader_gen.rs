// SPDX-License-Identifier: MIT
//! WRITES `mls/fixtures/pre-bots-reader.json` FROM A RELEASED CORE.
//!
//! The fixture is what the oldest core still on people's devices advertises
//! and reads, found by running THAT core, never written by hand. Its replay
//! (`mls/core/tests/pre_bots_reader.rs`) holds this core to it. Run it in a
//! checkout of the release, with this file copied in beside its `support/`
//! (it uses only doors 0.2.0 already had):
//!
//! ```text
//! mkdir -p /tmp/release && git archive <the release's commit> mls | tar -x -C /tmp/release
//! cp mls/core/tests/pre_bots_reader_gen.rs /tmp/release/mls/core/tests/
//! cd /tmp/release/mls && PEACHY_PRE_BOTS_READER_OUT=<this checkout>/mls/fixtures/pre-bots-reader.json \
//!   cargo test -p peachy-mls-core --test pre_bots_reader_gen -- --ignored
//! ```
//!
//! It rewrites `release` and `core` and keeps every other top-level key
//! (`_about`) as it stands. Run here, it is ignored: a run in this checkout
//! would describe this core, not the release.

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use openmls::prelude::{tls_codec::Deserialize, KeyPackageIn, MlsMessageBodyIn, MlsMessageIn};
use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::{DeviceCredential, Error};
use serde_json::{json, Map, Value};
use support::{client, issuer};

/// The fixed instants every probe token carries, so both cores mint the same
/// bytes.
const PROBE_IAT: i64 = 1_789_513_200;
const PROBE_EXP: i64 = 1_792_108_800;
const PROBE_ACTOR: &str = "actor-bot";
const PROBE_DEVICE: &str = "device-bot";
const PROBE_SEED: [u8; 32] = [0x55; 32];

/// The extension types a key package's leaf advertises, as lowercase hex.
fn advertised(key_package: &[u8]) -> Vec<String> {
    let message = MlsMessageIn::tls_deserialize_exact(key_package).expect("an MlsMessage");
    let MlsMessageBodyIn::KeyPackage(package) = message.extract() else {
        panic!("not a key package");
    };
    let package: KeyPackageIn = package;
    let package = package
        .validate(
            &openmls_rust_crypto::RustCrypto::default(),
            openmls::prelude::ProtocolVersion::Mls10,
        )
        .expect("a key package whose own signature verifies");
    let mut types: Vec<String> = package
        .leaf_node()
        .capabilities()
        .extensions()
        .iter()
        .map(|t| format!("{:04x}", u16::from(*t)))
        .collect();
    types.sort();
    types
}

/// A `pdc1` probe, and the same payload with the bot key `kind` written
/// after `account_sig` under `prefix` and version `v`: the canonical `pdc3`
/// spelling when they are `"pdc3"` and 3. Built from a `pdc1` the release
/// mints, by text, so a core with no bot issuer makes the same bytes.
fn probes() -> Vec<(&'static str, Vec<u8>)> {
    let issuer: TestIssuer = issuer();
    let (_, public) = device_key_pair(&PROBE_SEED);
    let person = issuer
        .issue(PROBE_ACTOR, PROBE_DEVICE, &public, PROBE_IAT, PROBE_EXP)
        .expect("the release mints a pdc1");
    let text = String::from_utf8(person.clone()).unwrap();
    let payload_seg = text.split('.').nth(1).unwrap();
    let payload = String::from_utf8(B64URL.decode(payload_seg).unwrap()).unwrap();
    let with_bot = |v: u8| {
        let bot_keys = ",\"kind\":\"bot\",\"iat\":";
        assert!(payload.starts_with("{\"v\":1,"), "{payload}");
        payload
            .replacen("{\"v\":1,", &format!("{{\"v\":{v},"), 1)
            .replacen(",\"iat\":", bot_keys, 1)
            .into_bytes()
    };
    vec![
        ("pdc1", person),
        ("pdc3", issuer.issue_raw("pdc3", &with_bot(3))),
        ("pdc1-with-bot-keys", issuer.issue_raw("pdc1", &with_bot(1))),
    ]
}

/// What a core's credential parser made of a token: `"accepted"` or the
/// rejection's name.
fn verdict(token: &[u8]) -> String {
    match DeviceCredential::parse(token) {
        Ok(_) => "accepted".into(),
        Err(Error::CredentialRejected(rejection)) => rejection.name().into(),
        Err(other) => format!("error: {other}"),
    }
}

#[test]
#[ignore = "run in a checkout of the release; see the header"]
fn write_the_fixture_from_this_core() {
    let device = client(&issuer(), 1, "actor-ada", "device-ada");
    let leaf = advertised(&device.generate_key_package().expect("a key package"));
    let reads: Vec<Value> = probes()
        .into_iter()
        .map(|(id, token)| {
            // Written split at its dots, as the replay joins it: a whole
            // token reads as a live credential to a secret scanner, though
            // every one here is minted from a test seed.
            let text = String::from_utf8(token.clone()).unwrap();
            json!({
                "id": id,
                "token": text.split('.').collect::<Vec<_>>(),
                "verdict": verdict(&token),
            })
        })
        .collect();

    let out = std::env::var("PEACHY_PRE_BOTS_READER_OUT").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../fixtures/pre-bots-reader.json"
        )
        .into()
    });
    let mut root: Map<String, Value> = std::fs::read(&out)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    root.insert(
        "release".into(),
        json!({ "core": env!("CARGO_PKG_VERSION") }),
    );
    root.insert(
        "core".into(),
        json!({
            "leafExtensionTypes": leaf,
            "credentialReads": reads,
        }),
    );
    let mut text = serde_json::to_string_pretty(&Value::Object(root)).unwrap();
    text.push('\n');
    std::fs::write(&out, text).expect("write the fixture");
}

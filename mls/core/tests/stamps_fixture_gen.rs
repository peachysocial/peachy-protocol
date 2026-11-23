// SPDX-License-Identifier: MIT
//! Writes `mls/fixtures/stamps.json`'s inputs and answers from the core's
//! own math, through the fixture door: the account keys and group ids are
//! the table's, every key, digest, message and stamp is computed.
//!
//! Run by hand after a change to the stamp math, then review the diff:
//! `cd mls && cargo test -p peachy-mls-core --all-features --test stamps_fixture_gen -- --ignored`

#![allow(clippy::expect_used, clippy::unwrap_used)]

use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::{json, Value};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/stamps.json");

const A: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const B: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const C: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
const ONE: &str = "fixture-group-one";
const TWO: &str = "fixture-group-two";
const COMMIT: &str = "00016e6f742061207265616c20636f6d6d6974";
const FLIPPED: &str = "00016e6f742061207265616c20636f6d6d6975";

fn door(case: &Value) -> Value {
    serde_json::from_str(&evaluate_case_json(&case.to_string()).unwrap()).unwrap()
}

fn key(account: &str, group: &str) -> String {
    door(&json!({"kind": "stamp", "call": "key", "accountKeyHex": account, "groupId": group}))["k"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn sorted(mut keys: Vec<String>) -> Vec<String> {
    keys.sort_by_key(|k| {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(k)
            .unwrap()
    });
    keys
}

#[test]
#[ignore = "writes mls/fixtures/stamps.json; run by hand"]
fn write_the_stamps_fixture() {
    let mut root: Value = serde_json::from_slice(&std::fs::read(PATH).unwrap()).unwrap();
    let three = sorted(vec![key(A, ONE), key(B, ONE), key(C, ONE)]);
    let outside = sorted(vec![key(B, ONE), key(C, ONE)]);
    let stamp = |submitted: &str, epoch: u64, new_set: Value| {
        door(&json!({
            "kind": "stamp", "call": "stamp", "accountKeyHex": A, "groupId": ONE,
            "epoch": epoch, "submittedHex": submitted, "newSet": new_set,
        }))
    };
    let unchanged = stamp(COMMIT, 7, Value::Null);
    let enrollment = stamp(COMMIT, 0, json!(three));
    let flipped = stamp(FLIPPED, 7, Value::Null);
    for case in root["cases"].as_array_mut().unwrap() {
        let obj = case.as_object_mut().unwrap();
        if let Some(seed) = obj.remove("signingSeedHex") {
            obj.insert("accountKeyHex".into(), seed);
        }
        let id = obj["id"].as_str().unwrap().to_owned();
        match id.as_str() {
            "set-digest/three" => {
                obj.insert("keys".into(), json!(three));
            }
            "set-digest/one" => {
                obj.insert("keys".into(), json!([key(A, ONE)]));
            }
            "stamp/enrollment" => {
                obj.insert("newSet".into(), json!(three));
            }
            "verify/in-set" => {
                obj.insert("set".into(), json!(three));
                obj.insert("messageHex".into(), unchanged["messageHex"].clone());
                obj.insert("stamp".into(), unchanged["stamp"].clone());
            }
            "verify/enrollment" => {
                obj.insert("set".into(), json!(three));
                obj.insert("messageHex".into(), enrollment["messageHex"].clone());
                obj.insert("stamp".into(), enrollment["stamp"].clone());
            }
            "verify/key-outside-set" => {
                obj.insert("set".into(), json!(outside));
                obj.insert("messageHex".into(), unchanged["messageHex"].clone());
                obj.insert("stamp".into(), unchanged["stamp"].clone());
            }
            "verify/other-group-key" => {
                obj.insert("set".into(), json!([key(A, TWO)]));
                obj.insert("messageHex".into(), unchanged["messageHex"].clone());
                obj.insert("stamp".into(), unchanged["stamp"].clone());
            }
            "verify/flipped-commit" => {
                obj.insert("set".into(), json!(three));
                obj.insert("messageHex".into(), flipped["messageHex"].clone());
                obj.insert("stamp".into(), unchanged["stamp"].clone());
            }
            _ => {}
        }
        let mut probe = Value::Object(obj.clone());
        probe.as_object_mut().unwrap().remove("expect");
        let answer = door(&probe);
        obj.insert("expect".into(), answer);
    }
    // GROUP LINK STATEMENTS: a link change is stamped over this
    // statement in a commit's place, with no set.
    let cases = root["cases"].as_array_mut().unwrap();
    cases.retain(|c| !c["id"].as_str().unwrap().starts_with("link/"));
    let jkh = "11".repeat(32);
    let rkh = "22".repeat(32);
    let link = |id: &str, why: &str, j: &str, closed: bool, preview: &str, r: &str| {
        let mut case = json!({
            "id": id, "kind": "stamp", "call": "link", "joinKeyHashHex": j, "closed": closed,
            "previewHex": preview, "readerKeyHashHex": r, "why": why,
        });
        let mut probe = case.clone();
        probe.as_object_mut().unwrap().remove("why");
        case["expect"] = door(&probe);
        case
    };
    let on = link(
        "link/on",
        "A link on: the join key's hash, open, a preview, the reader key's hash.",
        &jkh,
        false,
        "0501020304",
        &rkh,
    );
    let statement = on["expect"]["statementHex"].as_str().unwrap().to_owned();
    cases.push(on);
    cases.push(link(
        "link/off",
        "No link: both hashes empty, no preview.",
        "",
        false,
        "",
        "",
    ));
    cases.push(link(
        "link/closed",
        "The same link, closed: one byte differs.",
        &jkh,
        true,
        "0501020304",
        &rkh,
    ));
    let stamped = door(&json!({
        "kind": "stamp", "call": "stamp", "accountKeyHex": A, "groupId": ONE,
        "epoch": 7, "submittedHex": statement, "newSet": null,
    }));
    cases.push(json!({
        "id": "link/stamped", "kind": "stamp", "call": "verify",
        "set": three, "messageHex": stamped["messageHex"], "stamp": stamped["stamp"],
        "expect": {"verifies": true},
        "why": "An admin's stamp over `link/on`'s statement in a commit's place, at epoch 7 with no set: the server takes the link change.",
    }));
    root["about"] = json!(
        "Commit stamps (docs/delivery.md §Commit stamps; mls/core/src/stamps.rs): the key an admin stamps a governed group's commits with, the conversation's handle, the stamp set's digest, the message a stamp signs and the server's check. An admin's stamp key for a group is the Ed25519 key whose seed is HKDF-SHA256(the admin's store key, salt = empty, info = \"peachy stamp key v2\" || 0x00 || group id), so every device of the account derives the same key. The store key is the account key itself in the one-key form (32 bytes) and its first 32 bytes in the two-key form (64 bytes: the store key, then an identity root); stamp/two-key-form pins the second; handle = SHA-256(\"peachy handle v1\" || group id); set_digest = SHA-256(\"peachy stamp set v1\" || k1 || ... || kn) over 1 to 64 keys, strictly ascending (the caller sorts; the door refuses a set out of order); stamp = Ed25519(key, \"peachy commit stamp v1\" || handle || BE64(epoch) || SHA-256(commit) || new_set_digest), new_set_digest being 32 zero bytes when the commit leaves the set as it is. A stamp verifies when a key of the set signed the message. groupId is a string whose UTF-8 bytes are the group id; keys, digests and stamps are base64url without padding, other bytes hex. Ed25519 is deterministic, so every binding computes the same bytes. The account keys, group ids and commit are test values, not real ones: no account or group holds them. A `link` case is the statement a governed group's link change is stamped over, in a commit's place and with no set: \"peachy link stamp v1\" || u8 len || join key hash || u8 closed || u8 len || reader key hash || SHA-256(preview), each hash empty or 32 bytes. Replayed through the fixture door by every binding; written by mls/core/tests/stamps_fixture_gen.rs."
    );
    let mut out = serde_json::to_string_pretty(&root).unwrap();
    out.push('\n');
    std::fs::write(PATH, out).unwrap();
}

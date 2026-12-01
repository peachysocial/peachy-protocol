// SPDX-License-Identifier: MIT
//! The golden listing-inbox fixture, replayed against the real derivation.
//!
//! `mls/fixtures/listing-inbox.json` pins where a listed group's asks go and
//! what opens its head (`mls/core/src/listing_inbox.rs`, "Reset link
//! = new inbox"). This is the Rust half; `mls/wasm/tests/node/listing-inbox.test.mjs`
//! replays it through the wasm door, and Swift and Kotlin reach the same
//! function across C.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use peachy_mls_core::listing_inbox_json;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/listing-inbox.json");

fn cases() -> Vec<Value> {
    let root: Value = serde_json::from_str(FIXTURE).expect("listing-inbox.json is valid JSON");
    assert_eq!(root["version"].as_u64(), Some(1));
    root["cases"]
        .as_array()
        .expect("`cases` is an array")
        .clone()
}

#[test]
fn every_case_derives_what_it_expects() {
    let mut ids = BTreeSet::new();
    let mut failures = Vec::new();
    let cases = cases();
    assert!(cases.len() >= 10, "only {} cases", cases.len());
    for case in &cases {
        let id = case["id"].as_str().unwrap().to_string();
        assert!(ids.insert(id.clone()), "two cases share the id {id:?}");
        assert_ne!(
            case["expect"].is_null(),
            case["expectError"].is_null(),
            "case {id} needs exactly one of `expect` and `expectError`"
        );
        let k = case["joinKey"].as_str().unwrap();
        let lr = case["readerKey"].as_str();
        match (listing_inbox_json(k, lr), case["expectError"].as_str()) {
            (Ok(json), None) => {
                let got: Value = serde_json::from_str(&json).unwrap();
                if got != case["expect"] {
                    failures.push(format!(
                        "  {id}\n    expected {}\n    actual   {got}",
                        case["expect"]
                    ));
                }
            }
            (Ok(json), Some(err)) => failures.push(format!(
                "  {id}: expected a refusal naming {err:?}, got {json}"
            )),
            (Err(e), None) => failures.push(format!("  {id}: refused: {e}")),
            (Err(e), Some(err)) if !e.to_string().contains(err) => failures.push(format!(
                "  {id}: expected a refusal naming {err:?}, got {e}"
            )),
            (Err(_), Some(_)) => {}
        }
    }
    assert!(
        failures.is_empty(),
        "listing-inbox.json:\n{}",
        failures.join("\n")
    );
}

#[test]
fn a_reset_leaves_the_old_keys_nothing_of_the_new_inbox() {
    // A former member holds the old k and lr. After a reset (a fresh
    // k and lr) neither derives the new handle, send key or reader hash.
    let by_id = |id: &str| {
        cases()
            .into_iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("no case {id}"))["expect"]
            .clone()
    };
    let old = by_id("member/ordinary");
    let new = by_id("reset/new-k-and-lr");
    for field in [
        "listingId",
        "handle",
        "joinKeyHash",
        "approvalKey",
        "sendKey",
        "verifier",
        "readerKeyHash",
    ] {
        assert_ne!(old[field], new[field], "{field} survived the reset");
    }
    // The asker's half is the member's, minus the reader half.
    let asker = by_id("asker/ordinary");
    assert_eq!(asker["handle"], old["handle"]);
    assert!(asker.get("sendKey").is_none());
}

/// THE GOVERNED CASES (docs/sealed-messages.md §A governed inbox):
/// replayed through the fixture door (kind `"governed_inbox"`), and the
/// codec cases again through the door apps call
/// (`listing_inbox::governed_inbox_json`). The JavaScript, Swift and Kotlin
/// replays make the same calls. `GI_CAPTURE=<path>` also writes what the
/// core answered for every case, for pinning the bytes only the core makes.
#[test]
fn every_governed_case_gets_the_answer_it_expects() {
    use peachy_mls_core::fixture::evaluate_case_json;
    use peachy_mls_core::listing_inbox::governed_inbox_json;
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let cases = root["governed"].as_array().expect("`governed` is an array");
    assert!(cases.len() >= 20, "only {} governed cases", cases.len());
    let mut ids = BTreeSet::new();
    let mut ops = BTreeSet::new();
    let mut failures = Vec::new();
    let capture = std::env::var("GI_CAPTURE").ok();
    let mut captured = serde_json::Map::new();
    for case in cases {
        let id = case["id"].as_str().expect("every case has an id");
        assert!(ids.insert(id.to_string()), "two cases share the id {id:?}");
        assert_eq!(case["kind"], "governed_inbox", "{id}");
        if let Some(op) = case["request"]["op"].as_str() {
            ops.insert(op.to_string());
        }
        let actual: Value = serde_json::from_str(
            &evaluate_case_json(&case.to_string())
                .unwrap_or_else(|err| panic!("case {id}: the door refused it: {err}")),
        )
        .unwrap();
        captured.insert(id.to_string(), actual.clone());
        if actual != case["expect"] {
            failures.push(format!(
                "  {id}\n    expected {}\n    actual   {actual}",
                case["expect"]
            ));
        }
        // An admin's case is asked as that admin, through the fixture door only.
        if case.get("accountKey").is_some() || case.get("sealWith").is_some() {
            continue;
        }
        let direct = governed_inbox_json(&case["request"].to_string());
        match (&direct, case["expect"].get("response")) {
            (Ok(text), Some(want)) => {
                assert_eq!(&serde_json::from_str::<Value>(text).unwrap(), want, "{id}")
            }
            (Err(_), None) => {}
            _ => failures.push(format!("  {id}: the codec and the fixture door disagree")),
        }
    }
    if let Some(path) = capture {
        std::fs::write(path, Value::Object(captured).to_string()).unwrap();
    }
    assert!(
        failures.is_empty(),
        "{} governed cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for op in [
        "encodeLink",
        "decodeLink",
        "askKeys",
        "sealAsk",
        "askFate",
        "askKey",
        "openAsk",
    ] {
        assert!(ops.contains(op), "no `{op}` case");
    }
}

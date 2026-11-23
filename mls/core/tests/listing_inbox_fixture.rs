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

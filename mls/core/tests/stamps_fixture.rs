// SPDX-License-Identifier: MIT
//! The golden commit-stamp fixture, replayed against the real math.
//!
//! `mls/fixtures/stamps.json` pins a device's stamp key for a group, the
//! handle, the stamp set's digest, the message a stamp signs and the check
//! (`mls/core/src/stamps.rs`; docs/delivery.md §Commit stamps). This
//! is the Rust half of its replay: every case through the fixture door.
//! `mls/wasm/tests/node/stamps.test.mjs`,
//! `mls/swift/Tests/PeachyMLSTests/StampsFixtureTests.swift` and
//! the Android binding's `StampsFixtureTest` (not in this repository) make the
//! same calls.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("../../fixtures/stamps.json");

#[test]
fn every_stamp_case_gets_the_verdict_it_expects() {
    let root: Value = serde_json::from_str(FIXTURE).expect("stamps.json is valid JSON");
    assert_eq!(root["version"], 1);
    let cases = root["cases"].as_array().expect("`cases` is an array");
    let mut ids = BTreeSet::new();
    let mut calls = BTreeSet::new();
    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"]
            .as_str()
            .expect("every case has an id")
            .to_string();
        assert!(ids.insert(id.clone()), "two cases share the id {id:?}");
        assert_eq!(case["kind"], "stamp", "case {id}");
        calls.insert(case["call"].as_str().unwrap().to_string());
        let actual = evaluate_case_json(&case.to_string())
            .unwrap_or_else(|err| panic!("case {id}: the door refused it: {err}"));
        let actual: Value = serde_json::from_str(&actual).unwrap();
        if actual != case["expect"] {
            failures.push(format!(
                "  {id}\n    expected {}\n    actual   {actual}",
                case["expect"]
            ));
        }
    }
    for call in ["key", "handle", "setDigest", "stamp", "verify"] {
        assert!(calls.contains(call), "no case calls {call}");
    }
    assert!(
        failures.is_empty(),
        "{} cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A device's key differs per group and per device, and a stamp that leaves
/// the set as it is ends in 32 zero bytes, as the table says.
#[test]
fn the_table_covers_what_it_claims() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let cases = root["cases"].as_array().unwrap();
    let keys: BTreeSet<&str> = cases
        .iter()
        .filter(|c| c["call"] == "key")
        .map(|c| c["expect"]["k"].as_str().unwrap())
        .collect();
    let key_cases = cases.iter().filter(|c| c["call"] == "key").count();
    assert_eq!(keys.len(), key_cases, "two key cases share a key");
    let unchanged = cases.iter().find(|c| c["id"] == "stamp/unchanged").unwrap();
    assert!(unchanged["expect"]["messageHex"]
        .as_str()
        .unwrap()
        .ends_with(&"00".repeat(32)));
}

/// The door takes a set only as the spec writes it: strictly ascending, so
/// the caller sorts.
#[test]
fn a_set_out_of_order_is_refused() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let three = root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "set-digest/three")
        .unwrap();
    let mut keys = three["keys"].as_array().unwrap().clone();
    keys.reverse();
    let case = json!({"kind": "stamp", "call": "setDigest", "keys": keys});
    assert!(evaluate_case_json(&case.to_string()).is_err());
    let twice =
        json!({"kind": "stamp", "call": "setDigest", "keys": [three["keys"][0], three["keys"][0]]});
    assert!(evaluate_case_json(&twice.to_string()).is_err());
    let empty = json!({"kind": "stamp", "call": "setDigest", "keys": []});
    assert!(evaluate_case_json(&empty.to_string()).is_err());
}

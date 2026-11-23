// SPDX-License-Identifier: MIT
//! The golden capabilities fixture, replayed against the real core.
//!
//! `mls/fixtures/capabilities.json` is the code point table the core compiles
//! in (`mls/core/src/capabilities.rs`) and its cases: what an app may declare,
//! coverage over a group's leaves and over key packages, a floor, a leaf's
//! drift from its build and the last-resort republish. This is the Rust half
//! of its replay; `mls/wasm/tests/node/capabilities.test.mjs`,
//! `mls/swift/Tests/PeachyMLSTests/CapabilitiesFixtureTests.swift` and
//! the Android binding's `CapabilitiesFixtureTest` (not in this repository) make
//! the same calls through the same door.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/capabilities.json");

#[test]
fn every_capabilities_case_gets_the_verdict_it_expects() {
    let root: Value = serde_json::from_str(FIXTURE).expect("capabilities.json is valid JSON");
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
        assert_eq!(case["kind"], "capabilities", "case {id}");
        calls.insert(case["call"].as_str().unwrap().to_string());
        match evaluate_case_json(&case.to_string()) {
            Ok(actual) => {
                let actual: Value = serde_json::from_str(&actual).unwrap();
                if actual != case["expect"] {
                    failures.push(format!(
                        "  {id}\n    expected {}\n    actual   {actual}",
                        case["expect"]
                    ));
                }
            }
            Err(err) => failures.push(format!("  {id}\n    refused: {err}")),
        }
    }
    for call in [
        "table",
        "declare",
        "group",
        "key_packages",
        "drift",
        "judge",
        "last_resort",
    ] {
        assert!(calls.contains(call), "no case calls {call}");
    }
    assert!(
        failures.is_empty(),
        "{} cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The `table` case is the whole table: an entry added to the file without
/// a case naming it fails here, so every binding replays the table it ships.
#[test]
fn the_table_case_lists_every_entry() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let table_case = root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["call"] == "table")
        .expect("a table case");
    let listed: Vec<&str> = table_case["expect"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["code"].as_str().unwrap())
        .collect();
    let mut file: Vec<&str> = root["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["code"].as_str().unwrap())
        .collect();
    file.sort_unstable();
    assert_eq!(listed, file);
    assert_eq!(table_case["expect"]["nextFree"], root["nextFree"]);
}

// SPDX-License-Identifier: MIT
//! The golden key transparency fixture, replayed through the core's fixture
//! door (kind `"keytrans"`), as every binding replays it.
//!
//! `mls/fixtures/keytrans.json` pins `peachy-keytrans`; its own replay is
//! `mls/keytrans/tests/fixture_replay.rs`, with the crate's prover. Here the
//! same cases go through `evaluate_case_json`, the door Swift, Kotlin and
//! wasm call, each with the file's `verifier` beside it, and the door's
//! answer (`{"expect"}` or `{"expectError"}`) must be the case's own.
//! `prefix_tree` cases build a log's tree, which no client does: the door
//! skips them. The wire cases (the rpc envelope, gates, bundles and sets)
//! check the account certificate with the core's own Ed25519 check.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("../../fixtures/keytrans.json");

/// The cases a build must answer before it may hold the production set while
/// a second auditor signs (docs/transparency.md §Tree heads): a head that
/// also names an auditor this build does not carry is judged as the same head
/// without it, under the development set and under the production shape (one
/// live slot), and a new live auditor instance's key is still read and
/// checked as before. Each must be in the fixture and replayed, not only pass
/// when present.
const UNKNOWN_AUDITOR_CASES: [&str; 5] = [
    "head/unknown-auditor-skipped",
    "head/unknown-auditor-skipped-live",
    "head/unknown-auditor-skipped-live-new-instance",
    "head/unknown-auditor-skipped-live-new-instance-check",
    "head/unknown-auditor-skipped-live-new-instance-accepted",
];

#[test]
fn every_keytrans_case_replays_through_the_door() {
    let root: Value = serde_json::from_str(FIXTURE).expect("keytrans.json is JSON");
    assert_eq!(root["version"], 1);
    let verifier = &root["verifier"];
    let cases = root["cases"].as_array().expect("cases");
    let mut failures = Vec::new();
    let (mut replayed, mut skipped, mut responses, mut wire) = (0, 0, 0, 0);
    let mut doors = Vec::new();
    let mut replayed_ids = std::collections::HashSet::new();
    for case in cases {
        let id = case["id"].as_str().expect("an id");
        assert_eq!(case["kind"], "keytrans", "{id}");
        let call = case["call"].as_str().expect("a call");
        let mut asked = case.clone();
        asked["verifier"] = verifier.clone();
        let got: Value = match evaluate_case_json(&asked.to_string()) {
            Ok(text) => serde_json::from_str(&text).expect("the door answers JSON"),
            Err(err) => {
                failures.push(format!("{id} ({call}): {err}"));
                continue;
            }
        };
        if got == json!({ "skipped": true }) {
            assert_eq!(call, "prefix_tree", "{id}: only prefix_tree is skipped");
            skipped += 1;
            continue;
        }
        let want = match (case.get("expect"), case.get("expectError")) {
            (Some(expect), None) => json!({ "expect": expect }),
            (None, Some(error)) => json!({ "expectError": error }),
            _ => panic!("{id}: a case has expect or expectError"),
        };
        if got != want {
            failures.push(format!("{id} ({call}): got {got}"));
        }
        replayed_ids.insert(id);
        replayed += 1;
        if call == "door_verdict" {
            doors.push((
                case["input"]["mode"].clone(),
                want["expect"]["door"].clone(),
            ));
        }
        if call.starts_with("verify_") {
            responses += 1;
        }
        if call.starts_with("kt_") || call.starts_with("proof_") || call == "check_gate" {
            wire += 1;
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    for id in UNKNOWN_AUDITOR_CASES {
        assert!(replayed_ids.contains(id), "{id} was not replayed");
    }
    assert!(replayed > 100, "only {replayed} cases replayed");
    assert!(responses > 30, "the fixture lost its response cases");
    assert!(wire > 80, "the fixture lost its wire cases");
    assert!(skipped > 0, "no prefix_tree case was skipped");
    // The door's verdict (docs/transparency.md §Require): every row of
    // its table, and a Require door refuses only the proven mismatch.
    assert!(doors.len() >= 12, "the fixture lost its door cases");
    let refused = doors.iter().filter(|(_, door)| door == "refuse").count();
    assert!(refused >= 2 && refused < doors.len(), "{doors:?}");
    assert!(doors
        .iter()
        .filter(|(_, door)| door == "refuse")
        .all(|(mode, _)| mode == "require"));
}

#[test]
fn a_keytrans_case_without_its_verifier_is_refused() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let case = root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["call"] == "verify_distinguished")
        .unwrap();
    assert!(evaluate_case_json(&case.to_string()).is_err());
}

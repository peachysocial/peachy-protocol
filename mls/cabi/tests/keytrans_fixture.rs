// SPDX-License-Identifier: MIT
//! The golden key transparency fixture, replayed across the C door.
//!
//! `mls/fixtures/keytrans.json` pins `peachy-keytrans`, the verifier the
//! core's key transparency doors run. Each case goes through
//! `peachy_mls_fixture_evaluate_case` (kind `"keytrans"`), the function the
//! Swift and Kotlin replays call, with the file's `verifier` beside it, and
//! the answer must be the case's own `{expect}` or `{expectError}`;
//! `prefix_tree` cases build a log's tree, which no client does, and are
//! skipped by the door. The other replays are
//! `mls/core/tests/keytrans_fixture.rs`,
//! `mls/wasm/tests/node/keytrans-fixture.test.mjs`,
//! `mls/swift/Tests/PeachyMLSTests/KeyTransparencyFixtureTests.swift` and
//! the Android binding's `KeyTransparencyFixtureTest` (not in this repository).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::ffi::{CStr, CString};

use peachy_mls_cabi::*;
use serde_json::{json, Value};

const FIXTURE: &str = include_str!("../../fixtures/keytrans.json");

fn last_error() -> String {
    let ptr = peachy_mls_last_error();
    if ptr.is_null() {
        return "(no error)".to_string();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

/// The door's answer, or its error code and message.
fn evaluate(case: &Value) -> Result<Value, (i32, String)> {
    let text = CString::new(case.to_string()).expect("a case has no NUL");
    let mut out = PeachyMlsBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    };
    let code = unsafe { peachy_mls_fixture_evaluate_case(text.as_ptr(), &mut out) };
    if code != PEACHY_MLS_OK {
        assert!(
            out.data.is_null(),
            "a failure must not write the out-parameter"
        );
        return Err((code, last_error()));
    }
    let bytes = unsafe { std::slice::from_raw_parts(out.data, out.len) }.to_vec();
    unsafe { peachy_mls_buffer_free(&mut out) };
    Ok(serde_json::from_slice(&bytes).expect("the door answers JSON"))
}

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
fn every_keytrans_case_replays_through_the_c_door() {
    let root: Value = serde_json::from_str(FIXTURE).expect("keytrans.json is JSON");
    assert_eq!(root["version"], 1);
    let verifier = &root["verifier"];
    let cases = root["cases"].as_array().expect("cases");
    assert!(cases.len() >= 150, "only {} cases", cases.len());
    let mut failures = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut replayed_ids = std::collections::HashSet::new();
    let (mut replayed, mut skipped, mut responses, mut wire) = (0, 0, 0, 0);
    for case in cases {
        let id = case["id"].as_str().expect("an id");
        assert!(ids.insert(id), "two cases share the id {id}");
        assert_eq!(case["kind"], "keytrans", "{id}");
        let call = case["call"].as_str().expect("a call");
        let mut asked = case.clone();
        asked["verifier"] = verifier.clone();
        let got = match evaluate(&asked) {
            Ok(got) => got,
            Err((code, message)) => {
                failures.push(format!("{id} ({call}): refused {code}: {message}"));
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
            failures.push(format!(
                "{id} ({call}):\n  expected {want}\n  actual   {got}"
            ));
        }
        replayed_ids.insert(id);
        replayed += 1;
        if call.starts_with("verify_") {
            responses += 1;
        }
        if call.starts_with("kt_") || call.starts_with("proof_") || call == "check_gate" {
            wire += 1;
        }
    }
    assert!(
        failures.is_empty(),
        "{} cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for id in UNKNOWN_AUDITOR_CASES {
        assert!(replayed_ids.contains(id), "{id} was not replayed");
    }
    assert!(replayed > 100, "only {replayed} cases replayed");
    assert!(responses > 30, "the fixture lost its response cases");
    assert!(wire > 80, "the fixture lost its wire cases");
    assert!(skipped > 0, "no prefix_tree case was skipped");
}

#[test]
fn a_keytrans_case_without_its_verifier_is_refused_at_the_c_door() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let case = root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["call"] == "verify_distinguished")
        .unwrap();
    let (code, _) = evaluate(case).expect_err("a case without its verifier is refused");
    assert_ne!(code, PEACHY_MLS_OK);
}

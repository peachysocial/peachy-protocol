// SPDX-License-Identifier: MIT
//! The golden remote-flags fixture, replayed against the real evaluator.
//!
//! `mls/fixtures/remote-flags.json` pins the bucket hash, every rule of the
//! evaluation and the protobuf reader (`mls/core/src/remote_flags.rs`). This
//! is the Rust half of its replay: every case through the fixture door, and
//! every `evaluate` case again through the product door an app calls
//! (`evaluate_remote_flags`, with the case's `documentHex` as the served
//! bytes). `mls/wasm/tests/node/remote-flags.test.mjs`,
//! `mls/swift/Tests/PeachyMLSTests/RemoteFlagsFixtureTests.swift`,
//! the Android binding's `RemoteFlagsFixtureTest` (not in this repository) and the
//! server's TypeScript twin make the same calls.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use peachy_mls_core::evaluate_remote_flags;
use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/remote-flags.json");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn every_remote_flags_case_gets_the_verdict_it_expects() {
    let root: Value = serde_json::from_str(FIXTURE).expect("remote-flags.json is valid JSON");
    assert_eq!(root["version"], 1);
    let registry = root["registry"].clone();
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
        assert_eq!(case["kind"], "remote_flags", "case {id}");
        let call = case["call"].as_str().unwrap().to_string();
        calls.insert(call.clone());
        let mut input = case.clone();
        if call == "evaluate" {
            input["registry"] = registry.clone();
            assert!(
                case["documentHex"].is_string(),
                "case {id} has no documentHex"
            );
        }
        let actual = evaluate_case_json(&input.to_string())
            .unwrap_or_else(|err| panic!("case {id}: the door refused it: {err}"));
        let actual: Value = serde_json::from_str(&actual).unwrap();
        if actual != case["expect"] {
            failures.push(format!(
                "  {id}\n    expected {}\n    actual   {actual}",
                case["expect"]
            ));
        }
        if call == "evaluate" {
            let product = evaluate_remote_flags(
                &registry.to_string(),
                &hex(case["documentHex"].as_str().unwrap()),
                &case["context"].to_string(),
                &case["held"].to_string(),
            )
            .unwrap_or_else(|err| panic!("case {id}: the product door refused it: {err}"));
            let product: Value = serde_json::from_str(&product).unwrap();
            if product != case["expect"] {
                failures.push(format!(
                    "  {id} (product door)\n    expected {}\n    actual   {product}",
                    case["expect"]
                ));
            }
        }
    }
    for call in ["bucket", "evaluate", "decode"] {
        assert!(calls.contains(call), "no case calls {call}");
    }
    assert!(
        failures.is_empty(),
        "{} cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The door refuses a case whose two spellings of the document disagree, so
/// the server's twin (which reads `rules`) and the bindings (which read the
/// bytes) cannot be fed different documents by one fixture.
#[test]
fn rules_and_document_hex_must_agree() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let mut case = root["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "kill-flipped")
        .unwrap()
        .clone();
    case["registry"] = root["registry"].clone();
    case["documentHex"] = Value::String(String::new());
    assert!(evaluate_case_json(&case.to_string()).is_err());
}

/// A kind the wire carries that this build does not know never matches a
/// registry entry: the compiled default stands.
#[test]
fn an_unknown_kind_on_the_wire_keeps_the_compiled_default() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    // writer.new, kind 7, on, everyone.
    let document = [
        0x12, 0x14, 0x0A, 0x0A, b'w', b'r', b'i', b't', b'e', b'r', b'.', b'n', b'e', b'w', 0x10,
        0x07, 0x18, 0x01, 0x20, 0xC0, 0x84, 0x3D,
    ];
    let answer = evaluate_remote_flags(
        &root["registry"].to_string(),
        &document,
        r#"{"platform":"ios","build":"2400","channel":"app_store","serverNow":"2026-11-20T12:00:00Z"}"#,
        "[]",
    )
    .unwrap();
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer["values"]["writer.new"], false);
    assert_eq!(answer["values"]["probe.kill"], true);
}

/// The product door refuses what it cannot read rather than guess.
#[test]
fn the_product_door_refuses_a_bad_context_or_document() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let registry = root["registry"].to_string();
    let ctx = r#"{"platform":"ios","build":"1","channel":"app_store","serverNow":"2026-11-20T12:00:00Z"}"#;
    assert!(evaluate_remote_flags(&registry, &[], ctx, "[]").is_ok());
    assert!(evaluate_remote_flags(&registry, &[0x12, 0x05], ctx, "[]").is_err());
    let bad_channel =
        r#"{"platform":"ios","build":"1","channel":"beta","serverNow":"2026-11-20T12:00:00Z"}"#;
    assert!(evaluate_remote_flags(&registry, &[], bad_channel, "[]").is_err());
    let bad_time =
        r#"{"platform":"ios","build":"1","channel":"app_store","serverNow":"yesterday"}"#;
    assert!(evaluate_remote_flags(&registry, &[], bad_time, "[]").is_err());
    assert!(evaluate_remote_flags(
        "[{\"name\":\"x\",\"kind\":\"maybe\",\"platforms\":[]}]",
        &[],
        ctx,
        "[]"
    )
    .is_err());
}

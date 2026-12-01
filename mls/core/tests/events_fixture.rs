// SPDX-License-Identifier: MIT
//! `mls/fixtures/events.json`, replayed through the fixture door (kind
//! `"event"`) against the event codec apps call in production
//! (`mls/core/src/event.rs`, docs/events.md). The JavaScript, Swift
//! and Kotlin replays make the same call through the same door.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use peachy_mls_core::event::event_codec_json;
use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/events.json");

#[test]
fn every_event_case_gets_the_answer_it_expects() {
    let root: Value = serde_json::from_str(FIXTURE).expect("events.json is valid JSON");
    assert_eq!(root["version"], 1);
    let cases = root["cases"].as_array().expect("`cases` is an array");
    assert!(cases.len() >= 150, "only {} cases", cases.len());
    let mut ids = BTreeSet::new();
    let mut ops = BTreeSet::new();
    let mut failures = Vec::new();
    // `EE_CAPTURE=<path>`: also write what the core answered for every
    // case, for the fixture's generator to pin the bytes only the core can
    // produce. The comparison still runs.
    let capture = std::env::var("EE_CAPTURE").ok();
    let mut captured = capture.as_ref().map(|_| serde_json::Map::new());
    for case in cases {
        let id = case["id"].as_str().expect("every case has an id");
        assert!(ids.insert(id.to_string()), "two cases share the id {id:?}");
        assert_eq!(case["kind"], "event", "{id}");
        if let Some(op) = case["request"]["op"].as_str() {
            ops.insert(op.to_string());
        }
        let actual = evaluate_case_json(&case.to_string())
            .unwrap_or_else(|err| panic!("case {id}: the door refused it: {err}"));
        let actual: Value = serde_json::from_str(&actual).unwrap();
        if let Some(captured) = captured.as_mut() {
            captured.insert(id.to_string(), actual.clone());
        }
        if actual != case["expect"] {
            failures.push(format!(
                "  {id}\n    expected {}\n    actual   {actual}",
                case["expect"]
            ));
        }
        // The door apps call answers what the fixture door reports.
        let direct = event_codec_json(&case["request"].to_string());
        match (&direct, case["expect"].get("response")) {
            (Ok(text), Some(want)) => {
                assert_eq!(&serde_json::from_str::<Value>(text).unwrap(), want, "{id}")
            }
            (Err(_), None) => {}
            _ => failures.push(format!("  {id}: the codec and the fixture door disagree")),
        }
    }
    if let (Some(path), Some(captured)) = (capture, captured) {
        std::fs::write(path, Value::Object(captured).to_string()).expect("the capture is written");
    }
    assert!(
        failures.is_empty(),
        "{} cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for op in [
        "readState",
        "checkFoundingState",
        "readAnswer",
        "writeAnswer",
        "readPreview",
        "writePreview",
    ] {
        assert!(ops.contains(op), "no `{op}` case");
    }
}

#[test]
fn a_written_preview_reads_back_and_a_written_answer_too() {
    let call = |request: Value| -> Value {
        serde_json::from_str(&event_codec_json(&request.to_string()).unwrap()).unwrap()
    };
    let written = call(serde_json::json!({
        "op": "writePreview", "n": "Rooftop", "ap": true,
        "ei": {"s": 5, "e": 6, "z": "UTC", "h": "Nadia", "d": "Bring a jacket."}
    }));
    let text = written["text"].as_str().unwrap();
    assert_eq!(text.len(), peachy_mls_core::event::PREVIEW_INNER_BYTES);
    let read = call(serde_json::json!({"op": "readPreview", "text": text}));
    assert_eq!(read["preview"]["ei"]["h"], "Nadia");
    assert_eq!(read["preview"]["n"], "Rooftop");

    let answer = call(serde_json::json!({
        "op": "writeAnswer", "ak": "AAECAwQFBgcICQoLDA0ODw==", "s": "going", "g": 2, "n": 9
    }));
    let read = call(serde_json::json!({"op": "readAnswer", "text": answer["text"]}));
    assert_eq!(
        read["rs"],
        serde_json::json!({"s": "going", "g": 2, "q": "", "n": 9})
    );
}

/// Whatever an invitation says, its sealed preview is the server's cap: a
/// real seal of a written preview, under a listing's id.
#[test]
fn a_sealed_invitation_is_exactly_the_cap() {
    for (name, excerpt) in [("R", ""), ("Rooftop, after hours", "Bring a jacket.")] {
        let request = serde_json::json!({
            "op": "writePreview", "n": name, "ap": true, "ei": {"h": "Nadia", "d": excerpt}
        });
        let response: Value =
            serde_json::from_str(&event_codec_json(&request.to_string()).unwrap()).unwrap();
        let inner = response["text"].as_str().unwrap().as_bytes();
        let sealed = peachy_mls_core::envelope::seal_envelope(
            b"0e0e0e0e-0000-4000-8000-000000000001",
            peachy_mls_core::envelope::ENVELOPE_KIND_LINK_PREVIEW,
            inner,
        )
        .expect("a preview seals");
        assert_eq!(
            sealed.len(),
            peachy_mls_core::event::MAX_SEALED_PREVIEW_BYTES
        );
    }
}

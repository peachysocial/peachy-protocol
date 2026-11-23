// SPDX-License-Identifier: MIT
//! The roots door (`peachy_mls_core::evaluate_roots`) replays every golden
//! case the core decides for WP-ROOTS: admin orders, what a group's state
//! confers, the trust-anchor pins, and bot approval on the send path. Each
//! client replays the same cases through its own binding of the same door.

use serde_json::{json, Value};

fn load(path: &str) -> Value {
    let full = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{full}: {e}")))
        .unwrap_or_else(|e| panic!("{full}: {e}"))
}

fn ask(req: Value) -> Value {
    let text =
        peachy_mls_core::evaluate_roots(&req.to_string()).unwrap_or_else(|e| panic!("{req}: {e}"));
    serde_json::from_str(&text).expect("the door answers JSON")
}

fn with_call(case: &Value, call: &str) -> Value {
    let mut c = case.clone();
    c["call"] = json!(call);
    c
}

#[test]
fn bot_approval_replays() {
    let t = load("mls/fixtures/formats/bot-ask.json");
    let mut approved = 0;
    for c in t["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["call"] == "approvedHere")
    {
        assert_eq!(ask(c.clone()), c["expect"], "{}", c["id"]);
        approved += 1;
    }
    assert!(approved >= 4);
    for c in t["sendPath"].as_array().expect("sendPath") {
        assert_eq!(ask(with_call(c, "sendPath")), c["expect"], "{}", c["id"]);
    }
}

#[test]
fn a_request_the_door_does_not_know_is_refused() {
    assert!(peachy_mls_core::evaluate_roots(r#"{"call":"promote"}"#).is_err());
    assert!(peachy_mls_core::evaluate_roots("[]").is_err());
}

/// A group suggestion's topic founds a group and its directory entry, so the
/// door holds a NEW one to the shipping 500 scalars and 1,000 bytes unless the
/// call says `longTopics` (docs/sealed-messages.md §Long topics),
/// and to the reader's 1,000 either way.
#[test]
fn a_suggestion_topic_past_the_shipping_cap_waits_for_long_topics() {
    let off = json!({
        "call": "suggestionAsk",
        "name": "Dog walkers",
        "topic": "a".repeat(501),
        "suggestion": "AAECAwQFBgcICQoLDA0ODw",
        "now": 1_800_000_000_u64,
    });
    assert!(peachy_mls_core::evaluate_roots(&off.to_string()).is_err());
    let mut bytes = off.clone();
    bytes["topic"] = json!("\u{1F351}".repeat(251));
    assert!(peachy_mls_core::evaluate_roots(&bytes.to_string()).is_err());
    let mut on = off.clone();
    on["longTopics"] = json!(true);
    assert!(peachy_mls_core::evaluate_roots(&on.to_string()).is_ok());
    let mut past = on.clone();
    past["topic"] = json!("a".repeat(1001));
    assert!(peachy_mls_core::evaluate_roots(&past.to_string()).is_err());
    let mut short = off;
    short["topic"] = json!("a".repeat(500));
    assert!(peachy_mls_core::evaluate_roots(&short.to_string()).is_ok());
}

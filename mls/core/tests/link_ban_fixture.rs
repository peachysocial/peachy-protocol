// SPDX-License-Identifier: MIT
//! The golden refusal-list fixture, replayed against the real math.
//!
//! `mls/fixtures/link-ban.json` pins the link's refusal list
//! (`mls/core/src/link_ban.rs`; docs/sealed-messages.md §The refusal list): the
//! beacon, the entry and its check, which entries are live, the block, the
//! preview with its block and pad, the banned person's own test, and the
//! write after a ban. This is the Rust half of its replay: every case through
//! the fixture door. `mls/wasm/tests/node/link-ban.test.mjs`,
//! `mls/swift/Tests/PeachyMLSTests/LinkBanFixtureTests.swift` and
//! the Android binding's `LinkBanFixtureTest` (not in this repository) make the
//! same calls.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/link-ban.json");

/// Every call the table must reach.
const CALLS: [&str; 8] = [
    "public",
    "beacon",
    "entry",
    "live",
    "block",
    "previewWithBlock",
    "test",
    "afterBan",
];

#[test]
fn every_link_ban_case_gets_the_verdict_it_expects() {
    let root: Value = serde_json::from_str(FIXTURE).expect("link-ban.json is valid JSON");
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
        assert_eq!(case["kind"], "link_ban", "case {id}");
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
    for call in CALLS {
        assert!(calls.contains(call), "no case calls {call}");
    }
    assert!(
        failures.is_empty(),
        "{} cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The table says what it must: the banned are refused, the lifted and
/// strangers are not, and a preview with its block is padded to 1,792.
#[test]
fn the_table_refuses_exactly_the_banned() {
    let root: Value = serde_json::from_str(FIXTURE).unwrap();
    let by_id = |id: &str| -> Value {
        root["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("no case {id}"))
            .clone()
    };
    for id in [
        "test/banned-one-key-form",
        "test/banned-two-key-form",
        "test/still-banned-beside-a-lift",
    ] {
        assert_eq!(by_id(id)["expect"]["banned"], true, "{id}");
    }
    for id in [
        "test/a-stranger",
        "test/another-group",
        "test/lifted",
        "test/no-block",
        "test/all-zero-point",
        "test/malformed-block",
    ] {
        assert_eq!(by_id(id)["expect"]["banned"], false, "{id}");
    }
    let padded = by_id("preview/with-list")["expect"]["inner"]
        .as_str()
        .unwrap()
        .len();
    assert_eq!(padded, peachy_mls_core::link_ban::LINK_PREVIEW_BLOCK_PAD);
    assert_eq!(
        by_id("preview/no-list")["expect"]["inner"],
        by_id("preview/no-list")["inner"]
    );
    assert_eq!(by_id("after-ban/no-beacon")["expect"]["lb"], Value::Null);
    assert_eq!(
        by_id("beacon/identity-point")["expect"]["beaconHex"],
        Value::Null
    );
}

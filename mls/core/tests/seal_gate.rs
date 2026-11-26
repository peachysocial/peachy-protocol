// SPDX-License-Identifier: MIT
//! THE SEAL GATE (`peachy_mls_core::seal_gate`, docs/mls-core.md
//! §The seal gate): what a device answers before a person's send is sealed.
//!
//! Two halves, as `redelivery.rs` has them. The decision is replayed from the
//! golden table (`mls/fixtures/formats/seal-gate.json`) through the fixture
//! door, the same door Swift, Kotlin and wasm replay it through. Then the
//! gate on real copies: the reading the recovery driver keeps, the drain it
//! hears of, a copy that moves, a copy that is forgotten, and a second
//! client on the same store.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use peachy_mls_core::seal_gate::{HeadSaid, GATE_FRESH_MS, GATE_REWRITE_MS};
use peachy_mls_core::{
    Client, HeadReadKind, HeadReading, MemoryKv, PeachyStorage, RecoveryStep, SealGate,
};
use serde_json::Value;
use support::{client, client_on, head_of, issuer};

const G: &[u8] = b"c41d6a0e-93b2-4d57-8f0a-6b7c8d9e0f12";
/// A delivery-service time, in milliseconds.
const T: i64 = 1_800_000_000_000;

fn fixture() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/formats/seal-gate.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_decision_replays_the_golden_table() {
    let f = fixture();
    assert_eq!(f["gateFreshMs"].as_i64(), Some(GATE_FRESH_MS));
    let cases = f["cases"].as_array().unwrap();
    // Every row of the table has a case.
    for needed in [
        "go/in-step-just-under-two-minutes",
        "read-wanted/in-step-at-two-minutes",
        "read-wanted/no-reading",
        "read-wanted/in-step-at-an-older-epoch",
        "read-wanted/in-step-under-another-verifier",
        "hold/behind-after-a-drain",
        "go-unverified/behind-before-any-drain",
        "read-wanted/behind-then-a-drain",
        "hold/behind-and-a-quiet-mailbox",
        "go/unmoved-carries-an-in-step-reading-forward",
    ] {
        assert!(
            cases.iter().any(|c| c["id"].as_str() == Some(needed)),
            "no case {needed}"
        );
    }
    let names: std::collections::BTreeSet<&str> = cases
        .iter()
        .map(|c| c["expect"]["gate"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        SealGate::ALL.iter().map(|gate| gate.name()).collect(),
        "every answer is expected somewhere"
    );
    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap();
        assert_eq!(case["kind"].as_str(), Some("seal_gate"), "{id}");
        match peachy_mls_core::fixture::evaluate_case_json(&case.to_string()) {
            Ok(raw) => {
                let verdict: Value = serde_json::from_str(&raw).unwrap();
                if verdict != case["expect"] {
                    failures.push(format!(
                        "  {id}\n    expected {}\n    actual   {raw}",
                        case["expect"]
                    ));
                }
            }
            Err(err) => failures.push(format!("  {id}\n    refused: {err}")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} seal gate cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn the_door_refuses_a_case_it_cannot_read() {
    for case in [
        r#"{"kind":"seal_gate","copy":{"epoch":1,"verifier":"11"},"reading":null,"nowMs":1,"mailboxQuiet":false}"#,
        r#"{"kind":"seal_gate","copy":{"epoch":1},"reading":null,"nowMs":1,"mailboxQuiet":false}"#,
        r#"{"kind":"seal_gate","reading":null,"nowMs":1,"mailboxQuiet":false}"#,
    ] {
        assert!(peachy_mls_core::fixture::evaluate_case_json(case).is_err());
    }
}

/// Ada founds G and seats Bo at the head, Bo over `storage`.
fn pair_on(storage: PeachyStorage) -> (Client, Client) {
    let server = issuer();
    let mut ada = client(&server, 1, "actor-ada", "device-ada");
    let mut bo = client_on(&server, 2, "actor-bo", "device-bo", storage);
    ada.create_group(G).unwrap();
    let add = ada
        .add_member(G, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G).unwrap();
    let head = head_of(&ada, G);
    bo.join_from_welcome_at_head(&add.welcome.unwrap(), head.0, &head.1)
        .unwrap();
    (ada, bo)
}

fn pair() -> (Client, Client) {
    pair_on(PeachyStorage::in_memory())
}

fn head(who: &Client) -> HeadReading {
    let (epoch, verifier) = head_of(who, G);
    HeadReading {
        epoch,
        verifier: verifier.to_vec(),
    }
}

/// Ada commits; answers the commit.
fn moves_on(ada: &mut Client) -> Vec<u8> {
    let bundle = ada.self_update(G).unwrap();
    ada.merge_pending_commit(G).unwrap();
    bundle.commit
}

/// One head read: begin, the read's time when it carried one, judge.
fn read(
    who: &mut Client,
    kind: HeadReadKind,
    head: Option<&HeadReading>,
    as_of: Option<i64>,
    now: i64,
) -> RecoveryStep {
    assert_eq!(who.recovery_begin(G).unwrap(), RecoveryStep::ReadHead);
    if let Some(as_of) = as_of {
        who.recovery_note_as_of(G, as_of).unwrap();
    }
    who.recovery_judge(G, kind, head, true, now).unwrap()
}

#[test]
fn an_in_step_reading_lets_sends_go_for_two_minutes() {
    let (_ada, mut bo) = pair();
    assert_eq!(bo.seal_gate(G, T, false).unwrap(), SealGate::ReadWanted);
    assert!(bo.recovery_note_as_of(G, T).is_err(), "no begin came first");

    let level = head(&bo);
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, Some(&level), Some(T), 1_000),
        RecoveryStep::InStep
    );
    let kept = bo.seal_gate_reading(G).unwrap().unwrap();
    assert_eq!(kept.said, HeadSaid::InStep);
    assert_eq!(kept.epoch, level.epoch);
    assert_eq!(kept.verifier.as_slice(), level.verifier.as_slice());
    assert_eq!(kept.as_of_ms, Some(T));
    assert_eq!(kept.drain_seen_ms, None);
    assert_eq!(bo.seal_gate(G, T + 1, false).unwrap(), SealGate::Go);
    assert_eq!(
        bo.seal_gate(G, T + GATE_FRESH_MS - 1, true).unwrap(),
        SealGate::Go
    );
    assert_eq!(
        bo.seal_gate(G, T + GATE_FRESH_MS, false).unwrap(),
        SealGate::ReadWanted
    );

    // A later read that listed no move of this head carries it forward.
    assert!(bo.seal_gate_note_unmoved(G, T + 200_000).unwrap());
    assert_eq!(bo.seal_gate(G, T + 250_000, false).unwrap(), SealGate::Go);
    assert_eq!(
        bo.seal_gate_reading(G).unwrap().unwrap().as_of_ms,
        Some(T + 200_000)
    );

    // A second reading within the rewrite slack is not written again; one
    // past it is.
    read(
        &mut bo,
        HeadReadKind::Check,
        Some(&level),
        Some(T + 200_000 + GATE_REWRITE_MS - 1),
        2_000,
    );
    assert_eq!(
        bo.seal_gate_reading(G).unwrap().unwrap().as_of_ms,
        Some(T + 200_000)
    );
    read(
        &mut bo,
        HeadReadKind::Check,
        Some(&level),
        Some(T + 200_000 + GATE_REWRITE_MS),
        3_000,
    );
    assert_eq!(
        bo.seal_gate_reading(G).unwrap().unwrap().as_of_ms,
        Some(T + 200_000 + GATE_REWRITE_MS)
    );
}

#[test]
fn a_reading_with_no_time_and_a_head_that_proves_nothing_let_nothing_go() {
    let (_ada, mut bo) = pair();
    let level = head(&bo);
    // No head at all, and a head with no verifier: IN_STEP, and no reading.
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, None, Some(T), 1_000),
        RecoveryStep::InStep
    );
    let blank = HeadReading {
        epoch: level.epoch,
        verifier: vec![],
    };
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, Some(&blank), Some(T), 2_000),
        RecoveryStep::InStep
    );
    assert_eq!(bo.seal_gate_reading(G).unwrap(), None);
    assert_eq!(bo.seal_gate(G, T + 1, false).unwrap(), SealGate::ReadWanted);
    assert!(!bo.seal_gate_note_unmoved(G, T + 5).unwrap());

    // A real match from a read that carried no time (a read by handle).
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, Some(&level), None, 3_000),
        RecoveryStep::InStep
    );
    let kept = bo.seal_gate_reading(G).unwrap().unwrap();
    assert_eq!((kept.said, kept.as_of_ms), (HeadSaid::InStep, None));
    assert_eq!(bo.seal_gate(G, T + 1, false).unwrap(), SealGate::ReadWanted);
    assert!(
        !bo.seal_gate_note_unmoved(G, T + 5).unwrap(),
        "a reading with no time is not carried"
    );
}

#[test]
fn the_judge_with_a_time_cleans_records_as_the_in_step_note_does() {
    use peachy_mls_core::hint::CONTENT_HINT_RESENDABLE;
    use peachy_mls_core::sent::{SentState, IN_STEP_MARGIN_MS};
    let (_ada, mut bo) = pair();
    let level = head(&bo);
    let id = "aaaaaaaa-0000-4000-8000-000000000001";
    let mut frame = vec![0xFF, 5];
    frame.extend_from_slice(
        serde_json::json!({ "i": id, "t": "hi" })
            .to_string()
            .as_bytes(),
    );
    bo.encrypt_with_hint(G, &frame, CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, id, T, 0).unwrap();
    // Inside the commit-transaction margin: confirmed, and not clean.
    read(
        &mut bo,
        HeadReadKind::Check,
        Some(&level),
        Some(T + IN_STEP_MARGIN_MS - 1),
        1_000,
    );
    assert_eq!(
        bo.sent_record(G, id).unwrap().unwrap().state,
        SentState::Unverified
    );
    read(
        &mut bo,
        HeadReadKind::Check,
        Some(&level),
        Some(T + IN_STEP_MARGIN_MS),
        2_000,
    );
    assert_eq!(
        bo.sent_record(G, id).unwrap().unwrap().state,
        SentState::Clean
    );
}

#[test]
fn behind_holds_only_after_a_drain_and_a_later_drain_asks_for_a_read() {
    let (mut ada, mut bo) = pair();
    let missed = moves_on(&mut ada);
    let ahead = head(&ada);

    // Behind, and no drain has ever run to the end here.
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, Some(&ahead), Some(T), 1_000),
        RecoveryStep::Behind
    );
    let kept = bo.seal_gate_reading(G).unwrap().unwrap();
    assert_eq!(kept.said, HeadSaid::Behind);
    assert_eq!(kept.epoch, bo.epoch(G).unwrap());
    assert_eq!(kept.drain_seen_ms, None);
    assert_eq!(
        bo.seal_gate(G, T + 1, false).unwrap(),
        SealGate::GoUnverified
    );
    assert_eq!(bo.seal_gate(G, T + 1, true).unwrap(), SealGate::Hold);
    assert!(!bo.seal_gate_note_unmoved(G, T + 5).unwrap());

    // A drain that is no evidence is not kept.
    bo.recovery_drain_complete(900, false, 950);
    assert_eq!(
        bo.seal_gate(G, T + 1, false).unwrap(),
        SealGate::GoUnverified
    );
    // A complete drain since: the driver owes a reading.
    bo.recovery_drain_complete(500, true, 1_100);
    assert_eq!(bo.seal_gate(G, T + 1, false).unwrap(), SealGate::ReadWanted);

    // That reading knew of the drain: behind for real.
    assert_eq!(
        read(
            &mut bo,
            HeadReadKind::Check,
            Some(&ahead),
            Some(T + 2_000),
            1_200
        ),
        RecoveryStep::Behind
    );
    assert_eq!(
        bo.seal_gate_reading(G).unwrap().unwrap().drain_seen_ms,
        Some(500)
    );
    assert_eq!(bo.seal_gate(G, T + 3_000, false).unwrap(), SealGate::Hold);
    assert_eq!(
        bo.seal_gate(G, T + 30 * 24 * 3_600_000, false).unwrap(),
        SealGate::Hold,
        "behind does not age"
    );
    // An older drain reported late moves nothing.
    bo.recovery_drain_complete(400, true, 1_300);
    assert_eq!(bo.seal_gate(G, T + 3_000, false).unwrap(), SealGate::Hold);

    // The copy catches up: the reading was for the epoch it left.
    bo.process_commit(G, &missed).unwrap();
    assert_eq!(
        bo.seal_gate(G, T + 4_000, true).unwrap(),
        SealGate::ReadWanted
    );
    let level = head(&bo);
    assert_eq!(
        read(
            &mut bo,
            HeadReadKind::Check,
            Some(&level),
            Some(T + 5_000),
            1_400
        ),
        RecoveryStep::InStep
    );
    assert_eq!(bo.seal_gate(G, T + 6_000, false).unwrap(), SealGate::Go);
}

#[test]
fn a_head_that_no_longer_says_behind_drops_the_behind_reading() {
    let (mut ada, mut bo) = pair();
    moves_on(&mut ada);
    let ahead = head(&ada);
    bo.recovery_drain_complete(500, true, 600);
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, Some(&ahead), Some(T), 1_000),
        RecoveryStep::Behind
    );
    assert_eq!(bo.seal_gate(G, T + 1, false).unwrap(), SealGate::Hold);
    // The server holds no head now: IN_STEP, proving nothing, and the copy
    // is no longer known to be behind.
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, None, Some(T + 10), 2_000),
        RecoveryStep::InStep
    );
    assert_eq!(bo.seal_gate_reading(G).unwrap(), None);
    assert_eq!(
        bo.seal_gate(G, T + 20, false).unwrap(),
        SealGate::ReadWanted
    );
}

#[test]
fn a_stranded_copy_keeps_no_reading_and_a_forgotten_group_has_no_gate() {
    let (mut ada, mut bo) = pair();
    moves_on(&mut ada);
    let ahead = head(&ada);
    bo.recovery_drain_complete(500, true, 600);
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, Some(&ahead), Some(T), 1_000),
        RecoveryStep::Behind
    );
    assert_eq!(
        bo.recovery_drain_complete(1_500, true, 1_600),
        vec![G.to_vec()]
    );
    assert_eq!(bo.seal_gate(G, T + 1, false).unwrap(), SealGate::ReadWanted);
    assert_eq!(
        read(
            &mut bo,
            HeadReadKind::Check,
            Some(&ahead),
            Some(T + 2_000),
            1_700
        ),
        RecoveryStep::RejoinStuck
    );
    // The reading before the rejoin stands until the copy is forgotten...
    assert!(bo.seal_gate_reading(G).unwrap().is_some());
    bo.forget_group(G).unwrap();
    // ...and goes with it. No copy: nothing to judge, and the seal itself
    // says what it always said.
    assert_eq!(bo.seal_gate_reading(G).unwrap(), None);
    assert_eq!(
        bo.seal_gate(G, T + 3_000, false).unwrap(),
        SealGate::GoUnverified
    );
    assert!(!bo.seal_gate_note_unmoved(G, T + 3_000).unwrap());
    assert_eq!(
        bo.seal_gate(b"no such group", T, false).unwrap(),
        SealGate::GoUnverified
    );
}

/// A SECOND CLIENT ON THE SAME STORE (a browser tab that follows another, a
/// relaunch): it never drained and never read a head, and answers from what
/// the first one kept.
#[test]
fn a_client_that_never_drained_reads_both_facts_from_the_store() {
    let kv = MemoryKv::new();
    let (mut ada, mut bo) = pair_on(PeachyStorage::open(Box::new(kv.clone())).unwrap());
    let level = head(&bo);
    bo.recovery_drain_complete(500, true, 600);
    assert_eq!(
        read(&mut bo, HeadReadKind::Check, Some(&level), Some(T), 1_000),
        RecoveryStep::InStep
    );
    drop(bo);

    let server = issuer();
    let reopen = |kv: &MemoryKv| {
        client_on(
            &server,
            2,
            "actor-bo",
            "device-bo",
            PeachyStorage::open(Box::new(kv.clone())).unwrap(),
        )
    };
    let mut follower = reopen(&kv);
    assert_eq!(
        follower.seal_gate(G, T + 1_000, false).unwrap(),
        SealGate::Go
    );

    // It may run the head read itself; the drain it reads behind knew of is
    // the first client's.
    moves_on(&mut ada);
    let ahead = head(&ada);
    assert_eq!(
        read(
            &mut follower,
            HeadReadKind::Check,
            Some(&ahead),
            Some(T + 2_000),
            2_000
        ),
        RecoveryStep::Behind
    );
    assert_eq!(
        follower
            .seal_gate_reading(G)
            .unwrap()
            .unwrap()
            .drain_seen_ms,
        Some(500)
    );
    assert_eq!(
        follower.seal_gate(G, T + 3_000, false).unwrap(),
        SealGate::Hold
    );
    drop(follower);
    let third = reopen(&kv);
    assert_eq!(
        third.seal_gate(G, T + 3_000, false).unwrap(),
        SealGate::Hold
    );
}

// SPDX-License-Identifier: MIT
//! THE SENT RECORD (`peachy_mls_core::sent`, docs/mls-core.md §The
//! sent record): what a device keeps about its own transcript messages so it
//! can tell, later, which were sealed behind the group's head.
//!
//! Two halves, as `recovery.rs` has them. The rules are replayed from the
//! golden table (`mls/fixtures/formats/redelivery.json`) through the fixture
//! door, the same door Swift, Kotlin and wasm replay it through. Then the
//! record on real copies: written by the seal, kept across a retry and a
//! forget, marked by the recovery driver's rejoin steps without changing a
//! step, dropped when the person leaves, and never read at open.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use peachy_mls_core::hint::{
    CONTENT_HINT_DEFAULT, CONTENT_HINT_IMPLICIT, CONTENT_HINT_RESENDABLE,
    CONTENT_HINT_RESENDABLE_LANE,
};
use peachy_mls_core::sent::{
    SentState, COMMIT_TIMES_KEPT, IN_STEP_MARGIN_MS, SENT_DUE_MAX, SENT_KEPT, SENT_LIFETIME_MS,
    SENT_RESENDS_MAX,
};
use peachy_mls_core::storage::namespace_prefix;
use peachy_mls_core::{
    Client, HeadReadKind, HeadReading, KvEntry, KvError, KvStore, MemoryKv, PeachyStorage,
    RecoveryStep,
};
use serde_json::Value;
use support::{client, client_on, head_of, issuer, NOW};

const G: &[u8] = b"5d2b8f10-7c4e-4a9d-b3f6-1e2d3c4b5a69";
const A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const B: &str = "aaaaaaaa-0000-4000-8000-000000000002";

fn fixture() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/formats/redelivery.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_rules_replay_the_golden_table() {
    let f = fixture();
    assert_eq!(f["sentKept"].as_u64(), Some(SENT_KEPT as u64));
    assert_eq!(f["sentLifetimeMs"].as_i64(), Some(SENT_LIFETIME_MS));
    assert_eq!(
        f["commitTimesKept"].as_u64(),
        Some(COMMIT_TIMES_KEPT as u64)
    );
    assert_eq!(f["sentDueMax"].as_u64(), Some(SENT_DUE_MAX as u64));
    assert_eq!(
        f["sentResendsMax"].as_u64(),
        Some(u64::from(SENT_RESENDS_MAX))
    );
    assert_eq!(f["inStepMarginMs"].as_i64(), Some(IN_STEP_MARGIN_MS));

    let cases = f["cases"].as_array().unwrap();
    // Every rule the table is there to pin has a case.
    for needed in [
        "clean/commit-after",
        "suspect/tie",
        "suspect/commit-time-never-noted",
        "suspect/commit-time-rolled-out",
        "suspect/no-server-time",
        "clean/in-step-at-its-epoch",
        "suspect/in-step-at-a-newer-epoch",
        "rejoin/behind",
        "rejoin/forked-above-the-confirmed-epoch",
        "rejoin/forked-with-no-confirmed-epoch",
        "retry/first-epoch-kept",
        "until/expired-at-a-judging",
        "bound/2000-records",
        "due/100-a-group",
        "resent/done-at-three",
        "unverified/in-step-inside-the-margin",
        "clean/in-step-at-the-margin",
        "rejoin/forked-lowers-the-confirmed-epoch",
        "rejoin/forked-at-the-confirmed-epoch",
        "rejoin/forked-ahead-of-a-head-that-is-the-copys",
        "commit/not-kept-with-no-record-below-it",
    ] {
        assert!(
            cases.iter().any(|c| c["id"].as_str() == Some(needed)),
            "no case {needed}"
        );
    }
    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap();
        assert_eq!(case["kind"].as_str(), Some("redelivery"), "{id}");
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
        "{} redelivery cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn the_door_refuses_a_step_it_does_not_know() {
    let case = r#"{"kind":"redelivery","steps":[{"resend":{"group":"g"}}],"read":{}}"#;
    assert!(peachy_mls_core::fixture::evaluate_case_json(case).is_err());
}

/// A transcript frame as the apps write one: `0xFF`, a version, a JSON
/// object whose `i` is the frame's id.
fn frame(id: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 5];
    out.extend_from_slice(
        serde_json::json!({ "i": id, "t": "see you at eight" })
            .to_string()
            .as_bytes(),
    );
    out
}

/// Ada founds G and seats Bo at the head, Ada over `storage`.
fn pair_on(storage: PeachyStorage) -> (Client, Client) {
    let server = issuer();
    let mut ada = client_on(&server, 1, "actor-ada", "device-ada", storage);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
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

fn moves_on(who: &mut Client) {
    who.self_update(G).unwrap();
    who.merge_pending_commit(G).unwrap();
}

fn judge(
    who: &mut Client,
    kind: HeadReadKind,
    head: Option<&HeadReading>,
    now: i64,
) -> RecoveryStep {
    assert_eq!(who.recovery_begin(G).unwrap(), RecoveryStep::ReadHead);
    who.recovery_judge(G, kind, head, true, now).unwrap()
}

fn state(who: &Client, frame_id: &str) -> Option<SentState> {
    who.sent_record(G, frame_id).unwrap().map(|r| r.state)
}

#[test]
fn sealing_a_transcript_message_writes_its_record() {
    let (mut ada, _bo) = pair();
    let epoch = ada.epoch(G).unwrap();
    ada.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    let record = ada.sent_record(G, A).unwrap().expect("a record");
    assert_eq!(record.epoch, epoch);
    assert_eq!(record.sealed_at_ms, NOW * 1000);
    assert_eq!(record.server_at_ms, None);
    assert_eq!(record.until_ms, NOW * 1000 + SENT_LIFETIME_MS);
    assert_eq!(record.state, SentState::Unverified);
    // The id is read in either case, as the frame's own rule has it.
    assert!(ada.sent_record(G, &A.to_uppercase()).unwrap().is_some());

    // Nothing else is recorded: another hint, a lane frame, a message with
    // no frame id, a plain `encrypt`.
    ada.encrypt_with_hint(G, &frame(B), CONTENT_HINT_DEFAULT)
        .unwrap();
    ada.encrypt_with_hint(G, &frame(B), CONTENT_HINT_IMPLICIT)
        .unwrap();
    ada.encrypt_with_hint(
        G,
        br#"{"peachy":"reaction","z":"oKGio6SlpqeoqaqrrK2urw=="}"#,
        CONTENT_HINT_RESENDABLE_LANE,
    )
    .unwrap();
    ada.encrypt_with_hint(G, b"no frame here", CONTENT_HINT_RESENDABLE)
        .unwrap();
    ada.encrypt(G, &frame(B)).unwrap();
    assert!(ada.sent_record(G, B).unwrap().is_none());
    assert!(ada.sent_due(G, NOW * 1000).unwrap().is_empty());
}

#[test]
fn a_retry_keeps_the_first_attempts_epoch() {
    let (mut ada, _bo) = pair();
    let first = ada.epoch(G).unwrap();
    ada.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    ada.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    moves_on(&mut ada);
    assert_eq!(ada.epoch(G).unwrap(), first + 1);
    ada.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    let record = ada.sent_record(G, A).unwrap().expect("a record");
    assert_eq!(record.epoch, first, "the first attempt's epoch stands");
    assert_eq!(record.server_at_ms, Some(5_000_000));
    // A second answer is the first attempt's envelope again.
    ada.sent_note_answer(G, A, 9_000_000, 0).unwrap();
    assert_eq!(
        ada.sent_record(G, A).unwrap().unwrap().server_at_ms,
        Some(5_000_000)
    );
}

#[test]
fn a_noted_commit_time_judges_the_record() {
    let (mut ada, _bo) = pair();
    let epoch = ada.epoch(G).unwrap();
    ada.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    ada.encrypt_with_hint(G, &frame(B), CONTENT_HINT_RESENDABLE)
        .unwrap();
    ada.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    ada.sent_note_answer(G, B, 7_000_000, 0).unwrap();
    ada.sent_judge(G, 7_500_000).unwrap();
    assert_eq!(state(&ada, A), Some(SentState::Unverified));
    moves_on(&mut ada);
    // The commit out of their epoch reached the server between the two.
    ada.commit_time_note(G, epoch + 1, 6_000_000).unwrap();
    ada.sent_judge(G, 8_000_000).unwrap();
    assert_eq!(state(&ada, A), Some(SentState::Clean));
    assert_eq!(state(&ada, B), Some(SentState::Suspect));
    assert_eq!(ada.sent_due(G, 8_000_000).unwrap(), vec![B.to_owned()]);
    ada.sent_note_resent(G, B).unwrap();
    assert_eq!(state(&ada, B), Some(SentState::Resent(1)));
    ada.sent_forget(G, B).unwrap();
    assert_eq!(state(&ada, B), None);
}

#[test]
fn a_real_match_is_the_confirmed_epoch_and_a_reading_that_proves_nothing_is_not() {
    let (_ada, mut bo) = pair();
    let level = head(&bo);
    assert_eq!(bo.sent_confirmed_epoch(G).unwrap(), None);
    // No head, and a head with no verifier, are IN_STEP and prove nothing.
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, None, 1_000),
        RecoveryStep::InStep
    );
    let blank = HeadReading {
        epoch: level.epoch,
        verifier: vec![],
    };
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&blank), 2_000),
        RecoveryStep::InStep
    );
    assert_eq!(bo.sent_confirmed_epoch(G).unwrap(), None);

    bo.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    // A reading nothing confirmed is not kept, whatever the caller says.
    bo.sent_note_in_step(G, level.epoch, 6_000_000).unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Unverified));

    // The head names this copy's own verifier at its epoch: a real match,
    // on the lost-mailbox read as on the fork check.
    assert_eq!(
        judge(&mut bo, HeadReadKind::Lost, Some(&level), 3_000),
        RecoveryStep::InStep
    );
    assert_eq!(bo.sent_confirmed_epoch(G).unwrap(), Some(level.epoch));
    bo.sent_note_in_step(G, level.epoch, 6_000_000).unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Clean));
}

#[test]
fn a_rejoin_behind_marks_the_abandoned_epoch_and_the_records_outlive_the_forget() {
    let (mut ada, mut bo) = pair();
    bo.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    moves_on(&mut ada);
    // The step is the driver's own, as `recovery.rs` holds it.
    assert_eq!(
        judge(&mut bo, HeadReadKind::Lost, Some(&head(&ada)), 6_000_000),
        RecoveryStep::RejoinLost
    );
    assert_eq!(state(&bo, A), Some(SentState::Suspect));

    bo.commit_time_note(G, 9, 4_000_000).unwrap();
    bo.forget_group(G).unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Suspect));
    assert_eq!(bo.sent_due(G, 6_000_000).unwrap(), vec![A.to_owned()]);
    // Judged with no copy held: nothing moves, nothing is lost.
    bo.sent_judge(G, 6_500_000).unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Suspect));

    // Leaving for good drops what was sent there.
    bo.forget_remembered_roster(G).unwrap();
    assert_eq!(state(&bo, A), None);
    assert!(bo.sent_due(G, 6_000_000).unwrap().is_empty());
}

#[test]
fn a_stuck_copy_marks_its_records_too() {
    let (mut ada, mut bo) = pair();
    bo.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    moves_on(&mut ada);
    let ahead = head(&ada);
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&ahead), 1_000),
        RecoveryStep::Behind
    );
    assert_eq!(
        state(&bo, A),
        Some(SentState::Unverified),
        "behind marks nothing"
    );
    assert_eq!(
        judge(&mut bo, HeadReadKind::SealedAhead, Some(&ahead), 2_000),
        RecoveryStep::RejoinStuck
    );
    assert_eq!(state(&bo, A), Some(SentState::Suspect));
}

/// Bo forks: a commit of his own the server never took. `confirm` reads the
/// head level first, so the group has a confirmed epoch.
fn forked(confirm: bool) -> (Client, u64) {
    let (mut ada, mut bo) = pair();
    let first = bo.epoch(G).unwrap();
    if confirm {
        let level = head(&bo);
        assert_eq!(
            judge(&mut bo, HeadReadKind::Check, Some(&level), 1_000),
            RecoveryStep::InStep
        );
    }
    bo.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    bo.self_update(G).unwrap();
    bo.merge_pending_commit(G).unwrap();
    // His own commit has a receive time of its own, after the message.
    bo.commit_time_note(G, first + 1, 6_000_000).unwrap();
    bo.encrypt_with_hint(G, &frame(B), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, B, 7_000_000, 0).unwrap();
    bo.sent_judge(G, 7_500_000).unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Clean));
    assert_eq!(state(&bo, B), Some(SentState::Unverified));

    moves_on(&mut ada);
    let theirs = head(&ada);
    assert_eq!(theirs.epoch, bo.epoch(G).unwrap(), "same epoch");
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&theirs), 8_000_000),
        RecoveryStep::RejoinForked
    );
    (bo, first)
}

#[test]
fn a_fork_with_no_confirmed_epoch_makes_every_record_suspect() {
    let (bo, _) = forked(false);
    assert_eq!(bo.sent_confirmed_epoch(G).unwrap(), None);
    assert_eq!(state(&bo, A), Some(SentState::Suspect), "clean no longer");
    assert_eq!(state(&bo, B), Some(SentState::Suspect));
    assert_eq!(
        bo.sent_due(G, 8_000_000).unwrap(),
        vec![A.to_owned(), B.to_owned()]
    );
}

#[test]
fn a_fork_spares_the_records_at_or_below_the_confirmed_epoch() {
    let (bo, first) = forked(true);
    assert_eq!(bo.sent_confirmed_epoch(G).unwrap(), Some(first));
    assert_eq!(state(&bo, A), Some(SentState::Clean));
    assert_eq!(state(&bo, B), Some(SentState::Suspect));
}

/// A reading sooner than the commit-transaction margin after the
/// message was received cleans nothing; one at the margin does.
#[test]
fn an_in_step_reading_inside_the_commit_margin_cleans_nothing() {
    let (_ada, mut bo) = pair();
    let level = head(&bo);
    bo.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&level), 3_000),
        RecoveryStep::InStep
    );
    bo.sent_note_in_step(G, level.epoch, 5_000_000 + IN_STEP_MARGIN_MS - 1)
        .unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Unverified));
    bo.sent_note_in_step(G, level.epoch, 5_000_000 + IN_STEP_MARGIN_MS)
        .unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Clean));
}

/// Bo was confirmed two epochs up his own branch, and the head turns
/// out to stand below that on another one. The confirmed epoch drops to the
/// last epoch the two branches can share, and what he sealed past it, clean
/// by his own commits' times, is suspect.
#[test]
fn a_fork_below_the_confirmed_epoch_lowers_it() {
    let (mut ada, mut bo) = pair();
    let first = bo.epoch(G).unwrap();
    bo.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    bo.self_update(G).unwrap();
    bo.merge_pending_commit(G).unwrap();
    bo.commit_time_note(G, first + 1, 6_000_000).unwrap();
    bo.encrypt_with_hint(G, &frame(B), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, B, 7_000_000, 0).unwrap();
    bo.self_update(G).unwrap();
    bo.merge_pending_commit(G).unwrap();
    bo.commit_time_note(G, first + 2, 8_000_000).unwrap();
    // A head that names his copy at its epoch: confirmed, two epochs up.
    let own = head(&bo);
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&own), 1_000),
        RecoveryStep::InStep
    );
    assert_eq!(bo.sent_confirmed_epoch(G).unwrap(), Some(first + 2));
    bo.sent_judge(G, 8_500_000).unwrap();
    assert_eq!(state(&bo, A), Some(SentState::Clean));
    assert_eq!(state(&bo, B), Some(SentState::Clean));

    // The head is Ada's commit, one epoch up from where they parted.
    moves_on(&mut ada);
    let theirs = head(&ada);
    assert_eq!(theirs.epoch, first + 1);
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&theirs), 9_000_000),
        RecoveryStep::RejoinForked
    );
    assert_eq!(
        bo.sent_confirmed_epoch(G).unwrap(),
        Some(first),
        "the head at first + 1 is not his: only the epoch below it is shared"
    );
    assert_eq!(state(&bo, A), Some(SentState::Clean));
    assert_eq!(state(&bo, B), Some(SentState::Suspect));
}

/// And a copy that only ran AHEAD of a head it came through keeps the epoch
/// it shares with it: Bo merged a commit the group's head never took.
#[test]
fn a_fork_ahead_of_the_copys_own_head_keeps_the_confirmed_epoch() {
    let (mut ada, mut bo) = pair();
    let first = bo.epoch(G).unwrap();
    let level = head(&bo);
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&level), 1_000),
        RecoveryStep::InStep
    );
    bo.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    let placed = ada.self_update(G).unwrap();
    ada.merge_pending_commit(G).unwrap();
    bo.process_commit(G, &placed.commit).unwrap();
    bo.commit_time_note(G, first + 1, 6_000_000).unwrap();
    bo.encrypt_with_hint(G, &frame(B), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.sent_note_answer(G, B, 7_000_000, 0).unwrap();
    // The head is still where Bo was seated, under the verifier he had there.
    assert_eq!(
        judge(&mut bo, HeadReadKind::Check, Some(&level), 8_000_000),
        RecoveryStep::RejoinForked
    );
    assert_eq!(bo.sent_confirmed_epoch(G).unwrap(), Some(first));
    assert_eq!(state(&bo, A), Some(SentState::Clean));
    assert_eq!(state(&bo, B), Some(SentState::Suspect));
}

/// A commit's time is kept only when a record of the group sits below it.
#[test]
fn a_commit_time_is_not_kept_for_a_group_this_device_never_sent_in() {
    let kv = MemoryKv::new();
    let (mut ada, _bo) = pair_on(PeachyStorage::open(Box::new(kv.clone())).unwrap());
    let sent = namespace_prefix(b"sent");
    let rows = |kv: &MemoryKv| kv.scan(&sent).unwrap().len();
    let epoch = ada.epoch(G).unwrap();
    ada.commit_time_note(G, epoch, 4_000_000).unwrap();
    ada.commit_time_note(G, epoch + 1, 4_500_000).unwrap();
    assert_eq!(rows(&kv), 0, "no record, no row");
    ada.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    let after_seal = rows(&kv);
    ada.commit_time_note(G, epoch, 4_000_000).unwrap();
    assert_eq!(
        rows(&kv),
        after_seal,
        "the commit INTO its epoch judges nothing"
    );
    ada.sent_note_answer(G, A, 5_000_000, 0).unwrap();
    moves_on(&mut ada);
    ada.commit_time_note(G, epoch + 1, 6_000_000).unwrap();
    assert_eq!(rows(&kv), after_seal + 1, "the commit out of it is kept");
    ada.sent_judge(G, 7_000_000).unwrap();
    assert_eq!(state(&ada, A), Some(SentState::Clean));
}

/// A store whose writes under the sent record's namespace can be refused.
#[derive(Debug)]
struct SentRefused {
    inner: MemoryKv,
    refuse: Arc<std::sync::atomic::AtomicBool>,
}

impl KvStore for SentRefused {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        self.inner.get(key)
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        if self.refuse.load(Ordering::SeqCst) && key.starts_with(&namespace_prefix(b"sent")) {
            return Err(KvError::new("injected: the sent record is refused"));
        }
        self.inner.put(key, value)
    }
    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.inner.delete(key)
    }
    fn scan(&self, prefix: &[u8]) -> Result<Vec<KvEntry>, KvError> {
        self.inner.scan(prefix)
    }
    fn flush(&self) -> Result<(), KvError> {
        self.inner.flush()
    }
    fn rollback(&self) -> Result<(), KvError> {
        self.inner.rollback()
    }
}

/// BOOKKEEPING NEVER FAILS A SEAL OR A FORGET. Rows of the sent record that
/// do not read (another build's, a damaged one) are not errors: the seal
/// seals, the forget forgets, the judging judges what it can read.
#[test]
fn sent_rows_that_do_not_read_fail_neither_a_seal_nor_a_forget() {
    let kv = MemoryKv::new();
    let (mut ada, mut bo) = pair_on(PeachyStorage::open(Box::new(kv.clone())).unwrap());
    let sent = namespace_prefix(b"sent");
    let row = |key: &[u8]| [sent.as_slice(), key].concat();
    // The count, this group's facts, its head reading, the drain row and a
    // record under the frame id about to be sealed: all unreadable.
    let mut record_key = vec![b'r'];
    record_key.extend_from_slice(&(G.len() as u32).to_be_bytes());
    record_key.extend_from_slice(G);
    record_key.extend_from_slice(B.as_bytes());
    for key in [
        b"n".to_vec(),
        [b"g".as_slice(), G].concat(),
        [b"v".as_slice(), G].concat(),
        b"d".to_vec(),
        record_key,
    ] {
        kv.put(&row(&key), &[9, 9, 9]).unwrap();
    }
    kv.flush().unwrap();

    let first = ada
        .encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    let second = ada
        .encrypt_with_hint(G, &frame(B), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.process_message(G, &first).unwrap();
    bo.process_message(G, &second).unwrap();
    assert!(ada.sent_record(G, A).unwrap().is_some());
    assert!(
        ada.sent_record(G, B).unwrap().is_none(),
        "a row that does not read is left as it is"
    );
    // The gate and the driver read around them too.
    assert_eq!(
        ada.seal_gate(G, 1_800_000_000_000, false).unwrap(),
        peachy_mls_core::SealGate::ReadWanted
    );
    ada.recovery_drain_complete(1_000, true, 2_000);
    let level = head(&ada);
    assert_eq!(
        judge(&mut ada, HeadReadKind::Check, Some(&level), 3_000),
        RecoveryStep::InStep
    );
    ada.commit_time_note(G, level.epoch + 1, 4_000_000).unwrap();
    ada.sent_judge(G, 5_000_000).unwrap();
    ada.forget_group(G).unwrap();
    assert_eq!(ada.group_ids(), Vec::<Vec<u8>>::new());
    assert!(ada.sent_record(G, A).unwrap().is_some(), "and outlives it");
}

/// What bookkeeping cannot decide: the record shares the seal's
/// transaction, so a step the STORE refuses there loses the transaction, as
/// a refused write of the ratchet would. The seal fails WHOLE (nothing of it
/// is kept, the ratchet is where it was) and the retry seals the same key.
#[test]
fn a_store_that_refuses_the_record_fails_the_seal_whole_and_the_retry_is_clean() {
    let kv = MemoryKv::new();
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let store = SentRefused {
        inner: kv,
        refuse: refuse.clone(),
    };
    let (mut ada, mut bo) = pair_on(PeachyStorage::open(Box::new(store)).unwrap());
    refuse.store(true, Ordering::SeqCst);
    assert!(
        ada.encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
            .is_err(),
        "a transaction that lost a step is never committed"
    );
    assert!(ada.sent_record(G, A).unwrap().is_none());
    // A frame that keeps no record is not touched by it.
    let plain = ada
        .encrypt_with_hint(G, b"typing", CONTENT_HINT_IMPLICIT)
        .unwrap();
    bo.process_message(G, &plain).unwrap();
    refuse.store(false, Ordering::SeqCst);
    let sealed = ada
        .encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    bo.process_message(G, &sealed).unwrap();
    assert!(ada.sent_record(G, A).unwrap().is_some());
}

/// A store that counts every read that could return a sent-record row: a
/// `get` under the namespace, or a `scan` whose prefix covers any of it.
#[derive(Debug)]
struct SentReads {
    inner: MemoryKv,
    reads: Arc<AtomicUsize>,
}

impl SentReads {
    fn touches(prefix_or_key: &[u8], scan: bool) -> bool {
        let sent = namespace_prefix(b"sent");
        prefix_or_key.starts_with(&sent) || (scan && sent.starts_with(prefix_or_key))
    }
}

impl KvStore for SentReads {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        if Self::touches(key, false) {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(key)
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        self.inner.put(key, value)
    }
    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.inner.delete(key)
    }
    fn scan(&self, prefix: &[u8]) -> Result<Vec<KvEntry>, KvError> {
        if Self::touches(prefix, true) {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.scan(prefix)
    }
    fn flush(&self) -> Result<(), KvError> {
        self.inner.flush()
    }
    fn rollback(&self) -> Result<(), KvError> {
        self.inner.rollback()
    }
}

/// THE NOTIFICATION EXTENSION'S BUDGET. It opens this same store and opens
/// messages from it; neither may read a sent-record row, so however many
/// records the app wrote, the extension holds none of them.
#[test]
fn opening_a_client_and_a_message_reads_no_sent_record() {
    let kv = MemoryKv::new();
    let (mut ada, mut bo) = pair_on(PeachyStorage::open(Box::new(kv.clone())).unwrap());
    for i in 0..50u32 {
        let id = format!("bbbbbbbb-0000-4000-8000-{i:012x}");
        ada.encrypt_with_hint(G, &frame(&id), CONTENT_HINT_RESENDABLE)
            .unwrap();
    }
    let epoch = ada.epoch(G).unwrap();
    ada.commit_time_note(G, epoch, 4_000_000).unwrap();
    let incoming = bo
        .encrypt_with_hint(G, &frame(A), CONTENT_HINT_RESENDABLE)
        .unwrap();
    drop(ada);

    let reads = Arc::new(AtomicUsize::new(0));
    let counted = SentReads {
        inner: kv,
        reads: reads.clone(),
    };
    let server = issuer();
    let mut ada = client_on(
        &server,
        1,
        "actor-ada",
        "device-ada",
        PeachyStorage::open(Box::new(counted)).unwrap(),
    );
    assert_eq!(ada.group_ids(), vec![G.to_vec()]);
    assert_eq!(ada.epoch(G).unwrap(), epoch);
    ada.process_message(G, &incoming).unwrap();
    assert_eq!(
        reads.load(Ordering::SeqCst),
        0,
        "an open and an opened message read no sent record"
    );
    // The doors that are about them do.
    assert_eq!(ada.sent_due(G, NOW * 1000).unwrap(), Vec::<String>::new());
    assert!(reads.load(Ordering::SeqCst) > 0);
}

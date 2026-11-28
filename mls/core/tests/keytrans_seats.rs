// SPDX-License-Identifier: MIT
//! A SEAT THAT STAYS UNVERIFIED, AND WHAT THE DOORS DID
//! (docs/transparency.md §Require, "A seat that stays unverified" and
//! "What is measured").
//!
//! Under `Require` a leaf of another person judged `unverified` keeps a row
//! on this device, and after 7 days of talking without a proof it draws the
//! `unverified_stale` notice from `kt_pending_checks`, from a healthy view
//! with the in-band floor held. Every door counts what it judged, and
//! `kt_counts_take` hands the counts over, naming nobody, and zeroes them.
//! A bot's leaf is judged exactly as a person's.

#![cfg(all(
    feature = "development-keys",
    feature = "test-issuer",
    feature = "test-forgery"
))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use std::collections::BTreeMap;

use kt_support::{account_key, device_key, entry, head, hex, json, set, KtLog};
use peachy_keytrans::profile::rpc::KtResponse;
use peachy_mls_core::capabilities::PEACHY_KT_PROOFS;
use peachy_mls_core::hint::{CONTENT_HINT_RESENDABLE, CONTENT_HINT_RESENDABLE_LANE};
use peachy_mls_core::keytrans::{KtMode, KT_DEVELOPMENT, KT_STALE_UNVERIFIED_MS};
use peachy_mls_core::{Client, CredentialRejection, Error};
use support::{client, issuer};

const G: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-00000000c2c2";
const ALICE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const ALICE_PHONE: &str = "aaaaaaaa-1111-4111-8111-0000000000a1";
const BOB: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
const BOB_PHONE: &str = "bbbbbbbb-1111-4111-8111-0000000000b2";
const CAROL: &str = "cccccccc-0000-4000-8000-0000000000c3";
const CAROL_PHONE: &str = "cccccccc-1111-4111-8111-0000000000c3";
const BOT: &str = "actor-bot";
const BOT_DEVICE: &str = "device-bot";

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// A log holding Alice's, Bob's and Carol's accounts, each with its one
/// device (tags 1, 2, 3).
fn world() -> KtLog {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_account(BOB, account_key(BOB), set(vec![entry(BOB, 2, BOB_PHONE)]));
    log.put_account(
        CAROL,
        account_key(CAROL),
        set(vec![entry(CAROL, 3, CAROL_PHONE)]),
    );
    log.settle(HOUR);
    log
}

fn on(c: &mut Client, mode: KtMode) {
    c.set_kt_mode(mode, KT_DEVELOPMENT).unwrap();
}

/// This device holds the floor `kt.proofs_in_band.floor`.
fn floor(c: &mut Client) {
    c.adopt_remote_flags(BTreeMap::from([(
        "kt.proofs_in_band.floor".to_owned(),
        true,
    )]))
    .unwrap();
}

/// The clients' clock, in milliseconds.
fn now_ms() -> u64 {
    use peachy_mls_core::Clock;
    u64::try_from(support::TestClock.now_unix_ms()).unwrap()
}

/// `ms` pass on every client this test built, and the log keeps appending
/// heartbeats up to an hour short of the new now, as a live log does.
fn later(log: &mut KtLog, ms: u64) {
    support::advance_ms(ms);
    let target = now_ms() - HOUR;
    while log.now + 6 * HOUR < target {
        log.append(&[]);
    }
    if log.now < target {
        log.append_at(target - log.now, &[]);
    }
}

/// A transcript frame: `0xFF`, a version byte, then the frame.
fn transcript() -> Vec<u8> {
    let mut frame = vec![0xFF, 0x05];
    frame.extend_from_slice(br#"{"i":"6f1c2b9e-1d2a-4c3b-9a8f-0123456789ab","t":"hi"}"#);
    frame
}

/// `from` sends a transcript frame into `G`, and `to` opens it.
fn talk(from: &mut Client, to: &mut Client) {
    let sealed = from
        .encrypt_with_hint(G, &transcript(), CONTENT_HINT_RESENDABLE)
        .unwrap();
    to.process_message(G, &sealed).unwrap();
}

/// Alice, in `mode` with a verified head, seats Bob in `G` (Bob's key
/// package made after `prepare`), and Bob joins.
fn alice_seats_bob(
    log: &KtLog,
    mode: KtMode,
    prepare: impl FnOnce(&mut Client),
) -> (Client, Client) {
    let s = issuer();
    let mut alice = client(&s, 1, ALICE, ALICE_PHONE);
    let mut bob = client(&s, 2, BOB, BOB_PHONE);
    prepare(&mut bob);
    on(&mut alice, mode);
    assert_eq!(head(&mut alice, log)["outcome"], "ok");
    alice.create_group(G).unwrap();
    let bundle = alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    (alice, bob)
}

/// The `unverified_stale` notices of one pending pass.
fn stale(c: &mut Client) -> Vec<serde_json::Value> {
    json(&c.kt_pending_checks().unwrap())["notices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["kind"] == "unverified_stale")
        .cloned()
        .collect()
}

/// The tallies taken, as `(name, props, n)`.
fn take(c: &mut Client) -> Vec<(String, serde_json::Value, u64)> {
    json(&c.kt_counts_take().unwrap())["counts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_owned(),
                t["props"].clone(),
                t["n"].as_u64().unwrap(),
            )
        })
        .collect()
}

/// How many times the tally `name` with exactly `props` was counted.
fn count(taken: &[(String, serde_json::Value, u64)], name: &str, props: serde_json::Value) -> u64 {
    taken
        .iter()
        .filter(|(n, p, _)| n == name && *p == props)
        .map(|(_, _, n)| *n)
        .sum()
}

fn named(taken: &[(String, serde_json::Value, u64)], name: &str) -> u64 {
    taken
        .iter()
        .filter(|(n, _, _)| n == name)
        .map(|(_, _, n)| *n)
        .sum()
}

/// The notice: 6 days unverified is not enough; at 7, with a transcript
/// frame heard from the leaf since, from a healthy view with the floor
/// held, it is said, once per group, and nothing is refused or searched
/// for because of it.
#[test]
fn the_notice_comes_at_seven_days_after_a_frame_was_heard() {
    assert_eq!(KT_STALE_UNVERIFIED_MS, 7 * DAY);
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    floor(&mut alice);
    talk(&mut bob, &mut alice);

    later(&mut log, 6 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert!(stale(&mut alice).is_empty(), "6 days is not enough");

    later(&mut log, DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let pending = json(&alice.kt_pending_checks().unwrap());
    let notices = stale(&mut alice);
    assert_eq!(
        notices,
        vec![serde_json::json!({
            "kind": "unverified_stale",
            "groupId": std::str::from_utf8(G).unwrap(),
            "actorId": BOB,
            "accountKey": kt_support::b64(&account_key(BOB)),
        })]
    );
    // Read from state on every call: the client shows it once.
    assert_eq!(stale(&mut alice).len(), 1);
    // It asks for nothing a pass without it would not ask for, and refuses
    // nothing: Carol is still seated.
    assert_eq!(pending["fetch"], serde_json::json!([BOB]));
    let carol = client(&issuer(), 3, CAROL, CAROL_PHONE);
    alice
        .add_member(G, &carol.generate_key_package().unwrap())
        .unwrap();
}

/// No notice without a transcript frame heard from the leaf: a lane frame
/// is not one.
#[test]
fn no_notice_without_a_transcript_frame() {
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    floor(&mut alice);
    let lane = bob
        .encrypt_with_hint(G, br#"{"r":"a reaction"}"#, CONTENT_HINT_RESENDABLE_LANE)
        .unwrap();
    alice.process_message(G, &lane).unwrap();
    later(&mut log, 8 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert!(stale(&mut alice).is_empty());
    talk(&mut bob, &mut alice);
    assert_eq!(stale(&mut alice).len(), 1, "a transcript frame is");
}

/// No notice for a leaf whose build lists no `peachy_kt_proofs`: it writes
/// no proof to verify.
#[test]
fn no_notice_for_a_leaf_without_the_capability() {
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Require, |bob| {
        bob.act_as_build_without(PEACHY_KT_PROOFS);
    });
    floor(&mut alice);
    talk(&mut bob, &mut alice);
    later(&mut log, 8 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert!(stale(&mut alice).is_empty());
    // Its cause at the door was the missing capability.
    let taken = take(&mut alice);
    assert_eq!(
        count(
            &taken,
            "kt_door_seat",
            serde_json::json!({"door": "add", "verdict": "unverified", "cause": "old_build", "mode": "require"})
        ),
        1,
        "{taken:?}"
    );
}

/// No notice before the floor is held: a peer's silence may only be a gate.
#[test]
fn no_notice_before_the_floor() {
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    talk(&mut bob, &mut alice);
    later(&mut log, 8 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let before = json(&alice.kt_pending_checks().unwrap());
    assert_eq!(before["notices"], serde_json::json!([]));
    floor(&mut alice);
    let after = json(&alice.kt_pending_checks().unwrap());
    assert_eq!(after["notices"].as_array().unwrap().len(), 1);
    // The floor changes what is said, never what is fetched.
    assert_eq!(before["fetch"], after["fetch"]);
    assert_eq!(after["fetch"], serde_json::json!([BOB]));
}

/// No notice from a view that is not healthy: a head older than 2 days, or
/// a fault.
#[test]
fn no_notice_from_an_unhealthy_view() {
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    floor(&mut alice);
    talk(&mut bob, &mut alice);
    later(&mut log, 8 * DAY);
    assert!(stale(&mut alice).is_empty(), "the head is 8 days old");
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(stale(&mut alice).len(), 1, "a fresh head");
    // A head that says no_log after a verified one is a fault.
    let request = alice.kt_head_request().unwrap();
    let answer = KtResponse::no_log().to_bytes().unwrap();
    assert_eq!(
        json(&alice.kt_apply_head(&request, &answer).unwrap())["outcome"],
        "log_fault"
    );
    assert!(stale(&mut alice).is_empty(), "a fault");
}

/// No notice on a device that is not ready: it has no view to judge by.
#[test]
fn no_notice_while_not_ready() {
    let mut log = world();
    let s = issuer();
    let mut alice = client(&s, 1, ALICE, ALICE_PHONE);
    let mut bob = client(&s, 2, BOB, BOB_PHONE);
    on(&mut alice, KtMode::Require);
    floor(&mut alice);
    alice.create_group(G).unwrap();
    let bundle = alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    talk(&mut bob, &mut alice);
    later(&mut log, 8 * DAY);
    assert!(stale(&mut alice).is_empty());
    let taken = take(&mut alice);
    assert_eq!(
        count(
            &taken,
            "kt_door_seat",
            serde_json::json!({"door": "add", "verdict": "unverified", "cause": "not_ready", "mode": "require"})
        ),
        1,
        "{taken:?}"
    );
}

/// A seat that verifies ends its row: the notice is gone, and the seat is
/// counted as converged, with its door, its cause and how long it took.
#[test]
fn a_seat_that_verifies_ends_its_row() {
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    floor(&mut alice);
    talk(&mut bob, &mut alice);
    later(&mut log, 7 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(stale(&mut alice).len(), 1);
    let shown = json(
        &alice
            .kt_receive_proof(&log.bundle(BOB, device_key(2)))
            .unwrap(),
    );
    assert_eq!(shown["outcome"], "verified", "{shown}");
    assert!(stale(&mut alice).is_empty());
    let taken = take(&mut alice);
    assert_eq!(
        count(
            &taken,
            "kt_seat_converged",
            serde_json::json!({"door": "add", "cause": "no_proof", "age": "d30"})
        ),
        1,
        "{taken:?}"
    );
    assert_eq!(
        count(
            &taken,
            "kt_seat_stale",
            serde_json::json!({"door": "add", "cause": "no_proof", "mark": "d7"})
        ),
        1,
        "{taken:?}"
    );
}

/// A client of `actor` whose account identity key is derived from
/// `account` (a started-over account), on the test clock, its credential
/// issued a minute ago.
fn started_over_now(tag: u8, actor: &str, device: &str, account: &[u8; 32]) -> Client {
    use peachy_mls_core::issuer::device_key_pair;
    use peachy_mls_core::{account_identity_public_key, ClientConfig, Clock, PeachyStorage};
    let server = issuer();
    let seed = support::device_seed(tag);
    let (_, public) = device_key_pair(&seed);
    let issued = support::TestClock.now_unix() - 60;
    let token = server
        .issue_for_account(
            actor,
            device,
            &public,
            Some(account),
            issued,
            issued + 30 * support::DAY,
        )
        .unwrap();
    let held = account_identity_public_key(account).unwrap();
    let mut config = ClientConfig::new(token, seed, server.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held));
    config.clock = Some(Box::new(support::TestClock));
    Client::new(config).unwrap()
}

/// A new account key on the same device starts the 7 days again.
#[test]
fn a_new_account_key_starts_the_count_again() {
    let mut log = world();
    let (mut alice, _bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    later(&mut log, 3 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let leaf = alice.leaf_of_device(G, BOB_PHONE).unwrap();
    let key = support::leaf_key_at(&alice, G, leaf);
    alice.remove_member(G, leaf, &key).unwrap();
    alice.merge_pending_commit(G).unwrap();
    let bob_new = started_over_now(2, BOB, BOB_PHONE, &[0x5b; 32]);
    alice
        .add_member(G, &bob_new.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();

    later(&mut log, 4 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(named(&take(&mut alice), "kt_seat_stale"), 0, "4 days");
    later(&mut log, 3 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let taken = take(&mut alice);
    assert_eq!(
        count(
            &taken,
            "kt_seat_stale",
            serde_json::json!({"door": "add", "cause": "no_proof", "mark": "d7"})
        ),
        1,
        "{taken:?}"
    );
}

/// `Compare` keeps no row and says nothing; its doors are counted.
#[test]
fn compare_keeps_no_row_and_no_notice() {
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Compare, |_| {});
    floor(&mut alice);
    talk(&mut bob, &mut alice);
    later(&mut log, 8 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert!(stale(&mut alice).is_empty());
    let taken = take(&mut alice);
    assert_eq!(
        count(
            &taken,
            "kt_door_seat",
            serde_json::json!({"door": "add", "verdict": "unverified", "cause": "no_proof", "mode": "compare"})
        ),
        1,
        "{taken:?}"
    );
    assert_eq!(named(&taken, "kt_seat_stale"), 0);
    assert_eq!(named(&taken, "kt_seat_converged"), 0);
}

/// A bot's leaf is judged exactly as a person's: the notice fires for it.
#[test]
fn a_bots_leaf_draws_the_notice_like_a_persons() {
    use peachy_mls_core::{ClientConfig, PeachyStorage};
    use support::{device_seed, held_identity, TestClock, DAY as DAY_S, HOUR as HOUR_S, NOW};
    let mut log = world();
    let s = issuer();
    let mut alice = client(&s, 1, ALICE, ALICE_PHONE);
    on(&mut alice, KtMode::Require);
    floor(&mut alice);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let mut bot = {
        let seed = device_seed(40);
        let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
        let token = s
            .issue_bot(BOT, BOT_DEVICE, &public, NOW - HOUR_S, NOW + 30 * DAY_S)
            .unwrap();
        let mut config = ClientConfig::new(token, seed, s.trusted_keys().unwrap())
            .with_storage(PeachyStorage::in_memory())
            .with_own_account_identity(Some(held_identity(BOT)));
        config.clock = Some(Box::new(TestClock));
        Client::new(config).unwrap()
    };
    let meta = |extra: &str| {
        format!(
            "{{\"v\":1,\"n\":\"Walk\",\"adm\":[\"{ALICE}\"],\"pol\":{{\"bot\":\"adm\"}}{extra}}}"
        )
        .into_bytes()
    };
    alice.create_group(G).unwrap();
    alice.set_group_meta(G, &meta("")).unwrap();
    alice.merge_pending_commit(G).unwrap();
    let seated = meta(&format!(
        ",\"bot\":\"member\",\"bots\":[{{\"a\":\"{BOT}\",\"by\":\"{ALICE}\",\"at\":{NOW},\"o\":\"{ALICE}\",\"gr\":[]}}],\"bat\":{NOW}"
    ));
    let bundle = alice
        .add_bot_with_meta(G, &bot.generate_key_package().unwrap(), &seated)
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    talk(&mut bot, &mut alice);
    later(&mut log, 7 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let notices = stale(&mut alice);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0]["actorId"], BOT);
}

/// Every door counts what it judged, once: the adder (several packages, one
/// refused, counted once each), the founder, the joiner, and the founder's
/// dry run, which counts only what it refuses.
#[test]
fn every_door_counts_what_it_judged() {
    let mut log = world();
    let s = issuer();
    let mut alice = client(&s, 1, ALICE, ALICE_PHONE);
    let mut bob = client(&s, 2, BOB, BOB_PHONE);
    let carol = client(&s, 3, CAROL, CAROL_PHONE);
    on(&mut alice, KtMode::Require);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    // Carol closes her account, and Alice's search learns it.
    log.close_account(CAROL);
    log.settle(0);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let ask = serde_json::json!({"kind": "account", "actorId": CAROL, "accountKey": hex(&account_key(CAROL))});
    let request = alice.kt_search_request(&ask.to_string()).unwrap();
    alice
        .kt_apply_search(&request, &log.answer(&request))
        .unwrap();
    take(&mut alice);

    let unverified = |door: &str| serde_json::json!({"door": door, "verdict": "unverified", "cause": "no_proof", "mode": "require"});
    let closed = |door: &str| serde_json::json!({"door": door, "verdict": "mismatch", "cause": "closed", "mode": "require"});

    // The adder: Carol's package is refused and counted; Bob's is counted
    // once, when the add without Carol passes.
    alice.create_group(G).unwrap();
    let bob_kp = bob.generate_key_package().unwrap();
    let err = alice
        .add_members(G, &[bob_kp.clone(), carol.generate_key_package().unwrap()])
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::CredentialRejected(CredentialRejection::NotInLog)
        ),
        "{err:?}"
    );
    let bundle = alice.add_members(G, &[bob_kp]).unwrap();
    alice.merge_pending_commit(G).unwrap();
    let taken = take(&mut alice);
    assert_eq!(count(&taken, "kt_door_seat", closed("add")), 1, "{taken:?}");
    assert_eq!(
        count(&taken, "kt_door_seat", unverified("add")),
        1,
        "{taken:?}"
    );
    assert_eq!(named(&taken, "kt_door_seat"), 2, "{taken:?}");

    // The founder: the dry run counts the refusal only; the founding counts
    // the seat.
    let dave = client(
        &s,
        4,
        "dddddddd-0000-4000-8000-0000000000d4",
        "dddddddd-1111-4111-8111-0000000000d4",
    );
    let founded: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-00000000f0f0";
    alice.create_group(founded).unwrap();
    let packages = vec![
        dave.generate_key_package().unwrap(),
        carol.generate_key_package().unwrap(),
    ];
    assert_eq!(
        alice.founding_refusals(founded, &packages).unwrap(),
        vec![1]
    );
    let taken = take(&mut alice);
    assert_eq!(
        count(&taken, "kt_door_seat", closed("found")),
        1,
        "{taken:?}"
    );
    assert_eq!(named(&taken, "kt_door_seat"), 1, "{taken:?}");
    let own = alice.generate_key_package().unwrap();
    alice.seat_founding(founded, &packages[..1], &own).unwrap();
    let taken = take(&mut alice);
    assert_eq!(
        count(&taken, "kt_door_seat", unverified("found")),
        1,
        "{taken:?}"
    );
    assert_eq!(named(&taken, "kt_door_seat"), 1, "{taken:?}");

    // The joiner, in Require with a head: the committer's leaf, once.
    on(&mut bob, KtMode::Require);
    assert_eq!(head(&mut bob, &log)["outcome"], "ok");
    take(&mut bob);
    bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    let taken = take(&mut bob);
    assert_eq!(
        count(&taken, "kt_door_seat", unverified("join")),
        1,
        "{taken:?}"
    );
    assert_eq!(named(&taken, "kt_door_seat"), 1, "{taken:?}");
}

/// The head asks are counted by result, and each finding by its kind: a
/// verified head, a fetch that failed (an empty answer, refused as before),
/// and a device not ready for 7 days, whose finding is counted once.
#[test]
fn head_asks_and_findings_are_counted() {
    use peachy_keytrans::profile::params::MAX_AUDITOR_LAG_MS;
    let log = world();
    let s = issuer();
    let mut alice = client(&s, 1, ALICE, ALICE_PHONE);
    on(&mut alice, KtMode::Require);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let request = alice.kt_head_request().unwrap();
    assert!(alice.kt_apply_head(&request, &[]).is_err());
    let taken = take(&mut alice);
    let asked = |result: &str| serde_json::json!({"result": result, "for": "daily"});
    assert_eq!(count(&taken, "kt_head_asked", asked("ok")), 1, "{taken:?}");
    assert_eq!(
        count(&taken, "kt_head_asked", asked("fetch_failed")),
        1,
        "{taken:?}"
    );

    // A device whose log says not ready for 7 days.
    let mut carol = client(&s, 3, CAROL, CAROL_PHONE);
    on(&mut carol, KtMode::Require);
    let no_log = KtResponse::no_log().to_bytes().unwrap();
    let request = carol.kt_head_request().unwrap();
    assert_eq!(
        json(&carol.kt_apply_head(&request, &no_log).unwrap())["outcome"],
        "not_ready"
    );
    support::advance_ms(MAX_AUDITOR_LAG_MS);
    for _ in 0..2 {
        let request = carol.kt_head_request().unwrap();
        assert_eq!(
            json(&carol.kt_apply_head(&request, &no_log).unwrap())["outcome"],
            "not_ready_too_long"
        );
    }
    let taken = take(&mut carol);
    assert_eq!(
        count(&taken, "kt_head_asked", asked("not_ready")),
        3,
        "{taken:?}"
    );
    assert_eq!(
        count(
            &taken,
            "kt_finding",
            serde_json::json!({"kind": "not_ready_too_long"})
        ),
        1,
        "{taken:?}"
    );
}

/// The take zeroes the tallies, holds no identifier and no number but `n`,
/// and is empty while off.
#[test]
fn the_take_zeroes_and_names_nobody() {
    let mut log = world();
    let (mut alice, mut bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    floor(&mut alice);
    talk(&mut bob, &mut alice);
    later(&mut log, 8 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(stale(&mut alice).len(), 1, "a store with a seat in it");
    let text = alice.kt_counts_take().unwrap();
    let taken = json(&text);
    let counts = taken["counts"].as_array().unwrap();
    assert!(!counts.is_empty());
    for needle in [
        BOB.to_owned(),
        ALICE.to_owned(),
        BOB_PHONE.to_owned(),
        hex(&device_key(2)),
        hex(&account_key(BOB)),
        kt_support::b64(&account_key(BOB)),
        kt_support::b64(&device_key(2)),
    ] {
        assert!(!text.contains(&needle), "{needle} in {text}");
    }
    for tally in counts {
        let object = tally.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["n", "name", "props"], "{tally}");
        assert!(tally["n"].as_u64().unwrap() >= 1);
        assert!(tally["name"].as_str().unwrap().starts_with("kt_"));
        for value in tally["props"].as_object().unwrap().values() {
            let word = value.as_str().unwrap_or_else(|| panic!("a word: {tally}"));
            assert!(
                !word.is_empty()
                    && word.len() <= 24
                    && word
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{word}"
            );
        }
    }
    assert_eq!(
        json(&alice.kt_counts_take().unwrap()),
        serde_json::json!({"counts": []}),
        "zeroed"
    );
    on(&mut alice, KtMode::Off);
    assert_eq!(
        json(&alice.kt_counts_take().unwrap()),
        serde_json::json!({"counts": []})
    );
}

/// `kt_wipe` takes the rows with everything else: a seat judged again after
/// it starts a new row, as a leaf no door of this device judged.
#[test]
fn a_wipe_takes_the_rows() {
    let mut log = world();
    let (mut alice, _bob) = alice_seats_bob(&log, KtMode::Require, |_| {});
    later(&mut log, 3 * DAY);
    alice.kt_wipe().unwrap();
    on(&mut alice, KtMode::Require);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert!(stale(&mut alice).is_empty());
    later(&mut log, 5 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(
        named(&take(&mut alice), "kt_seat_stale"),
        0,
        "the add's row went"
    );
    later(&mut log, 2 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let taken = take(&mut alice);
    assert_eq!(
        count(
            &taken,
            "kt_seat_stale",
            serde_json::json!({"door": "commit", "cause": "no_proof", "mark": "d7"})
        ),
        1,
        "{taken:?}"
    );
}

/// A pending pass between a door and its merge keeps the door's row: the
/// seat staged is seen, so it keeps its door and its start.
#[test]
fn a_pass_before_the_merge_keeps_the_doors_row() {
    let mut log = world();
    let s = issuer();
    let mut alice = client(&s, 1, ALICE, ALICE_PHONE);
    let mut bob = client(&s, 2, BOB, BOB_PHONE);
    on(&mut alice, KtMode::Require);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    alice.create_group(G).unwrap();
    let bundle = alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.kt_pending_checks().unwrap();
    alice.merge_pending_commit(G).unwrap();
    bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    later(&mut log, 7 * DAY);
    let taken = take(&mut alice);
    assert_eq!(
        count(
            &taken,
            "kt_seat_stale",
            serde_json::json!({"door": "add", "cause": "no_proof", "mark": "d7"})
        ),
        1,
        "{taken:?}"
    );
}

/// A device of this person's own account keeps no row and draws no notice:
/// the rows are about other people. Its door still counts it.
#[test]
fn a_device_of_this_account_keeps_no_row() {
    let mut log = world();
    let s = issuer();
    let mut alice = client(&s, 1, ALICE, ALICE_PHONE);
    let mut laptop = client(&s, 5, ALICE, "aaaaaaaa-2222-4222-8222-0000000000a1");
    on(&mut alice, KtMode::Require);
    floor(&mut alice);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    alice.create_group(G).unwrap();
    let bundle = alice
        .add_member(G, &laptop.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    laptop.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    talk(&mut laptop, &mut alice);
    later(&mut log, 8 * DAY);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert!(stale(&mut alice).is_empty());
    let taken = take(&mut alice);
    assert_eq!(named(&taken, "kt_seat_stale"), 0, "{taken:?}");
    assert_eq!(named(&taken, "kt_door_seat"), 1, "{taken:?}");
}

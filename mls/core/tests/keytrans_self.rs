// SPDX-License-Identifier: MIT
//! YOUR OWN ACCOUNT: SELF-MONITORING (docs/transparency.md §Your own account).
//!
//! Alice's device runs the owner algorithm over her account label, her
//! handles and her phone label against a prover log, and the self-check
//! names each finding of the spec's table once: `ok` (nothing),
//! `unrecognized_device`, `foreign_account_key`, `account_started_over`,
//! `self_missing` (and `log_fault` the second time), `handle_mismatch`,
//! `phone_mismatch` and `log_fault`. Before the device has verified its own
//! account label once, nothing is a finding.
//!
//! An answer that says nothing (`not_found`, or a search holding back the
//! device list) is a `log_fault` unless the device's own records show the
//! gate honestly shut; most of those tests run on a gated log, which refuses
//! exactly what the production log refuses. A check that cannot finish is a
//! `log_fault` too, once the device holds evidence its account is logged.

#![cfg(all(feature = "development-keys", feature = "test-issuer"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use kt_support::{account_key, account_label, entry, head, json, self_check, set, KtLog};
use peachy_keytrans::profile::params::{DAY_MS, HOUR_MS};
use peachy_keytrans::profile::rpc::{KtOp, KtQuery, KtRequest};
use peachy_keytrans::profile::Label;
use peachy_mls_core::keytrans::{KtMode, KT_DEVELOPMENT};
use peachy_mls_core::{Client, Clock};
use serde_json::{json, Value};
use support::{client, issuer, TestClock};

const ALICE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const ALICE_PHONE: &str = "aaaaaaaa-1111-4111-8111-0000000000a1";
const ALICE_LAPTOP: &str = "aaaaaaaa-1111-4111-8111-0000000000a2";
const MALLORY: &str = "eeeeeeee-0000-4000-8000-0000000000e5";
const LOOKUP: [u8; 32] = [0x44; 32];

fn alice() -> Client {
    let mut c = client(&issuer(), 1, ALICE, ALICE_PHONE);
    c.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    c
}

fn input() -> Value {
    json!({
        "handles": ["alice"],
        "phoneLookup": kt_support::hex(&LOOKUP),
        "serverListsSelfLive": true,
        "devices": [
            {"deviceId": ALICE_PHONE, "platform": "ios"},
            {"deviceId": ALICE_LAPTOP, "platform": "mac"},
        ],
    })
}

/// A log where Alice's account holds her phone, her handle and her number
/// are hers.
fn honest() -> KtLog {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    log
}

fn kinds(findings: &[Value]) -> Vec<String> {
    findings
        .iter()
        .map(|f| f["kind"].as_str().unwrap().to_owned())
        .collect()
}

/// One full pass from a fresh device: head, then the self-check.
fn checked(log: &KtLog, input: &Value) -> (Client, Vec<Value>, Value) {
    let mut c = alice();
    head(&mut c, log);
    let (findings, last) = self_check(&mut c, log, input);
    (c, findings, last)
}

#[test]
fn every_version_explained_is_ok() {
    let log = honest();
    let (mut c, findings, last) = checked(&log, &input());
    assert_eq!(findings, Vec::<Value>::new(), "{last}");
    assert_eq!(last["ready"], true);
    assert_eq!(last["done"], true);
    assert_eq!(last["outcome"], "ok");
    // The account's own record makes this device verified for its peers'
    // checks, and a second pass finds nothing new.
    let (again, _) = self_check(&mut c, &log, &input());
    assert!(again.is_empty());
    let status = json(&c.kt_status(
        ALICE,
        &account_key(ALICE),
        ALICE_PHONE,
        &kt_support::device_key(1),
    ));
    assert_eq!(status["state"], "verified");
}

#[test]
fn nothing_is_asked_before_a_head_and_nothing_found_before_ready() {
    let mut log = KtLog::new();
    // Alice's account is not in the log yet; Mallory holds her handle.
    log.put_handle("alice", Some(MALLORY));
    log.settle(0);
    let mut c = alice();
    let asked = json(&c.kt_self_check_request(&input().to_string()).unwrap());
    assert_eq!(asked, json!({"ready": false, "requests": []}));
    head(&mut c, &log);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(last["ready"], false);
}

/// A device added to the account after this one joined it, certified under
/// the account key and approved by no device of the account: the device that
/// was there sees it.
#[test]
fn a_device_this_one_cannot_vouch_for_is_unrecognized() {
    let mut log = honest();
    let mut c = alice();
    head(&mut c, &log);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.settle(0);
    head(&mut c, &log);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["unrecognized_device"]);
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
    assert_eq!(
        findings[0]["deviceKey"],
        kt_support::b64(&kt_support::device_key(7))
    );
    assert_eq!(findings[0]["platform"], "mac");
    assert!(findings[0]["atMs"].as_u64().is_some());
    // Reported once.
    let (again, _) = self_check(&mut c, &log, &input());
    assert!(again.is_empty(), "{again:?}");
}

#[test]
fn a_device_added_and_removed_between_checks_is_still_seen() {
    let log = honest();
    let mut c = alice();
    head(&mut c, &log);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty());
    let mut log = log;
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.settle(0);
    head(&mut c, &log);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{last}");
}

#[test]
fn another_account_key_is_foreign_or_a_start_over() {
    let mut log = honest();
    log.put_account(ALICE, [0x5a; 32], set(vec![]));
    log.settle(0);
    let (_, findings, _) = checked(&log, &input());
    assert_eq!(kinds(&findings), ["foreign_account_key"]);
    assert_eq!(findings[0]["version"], 1);

    let mut signed_out = input();
    signed_out["signedOutBy"] = json!("claim_sole_device");
    let (_, findings, _) = checked(&log, &signed_out);
    assert_eq!(kinds(&findings), ["account_started_over"]);
}

#[test]
fn a_closed_account_is_foreign_while_this_device_is_live() {
    let mut log = honest();
    log.close_account(ALICE);
    log.settle(0);
    let (_, findings, _) = checked(&log, &input());
    assert_eq!(kinds(&findings), ["foreign_account_key"]);
}

#[test]
fn this_device_missing_from_its_set_twice_is_a_log_fault() {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 7, ALICE_LAPTOP)]),
    );
    log.settle(0);
    let mut only_laptop = input();
    only_laptop["devices"] =
        json!([{"deviceId": ALICE_LAPTOP, "approvedByDeviceId": "", "platform": "mac"}]);
    let mut c = alice();
    head(&mut c, &log);
    let (findings, last) = self_check(&mut c, &log, &only_laptop);
    assert!(
        kinds(&findings).contains(&"self_missing".to_owned()),
        "{findings:?} {last}"
    );
    assert!(!kinds(&findings).contains(&"log_fault".to_owned()));
    // The second consecutive time.
    let (findings, _) = self_check(&mut c, &log, &only_laptop);
    assert!(
        kinds(&findings).contains(&"log_fault".to_owned()),
        "{findings:?}"
    );

    // Not listed live by the server: not a finding.
    let mut gone = only_laptop.clone();
    gone["serverListsSelfLive"] = json!(false);
    let (_, findings, _) = checked(&log, &gone);
    assert!(!kinds(&findings).contains(&"self_missing".to_owned()));
}

#[test]
fn a_handle_pointing_elsewhere_is_a_mismatch() {
    let log = honest();
    let mut c = alice();
    head(&mut c, &log);
    assert!(self_check(&mut c, &log, &input()).0.is_empty());
    let mut log = log;
    log.put_handle("alice", Some(MALLORY));
    log.settle(0);
    head(&mut c, &log);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["handle_mismatch"], "{last}");
    assert_eq!(findings[0]["handle"], "alice");
}

#[test]
fn a_released_handle_must_leave_within_a_day() {
    let log = honest();
    let released = |at: u64| {
        let mut i = input();
        i["handles"] = json!([]);
        i["releasedHandles"] = json!([{"handle": "alice", "releasedAtMs": at}]);
        i
    };
    let now = kt_support::NOW_MS;
    // Released an hour ago: the log has a day.
    let (_, findings, _) = checked(&log, &released(now - 60 * 60 * 1000));
    assert!(findings.is_empty(), "{findings:?}");
    // Released two days ago, still naming Alice.
    let (_, findings, _) = checked(&log, &released(now - 2 * DAY_MS));
    assert_eq!(kinds(&findings), ["handle_mismatch"]);
}

#[test]
fn a_number_pointing_elsewhere_is_a_mismatch() {
    let mut log = honest();
    log.put_phone(LOOKUP, Some(MALLORY));
    log.settle(0);
    let (_, findings, _) = checked(&log, &input());
    assert_eq!(kinds(&findings), ["phone_mismatch"]);
}

#[test]
fn a_device_certificate_the_account_key_did_not_sign_is_a_log_fault() {
    let mut log = honest();
    let mut forged = entry(ALICE, 7, ALICE_LAPTOP);
    forged.account_sig = [1; 64];
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE), forged]),
    );
    log.settle(0);
    let (_, findings, last) = checked(&log, &input());
    assert_eq!(kinds(&findings), ["log_fault"], "{last}");
}

// ---- the phone label that is not there (docs/transparency.md §Your own account,
// "A label that is not there")
//
// The gate answers `not_found` both for a label the log lacks and for one
// mapping to someone else, so one such answer proves nothing. Once the device
// has verified its own account label, the phone label under its blind
// index answering `not_found` at two checks a day apart is `phone_mismatch`.

const OTHER_LOOKUP: [u8; 32] = [0x45; 32];

/// Alice's account and handle, and no phone label at all.
fn without_phone() -> KtLog {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_handle("alice", Some(ALICE));
    log.settle(60 * 60 * 1000);
    log
}

fn with_lookup(lookup: Option<[u8; 32]>) -> Value {
    let mut i = input();
    match lookup {
        Some(lookup) => i["phoneLookup"] = json!(kt_support::hex(&lookup)),
        None => {
            i.as_object_mut().unwrap().remove("phoneLookup");
        }
    }
    i
}

/// `ms` pass on every client this test built, and the log keeps appending
/// heartbeats up to the new now, as a live log does (its gate's clock moving
/// with the clients'); then `c` takes a head. Answers the head's JSON.
fn later(c: &mut Client, log: &mut KtLog, ms: u64) -> Value {
    support::advance_ms(ms);
    let now = u64::try_from(TestClock.now_unix_ms()).unwrap();
    log.gate_clock(now);
    // An hour short of the clients' now, as the logs above are settled.
    let target = now - HOUR_MS;
    while log.now + 6 * HOUR_MS < target {
        log.append(&[]);
    }
    if log.now < target {
        log.append_at(target - log.now, &[]);
    }
    head(c, log)
}

#[test]
fn a_phone_label_absent_at_two_checks_a_day_apart_is_a_mismatch() {
    let mut log = without_phone();
    let mut c = alice();
    head(&mut c, &log);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(
        findings.is_empty(),
        "one answer proves nothing: {findings:?}"
    );
    assert_eq!(last["ready"], true);

    // Asked again the same day: still nothing.
    later(&mut c, &mut log, 6 * HOUR_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");

    // A day after the first: the label is still not there.
    later(&mut c, &mut log, DAY_MS - 6 * HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["phone_mismatch"], "{last}");
    assert!(findings[0]["atMs"].as_u64().is_some());
    assert!(
        findings[0].get("version").is_none(),
        "no version to name: {findings:?}"
    );
    assert_eq!(last["outcome"], "ok", "a finding, not a fault");

    // Reported once.
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn a_phone_label_mapping_elsewhere_behind_the_gate_is_a_mismatch_a_day_later() {
    // Mallory holds the label; the gate answers Alice `not_found` for it.
    let mut log = without_phone();
    log.put_phone(LOOKUP, Some(MALLORY));
    log.refuse(Label::phone(LOOKUP).to_bytes().unwrap());
    log.settle(60 * 60 * 1000);
    let mut c = alice();
    head(&mut c, &log);
    assert!(self_check(&mut c, &log, &input()).0.is_empty());
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["phone_mismatch"], "{last}");
}

#[test]
fn nothing_is_recorded_until_the_account_label_is_verified() {
    // Alice's account is not in the log yet, nor her number.
    let mut log = KtLog::new();
    log.put_handle("alice", Some(ALICE));
    log.settle(60 * 60 * 1000);
    let mut c = alice();
    head(&mut c, &log);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty());
    assert_eq!(last["ready"], false);

    // A day later the account is logged: the phone label's first absence is
    // now, not a day ago.
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?} {last}");
    assert_eq!(last["ready"], true);

    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["phone_mismatch"]);
}

#[test]
fn a_new_index_restarts_the_phone_check_silently() {
    let mut log = without_phone();
    let mut c = alice();
    head(&mut c, &log);
    assert!(self_check(&mut c, &log, &input()).0.is_empty());

    // A day later the device holds another index (its number changed, or the
    // index key did): the wait starts over, nothing reported.
    later(&mut c, &mut log, DAY_MS);
    let moved = with_lookup(Some(OTHER_LOOKUP));
    let (findings, last) = self_check(&mut c, &log, &moved);
    assert!(findings.is_empty(), "{findings:?} {last}");

    // Back to the first index: a restart again, not the first absence's day.
    later(&mut c, &mut log, 6 * HOUR_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");

    // Holding no index at all keeps nothing either.
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &with_lookup(None));
    assert!(findings.is_empty(), "{findings:?}");
    later(&mut c, &mut log, HOUR_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "the wait restarted: {findings:?}");

    // Same index a day on: now it is a mismatch, and after a new index the
    // new label can be reported in its turn.
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["phone_mismatch"]);
    later(&mut c, &mut log, HOUR_MS);
    assert!(self_check(&mut c, &log, &moved).0.is_empty());
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &moved);
    assert_eq!(kinds(&findings), ["phone_mismatch"]);
}

#[test]
fn a_phone_label_that_appears_within_the_day_is_no_mismatch() {
    let mut log = without_phone();
    let mut c = alice();
    head(&mut c, &log);
    assert!(self_check(&mut c, &log, &input()).0.is_empty());
    // The new index reaches the log (the outbox caught up).
    log.put_phone(LOOKUP, Some(ALICE));
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?} {last}");
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");
}

// Alice's own devices are never named "unrecognized" for want of an approval
// chain this device happens to hold; a key the account never added still is.

const ALICE_FIRST: &str = "aaaaaaaa-1111-4111-8111-0000000000a3";
const ALICE_TABLET: &str = "aaaaaaaa-1111-4111-8111-0000000000a4";
const G: &[u8] = b"66666666-6666-4666-8666-666666666666";

/// Alice's device `tag` under `device_id`, outside key transparency.
fn sibling(tag: u8, device_id: &str) -> Client {
    client(&issuer(), tag, ALICE, device_id)
}

/// `founder` starts a group and adds `joiner`, who takes the Welcome: the
/// founder's leaf is one `joiner` has SEEN as its own account's.
fn seats(founder: &mut Client, joiner: &mut Client) {
    founder.create_group(G).unwrap();
    let key_package = joiner.generate_key_package().unwrap();
    let bundle = founder.add_member(G, &key_package).unwrap();
    founder.merge_pending_commit(G).unwrap();
    support::join_at_head(
        joiner,
        &bundle.welcome.unwrap(),
        support::head_of(founder, G),
    )
    .unwrap();
}

/// Device `approver_tag`'s approval of `device_id` holding device `tag`'s
/// key, as the device list carries it.
fn approval(approver_tag: u8, device_id: &str, tag: u8) -> String {
    let signature = peachy_mls_core::sign_device_approval(
        &support::device_seed(approver_tag),
        device_id,
        &kt_support::device_key(tag),
    )
    .unwrap();
    kt_support::b64(&signature)
}

fn with_devices(devices: Value) -> Value {
    let mut i = input();
    i["devices"] = devices;
    i
}

/// A head, then a pass of the self-check; answers its findings.
fn checks(c: &mut Client, log: &KtLog, input: &Value) -> Vec<Value> {
    head(c, log);
    let (findings, last) = self_check(c, log, input);
    assert_eq!(last["ready"], true, "{last}");
    findings
}

/// Phone A was the first device, A approved Mac B, and B approved this
/// device C: C's chain holds only B, and A has no approval at all, but both
/// were in the set C joined.
#[test]
fn the_first_device_a_grandchild_joined_is_recognized() {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 3, ALICE_FIRST),
            entry(ALICE, 7, ALICE_LAPTOP),
            entry(ALICE, 1, ALICE_PHONE),
        ]),
    );
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    let mut c = alice();
    c.remember_own_approver(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    let devices = json!([
        {"deviceId": ALICE_FIRST, "platform": "ios"},
        {"deviceId": ALICE_LAPTOP, "approvedByDeviceId": ALICE_FIRST,
         "approvalSignature": approval(3, ALICE_LAPTOP, 7), "platform": "mac"},
        {"deviceId": ALICE_PHONE, "approvedByDeviceId": ALICE_LAPTOP,
         "approvalSignature": approval(7, ALICE_PHONE, 1), "platform": "web"},
    ]);
    let findings = checks(&mut c, &log, &with_devices(devices));
    assert!(findings.is_empty(), "{findings:?}");
}

/// The old phone O approved the Mac M and the tablet N, which approved this
/// device; O is then removed and forgotten. M's approver is off this
/// device's chain, and removed, but M was in the set this device joined, so
/// it stays recognized.
#[test]
fn a_sibling_whose_approver_was_removed_is_recognized() {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 3, ALICE_FIRST),
            entry(ALICE, 5, ALICE_TABLET),
            entry(ALICE, 7, ALICE_LAPTOP),
            entry(ALICE, 1, ALICE_PHONE),
        ]),
    );
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    let mut c = alice();
    c.remember_own_approver(ALICE_TABLET, &kt_support::device_key(5))
        .unwrap();
    let rows = |revoked: bool| {
        json!([
            {"deviceId": ALICE_FIRST, "platform": "ios", "revoked": revoked},
            {"deviceId": ALICE_TABLET, "approvedByDeviceId": ALICE_FIRST,
             "approvalSignature": approval(3, ALICE_TABLET, 5), "platform": "ios"},
            {"deviceId": ALICE_LAPTOP, "approvedByDeviceId": ALICE_FIRST,
             "approvalSignature": approval(3, ALICE_LAPTOP, 7), "platform": "mac"},
            {"deviceId": ALICE_PHONE, "approvedByDeviceId": ALICE_TABLET,
             "approvalSignature": approval(5, ALICE_PHONE, 1), "platform": "web"},
        ])
    };
    let findings = checks(&mut c, &log, &with_devices(rows(false)));
    assert!(findings.is_empty(), "{findings:?}");
    c.forget_own_device_with_key(ALICE_FIRST, &kt_support::device_key(3))
        .unwrap();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 5, ALICE_TABLET),
            entry(ALICE, 7, ALICE_LAPTOP),
            entry(ALICE, 1, ALICE_PHONE),
        ]),
    );
    later(&mut c, &mut log, HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &with_devices(rows(true)));
    assert!(findings.is_empty(), "{findings:?} {last}");
}

/// A key a removed device certified, which founded a group and seated this
/// device by a Welcome: a leaf seen only in a tree vouches for nothing, so a
/// device added after this one joined, with no approval, is named whether
/// or not this device sits in a group with it (the same log with no group:
/// `a_device_this_one_cannot_vouch_for_is_unrecognized`).
#[test]
fn a_sibling_seen_only_in_a_welcome_is_unrecognized() {
    let mut log = honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.settle(0);
    let mut planted = sibling(7, ALICE_LAPTOP);
    seats(&mut planted, &mut c);
    let findings = checks(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{findings:?}");
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
}

/// A sibling this device approved, added and removed between two checks:
/// the fixed-version walk still shows it, and its revoked row carries the
/// approval that recognizes it, though this device has forgotten it (the
/// same walk with no row: `a_device_added_and_removed_between_checks_is_still_seen`).
#[test]
fn a_sibling_added_and_removed_between_checks_is_recognized_by_its_revoked_row() {
    let log = honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    let mut log = log;
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.settle(0);
    c.forget_own_device_with_key(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    let devices = json!([
        {"deviceId": ALICE_PHONE, "platform": "ios"},
        {"deviceId": ALICE_LAPTOP, "approvedByDeviceId": ALICE_PHONE,
         "approvalSignature": approval(1, ALICE_LAPTOP, 7), "platform": "mac",
         "revoked": true},
    ]);
    let findings = checks(&mut c, &log, &with_devices(devices));
    assert!(findings.is_empty(), "{findings:?}");
}

/// A key the account never added, under the id of a sibling this device has
/// seen and with that sibling's approval, is still unrecognized: reported
/// once for its id and key, and not again at the account's next version.
#[test]
fn a_foreign_key_under_a_seen_id_is_unrecognized_once() {
    let logged = || {
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 9, ALICE_LAPTOP),
        ])
    };
    let mut log = honest();
    log.put_account(ALICE, account_key(ALICE), logged());
    log.settle(0);
    let mut c = alice();
    let mut mac = sibling(7, ALICE_LAPTOP);
    seats(&mut mac, &mut c);
    let input = with_devices(json!([
        {"deviceId": ALICE_PHONE, "platform": "ios"},
        {"deviceId": ALICE_LAPTOP, "approvedByDeviceId": ALICE_PHONE,
         "approvalSignature": approval(1, ALICE_LAPTOP, 7), "platform": "mac"},
    ]));
    let findings = checks(&mut c, &log, &input);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{findings:?}");
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
    assert_eq!(
        findings[0]["deviceKey"],
        kt_support::b64(&kt_support::device_key(9))
    );
    assert_eq!(findings[0]["platform"], "mac");
    // The account's next version lists it again: the same finding.
    log.put_account(ALICE, account_key(ALICE), logged());
    log.settle(0);
    let again = checks(&mut c, &log, &input);
    assert!(again.is_empty(), "{again:?}");
}

// The devices a device joins (docs/transparency.md §Your own account): what was in
// the account when this device's own entry reached the log is recognized with
// no conversation between them, and every device added after that is judged by
// its approval.

const ALICE_OTHER: &str = "aaaaaaaa-1111-4111-8111-0000000000a5";

/// Phone A (tag 3, the first device, no approval), Mac B (tag 7, approved
/// by A) and this device C (tag 1, approved by B), as the server lists them.
fn chain_rows() -> Vec<Value> {
    vec![
        json!({"deviceId": ALICE_FIRST, "platform": "ios"}),
        json!({"deviceId": ALICE_LAPTOP, "approvedByDeviceId": ALICE_FIRST,
               "approvalSignature": approval(3, ALICE_LAPTOP, 7), "platform": "mac"}),
        json!({"deviceId": ALICE_PHONE, "approvedByDeviceId": ALICE_LAPTOP,
               "approvalSignature": approval(7, ALICE_PHONE, 1), "platform": "web"}),
    ]
}

fn chain_entries() -> Vec<peachy_keytrans::profile::DeviceEntry> {
    vec![
        entry(ALICE, 3, ALICE_FIRST),
        entry(ALICE, 7, ALICE_LAPTOP),
        entry(ALICE, 1, ALICE_PHONE),
    ]
}

/// A log whose account's first logged version holds `entries`: the log
/// started with them all (the backfill), or the writer caught up with
/// several registrations at once.
fn log_of(entries: Vec<peachy_keytrans::profile::DeviceEntry>) -> KtLog {
    let mut log = KtLog::new();
    log.put_account(ALICE, account_key(ALICE), set(entries));
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    log
}

/// A log whose account holds A, B and C.
fn chained() -> KtLog {
    log_of(chain_entries())
}

/// C, as B let it in: its chain is itself and B, and it is in no group.
fn grandchild() -> Client {
    let mut c = alice();
    c.remember_own_approver(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    c
}

fn with_rows(mut rows: Vec<Value>, more: Vec<Value>) -> Value {
    rows.extend(more);
    with_devices(Value::Array(rows))
}

/// The account has no conversation at all: C holds no leaf of A, and A's
/// row has no approval for C to verify. A was there when C joined.
#[test]
fn a_grandchild_seated_nowhere_recognizes_the_first_device() {
    let log = chained();
    let mut c = grandchild();
    let findings = checks(&mut c, &log, &with_rows(chain_rows(), vec![]));
    assert!(findings.is_empty(), "{findings:?}");
}

/// C's first check runs before B has seated it anywhere, and before C's own
/// entry is in the log: nothing is said of A then, when C's entry lands, or
/// once C is seated beside A.
#[test]
fn a_device_checking_before_it_is_seated_names_no_one() {
    let mut log = log_of(vec![
        entry(ALICE, 3, ALICE_FIRST),
        entry(ALICE, 7, ALICE_LAPTOP),
    ]);
    let mut c = grandchild();
    let rows = with_rows(chain_rows(), vec![]);
    // The log has not caught up with C's registration.
    let findings = checks(&mut c, &log, &rows);
    assert!(
        !kinds(&findings).contains(&"unrecognized_device".to_owned()),
        "{findings:?}"
    );
    // It has now: the devices C joined.
    log.put_account(ALICE, account_key(ALICE), set(chain_entries()));
    log.settle(0);
    let findings = checks(&mut c, &log, &rows);
    assert!(findings.is_empty(), "{findings:?}");
    // Seated at last, and the account moves on.
    let mut first = sibling(3, ALICE_FIRST);
    seats(&mut first, &mut c);
    log.put_account(ALICE, account_key(ALICE), set(chain_entries()));
    log.settle(0);
    let findings = checks(&mut c, &log, &rows);
    assert!(findings.is_empty(), "{findings:?}");
}

/// A approved a tablet D: D's approval verifies only under A, which is off
/// C's chain. Whether D was there when C joined or A adds it afterwards, C
/// recognizes it, and D stays recognized once A is removed and forgotten.
#[test]
fn a_sibling_the_first_device_approved_is_recognized() {
    let tablet = || {
        json!({"deviceId": ALICE_TABLET, "approvedByDeviceId": ALICE_FIRST,
               "approvalSignature": approval(3, ALICE_TABLET, 5), "platform": "ios"})
    };
    let with_tablet = || {
        let mut entries = chain_entries();
        entries.push(entry(ALICE, 5, ALICE_TABLET));
        entries
    };

    // There when C joined.
    let log = log_of(with_tablet());
    let mut c = grandchild();
    let findings = checks(&mut c, &log, &with_rows(chain_rows(), vec![tablet()]));
    assert!(findings.is_empty(), "{findings:?}");

    // Added after C joined: A's key is one C joined, and D's approval
    // verifies under it.
    let mut log = chained();
    let mut c = grandchild();
    assert!(checks(&mut c, &log, &with_rows(chain_rows(), vec![])).is_empty());
    log.put_account(ALICE, account_key(ALICE), set(with_tablet()));
    log.settle(0);
    let rows = with_rows(chain_rows(), vec![tablet()]);
    let findings = checks(&mut c, &log, &rows);
    assert!(findings.is_empty(), "{findings:?}");

    // A is replaced: D's approver has no key left in the set.
    c.forget_own_device_with_key(ALICE_FIRST, &kt_support::device_key(3))
        .unwrap();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 7, ALICE_LAPTOP),
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 5, ALICE_TABLET),
        ]),
    );
    log.settle(0);
    let findings = checks(&mut c, &log, &rows);
    assert!(findings.is_empty(), "{findings:?}");
}

/// A row with no approval at all (certified before approvals were kept, or
/// let in by the browser-only hatch), in an account with no conversation:
/// it was there when this device joined.
#[test]
fn a_row_with_no_approval_this_device_joined_is_recognized() {
    let mut log = log_of(vec![
        entry(ALICE, 1, ALICE_PHONE),
        entry(ALICE, 7, ALICE_LAPTOP),
    ]);
    let mut c = alice();
    let findings = checks(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");
    // And at the account's next version.
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.settle(0);
    let findings = checks(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");
}

/// Someone holding the account key certifies a device X of their own, which
/// no device of the account approved. C, which joined A and B without ever
/// sharing a conversation with them, is a witness from then on: it names X,
/// whether X's row carries no approval, X's own, or one from a second
/// device added with it.
#[test]
fn a_certified_device_no_own_device_approved_is_unrecognized() {
    let mut log = chained();
    let mut c = grandchild();
    assert!(checks(&mut c, &log, &with_rows(chain_rows(), vec![])).is_empty());

    let mut entries = chain_entries();
    entries.push(entry(ALICE, 9, ALICE_OTHER));
    entries.push(entry(ALICE, 5, ALICE_TABLET));
    log.put_account(ALICE, account_key(ALICE), set(entries));
    log.settle(0);
    let rows = with_rows(
        chain_rows(),
        vec![
            // X, approved by the tablet added with it.
            json!({"deviceId": ALICE_OTHER, "approvedByDeviceId": ALICE_TABLET,
                   "approvalSignature": approval(5, ALICE_OTHER, 9), "platform": "android"}),
            // The tablet, approved by X and by itself.
            json!({"deviceId": ALICE_TABLET, "approvedByDeviceId": ALICE_OTHER,
                   "approvalSignature": approval(9, ALICE_TABLET, 5), "platform": "ios"}),
            json!({"deviceId": ALICE_TABLET, "approvedByDeviceId": ALICE_TABLET,
                   "approvalSignature": approval(5, ALICE_TABLET, 5), "platform": "ios"}),
        ],
    );
    let findings = checks(&mut c, &log, &rows);
    assert_eq!(
        kinds(&findings),
        ["unrecognized_device", "unrecognized_device"],
        "{findings:?}"
    );
    let mut named: Vec<_> = findings
        .iter()
        .map(|f| f["deviceId"].as_str().unwrap().to_owned())
        .collect();
    named.sort();
    assert_eq!(named, [ALICE_TABLET, ALICE_OTHER]);
    // An unrecognized device vouches for nothing at the next version either.
    let again = checks(&mut c, &log, &rows);
    assert!(again.is_empty(), "{again:?}");
}

/// The witnesses of a device are the ones that were there when it was
/// added. X is certified and unapproved while only the phone exists: the
/// phone names it. A tablet the phone links afterwards joined an account
/// that already held X and says nothing; X's approval of a later device
/// still means nothing to the phone.
#[test]
fn the_device_that_was_there_names_what_a_later_device_joined() {
    let mut log = honest();
    let mut phone = alice();
    assert!(checks(&mut phone, &log, &input()).is_empty());

    let x = || entry(ALICE, 9, ALICE_OTHER);
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE), x()]),
    );
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            x(),
            entry(ALICE, 5, ALICE_TABLET),
        ]),
    );
    log.settle(0);
    let rows = with_devices(json!([
        {"deviceId": ALICE_PHONE, "platform": "ios"},
        {"deviceId": ALICE_OTHER, "platform": "android"},
        {"deviceId": ALICE_TABLET, "approvedByDeviceId": ALICE_PHONE,
         "approvalSignature": approval(1, ALICE_TABLET, 5), "platform": "ios"},
    ]));
    let findings = checks(&mut phone, &log, &rows);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{findings:?}");
    assert_eq!(findings[0]["deviceId"], ALICE_OTHER);

    let mut tablet = client(&issuer(), 5, ALICE, ALICE_TABLET);
    tablet.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    tablet
        .remember_own_approver(ALICE_PHONE, &kt_support::device_key(1))
        .unwrap();
    // (The versions from before the tablet's own entry say only that it is
    // not in them yet.)
    let findings = checks(&mut tablet, &log, &rows);
    assert!(
        !kinds(&findings).contains(&"unrecognized_device".to_owned()),
        "{findings:?}"
    );

    // X approves a laptop: the phone never recognized X.
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            x(),
            entry(ALICE, 5, ALICE_TABLET),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.settle(0);
    let mut rows = rows;
    rows["devices"].as_array_mut().unwrap().push(json!(
        {"deviceId": ALICE_LAPTOP, "approvedByDeviceId": ALICE_OTHER,
         "approvalSignature": approval(9, ALICE_LAPTOP, 7), "platform": "mac"}
    ));
    let findings = checks(&mut phone, &log, &rows);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{findings:?}");
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
}

// ---------------------------------------------------------------------------
// A device that cannot get ready (docs/transparency.md §Require)
// ---------------------------------------------------------------------------

const SEVEN_DAYS_MS: u64 = 7 * DAY_MS;

fn in_mode(mode: KtMode) -> Client {
    let mut c = client(&issuer(), 1, ALICE, ALICE_PHONE);
    c.set_kt_mode(mode, KT_DEVELOPMENT).unwrap();
    c
}

/// The head ask, answered `no_log` (the log says it has not started).
fn quiet_head(c: &mut Client) -> Value {
    let request = c.kt_head_request().unwrap();
    let answer = peachy_keytrans::profile::rpc::KtResponse::no_log()
        .to_bytes()
        .unwrap();
    json(&c.kt_apply_head(&request, &answer).unwrap())
}

/// Brings `log` up to an hour short of the clients' clock, as `later` does.
fn catch_up(log: &mut KtLog) {
    let target = u64::try_from(TestClock.now_unix_ms()).unwrap() - HOUR_MS;
    while log.now + 6 * HOUR_MS < target {
        log.append(&[]);
    }
    if log.now < target {
        log.append_at(target - log.now, &[]);
    }
}

/// Under Require, a device whose every head ask has ended not ready for 7
/// days says so: `not_ready_too_long`, with no verified head and no ready
/// self-check, its finding once. A verified head ends it.
#[test]
fn a_device_not_ready_for_seven_days_reports_it_once() {
    let mut c = in_mode(KtMode::Require);
    let quiet = json!({
        "outcome": "not_ready",
        "ready": false,
        "findings": [],
        "auditorSet": 1,
        "auditors": [{"id": "fixture", "fresh": false}],
    });
    assert_eq!(quiet_head(&mut c), quiet, "the mark is set, nothing said");
    support::advance_ms(SEVEN_DAYS_MS - 1);
    assert_eq!(quiet_head(&mut c), quiet, "a millisecond short");
    support::advance_ms(1);
    let out = quiet_head(&mut c);
    assert_eq!(out["outcome"], "not_ready_too_long", "{out}");
    assert_eq!(out["ready"], false);
    let findings = out["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{out}");
    assert_eq!(findings[0]["kind"], "not_ready_too_long");
    // The outcome repeats; its finding does not.
    let again = quiet_head(&mut c);
    assert_eq!(again["outcome"], "not_ready_too_long");
    assert_eq!(again["findings"], json!([]));
    // The log comes live: a verified head, and the device is ready.
    let mut log = honest();
    catch_up(&mut log);
    assert_eq!(head(&mut c, &log)["outcome"], "ok");
    // After a verified head, `no_log` is a fault, never the wait.
    assert_eq!(quiet_head(&mut c)["outcome"], "log_fault");
}

/// Compare keeps no mark: a build before KT-R4 may meet a log that is not
/// live yet.
#[test]
fn compare_keeps_no_seven_day_mark() {
    let mut c = in_mode(KtMode::Compare);
    assert_eq!(quiet_head(&mut c)["outcome"], "not_ready");
    support::advance_ms(SEVEN_DAYS_MS + DAY_MS);
    assert_eq!(
        quiet_head(&mut c),
        json!({
            "outcome": "not_ready",
            "ready": false,
            "findings": [],
            "auditorSet": 1,
            "auditors": [{"id": "fixture", "fresh": false}],
        })
    );
}

/// The attested auditor's key, never shown logged: an auditor check that
/// does not accept it sets the mark, and a head that waits for the key past
/// 7 days reports it.
#[test]
fn waiting_for_the_auditors_key_for_seven_days_is_reported() {
    use peachy_keytrans::verify::{AuditorKey, Verifier};
    use peachy_mls_core::keytrans::{pinned_kt_config, KtConfig};
    let log = honest();
    let mut c = client(&issuer(), 1, ALICE, ALICE_PHONE);
    let pinned = pinned_kt_config(KT_DEVELOPMENT).unwrap().unwrap();
    let mut deployment = pinned.verifier.deployment().clone();
    deployment.auditors[0].key = AuditorKey::Live;
    c.set_kt_config_for_tests(
        KtMode::Require,
        KtConfig {
            verifier: Verifier::new(deployment).unwrap(),
            ..pinned
        },
    );
    c.kt_accept_auditor_key(&log.auditor_public()).unwrap();
    let request = c.kt_auditor_check_request().unwrap();
    let checked = json(
        &c.kt_apply_auditor_check(&request, &log.answer(&request))
            .unwrap(),
    );
    assert_eq!(checked["outcome"], "not_in_log", "{checked}");
    support::advance_ms(SEVEN_DAYS_MS);
    let mut log = log;
    catch_up(&mut log);
    let out = head(&mut c, &log);
    assert_eq!(out["outcome"], "not_ready_too_long", "{out}");
    assert_eq!(out["findings"][0]["kind"], "not_ready_too_long");
}

// ---- An answer that says nothing (docs/transparency.md §Your own account)
//
// The gates answer a refused request and an absent label alike. After
// `OwnerInit`, every gate the owner sends is judged at versions it verified
// itself, so a `not_found` (or a search holding back the device list) is a
// log fault unless this device's own records show the gate honestly shut.

/// [`honest`], on a log that judges every gate as production does.
fn gated_honest() -> KtLog {
    let mut log = KtLog::new().gated();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    log
}

fn has(findings: &[Value], kind: &str) -> bool {
    kinds(findings).iter().any(|k| k == kind)
}

#[test]
fn an_honest_gated_log_is_clean_pass_after_pass() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    for _ in 0..2 {
        later(&mut c, &mut log, DAY_MS);
        let (findings, last) = self_check(&mut c, &log, &input());
        assert!(findings.is_empty(), "{findings:?} {last}");
        assert_eq!(last["outcome"], "ok");
    }
}

/// The server answers updates and monitoring of Alice's account label with
/// `not_found`: a log fault on every pass, never a clean "ok".
#[test]
fn withheld_updates_and_monitoring_are_a_log_fault() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    log.withhold(KtOp::Update, account_label(ALICE));
    log.withhold(KtOp::OwnerMonitor, account_label(ALICE));
    for _ in 0..2 {
        later(&mut c, &mut log, DAY_MS);
        let (findings, last) = self_check(&mut c, &log, &input());
        assert_eq!(kinds(&findings), ["log_fault"], "{last}");
    }
    // Monitoring alone.
    log.answer_everything();
    log.withhold(KtOp::OwnerMonitor, account_label(ALICE));
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["log_fault"]);
}

/// A new account key logged for Alice; the server answers her update
/// honestly and withholds the search for that version: the key is judged
/// from the update's own proof, and the withheld search of the latest
/// version counts as her device missing from it.
#[test]
fn a_new_key_is_judged_though_its_search_is_withheld() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    log.put_account(ALICE, [0x5a; 32], set(vec![entry(ALICE, 1, ALICE_PHONE)]));
    log.withhold(KtOp::Search, account_label(ALICE));
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(has(&findings, "foreign_account_key"), "{findings:?} {last}");
    assert_eq!(findings[0]["version"], 1);
}

/// A search that holds back the device list its gate granted is a log
/// fault, and the version stays queued: once the list comes, the device it
/// hid is named.
#[test]
fn a_withheld_device_list_is_a_log_fault_and_the_version_waits() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.withhold_devices(account_label(ALICE));
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["log_fault"], "{last}");
    log.answer_everything();
    later(&mut c, &mut log, HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{last}");
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
}

/// An honest gated log: Alice's phone is dropped at one version, a device
/// she never added comes in at the next, and her phone is back at the one
/// after. Her phone is in neither of the middle version and the one before
/// it, so the gate shuts it out of the version that added the stranger:
/// after it joined, that is a log fault, and the stranger is named from the
/// version that lets the phone back in.
#[test]
fn a_version_this_device_is_shut_out_of_after_joining_is_a_log_fault() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    log.put_account(ALICE, account_key(ALICE), set(vec![]));
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 9, ALICE_OTHER)]),
    );
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 9, ALICE_OTHER),
        ]),
    );
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(has(&findings, "log_fault"), "{findings:?} {last}");
    assert!(has(&findings, "unrecognized_device"), "{findings:?}");
    // The withheld version stays queued, and faults again.
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(has(&findings, "log_fault"), "{findings:?}");
}

/// Dropped from the latest version with nothing after it: the gate shuts
/// this device out of it, which counts as missing from it, and the second
/// time in a row is a log fault (it never sees what that version holds).
#[test]
fn shut_out_of_the_latest_version_counts_as_missing() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    log.put_account(ALICE, account_key(ALICE), set(vec![]));
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 9, ALICE_OTHER)]),
    );
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(has(&findings, "self_missing"), "{findings:?} {last}");
    assert!(!has(&findings, "log_fault"), "{findings:?}");
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(has(&findings, "log_fault"), "{findings:?}");
}

/// The versions from before this device's own entry are shut to it, and
/// say only that it is not there yet: no fault, nobody named.
#[test]
fn versions_from_before_this_device_joined_are_no_fault() {
    let mut log = KtLog::new().gated();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 7, ALICE_LAPTOP)]),
    );
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    let mut c = alice();
    let (findings, last) = checked_gated(&mut c, &log);
    assert!(!has(&findings, "log_fault"), "{findings:?} {last}");
    assert!(!has(&findings, "unrecognized_device"), "{findings:?}");
    // The writer reaches this device.
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 7, ALICE_LAPTOP),
            entry(ALICE, 1, ALICE_PHONE),
        ]),
    );
    later(&mut c, &mut log, HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?} {last}");
    later(&mut c, &mut log, DAY_MS);
    let (findings, _) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?}");
}

fn checked_gated(c: &mut Client, log: &KtLog) -> (Vec<Value>, Value) {
    head(c, log);
    self_check(c, log, &input())
}

/// A handle Alice released, then taken by someone else twice over: the
/// gate shuts her out of it, and that is no finding.
#[test]
fn a_released_handle_someone_else_took_is_no_fault() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    let released = {
        let mut i = input();
        i["handles"] = json!([]);
        i["releasedHandles"] = json!([{"handle": "alice", "releasedAtMs": kt_support::NOW_MS}]);
        i
    };
    log.put_handle("alice", None);
    log.put_handle("alice", Some(MALLORY));
    log.put_handle("alice", Some(MALLORY));
    for _ in 0..3 {
        later(&mut c, &mut log, DAY_MS);
        let (findings, last) = self_check(&mut c, &log, &released);
        assert!(findings.is_empty(), "{findings:?} {last}");
    }
}

/// An account set to Nobody: the owner's search of its own phone label is
/// signed by its device and opens, so its number is judged like any label,
/// with no false alarm, and a number moved to someone else is still named.
#[test]
fn a_nobody_account_judges_its_own_number() {
    let mut log = gated_honest();
    log.not_findable(ALICE);
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert!(findings.is_empty(), "{findings:?} {last}");
    log.put_phone(LOOKUP, Some(MALLORY));
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["phone_mismatch"], "{last}");
}

/// A handle Alice holds, absent from the log at two checks a day apart, is
/// a mismatch, as the phone label is.
#[test]
fn a_held_handle_absent_at_two_checks_a_day_apart_is_a_mismatch() {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    later(&mut c, &mut log, 6 * HOUR_MS);
    assert!(self_check(&mut c, &log, &input()).0.is_empty());
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &input());
    assert_eq!(kinds(&findings), ["handle_mismatch"], "{last}");
    assert_eq!(findings[0]["handle"], "alice");
    // Once it is logged, nothing more.
    log.put_handle("alice", Some(ALICE));
    later(&mut c, &mut log, DAY_MS);
    assert!(self_check(&mut c, &log, &input()).0.is_empty());
}

/// One step of the self-check: the next request, and the log's answer to it.
fn next_exchange(c: &Client, log: &KtLog, input: &Value) -> Option<(KtRequest, Value)> {
    let asked = json(&c.kt_self_check_request(&input.to_string()).unwrap());
    let r = asked["requests"].as_array().unwrap().first()?.clone();
    let bytes = kt_support::unb64(r["request"].as_str().unwrap());
    let request = KtRequest::from_bytes(&bytes).unwrap();
    let exchange = json!([{
        "request": r["request"],
        "response": kt_support::b64(&log.answer(&bytes)),
    }]);
    Some((request, exchange))
}

fn is_fetch_of(request: &KtRequest, version: u32) -> bool {
    matches!(
        &request.query,
        KtQuery::Search { request: asked, .. }
            if asked.version == Some(version) && asked.label == account_label(ALICE)
    )
}

/// Steps the self-check until it is about to fetch `version` of Alice's
/// account label; answers that step's request and its answer.
fn until_fetch_of(c: &mut Client, log: &KtLog, input: &Value, version: u32) -> Value {
    for _ in 0..32 {
        let (request, exchange) = next_exchange(c, log, input).expect("a request");
        if is_fetch_of(&request, version) {
            return exchange;
        }
        c.kt_apply_self_check(&input.to_string(), &exchange.to_string())
            .unwrap();
    }
    panic!("never fetched version {version}");
}

/// A log that adds X at version 1 and the tablet at version 2, neither
/// approved by a device of Alice's.
fn two_strangers(log: &mut KtLog) {
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 9, ALICE_OTHER),
        ]),
    );
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 9, ALICE_OTHER),
            entry(ALICE, 5, ALICE_TABLET),
        ]),
    );
}

fn named(findings: &[Value]) -> Vec<String> {
    let mut ids: Vec<String> = findings
        .iter()
        .filter(|f| f["kind"] == "unrecognized_device")
        .map(|f| f["deviceId"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

/// The same answer applied twice (two drivers on one store) drops no other
/// version: both strangers are named.
#[test]
fn a_second_answer_to_one_fetch_drops_no_other_version() {
    let mut log = honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    two_strangers(&mut log);
    later(&mut c, &mut log, HOUR_MS);
    let exchange = until_fetch_of(&mut c, &log, &input(), 1);
    let mut findings = Vec::new();
    for _ in 0..2 {
        let out = json(
            &c.kt_apply_self_check(&input().to_string(), &exchange.to_string())
                .unwrap(),
        );
        findings.extend(out["findings"].as_array().unwrap().iter().cloned());
    }
    let (rest, last) = self_check(&mut c, &log, &input());
    findings.extend(rest);
    assert_eq!(named(&findings), [ALICE_TABLET, ALICE_OTHER], "{last}");
}

/// A head applied between a fetch and its answer: the answer decides
/// nothing, the version stays queued, and it is judged all the same.
#[test]
fn a_head_between_a_fetch_and_its_answer_drops_nothing() {
    let mut log = honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    two_strangers(&mut log);
    later(&mut c, &mut log, HOUR_MS);
    let exchange = until_fetch_of(&mut c, &log, &input(), 1);
    // The view moves before the answer is applied.
    later(&mut c, &mut log, HOUR_MS);
    let out = json(
        &c.kt_apply_self_check(&input().to_string(), &exchange.to_string())
            .unwrap(),
    );
    let mut findings: Vec<Value> = out["findings"].as_array().unwrap().clone();
    let (rest, last) = self_check(&mut c, &log, &input());
    findings.extend(rest);
    if named(&findings).len() < 2 {
        // Asked once more this pass, and left for the next if it failed again.
        later(&mut c, &mut log, HOUR_MS);
        findings.extend(self_check(&mut c, &log, &input()).0);
    }
    assert_eq!(named(&findings), [ALICE_TABLET, ALICE_OTHER], "{last}");
}

// ---- Removed devices vouch for nothing (docs/transparency.md §Your own account,
// "What comes after")

/// Phone P (this device) and laptop L, which P approved.
fn with_laptop() -> (KtLog, Value) {
    let log = log_of(vec![
        entry(ALICE, 1, ALICE_PHONE),
        entry(ALICE, 7, ALICE_LAPTOP),
    ]);
    let rows = with_devices(json!([
        {"deviceId": ALICE_PHONE, "platform": "ios"},
        {"deviceId": ALICE_LAPTOP, "approvedByDeviceId": ALICE_PHONE,
         "approvalSignature": approval(1, ALICE_LAPTOP, 7), "platform": "mac"},
    ]));
    (log, rows)
}

/// P removes L, and the server never logs the removal: the first check
/// after it waits for the log to catch up, and a check a day later names L.
#[test]
fn a_removed_device_left_in_the_log_is_named_a_day_later() {
    let (mut log, rows) = with_laptop();
    let mut c = alice();
    assert!(checks(&mut c, &log, &rows).is_empty());
    c.forget_own_device_with_key(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    later(&mut c, &mut log, HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &rows);
    assert!(findings.is_empty(), "{findings:?} {last}");
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &rows);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{last}");
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
}

/// The log records L's removal, then the server lists L again and removes
/// it again, both between two checks: the version that lists it again is
/// not the latest, and L is named all the same, at once.
#[test]
fn a_removed_device_listed_again_between_two_checks_is_named() {
    let (mut log, rows) = with_laptop();
    let mut c = alice();
    assert!(checks(&mut c, &log, &rows).is_empty());
    c.forget_own_device_with_key(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    let mut revoked = rows.clone();
    revoked["devices"][1]["revoked"] = json!(true);
    let phone_only = || set(vec![entry(ALICE, 1, ALICE_PHONE)]);
    log.put_account(ALICE, account_key(ALICE), phone_only());
    later(&mut c, &mut log, HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &revoked);
    assert!(findings.is_empty(), "{findings:?} {last}");
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.put_account(ALICE, account_key(ALICE), phone_only());
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &revoked);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{last}");
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
}

/// The server logs L again in a new version after its removal, its revoked
/// row still carrying P's approval: the approval no longer recognizes it in
/// the latest set.
#[test]
fn a_removed_device_logged_again_is_named_a_day_later() {
    let (mut log, rows) = with_laptop();
    let mut c = alice();
    assert!(checks(&mut c, &log, &rows).is_empty());
    c.forget_own_device_with_key(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    let mut revoked = rows.clone();
    revoked["devices"][1]["revoked"] = json!(true);
    later(&mut c, &mut log, HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &revoked);
    assert!(findings.is_empty(), "{findings:?} {last}");
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &revoked);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{last}");
    assert_eq!(findings[0]["deviceId"], ALICE_LAPTOP);
}

/// A tablet the removed laptop approved after its removal, logged while the
/// laptop is still listed: a removed device approves nobody, so the tablet
/// is named at once.
#[test]
fn a_device_a_removed_device_approved_is_named_at_once() {
    let (mut log, rows) = with_laptop();
    let mut c = alice();
    assert!(checks(&mut c, &log, &rows).is_empty());
    c.forget_own_device_with_key(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
            entry(ALICE, 5, ALICE_TABLET),
        ]),
    );
    let mut rows = rows;
    rows["devices"].as_array_mut().unwrap().push(json!(
        {"deviceId": ALICE_TABLET, "approvedByDeviceId": ALICE_LAPTOP,
         "approvalSignature": approval(7, ALICE_TABLET, 5), "platform": "ios"}
    ));
    later(&mut c, &mut log, HOUR_MS);
    let (findings, last) = self_check(&mut c, &log, &rows);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{last}");
    assert_eq!(findings[0]["deviceId"], ALICE_TABLET);
}

/// The same removed laptop under a gated log: the owner's signed search
/// still returns the full set, so it is named there too.
#[test]
fn a_removed_device_is_named_under_the_gate() {
    let mut log = KtLog::new().gated();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![
            entry(ALICE, 1, ALICE_PHONE),
            entry(ALICE, 7, ALICE_LAPTOP),
        ]),
    );
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    let (_, rows) = with_laptop();
    let mut c = alice();
    assert!(checks(&mut c, &log, &rows).is_empty());
    c.forget_own_device_with_key(ALICE_LAPTOP, &kt_support::device_key(7))
        .unwrap();
    later(&mut c, &mut log, HOUR_MS);
    assert!(self_check(&mut c, &log, &rows).0.is_empty());
    later(&mut c, &mut log, DAY_MS);
    let (findings, last) = self_check(&mut c, &log, &rows);
    assert_eq!(kinds(&findings), ["unrecognized_device"], "{last}");
}

// ---- A check that cannot finish (docs/transparency.md §Your own account)

fn stale(head: &Value) -> bool {
    head["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["kind"] == "log_fault" && f["reason"] == "owner_check_stale")
}

/// A ready device whose self-checks stop getting answers while heads still
/// verify: two days on, every head says so; a pass that verifies ends it.
#[test]
fn a_self_check_that_cannot_finish_for_two_days_is_a_log_fault() {
    let mut log = honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    // Every self-check request fails in transport from here: none applied.
    let head = later(&mut c, &mut log, DAY_MS);
    assert!(!stale(&head), "{head}");
    let head = later(&mut c, &mut log, DAY_MS);
    assert!(stale(&head), "{head}");
    assert_eq!(head["outcome"], "ok", "the head itself verified");
    let head = later(&mut c, &mut log, DAY_MS);
    assert!(stale(&head), "a day later, the second of a run: {head}");
    // A pass that verifies ends it; two days later it counts again.
    assert!(self_check(&mut c, &log, &input()).0.is_empty());
    let head = kt_support::head(&mut c, &log);
    assert!(!stale(&head), "{head}");
    let head = later(&mut c, &mut log, DAY_MS);
    assert!(!stale(&head), "{head}");
    let head = later(&mut c, &mut log, DAY_MS);
    assert!(stale(&head), "{head}");
}

/// A device that verified its own proof, whose account label the server
/// keeps from its self-check: not ready, and named all the same.
#[test]
fn a_device_holding_its_own_proof_and_never_ready_is_a_log_fault() {
    let mut log = honest();
    log.withhold(KtOp::OwnerInit, account_label(ALICE));
    let mut c = alice();
    head(&mut c, &log);
    let request = c.kt_proof_request().unwrap();
    let proof = json(&c.kt_apply_proof(&request, &log.answer(&request)).unwrap());
    assert_eq!(proof["outcome"], "ok", "{proof}");
    let (_, last) = self_check(&mut c, &log, &input());
    assert_eq!(last["ready"], false);
    let mut seen = false;
    for _ in 0..3 {
        let head = later(&mut c, &mut log, DAY_MS);
        let (_, last) = self_check(&mut c, &log, &input());
        assert_eq!(last["ready"], false);
        seen |= stale(&head);
    }
    assert!(seen);
}

/// A device that verified its own proof keeps that evidence when a later
/// proof answer leaves this device out: the server cannot take the alarm
/// back by answering one proof without a bundle.
#[test]
fn evidence_of_its_own_proof_outlives_the_proof() {
    let mut log = honest();
    log.withhold(KtOp::OwnerInit, account_label(ALICE));
    let mut c = alice();
    head(&mut c, &log);
    let request = c.kt_proof_request().unwrap();
    let proof = json(&c.kt_apply_proof(&request, &log.answer(&request)).unwrap());
    assert_eq!(proof["outcome"], "ok", "{proof}");
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 7, ALICE_LAPTOP)]),
    );
    later(&mut c, &mut log, HOUR_MS);
    let request = c.kt_proof_request().unwrap();
    let proof = json(&c.kt_apply_proof(&request, &log.answer(&request)).unwrap());
    assert_eq!(proof["outcome"], "not_in_set", "{proof}");
    let mut seen = false;
    for _ in 0..3 {
        let head = later(&mut c, &mut log, DAY_MS);
        self_check(&mut c, &log, &input());
        seen |= stale(&head);
    }
    assert!(seen);
}

/// The server says this device is not live while it still answers it, and
/// refuses its own account label: nothing is said from the refusals, but
/// nothing verifies either, and two days on a head says so.
#[test]
fn refusals_while_the_server_calls_this_device_not_live_go_stale() {
    let mut log = gated_honest();
    let mut c = alice();
    assert!(checks(&mut c, &log, &input()).is_empty());
    log.withhold(KtOp::Search, account_label(ALICE));
    two_strangers(&mut log);
    let mut gone = input();
    gone["serverListsSelfLive"] = json!(false);
    let head = later(&mut c, &mut log, DAY_MS);
    assert!(!stale(&head), "{head}");
    let (findings, last) = self_check(&mut c, &log, &gone);
    assert!(findings.is_empty(), "{findings:?} {last}");
    let head = later(&mut c, &mut log, DAY_MS);
    assert!(stale(&head), "{head}");
}

/// A log that does not hold this account (empty of it, or the backfill not
/// there yet): no evidence, and nothing said however long it lasts.
#[test]
fn a_device_with_no_evidence_of_its_account_says_nothing() {
    let mut log = KtLog::new();
    log.put_handle("alice", Some(ALICE));
    log.settle(60 * 60 * 1000);
    let mut c = alice();
    head(&mut c, &log);
    let (_, last) = self_check(&mut c, &log, &input());
    assert_eq!(last["ready"], false);
    for _ in 0..4 {
        let head = later(&mut c, &mut log, DAY_MS);
        assert!(head["findings"].as_array().unwrap().is_empty(), "{head}");
        self_check(&mut c, &log, &input());
    }
}

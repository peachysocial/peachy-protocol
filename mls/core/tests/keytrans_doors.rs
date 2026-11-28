// SPDX-License-Identifier: MIT
//! KEY TRANSPARENCY AT THE CORE'S DOORS (docs/transparency.md §What a client checks).
//!
//! The pinned set a build carries, the head, a contact's proof and the
//! sessionless search, the status a seat gets, and the doors that seat
//! people: in `Compare` every MLS door does exactly what it does in `Off`
//! (the same results, refusals and pins), `Require` refuses only the proven
//! mismatch of docs/transparency.md §Require and seats everything else
//! unverified, and a received commit never refuses in any mode.

#![cfg(all(feature = "development-keys", feature = "test-issuer"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use kt_support::{account_key, device_key, entry, head, hex, json, set, KtLog};
use peachy_keytrans::profile::rpc::{KtGate, KtQuery, KtRequest, KtResponse};
use peachy_keytrans::verify::{AuditorKey, Verifier};
use peachy_mls_core::keytrans::{
    pinned_kt_config, KtConfig, KtMode, KT_DEVELOPMENT, KT_PRODUCTION,
};
use peachy_mls_core::{Client, CredentialRejection, Error};
use support::{client, issuer};

const G: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-00000000c1c1";
const ALICE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const ALICE_PHONE: &str = "aaaaaaaa-1111-4111-8111-0000000000a1";
const BOB: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
const BOB_PHONE: &str = "bbbbbbbb-1111-4111-8111-0000000000b2";
const CAROL: &str = "cccccccc-0000-4000-8000-0000000000c3";
const CAROL_PHONE: &str = "cccccccc-1111-4111-8111-0000000000c3";
const DAVE: &str = "dddddddd-0000-4000-8000-0000000000d4";
const DAVE_PHONE: &str = "dddddddd-1111-4111-8111-0000000000d4";

/// A log holding Alice's, Bob's and Carol's accounts, each with its one
/// device (tags 1, 2, 3); Dave (tag 4) is not in it.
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
    log.settle(60 * 60 * 1000);
    log
}

fn people() -> (Client, Client, Client, Client) {
    let s = issuer();
    (
        client(&s, 1, ALICE, ALICE_PHONE),
        client(&s, 2, BOB, BOB_PHONE),
        client(&s, 3, CAROL, CAROL_PHONE),
        client(&s, 4, DAVE, DAVE_PHONE),
    )
}

fn status(c: &Client, actor: &str, tag: u8, device: &str) -> String {
    json(&c.kt_status(actor, &account_key(actor), device, &device_key(tag)))["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn on(c: &mut Client, mode: KtMode) {
    c.set_kt_mode(mode, KT_DEVELOPMENT).unwrap();
}

#[test]
fn off_is_the_default_and_its_doors_refuse() {
    let (mut alice, ..) = people();
    assert_eq!(alice.kt_mode(), KtMode::Off, "the default");
    assert!(matches!(
        alice.kt_head_request(),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        alice.kt_receive_proof(b"anything"),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(alice.kt_own_proof().unwrap(), Vec::<u8>::new());
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "not_ready");
    assert_eq!(
        json(&alice.kt_pending_checks().unwrap()),
        serde_json::json!({"fetch": [], "notices": []})
    );
    assert!(alice.set_kt_mode(KtMode::Compare, "staging").is_err());
    on(&mut alice, KtMode::Compare);
    assert_eq!(alice.kt_mode(), KtMode::Compare);
    on(&mut alice, KtMode::Off);
    assert!(matches!(
        alice.kt_head_request(),
        Err(Error::Unsupported(_))
    ));
}

/// The production set is pinned: a production build runs the mode it asks
/// for, against production's own records, apart from development's.
#[test]
fn production_runs_against_its_own_records() {
    let (mut alice, ..) = people();
    alice.set_kt_mode(KtMode::Compare, KT_PRODUCTION).unwrap();
    assert_eq!(alice.kt_mode(), KtMode::Compare);
    assert!(alice.kt_head_request().is_ok());
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "not_ready");
    // The attested auditor's key is read live, so it is taken, pending: the
    // next request checks it is logged under `k`, a public label.
    assert_eq!(alice.kt_auditor_check_request().unwrap(), Vec::<u8>::new());
    alice.kt_accept_auditor_key(&device_key(1)).unwrap();
    let check = KtRequest::from_bytes(&alice.kt_auditor_check_request().unwrap()).unwrap();
    let KtQuery::Search { request, .. } = &check.query else {
        panic!("a search");
    };
    let mut label = vec![0x6b];
    label.extend_from_slice(&device_key(1));
    assert_eq!(request.label, label);
    assert_eq!(check.gate, KtGate::None);
    assert!(alice.kt_accept_auditor_key(&[1; 31]).is_err());
    // Development's records are not production's.
    on(&mut alice, KtMode::Compare);
    assert!(
        alice.kt_accept_auditor_key(&device_key(1)).is_err(),
        "development pins its auditor"
    );
    assert_eq!(alice.kt_auditor_check_request().unwrap(), Vec::<u8>::new());
}

/// Development's set with its auditor attested instead of pinned: the
/// production shape, over a log whose seeds the test holds.
fn attested(c: &mut Client) {
    let pinned = pinned_kt_config(KT_DEVELOPMENT).unwrap().unwrap();
    let mut deployment = pinned.verifier.deployment().clone();
    deployment.auditors[0].key = AuditorKey::Live;
    let config = KtConfig {
        verifier: Verifier::new(deployment).unwrap(),
        ..pinned
    };
    c.set_kt_config_for_tests(KtMode::Compare, config);
}

/// The auditor check, one request and answer.
fn auditor_check(c: &mut Client, log: &KtLog) -> serde_json::Value {
    let request = c.kt_auditor_check_request().unwrap();
    assert!(!request.is_empty(), "a key is pending");
    json(
        &c.kt_apply_auditor_check(&request, &log.answer(&request))
            .unwrap(),
    )
}

/// An attested auditor key no `k` entry logs is never trusted: heads keep
/// asking for a key, and the check drops it
/// (docs/transparency.md §The auditor, §Tree heads).
#[test]
fn an_auditor_key_missing_from_k_is_never_trusted() {
    let log = world();
    let (mut alice, ..) = people();
    attested(&mut alice);
    assert_eq!(head(&mut alice, &log)["outcome"], "need_auditor_key");
    alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
    // Pending: no head is verified with it yet.
    assert_eq!(head(&mut alice, &log)["outcome"], "need_auditor_key");
    assert_eq!(
        auditor_check(&mut alice, &log),
        serde_json::json!({"outcome": "not_in_log"})
    );
    assert_eq!(alice.kt_auditor_check_request().unwrap(), Vec::<u8>::new());
    assert_eq!(head(&mut alice, &log)["outcome"], "need_auditor_key");
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "not_ready");
}

/// A logged instance is accepted with the start position its entry names
/// (here 1, under which the auditor signs, so the constant 0 would not
/// verify), and heads then verify.
#[test]
fn an_auditor_key_logged_under_k_is_accepted_at_its_start() {
    let mut log = KtLog::with_auditor_start(1);
    log.put_auditor_instance(1);
    log.put_account(BOB, account_key(BOB), set(vec![entry(BOB, 2, BOB_PHONE)]));
    log.settle(60 * 60 * 1000);
    let (mut alice, ..) = people();
    attested(&mut alice);
    alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
    assert_eq!(head(&mut alice, &log)["outcome"], "need_auditor_key");
    assert_eq!(
        auditor_check(&mut alice, &log),
        serde_json::json!({"outcome": "ok", "rechecked": 0})
    );
    assert_eq!(alice.kt_auditor_check_request().unwrap(), Vec::<u8>::new());
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "unverified");
    // Accepting it again changes nothing.
    alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
    assert_eq!(alice.kt_auditor_check_request().unwrap(), Vec::<u8>::new());
}

/// An instance whose logged start is not the one its heads are signed under
/// does not verify: the key stays pending and nothing is trusted.
#[test]
fn an_auditor_instance_with_another_start_is_not_accepted() {
    let mut log = KtLog::with_auditor_start(1);
    log.put_auditor_instance(0);
    log.settle(60 * 60 * 1000);
    let (mut alice, ..) = people();
    attested(&mut alice);
    alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
    assert_eq!(
        auditor_check(&mut alice, &log),
        serde_json::json!({"outcome": "not_ready"})
    );
    assert_eq!(head(&mut alice, &log)["outcome"], "need_auditor_key");
}

#[test]
fn a_log_with_no_entry_leaves_the_client_not_ready() {
    let (mut alice, ..) = people();
    on(&mut alice, KtMode::Compare);
    let request = alice.kt_head_request().unwrap();
    let answer = KtResponse::no_log().to_bytes().unwrap();
    let out = json(&alice.kt_apply_head(&request, &answer).unwrap());
    assert_eq!(
        out,
        serde_json::json!({
            "outcome": "not_ready",
            "ready": false,
            "findings": [],
            // The set it was judged under, and each slot, by id: none fresh
            // before a first head.
            "auditorSet": 1,
            "auditors": [{"id": "fixture", "fresh": false}],
        })
    );
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "not_ready");
    // Bytes that are not the log's answer are refused, not judged.
    assert!(alice.kt_apply_head(&request, b"\x00\x00\x00\x01").is_err());
    // Not ready leaves nothing behind, however often it is said.
    for _ in 0..3 {
        alice.kt_apply_head(&request, &answer).unwrap();
    }
    assert_eq!(json(&alice.kt_evidence().unwrap()), serde_json::json!([]));
}

/// `no_log` is the not-ready state only for a client that has never verified
/// a head. A log never empties, so after one the same answer is a fault: a
/// server cannot freeze a client's view by claiming it has no log yet.
#[test]
fn no_log_after_a_verified_head_is_a_log_fault() {
    let log = world();
    let (mut alice, bob, ..) = people();
    on(&mut alice, KtMode::Require);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    alice
        .kt_receive_proof(&log.bundle(BOB, device_key(2)))
        .unwrap();

    let request = alice.kt_head_request().unwrap();
    let answer = KtResponse::no_log().to_bytes().unwrap();
    let out = json(&alice.kt_apply_head(&request, &answer).unwrap());
    assert_eq!(out["outcome"], "log_fault", "{out}");
    // Not a finding yet: this device has not verified its own account.
    assert_eq!(out["findings"], serde_json::json!([]));
    let evidence = json(&alice.kt_evidence().unwrap());
    assert_eq!(evidence.as_array().unwrap().len(), 1);
    assert_eq!(evidence[0]["rpc"], "distinguished");
    // What was verified stays verified, and a fault holds no seat: the
    // add goes in under Require.
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "verified");
    alice.create_group(G).unwrap();
    alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    // The log's next real head clears it.
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
}

#[test]
fn a_contacts_proof_verifies_offline_and_sets_its_status() {
    let log = world();
    let (mut alice, mut bob, ..) = people();
    on(&mut alice, KtMode::Compare);
    on(&mut bob, KtMode::Compare);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "unverified");

    // Bob fetches and keeps his own proof.
    assert_eq!(head(&mut bob, &log)["outcome"], "ok");
    assert!(bob.kt_own_proof().unwrap().is_empty());
    let ask = bob.kt_proof_request().unwrap();
    let out = json(&bob.kt_apply_proof(&ask, &log.answer(&ask)).unwrap());
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(out["provisional"], false);
    let own = bob.kt_own_proof().unwrap();
    assert!(!own.is_empty());

    // Alice checks it, offline.
    let got = json(&alice.kt_receive_proof(&own).unwrap());
    assert_eq!(got["outcome"], "verified", "{got}");
    assert_eq!(got["actorId"], BOB);
    assert_eq!(got["deviceId"], BOB_PHONE);
    let shown = json(&alice.kt_status(BOB, &account_key(BOB), BOB_PHONE, &device_key(2)));
    assert_eq!(shown["state"], "verified");
    assert!(shown["checkedAtMs"].as_u64().is_some());
    // Another account key, with no proof it was ever Bob's, or another
    // device: unverified, never a mismatch.
    assert_eq!(
        json(&alice.kt_status(BOB, &[9; 32], BOB_PHONE, &device_key(2)))["state"],
        "unverified"
    );
    assert_eq!(status(&alice, BOB, 9, BOB_PHONE), "unverified");

    // A proof set carries it the same way; bytes that are no set are none.
    let set = log.proof_set(&[log.bundle_struct(CAROL, device_key(3))]);
    let got = json(&alice.kt_receive_proof_set(&set).unwrap());
    assert_eq!(got[0]["outcome"], "verified", "{got}");
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "verified");
    assert_eq!(alice.kt_receive_proof_set(b"junk").unwrap(), "[]");
    assert_eq!(
        json(&alice.kt_receive_proof(b"junk").unwrap())["outcome"],
        "missing"
    );
}

/// Asked of a log that gates as production does: a key or an actor the
/// label held at neither its current version nor the one before shuts the
/// gate (`not_found`); one it held a version back opens it, and the
/// current value shows it moved (`not_in_log`).
#[test]
fn a_search_stands_in_for_a_missing_proof() {
    let mut log = world().gated();
    // Carol moves to a new account key; "bob" passes from Carol to Bob.
    log.put_account(CAROL, [0x5c; 32], set(vec![entry(CAROL, 3, CAROL_PHONE)]));
    log.put_handle("bob", Some(CAROL));
    log.put_handle("bob", Some(BOB));
    log.settle(0);
    let (mut alice, ..) = people();
    on(&mut alice, KtMode::Compare);
    head(&mut alice, &log);

    let search = |alice: &mut Client, log: &KtLog, label: serde_json::Value| {
        let request = alice.kt_search_request(&label.to_string()).unwrap();
        json(
            &alice
                .kt_apply_search(&request, &log.answer(&request))
                .unwrap(),
        )
    };
    let account = |device: u8| {
        serde_json::json!({
            "kind": "account", "actorId": BOB,
            "accountKey": hex(&account_key(BOB)), "deviceKey": hex(&device_key(device)),
        })
    };
    assert_eq!(search(&mut alice, &log, account(2))["outcome"], "verified");
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "verified");
    // A device the set does not hold: not published, which is no mismatch.
    let out = search(&mut alice, &log, account(9));
    assert_eq!(out["outcome"], "unpublished", "{out}");
    assert_eq!(
        json(&alice.kt_status(BOB, &account_key(BOB), "some-device", &device_key(9))),
        serde_json::json!({"state": "unverified", "unpublished": true})
    );
    // Another account key than the leaf's, one the log never held for Bob:
    // the gate shuts, and the answer says nothing.
    let by_key = |actor: &str, key: &[u8; 32]| {
        serde_json::json!({
            "kind": "account", "actorId": actor, "accountKey": hex(key),
        })
    };
    assert_eq!(
        search(&mut alice, &log, by_key(BOB, &[7; 32]))["outcome"],
        "not_found"
    );
    // Carol's key from before she moved: held a version back. A search
    // answers from the current head, so the search reads `not_in_log`; but
    // the head alone does not prove her old key was ever hers, so a door
    // reads it as unverified, never a mismatch (docs/transparency.md
    // §Require).
    assert_eq!(
        search(&mut alice, &log, by_key(CAROL, &account_key(CAROL)))["outcome"],
        "not_in_log"
    );
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "unverified");
    // A handle, with the actor the server answered.
    let handle =
        |actor: &str| serde_json::json!({"kind": "handle", "handle": "bob", "actorId": actor});
    assert_eq!(search(&mut alice, &log, handle(BOB))["outcome"], "verified");
    assert_eq!(
        search(&mut alice, &log, handle(CAROL))["outcome"],
        "not_in_log",
        "held it a version back"
    );
    assert_eq!(
        search(&mut alice, &log, handle(DAVE))["outcome"],
        "not_found",
        "never held it"
    );
    // Nobody in the log.
    let nobody = serde_json::json!({"kind": "handle", "handle": "nobody", "actorId": BOB});
    assert_eq!(search(&mut alice, &log, nobody)["outcome"], "not_found");
    // A fixed-version search below the version this device holds: the
    // value there held the gate's key, so the newest replaced it. Kept as
    // replaced, and the next door refuses it; Carol's device is not folded
    // into the newer record.
    assert_eq!(
        search(&mut alice, &log, by_key(CAROL, &[0x5c; 32]))["outcome"],
        "verified"
    );
    let old = serde_json::json!({
        "kind": "account", "actorId": CAROL, "accountKey": hex(&account_key(CAROL)),
        "deviceKey": hex(&device_key(9)), "version": 0,
    });
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "unverified");
    let out = search(&mut alice, &log, old.clone());
    assert_eq!(out["outcome"], "not_in_log", "{out}");
    assert_eq!(out["version"], 0);
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "not_in_log");
    // Asked again, the same proof, the same answer.
    assert_eq!(search(&mut alice, &log, old)["outcome"], "not_in_log");
    assert_eq!(
        json(&alice.kt_status(CAROL, &[0x5c; 32], "some-device", &device_key(9))),
        serde_json::json!({"state": "unverified"})
    );
}

/// Off and Compare: every seating door gives the same answer, the same
/// refusals and the same pins, whatever the log says (here: Dave is not in
/// it at all, and nobody's proof was received).
#[test]
fn compare_changes_no_mls_outcome() {
    let log = world();
    let mut seen = Vec::new();
    for mode in [KtMode::Off, KtMode::Compare] {
        let (mut alice, mut bob, carol, dave) = people();
        on(&mut alice, mode);
        on(&mut bob, mode);
        if mode == KtMode::Compare {
            head(&mut alice, &log);
            head(&mut bob, &log);
        }
        // Founding: nobody is named.
        alice.create_group(G).unwrap();
        let packages = vec![
            bob.generate_key_package().unwrap(),
            dave.generate_key_package().unwrap(),
        ];
        let refused = alice.founding_refusals(G, &packages).unwrap();
        // Adding: an unverified key and a key not in the log go in.
        let bundle = alice
            .add_members(G, &[bob.generate_key_package().unwrap()])
            .unwrap();
        alice.merge_pending_commit(G).unwrap();
        bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
        let pinned_bob = bob.observe_account_keys(G).unwrap();
        let bundle2 = alice
            .add_member(G, &dave.generate_key_package().unwrap())
            .unwrap();
        alice.merge_pending_commit(G).unwrap();
        bob.process_commit(G, &bundle2.commit).unwrap();
        let pinned_alice = alice.observe_account_keys(G).unwrap();
        let _ = carol;
        seen.push((
            refused,
            bundle.commit.len(),
            bundle2.commit.len(),
            pinned_bob,
            pinned_alice,
            alice.roster(G).unwrap().len(),
        ));
    }
    assert_eq!(seen[0], seen[1]);
}

/// A client of `actor` whose account identity key is derived from
/// `account` (a started-over account), its credential issued a minute ago.
fn started_over(tag: u8, actor: &str, device: &str, account: &[u8; 32]) -> Client {
    use peachy_mls_core::issuer::device_key_pair;
    use peachy_mls_core::{account_identity_public_key, ClientConfig, FixedClock, PeachyStorage};
    let server = issuer();
    let seed = support::device_seed(tag);
    let (_, public) = device_key_pair(&seed);
    let issued = support::NOW - 60;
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
    config.clock = Some(Box::new(FixedClock(support::NOW)));
    Client::new(config).unwrap()
}

fn not_in_log<T: std::fmt::Debug>(r: peachy_mls_core::Result<T>) -> bool {
    matches!(
        r,
        Err(Error::CredentialRejected(CredentialRejection::NotInLog))
    )
}

/// The account search a door's record comes from: `actor` under `key`.
fn search_account(c: &mut Client, log: &KtLog, actor: &str, key: &[u8; 32], device: Option<u8>) {
    let mut ask = serde_json::json!({"kind": "account", "actorId": actor, "accountKey": hex(key)});
    if let Some(tag) = device {
        ask["deviceKey"] = hex(&device_key(tag)).into();
    }
    let request = c.kt_search_request(&ask.to_string()).unwrap();
    c.kt_apply_search(&request, &log.answer(&request)).unwrap();
}

/// Require seats every key it cannot check, at the adder, the founder and
/// the joiner: one case per row of docs/transparency.md §Require,
/// "What is never a mismatch".
#[test]
fn require_seats_every_key_it_cannot_check() {
    let mut log = world();
    // Dave is logged without the device that joins; Carol's device is
    // logged under a certificate her account key never made.
    log.put_account(
        DAVE,
        account_key(DAVE),
        set(vec![entry(DAVE, 5, "other-device")]),
    );
    let mut forged = entry(CAROL, 3, CAROL_PHONE);
    forged.account_sig = entry(BOB, 3, CAROL_PHONE).account_sig;
    log.put_account(CAROL, account_key(CAROL), set(vec![forged]));
    // Bob's account moved to a key Alice never held; nothing shows his
    // first key was ever his on her device.
    log.put_account(BOB, [0x5b; 32], set(vec![]));
    log.settle(0);
    let (mut alice, mut bob, carol, dave) = people();
    on(&mut alice, KtMode::Require);
    on(&mut bob, KtMode::Require);

    // Not ready (no head yet): the adder and the founder seat.
    alice.create_group(G).unwrap();
    let packages = |b: &Client, c: &Client, d: &Client| {
        vec![
            b.generate_key_package().unwrap(),
            c.generate_key_package().unwrap(),
            d.generate_key_package().unwrap(),
        ]
    };
    assert_eq!(
        alice
            .founding_refusals(G, &packages(&bob, &carol, &dave))
            .unwrap(),
        Vec::<u32>::new()
    );
    alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.clear_pending_commit(G).unwrap();

    // Ready, with records that prove nothing: another key with no earlier
    // proof (Bob), a certificate that does not verify (Carol), a device the
    // set leaves out (Dave), and nobody at all (Bob before the search).
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "unverified");
    search_account(&mut alice, &log, BOB, &[0x5b; 32], None);
    search_account(&mut alice, &log, CAROL, &account_key(CAROL), Some(3));
    search_account(&mut alice, &log, DAVE, &account_key(DAVE), Some(4));
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "unverified");
    for (actor, tag, device) in [(CAROL, 3, CAROL_PHONE), (DAVE, 4, DAVE_PHONE)] {
        assert_eq!(
            json(&alice.kt_status(actor, &account_key(actor), device, &device_key(tag))),
            serde_json::json!({"state": "unverified", "unpublished": true}),
            "{actor}"
        );
    }
    assert_eq!(
        alice
            .founding_refusals(G, &packages(&bob, &carol, &dave))
            .unwrap(),
        Vec::<u32>::new()
    );
    let bundle = alice
        .add_members(G, &packages(&bob, &carol, &dave))
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    assert_eq!(alice.roster(G).unwrap().len(), 4);

    // The joiner: on Bob's device, which has no head yet, the committer is
    // not ready; on his laptop, which has one, Alice's leaf has no record.
    // The Welcome opens either way.
    bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    let mut laptop = client(&issuer(), 7, BOB, "bob-laptop");
    on(&mut laptop, KtMode::Require);
    assert_eq!(head(&mut laptop, &log)["outcome"], "ok");
    let more = alice
        .add_member(G, &laptop.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    laptop.join_from_welcome(&more.welcome.unwrap()).unwrap();
}

/// Require refuses the proven mismatch: a closed account, or a key replaced
/// after this device verified it. At the adder and the founder the package
/// is refused; at the joiner a Welcome whose committer is one is refused
/// before anything is stored, and a mismatched leaf the committer seated is
/// no reason to refuse.
#[test]
fn require_refuses_a_proven_mismatch() {
    let mut log = world();
    let (mut alice, mut bob, carol, dave) = people();
    for c in [&mut alice, &mut bob] {
        on(c, KtMode::Require);
        assert_eq!(head(c, &log)["outcome"], "ok");
    }
    // Alice verifies Carol's and Bob's keys while they are current.
    alice
        .kt_receive_proof(&log.bundle(CAROL, device_key(3)))
        .unwrap();
    alice
        .kt_receive_proof(&log.bundle(BOB, device_key(2)))
        .unwrap();
    bob.kt_receive_proof(&log.bundle(ALICE, device_key(1)))
        .unwrap();
    // Carol closes her account; Bob starts over under a new key; Alice
    // starts over too, which Bob learns.
    let bob_new_key = peachy_mls_core::account_identity_public_key(&[0x5b; 32]).unwrap();
    log.close_account(CAROL);
    log.put_account(BOB, bob_new_key, set(vec![]));
    log.put_account(ALICE, [0x5a; 32], set(vec![]));
    log.settle(0);
    for c in [&mut alice, &mut bob] {
        assert_eq!(head(c, &log)["outcome"], "ok");
    }
    search_account(&mut alice, &log, CAROL, &account_key(CAROL), None);
    search_account(&mut alice, &log, BOB, &bob_new_key, None);
    search_account(&mut bob, &log, ALICE, &[0x5a; 32], None);
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "not_in_log");
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "not_in_log");

    // The adder and the founder.
    alice.create_group(G).unwrap();
    assert!(not_in_log(
        alice.add_member(G, &carol.generate_key_package().unwrap())
    ));
    assert!(not_in_log(
        alice.add_members(G, &[bob.generate_key_package().unwrap()])
    ));
    let packages = vec![
        dave.generate_key_package().unwrap(),
        carol.generate_key_package().unwrap(),
        bob.generate_key_package().unwrap(),
    ];
    assert_eq!(alice.founding_refusals(G, &packages).unwrap(), vec![1, 2]);
    // Bob's new key, the one the log now holds, is no mismatch: seated,
    // unverified (no proof covers that device).
    let mut bob_new = started_over(6, BOB, "bob-new-phone", &[0x5b; 32]);
    alice
        .add_member(G, &bob_new.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    on(&mut bob_new, KtMode::Require);

    // The joiner: Alice's old device commits a Welcome to Bob, who holds
    // proof her key was replaced. Refused, and no group is stored.
    let mut alice_old = client(&issuer(), 1, ALICE, ALICE_PHONE);
    alice_old.create_group(b"g-old").unwrap();
    let bundle = alice_old
        .add_member(b"g-old", &bob.generate_key_package().unwrap())
        .unwrap();
    alice_old.merge_pending_commit(b"g-old").unwrap();
    let err = bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap_err();
    assert!(
        matches!(
            err,
            Error::CredentialRejected(CredentialRejection::NotInLog)
        ),
        "{err:?}"
    );
    assert!(bob.roster(b"g-old").is_err(), "nothing was stored");

    // A mismatched leaf the committer seated is not the joiner's to judge:
    // Dave (no key transparency) seats Alice's old device, then Bob, and
    // Bob joins.
    let mut dave = dave;
    dave.create_group(b"g-dave").unwrap();
    let mut alice_old2 = client(&issuer(), 1, ALICE, ALICE_PHONE);
    let first = dave
        .add_member(b"g-dave", &alice_old2.generate_key_package().unwrap())
        .unwrap();
    dave.merge_pending_commit(b"g-dave").unwrap();
    alice_old2
        .join_from_welcome(&first.welcome.unwrap())
        .unwrap();
    let second = dave
        .add_member(b"g-dave", &bob.generate_key_package().unwrap())
        .unwrap();
    dave.merge_pending_commit(b"g-dave").unwrap();
    bob.join_from_welcome(&second.welcome.unwrap()).unwrap();
    assert_eq!(bob.roster(b"g-dave").unwrap().len(), 3);
}

/// A recorded mismatch read while this device's view is at fault is
/// unverified, and seats; the view coming good refuses it again.
#[test]
fn a_recorded_mismatch_with_a_fault_seats() {
    let mut log = world();
    let (mut alice, bob, ..) = people();
    on(&mut alice, KtMode::Require);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    alice
        .kt_receive_proof(&log.bundle(BOB, device_key(2)))
        .unwrap();
    log.put_account(BOB, [0x5b; 32], set(vec![]));
    log.settle(0);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    search_account(&mut alice, &log, BOB, &[0x5b; 32], None);
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "not_in_log");
    // A head that says no_log after a verified one is a fault.
    let request = alice.kt_head_request().unwrap();
    let answer = KtResponse::no_log().to_bytes().unwrap();
    assert_eq!(
        json(&alice.kt_apply_head(&request, &answer).unwrap())["outcome"],
        "log_fault"
    );
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "unverified");
    alice.create_group(G).unwrap();
    alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.clear_pending_commit(G).unwrap();
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert!(not_in_log(
        alice.add_member(G, &bob.generate_key_package().unwrap())
    ));
}

/// Pins are the same in every mode: a pinned person's new key, unverified
/// under Require, draws "security code changed" exactly as in Compare.
#[test]
fn pins_fire_under_require_as_in_compare() {
    let log = world();
    let mut seen = Vec::new();
    for mode in [KtMode::Compare, KtMode::Require] {
        let (mut alice, mut bob, ..) = people();
        on(&mut alice, mode);
        assert_eq!(head(&mut alice, &log)["outcome"], "ok");
        alice.create_group(G).unwrap();
        let bundle = alice
            .add_member(G, &bob.generate_key_package().unwrap())
            .unwrap();
        alice.merge_pending_commit(G).unwrap();
        bob.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
        // First sight pins Bob's key, verified or not.
        let first = alice.observe_account_keys(G).unwrap();
        // Bob comes back under a key the log never verified, in another
        // conversation.
        let bob_new = started_over(6, BOB, "bob-new-phone", &[0x5b; 32]);
        alice.create_group(b"g-2").unwrap();
        alice
            .add_member(b"g-2", &bob_new.generate_key_package().unwrap())
            .unwrap();
        alice.merge_pending_commit(b"g-2").unwrap();
        let changed = alice.observe_account_keys(b"g-2").unwrap();
        assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "unverified");
        seen.push((first, changed));
    }
    assert_eq!(seen[0], seen[1], "Require pins exactly as Compare");
    assert_eq!(seen[1].1, vec![BOB.to_string()], "the change notice fires");
}

/// A received commit never refuses, in any mode: Carol, in Require, takes
/// Alice's commit adding Dave, whom no log holds. The pending checks then
/// ask for Dave.
#[test]
fn a_received_commit_never_refuses() {
    let log = world();
    let (mut alice, mut bob, mut carol, dave) = people();
    alice.create_group(G).unwrap();
    let bundle = alice
        .add_members(
            G,
            &[
                bob.generate_key_package().unwrap(),
                carol.generate_key_package().unwrap(),
            ],
        )
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    let welcome = bundle.welcome.unwrap();
    bob.join_from_welcome(&welcome).unwrap();
    carol.join_from_welcome(&welcome).unwrap();
    on(&mut carol, KtMode::Require);
    head(&mut carol, &log);
    // Pins are as in Compare: first sight, verified or not, in silence.
    assert!(carol.observe_account_keys(G).unwrap().is_empty());

    let add = alice
        .add_member(G, &dave.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    carol.process_commit(G, &add.commit).unwrap();
    assert_eq!(carol.roster(G).unwrap().len(), 4);
    let pending = json(&carol.kt_pending_checks().unwrap());
    let fetch = pending["fetch"].as_array().unwrap();
    for actor in [ALICE, BOB, DAVE] {
        assert!(fetch.iter().any(|a| a == actor), "{pending}");
    }
    assert_eq!(pending["notices"], serde_json::json!([]));

    // A proof of Alice's key verifies her seat; a search that shows Dave's
    // device is not in a (logged) set draws the notice.
    let _ = bob;
    carol
        .kt_receive_proof(&log.bundle(ALICE, device_key(1)))
        .unwrap();
    let pending = json(&carol.kt_pending_checks().unwrap());
    assert!(!pending["fetch"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a == ALICE));
}

#[test]
fn a_device_the_log_leaves_out_draws_the_notice() {
    let mut log = world();
    // Dave's account is logged, without the device that joins.
    log.put_account(
        DAVE,
        account_key(DAVE),
        set(vec![entry(DAVE, 5, "other-device")]),
    );
    log.settle(0);
    let (mut alice, _, _, dave) = people();
    on(&mut alice, KtMode::Compare);
    head(&mut alice, &log);
    alice.create_group(G).unwrap();
    alice
        .add_member(G, &dave.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    let ask = serde_json::json!({
        "kind": "account", "actorId": DAVE,
        "accountKey": hex(&account_key(DAVE)), "deviceKey": hex(&device_key(4)),
    });
    let request = alice.kt_search_request(&ask.to_string()).unwrap();
    let out = json(
        &alice
            .kt_apply_search(&request, &log.answer(&request))
            .unwrap(),
    );
    assert_eq!(out["outcome"], "unpublished", "{out}");
    assert_ne!(status(&alice, DAVE, 4, DAVE_PHONE), "not_in_log");
    let pending = json(&alice.kt_pending_checks().unwrap());
    assert_eq!(
        pending["notices"],
        serde_json::json!([{
            "groupId": std::str::from_utf8(G).unwrap(),
            "actorId": DAVE,
            "deviceId": DAVE_PHONE,
            "kind": "unpublished_device",
        }])
    );
}

/// A head that forks from the one kept is a log fault: the client keeps its
/// view and the two conflicting heads, and Require still refuses no seat.
#[test]
fn a_forked_head_is_a_log_fault_with_its_evidence_kept() {
    let log = world();
    let mut fork = KtLog::new();
    fork.put_account(BOB, account_key(BOB), set(vec![entry(BOB, 2, BOB_PHONE)]));
    fork.put_account(ALICE, [3; 32], set(vec![]));
    fork.settle(0);
    for _ in 0..40 {
        fork.append_at(1000, &[]);
    }
    let (mut alice, bob, ..) = people();
    on(&mut alice, KtMode::Require);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    alice
        .kt_receive_proof(&log.bundle(BOB, device_key(2)))
        .unwrap();

    let request = alice.kt_head_request().unwrap();
    let out = json(
        &alice
            .kt_apply_head(&request, &fork.answer(&request))
            .unwrap(),
    );
    assert_eq!(out["outcome"], "log_fault", "{out}");
    // Not a finding yet: this device has not verified its own account.
    assert_eq!(out["findings"], serde_json::json!([]));
    let evidence = json(&alice.kt_evidence().unwrap());
    assert_eq!(evidence.as_array().unwrap().len(), 1);
    assert!(evidence[0]["view"].as_str().is_some());
    assert!(evidence[0]["response"].as_str().is_some());

    // A faulted view refuses nothing: no door produces log_fault.
    alice.create_group(G).unwrap();
    alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.clear_pending_commit(G).unwrap();
    // The honest log's next head clears it.
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
}

#[test]
fn requests_carry_this_builds_configuration_and_the_right_gates() {
    let log = world();
    let (mut alice, ..) = people();
    on(&mut alice, KtMode::Compare);
    head(&mut alice, &log);
    let proof = KtRequest::from_bytes(&alice.kt_proof_request().unwrap()).unwrap();
    assert!(matches!(proof.query, KtQuery::Proof { .. }));
    assert_eq!(
        proof.gate,
        KtGate::AccountKey {
            account_identity_key: account_key(ALICE)
        }
    );
    let ask = serde_json::json!({"kind": "phone", "lookup": hex(&[5; 32]), "actorId": BOB});
    let search =
        KtRequest::from_bytes(&alice.kt_search_request(&ask.to_string()).unwrap()).unwrap();
    assert!(matches!(search.gate, KtGate::Actor { .. }));
    assert!(alice.kt_search_request("{\"kind\":\"account\"}").is_err());
    // An account search asks for the greatest version unless it names one:
    // the fixed-version search, under the same account-key gate.
    let account = |version: Option<u32>| {
        let mut ask = serde_json::json!({
            "kind": "account", "actorId": BOB, "accountKey": hex(&account_key(BOB)),
        });
        if let Some(v) = version {
            ask["version"] = v.into();
        }
        KtRequest::from_bytes(&alice.kt_search_request(&ask.to_string()).unwrap()).unwrap()
    };
    let versioned =
        serde_json::json!({"kind": "handle", "handle": "bob", "actorId": BOB, "version": 1});
    assert!(
        alice.kt_search_request(&versioned.to_string()).is_err(),
        "only an account search names a version"
    );
    for (asked, want) in [(None, None), (Some(2), Some(2))] {
        let request = account(asked);
        let KtQuery::Search {
            request: search, ..
        } = &request.query
        else {
            panic!("a search");
        };
        assert_eq!(search.version, want);
        assert_eq!(
            request.gate,
            KtGate::AccountKey {
                account_identity_key: account_key(BOB)
            }
        );
    }
}

/// Bob's own proof, fetched by Bob's device from `log`.
fn own_proof(bob: &mut Client, log: &KtLog) -> Vec<u8> {
    head(bob, log);
    let ask = bob.kt_proof_request().unwrap();
    let out = json(&bob.kt_apply_proof(&ask, &log.answer(&ask)).unwrap());
    assert_eq!(out["outcome"], "ok", "{out}");
    bob.kt_own_proof().unwrap()
}

/// The clients' clock, in milliseconds.
fn now_ms() -> u64 {
    use peachy_mls_core::Clock;
    u64::try_from(support::TestClock.now_unix_ms()).unwrap()
}

/// `ms` pass on every client this test built, and the log keeps appending
/// heartbeats up to an hour short of the new now, as a live log does.
fn later(log: &mut KtLog, ms: u64) {
    const HOUR: u64 = 3_600_000;
    support::advance_ms(ms);
    let target = now_ms() - HOUR;
    while log.now + 6 * HOUR < target {
        log.append(&[]);
    }
    if log.now < target {
        log.append_at(target - log.now, &[]);
    }
}

/// A verified result carries the time its proof speaks for (its anchor's
/// timestamp), and lapses to `unverified` 7 days after it: one millisecond
/// short of the bound it is still verified, at the bound it is not.
#[test]
fn a_verified_result_speaks_for_its_anchor_and_lapses_after_seven_days() {
    use peachy_keytrans::profile::params::{DAY_MS, PROOF_MAX_AGE_MS};
    assert_eq!(PROOF_MAX_AGE_MS, 7 * DAY_MS);
    let log = world();
    let (mut alice, mut bob, ..) = people();
    on(&mut alice, KtMode::Compare);
    on(&mut bob, KtMode::Compare);
    head(&mut alice, &log);
    let own = own_proof(&mut bob, &log);
    let anchor = log.anchor_ms(&own);
    assert!(anchor < now_ms());

    let got = json(&alice.kt_receive_proof(&own).unwrap());
    assert_eq!(got["outcome"], "verified", "{got}");
    assert_eq!(got["asOfMs"], anchor);
    let shown = json(&alice.kt_status(BOB, &account_key(BOB), BOB_PHONE, &device_key(2)));
    assert_eq!(shown["state"], "verified");
    assert_eq!(shown["asOfMs"], anchor);
    assert_eq!(shown["checkedAtMs"], now_ms(), "when this device verified");

    support::advance_ms(anchor + PROOF_MAX_AGE_MS - 1 - now_ms());
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "verified");
    support::advance_ms(1);
    let shown = json(&alice.kt_status(BOB, &account_key(BOB), BOB_PHONE, &device_key(2)));
    assert_eq!(shown, serde_json::json!({"state": "unverified"}), "lapsed");
}

/// The same version moves the time forward and never back; an older
/// version is `stale` and leaves the record as it was.
#[test]
fn the_same_version_moves_the_time_forward_and_an_older_one_is_stale() {
    const DAY: u64 = 24 * 3_600_000;
    let mut log = world();
    let (mut alice, mut bob, ..) = people();
    on(&mut alice, KtMode::Compare);
    on(&mut bob, KtMode::Compare);
    head(&mut alice, &log);
    let early = own_proof(&mut bob, &log);
    let early_ms = log.anchor_ms(&early);

    // Two days of heartbeats: a later distinguished entry, the same version.
    later(&mut log, 2 * DAY);
    head(&mut alice, &log);
    let late = own_proof(&mut bob, &log);
    let late_ms = log.anchor_ms(&late);
    assert!(late_ms > early_ms, "{late_ms} > {early_ms}");

    let got = json(&alice.kt_receive_proof(&late).unwrap());
    assert_eq!(got["asOfMs"], late_ms, "{got}");
    // The earlier bundle of the same version still verifies (its anchor is
    // kept), and does not move the time back.
    let got = json(&alice.kt_receive_proof(&early).unwrap());
    assert_eq!(got["outcome"], "verified", "{got}");
    assert_eq!(got["asOfMs"], early_ms);
    let shown = json(&alice.kt_status(BOB, &account_key(BOB), BOB_PHONE, &device_key(2)));
    assert_eq!(shown["asOfMs"], late_ms);

    // Bob's account moves to a new version; his old bundle is stale from
    // then on, and leaves the record as it was.
    log.put_account(
        BOB,
        account_key(BOB),
        set(vec![entry(BOB, 2, BOB_PHONE), entry(BOB, 6, "bob-laptop")]),
    );
    later(&mut log, DAY);
    head(&mut alice, &log);
    let newer = log.bundle(BOB, device_key(2));
    let got = json(&alice.kt_receive_proof(&newer).unwrap());
    assert_eq!(got["outcome"], "verified", "{got}");
    assert_eq!(got["version"], 1);
    let newer_ms = log.anchor_ms(&newer);
    assert_eq!(
        json(&alice.kt_receive_proof(&late).unwrap())["outcome"],
        "stale"
    );
    let shown = json(&alice.kt_status(BOB, &account_key(BOB), BOB_PHONE, &device_key(2)));
    assert_eq!(shown["asOfMs"], newer_ms);
}

/// `not_in_log` does not lapse: a closed account stands until a result for
/// a newer version replaces it, whatever the clock says.
#[test]
fn not_in_log_does_not_lapse() {
    let mut log = world();
    log.close_account(CAROL);
    log.settle(0);
    let (mut alice, ..) = people();
    on(&mut alice, KtMode::Compare);
    head(&mut alice, &log);
    let ask = serde_json::json!({
        "kind": "account", "actorId": CAROL, "accountKey": hex(&account_key(CAROL)),
    });
    let request = alice.kt_search_request(&ask.to_string()).unwrap();
    let out = json(
        &alice
            .kt_apply_search(&request, &log.answer(&request))
            .unwrap(),
    );
    assert_eq!(out["outcome"], "not_in_log", "{out}");
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "not_in_log");
    support::advance_ms(30 * 24 * 3_600_000);
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "not_in_log");
}

/// A bundle replayed for a contact's previous account key never yields
/// `not_in_log` for the contact's current leaves: only a search, which
/// answers from the current head, speaks against an account key.
#[test]
fn a_replayed_bundle_for_an_old_account_key_never_speaks_against_the_new_one() {
    let mut log = world();
    let (mut alice, ..) = people();
    on(&mut alice, KtMode::Compare);
    head(&mut alice, &log);
    // Carol's bundle under her first account key, kept by someone.
    let old = log.bundle(CAROL, device_key(3));
    // Carol moves to a new key; Alice sees her bundle from before.
    log.put_account(CAROL, [0x5c; 32], set(vec![entry(CAROL, 3, CAROL_PHONE)]));
    log.settle(0);
    head(&mut alice, &log);
    let got = json(&alice.kt_receive_proof(&old).unwrap());
    assert_eq!(got["outcome"], "verified", "{got}");
    // Her current leaf presents the new key: no in-band result speaks
    // against it.
    assert_eq!(
        json(&alice.kt_status(CAROL, &[0x5c; 32], CAROL_PHONE, &device_key(3)))["state"],
        "unverified"
    );
}

const ALICE_LAPTOP: &str = "aaaaaaaa-9999-4999-8999-0000000000a1";

/// Logs a new version of Alice's account, with a laptop (tag 9) beside her
/// phone, a second after the last entry: past every distinguished entry, so
/// a bundle for it is provisional.
fn alice_adds_a_laptop(log: &mut KtLog) {
    log.put_accounts_at(
        1_000,
        vec![(
            ALICE.to_owned(),
            account_key(ALICE),
            set(vec![
                entry(ALICE, 1, ALICE_PHONE),
                entry(ALICE, 9, ALICE_LAPTOP),
            ]),
        )],
    );
}

/// A contact's provisional bundle proves nothing (docs/transparency.md
/// §The in-band writer): its head is signed by the log alone, so a log that forks after an
/// entry the reader holds could sign one for any key or device. The reader
/// answers `missing` from every carrier and writes nothing, so the contact's
/// genuine standard bundle of the version before still verifies after it.
#[test]
fn a_contacts_provisional_bundle_is_missing_and_writes_nothing() {
    let mut log = world();
    let (_, mut bob, ..) = people();
    on(&mut bob, KtMode::Compare);
    assert_eq!(head(&mut bob, &log)["outcome"], "ok");
    let genuine = log.bundle(ALICE, device_key(1));
    alice_adds_a_laptop(&mut log);
    let provisional = log.bundle_struct(ALICE, device_key(9));
    assert!(!provisional.is_standard());
    assert_eq!(head(&mut bob, &log)["outcome"], "ok");

    let out = json(
        &bob.kt_receive_proof(&provisional.to_bytes().unwrap())
            .unwrap(),
    );
    assert_eq!(out["outcome"], "missing", "{out}");
    let out = json(
        &bob.kt_receive_proof_set(&log.proof_set(std::slice::from_ref(&provisional)))
            .unwrap(),
    );
    assert_eq!(out[0]["outcome"], "missing", "{out}");
    assert_eq!(status(&bob, ALICE, 9, ALICE_LAPTOP), "unverified");
    // Nothing kept, nothing waiting.
    bob.create_group(G).unwrap();
    let state = json(&bob.kt_in_band_state(G).unwrap());
    assert_eq!(
        (state["kept"].as_u64(), state["waiting"].as_u64()),
        (Some(0), Some(0)),
        "{state}"
    );

    // Nothing was written: the version before is not stale.
    let out = json(&bob.kt_receive_proof(&genuine).unwrap());
    assert_eq!(out["outcome"], "verified", "{out}");
    assert_eq!(status(&bob, ALICE, 1, ALICE_PHONE), "verified");
    assert_eq!(status(&bob, ALICE, 9, ALICE_LAPTOP), "unverified");
}

/// A device's own provisional proof is kept to publish until its standard
/// one comes, and writes no record: the device itself reads its own account
/// as unverified meanwhile, and its writer does not send it.
#[test]
fn an_own_provisional_proof_is_published_but_proves_nothing() {
    let mut log = world();
    let (mut alice, ..) = people();
    on(&mut alice, KtMode::Compare);
    alice_adds_a_laptop(&mut log);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let ask = alice.kt_proof_request().unwrap();
    let out = json(&alice.kt_apply_proof(&ask, &log.answer(&ask)).unwrap());
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(out["provisional"], true, "{out}");
    assert!(!alice.kt_own_proof().unwrap().is_empty());
    assert_eq!(status(&alice, ALICE, 1, ALICE_PHONE), "unverified");

    alice
        .adopt_remote_flags(std::collections::BTreeMap::from([(
            "kt.proofs_in_band".to_owned(),
            true,
        )]))
        .unwrap();
    alice.create_group(G).unwrap();
    assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}");
}

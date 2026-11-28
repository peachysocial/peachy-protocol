// SPDX-License-Identifier: MIT
//! FORGETTING KEY TRANSPARENCY (docs/transparency.md §The core's doors).
//!
//! At sign-out and on a removed device the client drops everything key
//! transparency kept with `kt_wipe`: every record under the store's `kt`
//! namespace, under every pinned set. This fills each kind of record the
//! module writes (the view, the owner's monitoring and the self-check's
//! state, a contact's verified value, this device's own proof, a fault and
//! its evidence, a pending auditor key under the production set), wipes, and
//! reads the raw store: no `kt` record is left, every other record is byte
//! for byte what it was, the mode is `Off` (so an answer to a request sent
//! before the wipe writes nothing back), a second wipe changes nothing, and a
//! client that starts again verifies from nothing.

#![cfg(all(feature = "development-keys", feature = "test-issuer"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use kt_support::{account_key, device_key, entry, head, json, self_check, set, KtLog};
use peachy_keytrans::profile::rpc::KtResponse;
use peachy_mls_core::keytrans::{KtMode, KT_DEVELOPMENT, KT_PRODUCTION};
use peachy_mls_core::{
    schema_prefix, storage_key, Client, Error, KvEntry, KvStore, MemoryKv, PeachyStorage,
};
use support::{client, client_on, issuer};

const G: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-00000000c1c1";
const ALICE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const ALICE_PHONE: &str = "aaaaaaaa-1111-4111-8111-0000000000a1";
const BOB: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
const BOB_PHONE: &str = "bbbbbbbb-1111-4111-8111-0000000000b2";
const LOOKUP: [u8; 32] = [0x44; 32];

/// A log holding Alice's account (her phone, her handle, her number) and
/// Bob's.
fn world() -> KtLog {
    let mut log = KtLog::new();
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_account(BOB, account_key(BOB), set(vec![entry(BOB, 2, BOB_PHONE)]));
    log.put_handle("alice", Some(ALICE));
    log.put_phone(LOOKUP, Some(ALICE));
    log.settle(60 * 60 * 1000);
    log
}

fn self_input() -> serde_json::Value {
    serde_json::json!({
        "handles": ["alice"],
        "phoneLookup": kt_support::hex(&LOOKUP),
        "serverListsSelfLive": true,
        "devices": [{"deviceId": ALICE_PHONE, "platform": "ios"}],
    })
}

/// Every `kt` record in the raw store.
fn kt_records(kv: &MemoryKv) -> Vec<KvEntry> {
    kv.scan(&storage_key(b"kt", b"")).unwrap()
}

/// Every other record this schema version wrote, in key order.
fn other_records(kv: &MemoryKv) -> Vec<KvEntry> {
    let kt = storage_key(b"kt", b"");
    let mut rows: Vec<KvEntry> = kv
        .scan(&schema_prefix())
        .unwrap()
        .into_iter()
        .filter(|(key, _)| !key.starts_with(&kt))
        .collect();
    rows.sort();
    rows
}

fn names(rows: &[KvEntry]) -> Vec<String> {
    let kt = storage_key(b"kt", b"");
    rows.iter()
        .map(|(key, _)| String::from_utf8_lossy(&key[kt.len()..]).into_owned())
        .collect()
}

fn status(c: &Client) -> String {
    json(&c.kt_status(BOB, &account_key(BOB), BOB_PHONE, &device_key(2)))["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Alice's device, every kind of `kt` record written, and a group that is
/// not key transparency's.
fn filled(kv: &MemoryKv, log: &KtLog) -> Client {
    let s = issuer();
    let mut alice = client_on(
        &s,
        1,
        ALICE,
        ALICE_PHONE,
        PeachyStorage::open(Box::new(kv.clone())).unwrap(),
    );
    let bob = client(&s, 2, BOB, BOB_PHONE);
    alice.create_group(G).unwrap();
    alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();

    // A pending auditor key under the production set.
    alice.set_kt_mode(KtMode::Compare, KT_PRODUCTION).unwrap();
    alice.kt_accept_auditor_key(&device_key(9)).unwrap();
    assert!(!alice.kt_auditor_check_request().unwrap().is_empty());

    // The development set: a head, the self-check, this device's own proof,
    // a contact's verified value, then a fault and its evidence.
    alice.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    assert_eq!(head(&mut alice, log)["outcome"], "ok");
    let (findings, last) = self_check(&mut alice, log, &self_input());
    assert!(findings.is_empty(), "{last}");
    assert_eq!(last["ready"], true, "{last}");
    let ask = alice.kt_proof_request().unwrap();
    let out = json(&alice.kt_apply_proof(&ask, &log.answer(&ask)).unwrap());
    assert_eq!(out["outcome"], "ok", "{out}");
    assert!(!alice.kt_own_proof().unwrap().is_empty());
    let got = json(
        &alice
            .kt_receive_proof(&log.bundle(BOB, device_key(2)))
            .unwrap(),
    );
    assert_eq!(got["outcome"], "verified", "{got}");
    assert_eq!(status(&alice), "verified");
    let request = alice.kt_head_request().unwrap();
    let no_log = KtResponse::no_log().to_bytes().unwrap();
    let out = json(&alice.kt_apply_head(&request, &no_log).unwrap());
    assert_eq!(out["outcome"], "log_fault", "{out}");
    assert_eq!(
        json(&alice.kt_evidence().unwrap())
            .as_array()
            .unwrap()
            .len(),
        1
    );
    alice
}

#[test]
fn the_wipe_drops_every_kt_record_and_nothing_else() {
    let log = world();
    let kv = MemoryKv::new();
    let mut alice = filled(&kv, &log);

    let kept = names(&kt_records(&kv));
    for name in [
        "production/auditor_pending",
        "development/client",
        "development/self",
        "development/own_proof",
        "development/fault",
        "development/evidence",
    ] {
        assert!(kept.iter().any(|k| k == name), "{name} in {kept:?}");
    }
    for prefix in [
        "development/owner/",
        "development/progress/",
        "development/peer/",
    ] {
        assert!(
            kept.iter().any(|k| k.starts_with(prefix)),
            "{prefix} in {kept:?}"
        );
    }
    let others = other_records(&kv);
    assert!(!others.is_empty(), "the group is in the store");
    // A head request in flight when the wipe comes.
    let in_flight = alice.kt_head_request().unwrap();

    alice.kt_wipe().unwrap();

    assert_eq!(names(&kt_records(&kv)), Vec::<String>::new());
    assert!(
        other_records(&kv) == others,
        "every record outside `kt` is as it was"
    );
    assert_eq!(alice.kt_mode(), KtMode::Off, "key transparency stops");
    // Its answer, a proof received, and the request doors: refused, and
    // nothing written back.
    assert!(matches!(
        alice.kt_apply_head(&in_flight, &log.answer(&in_flight)),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        alice.kt_receive_proof(&log.bundle(BOB, device_key(2))),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        alice.kt_head_request(),
        Err(Error::Unsupported(_))
    ));
    assert!(kt_records(&kv).is_empty());
    // Asked again, the reads find nothing kept.
    alice.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    assert_eq!(status(&alice), "not_ready");
    assert!(alice.kt_own_proof().unwrap().is_empty());
    assert_eq!(json(&alice.kt_evidence().unwrap()), serde_json::json!([]));
    assert_eq!(
        json(&alice.kt_pending_checks().unwrap())["notices"],
        serde_json::json!([])
    );
    // The group is still this device's: it sends into it.
    alice.encrypt(G, b"still here").unwrap();
    let others = other_records(&kv);

    // Again: nothing to drop, and nothing else moves.
    alice.kt_wipe().unwrap();
    assert!(kt_records(&kv).is_empty());
    assert!(other_records(&kv) == others);

    // Under the production set the pending key is gone too.
    alice.set_kt_mode(KtMode::Compare, KT_PRODUCTION).unwrap();
    assert!(alice.kt_auditor_check_request().unwrap().is_empty());
}

#[test]
fn the_wipe_runs_in_every_mode() {
    let log = world();
    let kv = MemoryKv::new();
    let mut alice = filled(&kv, &log);
    alice.set_kt_mode(KtMode::Off, KT_DEVELOPMENT).unwrap();
    assert_eq!(alice.kt_mode(), KtMode::Off);
    alice.kt_wipe().unwrap();
    assert!(kt_records(&kv).is_empty());
    alice.kt_wipe().unwrap();

    assert_eq!(alice.kt_mode(), KtMode::Off);

    // A fresh client with nothing kept wipes too.
    let fresh = MemoryKv::new();
    let mut bob = client_on(
        &issuer(),
        2,
        BOB,
        BOB_PHONE,
        PeachyStorage::open(Box::new(fresh.clone())).unwrap(),
    );
    bob.kt_wipe().unwrap();
    assert!(kt_records(&fresh).is_empty());
}

/// After a wipe the client starts over as a new device does: a head from
/// nothing, and a contact verified again by a proof, with no fault left over.
#[test]
fn a_client_that_runs_again_verifies_from_nothing() {
    let log = world();
    let kv = MemoryKv::new();
    let mut alice = filled(&kv, &log);
    alice.kt_wipe().unwrap();
    alice.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();

    assert_eq!(status(&alice), "not_ready");
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(out["ready"], false, "the self-check starts again too");
    assert_eq!(status(&alice), "unverified");
    alice
        .kt_receive_proof(&log.bundle(BOB, device_key(2)))
        .unwrap();
    assert_eq!(status(&alice), "verified");
    assert_eq!(json(&alice.kt_evidence().unwrap()), serde_json::json!([]));
}

// SPDX-License-Identifier: MIT
//! A KEPT KEY TRANSPARENCY STORE (docs/transparency.md §Tree heads).
//!
//! A device holds verified state: a view of the log, the live auditor's
//! accepted key, the owner's records and contacts' verified values. The core
//! reads it as it is kept: nothing is renamed or dropped, the view opens at
//! either client state format and is rewritten only by the next verified
//! head, a `no_log` answer after it is still a log fault, never the
//! not-ready state of a device that has verified nothing, and the log's next
//! head is checked against it and accepted.
//!
//! Each file in `tests/kt-stores/` is the `kt` namespace of one store,
//! written through [`capture_a_store`] by a build that kept its view at the
//! client state format the file names (run at such a commit, with
//! `PEACHY_KT_STORE_VECTOR` naming the file to write), and read here.

#![cfg(all(feature = "development-keys", feature = "test-issuer"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use std::collections::BTreeMap;

use kt_support::{account_key, device_key, entry, head, json, self_check, set, KtLog};
use peachy_keytrans::profile::rpc::KtResponse;
use peachy_keytrans::verify::{AuditorKey, Verifier};
use peachy_mls_core::keytrans::{pinned_kt_config, KtConfig, KtMode, KT_DEVELOPMENT};
use peachy_mls_core::{storage_key, Client, KvStore, MemoryKv, PeachyStorage};
use support::{client_on, issuer};

const ALICE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const ALICE_PHONE: &str = "aaaaaaaa-1111-4111-8111-0000000000a1";
const BOB: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
const BOB_PHONE: &str = "bbbbbbbb-1111-4111-8111-0000000000b2";

/// The store namespace key transparency keeps its records under.
const NS_KT: &[u8] = b"kt";

/// The kept stores, each written by the commit it names.
const VECTORS: &[&str] = &[
    include_str!("kt-stores/format-1.json"),
    include_str!("kt-stores/format-2.json"),
];

/// Development's set with its auditor attested instead of pinned: the
/// production shape (one live slot, its key accepted at run time), over a
/// log whose seeds the test holds.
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

/// A log holding Alice's and Bob's accounts, its auditor logged as an
/// instance under `k`.
fn world() -> KtLog {
    let mut log = KtLog::with_auditor_start(0);
    log.put_auditor_instance(0);
    log.put_account(
        ALICE,
        account_key(ALICE),
        set(vec![entry(ALICE, 1, ALICE_PHONE)]),
    );
    log.put_account(BOB, account_key(BOB), set(vec![entry(BOB, 2, BOB_PHONE)]));
    log.settle(60 * 60 * 1000);
    log
}

fn alice_on(kv: &MemoryKv) -> Client {
    let storage = PeachyStorage::open(Box::new(kv.clone())).unwrap();
    let mut alice = client_on(&issuer(), 1, ALICE, ALICE_PHONE, storage);
    attested(&mut alice);
    alice
}

fn status(c: &Client, actor: &str, tag: u8, device: &str) -> String {
    json(&c.kt_status(actor, &account_key(actor), device, &device_key(tag)))["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Every key transparency record in `kv`, by its name in the namespace.
fn records(kv: &MemoryKv) -> BTreeMap<String, Vec<u8>> {
    let prefix = storage_key(NS_KT, b"");
    kv.scan(&prefix)
        .unwrap()
        .into_iter()
        .map(|(key, value)| {
            let name = String::from_utf8(key[prefix.len()..].to_vec()).unwrap();
            (name, value.to_vec())
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// WRITES A KEPT STORE: Alice's device with a verified head, the live
/// auditor's key accepted after its `k` check, her own account checked, and
/// Bob's proof verified. Run by hand, at the commit whose store it keeps.
#[test]
#[ignore = "writes a kept store; run by hand at a commit of the format it records"]
fn capture_a_store() {
    let path = std::env::var("PEACHY_KT_STORE_VECTOR").expect("PEACHY_KT_STORE_VECTOR");
    let log = world();
    let kv = MemoryKv::new();
    let mut alice = alice_on(&kv);
    assert_eq!(head(&mut alice, &log)["outcome"], "need_auditor_key");
    alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
    let request = alice.kt_auditor_check_request().unwrap();
    let checked = json(
        &alice
            .kt_apply_auditor_check(&request, &log.answer(&request))
            .unwrap(),
    );
    assert_eq!(checked["outcome"], "ok", "{checked}");
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    let input = serde_json::json!({
        "serverListsSelfLive": true,
        "devices": [{"deviceId": ALICE_PHONE, "platform": "ios"}],
    });
    let (_, last) = self_check(&mut alice, &log, &input);
    assert_eq!(last["ready"], true, "{last}");
    alice
        .kt_receive_proof(&log.bundle(BOB, device_key(2)))
        .unwrap();
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "verified");
    let kept = records(&kv);
    let format = kept["development/client"][0];
    let kept: BTreeMap<String, String> = kept
        .into_iter()
        .map(|(name, value)| (name, hex(&value)))
        .collect();
    let vector = serde_json::json!({
        "about": "The key transparency records (the store's kt namespace, by name) of a device left, by a build that kept its view at clientStateFormat, with a verified head, the live auditor's key accepted, its own account checked and one contact verified (mls/core/tests/keytrans_store_compat.rs).",
        "clientStateFormat": format,
        "records": kept,
    });
    std::fs::write(path, serde_json::to_string_pretty(&vector).unwrap() + "\n").unwrap();
}

/// Records a door may write as it answers: its tallies, and what a fault
/// leaves.
fn written_by_the_answer(name: &str) -> bool {
    ["/counts", "/fault", "/evidence"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

#[test]
fn every_kept_store_opens_with_all_it_held_and_no_log_is_still_a_fault() {
    for text in VECTORS {
        let vector: serde_json::Value = serde_json::from_str(text).unwrap();
        let format = vector["clientStateFormat"].as_u64().unwrap();
        let by = format!("client state format {format}");
        let kept: BTreeMap<String, Vec<u8>> = vector["records"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| (name.clone(), unhex(value.as_str().unwrap())))
            .collect();
        assert_eq!(
            kept["development/client"].first().map(|b| u64::from(*b)),
            Some(format),
            "{by}: a view at the format it names"
        );
        let kv = MemoryKv::new();
        for (name, value) in &kept {
            kv.put(&storage_key(NS_KT, name.as_bytes()), value).unwrap();
        }
        let mut alice = alice_on(&kv);

        // Its contact is as it was: verified, from the view it kept.
        assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "verified", "{by}");
        // The live auditor's key is still accepted: offered again, it is
        // not held pending, so nothing asks for its check.
        let log = world();
        alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
        assert_eq!(
            alice.kt_auditor_check_request().unwrap(),
            Vec::<u8>::new(),
            "{by}: the accepted key"
        );
        // A log that says it holds nothing, after a verified head, is at
        // fault: the kept view is a view.
        let request = alice.kt_head_request().unwrap();
        let no_log = KtResponse::no_log().to_bytes().unwrap();
        let out = json(&alice.kt_apply_head(&request, &no_log).unwrap());
        assert_eq!(out["outcome"], "log_fault", "{by}: {out}");
        // Nothing it held is gone or changed, the view included: only the
        // next verified head rewrites it.
        let now = records(&kv);
        for (name, value) in &kept {
            if written_by_the_answer(name) {
                continue;
            }
            assert_eq!(now.get(name), Some(value), "{by}: {name}");
        }

        // The same store, opened again, takes the log's next head: the view
        // it kept is the one that head is checked against, and the view is
        // then written at the current client state format.
        let kv = MemoryKv::new();
        for (name, value) in &kept {
            kv.put(&storage_key(NS_KT, name.as_bytes()), value).unwrap();
        }
        let mut alice = alice_on(&kv);
        let mut log = world();
        log.append(&[]);
        let out = head(&mut alice, &log);
        assert_eq!(out["outcome"], "ok", "{by}: {out}");
        assert_eq!(out["auditors"][0]["fresh"], true, "{by}: {out}");
        let view = records(&kv).remove("development/client").unwrap();
        assert_eq!(view.first(), Some(&2), "{by}: the view, rewritten");
        assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "verified", "{by}");
        alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
        assert_eq!(
            alice.kt_auditor_check_request().unwrap(),
            Vec::<u8>::new(),
            "{by}: the accepted key, after the head"
        );
    }
}

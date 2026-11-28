// SPDX-License-Identifier: MIT
//! A SET OF AUDITORS AT THE HEAD DOOR (docs/transparency.md §Tree heads).
//!
//! The core judges a head under the build's auditor set: it is accepted when
//! `quorum` slots are fresh, and the door's answer names the set and each
//! slot. A set of the live auditor and one more, every slot counted, walks a
//! new device from not ready through the live auditor's key to verified
//! exactly as the live auditor alone does. A head accepted without the live
//! slot that names a key no slot carries says to read the live key in the background
//! (`readAuditorKey`), not `need_auditor_key`. A slot that falls behind while
//! the others hold the quorum is a line in the device's own log
//! (`auditor_behind`, then `auditor_back`), never a finding; with too few
//! fresh, the head is a log fault whose finding says `below_quorum`.

#![cfg(all(feature = "development-keys", feature = "test-issuer"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use std::cell::RefCell;

use kt_support::{account_key, entry, head, json, self_check, set, KtLog};
use peachy_keytrans::profile::params::{DAY_MS, MAX_AUDITOR_LAG_MS};
use peachy_keytrans::profile::rpc::KtResponse;
use peachy_keytrans::verify::{AuditorKey, AuditorSlot, ClientState, PinnedKey, Verifier};
use peachy_mls_core::keytrans::{pinned_kt_config, KtConfig, KtMode, KT_DEVELOPMENT};
use peachy_mls_core::{storage_key, Client, KvStore, MemoryKv, PeachyStorage};
use support::{advance_ms, client_on, issuer};

const ALICE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const ALICE_PHONE: &str = "aaaaaaaa-1111-4111-8111-0000000000a1";
const BOB: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
const BOB_PHONE: &str = "bbbbbbbb-1111-4111-8111-0000000000b2";

// ---------------------------------------------------------------------------
// The device's own log, as this test's thread wrote it.
// ---------------------------------------------------------------------------

thread_local! {
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        let line = record.args().to_string();
        if line.starts_with("key transparency: auditor_") {
            LINES.with(|lines| lines.borrow_mut().push(line));
        }
    }
    fn flush(&self) {}
}

static CAPTURE: Capture = Capture;

/// The auditor lines this thread logged since the last call.
fn auditor_lines() -> Vec<String> {
    let _ = log::set_logger(&CAPTURE);
    log::set_max_level(log::LevelFilter::Info);
    LINES.with(|lines| std::mem::take(&mut *lines.borrow_mut()))
}

// ---------------------------------------------------------------------------
// Sets.
// ---------------------------------------------------------------------------

fn live() -> AuditorSlot {
    AuditorSlot {
        id: "live".to_owned(),
        independent: false,
        max_auditor_lag: MAX_AUDITOR_LAG_MS,
        key: AuditorKey::Live,
    }
}

fn pinned(id: &str, public_key: [u8; 32]) -> AuditorSlot {
    AuditorSlot {
        id: id.to_owned(),
        independent: true,
        max_auditor_lag: MAX_AUDITOR_LAG_MS,
        key: AuditorKey::Pinned {
            keys: vec![PinnedKey {
                public_key,
                start_position: 0,
                rotation_sig: None,
            }],
        },
    }
}

/// Development's log keys under `slots` and `quorum`, as auditor set `set`.
fn config(slots: Vec<AuditorSlot>, quorum: u8, set: u32) -> KtConfig {
    let pinned = pinned_kt_config(KT_DEVELOPMENT).unwrap().unwrap();
    let mut deployment = pinned.verifier.deployment().clone();
    deployment.auditors = slots;
    deployment.quorum = quorum;
    KtConfig {
        auditor_set: set,
        verifier: Verifier::new(deployment).unwrap(),
        ..pinned
    }
}

fn alice(config: KtConfig, kv: &MemoryKv) -> Client {
    let storage = PeachyStorage::open(Box::new(kv.clone())).unwrap();
    let mut alice = client_on(&issuer(), 1, ALICE, ALICE_PHONE, storage);
    alice.set_kt_config_for_tests(KtMode::Compare, config);
    alice
}

/// A log holding Alice's and Bob's accounts, its first auditor logged as an
/// instance under `k`, also signing for one auditor per byte of `more`.
fn world(more: &[u8]) -> KtLog {
    let mut log = KtLog::with_auditors(0, more);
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

/// Each slot's id and whether it is fresh, as the door named them.
fn slots(out: &serde_json::Value) -> Vec<(String, bool)> {
    out["auditors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["id"].as_str().unwrap().to_owned(),
                a["fresh"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn ids(pairs: &[(&str, bool)]) -> Vec<(String, bool)> {
    pairs.iter().map(|(id, f)| ((*id).to_owned(), *f)).collect()
}

/// The live auditor's key, accepted and checked under `k`.
fn accept_live(alice: &mut Client, log: &KtLog) -> serde_json::Value {
    alice.kt_accept_auditor_key(&log.auditor_public()).unwrap();
    let request = alice.kt_auditor_check_request().unwrap();
    json(
        &alice
            .kt_apply_auditor_check(&request, &log.answer(&request))
            .unwrap(),
    )
}

/// `days` days of entries, one a day, the device's clock moving with them.
fn days_pass(log: &mut KtLog, days: u64) {
    for _ in 0..days {
        log.append_at(DAY_MS, &[]);
    }
    advance_ms(days * DAY_MS);
}

/// The live auditor with one more, both counted, walks a new device exactly
/// as the live auditor alone does: not ready on `no_log`, then
/// `need_auditor_key` until the live auditor's key is accepted and checked, then
/// verified, every slot fresh.
#[test]
fn the_live_auditor_and_one_more_at_quorum_two_walk_as_it_alone() {
    let mut walks = Vec::new();
    for more in [&[][..], &[0x51][..]] {
        let log = world(more);
        let set = if more.is_empty() {
            config(vec![live()], 1, 1)
        } else {
            config(
                vec![live(), pinned("example", log.auditor_public_at(1))],
                2,
                2,
            )
        };
        let set_version = set.auditor_set;
        let kv = MemoryKv::new();
        let mut alice = alice(set, &kv);
        let mut walk = Vec::new();

        let request = alice.kt_head_request().unwrap();
        let no_log = KtResponse::no_log().to_bytes().unwrap();
        let out = json(&alice.kt_apply_head(&request, &no_log).unwrap());
        assert_eq!(out["auditorSet"], set_version, "{out}");
        walk.push(out["outcome"].as_str().unwrap().to_owned());

        let out = head(&mut alice, &log);
        assert_eq!(out.get("readAuditorKey"), None, "{out}");
        walk.push(out["outcome"].as_str().unwrap().to_owned());

        walk.push(
            accept_live(&mut alice, &log)["outcome"]
                .as_str()
                .unwrap()
                .to_owned(),
        );

        let out = head(&mut alice, &log);
        walk.push(out["outcome"].as_str().unwrap().to_owned());
        assert!(slots(&out).iter().all(|(_, fresh)| *fresh), "{out}");
        assert_eq!(out["auditors"][0]["id"], "live");
        assert_eq!(
            out["auditors"][0]["treeSize"],
            log.prover.tree_size().unwrap(),
            "{out}"
        );
        assert!(
            out["auditors"][0]["timestampMs"].as_u64().unwrap() > 0,
            "{out}"
        );
        assert_eq!(out.get("readAuditorKey"), None, "{out}");
        walks.push(walk);
    }
    assert_eq!(walks[0], ["not_ready", "need_auditor_key", "ok", "ok"]);
    assert_eq!(walks[0], walks[1]);
}

/// The quorum met without the live slot: the head is accepted, the live slot
/// not fresh, and since the log signed for a key no slot carries (the live
/// auditor instance's, not yet accepted) the answer says to read it in the
/// background. Once it is accepted, every slot is fresh and nothing asks.
#[test]
fn a_head_accepted_without_the_live_slot_asks_to_read_its_key_in_the_background() {
    let _ = auditor_lines();
    let mut log = world(&[0x51, 0x52, 0x53]);
    let set = config(
        vec![
            live(),
            pinned("one", log.auditor_public_at(1)),
            pinned("two", log.auditor_public_at(2)),
            pinned("three", log.auditor_public_at(3)),
        ],
        3,
        2,
    );
    let kv = MemoryKv::new();
    let mut alice = alice(set, &kv);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(out["readAuditorKey"], true, "{out}");
    assert_eq!(
        slots(&out),
        ids(&[
            ("live", false),
            ("one", true),
            ("two", true),
            ("three", true)
        ])
    );
    assert_eq!(out["auditors"][0].get("treeSize"), None, "{out}");

    assert_eq!(accept_live(&mut alice, &log)["outcome"], "ok");
    // Freshness is a head's: the next entry's head counts the live slot.
    log.append(&[]);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(out.get("readAuditorKey"), None, "{out}");
    assert!(slots(&out).iter().all(|(_, fresh)| *fresh), "{out}");
    // Not a word in the device's log: no slot that was fresh fell behind.
    assert_eq!(auditor_lines(), Vec::<String>::new());
}

/// The live auditor accepted and then behind, while the log also signs for
/// a key no slot carries: the head is accepted on the other three slots, the
/// live slot not fresh, and nothing asks to read the live key again. The log
/// signed under the key this client holds; that auditor is only behind.
#[test]
fn a_live_auditor_only_behind_asks_for_no_key_though_another_is_unknown() {
    let mut log = world(&[0x51, 0x52, 0x53, 0x54]);
    let set = config(
        vec![
            live(),
            pinned("one", log.auditor_public_at(1)),
            pinned("two", log.auditor_public_at(2)),
            pinned("three", log.auditor_public_at(3)),
        ],
        3,
        2,
    );
    let kv = MemoryKv::new();
    let mut alice = alice(set, &kv);
    // Not yet accepted: the live key is unknown, so it is read.
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(out["readAuditorKey"], true, "{out}");
    assert_eq!(accept_live(&mut alice, &log)["outcome"], "ok");
    log.append(&[]);
    let out = head(&mut alice, &log);
    assert!(slots(&out).iter().all(|(_, fresh)| *fresh), "{out}");
    assert_eq!(out.get("readAuditorKey"), None, "{out}");

    log.pause(0, true);
    days_pass(&mut log, 8);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(
        slots(&out),
        ids(&[
            ("live", false),
            ("one", true),
            ("two", true),
            ("three", true)
        ])
    );
    assert_eq!(out.get("readAuditorKey"), None, "{out}");
}

/// The slots the device keeps noted behind, by id, with since when; `None`
/// when it notes none.
fn behind(kv: &MemoryKv) -> Option<serde_json::Value> {
    let kept: serde_json::Value = kv
        .get(&storage_key(b"kt", b"development/auditor_slots"))
        .unwrap()
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())?;
    let behind = kept["behind"].clone();
    (behind.as_object().is_some_and(|b| !b.is_empty())).then_some(behind)
}

/// Three pinned auditors at quorum two: the third stops signing, and once
/// its last head is further behind than the bound the head is still
/// accepted, the slot not fresh, and the device's own log says
/// `auditor_behind` once; when it signs again, `auditor_back`. No finding
/// either time.
#[test]
fn a_slot_that_falls_behind_is_a_line_in_the_devices_log_and_no_finding() {
    let _ = auditor_lines();
    let mut log = world(&[0x51, 0x52]);
    let set = config(
        vec![
            pinned("first", log.auditor_public_at(0)),
            pinned("second", log.auditor_public_at(1)),
            pinned("third", log.auditor_public_at(2)),
        ],
        2,
        3,
    );
    let restart = set.clone();
    let kv = MemoryKv::new();
    let mut alice = alice(set, &kv);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    // Ready, so a finding would show.
    let input = serde_json::json!({
        "serverListsSelfLive": true,
        "devices": [{"deviceId": ALICE_PHONE, "platform": "ios"}],
    });
    let (_, last) = self_check(&mut alice, &log, &input);
    assert_eq!(last["ready"], true, "{last}");
    assert_eq!(auditor_lines(), Vec::<String>::new());
    assert_eq!(behind(&kv), None);

    log.pause(2, true);
    days_pass(&mut log, 8);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    // The one finding is the account's check, eight days old: none is
    // about the slots.
    let findings = out["findings"].as_array().unwrap();
    assert!(
        findings.iter().all(|f| f["reason"] == "owner_check_stale"),
        "{out}"
    );
    assert_eq!(
        slots(&out),
        ids(&[("first", true), ("second", true), ("third", false)])
    );
    let lines = auditor_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("key transparency: auditor_behind ")
            && lines[0].contains("\"slot\":\"third\"")
            && lines[0].contains("\"auditorSet\":3"),
        "{lines:?}"
    );
    let since = behind(&kv).expect("kept")["third"].as_u64().unwrap();
    // The same line, in the answer, for the client's diagnostics.
    assert_eq!(
        out["auditorLog"],
        serde_json::json!([
            {"line": "auditor_behind", "auditorSet": 3, "slot": "third", "sinceMs": since}
        ]),
        "{out}"
    );

    // Still behind at the next head: noted once, not again, nor by the
    // same device after a restart.
    days_pass(&mut log, 1);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok");
    assert_eq!(out.get("auditorLog"), None, "{out}");
    assert_eq!(auditor_lines(), Vec::<String>::new());
    drop(alice);
    let mut alice = self::alice(restart.clone(), &kv);
    days_pass(&mut log, 1);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(auditor_lines(), Vec::<String>::new());

    log.pause(2, false);
    days_pass(&mut log, 1);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert!(slots(&out).iter().all(|(_, fresh)| *fresh), "{out}");
    let lines = auditor_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("key transparency: auditor_back ")
            && lines[0].contains(&format!("\"sinceMs\":{since}")),
        "{lines:?}"
    );
    assert_eq!(
        out["auditorLog"],
        serde_json::json!([
            {"line": "auditor_back", "auditorSet": 3, "slot": "third", "sinceMs": since}
        ]),
        "{out}"
    );
    assert_eq!(behind(&kv), None, "cleared");
}

/// The same slot falling behind while another door moves the view: the
/// self-check verifies the head the third slot is stale in, so the view the
/// next head replaces already has it behind. It was fresh at the last head
/// this door accepted, so the device's log still says `auditor_behind`.
#[test]
fn a_slot_behind_in_a_view_another_door_moved_is_still_noted() {
    let _ = auditor_lines();
    let mut log = world(&[0x51, 0x52]);
    let set = config(
        vec![
            pinned("first", log.auditor_public_at(0)),
            pinned("second", log.auditor_public_at(1)),
            pinned("third", log.auditor_public_at(2)),
        ],
        2,
        3,
    );
    let deployment = set.verifier.deployment().clone();
    let kv = MemoryKv::new();
    let mut alice = alice(set, &kv);
    let third_fresh = |kv: &MemoryKv| {
        let bytes = kv
            .get(&storage_key(b"kt", b"development/client"))
            .unwrap()
            .unwrap();
        ClientState::open(&bytes, &deployment)
            .unwrap()
            .view
            .unwrap()
            .slot_head(b"third")
            .is_some()
    };
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    assert_eq!(auditor_lines(), Vec::<String>::new());
    assert!(third_fresh(&kv));

    log.pause(2, true);
    days_pass(&mut log, 8);
    let input = serde_json::json!({
        "serverListsSelfLive": true,
        "devices": [{"deviceId": ALICE_PHONE, "platform": "ios"}],
    });
    let (findings, last) = self_check(&mut alice, &log, &input);
    assert_eq!(last["ready"], true, "{last}");
    assert_eq!(findings, Vec::<serde_json::Value>::new());
    assert!(!third_fresh(&kv), "the self-check moved the view");
    assert_eq!(
        auditor_lines(),
        Vec::<String>::new(),
        "the head door notes it"
    );

    log.append(&[]);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(
        slots(&out),
        ids(&[("first", true), ("second", true), ("third", false)])
    );
    let lines = auditor_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("key transparency: auditor_behind ")
            && lines[0].contains("\"slot\":\"third\""),
        "{lines:?}"
    );
    assert!(behind(&kv).expect("kept")["third"].is_u64());
}

/// Two auditors, both counted: the second falls behind, and the head is a
/// log fault whose finding names why, `below_quorum`.
#[test]
fn too_few_fresh_slots_is_a_log_fault_below_quorum() {
    let mut log = world(&[0x51]);
    let set = config(
        vec![
            pinned("first", log.auditor_public_at(0)),
            pinned("second", log.auditor_public_at(1)),
        ],
        2,
        4,
    );
    let kv = MemoryKv::new();
    let mut alice = alice(set, &kv);
    assert_eq!(head(&mut alice, &log)["outcome"], "ok");
    // A device's findings wait for it to have checked its own account once.
    let input = serde_json::json!({
        "serverListsSelfLive": true,
        "devices": [{"deviceId": ALICE_PHONE, "platform": "ios"}],
    });
    let (_, last) = self_check(&mut alice, &log, &input);
    assert_eq!(last["ready"], true, "{last}");

    log.pause(1, true);
    days_pass(&mut log, 8);
    let out = head(&mut alice, &log);
    assert_eq!(out["outcome"], "log_fault", "{out}");
    let faults: Vec<&serde_json::Value> = out["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "log_fault")
        .collect();
    assert_eq!(faults.len(), 1, "{out}");
    assert_eq!(faults[0]["reason"], "below_quorum", "{out}");
    // The view it kept is the last accepted one, both slots fresh in it.
    assert!(slots(&out).iter().all(|(_, fresh)| *fresh), "{out}");
}

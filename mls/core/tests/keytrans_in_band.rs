// SPDX-License-Identifier: MIT
//! THE IN-BAND WRITER (docs/transparency.md §The in-band writer).
//!
//! The gates first: a build that does not list `peachy_kt_proofs`, the flag
//! off, or key transparency off, gets today's Welcome and no `kt` key. Then
//! what a writer writes: a Welcome whose proofs block's length is a function
//! of the member count alone, a frame set that carries this device's own
//! bundle and the bundles of the leaves its commits added until taken sends
//! have reached the other leaves, keeping and waiting, and the age bound.

#![cfg(all(
    feature = "development-keys",
    feature = "test-issuer",
    any(feature = "test-forgery", feature = "fixture")
))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use std::collections::BTreeMap;

use kt_support::{account_key, device_key, entry, head, json, set, KtLog};
use peachy_keytrans::profile::proof_bundle::{ProofBundle, ProofSet};
use peachy_keytrans::profile::Label;
use peachy_mls_core::keytrans::{KtMode, KT_DEVELOPMENT};
use peachy_mls_core::welcome_frame::{
    unframe_welcome_parts, welcome_proofs_block_len, welcome_proofs_blocks, WELCOME_FRAME_BLOCK,
    WELCOME_FRAME_KT_MAGIC, WELCOME_FRAME_MAGIC,
};
use peachy_mls_core::Client;
use support::{client, issuer};

const G: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-00000000b1b1";
const ALICE: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const ALICE_PHONE: &str = "aaaaaaaa-1111-4111-8111-0000000000a1";
const BOB: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
const BOB_PHONE: &str = "bbbbbbbb-1111-4111-8111-0000000000b2";
const CAROL: &str = "cccccccc-0000-4000-8000-0000000000c3";
const CAROL_PHONE: &str = "cccccccc-1111-4111-8111-0000000000c3";
const DAVE: &str = "dddddddd-0000-4000-8000-0000000000d4";
const DAVE_PHONE: &str = "dddddddd-1111-4111-8111-0000000000d4";

const PEACHY_KT_PROOFS: u16 = 0xF1B6;
const FLAG: &str = "kt.proofs_in_band";
const FLOOR: &str = "kt.proofs_in_band.floor";

/// Alice's, Bob's, Carol's and Dave's accounts, one device each (tags 1 to
/// 4).
fn world() -> KtLog {
    let mut log = KtLog::new();
    for (actor, tag, device) in [
        (ALICE, 1, ALICE_PHONE),
        (BOB, 2, BOB_PHONE),
        (CAROL, 3, CAROL_PHONE),
        (DAVE, 4, DAVE_PHONE),
    ] {
        log.put_account(
            actor,
            account_key(actor),
            set(vec![entry(actor, tag, device)]),
        );
    }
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

fn flags(c: &mut Client, on: &[&str]) {
    let values: BTreeMap<String, bool> = on.iter().map(|name| ((*name).to_owned(), true)).collect();
    c.adopt_remote_flags(values).unwrap();
}

/// Compare, a verified head, and this device's own proof.
fn ready(c: &mut Client, log: &KtLog) {
    c.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(c, log);
    let ask = c.kt_proof_request().unwrap();
    let out = json(&c.kt_apply_proof(&ask, &log.answer(&ask)).unwrap());
    assert_eq!(out["outcome"], "ok", "{out}");
}

fn status(c: &Client, actor: &str, tag: u8, device: &str) -> String {
    json(&c.kt_status(actor, &account_key(actor), device, &device_key(tag)))["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// `ms` pass on every client this test built, and the log keeps appending
/// heartbeats up to an hour short of the new now, as a live log does.
fn later(log: &mut KtLog, ms: u64) {
    use peachy_mls_core::Clock;
    const HOUR: u64 = 3_600_000;
    support::advance_ms(ms);
    let now = u64::try_from(support::TestClock.now_unix_ms()).unwrap();
    let target = now - HOUR;
    while log.now + 6 * HOUR < target {
        log.append(&[]);
    }
    if log.now < target {
        log.append_at(target - log.now, &[]);
    }
}

fn state(c: &Client) -> serde_json::Value {
    json(&c.kt_in_band_state(G).unwrap())
}

/// The (actor, device key) pairs a frame's `kt` value carries; empty for
/// `{}`.
fn carried(frame: &str) -> Vec<(String, [u8; 32])> {
    use base64::Engine;
    let Some(kt) = json(frame)["kt"].as_str().map(str::to_owned) else {
        return Vec::new();
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(kt)
        .unwrap();
    ProofSet::from_bytes(&bytes)
        .unwrap()
        .bundles()
        .into_iter()
        .map(|bundle: ProofBundle| {
            let Label::Account { actor_id } = Label::from_bytes(&bundle.credential.label).unwrap()
            else {
                panic!("a set holds account labels only");
            };
            let actor = uuid(&actor_id);
            (actor, bundle.device.entry.device_key)
        })
        .collect()
}

fn uuid(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// Alice founds G and adds Bob; returns the Welcome. `alice_mode`: `None`
/// for key transparency off, else the remote flags Alice holds in
/// `Compare`; `bob_lists`: Bob's build lists the capability.
fn add_bob(log: &KtLog, alice_mode: Option<&[&str]>, bob_lists: bool) -> (Client, Client, Vec<u8>) {
    let (mut alice, mut bob, _, _) = people();
    if let Some(on) = alice_mode {
        ready(&mut alice, log);
        flags(&mut alice, on);
    }
    if !bob_lists {
        bob.act_as_build_without(PEACHY_KT_PROOFS);
    }
    alice.create_group(G).unwrap();
    let bundle = alice
        .add_member(G, &bob.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    (alice, bob, bundle.welcome.unwrap())
}

/// A build that does not list the capability, the flag off, or key
/// transparency off: today's Welcome, a version 1 frame of today's length,
/// and no `kt` key. Written first: nothing may change for a reader that
/// does not list `peachy_kt_proofs`.
#[test]
fn a_reader_without_the_capability_gets_todays_welcome() {
    let log = world();
    let (_, _, today) = add_bob(&log, None, true);
    assert_eq!(today[..4], WELCOME_FRAME_MAGIC);
    for (alice_mode, bob_lists, why) in [
        (Some(&[FLAG][..]), false, "capability"),
        (Some(&[][..]), true, "flag"),
        (None, true, "off"),
    ] {
        let (alice, mut bob, welcome) = add_bob(&log, alice_mode, bob_lists);
        assert_eq!(welcome[..4], WELCOME_FRAME_MAGIC, "{why}");
        assert_eq!(welcome.len(), today.len(), "{why}");
        assert!(unframe_welcome_parts(&welcome)
            .unwrap()
            .proofs_block
            .is_none());
        assert_eq!(state(&alice)["why"], why);
        assert_eq!(state(&alice)["writes"], false);
        assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}", "{why}");
        bob.join_from_welcome(&welcome).unwrap();
    }
}

/// The floor held: the capability and the flag are not read.
#[test]
fn with_the_floor_held_the_capability_and_the_flag_are_not_read() {
    let log = world();
    let (alice, mut bob, welcome) = add_bob(&log, Some(&[FLOOR]), false);
    assert_eq!(welcome[..4], WELCOME_FRAME_KT_MAGIC);
    assert_eq!(state(&alice)["why"], "ok");
    assert_eq!(state(&alice)["floor"], true);
    assert_ne!(alice.kt_frame_proofs(G).unwrap(), "{}");
    bob.act_as_this_build();
    bob.join_from_welcome(&welcome).unwrap();
}

/// Gates holding: a version 3 frame whose length is today's plus the block
/// a two-member tree sets, rounded to the frame's block; the joiner opens it
/// and keeps what verifies.
#[test]
fn a_writer_seals_the_tree_s_proofs_into_the_welcome() {
    let log = world();
    let (_, _, today) = add_bob(&log, None, true);
    let (_, mut bob, welcome) = add_bob(&log, Some(&[FLAG]), true);
    assert_eq!(welcome[..4], WELCOME_FRAME_KT_MAGIC);
    let block = welcome_proofs_block_len(welcome_proofs_blocks(2));
    assert_eq!(
        welcome.len(),
        (today.len() + block).div_ceil(WELCOME_FRAME_BLOCK) * WELCOME_FRAME_BLOCK
    );
    bob.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut bob, &log);
    bob.join_from_welcome(&welcome).unwrap();
    assert_eq!(status(&bob, ALICE, 1, ALICE_PHONE), "verified");
}

/// The block's length is a function of the member count only: an adder
/// that holds nothing, one that holds its own bundle and one that holds
/// every bundle write Welcomes of one length.
#[test]
fn the_block_s_length_says_nothing_of_what_the_adder_holds() {
    let log = world();
    let mut lengths = Vec::new();
    let mut seen = Vec::new();
    for holds in 0..3 {
        let (mut alice, bob, mut carol, _) = people();
        alice.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
        if holds > 0 {
            ready(&mut alice, &log);
        }
        if holds > 1 {
            let out = json(
                &alice
                    .kt_receive_proof(&log.bundle(BOB, device_key(2)))
                    .unwrap(),
            );
            assert_eq!(out["outcome"], "verified", "{out}");
            alice
                .kt_receive_proof(&log.bundle(CAROL, device_key(3)))
                .unwrap();
        }
        flags(&mut alice, &[FLAG]);
        alice.create_group(G).unwrap();
        let first = alice
            .add_member(G, &bob.generate_key_package().unwrap())
            .unwrap();
        alice.merge_pending_commit(G).unwrap();
        let second = alice
            .add_member(G, &carol.generate_key_package().unwrap())
            .unwrap();
        alice.merge_pending_commit(G).unwrap();
        let welcome = second.welcome.unwrap();
        assert_eq!(welcome[..4], WELCOME_FRAME_KT_MAGIC);
        lengths.push((first.welcome.unwrap().len(), welcome.len()));
        carol.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
        head(&mut carol, &log);
        carol.join_from_welcome(&welcome).unwrap();
        seen.push((
            status(&carol, ALICE, 1, ALICE_PHONE),
            status(&carol, BOB, 2, BOB_PHONE),
        ));
    }
    assert_eq!(lengths[0], lengths[1]);
    assert_eq!(lengths[1], lengths[2]);
    // And what the three blocks held differs: nothing, Alice's own, and
    // Bob's too.
    let seen: Vec<(&str, &str)> = seen.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    assert_eq!(
        seen,
        [
            ("unverified", "unverified"),
            ("verified", "unverified"),
            ("verified", "verified"),
        ]
    );
}

/// A Welcome joined before the joiner's first head: its bundles wait, and
/// verify once a head is taken.
#[test]
fn a_welcome_joined_before_the_first_head_verifies_after_it() {
    let log = world();
    let (_, mut bob, welcome) = add_bob(&log, Some(&[FLAG]), true);
    bob.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    bob.join_from_welcome(&welcome).unwrap();
    assert_eq!(state(&bob)["waiting"], 1);
    let out = head(&mut bob, &log);
    assert_eq!(out["outcome"], "ok", "{out}");
    assert_eq!(out["rechecked"], 1, "{out}");
    assert_eq!(state(&bob)["waiting"], 0);
    assert_eq!(status(&bob, ALICE, 1, ALICE_PHONE), "verified");
}

/// The frame set: this device's own bundle, the same answer until a send
/// that carried it is taken, then nothing until something is owed; a leaf
/// this device's commit added rides its next frame and stays owed until
/// that send is taken.
#[test]
fn own_and_owed_bundles_ride_frames_until_a_send_is_taken() {
    let log = world();
    let (mut alice, mut bob, welcome) = add_bob(&log, Some(&[FLAG]), true);
    bob.join_from_welcome(&welcome).unwrap();
    // Bob's bundle came with no key package fetch of Alice's here: the add
    // still owes it, but nothing is kept to send.
    assert_eq!(state(&alice)["owedLeaves"], 1);
    let first = alice.kt_frame_proofs(G).unwrap();
    assert_eq!(first, alice.kt_frame_proofs(G).unwrap());
    assert_eq!(carried(&first), vec![(ALICE.to_owned(), device_key(1))]);
    assert_eq!(state(&alice)["ownOwed"], true);
    let kt = json(&first)["kt"].as_str().unwrap().to_owned();
    alice.kt_frame_proofs_sent(G, &kt, None).unwrap();
    assert_eq!(state(&alice)["ownOwed"], false);
    assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}");

    // Carol's key package came with her bundle; Alice adds her.
    let (_, _, mut carol, _) = people();
    let out = json(
        &alice
            .kt_receive_proof(&log.bundle(CAROL, device_key(3)))
            .unwrap(),
    );
    assert_eq!(out["outcome"], "verified", "{out}");
    let add = alice
        .add_member(G, &carol.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    carol.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let next = alice.kt_frame_proofs(G).unwrap();
    assert_eq!(carried(&next), vec![(CAROL.to_owned(), device_key(3))]);
    assert_eq!(state(&alice)["owedLeaves"], 2);
    let kt = json(&next)["kt"].as_str().unwrap().to_owned();
    alice.kt_frame_proofs_sent(G, &kt, None).unwrap();
    assert_eq!(state(&alice)["owedLeaves"], 1, "Bob is still owed");
    assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}");
    // A string that does not decode changes nothing and is not an error.
    alice.kt_frame_proofs_sent(G, "not base64 !", None).unwrap();
    alice
        .kt_frame_proofs_sent(b"no such group", &kt, Some(&[BOB_PHONE.to_owned()]))
        .unwrap();
}

/// Alice, ready with the flag, holding Carol's bundle, founds G and adds Bob,
/// Carol and Dave (they need not join: only Alice's records are read).
fn alice_adds_three(log: &KtLog) -> Client {
    let (mut alice, mut bob, mut carol, mut dave) = people();
    ready(&mut alice, log);
    flags(&mut alice, &[FLAG]);
    let out = json(
        &alice
            .kt_receive_proof(&log.bundle(CAROL, device_key(3)))
            .unwrap(),
    );
    assert_eq!(out["outcome"], "verified", "{out}");
    alice.create_group(G).unwrap();
    for joiner in [&mut bob, &mut carol, &mut dave] {
        alice
            .add_member(G, &joiner.generate_key_package().unwrap())
            .unwrap();
        alice.merge_pending_commit(G).unwrap();
    }
    alice
}

fn sent_to(c: &mut Client, frame: &str, recipients: &[&str]) {
    let kt = json(frame)["kt"].as_str().unwrap().to_owned();
    let to: Vec<String> = recipients.iter().map(|id| (*id).to_owned()).collect();
    c.kt_frame_proofs_sent(G, &kt, Some(&to)).unwrap();
}

/// A send marks only the devices it reached: a bundle stays owed, and rides
/// the next frame, until a send has reached every other leaf of the group.
/// An id that names no leaf, and an empty list, mark nothing.
#[test]
fn a_bundle_stays_owed_to_the_leaves_a_send_did_not_reach() {
    let log = world();
    let mut alice = alice_adds_three(&log);
    let first = alice.kt_frame_proofs(G).unwrap();
    let own_and_carol = vec![
        (ALICE.to_owned(), device_key(1)),
        (CAROL.to_owned(), device_key(3)),
    ];
    assert_eq!(carried(&first), own_and_carol);
    assert_eq!(state(&alice)["owedLeaves"], 3);

    sent_to(&mut alice, &first, &[]);
    assert_eq!(
        state(&alice)["ownOwed"],
        true,
        "an empty send marks nothing"
    );
    assert_eq!(state(&alice)["owedLeaves"], 3);
    let again = alice.kt_frame_proofs(G).unwrap();
    assert_eq!(carried(&again), own_and_carol);

    let nobody = "dddddddd-2222-4222-8222-000000000000";
    sent_to(&mut alice, &again, &[BOB_PHONE, DAVE_PHONE, nobody]);
    assert_eq!(state(&alice)["ownOwed"], true, "Carol not reached");
    assert_eq!(state(&alice)["owedLeaves"], 2, "Carol's reached everyone");
    let own = alice.kt_frame_proofs(G).unwrap();
    assert_eq!(carried(&own), vec![(ALICE.to_owned(), device_key(1))]);

    sent_to(&mut alice, &own, &[ALICE_PHONE, CAROL_PHONE]);
    assert_eq!(state(&alice)["ownOwed"], false);
    assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}");
}

fn remove(c: &mut Client, actor: &str) {
    let leaf = c
        .roster(G)
        .unwrap()
        .into_iter()
        .find(|entry| {
            entry
                .identity
                .as_ref()
                .is_ok_and(|identity| identity.actor_id == actor)
        })
        .unwrap();
    c.remove_member(G, leaf.leaf_index, &leaf.leaf_key).unwrap();
    c.merge_pending_commit(G).unwrap();
}

/// A leaf a bundle had not reached that leaves the group is not waited on,
/// for this device's own bundle and for an owed leaf's, and a mark with no
/// recipients reaches every leaf.
#[test]
fn a_leaf_that_leaves_is_not_waited_on() {
    let log = world();
    let mut alice = alice_adds_three(&log);
    let first = alice.kt_frame_proofs(G).unwrap();
    sent_to(&mut alice, &first, &[BOB_PHONE]);
    assert_eq!(state(&alice)["ownOwed"], true, "Carol and Dave not reached");
    assert_eq!(state(&alice)["owedLeaves"], 3, "Carol's not reached Dave");
    remove(&mut alice, DAVE);
    assert_eq!(state(&alice)["ownOwed"], true, "Carol not reached");
    assert_eq!(
        state(&alice)["owedLeaves"],
        1,
        "Carol's reached all; Dave left"
    );
    remove(&mut alice, CAROL);
    assert_eq!(state(&alice)["ownOwed"], false);
    assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}");

    let mut alice = alice_adds_three(&log);
    let first = alice.kt_frame_proofs(G).unwrap();
    let kt = json(&first)["kt"].as_str().unwrap().to_owned();
    alice.kt_frame_proofs_sent(G, &kt, None).unwrap();
    assert_eq!(state(&alice)["ownOwed"], false);
    assert_eq!(
        state(&alice)["owedLeaves"],
        2,
        "Bob's and Dave's are kept by none"
    );
}

/// A leaf no send reaches (a device the server no longer delivers to, still
/// in the tree) is not waited on past four taken sends of one bundle.
#[test]
fn a_leaf_no_send_reaches_is_not_waited_on_past_four_sends() {
    let log = world();
    let mut alice = alice_adds_three(&log);
    for n in 1..=3 {
        let frame = alice.kt_frame_proofs(G).unwrap();
        assert_eq!(carried(&frame).len(), 2, "send {n}: own and Carol's");
        sent_to(&mut alice, &frame, &[BOB_PHONE]);
        assert_eq!(state(&alice)["ownOwed"], true, "send {n}");
        assert_eq!(state(&alice)["owedLeaves"], 3, "send {n}");
    }
    let frame = alice.kt_frame_proofs(G).unwrap();
    sent_to(&mut alice, &frame, &[BOB_PHONE]);
    assert_eq!(state(&alice)["ownOwed"], false);
    assert_eq!(
        state(&alice)["owedLeaves"],
        2,
        "Bob's and Dave's are kept by none"
    );
    assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}");
}

/// A send that reached no device (an empty recipient list) marks nothing
/// and is not one of a bundle's four taken sends: however many of them
/// there are, the bundles stay owed, and the fourth send that reaches a
/// device is still what stops a leaf being waited on.
#[test]
fn a_send_that_reached_no_device_is_not_one_of_the_four() {
    let log = world();
    let mut alice = alice_adds_three(&log);
    for n in 1..=6 {
        let frame = alice.kt_frame_proofs(G).unwrap();
        assert_eq!(carried(&frame).len(), 2, "empty send {n}: own and Carol's");
        sent_to(&mut alice, &frame, &[]);
        assert_eq!(state(&alice)["ownOwed"], true, "empty send {n}");
        assert_eq!(state(&alice)["owedLeaves"], 3, "empty send {n}");
    }
    for n in 1..=3 {
        let frame = alice.kt_frame_proofs(G).unwrap();
        assert_eq!(carried(&frame).len(), 2, "send {n}: own and Carol's");
        sent_to(&mut alice, &frame, &[BOB_PHONE]);
        assert_eq!(state(&alice)["ownOwed"], true, "send {n}");
        assert_eq!(state(&alice)["owedLeaves"], 3, "send {n}");
    }
    let frame = alice.kt_frame_proofs(G).unwrap();
    sent_to(&mut alice, &frame, &[BOB_PHONE]);
    assert_eq!(state(&alice)["ownOwed"], false, "the fourth taken send");
    assert_eq!(
        state(&alice)["owedLeaves"],
        2,
        "Bob's and Dave's are kept by none"
    );
}

/// In a group with no leaf but this device's, an empty mark still records
/// that nobody is owed this device's bundle: it is not carried on forever.
#[test]
fn an_empty_send_in_a_group_alone_owes_nobody() {
    let log = world();
    let mut alice = alice_adds_three(&log);
    remove(&mut alice, BOB);
    remove(&mut alice, CAROL);
    remove(&mut alice, DAVE);
    let frame = alice.kt_frame_proofs(G).unwrap();
    assert_eq!(state(&alice)["ownOwed"], true, "{frame}");
    let kt = json(&frame)["kt"].as_str().unwrap().to_owned();
    alice.kt_frame_proofs_sent(G, &kt, Some(&[])).unwrap();
    assert_eq!(state(&alice)["ownOwed"], false);
}

/// A bundle older than the bound is not handed on, and reads `unverified`.
#[test]
fn a_bundle_past_the_bound_is_not_relayed() {
    use peachy_keytrans::profile::params::PROOF_MAX_AGE_MS;
    let mut log = world();
    let (mut alice, mut bob, welcome) = add_bob(&log, Some(&[FLAG]), true);
    bob.join_from_welcome(&welcome).unwrap();
    let (_, _, mut carol, _) = people();
    alice
        .kt_receive_proof(&log.bundle(CAROL, device_key(3)))
        .unwrap();
    let add = alice
        .add_member(G, &carol.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    carol.join_from_welcome(&add.welcome.unwrap()).unwrap();
    assert_eq!(state(&alice)["kept"], 1);
    let before = carried(&alice.kt_frame_proofs(G).unwrap());
    assert!(before.iter().any(|(actor, _)| actor == ALICE), "{before:?}");
    assert!(before.iter().any(|(actor, _)| actor == CAROL), "{before:?}");
    later(&mut log, PROOF_MAX_AGE_MS);
    assert_eq!(status(&alice, CAROL, 3, CAROL_PHONE), "unverified");
    assert_eq!(state(&alice)["kept"], 0);
    // Alice's own bundle is past the bound too: nothing is relayed.
    assert_eq!(alice.kt_frame_proofs(G).unwrap(), "{}");
    // Her own, refreshed, rides again; Carol's does not.
    head(&mut alice, &log);
    let ask = alice.kt_proof_request().unwrap();
    let out = json(&alice.kt_apply_proof(&ask, &log.answer(&ask)).unwrap());
    assert_eq!(out["outcome"], "ok", "{out}");
    let after = carried(&alice.kt_frame_proofs(G).unwrap());
    assert!(after.iter().any(|(actor, _)| actor == ALICE), "{after:?}");
    assert!(!after.iter().any(|(actor, _)| actor == CAROL), "{after:?}");
}

/// Waiting: a frame's bundle for a device in none of this client's groups,
/// or anchored at a past entry this client does not hold, does not wait; a
/// held leaf's bundle anchored past the newest head waits, a second for the
/// same device replaces the first, and both are rechecked after a head.
#[test]
fn only_a_held_leaf_s_bundle_from_a_newer_head_waits() {
    let mut log = world();
    let (mut alice, mut bob, welcome) = add_bob(&log, Some(&[FLAG]), true);
    bob.join_from_welcome(&welcome).unwrap();
    // Two days on: a distinguished entry newer than Alice's head.
    later(&mut log, 2 * 24 * 3_600_000);
    // Dave is in none of Alice's groups.
    let dave = log.bundle_struct(DAVE, device_key(4));
    let out = json(&alice.kt_receive_proof_set(&log.proof_set(&[dave])).unwrap());
    assert_eq!(out[0]["outcome"], "need_head", "{out}");
    assert_eq!(state(&alice)["waiting"], 0);
    // A made-up anchor below the newest entry Alice holds.
    let mut made_up = log.bundle_struct(BOB, device_key(2));
    made_up.credential.position = 1;
    let out = json(
        &alice
            .kt_receive_proof_set(&log.proof_set(&[made_up]))
            .unwrap(),
    );
    assert_eq!(out[0]["outcome"], "missing", "{out}");
    assert_eq!(state(&alice)["waiting"], 0);
    // Bob is a leaf of G: his bundle from the newer head waits, once.
    for _ in 0..2 {
        let bob_bundle = log.bundle_struct(BOB, device_key(2));
        let out = json(
            &alice
                .kt_receive_proof_set(&log.proof_set(&[bob_bundle]))
                .unwrap(),
        );
        assert_eq!(out[0]["outcome"], "need_head", "{out}");
        assert_eq!(state(&alice)["waiting"], 1);
    }
    let out = head(&mut alice, &log);
    assert_eq!(out["rechecked"], 1, "{out}");
    assert_eq!(state(&alice)["waiting"], 0);
    assert_eq!(status(&alice, BOB, 2, BOB_PHONE), "verified");
}

// ---- What a reader does with a block, whatever the adder wrote --------------

/// Alice founds G, adds Bob and Carol's key package as a joiner, and seals
/// `set` into the Welcome in place of her own block: what a member with a
/// modified client can send. Returns Carol and that Welcome.
fn welcome_carrying(log: &KtLog, set: &[u8], plaintext_len: usize) -> (Client, Vec<u8>) {
    use peachy_mls_core::welcome_frame::{
        frame_welcome_with_proofs, seal_proofs_block_to_with_nonce, WELCOME_KT_EXPORTER_LABEL,
    };
    let (mut alice, _, mut carol, _) = people();
    ready(&mut alice, log);
    flags(&mut alice, &[FLAG]);
    alice.create_group(G).unwrap();
    let add = alice
        .add_member(G, &carol.generate_key_package().unwrap())
        .unwrap();
    alice.merge_pending_commit(G).unwrap();
    let written = add.welcome.unwrap();
    let welcome = unframe_welcome_parts(&written).unwrap().welcome.to_vec();
    let key = alice
        .export_secret(G, WELCOME_KT_EXPORTER_LABEL, G, 32)
        .unwrap();
    let block = seal_proofs_block_to_with_nonce(&key, set, plaintext_len, &[7; 12]).unwrap();
    let framed = frame_welcome_with_proofs(&welcome, None, &block, 0).unwrap();
    carol.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut carol, log);
    (carol, framed)
}

/// One account whose credential holds a value of 900 KiB, beside 255
/// device proofs: the block is read without a copy of the credential per
/// device, the account is skipped whole (its value is no account value), and
/// the join completes.
#[test]
fn a_huge_credential_beside_many_devices_is_read_once_and_skipped() {
    use peachy_keytrans::profile::proof_bundle::{AccountProofs, PROOF_SET_FORMAT};
    use peachy_mls_core::welcome_frame::WELCOME_PROOFS_MAX;
    let log = world();
    let real = log.bundle_struct(ALICE, device_key(1));
    let mut credential = real.credential.clone();
    credential.value.value = vec![0x5a; 900 * 1024];
    let set = ProofSet {
        config_version: real.config_version,
        format: PROOF_SET_FORMAT,
        accounts: vec![AccountProofs {
            credential,
            devices: vec![real.device.clone(); 255],
        }],
    };
    let set = set.to_bytes().unwrap();
    assert!(set.len() + 4 <= WELCOME_PROOFS_MAX);
    let (mut carol, welcome) = welcome_carrying(&log, &set, WELCOME_PROOFS_MAX);
    carol.join_from_welcome(&welcome).unwrap();
    assert_eq!(status(&carol, ALICE, 1, ALICE_PHONE), "unverified");
}

/// A block one 4,096-byte block longer than the most a writer fills is
/// refused before it is opened; one of exactly that length is read.
#[test]
fn a_block_past_one_mib_is_malformed_before_it_is_opened() {
    use peachy_mls_core::welcome_frame::{
        seal_proofs_block_to_with_nonce, WELCOME_PROOFS_BLOCK, WELCOME_PROOFS_MAX,
    };
    assert_eq!(WELCOME_PROOFS_MAX, 1024 * 1024);
    let log = world();
    let empty = ProofSet::from_bundles(&[]).unwrap().to_bytes().unwrap();
    let (mut carol, welcome) = welcome_carrying(&log, &empty, WELCOME_PROOFS_MAX);
    carol.join_from_welcome(&welcome).unwrap();

    // The sealer will not write a longer one; build its bytes by hand.
    assert!(seal_proofs_block_to_with_nonce(
        &[0; 32],
        &empty,
        WELCOME_PROOFS_MAX + WELCOME_PROOFS_BLOCK,
        &[7; 12]
    )
    .is_err());
    let inner = unframe_welcome_parts(&welcome).unwrap().welcome.to_vec();
    let n = 12 + WELCOME_PROOFS_MAX + WELCOME_PROOFS_BLOCK + 16;
    let mut long = WELCOME_FRAME_KT_MAGIC.to_vec();
    long.extend_from_slice(&u32::try_from(inner.len()).unwrap().to_be_bytes());
    long.extend_from_slice(&inner);
    long.extend_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
    long.resize(long.len() + n, 0x11);
    assert!(unframe_welcome_parts(&long).is_err());
}

/// A Welcome's set is read for its first 128 accounts only: Alice's
/// account in 128th place verifies her, in 129th it is not read.
#[test]
fn a_reader_reads_at_most_128_accounts_of_a_set() {
    let mut log = KtLog::new();
    for (actor, tag, device) in [
        (ALICE, 1, ALICE_PHONE),
        (BOB, 2, BOB_PHONE),
        (CAROL, 3, CAROL_PHONE),
        (DAVE, 4, DAVE_PHONE),
    ] {
        log.put_account(
            actor,
            account_key(actor),
            set(vec![entry(actor, tag, device)]),
        );
    }
    let fillers: Vec<(String, u8)> = (5..=132u8)
        .map(|tag| (format!("00000000-0000-4000-8000-{tag:012x}"), tag))
        .collect();
    let accounts = fillers
        .iter()
        .map(|(actor, tag)| {
            (
                actor.clone(),
                account_key(actor),
                set(vec![entry(actor, *tag, &format!("{actor}-device"))]),
            )
        })
        .collect();
    log.put_accounts_at(6 * 3_600_000, accounts);
    log.settle(60 * 60 * 1000);
    for (before, alice_reads) in [(127, "verified"), (128, "unverified")] {
        let mut bundles: Vec<ProofBundle> = fillers[..before]
            .iter()
            .map(|(actor, tag)| log.bundle_struct(actor, device_key(*tag)))
            .collect();
        bundles.push(log.bundle_struct(ALICE, device_key(1)));
        let set = ProofSet::from_bundles(&bundles).unwrap();
        assert_eq!(set.accounts.len(), before + 1);
        let set = set.to_bytes().unwrap();
        let plaintext = (set.len() + 4).div_ceil(4096) * 4096;
        let (mut carol, welcome) = welcome_carrying(&log, &set, plaintext);
        carol.join_from_welcome(&welcome).unwrap();
        assert_eq!(
            status(&carol, ALICE, 1, ALICE_PHONE),
            alice_reads,
            "Alice's account after {before}"
        );
    }
}

/// A Welcome's set is read only for the pairs that match a leaf of the tree
/// being joined, each once: Dave, in no seat of G, is not verified from it,
/// and Alice's pair repeated two hundred times is read once.
#[test]
fn a_welcome_reads_only_the_joined_tree_s_pairs_once_each() {
    let log = world();
    let alice = log.bundle_struct(ALICE, device_key(1));
    let dave = log.bundle_struct(DAVE, device_key(4));
    let mut set = ProofSet::from_bundles(&[alice, dave]).unwrap();
    let again = set.accounts[0].devices[0].clone();
    set.accounts[0]
        .devices
        .extend(std::iter::repeat_n(again, 200));
    let set = set.to_bytes().unwrap();
    let plaintext = (set.len() + 4).div_ceil(4096) * 4096;
    let (mut carol, welcome) = welcome_carrying(&log, &set, plaintext);
    carol.join_from_welcome(&welcome).unwrap();
    assert_eq!(status(&carol, ALICE, 1, ALICE_PHONE), "verified");
    assert_eq!(status(&carol, DAVE, 4, DAVE_PHONE), "unverified");
}

/// A transcript frame's set answers one result a pair, in its order: an
/// account whose value is no account value, and a pair repeated, are
/// `missing`; a set longer than any writer puts in a frame is no set.
#[test]
fn a_frame_set_answers_one_result_a_pair_in_order() {
    let log = world();
    let (_, mut bob, ..) = people();
    bob.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut bob, &log);
    let alice = log.bundle_struct(ALICE, device_key(1));
    let carol = log.bundle_struct(CAROL, device_key(3));
    let mut junk = log.bundle_struct(DAVE, device_key(4));
    junk.credential.value.value = vec![0x5a; 40];
    let mut set = ProofSet::from_bundles(&[alice, junk, carol]).unwrap();
    let again = set.accounts[0].devices[0].clone();
    set.accounts[0].devices.push(again.clone());
    let out = json(&bob.kt_receive_proof_set(&set.to_bytes().unwrap()).unwrap());
    let outcomes: Vec<&str> = out
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(
        outcomes,
        ["verified", "missing", "missing", "verified"],
        "{out}"
    );

    set.accounts[0]
        .devices
        .extend(std::iter::repeat_n(again, 200));
    let long = set.to_bytes().unwrap();
    assert!(long.len() > 16 * 1024);
    assert_eq!(bob.kt_receive_proof_set(&long).unwrap(), "[]");
}

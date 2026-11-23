// SPDX-License-Identifier: MIT
//! A Welcome's INNER length says neither who made it nor the group's state
//! to the byte (docs/delivery.md §The padded Welcome frame).
//!
//! The server parses every framed Welcome a `SubmitCommit` carries, to check
//! its KeyPackageRefs, so it reads the raw Welcome's own length three ways:
//! the frame's clear `len`, the encrypted GroupInfo's `<V>` length, and where
//! the ciphertext ends and the fill begins. The frame's fill hides nothing
//! from it. Before the GroupInfo carried its pad (`peachy_welcome_pad`,
//! [`peachy_mls_core::welcome_frame::PEACHY_WELCOME_PAD`]), that length named
//! the adder of a small group and gave the group's state to the byte: a
//! DM's disappearing timer and Advanced Chat Privacy, a group's name length
//! and admin count. Each test here would see that leak without the pad, and
//! holds its absence now. What still shows, and is said to: the state's size
//! to the 256-byte block.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use std::collections::{BTreeMap, BTreeSet};

use peachy_mls_core::envelope::{seal_group_id_envelope, ENVELOPE_KIND_COMMIT};
use peachy_mls_core::issuer::TestIssuer;
use peachy_mls_core::welcome_frame::{unframe_welcome, WELCOME_FRAME_MAGIC};
use peachy_mls_core::Client;
use support::{client, issuer};

const G: &[u8] = b"0f8e2a1c-5b7d-4e9a-8c3f-2d1b6a9e7c40";

fn actor(i: usize) -> String {
    format!("{i:08x}-0000-4000-8000-{i:012x}")
}

fn device(i: usize) -> String {
    format!("{i:08x}-1111-4111-8111-{i:012x}")
}

/// MLS's variable-length integer, as `<V>` vectors carry it.
fn varint(bytes: &[u8], at: &mut usize) -> usize {
    let first = bytes[*at];
    let n = 1usize << (first >> 6);
    let mut value = usize::from(first & 0x3f);
    for i in 1..n {
        value = (value << 8) | usize::from(bytes[*at + i]);
    }
    *at += n;
    value
}

/// What the server reads off a framed Welcome without any key: the frame's
/// length, the clear `len`, and the encrypted GroupInfo's own length, by the
/// same walk it makes to reach the KeyPackageRefs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Seen {
    frame: usize,
    len: usize,
    group_info: usize,
}

fn server_view(framed: &[u8]) -> Seen {
    assert_eq!(framed[..4], WELCOME_FRAME_MAGIC);
    let len = u32::from_be_bytes(framed[4..8].try_into().unwrap()) as usize;
    let raw = unframe_welcome(framed).unwrap();
    assert_eq!(raw.len(), len, "the clear len is the raw Welcome's");
    // MLSMessage { version, wire_format, Welcome { cipher_suite,
    // secrets<V>, encrypted_group_info<V> } }.
    assert_eq!(raw[..4], [0x00, 0x01, 0x00, 0x03], "a clear MLS Welcome");
    let mut at = 6;
    let secrets = varint(raw, &mut at);
    at += secrets;
    let group_info = varint(raw, &mut at);
    at += group_info;
    assert_eq!(at, len, "the raw Welcome is its secrets and its GroupInfo");
    Seen {
        frame: framed.len(),
        len,
        group_info,
    }
}

// ---- The group's state ------------------------------------------------------

/// A DM's state as the apps write it, with `extra` keys.
fn dm_state(extra: &str) -> String {
    format!(
        r#"{{"v":1,"n":"","adm":["{}","{}"],"dm":true{extra}}}"#,
        actor(0),
        actor(1)
    )
}

/// A group's state: its name and its first `admins` accounts as admins.
fn group_state(name: &str, admins: usize) -> String {
    let adm: Vec<String> = (0..admins).map(|i| format!("\"{}\"", actor(i))).collect();
    format!(r#"{{"v":1,"n":"{name}","adm":[{}]}}"#, adm.join(","))
}

/// Accounts `0..accounts`, one device each, founded with `state` and added
/// one commit each; then account 1 sets `after` (a timer, Advanced Chat
/// Privacy) if given, which every member follows. Returns the members, a
/// fresh laptop of account 1 not yet seated, and the wire length of the last
/// commit (the change, or a rotation where there is none).
fn world(accounts: usize, state: &str, after: Option<&str>) -> (Vec<Client>, Client, usize) {
    let s = issuer();
    let mut m: Vec<Client> = (0..accounts)
        .map(|i| client(&s, i as u8 + 1, &actor(i), &device(i)))
        .collect();
    let laptop = client(&s, 99, &actor(1), &device(99));
    m[0].create_group(G).unwrap();
    m[0].set_group_meta(G, state.as_bytes()).unwrap();
    m[0].merge_pending_commit(G).unwrap();
    for i in 1..accounts {
        let kp = m[i].generate_key_package().unwrap();
        let b = m[0].add_member(G, &kp).unwrap();
        m[0].merge_pending_commit(G).unwrap();
        for x in m.iter_mut().take(i).skip(1) {
            x.process_commit(G, &b.commit).unwrap();
        }
        m[i].join_from_welcome(&b.welcome.unwrap()).unwrap();
    }
    let commit = match after {
        Some(next) => m[0].set_group_meta(G, next.as_bytes()).unwrap().commit,
        None => m[0].self_update(G).unwrap().commit,
    };
    m[0].merge_pending_commit(G).unwrap();
    for x in m.iter_mut().skip(1) {
        x.process_commit(G, &commit).unwrap();
    }
    let wire = seal_group_id_envelope(G, ENVELOPE_KIND_COMMIT, &commit)
        .unwrap()
        .len();
    (m, laptop, wire)
}

/// `m[by]` seats `laptop` (a person linking a device seats it in every
/// conversation, one Welcome each), and drops the commit again.
fn seat(m: &mut [Client], by: usize, laptop: &Client) -> Seen {
    let kp = laptop.generate_key_package().unwrap();
    let b = m[by].add_member(G, &kp).unwrap();
    m[by].clear_pending_commit(G).unwrap();
    server_view(&b.welcome.unwrap())
}

/// The server never sees a DM's disappearing
/// timer or Advanced Chat Privacy. The commit that switches either is a
/// rotation's length; and now so is every later Welcome into the DM, by
/// its frame, its clear `len` and its encrypted GroupInfo, whoever seats.
#[test]
fn a_dms_timer_and_advanced_chat_privacy_give_one_welcome() {
    let settings = [
        ("default", None),
        ("timer 1h", Some(r#","dis":3600"#)),
        ("timer 1d", Some(r#","dis":86400"#)),
        ("timer 1w", Some(r#","dis":604800"#)),
        ("acp", Some(r#","acp":true"#)),
        ("both", Some(r#","dis":86400,"acp":true"#)),
    ];
    let mut commits = BTreeSet::new();
    let mut seen: BTreeMap<Seen, Vec<String>> = BTreeMap::new();
    for (label, extra) in settings {
        let after = extra.map(dm_state);
        let (mut m, laptop, wire) = world(2, &dm_state(""), after.as_deref());
        commits.insert(wire);
        for by in 0..2 {
            seen.entry(seat(&mut m, by, &laptop))
                .or_default()
                .push(format!("{label}, seated by leaf {by}"));
        }
    }
    eprintln!("DM: commits on the wire {commits:?}; Welcomes {seen:?}");
    assert_eq!(
        commits.len(),
        1,
        "a setting's commit is a rotation's length"
    );
    assert_eq!(
        seen.len(),
        1,
        "a Welcome's length shows a DM's setting: {seen:?}"
    );
}

/// docs/metadata.md G1: a group's name, admins and the rest are
/// hidden but for their size to the 256-byte block. A Welcome now shows no
/// finer: a name of up to a few dozen bytes, and a second or third admin,
/// leave one length.
#[test]
fn a_groups_name_length_and_admin_count_hide_within_a_block() {
    let states = [
        ("unnamed, 1 admin", group_state("", 1)),
        ("Book club, 1 admin", group_state("Book club", 1)),
        (
            "a long name, 1 admin",
            group_state("Thursday climbing and dinner after", 1),
        ),
        ("unnamed, 2 admins", group_state("", 2)),
        ("Book club, 3 admins", group_state("Book club", 3)),
    ];
    let mut seen: BTreeMap<Seen, Vec<&str>> = BTreeMap::new();
    for (label, state) in &states {
        assert!(state.len() < 200, "{label} stays inside one block");
        let (mut m, laptop, _) = world(3, state, None);
        seen.entry(seat(&mut m, 1, &laptop))
            .or_default()
            .push(label);
    }
    eprintln!("group: Welcomes {seen:?}");
    assert_eq!(
        seen.len(),
        1,
        "a Welcome's length shows a group's name or admins: {seen:?}"
    );
}

/// What still shows, and the docs say so: the state's size to the block. A
/// state past a block moves the Welcome by whole blocks, and by nothing
/// finer.
#[test]
fn a_large_state_shows_by_the_block_and_no_finer() {
    let (mut small, laptop, _) = world(2, &dm_state(""), None);
    let small = seat(&mut small, 1, &laptop);
    let mut by_growth = BTreeSet::new();
    for filler in [596usize, 600, 604] {
        let big_state = dm_state(&format!(r#","zz":"{}""#, "x".repeat(filler)));
        let (mut big, laptop, _) = world(2, &big_state, None);
        let big = seat(&mut big, 1, &laptop);
        eprintln!("DM state +{filler}: {small:?} -> {big:?}");
        assert!(big.len > small.len, "a large state shows");
        assert_eq!(
            (big.len - small.len) % 256,
            0,
            "a large state shows by the block only"
        );
        by_growth.insert(big.len - small.len);
    }
    assert_eq!(
        by_growth.len(),
        1,
        "within a block, one length: {by_growth:?}"
    );
}

// ---- The adder's place ------------------------------------------------------

fn tagged(i: u8) -> (String, String) {
    (
        format!("a{i:07x}-0000-4000-8000-{i:012x}"),
        format!("d{i:07x}-1111-4111-8111-{i:012x}"),
    )
}

/// A group whose leaves are the `(tag, person)` given, founded by the first
/// and added one commit each.
fn group(s: &TestIssuer, leaves: &[(u8, u8)]) -> Vec<Client> {
    let mut m: Vec<Client> = leaves
        .iter()
        .map(|&(tag, who)| client(s, tag, &tagged(who).0, &tagged(tag).1))
        .collect();
    m[0].create_group(G).unwrap();
    for i in 1..m.len() {
        let kp = m[i].generate_key_package().unwrap();
        let b = m[0].add_member(G, &kp).unwrap();
        m[0].merge_pending_commit(G).unwrap();
        for x in m.iter_mut().take(i).skip(1) {
            x.process_commit(G, &b.commit).unwrap();
        }
        m[i].join_from_welcome(&b.welcome.unwrap()).unwrap();
    }
    m
}

/// In a DM's third device, leaf 2's path was a class of its own: the raw
/// Welcome named it. Every adder's raw Welcome is one length now.
#[test]
fn the_adders_leaf_no_longer_shows_in_the_inner_length() {
    let s = issuer();
    // Ada's phone, Bo, Ada's laptop.
    let mut m = group(&s, &[(1, 1), (2, 2), (3, 1)]);
    let joiner = client(&s, 4, &tagged(2).0, &tagged(4).1);
    let mut by_seen: BTreeMap<Seen, Vec<usize>> = BTreeMap::new();
    for (adder, x) in m.iter_mut().enumerate() {
        let kp = joiner.generate_key_package().unwrap();
        let b = x.add_member(G, &kp).unwrap();
        x.clear_pending_commit(G).unwrap();
        by_seen
            .entry(server_view(&b.welcome.unwrap()))
            .or_default()
            .push(adder);
    }
    eprintln!("3-leaf DM: Welcome by adder {by_seen:?}");
    assert_eq!(
        by_seen.len(),
        1,
        "the inner length names an adder: {by_seen:?}"
    );
}

/// A sessionless leaf rotation filled its maker's path, and the next
/// Welcome's raw length placed that maker. Not any more.
#[test]
fn the_next_welcome_no_longer_places_a_sessionless_committer() {
    let s = issuer();
    for n in [5u8, 9] {
        let leaves: Vec<(u8, u8)> = (1..=n).map(|i| (i, i)).collect();
        let joiner = client(&s, 100 + n, &tagged(100 + n).0, &tagged(100 + n).1);
        let mut by_seen: BTreeMap<Seen, Vec<usize>> = BTreeMap::new();
        for committer in 0..n as usize {
            let mut m = group(&s, &leaves);
            let c = m[committer].self_update(G).unwrap().commit;
            m[committer].merge_pending_commit(G).unwrap();
            for (i, x) in m.iter_mut().enumerate() {
                if i != committer {
                    x.process_commit(G, &c).unwrap();
                }
            }
            let kp = joiner.generate_key_package().unwrap();
            let b = m[0].add_member(G, &kp).unwrap();
            m[0].clear_pending_commit(G).unwrap();
            by_seen
                .entry(server_view(&b.welcome.unwrap()))
                .or_default()
                .push(committer);
        }
        eprintln!("n={n}: next Welcome by rotating leaf {by_seen:?}");
        assert_eq!(
            by_seen.len(),
            1,
            "n={n}: the inner length places a committer: {by_seen:?}"
        );
    }
}

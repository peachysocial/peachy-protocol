// SPDX-License-Identifier: MIT
//! A framed Welcome's length must not say which member made the add
//! (`mls/core/src/welcome_frame.rs`).
//!
//! An unpadded Welcome carries the ratchet tree after the commit, with the
//! adder's filtered direct path filled with fresh parent nodes of over a
//! kilobyte each, so its length tells which part of the tree the adder sits
//! in. These tests compare the framed Welcome every adder sends
//! with the raw Welcome inside it, and hold that every member, adding the
//! same joiner from the same epoch, sends a Welcome of ONE length: in fresh groups, after
//! every leaf has rotated, around a removed leaf, and on a reseat. That
//! length is a bound from the tree's width, its members and their leaves, so
//! it is also the same whichever members committed since the last add: a
//! framed Welcome's length says nothing of where earlier committers sat.
//!
//! The raw Welcome inside the frame is one length too, and a test says so:
//! the server reads the frame's `len` and the encrypted GroupInfo's own
//! length, so the padding that hides the adder from it is the GroupInfo's
//! pad, inside the encryption (`mls/core/tests/welcome_inner_length.rs` holds
//! the group state's size to its block).

#![cfg(feature = "test-forgery")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use std::collections::BTreeSet;

use peachy_mls_core::issuer::TestIssuer;
use peachy_mls_core::welcome_frame::{
    unframe_welcome, WELCOME_FRAME_BLOCK, WELCOME_FRAME_GAP_MAGIC, WELCOME_FRAME_HEADER_BYTES,
    WELCOME_FRAME_MAGIC, WELCOME_GAP_BLOCK_BYTES,
};
use peachy_mls_core::Client;
use support::{client, issuer};

const G: &[u8] = b"5e0b6c1d-2f3a-4b5c-8d6e-7f8091a2b3c4";

fn actor(i: u8) -> String {
    format!("a{i:07x}-0000-4000-8000-{i:012x}")
}

fn device(i: u8) -> String {
    format!("d{i:07x}-1111-4111-8111-{i:012x}")
}

/// A group whose leaves are, in order, the `(tag, person)` given. The first
/// founds it and adds each later one, so every leaf but the founder's is
/// still sourced from its key package and the parents carry unmerged leaves.
fn group(s: &TestIssuer, leaves: &[(u8, u8)]) -> Vec<Client> {
    let mut m: Vec<Client> = leaves
        .iter()
        .map(|&(tag, who)| client(s, tag, &actor(who), &device(tag)))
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

/// Every member commits once, in order: no leaf is key-package-sourced and
/// no parent left blank by the founding stays blank.
fn rotate_all(m: &mut [Client]) {
    for by in 0..m.len() {
        let c = m[by].self_update(G).unwrap().commit;
        m[by].merge_pending_commit(G).unwrap();
        for (i, x) in m.iter_mut().enumerate() {
            if i != by {
                x.process_commit(G, &c).unwrap();
            }
        }
    }
}

/// `m[by]` removes the leaf at `leaf`, and everybody else follows.
fn remove(m: &mut Vec<Client>, by: usize, leaf: u32, gone: usize) {
    let c = m[by].remove_leaf(G, leaf).unwrap().commit;
    m[by].merge_pending_commit(G).unwrap();
    for (i, x) in m.iter_mut().enumerate() {
        if i != by && i != gone {
            x.process_commit(G, &c).unwrap();
        }
    }
    m.remove(gone);
}

/// Each member in turn, from the same epoch, adds a fresh key package of
/// `joiner` and drops the commit again. The Welcome each one sends.
fn welcomes(m: &mut [Client], joiner: &Client) -> Vec<Vec<u8>> {
    welcomes_and_bounds(m, joiner).0
}

/// The raw Welcome inside each of `framed`.
fn unframed(framed: &[Vec<u8>]) -> Vec<Vec<u8>> {
    framed
        .iter()
        .map(|bytes| unframe_welcome(bytes).unwrap().to_vec())
        .collect()
}

/// [`welcomes`], with the raw Welcome bound each adder padded to.
fn welcomes_and_bounds(m: &mut [Client], joiner: &Client) -> (Vec<Vec<u8>>, Vec<Option<usize>>) {
    m.iter_mut()
        .map(|x| {
            let kp = joiner.generate_key_package().unwrap();
            let b = x.add_member(G, &kp).unwrap();
            x.clear_pending_commit(G).unwrap();
            (b.welcome.unwrap(), x.welcome_bound_seen())
        })
        .unzip()
}

/// The frame's length for the largest of `raw`.
fn tightest(raw: &[Vec<u8>]) -> usize {
    let largest = raw.iter().map(Vec::len).max().unwrap();
    (WELCOME_FRAME_HEADER_BYTES + largest).div_ceil(WELCOME_FRAME_BLOCK) * WELCOME_FRAME_BLOCK
}

/// [`tightest`] for a reseat's frame, which carries a gap block of one
/// length whatever it holds (`welcome_frame.rs` §The gap block).
fn tightest_with_gap(raw: &[Vec<u8>]) -> usize {
    let largest = raw.iter().map(Vec::len).max().unwrap();
    (WELCOME_FRAME_HEADER_BYTES + largest + WELCOME_GAP_BLOCK_BYTES).div_ceil(WELCOME_FRAME_BLOCK)
        * WELCOME_FRAME_BLOCK
}

/// The heart of it: every member's framed Welcome is one length, padded to
/// one bound every adder computes alike, which no member's raw Welcome
/// exceeds; and the frame opens to the raw Welcome its adder built.
fn assert_one_length(label: &str, m: &mut [Client], joiner: &Client) -> usize {
    let (framed, bounds) = welcomes_and_bounds(m, joiner);
    let raw = unframed(&framed);
    let bounds: BTreeSet<Option<usize>> = bounds.into_iter().collect();
    assert_eq!(
        bounds.len(),
        1,
        "{label}: adders' bounds differ: {bounds:?}"
    );
    let bound = bounds.into_iter().next().unwrap().unwrap();
    let raw_lens: Vec<usize> = raw.iter().map(Vec::len).collect();
    assert!(
        raw_lens.iter().all(|&len| len == bound),
        "{label}: a raw Welcome {raw_lens:?} is not the bound {bound}"
    );
    let lens: BTreeSet<usize> = framed.iter().map(Vec::len).collect();
    eprintln!("{label}: raw by adder {raw_lens:?}, bound {bound}, framed {lens:?}");
    assert_eq!(
        lens.len(),
        1,
        "{label}: framed lengths differ by adder: {lens:?}"
    );
    let len = *lens.iter().next().unwrap();
    assert!(len >= tightest(&raw), "{label}: padded below a Welcome");
    for (adder, bytes) in framed.iter().enumerate() {
        assert_eq!(bytes[..4], WELCOME_FRAME_MAGIC, "{label}: adder {adder}");
        let inner = unframe_welcome(bytes).unwrap();
        assert_eq!(
            inner.len(),
            raw_lens[adder],
            "{label}: adder {adder}'s Welcome"
        );
    }
    len
}

#[test]
fn a_three_leaf_dm_welcome_no_longer_names_the_adder() {
    let s = issuer();
    // Ada's phone, Bo, Ada's laptop: leaf 2 is a class of one unpadded.
    let mut m = group(&s, &[(1, 1), (2, 2), (3, 1)]);
    let joiner = client(&s, 4, &actor(2), &device(4));
    assert_one_length("3-leaf DM, fresh", &mut m, &joiner);
    rotate_all(&mut m);
    assert_one_length("3-leaf DM, after rotations", &mut m, &joiner);

    // And the frame seats the joiner, from whichever member made it.
    let mut joiner = joiner;
    let kp = joiner.generate_key_package().unwrap();
    let b = m[2].add_member(G, &kp).unwrap();
    m[2].merge_pending_commit(G).unwrap();
    for x in m.iter_mut().take(2) {
        x.process_commit(G, &b.commit).unwrap();
    }
    let welcome = b.welcome.unwrap();
    assert_eq!(welcome[..4], WELCOME_FRAME_MAGIC);
    assert_eq!(joiner.join_from_welcome(&welcome).unwrap(), G.to_vec());
    let sent = m[0].encrypt(G, b"hello").unwrap();
    assert!(joiner.process_message(G, &sent).is_ok());
}

#[test]
fn groups_of_two_to_nine_send_one_length_whoever_adds() {
    let s = issuer();
    for n in [2u8, 4, 5, 6, 7, 9] {
        let leaves: Vec<(u8, u8)> = (1..=n).map(|i| (i, i)).collect();
        let mut m = group(&s, &leaves);
        let joiner = client(&s, 100 + n, &actor(100 + n), &device(100 + n));
        let fresh = assert_one_length(&format!("{n} leaves, fresh"), &mut m, &joiner);
        rotate_all(&mut m);
        let rotated = assert_one_length(&format!("{n} leaves, after rotations"), &mut m, &joiner);
        assert_eq!(
            fresh, rotated,
            "{n} leaves: the rotations show in the Welcome"
        );
    }
}

#[test]
fn a_blank_leaf_and_its_blank_path_change_nothing() {
    let s = issuer();
    let leaves: Vec<(u8, u8)> = (1..=6).map(|i| (i, i)).collect();
    let mut m = group(&s, &leaves);
    rotate_all(&mut m);
    // Leaf 1 goes: the joiner takes its slot, and its path is blank.
    remove(&mut m, 0, 1, 1);
    let joiner = client(&s, 120, &actor(120), &device(120));
    assert_one_length("6 leaves, leaf 1 removed", &mut m, &joiner);
    // The rightmost goes too: the tree may shrink.
    remove(&mut m, 0, 5, 4);
    assert_one_length("6 leaves, leaves 1 and 5 removed", &mut m, &joiner);
}

#[test]
fn a_reseat_sends_one_length_whoever_answers() {
    let s = issuer();
    let mut m = group(&s, &[(1, 1), (2, 2), (3, 1)]);
    rotate_all(&mut m);
    // Bo's device (leaf 1) lost its state and asks back in; Ada's phone and
    // Ada's laptop could each answer.
    let mut returning = client(&s, 2, &actor(2), &device(2));
    let mut framed_lens = BTreeSet::new();
    let mut raw_lens = BTreeSet::new();
    let mut raw = Vec::new();
    for adder in [0usize, 2] {
        let kp = returning.generate_key_package().unwrap();
        let b = m[adder].replace_member(G, 1, &kp).unwrap();
        m[adder].clear_pending_commit(G).unwrap();
        let welcome = b.welcome.unwrap();
        framed_lens.insert(welcome.len());
        let inner = unframe_welcome(&welcome).unwrap().to_vec();
        raw_lens.insert(inner.len());
        raw.push(inner);
    }
    eprintln!("reseat in a 3-leaf DM: raw {raw_lens:?}, framed {framed_lens:?}");
    assert_eq!(framed_lens.len(), 1, "{framed_lens:?}");
    assert_eq!(
        raw_lens.len(),
        1,
        "the raw Welcome names the answerer: {raw_lens:?}"
    );
    assert!(*framed_lens.iter().next().unwrap() >= tightest_with_gap(&raw));

    // And the returning device takes its seat from a frame.
    let kp = returning.generate_key_package().unwrap();
    let b = m[2].replace_member(G, 1, &kp).unwrap();
    m[2].merge_pending_commit(G).unwrap();
    m[0].process_commit(G, &b.commit).unwrap();
    let welcome = b.welcome.unwrap();
    assert_eq!(welcome[..4], WELCOME_FRAME_GAP_MAGIC, "a reseat's frame");
    returning.join_from_welcome(&welcome).unwrap();
    let sent = m[0].encrypt(G, b"back").unwrap();
    assert!(returning.process_message(G, &sent).is_ok());
}

#[test]
fn inside_the_frame_the_raw_welcome_is_one_length_too() {
    let s = issuer();
    let mut m = group(&s, &[(1, 1), (2, 2), (3, 1)]);
    rotate_all(&mut m);
    let joiner = client(&s, 4, &actor(2), &device(4));
    let raw = unframed(&welcomes(&mut m, &joiner));
    for welcome in &raw {
        assert_eq!(welcome[..4], [0x00, 0x01, 0x00, 0x03], "a raw MLS Welcome");
        assert!(
            unframe_welcome(welcome).is_err(),
            "a raw Welcome is refused"
        );
    }
    let lens: BTreeSet<usize> = raw.iter().map(Vec::len).collect();
    // Unpadded, leaf 2's Welcome was a length of its own, to the server
    // too; the GroupInfo's pad makes every adder's one.
    assert_eq!(lens.len(), 1, "{lens:?}");
}

/// `m[by]` makes one sessionless leaf rotation, and everybody follows.
fn rotate(m: &mut [Client], by: usize) {
    let c = m[by].self_update(G).unwrap().commit;
    m[by].merge_pending_commit(G).unwrap();
    for (i, x) in m.iter_mut().enumerate() {
        if i != by {
            x.process_commit(G, &c).unwrap();
        }
    }
}

/// The framed Welcome every member sends adding `joiner` now: one length,
/// whoever adds.
fn framed_len(m: &mut [Client], joiner: &Client) -> usize {
    let (framed, _) = welcomes_and_bounds(m, joiner);
    let lens: BTreeSet<usize> = framed.iter().map(Vec::len).collect();
    assert_eq!(lens.len(), 1, "framed lengths differ by adder: {lens:?}");
    lens.into_iter().next().unwrap()
}

/// A commit between two adds leaves the next Welcome's length as it was:
/// the filled parents and re-signed leaf a rotation leaves behind are counted
/// in the bound whoever made it, so the length cannot place the committer
/// (and at leaf 0, a founded group's first leaf, name the founder's device).
#[test]
fn the_next_welcome_says_nothing_of_who_committed_before() {
    let s = issuer();
    for n in 3u8..=9 {
        let people: Vec<(u8, u8)> = (1..=n).map(|i| (i, i)).collect();
        let joiner = client(&s, 200, &actor(200), &device(200));
        let baseline = framed_len(&mut group(&s, &people), &joiner);
        for by in 0..n as usize {
            let mut m = group(&s, &people);
            rotate(&mut m, by);
            assert_eq!(
                framed_len(&mut m, &joiner),
                baseline,
                "n={n}: a rotation by leaf {by} shows in the next Welcome"
            );
        }
    }
    let people: Vec<(u8, u8)> = (1..=8).map(|i| (i, i)).collect();
    let joiner = client(&s, 201, &actor(201), &device(201));
    let baseline = framed_len(&mut group(&s, &people), &joiner);
    for a in 0..8 {
        for b in a + 1..8 {
            let mut m = group(&s, &people);
            rotate(&mut m, a);
            rotate(&mut m, b);
            assert_eq!(
                framed_len(&mut m, &joiner),
                baseline,
                "n=8: rotations by leaves {a} and {b} show in the next Welcome"
            );
        }
    }
}

/// A pad due at 16,388 or 16,389 bytes, which no single extension takes, is
/// split across `peachy_welcome_pad` and `peachy_welcome_pad_split`
/// (forced here: a small group's bound never leaves that much slack). The
/// joiner opens the GroupInfo carrying both, and the two exchange a message
/// each way after.
#[test]
fn a_split_pad_joins_and_both_sides_talk_after() {
    let s = issuer();
    for (due, body) in [(16_388, 16_316), (16_389, 16_317)] {
        let mut founder = client(&s, 1, &actor(1), &device(1));
        let mut joiner = client(&s, 2, &actor(2), &device(2));
        founder.create_group(G).unwrap();
        founder.force_welcome_pad_due(Some(due));
        let kp = joiner.generate_key_package().unwrap();
        let added = founder.add_member(G, &kp).unwrap();
        founder.merge_pending_commit(G).unwrap();
        assert_eq!(founder.welcome_pad_seen(), Some(body), "due {due}");
        assert_eq!(founder.welcome_pad_split_seen(), Some(64), "due {due}");
        joiner.join_from_welcome(&added.welcome.unwrap()).unwrap();
        let sent = founder.encrypt(G, b"to the joiner").unwrap();
        assert!(matches!(
            joiner.process_message(G, &sent).unwrap(),
            peachy_mls_core::Incoming::Application { plaintext, .. } if plaintext == b"to the joiner"
        ));
        let reply = joiner.encrypt(G, b"to the founder").unwrap();
        assert!(matches!(
            founder.process_message(G, &reply).unwrap(),
            peachy_mls_core::Incoming::Application { plaintext, .. } if plaintext == b"to the founder"
        ));
    }
}

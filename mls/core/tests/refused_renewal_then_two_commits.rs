// SPDX-License-Identifier: MIT
//! A device whose own commit was refused takes the winner's commit, and then
//! the NEXT commit too.
//!
//! A device may commit a leaf renewal in every due group on relaunch, before
//! its first mailbox drain. A renewal built one epoch behind the head is
//! refused; the drain then applies the commit it missed, and must go on to
//! apply the commit after it (another member's renewal moments later).
//! `commit_race.rs` proves the first half: the loser clears its stage and
//! applies the winner's commit. This proves the second: a refused renewal
//! leaves nothing behind that stops the loser applying the commit after the
//! winner's, wherever the three devices sit in the tree.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use peachy_mls_core::{Client, Incoming};
use support::{client, issuer};

const G: &[u8] = b"3c1f6e0a-7b2d-4c8e-9a5f-0000000000bd";

fn actor(k: usize) -> String {
    format!("{:08x}-0000-4000-8000-{:012x}", k + 1, k + 1)
}

fn device(k: usize) -> String {
    format!("{:08x}-1111-4111-8111-{:012x}", k + 1, k + 1)
}

/// `n` devices seated one add at a time by device 0, so device `k` holds
/// leaf `k`; every device at the same epoch.
fn seated(n: usize) -> Vec<Client> {
    let s = issuer();
    let mut c: Vec<Client> = (0..n)
        .map(|k| client(&s, u8::try_from(k + 1).unwrap(), &actor(k), &device(k)))
        .collect();
    c[0].create_group(G).unwrap();
    for k in 1..n {
        let package = c[k].generate_key_package().unwrap();
        let bundle = c[0].add_member(G, &package).unwrap();
        c[0].merge_pending_commit(G).unwrap();
        for member in c.iter_mut().take(k).skip(1) {
            member.process_commit(G, &bundle.commit).unwrap();
        }
        c[k].join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    }
    c
}

/// One member's renewal-shaped commit (a forced self-update, no proposals),
/// taken by the delivery service and applied by every member but `skip`.
fn commit_taken(c: &mut [Client], by: usize, skip: usize) -> Vec<u8> {
    let bundle = c[by].self_update(G).unwrap();
    c[by].merge_pending_commit(G).unwrap();
    for (k, member) in c.iter_mut().enumerate() {
        if k != by && k != skip {
            member.process_commit(G, &bundle.commit).unwrap();
        }
    }
    bundle.commit
}

fn case(n: usize, first: usize, second: usize, loser: usize) {
    let mut c = seated(n);
    let start = c[loser].epoch(G).unwrap();

    // The relaunch: the loser renews before it drains, one epoch behind
    // once `first` has committed.
    let staged = c[loser].self_update(G).unwrap();
    assert_eq!(staged.epoch, start + 1);

    // `first` committed while the loser was away (DM epoch 340); the loser's
    // renewal at the same epoch is refused, and it clears its stage.
    let winner = commit_taken(&mut c, first, loser);
    c[loser].clear_pending_commit(G).unwrap();
    assert!(!c[loser].has_pending_commit(G).unwrap());

    // Its drain applies the commit it missed.
    match c[loser].process_commit(G, &winner) {
        Ok(Incoming::Commit(_)) => {}
        other => {
            panic!("n={n} first={first} second={second} loser={loser}: winner's commit: {other:?}")
        }
    }
    assert_eq!(c[loser].epoch(G).unwrap(), start + 1);

    // And `second`'s renewal after it (DM epoch 341) must apply too.
    let next = commit_taken(&mut c, second, loser);
    match c[loser].process_commit(G, &next) {
        Ok(Incoming::Commit(_)) => {}
        other => {
            panic!("n={n} first={first} second={second} loser={loser}: the next commit: {other:?}")
        }
    }
    assert_eq!(c[loser].epoch(G).unwrap(), c[second].epoch(G).unwrap());

    // Both directions still read.
    let from_second = c[second].encrypt(G, b"after the renewal").unwrap();
    match c[loser].process_message(G, &from_second).unwrap() {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"after the renewal"),
        other => panic!("expected a message, got {other:?}"),
    }
    let from_loser = c[loser].encrypt(G, b"heard").unwrap();
    match c[first].process_message(G, &from_loser).unwrap() {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, b"heard"),
        other => panic!("expected a message, got {other:?}"),
    }
}

#[test]
fn a_refused_renewal_leaves_nothing_that_stops_the_commit_after_the_winners() {
    // Every placement of the three roles in a tree of five leaves: the
    // commits' update paths reach the loser through its own leaf in some
    // and through a parent it holds the key of in others.
    let n = 5;
    for first in 0..n {
        for second in 0..n {
            for loser in 0..n {
                if loser == first || loser == second {
                    continue;
                }
                case(n, first, second, loser);
            }
        }
    }
}

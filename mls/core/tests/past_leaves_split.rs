// SPDX-License-Identifier: MIT
//! A GROUP'S PAST LEAVES ARE SPLIT ONLY WHERE THEY MUST BE
//! (`mls/core/src/past_leaves.rs`).
//!
//! The core keeps a past epoch's leaves in a record of their own, behind a
//! marker in the message secrets record, only while `groups.large_trees` is
//! on for the device and only for a group a past epoch of which holds more
//! than the legacy 1,024 leaves. No released core reads the marker (one that
//! meets it fails to reopen the group, and with it the whole client), so
//! every other write stores the record whole, the form
//! `mls/compat/tests/store_across_releases.rs` requires every released core
//! to open. These hold, over one store:
//!
//! 1. with the flag on, a group whose past epochs are narrow is stored whole;
//! 2. with the flag on, once a past epoch is wide, the record is split, and
//!    the store reads back after a reopen, a late message from a past epoch
//!    included;
//! 3. with the flag off, the next write stores that group whole again and
//!    deletes its leaves records, and the store still reads after a reopen.
//!
//! Here and not in `mls/compat`: a tree past 1,024 leaves is reached through
//! `forge_commit` (the `test-forgery` feature), and no released core seats a
//! tree that wide. The whole form written in step 3 is the bytes OpenMLS
//! serialized, which is what the compat rollback tests have released cores
//! open.

#![cfg(feature = "test-forgery")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use std::collections::BTreeMap;

use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::policy::{LARGE_TREES_FLAG, LEGACY_MAX_GROUP_LEAVES};
use peachy_mls_core::storage::namespace_prefix;
use peachy_mls_core::{Client, ClientConfig, Incoming, KvStore, MemoryKv, PeachyStorage};
use support::{client, client_on, held_identity, issuer, TestClock, DAY, HOUR, NOW};

const G: &[u8] = b"88888888-8888-4888-8888-888888888888";

/// Leaves records, and message secrets records that name one by marker.
fn split_records(kv: &MemoryKv) -> (usize, usize) {
    let leaves = kv.scan(&namespace_prefix(b"past_leaves")).unwrap().len();
    let markers = kv
        .scan(&namespace_prefix(b"message_secrets"))
        .unwrap()
        .into_iter()
        .filter(|(_, v)| v.windows(14).any(|w| w == b"peachy-leaves:"))
        .count();
    (leaves, markers)
}

fn large_trees(client: &mut Client, on: bool) {
    client
        .adopt_remote_flags(BTreeMap::from([(LARGE_TREES_FLAG.to_owned(), on)]))
        .unwrap();
}

/// A key package of device `n` of `actor`, each device's key its own (a
/// tree takes no signature key twice).
fn key_package(server: &TestIssuer, n: u16, actor: &str) -> Vec<u8> {
    let mut seed = [0u8; 32];
    seed[..2].copy_from_slice(&n.to_be_bytes());
    seed[2] = 0x5D;
    let (_, public) = device_key_pair(&seed);
    let token = server
        .issue(
            actor,
            &format!("device-{n}"),
            &public,
            NOW - HOUR,
            NOW + 30 * DAY,
        )
        .unwrap();
    let mut config = ClientConfig::new(token, seed, server.trusted_keys().unwrap())
        .with_own_account_identity(Some(held_identity(actor)));
    config.clock = Some(Box::new(TestClock));
    Client::new(config).unwrap().generate_key_package().unwrap()
}

/// Ada's device over `kv`, the same device each time it is opened.
fn ada_on(kv: &MemoryKv) -> Client {
    let storage = PeachyStorage::open(Box::new(kv.clone())).unwrap();
    client_on(&issuer(), 1, "actor-ada", "device-ada", storage)
}

fn says(from: &mut Client, to: &mut Client, words: &[u8]) {
    let message = from.encrypt(G, words).unwrap();
    opens(to, &message, words);
}

fn opens(to: &mut Client, message: &[u8], words: &[u8]) {
    match to.process_message(G, message).unwrap() {
        Incoming::Application { plaintext, .. } => assert_eq!(plaintext, words),
        other => panic!("not an application message: {other:?}"),
    }
}

/// Bo renews his leaf; Ada takes the commit.
fn bo_renews(ada: &mut Client, bo: &mut Client) {
    let renewal = bo.self_update(G).unwrap();
    ada.process_commit(G, &renewal.commit).unwrap();
    bo.merge_pending_commit(G).unwrap();
}

#[test]
fn only_a_wide_group_with_the_flag_on_is_split_and_the_flag_off_stores_it_whole_again() {
    let server = issuer();
    let kv = MemoryKv::new();
    let mut ada = ada_on(&kv);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    large_trees(&mut ada, true);
    large_trees(&mut bo, true);

    ada.create_group(G).unwrap();
    let added = ada
        .add_member(G, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G).unwrap();
    support::join_at_head(&mut bo, &added.welcome.unwrap(), support::head_of(&ada, G)).unwrap();

    // One forged commit takes the tree past the legacy cap: 1,025 leaves.
    let packages: Vec<Vec<u8>> = (0..LEGACY_MAX_GROUP_LEAVES as u16 - 1)
        .map(|n| key_package(&server, n, &format!("actor-{}", n % 256)))
        .collect();
    let refs: Vec<&[u8]> = packages.iter().map(Vec::as_slice).collect();
    let forged = ada.forge_commit(G, &[], &refs).unwrap();
    ada.merge_pending_commit(G).unwrap();
    bo.process_commit(G, &forged.commit).unwrap();
    assert_eq!(ada.roster(G).unwrap().len(), LEGACY_MAX_GROUP_LEAVES + 1);

    // 1. Every past epoch still holds two leaves: whole, flag or not.
    says(&mut bo, &mut ada, b"in a wide tree");
    assert_eq!(
        split_records(&kv),
        (0, 0),
        "a group whose past epochs are narrow was split"
    );

    // 2. A renewal makes the 1,025-leaf epoch a past one: split.
    bo_renews(&mut ada, &mut bo);
    says(&mut bo, &mut ada, b"after a renewal");
    let (leaves, markers) = split_records(&kv);
    assert!(leaves > 0, "a wide past epoch's leaves have no record");
    assert_eq!(
        markers, 1,
        "the message secrets record names no leaves record"
    );

    // A late message from the epoch about to pass reads off its split
    // leaves after a reopen.
    let late = bo.encrypt(G, b"sealed before the renewal").unwrap();
    bo_renews(&mut ada, &mut bo);
    drop(ada);
    let mut ada = ada_on(&kv);
    large_trees(&mut ada, true);
    opens(&mut ada, &late, b"sealed before the renewal");
    says(&mut bo, &mut ada, b"after the reopen");
    says(&mut ada, &mut bo, b"heard you");
    assert_eq!(split_records(&kv).1, 1, "still split while the flag is on");

    // 3. The flag off: the next write stores the record whole and no leaves
    // record outlives it.
    let late = bo.encrypt(G, b"sealed before the flag went off").unwrap();
    bo_renews(&mut ada, &mut bo);
    large_trees(&mut ada, false);
    says(&mut bo, &mut ada, b"with the flag off");
    assert_eq!(
        split_records(&kv),
        (0, 0),
        "the flag went off and the group stayed split"
    );
    drop(ada);
    // Before the flags are handed in, as at every open.
    let mut ada = ada_on(&kv);
    opens(&mut ada, &late, b"sealed before the flag went off");
    says(&mut bo, &mut ada, b"after another reopen");
    says(&mut ada, &mut bo, b"still here");
    assert_eq!(split_records(&kv), (0, 0));
}

// SPDX-License-Identifier: MIT
//! A batch of devices added in one commit (`Client::add_members`;
//! docs/mls-core.md): one commit and one Welcome seat every device
//! of the batch, and a package refused refuses the batch and stages nothing.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use peachy_mls_core::founding::FOUNDING_MAX_SEATS;
use peachy_mls_core::{Client, Error};
use support::{client, issuer};

const G: &[u8] = b"3c1f6e0a-7b2d-4c8e-9a5f-0000000000aa";

fn actor(k: usize) -> String {
    format!("{:08x}-0000-4000-8000-{:012x}", k + 1, k + 1)
}

fn device(k: usize) -> String {
    format!("{:08x}-1111-4111-8111-{:012x}", k + 1, k + 1)
}

/// `n` devices, each its own person; device 0 holds `G` with device 1.
fn seated_pair(n: usize) -> Vec<Client> {
    let s = issuer();
    let mut c: Vec<Client> = (0..n)
        .map(|k| client(&s, u8::try_from(k + 1).unwrap(), &actor(k), &device(k)))
        .collect();
    c[0].create_group(G).unwrap();
    let package = c[1].generate_key_package().unwrap();
    let bundle = c[0].add_member(G, &package).unwrap();
    c[0].merge_pending_commit(G).unwrap();
    c[1].join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    c
}

/// The `INVALID_ARGUMENT` refusal's reason, or a panic naming what came back.
fn refusal(outcome: peachy_mls_core::Result<peachy_mls_core::CommitBundle>) -> String {
    match outcome {
        Err(Error::InvalidArgument(why)) => why,
        other => panic!("expected INVALID_ARGUMENT, got {:?}", other.err()),
    }
}

#[test]
fn a_batch_is_seated_by_one_commit_and_one_welcome() {
    let mut c = seated_pair(5);
    let batch: Vec<Vec<u8>> = (2..5)
        .map(|k| c[k].generate_key_package().unwrap())
        .collect();
    let epoch = c[0].epoch(G).unwrap();
    let bundle = c[0].add_members(G, &batch).unwrap();
    assert_eq!(bundle.epoch, epoch + 1, "one commit");
    let mut joiners: Vec<(String, String)> = c[0].staged_joiners(G).unwrap();
    joiners.sort();
    assert_eq!(
        joiners,
        (2..5).map(|k| (actor(k), device(k))).collect::<Vec<_>>()
    );
    c[0].merge_pending_commit(G).unwrap();
    c[1].process_commit(G, &bundle.commit).unwrap();
    let welcome = bundle.welcome.expect("one Welcome for the batch");
    for joiner in &mut c[2..5] {
        assert_eq!(joiner.join_from_welcome(&welcome).unwrap(), G.to_vec());
    }
    for member in &c {
        assert_eq!(member.roster(G).unwrap().len(), 5);
        assert_eq!(member.epoch(G).unwrap(), epoch + 1);
    }
}

#[test]
fn a_refused_package_refuses_the_batch_and_stages_nothing() {
    let mut c = seated_pair(3);
    let fresh = c[2].generate_key_package().unwrap();

    let seated = c[1].generate_key_package().unwrap();
    let why = refusal(c[0].add_members(G, &[fresh.clone(), seated]));
    assert!(why.starts_with("key package 1: "), "{why}");

    let again = c[2].generate_key_package().unwrap();
    let why = refusal(c[0].add_members(G, &[fresh.clone(), again]));
    assert!(
        why.starts_with("key package 1: ") && why.contains("earlier package"),
        "{why}"
    );

    refusal(c[0].add_members(G, &[]));
    refusal(c[0].add_members(G, &vec![fresh.clone(); FOUNDING_MAX_SEATS]));
    assert!(c[0].add_members(G, &[b"not a package".to_vec()]).is_err());

    assert!(c[0].staged_joiners(G).unwrap().is_empty(), "nothing staged");
    let epoch = c[0].epoch(G).unwrap();
    let bundle = c[0].add_members(G, &[fresh]).unwrap();
    c[0].merge_pending_commit(G).unwrap();
    c[1].process_commit(G, &bundle.commit).unwrap();
    c[2].join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    assert_eq!(c[2].epoch(G).unwrap(), epoch + 1);
}

// SPDX-License-Identifier: MIT
//! WHAT THE IN-BAND PROOFS COST: the standard and provisional bundle sizes
//! on logs of 1,000 and 100,000 account labels, and the time a joiner takes
//! to join a 1,024-member group whose Welcome carries a full proofs block
//! (128 accounts), beside the same join without one; printed, the figures
//! `WELCOME_PROOFS_MAX_ACCOUNTS` is held to. Ignored by default (minutes in
//! a debug build); run with
//! `cargo test --release -p peachy-mls-core --all-features --test keytrans_sizes -- --ignored --nocapture --test-threads=1`.

#![cfg(all(feature = "development-keys", feature = "test-issuer"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_large;
mod kt_support;
mod support;

use std::time::Instant;

use kt_large::actor;
use kt_support::{account_key, account_label, device_key, entry, set, KtLog};
use peachy_keytrans::profile::proof_bundle::{DeviceProof, ProofBundle};
use peachy_keytrans::wire::CredentialBody;

const HOUR: u64 = 3_600_000;

/// The standard and provisional bundle sizes for one account of a log of
/// `labels` account labels, filled in entries of `batch` labels.
fn sizes(labels: u32, batch: u32) -> (usize, usize) {
    let mut log = KtLog::new();
    let mut i = 0;
    while i < labels {
        let end = (i + batch).min(labels);
        let accounts = (i..end)
            .map(|n| {
                let a = actor(n);
                let k = account_key(&a);
                (a.clone(), k, set(vec![entry(&a, 7, "device")]))
            })
            .collect();
        log.put_accounts_at(HOUR / 4, accounts);
        i = end;
    }
    log.settle(HOUR);
    let probe = actor(labels / 2);
    let standard = log.bundle(&probe, device_key(7)).len();
    // A new version after the rightmost distinguished entry: a credential
    // anchored there is provisional.
    log.put_accounts_at(
        HOUR / 4,
        vec![(
            probe.clone(),
            account_key(&probe),
            set(vec![entry(&probe, 7, "device"), entry(&probe, 8, "laptop")]),
        )],
    );
    let position = log.prover.rightmost_distinguished().unwrap().unwrap();
    let credential = log
        .prover
        .credential(&account_label(&probe), position)
        .unwrap()
        .unwrap();
    assert!(matches!(
        credential.body,
        CredentialBody::Provisional { .. }
    ));
    let device_set = set(vec![entry(&probe, 7, "device"), entry(&probe, 8, "laptop")]);
    let device = DeviceProof::for_device(&device_set, &device_key(7))
        .unwrap()
        .unwrap();
    let provisional = ProofBundle::new(credential, device)
        .to_bytes()
        .unwrap()
        .len();
    (standard, provisional)
}

#[test]
#[ignore = "minutes in a debug build; prints sizes for the plan"]
fn bundle_sizes_on_logs_of_1k_and_100k_labels() {
    for (labels, batch) in [(1_000, 100), (kt_large::LOG_LABELS, kt_large::LOG_BATCH)] {
        let (standard, provisional) = sizes(labels, batch);
        println!("labels={labels} standard={standard} provisional={provisional}");
        assert!(standard < 16 * 1024, "a standard bundle fits a frame's set");
    }
}

#[test]
#[ignore = "minutes in a debug build; prints a join time for the plan"]
fn a_1024_member_join_with_a_full_proofs_block() {
    fn now_ms() -> f64 {
        use std::sync::OnceLock;
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_secs_f64() * 1000.0
    }
    let mut without = Vec::new();
    let mut with = Vec::new();
    let (mut plain, mut framed) = (0, 0);
    for _ in 0..3 {
        let (ms, len) = kt_large::join_1024(false, now_ms);
        without.push(ms);
        plain = len;
        let (ms, len) = kt_large::join_1024(true, now_ms);
        with.push(ms);
        framed = len;
    }
    let (without, with) = (kt_large::median(&mut without), kt_large::median(&mut with));
    println!(
        "join_1024 median of 3: without_block={without:.0}ms ({plain} B) with_block={with:.0}ms ({framed} B)"
    );
}

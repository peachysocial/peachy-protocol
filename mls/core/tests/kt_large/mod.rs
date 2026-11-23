// SPDX-License-Identifier: MIT
//! A 1,024-member Welcome with a full proofs block, for timing the join
//! natively (`mls/core/tests/keytrans_sizes.rs`) and on wasm
//! (`mls/wasm/tests/kt_join_timing.rs`). Needs the including crate to
//! declare `mod support;` and `mod kt_support;` at its root.

#![allow(dead_code)]

use std::collections::BTreeMap;

use crate::kt_support::{account_key, entry, head, set, KtLog};
use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::keytrans::{KtMode, KT_DEVELOPMENT};
use peachy_mls_core::{Client, ClientConfig, PeachyStorage};

const HOUR: u64 = 3_600_000;

/// A UUID-shaped actor for label `i`.
pub fn actor(i: u32) -> String {
    format!("{i:08x}-0000-4000-8000-0000000000e5")
}

/// Member `i`'s device id: one device per account, each its own id.
pub fn device(i: u32) -> String {
    format!("{i:08x}-1111-4111-8111-0000000000e5")
}

/// A client for member `i` of the large group: its own device seed.
fn member(issuer: &TestIssuer, i: u32) -> (Client, [u8; 32]) {
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(&i.to_be_bytes());
    seed[4] = 0x5A;
    let (_, public) = device_key_pair(&seed);
    let actor = actor(i);
    let token = issuer
        .issue(
            &actor,
            &device(i),
            &public,
            crate::support::NOW - crate::support::HOUR,
            crate::support::NOW + 30 * crate::support::DAY,
        )
        .unwrap();
    let mut config = ClientConfig::new(token, seed, issuer.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(crate::support::held_identity(&actor)));
    config.clock = Some(Box::new(crate::support::TestClock));
    let mut client = Client::new(config).unwrap();
    client
        .set_account_key(&TestIssuer::test_account_key(&actor))
        .unwrap();
    (client, public)
}

/// Account labels in the log the large group's proofs come from, and the
/// labels each of its entries adds.
pub const LOG_LABELS: u32 = 100_000;
pub const LOG_BATCH: u32 = 2_000;

/// One 1,024-member Welcome, its proofs block written (`with_block`: 128
/// accounts proven, the most a block holds) or not, on a log of
/// [`LOG_LABELS`] account labels. Returns how long the last member's join
/// took, in the milliseconds `now_ms` reads, and the Welcome's length.
pub fn join_1024(with_block: bool, now_ms: fn() -> f64) -> (f64, usize) {
    const MEMBERS: u32 = 1024;
    const PROVEN: u32 = 128;
    const G: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-0000000a1024";
    let issuer = crate::support::issuer();
    let mut log = KtLog::new();
    let mut keys = Vec::new();
    let mut clients = Vec::new();
    for i in 0..MEMBERS {
        let (client, key) = member(&issuer, i);
        clients.push(client);
        keys.push(key);
    }
    let accounts = (0..PROVEN)
        .map(|i| {
            let a = actor(i);
            let entry = peachy_keytrans::profile::DeviceEntry {
                device_id: device(i).into_bytes(),
                device_key: keys[i as usize],
                account_sig: peachy_mls_core::sign_account_device(
                    &TestIssuer::test_account_key(&a),
                    &keys[i as usize],
                )
                .unwrap(),
            };
            (a.clone(), account_key(&a), set(vec![entry]))
        })
        .collect();
    // The other labels first, in entries of LOG_BATCH, as in
    // `keytrans_sizes.rs`; the members' accounts last.
    let mut i = PROVEN;
    while i < LOG_LABELS {
        let end = (i + LOG_BATCH).min(LOG_LABELS);
        let others = (i..end)
            .map(|n| {
                let a = actor(n);
                let k = account_key(&a);
                (a.clone(), k, set(vec![entry(&a, 7, "device")]))
            })
            .collect();
        log.put_accounts_at(HOUR / 4, others);
        i = end;
    }
    log.put_accounts_at(HOUR / 4, accounts);
    log.settle(HOUR);
    let mut adder = clients.remove(0);
    let mut joiner = clients.pop().unwrap();
    if with_block {
        adder.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
        head(&mut adder, &log);
        let ask = adder.kt_proof_request().unwrap();
        let own = adder.kt_apply_proof(&ask, &log.answer(&ask)).unwrap();
        assert!(own.contains("\"outcome\":\"ok\""), "{own}");
        for i in 1..PROVEN {
            let out = adder
                .kt_receive_proof(&log.bundle(&actor(i), keys[i as usize]))
                .unwrap();
            assert!(out.contains("\"outcome\":\"verified\""), "{out}");
        }
    }
    // A tree of 1,024 accounts takes the wide-tree flag.
    let mut flags = BTreeMap::from([("groups.large_trees".to_owned(), true)]);
    if with_block {
        flags.insert("kt.proofs_in_band".to_owned(), true);
    }
    adder.adopt_remote_flags(flags).unwrap();
    joiner.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut joiner, &log);
    adder.create_group(G).unwrap();
    let mut packages: Vec<Vec<u8>> = clients
        .iter_mut()
        .map(|c| c.generate_key_package().unwrap())
        .collect();
    packages.push(joiner.generate_key_package().unwrap());
    // One add commit seats at most 31 devices: the tree is built in commits
    // of 31, the joiner seated by the last.
    let mut welcome = Vec::new();
    for chunk in packages.chunks(31) {
        let bundle = adder.add_members(G, chunk).unwrap();
        adder.merge_pending_commit(G).unwrap();
        welcome = bundle.welcome.unwrap();
    }
    let started = now_ms();
    joiner.join_from_welcome(&welcome).unwrap();
    let took = now_ms() - started;
    // The block was full and read: every proven member verifies for the
    // joiner.
    if with_block {
        for i in 0..PROVEN {
            let a = actor(i);
            let shown = joiner.kt_status(&a, &account_key(&a), &device(i), &keys[i as usize]);
            assert!(shown.contains("\"verified\""), "{i}: {shown}");
        }
    }
    (took, welcome.len())
}

/// The middle sample of `samples`, an odd count of them.
pub fn median(samples: &mut [f64]) -> f64 {
    debug_assert!(samples.len() % 2 == 1);
    samples.sort_by(f64::total_cmp);
    samples.get(samples.len() / 2).copied().unwrap_or(0.0)
}

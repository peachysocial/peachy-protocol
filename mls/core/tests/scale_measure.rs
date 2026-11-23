// SPDX-License-Identifier: MIT
//! THE SCALE MEASUREMENT (docs/delivery.md §SubmitCommit): what one MLS
//! group costs at 500, 1,000, 2,500 and 5,000 member leaves, measured against
//! the real core and ciphersuite (X-Wing), with every check and the padding
//! a shipped build runs.
//!
//! Ignored by default: it builds trees of thousands of leaves and takes
//! minutes. Run it in release:
//!
//! ```text
//! cargo test --release --manifest-path mls/Cargo.toml \
//!   -p peachy-mls-core --all-features --test scale_measure -- --ignored --nocapture
//! ```
//!
//! `PEACHY_SCALE_SIZES` (default `500,1000,2500,5000`) picks the sizes. Every
//! person has two devices, so N leaves are N/2 accounts. The tree is grown by
//! batched adds (`forge_commit`, which is the honest batched add without the
//! committer's checks), then at each size the costs below are taken with the
//! product doors. Each line printed is one row of the report's table.

#![cfg(feature = "test-forgery")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::print_stderr)]

mod support;

use std::collections::BTreeMap;
use std::time::Instant;

use peachy_mls_core::envelope::{seal_group_id_envelope, ENVELOPE_KIND_COMMIT};
use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::{Client, ClientConfig, PeachyStorage};
use support::{held_identity, issuer, TestClock, DAY, HOUR, NOW};

const G: &[u8] = b"5ca1e000-0000-4000-8000-000000000000";

fn seed(n: u32) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(&n.to_be_bytes());
    seed[4] = 0x5C;
    seed[5] = 0xA1;
    seed
}

fn actor(person: u32) -> String {
    format!("{person:08x}-0000-4000-8000-{person:012x}")
}

fn device_id(n: u32) -> String {
    format!("{n:08x}-1111-4111-8111-{n:012x}")
}

/// Device `n` of person `person`, over `storage`, with the wide trees on.
fn device_on(server: &TestIssuer, n: u32, person: u32, storage: PeachyStorage) -> Client {
    let (_, public) = device_key_pair(&seed(n));
    let token = server
        .issue(
            &actor(person),
            &device_id(n),
            &public,
            NOW - HOUR,
            NOW + 30 * DAY,
        )
        .unwrap();
    let mut config = ClientConfig::new(token, seed(n), server.trusted_keys().unwrap())
        .with_storage(storage)
        .with_own_account_identity(Some(held_identity(&actor(person))));
    config.clock = Some(Box::new(TestClock));
    let mut client = Client::new(config).unwrap();
    let mut flags = BTreeMap::new();
    flags.insert(peachy_mls_core::policy::LARGE_TREES_FLAG.to_owned(), true);
    client.adopt_remote_flags(flags).unwrap();
    client
}

fn device(server: &TestIssuer, n: u32, person: u32) -> Client {
    device_on(server, n, person, PeachyStorage::in_memory())
}

fn commit_wire(commit: &[u8]) -> usize {
    seal_group_id_envelope(G, ENVELOPE_KIND_COMMIT, commit)
        .unwrap()
        .len()
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn sizes() -> Vec<u32> {
    std::env::var("PEACHY_SCALE_SIZES")
        .unwrap_or_else(|_| "500,1000,2500,5000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect()
}

#[test]
#[ignore = "minutes: run by hand, see the module header"]
fn measure_group_costs_by_size() {
    let server = issuer();
    let dir = std::env::temp_dir().join(format!("peachy-scale-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sqlite = |name: &str| {
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path);
        PeachyStorage::open(Box::new(
            peachy_mls_core::sqlite::SqliteKv::open(&path).unwrap(),
        ))
        .unwrap()
    };

    // Ada (person 0) founds; Bo (person 1) is a member on a SQLite store, as
    // a phone holds it, and is the receiver every cost below is read at.
    let mut ada = device(&server, 0, 0);
    let mut bo = device_on(&server, 1, 1, sqlite("bo.db"));
    ada.create_group(G).unwrap();
    let kp = bo.generate_key_package().unwrap();
    let added = ada.add_member(G, &kp).unwrap();
    ada.merge_pending_commit(G).unwrap();
    support::join_at_head(&mut bo, &added.welcome.unwrap(), support::head_of(&ada, G)).unwrap();

    let mut next_device: u32 = 2;
    let mut leaves: u32 = 2;
    const BATCH: u32 = 250;
    eprintln!(
        "SCALE leaves,kp_us_each,batch_add_commit_kB,batch_add_ms,batch_recv_ms,\
         add1_commit_kB,add1_welcome_kB,add1_stage_ms,add1_recv_ms,join_ms,\
         rotate_commit_kB,rotate_stage_ms,rotate_recv_ms,rotate_recv_persist_ms,\
         remove_commit_kB,remove_stage_ms,remove_recv_ms,\
         msg_bytes,encrypt_ms,decrypt_ms,bo_db_MB"
    );
    for target in sizes() {
        // Grow to `target - 1` leaves by batches; the last seat is the
        // single add measured below.
        let mut kp_ms = 0.0;
        let mut last_batch = (0usize, 0.0f64, 0.0f64);
        while leaves < target - 1 {
            let take = BATCH.min(target - 1 - leaves);
            let t = Instant::now();
            let packages: Vec<Vec<u8>> = (0..take)
                .map(|i| {
                    let n = next_device + i;
                    device(&server, n, n / 2).generate_key_package().unwrap()
                })
                .collect();
            kp_ms += ms(t);
            next_device += take;
            let refs: Vec<&[u8]> = packages.iter().map(Vec::as_slice).collect();
            let t = Instant::now();
            let forged = ada.forge_commit(G, &[], &refs).unwrap();
            ada.merge_pending_commit(G).unwrap();
            let stage = ms(t);
            let t = Instant::now();
            bo.process_commit(G, &forged.commit).unwrap();
            last_batch = (commit_wire(&forged.commit), stage, ms(t));
            leaves += take;
        }

        // ONE ADD: a new person's device, staged by Ada, applied by Bo, and
        // joined from its Welcome against the head.
        let n = next_device;
        next_device += 1;
        let mut joiner = device(&server, n, n / 2);
        let kp = joiner.generate_key_package().unwrap();
        let t = Instant::now();
        let add = ada.add_member(G, &kp).unwrap();
        let add_stage = ms(t);
        ada.merge_pending_commit(G).unwrap();
        let t = Instant::now();
        bo.process_commit(G, &add.commit).unwrap();
        let add_recv = ms(t);
        let welcome = add.welcome.unwrap();
        let t = Instant::now();
        support::join_at_head(&mut joiner, &welcome, support::head_of(&ada, G)).unwrap();
        let join = ms(t);
        leaves += 1;

        // A ROTATION by Bo (the commit most members make most often),
        // applied by Ada and by the joiner. Bo's own merge is on SQLite.
        let t = Instant::now();
        let rot = bo.self_update(G).unwrap();
        let rot_stage = ms(t);
        let t = Instant::now();
        bo.merge_pending_commit(G).unwrap();
        bo.flush().unwrap();
        let rot_persist = ms(t);
        let t = Instant::now();
        ada.process_commit(G, &rot.commit).unwrap();
        let rot_recv = ms(t);
        joiner.process_commit(G, &rot.commit).unwrap();

        // A REMOVAL of the joiner by Ada, applied by Bo.
        let roster = ada.roster(G).unwrap();
        let gone = roster
            .iter()
            .find(|e| {
                e.identity
                    .as_ref()
                    .is_ok_and(|id| id.device_id == device_id(n))
            })
            .unwrap();
        let t = Instant::now();
        let rm = ada
            .remove_member(G, gone.leaf_index, &gone.leaf_key)
            .unwrap();
        let rm_stage = ms(t);
        ada.merge_pending_commit(G).unwrap();
        let t = Instant::now();
        bo.process_commit(G, &rm.commit).unwrap();
        let rm_recv = ms(t);
        leaves -= 1;

        // A MESSAGE: 200 bytes of text from Bo, opened by Ada.
        let text = vec![b'x'; 200];
        let t = Instant::now();
        let msg = bo.encrypt(G, &text).unwrap();
        let enc = ms(t);
        let t = Instant::now();
        ada.process_message(G, &msg).unwrap();
        let dec = ms(t);
        bo.flush().unwrap();
        let db = std::fs::metadata(dir.join("bo.db")).map_or(0, |m| m.len())
            + std::fs::metadata(dir.join("bo.db-wal")).map_or(0, |m| m.len());

        eprintln!(
            "SCALE {target},{kp:.0},{bc:.1},{bs:.0},{br:.0},{ac:.1},{aw:.1},{ast:.0},{ar:.0},{j:.0},\
             {rc:.1},{rs:.0},{rr:.0},{rp:.0},{mc:.1},{ms_:.0},{mr:.0},{mb},{enc:.2},{dec:.2},{db:.1}",
            kp = kp_ms / f64::from(target.saturating_sub(3).max(1)) * 1000.0,
            bc = last_batch.0 as f64 / 1024.0,
            bs = last_batch.1,
            br = last_batch.2,
            ac = commit_wire(&add.commit) as f64 / 1024.0,
            aw = welcome.len() as f64 / 1024.0,
            ast = add_stage,
            ar = add_recv,
            j = join,
            rc = commit_wire(&rot.commit) as f64 / 1024.0,
            rs = rot_stage,
            rr = rot_recv,
            rp = rot_persist,
            mc = commit_wire(&rm.commit) as f64 / 1024.0,
            ms_ = rm_stage,
            mr = rm_recv,
            mb = msg.len(),
            db = db as f64 / 1_048_576.0,
        );
        assert_eq!(ada.roster(G).unwrap().len() as u32, leaves);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A loop for a profiler: grow to `PEACHY_SCALE_PROFILE` leaves, then
/// encrypt and open messages (or, with `PEACHY_SCALE_PROFILE_WHAT=commit`,
/// make and apply rotations) for 25 seconds.
#[test]
#[ignore = "a profiler's loop, run by hand"]
fn profile_messages_at_size() {
    let Ok(size) = std::env::var("PEACHY_SCALE_PROFILE") else {
        return;
    };
    let target: u32 = size.parse().unwrap();
    let server = issuer();
    let mut ada = device(&server, 0, 0);
    let mut bo = device(&server, 1, 1);
    ada.create_group(G).unwrap();
    let kp = bo.generate_key_package().unwrap();
    let added = ada.add_member(G, &kp).unwrap();
    ada.merge_pending_commit(G).unwrap();
    support::join_at_head(&mut bo, &added.welcome.unwrap(), support::head_of(&ada, G)).unwrap();
    let mut next: u32 = 2;
    while next < target {
        let take = 250.min(target - next);
        let packages: Vec<Vec<u8>> = (0..take)
            .map(|i| {
                device(&server, next + i, (next + i) / 2)
                    .generate_key_package()
                    .unwrap()
            })
            .collect();
        next += take;
        let refs: Vec<&[u8]> = packages.iter().map(Vec::as_slice).collect();
        let forged = ada.forge_commit(G, &[], &refs).unwrap();
        ada.merge_pending_commit(G).unwrap();
        bo.process_commit(G, &forged.commit).unwrap();
    }
    eprintln!("PROFILE ready pid={}", std::process::id());
    let what = std::env::var("PEACHY_SCALE_PROFILE_WHAT").unwrap_or_else(|_| "message".into());
    let start = Instant::now();
    let mut rounds = 0u32;
    while start.elapsed().as_secs() < 25 {
        if what == "add" {
            let n = next + rounds;
            let kp = device(&server, n, n / 2).generate_key_package().unwrap();
            let add = ada.add_member(G, &kp).unwrap();
            ada.merge_pending_commit(G).unwrap();
            bo.process_commit(G, &add.commit).unwrap();
        } else if what == "commit" {
            let rot = bo.self_update(G).unwrap();
            bo.merge_pending_commit(G).unwrap();
            ada.process_commit(G, &rot.commit).unwrap();
        } else {
            let msg = bo.encrypt(G, b"hello there, this is a message").unwrap();
            ada.process_message(G, &msg).unwrap();
        }
        rounds += 1;
    }
    eprintln!("PROFILE rounds={rounds}");
}

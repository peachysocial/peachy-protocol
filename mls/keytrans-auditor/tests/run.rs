// SPDX-License-Identifier: MIT
//! The run loop against the in-process log: signing, crashes at every step,
//! lost state, peers, every refused feed, the clock, and verify.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use peachy_keytrans::profile::audit::{AuditFeed, AuditHead};
use peachy_keytrans::wire::PrefixLeaf;
use peachy_kt_auditor::config::Config;
use peachy_kt_auditor::run::{Crash, Options, Runner, Stop};
use peachy_kt_auditor::store::{AuditorState, Evidence, Published};

fn run_opts() -> Options {
    Options::default()
}

fn crash(c: Crash) -> Options {
    Options {
        crash: Some(c),
        ..Options::default()
    }
}

/// Starts an auditor and runs `n` steps, returning the first stop, if any.
fn run_steps(w: &World, cfg: &Config, opts: &Options, n: usize) -> Result<Vec<u64>, Stop> {
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let mut r = Runner::start(cfg, opts, &mut api, &mut clock)?;
    for _ in 0..n {
        r.step()?;
    }
    Ok(r.signed_sizes())
}

fn standard(name: &str) -> (TestDir, Config) {
    let dir = TestDir::new(name);
    let cfg = configure(
        &dir,
        &Setup {
            key: true,
            publish: true,
            ..Setup::default()
        },
    );
    (dir, cfg)
}

fn attach(w: &World, dir: &TestDir) {
    w.borrow_mut().publish_dir = Some(dir.path().join("public"));
}

fn submitted_sizes(w: &World) -> Vec<u64> {
    w.borrow()
        .submissions
        .iter()
        .map(|b| {
            AuditHead::from_bytes(b)
                .unwrap()
                .head
                .auditor_tree_head
                .tree_size
        })
        .collect()
}

fn published(dir: &TestDir) -> Published {
    Published::read(&dir.path().join("public"))
        .unwrap()
        .unwrap()
        .0
}

fn head_bin(dir: &TestDir) -> Vec<u8> {
    std::fs::read(dir.path().join("public/head.bin")).unwrap()
}

fn state(dir: &TestDir) -> AuditorState {
    AuditorState::from_bytes(&std::fs::read(dir.path().join("state/state.bin")).unwrap()).unwrap()
}

fn evidence(dir: &TestDir) -> Evidence {
    let state = dir.path().join("state");
    let name = std::fs::read_dir(&state)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|n| n.starts_with("evidence-"))
        .expect("an evidence file");
    Evidence::from_bytes(&std::fs::read(state.join(name)).unwrap()).unwrap()
}

fn failed(r: Result<Vec<u64>, Stop>) -> String {
    match r {
        Err(Stop::Failed(m)) => m,
        other => panic!("expected a failed check, got {other:?}"),
    }
}

/// `sizes` with repeats in a row dropped, after checking it never goes back.
fn distinct(mut sizes: Vec<u64>) -> Vec<u64> {
    assert!(sizes.windows(2).all(|p| p[0] <= p[1]), "{sizes:?}");
    sizes.dedup();
    sizes
}

fn marker(dir: &TestDir) -> std::path::PathBuf {
    dir.path().join("auditor.key.signed")
}

fn advance(w: &World, ms: u64) {
    w.borrow_mut().clock += ms;
}

#[test]
fn signs_persists_publishes_and_submits_what_it_verified() {
    let (dir, cfg) = standard("happy");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![7]);
    // The log kept the head; the state and the published head say the same.
    let kept = w.borrow().log.kept(&key_of(&SEED)).unwrap();
    assert_eq!(kept.auditor_tree_head.tree_size, 7);
    assert_eq!(published(&dir).head.head, kept);
    assert_eq!(state(&dir).last_signed, kept.auditor_tree_head);
    assert_eq!(state(&dir).checkpoint.tree_size, 7);
    assert_eq!(state(&dir).log_signature.len(), 64);
    let json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("public/head.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(json["treeSize"], 7);
    // Every submission found the head already published.
    assert_eq!(w.borrow().published_at_submit, vec![Some(head_bin(&dir))]);

    // One process: at most one head per 10 s, the next once they pass.
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let mut r = Runner::start(&cfg, &run_opts(), &mut api, &mut clock).unwrap();
    w.borrow_mut().log.append_n(3, "b");
    r.step().unwrap();
    assert_eq!(r.signed_sizes(), vec![10]);
    w.borrow_mut().log.append_n(2, "c");
    r.step().unwrap();
    assert_eq!(r.tree_sizes(), vec![12]);
    assert_eq!(r.signed_sizes(), vec![10], "within 10 s of the last head");
    // Nothing new arrives; the feed request is held only until the head is due.
    r.step().unwrap();
    assert_eq!(r.signed_sizes(), vec![12]);
    drop(r);
    let sizes = submitted_sizes(&w);
    assert!(sizes.windows(2).all(|p| p[0] <= p[1]), "{sizes:?}");
}

#[test]
fn signs_nothing_where_the_log_did_not_sign() {
    let dir = TestDir::new("unsigned");
    let cfg = configure(
        &dir,
        &Setup {
            key: true,
            publish: true,
            first_signed: Some(Some(5)),
            ..Setup::default()
        },
    );
    // Registered after the last entry: no entry carries a signature yet.
    let w = world(log_with(5, 0), vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 2).unwrap(), vec![0]);
    assert!(w.borrow().submissions.is_empty());
    w.borrow_mut().log.append_n(1, "b");
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![6]);
}

#[test]
fn a_crash_after_publishing_submits_the_same_bytes_on_restart() {
    let (dir, cfg) = standard("crash-publish");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(
        run_steps(&w, &cfg, &crash(Crash::AfterPublish), 1),
        Err(Stop::Crashed(Crash::AfterPublish))
    );
    assert!(w.borrow().submissions.is_empty());
    let on_disk = head_bin(&dir);
    run_steps(&w, &cfg, &run_opts(), 0).unwrap();
    let w2 = w.borrow();
    assert_eq!(w2.submissions.len(), 1);
    assert_eq!(&on_disk[..on_disk.len() - 32], w2.submissions[0].as_slice());
    assert!(w2.log.kept(&key_of(&SEED)).is_some());
}

#[test]
fn a_crash_between_state_and_publish_publishes_before_it_submits() {
    let (dir, cfg) = standard("crash-state");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(
        run_steps(&w, &cfg, &crash(Crash::AfterStateRename), 1),
        Err(Stop::Crashed(Crash::AfterStateRename))
    );
    assert!(!dir.path().join("public/head.bin").exists());
    assert_eq!(state(&dir).last_signed.tree_size, 7);
    run_steps(&w, &cfg, &run_opts(), 0).unwrap();
    let w2 = w.borrow();
    assert_eq!(w2.submissions.len(), 1);
    // At the submission, head.bin already held the head.
    let at = w2.published_at_submit[0].clone().expect("published first");
    assert_eq!(&at[..at.len() - 32], w2.submissions[0].as_slice());
}

#[test]
fn a_crash_before_the_rename_never_signs_below_what_left_the_machine() {
    let (dir, cfg) = standard("crash-rename");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![7]);
    w.borrow_mut().log.append_n(3, "b");
    advance(&w, 11_000);
    assert_eq!(
        run_steps(&w, &cfg, &crash(Crash::BeforeStateRename), 1),
        Err(Stop::Crashed(Crash::BeforeStateRename))
    );
    assert_eq!(state(&dir).last_signed.tree_size, 7, "the old state stands");
    assert!(dir.path().join("state/state.bin.tmp").exists());
    advance(&w, 11_000);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![10]);
    assert!(!dir.path().join("state/state.bin.tmp").exists());
    let sizes = submitted_sizes(&w);
    assert!(sizes.windows(2).all(|p| p[0] <= p[1]), "{sizes:?}");
    assert_eq!(*sizes.last().unwrap(), 10);
}

#[test]
fn a_lost_state_replays_from_zero_and_confirms_its_published_head() {
    for lie in [false, true] {
        let (dir, cfg) = standard("lost-state");
        let w = world(log_with(3, 4), vec![key_of(&SEED)]);
        attach(&w, &dir);
        run_steps(&w, &cfg, &run_opts(), 1).unwrap();
        std::fs::remove_file(dir.path().join("state/state.bin")).unwrap();
        if lie {
            // The log understates: it says it keeps no head. The auditor's
            // own published head is what it resumes from.
            // And two days pass: its own head, not the fresh rule, decides.
            w.borrow_mut().last_head_says = Some(None);
            advance(&w, 2 * DAY);
        }
        w.borrow_mut().log.append_n(2, "b");
        advance(&w, 11_000);
        assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![9]);
        assert_eq!(state(&dir).last_signed.tree_size, 9);
    }
}

#[test]
fn a_lost_state_fed_a_fork_before_its_published_head_signs_nothing() {
    let (dir, cfg) = standard("lost-fork");
    let mut a = log_with(3, 2);
    let mut b = a.fork();
    a.append_n(2, "honest");
    b.append_n(4, "forked");
    let w = world(a, vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![7]);
    let before = head_bin(&dir);
    std::fs::remove_file(dir.path().join("state/state.bin")).unwrap();
    w.borrow_mut().log = b;
    advance(&w, 11_000);
    let m = failed(run_steps(&w, &cfg, &run_opts(), 3));
    assert!(m.contains("my own head at size 7"), "{m}");
    assert_eq!(w.borrow().submissions.len(), 1, "nothing more submitted");
    assert_eq!(head_bin(&dir), before, "nothing more published");
    assert!(
        !dir.path().join("state/state.bin").exists(),
        "nothing persisted"
    );
    assert_eq!(evidence(&dir).position, 6);
}

#[test]
fn a_lost_state_with_no_head_of_its_own_stops_when_the_log_keeps_one() {
    let (dir, cfg) = standard("lost-all");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    std::fs::remove_file(dir.path().join("state/state.bin")).unwrap();
    std::fs::remove_file(dir.path().join("public/head.bin")).unwrap();
    std::fs::remove_file(marker(&dir)).unwrap();
    let m = failed(run_steps(&w, &cfg, &run_opts(), 0));
    assert!(
        m.contains("cannot confirm my last head; this key must be retired"),
        "{m}"
    );
    assert!(m.contains("the log keeps a head"), "{m}");
    assert_eq!(w.borrow().submissions.len(), 1);
}

#[test]
fn a_lost_state_with_no_head_stops_once_the_registration_is_old_even_if_the_log_says_none() {
    let (dir, cfg) = standard("lost-old");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    std::fs::remove_file(dir.path().join("state/state.bin")).unwrap();
    std::fs::remove_file(dir.path().join("public/head.bin")).unwrap();
    std::fs::remove_file(marker(&dir)).unwrap();
    w.borrow_mut().last_head_says = Some(None);
    advance(&w, 2 * DAY);
    let m = failed(run_steps(&w, &cfg, &run_opts(), 2));
    assert!(m.contains("this key must be retired"), "{m}");
    assert!(m.contains("more than a day ago"), "{m}");
    assert_eq!(w.borrow().submissions.len(), 1);
    assert!(!dir.path().join("state/state.bin").exists());
}

#[test]
fn a_key_that_signed_once_never_starts_from_nothing_whatever_the_log_says() {
    let (dir, cfg) = standard("marker");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    assert_eq!(
        std::fs::read_to_string(marker(&dir)).unwrap(),
        format!("{}\n", hex::encode(key_of(&SEED)))
    );
    std::fs::remove_file(dir.path().join("state/state.bin")).unwrap();
    std::fs::remove_file(dir.path().join("public/head.bin")).unwrap();
    // The log says it keeps nothing, and no time has passed.
    w.borrow_mut().last_head_says = Some(None);
    let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
    assert!(m.contains("this key must be retired"), "{m}");
    assert!(m.contains("has signed before"), "{m}");
    assert_eq!(w.borrow().submissions.len(), 1);
    assert!(!dir.path().join("state/state.bin").exists());
}

#[test]
fn a_state_older_than_its_published_head_confirms_that_head_before_signing() {
    let (dir, cfg) = standard("old-state");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    let old = std::fs::read(dir.path().join("state/state.bin")).unwrap();
    w.borrow_mut().log.append_n(3, "b");
    advance(&w, 11_000);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![10]);
    // The state comes back from an older copy; head.bin is at 10.
    std::fs::write(dir.path().join("state/state.bin"), old).unwrap();
    w.borrow_mut().log.append_n(2, "c");
    advance(&w, 11_000);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![12]);
    let sizes = submitted_sizes(&w);
    assert!(sizes.windows(2).all(|p| p[0] <= p[1]), "{sizes:?}");
}

#[test]
fn a_state_older_than_its_published_head_fed_a_fork_signs_nothing() {
    let (dir, cfg) = standard("old-state-fork");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    let old = std::fs::read(dir.path().join("state/state.bin")).unwrap();
    let mut b = w.borrow().log.fork();
    w.borrow_mut().log.append_n(3, "honest");
    advance(&w, 11_000);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![10]);
    let published_before = head_bin(&dir);
    std::fs::write(dir.path().join("state/state.bin"), old).unwrap();
    b.append_n(5, "forked");
    w.borrow_mut().log = b;
    advance(&w, 11_000);
    let m = failed(run_steps(&w, &cfg, &run_opts(), 2));
    assert!(m.contains("my own head at size 10"), "{m}");
    assert_eq!(head_bin(&dir), published_before, "nothing more published");
    // A restart submits its last head again; nothing past 10 was submitted.
    assert_eq!(distinct(submitted_sizes(&w)), vec![7, 10]);
    assert_eq!(state(&dir).last_signed.tree_size, 7, "nothing persisted");
}

#[test]
fn an_off_machine_head_past_the_publish_directory_is_confirmed() {
    let (dir, cfg) = standard("last-head");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    let at7 = head_bin(&dir);
    w.borrow_mut().log.append_n(3, "b");
    advance(&w, 11_000);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![10]);
    let offsite = dir.path().join("offsite.bin");
    std::fs::copy(dir.path().join("public/head.bin"), &offsite).unwrap();
    // The machine comes back with no state and an old head.bin.
    std::fs::remove_file(dir.path().join("state/state.bin")).unwrap();
    std::fs::write(dir.path().join("public/head.bin"), at7).unwrap();
    // Another key's head is refused.
    let other = dir.path().join("other.bin");
    std::fs::write(&other, peer_head(&w.borrow().log, 5)).unwrap();
    let with = |p: &std::path::Path| Options {
        last_head: Some(p.to_path_buf()),
        ..Options::default()
    };
    match run_steps(&w, &cfg, &with(&other), 0) {
        Err(Stop::Fatal(m)) => assert!(m.contains("another key's head"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    w.borrow_mut().log.append_n(2, "c");
    advance(&w, 11_000);
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let mut r = Runner::start(&cfg, &with(&offsite), &mut api, &mut clock).unwrap();
    r.step().unwrap();
    assert_eq!(r.tree_sizes(), vec![12]);
    assert_eq!(r.signed_sizes(), vec![12]);
    drop(r);
    assert_eq!(distinct(submitted_sizes(&w)), vec![7, 10, 12]);
}

#[test]
fn a_log_that_shrinks_is_a_failed_check() {
    let (dir, cfg) = standard("shrank");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    w.borrow_mut().tamper = Some(Box::new(|f: &mut AuditFeed| {
        f.tree_size = 5;
        f.entries.clear();
    }));
    let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
    assert!(m.contains("shrank"), "{m}");
    assert!(dir.path().join("state").read_dir().unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("evidence-")));
}

#[test]
fn a_new_key_starts_from_nothing_only_with_its_first_signed_position_pinned() {
    let dir = TestDir::new("fresh-unpinned");
    let cfg = configure(
        &dir,
        &Setup {
            key: true,
            publish: true,
            first_signed: Some(None),
            ..Setup::default()
        },
    );
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    match run_steps(&w, &cfg, &run_opts(), 1) {
        Err(Stop::Fatal(m)) => assert!(m.contains("firstSignedPosition set"), "{m}"),
        r => panic!("{r:?}"),
    }
    assert!(w.borrow().submissions.is_empty());
}

#[test]
fn a_new_key_starts_from_nothing() {
    let (dir, cfg) = standard("fresh");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![7]);
}

#[test]
fn a_peer_head_over_another_root_is_a_failed_check_with_both_heads_kept() {
    let mut a = log_with(3, 2);
    let mut b = a.fork();
    a.append_n(2, "honest");
    b.append_n(2, "forked");
    let url = "https://peer.example/head.bin".to_string();
    let dir = TestDir::new("peer-fork");
    let cfg = configure(
        &dir,
        &Setup {
            key: true,
            publish: true,
            peers: vec![("peer".into(), key_of(&PEER_SEED), url.clone())],
            ..Setup::default()
        },
    );
    let peer = peer_head(&b, 6);
    let w = world(a, vec![key_of(&SEED)]);
    attach(&w, &dir);
    w.borrow_mut().peers.insert(url, peer.clone());
    let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
    assert!(m.contains("two histories"), "{m}");
    let ev = evidence(&dir);
    assert_eq!(ev.position, 6);
    assert_eq!(ev.peer_head, peer);
    assert_eq!(ev.own_head, head_bin(&dir));
    assert!(!ev.state.is_empty());
    // The log's signature over this auditor's root at the peer's size.
    assert_eq!(ev.log_signature_at.len(), 64);
}

#[test]
fn a_peer_file_that_does_not_verify_or_is_out_of_range_is_no_verdict() {
    let url = "https://peer.example/head.bin".to_string();
    let dir = TestDir::new("peer-garbage");
    let cfg = configure(
        &dir,
        &Setup {
            key: true,
            publish: true,
            peers: vec![("peer".into(), key_of(&PEER_SEED), url.clone())],
            ..Setup::default()
        },
    );
    let mut log = FakeLog::new();
    // One entry more than 7 days before the rest: its root leaves the ring.
    log.append_n(1, "old");
    log.now += 8 * DAY;
    log.append_n(2, "a");
    log.register(key_of(&SEED));
    log.append_n(4, "a");
    let mut ahead = log.fork();
    ahead.append_n(3, "later");
    let w = world(log, vec![key_of(&SEED)]);
    attach(&w, &dir);
    let honest = peer_head(&w.borrow().log, 5);
    let mut tampered = honest.clone();
    let sig_at = tampered.len() - 32 - 1;
    tampered[sig_at] ^= 1;
    let cases = [
        tampered,
        peer_head(&ahead, 10),
        peer_head(&w.borrow().log, 1),
        b"not a head".to_vec(),
        honest,
    ];
    for (i, file) in cases.into_iter().enumerate() {
        w.borrow_mut().peers.insert(url.clone(), file);
        advance(&w, 6 * 60_000);
        let sizes = run_steps(&w, &cfg, &run_opts(), 1).unwrap_or_else(|s| panic!("case {i}: {s}"));
        assert_eq!(sizes, vec![7], "case {i}");
    }
}

#[test]
fn an_entry_without_a_log_signature_from_the_first_signed_position_is_a_failed_check() {
    let (dir, cfg) = standard("no-log-sig");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    w.borrow_mut().tamper = Some(Box::new(|f: &mut AuditFeed| {
        for e in &mut f.entries {
            if e.position == 5 {
                e.log_signature.clear();
            }
        }
    }));
    let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
    assert!(m.contains("entry 5"), "{m}");
    assert_eq!(evidence(&dir).position, 5);
    assert!(w.borrow().submissions.is_empty());
}

#[test]
fn a_log_signature_before_the_first_signed_position_is_a_failed_check() {
    let (dir, cfg) = standard("early-sig");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    w.borrow_mut().tamper = Some(Box::new(|f: &mut AuditFeed| {
        let sig = f.entries[3].log_signature.clone();
        f.entries[1].log_signature = sig;
    }));
    let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
    assert!(m.contains("before the first position"), "{m}");
    assert_eq!(evidence(&dir).position, 1);
    assert!(w.borrow().submissions.is_empty());
}

fn refused_feed(name: &str, tamper: Tamper) -> (String, Evidence) {
    let (dir, cfg) = standard(name);
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    w.borrow_mut().tamper = Some(tamper);
    let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
    assert!(w.borrow().submissions.is_empty(), "{name}: signed nothing");
    (m, evidence(&dir))
}

#[test]
fn every_refused_entry_is_a_failed_check_with_its_evidence() {
    let (m, ev) = refused_feed(
        "bad-log-sig",
        Box::new(|f| {
            for e in &mut f.entries {
                if e.position == 4 {
                    e.log_signature[0] ^= 1;
                }
            }
        }),
    );
    assert!(m.contains("log's signature"), "{m}");
    assert_eq!(ev.position, 4);
    assert!(!ev.entry.is_empty());

    let (m, ev) = refused_feed(
        "reordered",
        Box::new(|f| {
            let (x, y) = (f.entries[2].clone(), f.entries[3].clone());
            f.entries[2] = peachy_keytrans::profile::audit::AuditEntry { position: 2, ..y };
            f.entries[3] = peachy_keytrans::profile::audit::AuditEntry { position: 3, ..x };
        }),
    );
    assert_eq!(ev.position, 2, "{m}");

    let (m, _) = refused_feed(
        "skipped",
        Box::new(|f| {
            f.entries.remove(0);
        }),
    );
    assert!(m.contains("expected 0"), "{m}");

    let (m, ev) = refused_feed(
        "removed-leaf",
        Box::new(|f| {
            let leaf = PrefixLeaf {
                vrf_output: [0; 32],
                commitment: [0; 32],
            };
            f.entries[3].update.removed.push(leaf);
        }),
    );
    assert!(m.contains("removed"), "{m}");
    assert_eq!(ev.position, 3);
}

#[test]
fn a_feed_that_switches_to_a_fork_is_a_failed_check() {
    let (dir, cfg) = standard("forked-feed");
    let mut a = log_with(3, 2);
    let mut b = a.fork();
    a.append_n(2, "honest");
    b.append_n(4, "forked");
    let w = world(a, vec![key_of(&SEED)]);
    attach(&w, &dir);
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let mut r = Runner::start(&cfg, &run_opts(), &mut api, &mut clock).unwrap();
    r.step().unwrap();
    assert_eq!(r.signed_sizes(), vec![7]);
    w.borrow_mut().log = b;
    advance(&w, 11_000);
    let m = match r.step() {
        Err(Stop::Failed(m)) => m,
        other => panic!("{other:?}"),
    };
    assert!(m.contains("entry 7"), "{m}");
    drop(r);
    assert_eq!(state(&dir).last_signed.tree_size, 7);
    // It will not start again beside the evidence.
    let m = failed(run_steps(&w, &cfg, &run_opts(), 0));
    assert!(m.contains("a failed check is recorded"), "{m}");
    assert_eq!(submitted_sizes(&w), vec![7]);
}

#[test]
fn a_log_that_refuses_a_head_it_took_before_is_a_failed_check() {
    let (dir, cfg) = standard("refused-head");
    let mut a = log_with(3, 2);
    let mut b = a.fork();
    a.append_n(2, "honest");
    b.append_n(4, "forked");
    let w = world(a, vec![key_of(&SEED)]);
    attach(&w, &dir);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![7]);
    // Restarted against the fork, it resubmits its head and the log refuses
    // it.
    w.borrow_mut().log = b;
    let m = failed(run_steps(&w, &cfg, &run_opts(), 0));
    assert!(m.contains("bad_signature"), "{m}");
    let _ = evidence(&dir);
}

#[test]
fn an_entry_a_day_ahead_waits_for_the_clock_and_a_week_ahead_fails() {
    let (dir, cfg) = standard("clock");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    let now = w.borrow().clock;
    w.borrow_mut()
        .log
        .append_at(now + 25 * HOUR, "future", &[1]);
    assert_eq!(
        run_steps(&w, &cfg, &run_opts(), 1).unwrap(),
        vec![7],
        "the entries before it"
    );
    assert_eq!(state(&dir).checkpoint.tree_size, 7);
    // The clock reaches it.
    advance(&w, 2 * HOUR);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![8]);

    let (dir, cfg) = standard("clock-week");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    let now = w.borrow().clock;
    w.borrow_mut().log.append_at(now + 8 * DAY, "future", &[1]);
    let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
    assert!(m.contains("more than 7 days"), "{m}");
    assert_eq!(evidence(&dir).position, 7);
}

#[test]
fn a_config_answer_with_another_log_key_is_fatal() {
    let (dir, cfg) = standard("other-key");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    w.borrow_mut().config_log_key = Some(key_of(&PEER_SEED));
    match run_steps(&w, &cfg, &run_opts(), 0) {
        Err(Stop::Fatal(m)) => assert!(m.contains("logSignaturePublicKey"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(!dir.path().join("state").exists(), "nothing written");
}

#[test]
fn two_processes_never_share_a_state_directory() {
    let (dir, cfg) = standard("lock");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let _first = Runner::start(&cfg, &run_opts(), &mut api, &mut clock).unwrap();
    match run_steps(&w, &cfg, &run_opts(), 0) {
        Err(Stop::Fatal(m)) => assert!(m.contains("another process"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn two_processes_never_share_a_key_from_two_state_directories() {
    let (dir, cfg) = standard("key-lock");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let _first = Runner::start(&cfg, &run_opts(), &mut api, &mut clock).unwrap();
    let mut other = cfg.clone();
    other.state_dir = dir.path().join("state-two");
    other.publish_dir = Some(dir.path().join("public-two"));
    match run_steps(&w, &other, &run_opts(), 0) {
        Err(Stop::Fatal(m)) => assert!(m.contains("must never share a key"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn verify_needs_no_key_and_writes_nothing() {
    let dir = TestDir::new("verify");
    let cfg = configure(&dir, &Setup::default());
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    let before = dir.files();
    let opts = Options {
        verify: true,
        ..Options::default()
    };
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let mut r = Runner::start(&cfg, &opts, &mut api, &mut clock).unwrap();
    r.step().unwrap();
    assert_eq!(r.tree_sizes(), vec![7]);
    drop(r);
    assert!(w.borrow().submissions.is_empty());
    assert_eq!(dir.files(), before);

    // It refuses what run refuses.
    w.borrow_mut().tamper = Some(Box::new(|f: &mut AuditFeed| {
        if let Some(e) = f.entries.iter_mut().find(|e| e.position == 5) {
            e.log_signature[0] ^= 1;
        }
    }));
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let mut r = Runner::start(&cfg, &opts, &mut api, &mut clock).unwrap();
    assert!(matches!(r.step(), Err(Stop::Failed(_))));
    drop(r);
    assert_eq!(dir.files(), before);
}

#[test]
fn a_rotation_signs_under_both_keys_and_names_each_on_the_feed() {
    let dir = TestDir::new("rotation");
    let cfg = configure(
        &dir,
        &Setup {
            key: true,
            second_key: true,
            publish: true,
            second_first_signed: Some(5),
            ..Setup::default()
        },
    );
    let mut log = log_with(3, 2);
    log.register(key_of(&SECOND_SEED));
    log.append_n(2, "b");
    let w = world(log, vec![key_of(&SEED), key_of(&SECOND_SEED)]);
    attach(&w, &dir);
    assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![7, 7]);
    let w2 = w.borrow();
    assert!(w2.log.kept(&key_of(&SEED)).is_some());
    assert!(w2.log.kept(&key_of(&SECOND_SEED)).is_some());
    assert!(w2.feed_keys.iter().all(Option::is_some));
    assert!(dir.path().join("public/second/head.bin").exists());
    assert!(dir.path().join("state/second/state.bin").exists());
}

#[test]
fn a_head_the_log_could_not_take_goes_again_after_the_next_batch() {
    let (dir, cfg) = standard("outage");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    w.borrow_mut().submit_outages = 1;
    let mut api = FakeApi(w.clone());
    let mut clock = FakeClock(w.clone());
    let mut r = Runner::start(&cfg, &run_opts(), &mut api, &mut clock).unwrap();
    r.step().unwrap();
    assert_eq!(r.signed_sizes(), vec![7]);
    assert!(w.borrow().submissions.is_empty(), "the door was down");
    assert!(w.borrow().log.kept(&key_of(&SEED)).is_none());
    r.step().unwrap();
    drop(r);
    let w2 = w.borrow();
    assert_eq!(w2.submissions.len(), 1);
    assert_eq!(
        w2.log
            .kept(&key_of(&SEED))
            .unwrap()
            .auditor_tree_head
            .tree_size,
        7
    );
    // The retry did not stop the feed request being held.
    assert_eq!(w2.feed_waits.last(), Some(&30));
}

#[test]
fn a_state_and_head_restored_from_an_older_copy_sign_nothing() {
    for lie in [false, true] {
        let (dir, cfg) = standard("snapshot");
        let w = world(log_with(3, 4), vec![key_of(&SEED)]);
        attach(&w, &dir);
        run_steps(&w, &cfg, &run_opts(), 1).unwrap();
        let state_at7 = std::fs::read(dir.path().join("state/state.bin")).unwrap();
        let head_at7 = head_bin(&dir);
        w.borrow_mut().log.append_n(3, "b");
        advance(&w, 11_000);
        assert_eq!(run_steps(&w, &cfg, &run_opts(), 1).unwrap(), vec![10]);
        // The volume comes back from a snapshot taken at 7.
        std::fs::write(dir.path().join("state/state.bin"), &state_at7).unwrap();
        std::fs::write(dir.path().join("public/head.bin"), &head_at7).unwrap();
        w.borrow_mut().log.append_n(2, "c");
        advance(&w, 11_000);
        let m = if lie {
            // The log understates what it keeps; it answers the head at 7 as
            // stale.
            w.borrow_mut().last_head_says = Some(Some(7));
            let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
            assert!(m.contains("stale"), "{m}");
            m
        } else {
            let m = failed(run_steps(&w, &cfg, &run_opts(), 1));
            assert!(m.contains("the log keeps a head for it at size 10"), "{m}");
            m
        };
        // Nothing signed past 10; the log still keeps 10 (with the lie, the
        // head at 7 went once more and was refused as stale).
        assert!(submitted_sizes(&w).iter().all(|n| *n <= 10), "{m}");
        let kept = w.borrow().log.kept(&key_of(&SEED)).unwrap();
        assert_eq!(kept.auditor_tree_head.tree_size, 10);
        assert_eq!(head_bin(&dir), head_at7, "nothing more published");
        let _ = evidence(&dir);
    }
}

#[test]
fn a_head_held_here_must_be_this_keys() {
    let (dir, cfg) = standard("held-heads");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    run_steps(&w, &cfg, &run_opts(), 1).unwrap();
    let mine = head_bin(&dir);
    // Another key's head in publishDir is refused, never overwritten.
    let other = peer_head(&w.borrow().log, 5);
    std::fs::write(dir.path().join("public/head.bin"), &other).unwrap();
    match run_steps(&w, &cfg, &run_opts(), 0) {
        Err(Stop::Fatal(m)) => assert!(m.contains("another key's head"), "{m}"),
        r => panic!("{:?}", r.map(|_| ())),
    }
    assert_eq!(head_bin(&dir), other);
    // A head with this key's name that this key did not sign is refused.
    let mut forged = mine.clone();
    let at = forged.len() - 32 - 1;
    forged[at] ^= 1;
    std::fs::write(dir.path().join("public/head.bin"), &forged).unwrap();
    match run_steps(&w, &cfg, &run_opts(), 0) {
        Err(Stop::Fatal(m)) => assert!(m.contains("does not verify under this key"), "{m}"),
        r => panic!("{:?}", r.map(|_| ())),
    }
}

#[test]
fn a_key_whose_directory_cannot_hold_its_marker_does_not_start() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, cfg) = standard("read-only-key");
    let w = world(log_with(3, 4), vec![key_of(&SEED)]);
    attach(&w, &dir);
    std::fs::create_dir_all(dir.path().join("state")).unwrap();
    std::fs::create_dir_all(dir.path().join("public")).unwrap();
    let mode = |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m));
    mode(0o555).unwrap();
    let r = run_steps(&w, &cfg, &run_opts(), 1);
    mode(0o755).unwrap();
    match r {
        Err(Stop::Fatal(m)) => assert!(m.contains("must be writable"), "{m}"),
        r => panic!("{r:?}"),
    }
    assert!(w.borrow().submissions.is_empty());
    assert!(!dir.path().join("state/state.bin").exists());
}

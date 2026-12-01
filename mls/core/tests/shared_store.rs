// SPDX-License-Identifier: MIT
//! A store two processes share: the app and its notification extension, each
//! with a `Client` open on one SQLite file (docs/mls-core.md §A store
//! two processes share).
//!
//! Each client keeps its groups in memory between operations, and OpenMLS
//! writes a group's state back whole. A client that acted on the copy it
//! loaded before the other one wrote would put that older copy back: a
//! message key the other process spent (so a replay of that message opens
//! again), or an epoch the group has left. Every write door now takes the
//! store's write lock first and loads the groups again when another
//! connection has committed since, so each test below drives a second client
//! across the other's write and asserts the store keeps what that write did.
//!
//! The one-process controls are the same steps with no second client.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use peachy_mls_core::envelope::group_handle;
use peachy_mls_core::issuer::TestIssuer;
use peachy_mls_core::stamps::{key_set, stamp_message, stamp_verifies};
use peachy_mls_core::{
    storage_key, Client, ClientConfig, Incoming, KvEntry, KvError, KvStore, PeachyStorage,
    RejoinReport, SqliteKv,
};
use serde_json::json;
use support::{
    advance_ms, client, client_on, device_seed, head_of, held_identity, issuer, past_the_mark,
    TestClock, DAY, HOUR, NOW,
};

const G1: &[u8] = b"77777777-7777-4777-8777-777777777771";
const G2: &[u8] = b"77777777-7777-4777-8777-777777777772";

fn fresh_path(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "peachy-shared-store-{}-{name}.sqlite",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    path
}

fn store(path: &Path) -> PeachyStorage {
    PeachyStorage::open(Box::new(SqliteKv::open(path).expect("open"))).expect("storage")
}

fn ada_on(server: &peachy_mls_core::issuer::TestIssuer, path: &Path) -> Client {
    client_on(server, 1, "actor-ada", "device-ada", store(path))
}

fn seat(adder: &mut Client, joiner: &mut Client, group: &[u8]) {
    let package = joiner.generate_key_package().expect("kp");
    let bundle = adder.add_member(group, &package).expect("add");
    adder.merge_pending_commit(group).expect("merge");
    joiner
        .join_from_welcome(&bundle.welcome.expect("welcome"))
        .expect("join");
}

fn opens(result: &peachy_mls_core::Result<Incoming>) -> bool {
    matches!(result, Ok(Incoming::Application { .. }))
}

/// Control: one process on the store. A message whose key was spent does not
/// open again, not even from a client rebuilt from the file.
#[test]
fn control_a_spent_key_stays_spent_with_one_process() {
    let server = issuer();
    let path = fresh_path("control");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);

    let m1 = bo.encrypt(G1, b"first").unwrap();
    let m2 = bo.encrypt(G1, b"second").unwrap();
    assert!(opens(&app.process_message(G1, &m1)));
    assert!(opens(&app.process_message(G1, &m2)));
    drop(app);

    let mut seized = ada_on(&server, &path);
    let again = seized.process_message(G1, &m1);
    assert!(!opens(&again), "a spent key must stay spent: {again:?}");
}

/// The extension opens m1 and spends its key. The app, whose groups were
/// loaded before that, then opens m2: its write must start from the group
/// the extension wrote, so m1's key is not put back on disk, and neither a
/// client rebuilt from the file nor the live app opens m1 again.
#[test]
fn a_second_process_does_not_bring_back_a_spent_message_key() {
    let server = issuer();
    let path = fresh_path("resurrect");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);

    let m1 = bo.encrypt(G1, b"read in the notification").unwrap();
    let m2 = bo.encrypt(G1, b"read in the app").unwrap();
    {
        let mut extension = ada_on(&server, &path);
        assert!(
            opens(&extension.process_message(G1, &m1)),
            "the extension opens m1"
        );
    }

    assert!(opens(&app.process_message(G1, &m2)), "the app opens m2");
    let replay = app.process_message(G1, &m1);
    assert!(!opens(&replay), "the live app opened m1 again: {replay:?}");
    drop(app);

    let mut seized = ada_on(&server, &path);
    let replay = seized.process_message(G1, &m1);
    assert!(
        !opens(&replay),
        "m1's spent key came back to disk and m1 opens again: {replay:?}"
    );
}

/// A delivery service that re-sends a message the extension already opened,
/// under a fresh envelope, straight to the live app: the app's first write
/// door after the extension's write sees the key spent.
#[test]
fn the_live_app_refuses_a_replay_the_extension_already_opened() {
    let server = issuer();
    let path = fresh_path("live");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);

    let m1 = bo.encrypt(G1, b"once").unwrap();
    {
        let mut extension = ada_on(&server, &path);
        assert!(opens(&extension.process_message(G1, &m1)));
    }
    let replay = app.process_message(G1, &m1);
    assert!(
        !opens(&replay),
        "the app opened m1 a second time: {replay:?}"
    );
}

/// The app stages a commit, the extension opens m1 while it waits on the
/// server, and the app merges: the merge starts from the group as the
/// extension left it, so m1's key stays spent across the new epoch.
#[test]
fn a_merge_after_the_extension_wrote_keeps_its_spent_key_spent() {
    let server = issuer();
    let path = fresh_path("wait");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);

    let m1 = bo.encrypt(G1, b"read in the notification").unwrap();
    let rotation = app.self_update(G1).unwrap();
    {
        let mut extension = ada_on(&server, &path);
        assert!(opens(&extension.process_message(G1, &m1)));
        assert!(extension.has_saved_commit(G1).unwrap());
    }
    let epoch = app.merge_pending_commit(G1).unwrap();
    bo.process_commit(G1, &rotation.commit).unwrap();
    assert_eq!(bo.epoch(G1).unwrap(), epoch);
    assert!(
        !opens(&app.process_message(G1, &m1)),
        "the live app opened m1 again"
    );
    drop(app);

    let mut seized = ada_on(&server, &path);
    assert_eq!(seized.epoch(G1).unwrap(), epoch);
    let replay = seized.process_message(G1, &m1);
    assert!(
        !opens(&replay),
        "m1's spent key is back on disk: {replay:?}"
    );
}

/// The other direction: an extension client opened at epoch e and kept open
/// while the app merges e+1. When the extension then opens a late message
/// sealed at e, it reads it from the past epoch's retained secrets of the
/// group as the app left it, and the store stays at e+1: a client opened
/// afterwards reads the live epoch and is read by the group.
#[test]
fn a_long_lived_second_client_does_not_roll_the_group_back_an_epoch() {
    let server = issuer();
    let path = fresh_path("rollback");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);
    let before = app.epoch(G1).unwrap();

    let mut extension = ada_on(&server, &path);
    let late = bo.encrypt(G1, b"sent before the rotation").unwrap();

    let rotation = app.self_update(G1).unwrap();
    let after = app.merge_pending_commit(G1).unwrap();
    assert_eq!(after, before + 1);
    bo.process_commit(G1, &rotation.commit).unwrap();

    let read = extension.process_message(G1, &late);
    assert!(
        opens(&read),
        "the extension could not open the late message: {read:?}"
    );
    assert_eq!(
        extension.epoch(G1).unwrap(),
        after,
        "the extension did not reload"
    );
    drop(extension);

    // The live app goes on at the new epoch, both ways.
    let fresh = bo.encrypt(G1, b"after the rotation").unwrap();
    assert!(opens(&app.process_message(G1, &fresh)));
    let sent = app.encrypt(G1, b"still here").unwrap();
    assert!(opens(&bo.process_message(G1, &sent)));
    drop(app);

    let mut reopened = ada_on(&server, &path);
    assert_eq!(
        reopened.epoch(G1).unwrap(),
        after,
        "the stored group regressed"
    );
    let fresh = bo.encrypt(G1, b"and after the reopen").unwrap();
    let read = reopened.process_message(G1, &fresh);
    assert!(
        opens(&read),
        "the reopened client cannot read the live epoch: {read:?}"
    );
    let sent = reopened.encrypt(G1, b"hello?").unwrap();
    let read = bo.process_message(G1, &sent);
    assert!(
        opens(&read),
        "Bo cannot read what the reopened client sends: {read:?}"
    );
    let replay = reopened.process_message(G1, &late);
    assert!(
        !opens(&replay),
        "the late message's key came back: {replay:?}"
    );
}

/// A group the other process joined, after this client opened, is there at
/// this client's next write door, and one it forgot is gone.
#[test]
fn a_join_and_a_forget_by_the_other_process_reach_the_open_client() {
    let server = issuer();
    let path = fresh_path("membership");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    bo.create_group(G1).unwrap();
    app.create_group(G2).unwrap();
    seat(&mut app, &mut bo, G2);

    let mut extension = ada_on(&server, &path);
    seat(&mut bo, &mut app, G1);
    let hello = bo.encrypt(G1, b"welcome in").unwrap();
    let read = extension.process_message(G1, &hello);
    assert!(
        opens(&read),
        "the extension does not see the app's join: {read:?}"
    );

    extension.forget_group(G2).unwrap();
    let there = bo.encrypt(G2, b"still there?").unwrap();
    assert!(
        matches!(
            app.process_message(G2, &there),
            Err(peachy_mls_core::Error::NoSuchGroup)
        ),
        "the app acted on a group the extension forgot"
    );
    assert!(!app.group_ids().contains(&G2.to_vec()));
}

/// The backend's half: `foreign_generation` moves when another connection
/// commits and not for this connection's own commits, and `begin_write`
/// holds the write lock until the flush.
#[test]
fn the_generation_moves_only_for_another_connections_commit() {
    let path = fresh_path("generation");
    let one = SqliteKv::open(&path).unwrap();
    let two = SqliteKv::open(&path).unwrap();
    let start = one.foreign_generation().unwrap();
    assert!(start.is_some());

    one.put(b"k", b"mine").unwrap();
    one.flush().unwrap();
    assert_eq!(
        one.foreign_generation().unwrap(),
        start,
        "its own commit moved it"
    );

    two.put(b"k", b"theirs").unwrap();
    two.flush().unwrap();
    let moved = one.foreign_generation().unwrap();
    assert_ne!(moved, start, "another connection's commit did not move it");

    one.begin_write().unwrap();
    assert!(
        !write_lock_free(&path),
        "begin_write did not take the write lock"
    );
    one.flush().unwrap();
    assert!(
        write_lock_free(&path),
        "the flush did not release the write lock"
    );
}

/// A fixed clock that panics while `armed` is set: stands in for any panic
/// inside a write door (OpenMLS, a dependency, an arithmetic bug).
#[derive(Debug)]
struct TrippableClock {
    armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl peachy_mls_core::Clock for TrippableClock {
    fn now_unix(&self) -> i64 {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            panic!("injected panic inside a write door");
        }
        support::NOW
    }
}

fn ada_with_clock(
    server: &peachy_mls_core::issuer::TestIssuer,
    path: &Path,
    armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Client {
    let seed = support::device_seed(1);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = server
        .issue(
            "actor-ada",
            "device-ada",
            &public,
            support::NOW - support::HOUR,
            support::NOW + 30 * support::DAY,
        )
        .expect("mint");
    let mut config =
        peachy_mls_core::ClientConfig::new(token, seed, server.trusted_keys().expect("keys"))
            .with_storage(store(path))
            .with_own_account_identity(Some(support::held_identity("actor-ada")));
    config.clock = Some(Box::new(TrippableClock { armed }));
    Client::new(config).expect("client")
}

/// A door that panics part-way does not switch the shared-store check off.
///
/// The app's client panics once inside `process_message`, caught as the C
/// ABI's guard catches it, and is used again. The extension then opens m2 on
/// the same file and spends its key. The app's next write door must still
/// take the write lock and load the extension's copy, so m2's spent key never
/// comes back: a replay to the live app does not open, and neither does m2 on
/// a client rebuilt from the file.
#[test]
fn a_door_that_panicked_leaves_the_shared_store_check_on() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let server = issuer();
    let path = fresh_path("panic-sync");
    let armed = Arc::new(AtomicBool::new(false));
    let mut app = ada_with_clock(&server, &path, armed.clone());
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);

    let m0 = bo.encrypt(G1, b"m0: the panicking read").unwrap();
    let m1 = bo.encrypt(G1, b"m1: the app reads it").unwrap();
    let m2 = bo.encrypt(G1, b"m2: the extension reads it").unwrap();
    let m3 = bo.encrypt(G1, b"m3: the app reads it later").unwrap();

    let quiet = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    armed.store(true, Ordering::SeqCst);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        app.process_message(G1, &m0)
    }));
    armed.store(false, Ordering::SeqCst);
    std::panic::set_hook(quiet);
    assert!(caught.is_err(), "the injected panic did not fire");

    // What the panicked door wrote was rolled back, not left open: another
    // connection can take the write lock at once.
    assert!(
        write_lock_free(&path),
        "the panicked door left its transaction open"
    );

    // m0's door never finished, so its key is unspent: it opens now.
    assert!(
        opens(&app.process_message(G1, &m0)),
        "the app opens m0 on the retry"
    );
    assert!(opens(&app.process_message(G1, &m1)), "the app opens m1");
    {
        let mut extension = ada_on(&server, &path);
        assert!(
            opens(&extension.process_message(G1, &m2)),
            "extension opens m2"
        );
    }
    assert!(opens(&app.process_message(G1, &m3)), "the app opens m3");

    let live_replay = app.process_message(G1, &m2);
    assert!(
        !opens(&live_replay),
        "the live app opened m2 again after the extension spent it: {live_replay:?}"
    );
    drop(app);
    let mut rebuilt = ada_on(&server, &path);
    let disk_replay = rebuilt.process_message(G1, &m2);
    assert!(
        !opens(&disk_replay),
        "m2's spent key came back to disk: {disk_replay:?}"
    );
}

/// A call's keys follow a removal the other process applied. The extension
/// processes Bo's commit removing Cy while the app sits in a call; the app's
/// group in memory still holds Cy's leaf, so its keys would still serve
/// Cy's sender key until some write door reloaded it. Catching up with the
/// store first (as the C ABI's call-key and call-media doors now do) answers
/// from the epoch the store holds, without Cy.
#[test]
fn call_keys_read_after_catching_up_drop_a_leaf_the_extension_removed() {
    let server = issuer();
    let path = fresh_path("call-keys");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    let mut cy = client(&server, 3, "actor-cy", "device-cy");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);
    let package = cy.generate_key_package().unwrap();
    let add = app.add_member(G1, &package).unwrap();
    app.merge_pending_commit(G1).unwrap();
    bo.process_commit(G1, &add.commit).unwrap();
    cy.join_from_welcome(&add.welcome.unwrap()).unwrap();

    let call = b"call-0001-in-g1!";
    let before = app.call_keys(G1, call).unwrap();
    assert_eq!(before.senders.len(), 3);

    let removal = bo.remove_leaf(G1, 2).unwrap();
    bo.merge_pending_commit(G1).unwrap();
    {
        let mut extension = ada_on(&server, &path);
        extension.process_commit(G1, &removal.commit).unwrap();
    }

    let stale = app.call_keys(G1, call).unwrap();
    assert_eq!(stale.epoch, before.epoch, "the app had not caught up yet");

    app.catch_up_with_store().unwrap();
    let after = app.call_keys(G1, call).unwrap();
    let bos = bo.call_keys(G1, call).unwrap();
    assert_eq!(
        after.epoch,
        before.epoch + 1,
        "the keys are not at the store's epoch"
    );
    assert!(
        after.senders.iter().all(|sender| sender.leaf_index != 2),
        "the removed leaf still has a sender key"
    );
    assert_eq!(
        after.call_root, bos.call_root,
        "the app and Bo disagree on the call root"
    );
    assert!(
        write_lock_free(&path),
        "the catch-up left the write lock held"
    );
}

/// Whether a raw connection can take the write lock at once, with no wait.
fn write_lock_free(path: &Path) -> bool {
    let connection = rusqlite::Connection::open(path).expect("raw open");
    connection
        .busy_timeout(std::time::Duration::ZERO)
        .expect("timeout");
    match connection.execute_batch("BEGIN IMMEDIATE; ROLLBACK;") {
        Ok(()) => true,
        Err(err) => {
            let text = err.to_string();
            assert!(text.contains("locked") || text.contains("busy"), "{text}");
            false
        }
    }
}

/// A [`SqliteKv`] that, once armed, runs a hook right after it answers a
/// read of a record in namespace `on` (the `rejoin_report` record, say): the
/// other process acting between this client's read and its write.
struct HookedKv {
    inner: SqliteKv,
    on: &'static [u8],
    hook: Hook,
}

type Hook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

impl std::fmt::Debug for HookedKv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookedKv")
    }
}

impl KvStore for HookedKv {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let value = self.inner.get(key)?;
        if key.starts_with(&storage_key(self.on, b"")) {
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        Ok(value)
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        self.inner.put(key, value)
    }
    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.inner.delete(key)
    }
    fn scan(&self, prefix: &[u8]) -> Result<Vec<KvEntry>, KvError> {
        self.inner.scan(prefix)
    }
    fn flush(&self) -> Result<(), KvError> {
        self.inner.flush()
    }
    fn rollback(&self) -> Result<(), KvError> {
        self.inner.rollback()
    }
    fn erase_superseded(&self) -> Result<bool, KvError> {
        self.inner.erase_superseded()
    }
    fn begin_write(&self) -> Result<(), KvError> {
        self.inner.begin_write()
    }
    fn foreign_generation(&self) -> Result<Option<u64>, KvError> {
        self.inner.foreign_generation()
    }
}

fn bo_on(server: &peachy_mls_core::issuer::TestIssuer, storage: PeachyStorage) -> Client {
    client_on(server, 2, "actor-bo", "device-bo", storage)
}

/// Every report waiting for G1, oldest first.
fn take_reports(c: &mut Client) -> Vec<RejoinReport> {
    let mut reports = Vec::new();
    while let Some(report) = c.take_rejoin_report(G1).unwrap() {
        reports.push(report);
    }
    reports
}

/// A rejoin report the extension keeps while the app is taking an earlier
/// one is not written over. Bo's app holds a report of Ada re-seating it;
/// while it takes that one, the extension, on the same file, joins Mal's
/// group under the id at a head a server names, which leaves a second
/// report (Mal added, Ada and Cy gone). The take holds the store's write
/// lock, so the extension's join waits and is refused with the Welcome
/// unspent; its retry after the take lands, and both reports are drawn.
#[test]
fn a_report_the_extension_keeps_during_the_apps_take_is_drawn() {
    let server = issuer();
    let path = fresh_path("rejoin-report-take");
    let hook: Hook = Arc::new(Mutex::new(None));
    let app_kv = HookedKv {
        inner: SqliteKv::open(&path).unwrap(),
        on: b"rejoin_report",
        hook: hook.clone(),
    };
    let mut app = bo_on(&server, PeachyStorage::open(Box::new(app_kv)).unwrap());

    // Ada founds G1 with Bo and Cy, every copy confirmed at the head.
    let mut ada = client(&server, 1, "actor-ada", "device-ada");
    let mut cy = client(&server, 3, "actor-cy", "device-cy");
    let mut mal = client(&server, 4, "actor-mal", "device-mal");
    ada.create_group(G1).unwrap();
    let add_bo = ada
        .add_member(G1, &app.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G1).unwrap();
    let h = head_of(&ada, G1);
    app.join_from_welcome_at_head(&add_bo.welcome.unwrap(), h.0, &h.1)
        .unwrap();
    let add_cy = ada
        .add_member(G1, &cy.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G1).unwrap();
    app.process_commit(G1, &add_cy.commit).unwrap();
    let h = head_of(&ada, G1);
    cy.join_from_welcome_at_head(&add_cy.welcome.unwrap(), h.0, &h.1)
        .unwrap();
    assert!(app.confirm_head(G1, h.0, &h.1).unwrap());

    // Bo falls off and forgets; Ada re-seats it at the head: report one.
    app.forget_group(G1).unwrap();
    let bo_leaf = ada.leaf_of_device(G1, "device-bo").unwrap();
    let reseat = ada
        .replace_member(G1, bo_leaf, &app.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G1).unwrap();
    let h = head_of(&ada, G1);
    app.join_from_welcome_at_head(&reseat.welcome.unwrap(), h.0, &h.1)
        .unwrap();

    // Mal's own group under G1, past Bo's epoch, Welcoming Bo.
    mal.create_group(G1).unwrap();
    past_the_mark(&mut mal, G1);
    let add = mal
        .add_member(G1, &app.generate_key_package().unwrap())
        .unwrap();
    mal.merge_pending_commit(G1).unwrap();
    let mal_welcome = add.welcome.unwrap();
    let mal_head = head_of(&mal, G1);

    // The extension tries to join while the app is inside its take.
    let mut extension = bo_on(&server, store(&path));
    let during: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    {
        let during = during.clone();
        let welcome = mal_welcome.clone();
        *hook.lock().unwrap() = Some(Box::new(move || {
            let outcome = extension.join_from_welcome_at_head(&welcome, mal_head.0, &mal_head.1);
            *during.lock().unwrap() = Some(format!("{outcome:?}"));
        }));
    }
    let first = app.take_rejoin_report(G1).unwrap().expect("Ada's report");
    assert_eq!(first.readded_by, "actor-ada");
    let during = during.lock().unwrap().clone().expect("the hook ran");
    assert!(
        during.contains("locked") || during.contains("busy"),
        "the extension's join was not held off by the take: {during}"
    );

    // The Welcome is still waiting in the mailbox; the extension's next
    // try lands.
    let mut extension = bo_on(&server, store(&path));
    extension
        .join_from_welcome_at_head(&mal_welcome, mal_head.0, &mal_head.1)
        .expect("the retry joins");

    let left = take_reports(&mut app);
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].readded_by, "actor-mal");
    assert_eq!(left[0].added_actors, vec!["actor-mal".to_owned()]);
    assert_eq!(
        left[0].departed_actors,
        vec!["actor-ada".to_owned(), "actor-cy".to_owned()]
    );
}

/// The open's repair is one step against the store. Bo's extension holds a
/// copy of G1 with no head record (held before the record was kept), which
/// the app's open repairs as a lapsed copy. The extension forgets G1 just
/// after the app's open has read that record: the app takes the write lock,
/// sees the store moved, and reads again, so it writes no head record for a
/// group nobody holds, and holds no G1 itself.
#[test]
fn the_open_repair_reads_again_after_the_extension_forgets_a_group() {
    let server = issuer();
    let path = fresh_path("open-repair");
    let mut ada = client(&server, 1, "actor-ada", "device-ada");
    let mut extension = bo_on(&server, store(&path));
    ada.create_group(G1).unwrap();
    seat(&mut ada, &mut extension, G1);

    // The copy's head record goes, as a build before the record left it.
    let head_records = storage_key(b"head_confirmed", b"");
    {
        let raw = SqliteKv::open(&path).unwrap();
        for (key, _) in raw.scan(&head_records).unwrap() {
            raw.delete(&key).unwrap();
        }
        raw.flush().unwrap();
    }

    let hook: Hook = Arc::new(Mutex::new(Some(Box::new(move || {
        extension.forget_group(G1).unwrap();
    }))));
    let app_kv = HookedKv {
        inner: SqliteKv::open(&path).unwrap(),
        on: b"head_confirmed",
        hook: hook.clone(),
    };
    let app = bo_on(&server, PeachyStorage::open(Box::new(app_kv)).unwrap());
    assert!(hook.lock().unwrap().is_none(), "the hook never ran");

    assert!(
        !app.group_ids().contains(&G1.to_vec()),
        "the app holds a group the extension forgot"
    );
    let raw = SqliteKv::open(&path).unwrap();
    assert!(
        raw.scan(&head_records).unwrap().is_empty(),
        "the open wrote a head record for a group nobody holds"
    );
}

/// Ada, Bo and Cy in G1, with Ada's app on `path`. Bo's tablet signs a seat
/// ask and the app judges it while Bo still holds a leaf; then Cy removes Bo
/// and Ada's extension applies it, as can happen while the app awaits the
/// tablet's package. Returns the app, not caught up, and the tablet's package.
fn an_ask_judged_before_the_extension_removed_its_person(path: &Path) -> (Client, Vec<u8>) {
    let server = issuer();
    let mut app = ada_on(&server, path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    let mut cy = client(&server, 3, "actor-cy", "device-cy");
    let tablet = client(&server, 4, "actor-bo", "device-bo-tablet");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);
    let package = cy.generate_key_package().unwrap();
    let add = app.add_member(G1, &package).unwrap();
    app.merge_pending_commit(G1).unwrap();
    bo.process_commit(G1, &add.commit).unwrap();
    cy.join_from_welcome(&add.welcome.unwrap()).unwrap();

    let proof = tablet.sign_join_request(G1).unwrap();
    let tablet_package = tablet.generate_key_package().unwrap();
    assert!(
        app.verify_join_request(
            G1,
            "actor-bo",
            "device-bo-tablet",
            &proof,
            &tablet_package,
            &[]
        )
        .is_accepted(),
        "the ask holds while Bo is seated"
    );

    let bo_leaf = cy.leaf_of_device(G1, "device-bo").unwrap();
    let removal = cy.remove_leaf(G1, bo_leaf).unwrap();
    cy.merge_pending_commit(G1).unwrap();
    {
        let mut extension = ada_on(&server, path);
        extension.process_commit(G1, &removal.commit).unwrap();
    }
    (app, tablet_package)
}

/// The ask's add judges membership again on the store it commits on: the
/// person the extension just removed is not put back by the verdict the app
/// read before, not even when the app names them as still being invited
/// (this device saw their last leaf leave).
#[test]
fn an_asks_add_refuses_a_person_the_extension_removed_meanwhile() {
    let path = fresh_path("ask-after-removal");
    let (mut app, tablet_package) = an_ask_judged_before_the_extension_removed_its_person(&path);

    let refused = app.add_member_for_ask(G1, &tablet_package, &[]);
    assert!(
        refused.is_err(),
        "the ask's add put back a person the extension removed"
    );
    let refused = app.add_member_for_ask(G1, &tablet_package, &["actor-bo"]);
    assert!(
        refused.is_err(),
        "a pending list put back a person this device saw leave"
    );
    assert!(
        app.leaf_of_device(G1, "device-bo-tablet").is_err()
            && app.leaf_of_device(G1, "device-bo").is_err(),
        "Bo holds a leaf"
    );
    assert!(
        write_lock_free(&path),
        "the refusal left the write lock held"
    );
}

/// Control: with nobody removed, the ask's add seats the tablet, and refuses
/// a person who is no member and whom nobody is inviting.
#[test]
fn control_an_asks_add_seats_a_member_with_no_removal() {
    let server = issuer();
    let path = fresh_path("ask-control");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    let tablet = client(&server, 4, "actor-bo", "device-bo-tablet");
    let stranger = client(&server, 5, "actor-di", "device-di");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);

    let outsider = stranger.generate_key_package().unwrap();
    assert!(
        app.add_member_for_ask(G1, &outsider, &[]).is_err(),
        "the ask's add seated somebody who is no member"
    );
    let package = tablet.generate_key_package().unwrap();
    let bundle = app.add_member_for_ask(G1, &package, &[]).unwrap();
    assert!(bundle.welcome.is_some(), "the ask's add staged no Welcome");
    app.merge_pending_commit(G1).unwrap();
    assert!(app.leaf_of_device(G1, "device-bo-tablet").is_ok());
}

// ---- A commit lease between two processes ----------------------------------
//
// The share extension may make this device's leaf rotation in a group, under
// a lease the app honors (§A store two processes share). These hold the
// core's half of it: a stage is a client's own only while it is the very one
// it made, so a process that comes back after its lease ran out cannot merge
// or clear what the other process staged in its place; and a member's plain
// rotation, and nothing more, can be taken by the second process for the
// group.

fn rotation_door(client: &mut Client, group: &[u8], commit: &[u8]) -> Option<Incoming> {
    client
        .process_peer_rotation(
            group,
            peachy_mls_core::envelope::MAILBOX_KIND_COMMIT,
            peachy_mls_core::envelope::ENVELOPE_KIND_COMMIT,
            commit,
        )
        .expect("the rotation door")
}

/// The extension stages, and its lease runs out while it waits. The app
/// settles that stage as not taken and stages its own. When the extension
/// comes back, its merge is refused and its clear leaves the app's stage,
/// which the app then merges.
#[test]
fn a_late_holder_neither_merges_nor_clears_the_stage_made_in_its_place() {
    let server = issuer();
    let path = fresh_path("late-holder");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);
    let before = app.epoch(G1).unwrap();

    let mut extension = ada_on(&server, &path);
    extension.self_update(G1).unwrap();

    app.catch_up_with_store().unwrap();
    assert!(
        app.has_saved_commit(G1).unwrap(),
        "the app reads the extension's stage as saved"
    );
    let (head_epoch, head_verifier) = head_of(&bo, G1);
    assert_eq!(
        app.settle_saved_commit(G1, head_epoch, &head_verifier)
            .unwrap(),
        peachy_mls_core::SavedCommit::Cleared
    );
    app.self_update(G1).unwrap();

    assert!(
        matches!(
            extension.merge_pending_commit(G1),
            Err(peachy_mls_core::Error::SettleFirst)
        ),
        "the late holder merged a stage it did not make"
    );
    assert!(extension.has_saved_commit(G1).unwrap());
    extension.clear_pending_commit(G1).unwrap();

    assert!(
        app.has_pending_commit(G1).unwrap(),
        "the late holder cleared the app's stage"
    );
    assert_eq!(app.merge_pending_commit(G1).unwrap(), before + 1);
}

/// Control: with nobody acting in its place, the holder's own stage stays
/// its own across the other process's writes, and it merges.
#[test]
fn control_a_holder_merges_its_own_stage_after_the_other_process_wrote() {
    let server = issuer();
    let path = fresh_path("own-holder");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);
    app.create_group(G2).unwrap();
    let before = app.epoch(G1).unwrap();

    let mut extension = ada_on(&server, &path);
    let rotation = extension.self_update(G1).unwrap();
    // The app writes in another group meanwhile, so the extension reloads.
    let message = app.encrypt(G2, b"elsewhere").unwrap();
    assert!(!message.is_empty());

    assert_eq!(extension.merge_pending_commit(G1).unwrap(), before + 1);
    bo.process_commit(G1, &rotation.commit).unwrap();
    // The app follows from the store, and its later echo of the commit
    // moves nothing.
    app.catch_up_with_store().unwrap();
    assert_eq!(app.epoch(G1).unwrap(), before + 1);
    assert!(!app.has_saved_commit(G1).unwrap());
    let echo = app.process_commit(G1, &rotation.commit);
    assert!(
        !matches!(echo, Ok(Incoming::Commit(_))),
        "the extension's own commit applied again: {echo:?}"
    );
    assert_eq!(app.epoch(G1).unwrap(), before + 1);
    let sent = app.encrypt(G1, b"after the extension's rotation").unwrap();
    assert!(opens(&bo.process_message(G1, &sent)));
}

/// A member's plain rotation is taken by the second process; the app meets
/// it later as a commit from an epoch already left, and both go on. Bo's is
/// his first in the group, so his new leaf carries the stamp key the leaf
/// his key package seated did not: a key, not something the leaf reads.
#[test]
fn a_members_plain_rotation_is_taken_and_the_app_meets_it_as_left_behind() {
    let server = issuer();
    let path = fresh_path("peer-rotation");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);
    let before = app.epoch(G1).unwrap();

    let rotation = bo.self_update(G1).unwrap();
    bo.merge_pending_commit(G1).unwrap();

    let mut extension = ada_on(&server, &path);
    let taken = rotation_door(&mut extension, G1, &rotation.commit);
    assert!(matches!(taken, Some(Incoming::Commit(_))), "{taken:?}");
    assert_eq!(extension.epoch(G1).unwrap(), before + 1);

    let again = app.process_commit(G1, &rotation.commit);
    assert!(
        again.is_err(),
        "the app applied the rotation twice: {again:?}"
    );
    assert_eq!(app.epoch(G1).unwrap(), before + 1);
    let from_bo = bo.encrypt(G1, b"after my rotation").unwrap();
    assert!(opens(&app.process_message(G1, &from_bo)));
    let sent = extension.encrypt(G1, b"sealed at the new epoch").unwrap();
    assert!(opens(&bo.process_message(G1, &sent)));
}

/// Anything more than a plain rotation is not taken, spends nothing, and is
/// applied by the app as ever. So is a rotation while a stage waits.
#[test]
fn a_commit_that_adds_somebody_is_left_untouched_for_the_app() {
    let server = issuer();
    let path = fresh_path("peer-add");
    let mut app = ada_on(&server, &path);
    let mut bo = client(&server, 2, "actor-bo", "device-bo");
    let cy = client(&server, 3, "actor-cy", "device-cy");
    app.create_group(G1).unwrap();
    seat(&mut app, &mut bo, G1);
    let before = app.epoch(G1).unwrap();

    let package = cy.generate_key_package().unwrap();
    let add = bo.add_member(G1, &package).unwrap();
    bo.merge_pending_commit(G1).unwrap();

    let mut extension = ada_on(&server, &path);
    assert!(rotation_door(&mut extension, G1, &add.commit).is_none());
    assert_eq!(extension.epoch(G1).unwrap(), before);
    drop(extension);

    let applied = app.process_commit(G1, &add.commit);
    assert!(matches!(applied, Ok(Incoming::Commit(_))), "{applied:?}");
    assert_eq!(app.epoch(G1).unwrap(), before + 1);

    // A rotation while this device's own stage waits is not taken either.
    let rotation = bo.self_update(G1).unwrap();
    bo.merge_pending_commit(G1).unwrap();
    app.self_update(G1).unwrap();
    let mut extension = ada_on(&server, &path);
    assert!(rotation_door(&mut extension, G1, &rotation.commit).is_none());
    assert!(
        extension.has_saved_commit(G1).unwrap(),
        "the waiting stage was replaced"
    );
}

// A GOVERNED GROUP (its state names its admins' stamp keys, `stk`): what a
// second process renewing this device's leaf there leans on, as the share
// extension is to. Its renewal carries what `commit_stamp` answers:
// own-scope for a member, a stamp for an admin, never a set. A client
// without the account key carries over the stamp key the leaf already
// carries, which the last two tests pin.

// (The policy reads actors as the server issues them, UUIDs.)
const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";

/// Ada founds G1 governed, naming her stamp key, and seats Bo and Cy. The
/// founding is the one commit at epoch 0, the only kind that enrolls a set.
fn governed(
    server: &TestIssuer,
    ada: PeachyStorage,
    bo: PeachyStorage,
) -> (Client, Client, Client) {
    let mut ada = client_on(server, 1, ADA, "device-ada", ada);
    let mut bo = client_on(server, 2, BO, "device-bo", bo);
    let mut cy = client(server, 3, CY, "device-cy");
    ada.create_group(G1).unwrap();
    let state = json!({
        "v": 1,
        "n": "Hikers",
        "adm": [ADA],
        "pol": {"meta": "adm", "rm": "adm"},
        "stk": [ada.stamp_key_entry(G1).unwrap().to_json()],
    });
    let founding = ada
        .set_group_meta(G1, &serde_json::to_vec(&state).unwrap())
        .unwrap();
    let enrolls = ada.commit_stamp(G1, &founding.commit).unwrap();
    assert!(
        enrolls.stamp.is_some() && !enrolls.own,
        "the founding is stamped: {enrolls:?}"
    );
    assert_eq!(
        enrolls.set,
        Some(key_set(&[ada.stamp_key_entry(G1).unwrap()])),
        "the founding enrolls the handle's set"
    );
    ada.merge_pending_commit(G1).unwrap();
    seat(&mut ada, &mut bo, G1);
    let package = cy.generate_key_package().unwrap();
    let add = ada.add_member(G1, &package).unwrap();
    ada.merge_pending_commit(G1).unwrap();
    bo.process_commit(G1, &add.commit).unwrap();
    cy.join_from_welcome(&add.welcome.unwrap()).unwrap();
    (ada, bo, cy)
}

/// A client of `actor` on `storage` that was never handed its account key,
/// as the share extension's was before it took the key from the keychain.
fn keyless_on(
    server: &TestIssuer,
    tag: u8,
    actor: &str,
    device: &str,
    storage: PeachyStorage,
) -> Client {
    let seed = device_seed(tag);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = server
        .issue(actor, device, &public, NOW - HOUR, NOW + 30 * DAY)
        .unwrap();
    let mut config = ClientConfig::new(token, seed, server.trusted_keys().unwrap())
        .with_storage(storage)
        .with_own_account_identity(Some(held_identity(actor)));
    config.clock = Some(Box::new(TestClock));
    Client::new(config).unwrap()
}

/// A week on: every leaf is due its periodic rotation.
fn a_week_on() {
    advance_ms(u64::try_from(8 * DAY * 1000).unwrap());
}

/// Only the founding at epoch 0 answers a set (`governed` asserts it): the
/// one commit that enrolls the handle's stamp set, signed in. A renewal
/// never does, and the extension's submit refuses any commit that would.
#[test]
fn the_founding_at_epoch_zero_is_the_commit_that_answers_a_set() {
    let server = issuer();
    let (mut ada, _bo, _cy) = governed(
        &server,
        PeachyStorage::in_memory(),
        PeachyStorage::in_memory(),
    );
    let renewal = ada.self_update(G1).unwrap();
    assert!(ada.commit_stamp(G1, &renewal.commit).unwrap().set.is_none());
}

/// A member's second process, holding the account key, renews his leaf
/// (seated from a key package, so it carries no stamp key yet, and is due
/// for that alone): own-scope, unstamped, no set. Every member takes it, and
/// the new leaf carries his stamp key.
#[test]
fn a_keyed_second_process_renews_a_members_leaf_own_scope_with_its_stamp_key() {
    let server = issuer();
    let path = fresh_path("governed-member");
    let (mut ada, mut app, mut cy) = governed(&server, PeachyStorage::in_memory(), store(&path));
    let before = app.epoch(G1).unwrap();

    let mut extension = client_on(&server, 2, BO, "device-bo", store(&path));
    assert!(extension.leaf_capabilities_stale(G1).unwrap());
    assert!(extension.credential_refresh_due(G1).unwrap());
    let renewal = extension.refresh_credential(G1).unwrap();
    let stamp = extension.commit_stamp(G1, &renewal.commit).unwrap();
    assert!(
        stamp.own && stamp.stamp.is_none() && stamp.set.is_none(),
        "{stamp:?}"
    );
    assert_eq!(extension.merge_pending_commit(G1).unwrap(), before + 1);
    assert!(!extension.leaf_capabilities_stale(G1).unwrap());

    for peer in [&mut ada, &mut cy] {
        let taken = peer.process_commit(G1, &renewal.commit);
        assert!(matches!(taken, Ok(Incoming::Commit(_))), "{taken:?}");
        assert_eq!(peer.epoch(G1).unwrap(), before + 1);
    }
    app.catch_up_with_store().unwrap();
    assert_eq!(app.epoch(G1).unwrap(), before + 1);
    assert_eq!(app.governance_facts(G1).unwrap()["keyOnLeaf"], json!(true));
    let sent = extension.encrypt(G1, b"after the renewal").unwrap();
    assert!(opens(&ada.process_message(G1, &sent)));
}

/// An admin's second process, holding the account key, renews her leaf a
/// week on: stamped, no set, the stamp a signature by a key of the
/// handle's set over the handle, the epoch it was built in and the bytes
/// submitted, and over nothing else. Her leaf keeps her stamp key, so she
/// is still the group's committer.
#[test]
fn a_keyed_second_process_stamps_an_admins_renewal_against_the_handles_set() {
    let server = issuer();
    let path = fresh_path("governed-admin");
    let (mut app, mut bo, _cy) = governed(&server, store(&path), PeachyStorage::in_memory());
    let set = key_set(&[app.stamp_key_entry(G1).unwrap()]);
    a_week_on();

    let mut extension = client_on(&server, 1, ADA, "device-ada", store(&path));
    assert!(extension.credential_refresh_due(G1).unwrap());
    let epoch = extension.epoch(G1).unwrap();
    let renewal = extension.refresh_credential(G1).unwrap();
    let stamp = extension.commit_stamp(G1, &renewal.commit).unwrap();
    assert!(!stamp.own && stamp.set.is_none(), "{stamp:?}");
    let signed = stamp.stamp.expect("an admin's renewal is stamped");
    let handle = group_handle(G1).unwrap();
    assert!(stamp_verifies(
        &set,
        &stamp_message(&handle, epoch, &renewal.commit, None),
        &signed
    ));
    assert!(
        !stamp_verifies(
            &set,
            &stamp_message(&handle, epoch + 1, &renewal.commit, None),
            &signed
        ),
        "the stamp holds at another epoch"
    );
    assert!(
        !stamp_verifies(
            &set,
            &stamp_message(&handle, epoch, b"another commit", None),
            &signed
        ),
        "the stamp holds for other bytes"
    );
    assert!(
        !stamp_verifies(
            &set,
            &stamp_message(&group_handle(G2).unwrap(), epoch, &renewal.commit, None),
            &signed
        ),
        "the stamp holds on another handle"
    );
    assert!(
        !stamp_verifies(
            &set,
            &stamp_message(&handle, epoch, &renewal.commit, Some(set.as_slice())),
            &signed
        ),
        "the stamp holds as a change of the set"
    );

    assert_eq!(extension.merge_pending_commit(G1).unwrap(), epoch + 1);
    let taken = bo.process_commit(G1, &renewal.commit);
    assert!(matches!(taken, Ok(Incoming::Commit(_))), "{taken:?}");
    app.catch_up_with_store().unwrap();
    assert_eq!(app.epoch(G1).unwrap(), epoch + 1);
    assert_eq!(app.governance_facts(G1).unwrap()["keyOnLeaf"], json!(true));
    assert_eq!(bo.governance_facts(G1).unwrap()["committers"], json!([ADA]));
}

/// The rotation door takes a member's own-scope renewal in a governed
/// group, his first, which puts on the stamp key his seated leaf lacked.
#[test]
fn the_rotation_door_takes_a_members_own_scope_renewal_in_a_governed_group() {
    let server = issuer();
    let path = fresh_path("governed-peer-member");
    let (app, mut bo, _cy) = governed(&server, store(&path), PeachyStorage::in_memory());
    let before = app.epoch(G1).unwrap();
    let renewal = bo.self_update(G1).unwrap();
    assert!(bo.commit_stamp(G1, &renewal.commit).unwrap().own);
    bo.merge_pending_commit(G1).unwrap();

    let mut extension = client_on(&server, 1, ADA, "device-ada", store(&path));
    let taken = rotation_door(&mut extension, G1, &renewal.commit);
    assert!(matches!(taken, Some(Incoming::Commit(_))), "{taken:?}");
    assert_eq!(extension.epoch(G1).unwrap(), before + 1);
    assert_eq!(bo.governance_facts(G1).unwrap()["keyOnLeaf"], json!(true));
    let sent = extension.encrypt(G1, b"sealed at the new epoch").unwrap();
    assert!(opens(&bo.process_message(G1, &sent)));
}

/// The rotation door takes an admin's stamped renewal, which keeps the
/// stamp key her leaf carried, and the admin stays the committer.
#[test]
fn the_rotation_door_takes_an_admins_stamped_renewal_in_a_governed_group() {
    let server = issuer();
    let path = fresh_path("governed-peer-admin");
    let (mut ada, app, _cy) = governed(&server, PeachyStorage::in_memory(), store(&path));
    let before = app.epoch(G1).unwrap();
    let renewal = ada.self_update(G1).unwrap();
    assert!(ada
        .commit_stamp(G1, &renewal.commit)
        .unwrap()
        .stamp
        .is_some());
    ada.merge_pending_commit(G1).unwrap();

    let mut extension = client_on(&server, 2, BO, "device-bo", store(&path));
    let taken = rotation_door(&mut extension, G1, &renewal.commit);
    assert!(matches!(taken, Some(Incoming::Commit(_))), "{taken:?}");
    assert_eq!(extension.epoch(G1).unwrap(), before + 1);
    assert_eq!(
        extension.governance_facts(G1).unwrap()["committers"],
        json!([ADA])
    );
}

/// A KEYLESS RENEWAL KEEPS THE ADMIN: a second
/// process WITHOUT the account key renews an admin's leaf a week on. Its
/// core answers own-scope (it holds no key to stamp with), and its new leaf
/// carries over the stamp key the leaf carried, which every member takes: a
/// path-only commit is no state change. So the admin's key stays on her
/// leaf, the app owes no renewal to put it back, and the next state commit,
/// whose `stk` every device computes from the leaves, still names her: she
/// stays the group's committer. (Before, the leaf dropped the key, she was
/// nobody's committer, and the next state commit took her out of `stk`.)
#[test]
fn a_keyless_second_process_renews_an_admins_leaf_keeping_her_stamp_key() {
    let server = issuer();
    let path = fresh_path("governed-keyless");
    let (mut app, mut bo, mut cy) = governed(&server, store(&path), PeachyStorage::in_memory());
    let entry = app.stamp_key_entry(G1).unwrap();
    a_week_on();

    let mut extension = keyless_on(&server, 1, ADA, "device-ada", store(&path));
    let epoch = extension.epoch(G1).unwrap();
    let renewal = extension.refresh_credential(G1).unwrap();
    let stamp = extension.commit_stamp(G1, &renewal.commit).unwrap();
    assert!(stamp.own && stamp.stamp.is_none(), "{stamp:?}");
    assert_eq!(extension.merge_pending_commit(G1).unwrap(), epoch + 1);
    for peer in [&mut bo, &mut cy] {
        let taken = peer.process_commit(G1, &renewal.commit);
        assert!(matches!(taken, Ok(Incoming::Commit(_))), "{taken:?}");
    }

    app.catch_up_with_store().unwrap();
    assert_eq!(app.epoch(G1).unwrap(), epoch + 1);
    assert_eq!(app.governance_facts(G1).unwrap()["keyOnLeaf"], json!(true));
    assert!(
        !app.leaf_capabilities_stale(G1).unwrap(),
        "the leaf still carries the key; the app owes no renewal"
    );
    assert_eq!(bo.governance_facts(G1).unwrap()["committers"], json!([ADA]));

    // The next state commit, the admin's own (a rename), still names her
    // key, and every member takes it: nobody's `stk` drops her.
    let renamed = json!({
        "v": 1,
        "n": "Hikers and friends",
        "adm": [ADA],
        "pol": {"meta": "adm", "rm": "adm"},
        "stk": [entry.to_json()],
    });
    let rename = app
        .set_group_meta(G1, &serde_json::to_vec(&renamed).unwrap())
        .unwrap();
    let stamped = app.commit_stamp(G1, &rename.commit).unwrap();
    assert!(
        stamped.stamp.is_some() && stamped.set.is_none(),
        "{stamped:?}"
    );
    app.merge_pending_commit(G1).unwrap();
    for peer in [&mut bo, &mut cy] {
        let taken = peer.process_commit(G1, &rename.commit);
        assert!(matches!(taken, Ok(Incoming::Commit(_))), "{taken:?}");
        assert_eq!(
            peer.governance_facts(G1).unwrap()["committers"],
            json!([ADA])
        );
    }
}

/// A keyless process carries over only what the leaf already carries: a
/// member's leaf seated from a key package carries no stamp key, and its
/// keyless renewal gives it none (there is nothing to derive one from), so
/// the keyed app still owes the renewal that puts it on.
#[test]
fn a_keyless_renewal_of_a_leaf_with_no_stamp_key_adds_none() {
    let server = issuer();
    let path = fresh_path("governed-keyless-member");
    let (mut ada, mut app, _cy) = governed(&server, PeachyStorage::in_memory(), store(&path));
    a_week_on();
    let mut extension = keyless_on(&server, 2, BO, "device-bo", store(&path));
    let epoch = extension.epoch(G1).unwrap();
    let renewal = extension.refresh_credential(G1).unwrap();
    assert!(extension.commit_stamp(G1, &renewal.commit).unwrap().own);
    assert_eq!(extension.merge_pending_commit(G1).unwrap(), epoch + 1);
    let taken = ada.process_commit(G1, &renewal.commit);
    assert!(matches!(taken, Ok(Incoming::Commit(_))), "{taken:?}");
    app.catch_up_with_store().unwrap();
    assert_eq!(app.governance_facts(G1).unwrap()["keyOnLeaf"], json!(false));
    assert!(
        app.leaf_capabilities_stale(G1).unwrap(),
        "the keyed app still owes the key"
    );
}

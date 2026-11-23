// SPDX-License-Identifier: MIT
//! ONE DEVICE'S STORE, OPENED BY THE OTHER RELEASE.
//!
//! An app update keeps the device's MLS store and opens it with the new core;
//! a rollback (a web deploy of an older bundle, or an older native build
//! installed over a newer one) opens what the newer core wrote with the older
//! one. These hold what each direction does, through one byte store that both
//! cores read and write as their own, the way the platform's SQLite or
//! IndexedDB is shared by the two builds of one app:
//!
//! 1. UPDATE: a store a released core wrote, holding two groups several
//!    epochs on, opens in the current core, which reads a message sealed in a
//!    past epoch under the released core and goes on reading, sending and
//!    renewing in both groups.
//! 2. ROLLBACK, required: the released core opens a store the current core
//!    wrote after commits and messages, before the app hands in its flags,
//!    with `groups.large_trees` off, and with it on in a group no wider than
//!    the legacy tree; it reads what was sent meanwhile, sends and renews,
//!    and moving forward again goes on. The current core keeps a past
//!    epoch's leaves in a record of their own, behind a marker in the
//!    message secrets record that no released core reads, only for a group
//!    past the legacy size and only while that flag is on
//!    (`mls/core/src/past_leaves.rs`); the flag is held off in production
//!    until no served build is older than the core that reads it.
//!    A group that a store already holds split goes back to the whole form
//!    at its next write with the flag off; `mls/core/tests/past_leaves_split.rs`
//!    holds that, since only a forged tree past 1,024 leaves splits.
//!
//! `old` is whichever released core `build/old-core` holds (Cargo.toml).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// What [`Shared`] holds: the entries, and what each key written since the
/// last flush held before its first write in that span (`None`: absent).
#[derive(Default)]
struct Inner {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    undo: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl Inner {
    fn note(&mut self, key: &[u8]) {
        if !self.undo.contains_key(key) {
            let before = self.entries.get(key).cloned();
            self.undo.insert(key.to_vec(), before);
        }
    }
}

/// One byte store, shared by every client opened over a clone of it. Like a
/// platform store, an operation lands at its flush and a rollback puts back
/// what the store held at the last flush.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Inner>>);

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Shared({} entries)",
            self.0.lock().unwrap().entries.len()
        )
    }
}

macro_rules! kv_for {
    ($core:ident) => {
        impl $core::KvStore for Shared {
            fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, $core::KvError> {
                Ok(self.0.lock().unwrap().entries.get(key).cloned())
            }
            fn put(&self, key: &[u8], value: &[u8]) -> Result<(), $core::KvError> {
                let mut inner = self.0.lock().unwrap();
                inner.note(key);
                inner.entries.insert(key.to_vec(), value.to_vec());
                Ok(())
            }
            fn delete(&self, key: &[u8]) -> Result<(), $core::KvError> {
                let mut inner = self.0.lock().unwrap();
                inner.note(key);
                inner.entries.remove(key);
                Ok(())
            }
            fn scan(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, $core::KvError> {
                Ok(self
                    .0
                    .lock()
                    .unwrap()
                    .entries
                    .range(prefix.to_vec()..)
                    .take_while(|(k, _)| k.starts_with(prefix))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect())
            }
            fn flush(&self) -> Result<(), $core::KvError> {
                self.0.lock().unwrap().undo.clear();
                Ok(())
            }
            fn rollback(&self) -> Result<(), $core::KvError> {
                let mut inner = self.0.lock().unwrap();
                let undo = std::mem::take(&mut inner.undo);
                for (key, before) in undo {
                    match before {
                        Some(value) => inner.entries.insert(key, value),
                        None => inner.entries.remove(&key),
                    };
                }
                Ok(())
            }
        }
    };
}
kv_for!(new);
kv_for!(old);

/// A client of either core for one device (`tag`), over `store` (or a store
/// that dies with it), on a credential its own crate's test issuer minted
/// from the same seed, so both cores trust the same key and a store written
/// by one names a device the other can be.
macro_rules! open {
    ($core:ident, $tag:expr, $actor:expr, $device:expr, $store:expr) => {{
        let issuer = $core::issuer::TestIssuer::from_seed(&[7u8; 32]);
        let mut seed = [0u8; 32];
        seed[0] = $tag;
        seed[1] = 0xA5;
        let (_, public) = $core::issuer::device_key_pair(&seed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let token = issuer
            .issue($actor, $device, &public, now - 3_600, now + 30 * 86_400)
            .expect("the test issuer mints");
        let held = $core::account_identity_public_key(
            &$core::issuer::TestIssuer::test_account_key($actor),
        )
        .unwrap();
        let storage = match $store {
            Some(shared) => $core::PeachyStorage::open(Box::new(shared)).expect("the store opens"),
            None => $core::PeachyStorage::in_memory(),
        };
        let config = $core::ClientConfig::new(token, seed, issuer.trusted_keys().unwrap())
            .with_storage(storage)
            .with_own_account_identity(Some(held));
        $core::Client::new(config)
    }};
}

const META: &[u8] = br#"{"v":1,"n":"Walk","adm":["actor-ada"]}"#;

macro_rules! opens {
    ($to:expr, $group:expr, $message:expr) => {{
        match $to.process_message($group, $message) {
            Ok(incoming) => {
                let text = format!("{incoming:?}");
                assert!(
                    text.contains("Application"),
                    "not an application message: {text}"
                );
            }
            Err(err) => panic!("the message did not open: {err}"),
        }
    }};
}

macro_rules! says {
    ($from:expr, $to:expr, $group:expr, $words:expr) => {{
        let message = $from.encrypt($group, $words).expect("encrypt");
        opens!($to, $group, &message);
    }};
}

/// Ada's device founds a group with Bo, both renew their leaves, and they
/// talk, so Ada's store holds a group several epochs on, with past epochs'
/// secrets and leaves kept for late messages.
macro_rules! a_group_with_history {
    ($ada:expr, $bo:expr, $group:expr) => {{
        $ada.create_group($group).unwrap();
        $ada.set_group_meta($group, META).unwrap();
        $ada.merge_pending_commit($group).unwrap();
        let add = $ada
            .add_member($group, &$bo.generate_key_package().unwrap())
            .unwrap();
        $ada.merge_pending_commit($group).unwrap();
        $bo.join_from_welcome(&add.welcome.expect("a Welcome"))
            .unwrap();
        says!($ada, $bo, $group, b"first");
        says!($bo, $ada, $group, b"reply");
        for _ in 0..3 {
            let renewal = $bo.self_update($group).unwrap();
            $ada.process_commit($group, &renewal.commit).unwrap();
            $bo.merge_pending_commit($group).unwrap();
            let renewal = $ada.self_update($group).unwrap();
            $bo.process_commit($group, &renewal.commit).unwrap();
            $ada.merge_pending_commit($group).unwrap();
            says!($ada, $bo, $group, b"after a renewal");
            says!($bo, $ada, $group, b"and back");
        }
    }};
}

#[test]
fn an_update_opens_the_released_cores_store_and_goes_on() {
    let walk = b"22222222-2222-4222-8222-000000000001";
    let swim = b"22222222-2222-4222-8222-000000000002";
    let store = Shared::default();
    let mut ada = open!(old, 1, "actor-ada", "device-ada", Some(store.clone())).unwrap();
    let mut bo = open!(old, 2, "actor-bo", "device-bo", None::<Shared>).unwrap();
    a_group_with_history!(ada, bo, walk);
    a_group_with_history!(ada, bo, swim);
    // A message Bo seals before his renewal, which reaches Ada only after
    // her update: it opens on the past epoch's secrets and leaves, as the
    // released core stored them.
    let late = bo.encrypt(walk, b"sealed under the released core").unwrap();
    let renewal = bo.self_update(walk).unwrap();
    ada.process_commit(walk, &renewal.commit).unwrap();
    bo.merge_pending_commit(walk).unwrap();
    drop(ada);
    // What the released core left unflushed goes with its process.
    <Shared as old::KvStore>::rollback(&store).unwrap();

    let mut ada = open!(new, 1, "actor-ada", "device-ada", Some(store.clone()))
        .expect("the current core opens a store the released core wrote");
    opens!(ada, walk, &late);
    for group in [walk, swim] {
        says!(bo, ada, group, b"while you updated");
        says!(ada, bo, group, b"updated");
        let renewal = ada
            .self_update(group)
            .expect("a renewal in the current core");
        bo.process_commit(group, &renewal.commit).unwrap();
        ada.merge_pending_commit(group).unwrap();
        says!(ada, bo, group, b"after the current core's renewal");
        says!(bo, ada, group, b"heard");
    }
}

/// How many records of `store` hold a past epoch's leaves out of the
/// message secrets record (`mls/core/src/past_leaves.rs`), and how many name
/// such a record by marker.
fn split_records(store: &Shared) -> (usize, usize) {
    let inner = store.0.lock().unwrap();
    let leaves = inner
        .entries
        .keys()
        .filter(|k| k.windows(11).any(|w| w == b"past_leaves"))
        .count();
    let markers = inner
        .entries
        .values()
        .filter(|v| v.windows(14).any(|w| w == b"peachy-leaves:"))
        .count();
    (leaves, markers)
}

/// The current core writes a group with history over `store`, with
/// `groups.large_trees` as `flag` says (`None`: never adopted, as at every
/// open until the app hands the flags in); the released core opens the
/// store, reads what was sent meanwhile and sends; and the current core
/// opens it again and goes on.
fn a_rollback_opens_the_current_cores_store(group: &[u8], flag: Option<bool>) {
    let store = Shared::default();
    let mut ada = open!(new, 1, "actor-ada", "device-ada", Some(store.clone())).unwrap();
    let mut bo = open!(new, 2, "actor-bo", "device-bo", None::<Shared>).unwrap();
    if let Some(on) = flag {
        let flags = BTreeMap::from([("groups.large_trees".to_owned(), on)]);
        ada.adopt_remote_flags(flags.clone()).unwrap();
        bo.adopt_remote_flags(flags).unwrap();
    }
    a_group_with_history!(ada, bo, group);
    drop(ada);
    <Shared as new::KvStore>::rollback(&store).unwrap();

    let (leaves, markers) = split_records(&store);
    println!(
        "ROLLBACK (groups.large_trees {flag:?}): leaves records {leaves}, records naming one \
         by marker {markers}"
    );
    assert_eq!(
        (leaves, markers),
        (0, 0),
        "the current core stored a group of two in the split form no released core reads"
    );

    let meanwhile = bo.encrypt(group, b"sent during the rollback").unwrap();
    {
        let mut old_ada = open!(old, 1, "actor-ada", "device-ada", Some(store.clone()))
            .unwrap_or_else(|err| {
                panic!("the released core does not open the current core's store: {err}")
            });
        opens!(old_ada, group, &meanwhile);
        says!(old_ada, bo, group, b"from the released core");
        let renewal = old_ada
            .self_update(group)
            .expect("a renewal in the released core");
        bo.process_commit(group, &renewal.commit).unwrap();
        old_ada.merge_pending_commit(group).unwrap();
        says!(bo, old_ada, group, b"heard the released core");
        println!("ROLLBACK (groups.large_trees {flag:?}): the released core opens the store, reads what came meanwhile, sends and renews");
    }
    <Shared as old::KvStore>::rollback(&store).unwrap();

    // Moving forward again: what was sent meanwhile opens, and the device
    // goes on.
    let meanwhile = bo.encrypt(group, b"sent after the rollback").unwrap();
    let mut ada = open!(new, 1, "actor-ada", "device-ada", Some(store.clone()))
        .expect("the current core opens the store after the released core wrote it");
    opens!(ada, group, &meanwhile);
    says!(ada, bo, group, b"back");
    says!(bo, ada, group, b"welcome back");
    println!("ROLLBACK (groups.large_trees {flag:?}): moving forward again opens the store, reads what came meanwhile and sends");
}

#[test]
fn a_rollback_opens_the_current_cores_store_before_the_flags_are_adopted() {
    a_rollback_opens_the_current_cores_store(b"22222222-2222-4222-8222-000000000003", None);
}

#[test]
fn a_rollback_opens_the_current_cores_store_with_wide_trees_off() {
    a_rollback_opens_the_current_cores_store(b"22222222-2222-4222-8222-000000000004", Some(false));
}

/// With the flag on, a group no wider than the legacy tree is still stored
/// whole: only a past epoch past 1,024 leaves is split
/// (`mls/core/tests/past_leaves_split.rs` holds that side).
#[test]
fn a_rollback_opens_a_narrow_group_stored_with_wide_trees_on() {
    a_rollback_opens_the_current_cores_store(b"22222222-2222-4222-8222-000000000005", Some(true));
}

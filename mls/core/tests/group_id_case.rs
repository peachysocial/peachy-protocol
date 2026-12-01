// SPDX-License-Identifier: MIT
//! One group, one spelling. A group id holding `A-Z` is refused where a group
//! id enters the core ([`peachy_mls_core::is_canonical_group_id`]): founding,
//! a Welcome and a resync's external join. The core compares group ids
//! without case in places where authority is decided, so an uppercase twin
//! of a group is never a second group beside it.
//!
//! - **Founding** under an uppercase id is refused, and the lowercase id
//!   still founds. A resync record is refused for one too.
//! - **A Welcome** into a group an older core founded under an uppercase id
//!   is refused, and nothing of the group is kept; the same founder's
//!   Welcome into a lowercase group is taken.
//! - **A stored group** an older core kept under an uppercase id is
//!   erased at open, its state and records with it, and reported among the
//!   dropped ids; a lowercase group in the same store is kept and works.
//! - **A resync record** an older core kept under an uppercase id, for a
//!   group in no index, is erased at open, and no seat ask goes out for it.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use peachy_mls_core::{is_canonical_group_id, Error};
use support::{client, issuer};
#[cfg(feature = "test-forgery")]
use {
    openmls::prelude::GroupId,
    peachy_mls_core::{schema_prefix, storage_key, KvStore, MemoryKv, PeachyStorage},
    support::client_on,
};

const G: &[u8] = b"5b1e0c2a-7d3f-4e6a-8b9c-0d1e2f3a4b5c";
const G_TWIN: &[u8] = b"5B1E0C2A-7D3F-4E6A-8B9C-0D1E2F3A4B5C";

#[test]
fn an_uppercase_letter_makes_a_group_id_not_canonical() {
    assert!(is_canonical_group_id(G));
    assert!(is_canonical_group_id(b"peachy-group-wipe"));
    assert!(!is_canonical_group_id(G_TWIN));
    assert!(
        !is_canonical_group_id(b"5b1e0c2a-7d3f-4e6a-8b9c-0d1e2f3a4b5C"),
        "one uppercase letter is enough"
    );
}

#[test]
fn founding_under_an_uppercase_group_id_is_refused() {
    let server = issuer();
    let mut ada = client(&server, 1, "actor-ada", "device-ada-phone");
    assert!(matches!(
        ada.create_group(G_TWIN),
        Err(Error::InvalidArgument(_))
    ));
    assert!(ada.group_ids().is_empty());
    assert!(matches!(
        ada.resync_want(G_TWIN, &["actor-ada".to_owned()]),
        Err(Error::InvalidArgument(_))
    ));
    ada.create_group(G).expect("the lowercase id founds");
    assert_eq!(ada.group_ids(), vec![G.to_vec()]);
}

/// Every key in the store that names `group`, as the core's own records
/// key it (the raw id) or as OpenMLS's do (the `GroupId`'s JSON, alone or
/// inside a tuple), shown lossily for a failure message.
#[cfg(feature = "test-forgery")]
fn keys_naming(kv: &MemoryKv, group: &[u8]) -> Vec<String> {
    let json = serde_json::to_vec(&GroupId::from_slice(group)).expect("a group id's JSON");
    let names = |key: &[u8], needle: &[u8]| key.windows(needle.len()).any(|w| w == needle);
    kv.scan(&schema_prefix())
        .expect("scan")
        .into_iter()
        .filter(|(key, _)| names(key, group) || names(key, &json))
        .map(|(key, _)| String::from_utf8_lossy(&key).into_owned())
        .collect()
}

/// A founder on a core that takes any group id seats Bo twice: under the
/// lowercase id Bo takes the Welcome, under its uppercase twin Bo refuses it
/// and holds nothing of that group.
#[cfg(feature = "test-forgery")]
#[test]
fn a_welcome_into_an_uppercase_group_id_is_refused() {
    let server = issuer();
    let mut ada = client(&server, 1, "actor-ada", "device-ada-phone");
    let mut bo = client(&server, 2, "actor-bo", "device-bo-phone");
    ada.act_as_build_founding_any_group_id();

    for (group, taken) in [(G, true), (G_TWIN, false)] {
        ada.create_group(group)
            .expect("this founder founds under any id");
        let key_package = bo.generate_key_package().expect("key package");
        let bundle = ada.add_member(group, &key_package).expect("add");
        ada.merge_pending_commit(group).expect("merge");
        let joined = support::join_at_head(
            &mut bo,
            &bundle.welcome.expect("welcome"),
            support::head_of(&ada, group),
        );
        if taken {
            assert_eq!(joined.expect("the lowercase group's Welcome"), group);
        } else {
            assert!(
                matches!(joined, Err(Error::InvalidArgument(_))),
                "{joined:?}"
            );
        }
        assert_eq!(bo.group_ids().contains(&group.to_vec()), taken);
    }
}

/// A store an older core wrote, holding a group under an uppercase id beside
/// a lowercase one: this core erases the first at open (no key in the store
/// names it after), reports it as dropped, and keeps the second, which still
/// founds a new epoch. Erased, not merely skipped: the next open has nothing
/// left to drop.
#[cfg(feature = "test-forgery")]
#[test]
fn a_stored_group_under_an_uppercase_id_is_erased_at_open() {
    let server = issuer();
    let kv = MemoryKv::new();
    let shared = || PeachyStorage::open(Box::new(kv.clone())).expect("open");
    let mut ada = client_on(&server, 1, "actor-ada", "device-ada-phone", shared());
    ada.act_as_build_founding_any_group_id();
    ada.create_group(G).expect("the lowercase group");
    ada.create_group(G_TWIN)
        .expect("an older core stores the uppercase twin");
    assert_eq!(ada.group_ids().len(), 2);
    drop(ada);
    assert!(
        !keys_naming(&kv, G_TWIN).is_empty(),
        "the instrument sees the twin's stored state"
    );
    let kept = keys_naming(&kv, G);
    assert!(
        !kept.is_empty(),
        "the instrument sees the lowercase group's state"
    );

    let mut ada = client_on(&server, 1, "actor-ada", "device-ada-phone", shared());
    assert_eq!(ada.group_ids(), vec![G.to_vec()]);
    assert_eq!(ada.dropped_group_ids().to_vec(), vec![G_TWIN.to_vec()]);
    let left = keys_naming(&kv, G_TWIN);
    assert!(left.is_empty(), "the twin left keys behind: {left:?}");
    let now = keys_naming(&kv, G);
    let lost: Vec<_> = kept.iter().filter(|key| !now.contains(key)).collect();
    assert!(lost.is_empty(), "the lowercase group lost keys: {lost:?}");
    assert_eq!(ada.epoch(G).expect("the lowercase group opens"), 0);
    ada.self_update(G).expect("the lowercase group commits");
    ada.merge_pending_commit(G).expect("merge");
    assert_eq!(ada.epoch(G).expect("epoch"), 1);
    drop(ada);

    let ada = client_on(&server, 1, "actor-ada", "device-ada-phone", shared());
    assert_eq!(ada.group_ids(), vec![G.to_vec()]);
    assert!(ada.dropped_group_ids().is_empty());
}

/// A twin an older core holds no copy of (it forgot it, or never seated it)
/// but kept a resync record for: no index names it, so the open finds it by
/// that record, erases it, and no seat ask goes out for it.
#[cfg(feature = "test-forgery")]
#[test]
fn a_resync_record_under_an_uppercase_id_is_erased_at_open() {
    let server = issuer();
    let kv = MemoryKv::new();
    let shared = || PeachyStorage::open(Box::new(kv.clone())).expect("open");
    let mut ada = client_on(&server, 1, "actor-ada", "device-ada-phone", shared());
    ada.act_as_build_founding_any_group_id();
    ada.create_group(G).expect("the lowercase group");
    assert!(ada
        .resync_want(G_TWIN, &["actor-bo".to_owned()])
        .expect("an older core keeps a resync record under any id"));
    drop(ada);
    let record = storage_key(b"resync", G_TWIN);
    assert!(
        kv.get(&record).expect("get").is_some(),
        "the instrument sees the twin's resync record"
    );

    let mut ada = client_on(&server, 1, "actor-ada", "device-ada-phone", shared());
    assert_eq!(ada.group_ids(), vec![G.to_vec()]);
    assert!(ada.dropped_group_ids().is_empty(), "no copy was held");
    assert!(kv.get(&record).expect("get").is_none());
    let left = keys_naming(&kv, G_TWIN);
    assert!(left.is_empty(), "the twin left keys behind: {left:?}");
    let asks = ada.resync_asks_due(4_102_444_800_000).expect("asks due");
    assert!(
        !asks.contains(std::str::from_utf8(G_TWIN).expect("utf-8")),
        "{asks}"
    );
}

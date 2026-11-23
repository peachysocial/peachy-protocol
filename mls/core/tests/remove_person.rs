// SPDX-License-Identifier: MIT
//! REMOVING A PERSON TAKES EVERY ONE OF THEIR DEVICES OUT IN ONE COMMIT
//! (`Client::remove_person`).
//!
//! A device reads its own removal from the tree the removal leaves behind.
//! When another leaf of its own person is still in that tree, it reads "this
//! device was dropped from a group my person is still in" and asks for its
//! seat back; when none is, it reads "my person was removed" and ends. A
//! removal of a person on two devices committed one leaf at a time leaves
//! the first-removed device in the first state: it asks, and shows "waiting
//! to join" over a composer, though its person is out. One commit carrying a
//! Remove for each of their leaves leaves every one of their devices in the
//! second state.
//!
//! - **One commit, every leaf, in both leaf orders**: each removed device
//!   reads `removed_self`, nobody `left`, and a roster with no leaf of its
//!   person (what the clients' seat ask reads, so "ended, no ask"); a
//!   member who stays reads both leaves removed.
//! - **Refused whole, nothing staged**: a non-admin, a modified client's
//!   commit (refused by every receiver), this device's own person, a bot
//!   (`bot_doors.rs`) and a person with no leaf. One commit is refused or
//!   lands as a whole, so no person is ever left half removed.
//! - **A lapsed leaf of the person goes too.**
//! - **One leaf at a time is still the lost-device shape**: a device dropped
//!   while its sibling stays reads its sibling, which is what makes it ask.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::{Client, ClientConfig, DenyReason, Error, Incoming, PeachyStorage};
use support::{device_seed, held_identity, issuer, TestClock, DAY, HOUR, NOW};

const G: &[u8] = b"5c0a7e21-3d4b-4f6a-9e8d-7b2c1a0f9e35";

const ADA: &str = "actor-ada";
const BO: &str = "actor-bo";
const CAL: &str = "actor-cal";

fn meta(admins: &[&str]) -> Vec<u8> {
    let list: Vec<String> = admins.iter().map(|a| format!("\"{a}\"")).collect();
    format!("{{\"v\":1,\"n\":\"Walk\",\"adm\":[{}]}}", list.join(",")).into_bytes()
}

/// A device of `actor` whose credential expires at `expires_at`.
fn client_until(
    server: &TestIssuer,
    tag: u8,
    actor: &str,
    device: &str,
    expires_at: i64,
) -> Client {
    let seed = device_seed(tag);
    let (_, public) = device_key_pair(&seed);
    let token = server
        .issue(actor, device, &public, NOW - HOUR, expires_at)
        .expect("the test issuer mints");
    let mut config = ClientConfig::new(token, seed, server.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held_identity(actor)));
    config.clock = Some(Box::new(TestClock));
    let mut client = Client::new(config).expect("builds");
    client
        .set_account_key(&TestIssuer::test_account_key(actor))
        .unwrap();
    client
}

/// Who is in the group: Ada (the founder and its one admin), Bo, and Cal on
/// a phone and a laptop.
struct Group {
    ada: Client,
    bo: Client,
    phone: Client,
    laptop: Client,
}

impl Group {
    fn members(&mut self) -> [&mut Client; 4] {
        [
            &mut self.ada,
            &mut self.bo,
            &mut self.phone,
            &mut self.laptop,
        ]
    }
}

/// Ada adds `joiner`; every device already in follows the add.
fn add(ada: &mut Client, already: &mut [&mut Client], joiner: &mut Client) {
    let bundle = ada
        .add_member(G, &joiner.generate_key_package().unwrap())
        .expect("ada adds");
    ada.merge_pending_commit(G).unwrap();
    for member in already.iter_mut() {
        member
            .process_commit(G, &bundle.commit)
            .expect("follows the add");
    }
    joiner
        .join_from_welcome(&bundle.welcome.unwrap())
        .expect("joins");
}

/// The group, with Cal's phone seated BEFORE the laptop (`phone_first`, the
/// phone on the lower leaf) or after it. `laptop_until` sets when the
/// laptop's credential expires.
fn group(phone_first: bool, laptop_until: i64) -> Group {
    let server = issuer();
    let long = NOW + 30 * DAY;
    let mut ada = client_until(&server, 1, ADA, "device-ada", long);
    let mut bo = client_until(&server, 2, BO, "device-bo", long);
    let mut phone = client_until(&server, 3, CAL, "device-cal-phone", long);
    let mut laptop = client_until(&server, 4, CAL, "device-cal-laptop", laptop_until);
    ada.create_group(G).unwrap();
    ada.set_group_meta(G, &meta(&[ADA])).expect("adm");
    ada.merge_pending_commit(G).unwrap();
    add(&mut ada, &mut [], &mut bo);
    if phone_first {
        add(&mut ada, &mut [&mut bo], &mut phone);
        add(&mut ada, &mut [&mut bo, &mut phone], &mut laptop);
    } else {
        add(&mut ada, &mut [&mut bo], &mut laptop);
        add(&mut ada, &mut [&mut bo, &mut laptop], &mut phone);
    }
    let phone_leaf = ada.leaf_of_device(G, "device-cal-phone").unwrap();
    let laptop_leaf = ada.leaf_of_device(G, "device-cal-laptop").unwrap();
    assert_eq!(
        phone_leaf < laptop_leaf,
        phone_first,
        "the order under test"
    );
    Group {
        ada,
        bo,
        phone,
        laptop,
    }
}

fn cal_leaves(client: &Client) -> Vec<u32> {
    client
        .roster(G)
        .expect("the roster reads")
        .into_iter()
        .filter(|e| e.identity.as_ref().is_ok_and(|id| id.actor_id == CAL))
        .map(|e| e.leaf_index)
        .collect()
}

/// Every one of `client`'s actor's leaves in the roster, read with the
/// grace a lapsed leaf gets: the read a removed device makes before asking.
fn own_person_leaves(client: &Client, actor: &str) -> usize {
    client
        .roster(G)
        .expect("the roster reads after the removal")
        .into_iter()
        .filter(|e| e.identity.as_ref().is_ok_and(|id| id.actor_id == actor))
        .count()
}

fn removes_cal_in_one_commit(phone_first: bool) {
    let mut g = group(phone_first, NOW + 30 * DAY);
    let before = g.ada.epoch(G).unwrap();
    let mut want = cal_leaves(&g.ada);
    want.sort_unstable();
    assert_eq!(want.len(), 2);

    let bundle = g.ada.remove_person(G, CAL).expect("an admin removes Cal");
    assert!(bundle.welcome.is_none(), "a removal seats nobody");
    assert_eq!(bundle.epoch, before + 1);
    g.ada.merge_pending_commit(G).unwrap();
    assert_eq!(g.ada.epoch(G).unwrap(), before + 1, "one commit, one epoch");
    assert!(cal_leaves(&g.ada).is_empty());

    // Bo stays and reads both of Cal's leaves gone, in that one commit.
    match g.bo.process_commit(G, &bundle.commit).expect("bo follows") {
        Incoming::Commit(outcome) => {
            assert!(!outcome.removed_self);
            let mut removed = outcome.removed.clone();
            removed.sort_unstable();
            assert_eq!(removed, want);
            assert!(outcome.left.is_empty(), "a removal is not a leave");
        }
        other => panic!("expected a commit, got {other:?}"),
    }
    assert!(cal_leaves(&g.bo).is_empty());

    // Each of Cal's devices reads ITSELF out of a tree holding no leaf of
    // Cal's: ended, with nothing to ask back into.
    for (name, device) in [("phone", &mut g.phone), ("laptop", &mut g.laptop)] {
        match device
            .process_commit(G, &bundle.commit)
            .expect("cal's device follows")
        {
            Incoming::Commit(outcome) => {
                assert!(outcome.removed_self, "{name}: removed");
                assert!(outcome.left.is_empty(), "{name}: nobody left");
                assert_eq!(outcome.removed.len(), 2, "{name}");
            }
            other => panic!("{name}: expected a commit, got {other:?}"),
        }
        assert_eq!(
            own_person_leaves(device, CAL),
            0,
            "{name}: a removed device that still reads its person seated asks back in"
        );
        assert!(!device.is_active(G).unwrap(), "{name}: inactive");
    }

    // And the two who stay carry on, sealed to an epoch Cal has no key for.
    let wire = g.ada.encrypt(G, b"after cal").unwrap();
    assert!(matches!(
        g.bo.process_message(G, &wire),
        Ok(Incoming::Application { .. })
    ));
}

#[test]
fn removing_a_person_takes_both_devices_in_one_commit_phone_first() {
    removes_cal_in_one_commit(true);
}

#[test]
fn removing_a_person_takes_both_devices_in_one_commit_laptop_first() {
    removes_cal_in_one_commit(false);
}

fn nothing_staged(g: &mut Group) {
    for member in g.members() {
        assert!(
            !member.has_pending_commit(G).unwrap(),
            "a refused removal stages nothing"
        );
    }
}

#[test]
fn a_member_who_is_not_an_admin_cannot_remove_a_person() {
    let mut g = group(true, NOW + 30 * DAY);
    let refused = g.bo.remove_person(G, CAL);
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::RemoveNeedsAdmin))
        ),
        "{refused:?}"
    );
    nothing_staged(&mut g);
    assert_eq!(cal_leaves(&g.bo).len(), 2);
}

#[cfg(feature = "test-forgery")]
#[test]
fn every_member_refuses_a_modified_clients_person_removal() {
    let mut g = group(false, NOW + 30 * DAY);
    let forged =
        g.bo.forge_remove_person(G, CAL)
            .expect("a modified client builds it");
    for (name, receiver) in [
        ("ada", &mut g.ada),
        ("phone", &mut g.phone),
        ("laptop", &mut g.laptop),
    ] {
        let refused = receiver.process_commit(G, &forged.commit);
        assert!(
            matches!(
                refused,
                Err(Error::PolicyRefused(DenyReason::RemoveNeedsAdmin))
            ),
            "{name}: {refused:?}"
        );
        assert_eq!(cal_leaves(receiver).len(), 2, "{name}: nothing merged");
    }
}

#[test]
fn a_device_cannot_remove_its_own_person() {
    let mut g = group(true, NOW + 30 * DAY);
    // Ada's own person, from Ada's device: a person leaves with begin_leave.
    assert!(matches!(
        g.ada.remove_person(G, ADA),
        Err(Error::InvalidArgument(_))
    ));
    nothing_staged(&mut g);
}

#[test]
fn removing_a_person_with_no_leaf_is_no_such_member() {
    let mut g = group(true, NOW + 30 * DAY);
    assert!(matches!(
        g.ada.remove_person(G, "actor-nobody"),
        Err(Error::NoSuchMember)
    ));
    nothing_staged(&mut g);
}

/// Everyone but the laptop renews their leaf at `day`, and every other
/// device takes each renewal (the laptop, lapsed, as far as it can).
fn renew_all_but_the_laptop(g: &mut Group, day: i64) {
    let server = issuer();
    let iat = NOW + day * DAY;
    for (which, tag, actor, device) in [
        (0usize, 1u8, ADA, "device-ada"),
        (1, 2, BO, "device-bo"),
        (2, 3, CAL, "device-cal-phone"),
    ] {
        let (_, public) = device_key_pair(&device_seed(tag));
        let token = server
            .issue(actor, device, &public, iat - HOUR, iat + 30 * DAY)
            .unwrap();
        let commit = {
            let who = g.members().into_iter().nth(which).unwrap();
            who.update_credential(&token, None)
                .expect("a fresher credential");
            let renewal = who.refresh_credential(G).expect("renew");
            who.merge_pending_commit(G).unwrap();
            renewal.commit
        };
        for (i, other) in g.members().into_iter().enumerate() {
            if i == which {
                continue;
            }
            let applied = other.process_commit(G, &commit);
            if i != 3 {
                applied.expect("takes the renewal");
            }
        }
    }
}

#[test]
fn a_lapsed_leaf_of_the_person_goes_too() {
    // The laptop's credential lapses a day in and is never renewed (a laptop
    // in a drawer); everyone else renews, and the clock moves past the
    // laptop's grace. The roster no longer names it, but its credential
    // still names Cal, and it goes with his phone.
    let mut g = group(true, NOW + DAY);
    support::advance_ms((20 * DAY * 1000) as u64);
    renew_all_but_the_laptop(&mut g, 20);
    support::advance_ms((25 * DAY * 1000) as u64);
    renew_all_but_the_laptop(&mut g, 45);
    support::advance_ms((14 * DAY * 1000) as u64);
    // Day 59: past the laptop's day-1 `exp` and its 56-day grace.
    const {
        assert!(
            59 * DAY > DAY + peachy_mls_core::identity::EXPIRED_LEAF_GRACE_SECONDS,
            "the clock is past the laptop's grace"
        )
    };
    assert_eq!(
        cal_leaves(&g.ada).len(),
        1,
        "the roster no longer names the laptop"
    );
    let bundle = g.ada.remove_person(G, CAL).expect("an admin removes Cal");
    g.ada.merge_pending_commit(G).unwrap();
    match g.bo.process_commit(G, &bundle.commit).expect("bo follows") {
        Incoming::Commit(outcome) => assert_eq!(outcome.removed.len(), 2),
        other => panic!("expected a commit, got {other:?}"),
    }
    assert_eq!(g.bo.roster(G).unwrap().len(), 2, "only Ada and Bo are left");
}

/// ONE LEAF AT A TIME IS THE LOST-DEVICE SHAPE, and stays so: it is how a
/// staying person's revoked or retired device goes. The dropped device reads
/// its sibling still seated, which is what makes it ask for its seat back.
#[test]
fn one_leaf_at_a_time_leaves_the_first_removed_device_reading_its_sibling() {
    let mut g = group(true, NOW + 30 * DAY);
    let phone_leaf = g.ada.leaf_of_device(G, "device-cal-phone").unwrap();
    let drop = g.ada.remove_leaf(G, phone_leaf).expect("drop the phone");
    g.ada.merge_pending_commit(G).unwrap();
    match g
        .phone
        .process_commit(G, &drop.commit)
        .expect("the phone follows")
    {
        Incoming::Commit(outcome) => assert!(outcome.removed_self),
        other => panic!("expected a commit, got {other:?}"),
    }
    assert_eq!(
        own_person_leaves(&g.phone, CAL),
        1,
        "the dropped device reads its sibling seated, and asks"
    );
    match g
        .laptop
        .process_commit(G, &drop.commit)
        .expect("the laptop follows")
    {
        Incoming::Commit(outcome) => assert!(!outcome.removed_self),
        other => panic!("expected a commit, got {other:?}"),
    }
}

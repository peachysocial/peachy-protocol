// SPDX-License-Identifier: MIT
//! AN EXPIRED DEVICE NEVER HOLDS A GROUP'S BOTS UP (docs/bots.md
//! §An expired device).
//!
//! A leaf that lacks `peachy_bot_aware` (0xF1AB) is a device on a build below
//! the served minimum: it cannot fetch, so it never renews its leaf, and
//! OpenMLS seats no bot beside it. Any member takes such a leaf out
//! (`remove_lagging_leaves`), in one commit that also names its person in the
//! state's `aw`; the person stays a member, and their seat ask is admitted
//! once they run a current build, with no leaf of theirs left. A person
//! removed on purpose is not awaited, and `aw` names nobody but the people
//! such a commit took out.

#![cfg(feature = "test-forgery")]

mod support;

use peachy_mls_core::{leaf_extension_types, Client, JoinRequestVerdict};
use support::{client, issuer, leaf_key_at, RemoveLeaf};

const G: &[u8] = b"22222222-2222-4222-8222-222222222222";
const BOT_AWARE: u16 = 0xF1AB;
/// Old's actor: `aw`, like `ban`, names actor ids (UUIDs).
const OLD: &str = "0d0d0d0d-0000-4000-8000-000000000003";

fn meta(extra: &str) -> Vec<u8> {
    format!("{{\"v\":1,\"n\":\"Walk\",\"adm\":[\"actor-ada\"]{extra}}}").into_bytes()
}

/// Ada (the admin), Bea (a member) and Old, whose device runs a build from
/// before bots (its leaf lacks 0xF1AB), in one group.
fn trio() -> (Client, Client, Client) {
    let server = issuer();
    let mut ada = client(&server, 1, "actor-ada", "device-ada");
    let mut bea = client(&server, 2, "actor-bea", "device-bea");
    let mut old = client(&server, 3, OLD, "device-old");
    ada.create_group(G).unwrap();
    ada.set_group_meta(G, &meta("")).unwrap();
    ada.merge_pending_commit(G).unwrap();
    let add = ada
        .add_member(G, &bea.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G).unwrap();
    bea.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let lagging: Vec<u16> = leaf_extension_types()
        .into_iter()
        .filter(|t| *t != BOT_AWARE)
        .collect();
    let package = old.forge_key_package_advertising(&lagging).unwrap();
    let add = ada.add_member(G, &package).unwrap();
    ada.merge_pending_commit(G).unwrap();
    bea.process_commit(G, &add.commit).unwrap();
    old.join_from_welcome(&add.welcome.unwrap()).unwrap();
    (ada, bea, old)
}

fn old_leaf(reader: &Client) -> (u32, Vec<u8>) {
    let leaf = reader.leaf_of_device(G, "device-old").unwrap();
    (leaf, leaf_key_at(reader, G, leaf))
}

fn awaited(reader: &Client) -> Vec<String> {
    let meta = reader.group_meta(G).unwrap().unwrap();
    let value: serde_json::Value = serde_json::from_slice(&meta).unwrap();
    value["aw"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

/// Old's updated device asking back in: its proof and a current package.
fn updated_old() -> (Client, Vec<u8>, Vec<u8>) {
    let updated = client(&issuer(), 3, OLD, "device-old");
    let proof = updated.sign_join_request(G).unwrap();
    let package = updated.generate_key_package().unwrap();
    (updated, proof, package)
}

#[test]
fn any_member_takes_out_an_expired_leaf_and_its_person_is_awaited() {
    let (mut ada, mut bea, mut old) = trio();
    let (leaf, key) = old_leaf(&bea);
    assert!(!bea.member_supports_bot(G, leaf).unwrap());

    // A plain removal is still the admins' (`pol.rm`).
    assert!(bea.remove_member(G, leaf, &key).is_err());
    assert!(!bea.has_pending_commit(G).unwrap());

    let out = bea
        .remove_lagging_leaves(G, &[(leaf, key)])
        .expect("a member takes out an expired leaf");
    bea.merge_pending_commit(G).unwrap();
    ada.process_commit(G, &out.commit)
        .expect("every member takes it in");
    let _ = old.process_commit(G, &out.commit);
    assert_eq!(awaited(&ada), vec![OLD.to_owned()]);
    assert_eq!(awaited(&bea), vec![OLD.to_owned()]);
    assert!(ada.leaf_of_device(G, "device-old").is_err());

    // Every member admits Old's seat ask, though no leaf of theirs is left
    // and each saw the last one go.
    let (mut updated, proof, package) = updated_old();
    for member in [&ada, &bea] {
        assert_eq!(
            member.verify_join_request(G, OLD, "device-old", &proof, &package, &[]),
            JoinRequestVerdict::Accepted
        );
    }
    // And a plain member seats them (`pol.add` is anybody's by default).
    let back = bea
        .add_member_for_ask(G, &package, &[])
        .expect("a member seats an awaited person off their ask");
    bea.merge_pending_commit(G).unwrap();
    ada.process_commit(G, &back.commit).unwrap();
    updated.join_from_welcome(&back.welcome.unwrap()).unwrap();
    let leaf = ada.leaf_of_device(G, "device-old").unwrap();
    assert!(ada.member_supports_bot(G, leaf).unwrap());
}

#[test]
fn a_leaf_that_reads_bots_is_never_taken_out_this_way() {
    let (ada, mut bea, _old) = trio();
    let leaf = bea.leaf_of_device(G, "device-ada").unwrap();
    let key = leaf_key_at(&bea, G, leaf);
    assert!(bea.remove_lagging_leaves(G, &[(leaf, key)]).is_err());
    assert!(!bea.has_pending_commit(G).unwrap());
    let own = bea.leaf_of_device(G, "device-bea").unwrap();
    let own_key = leaf_key_at(&bea, G, own);
    assert!(bea.remove_lagging_leaves(G, &[(own, own_key)]).is_err());
    drop(ada);
}

#[test]
fn aw_names_nobody_its_commit_did_not_take_out() {
    let (mut ada, mut bea, _old) = trio();
    // Not a member's, not an admin's: only the removal's own commit adds.
    let named = meta(&format!(",\"aw\":[\"{OLD}\"]"));
    assert!(bea.set_group_meta(G, &named).is_err());
    assert!(ada.set_group_meta(G, &named).is_err());
}

#[test]
fn receivers_refuse_a_members_removal_of_an_expired_leaf_that_awaits_nobody() {
    let (mut ada, mut bea, _old) = trio();
    let (leaf, _) = old_leaf(&bea);
    let forged = bea.forge_remove_leaf(G, leaf).unwrap();
    assert!(ada.process_commit(G, &forged.commit).is_err());
}

#[test]
fn a_person_removed_on_purpose_is_not_awaited() {
    let (mut ada, mut bea, _old) = trio();
    let (leaf, _) = old_leaf(&ada);
    let out = ada.remove_leaf(G, leaf).unwrap();
    ada.merge_pending_commit(G).unwrap();
    bea.process_commit(G, &out.commit).unwrap();
    assert!(awaited(&bea).is_empty());
    let (_updated, proof, package) = updated_old();
    assert_eq!(
        bea.verify_join_request(G, OLD, "device-old", &proof, &package, &[]),
        JoinRequestVerdict::NotAMember
    );
}

#[test]
fn only_who_may_remove_drops_a_person_still_away() {
    let (mut ada, mut bea, _old) = trio();
    let (leaf, key) = old_leaf(&bea);
    let out = bea.remove_lagging_leaves(G, &[(leaf, key)]).unwrap();
    bea.merge_pending_commit(G).unwrap();
    ada.process_commit(G, &out.commit).unwrap();
    let current = bea.group_meta(G).unwrap().unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&current).unwrap();
    value.as_object_mut().unwrap().remove("aw");
    let dropped = serde_json::to_vec(&value).unwrap();
    assert!(bea.set_group_meta(G, &dropped).is_err());
    assert!(!bea.has_pending_commit(G).unwrap());
    let ok = ada
        .set_group_meta(G, &dropped)
        .expect("an admin drops them");
    ada.merge_pending_commit(G).unwrap();
    bea.process_commit(G, &ok.commit).unwrap();
    let (_updated, proof, package) = updated_old();
    assert_eq!(
        bea.verify_join_request(G, OLD, "device-old", &proof, &package, &[]),
        JoinRequestVerdict::NotAMember
    );
}

#[test]
fn once_the_expired_leaf_is_out_the_admin_seats_a_bot() {
    use peachy_mls_core::issuer::device_key_pair;
    use peachy_mls_core::{ClientConfig, PeachyStorage};
    use support::{device_seed, held_identity, TestClock, DAY, HOUR, NOW};

    let (mut ada, mut bea, _old) = trio();
    let bot = {
        let server = issuer();
        let seed = device_seed(40);
        let (_, public) = device_key_pair(&seed);
        let token = server
            .issue_bot(
                "actor-bot",
                "device-bot",
                &public,
                NOW - HOUR,
                NOW + 30 * DAY,
            )
            .unwrap();
        let mut config = ClientConfig::new(token, seed, server.trusted_keys().unwrap())
            .with_storage(PeachyStorage::in_memory())
            .with_own_account_identity(Some(held_identity("actor-bot")));
        config.clock = Some(Box::new(TestClock));
        Client::new(config).unwrap()
    };
    let seated = |reader: &Client| -> Vec<u8> {
        let current = reader.group_meta(G).unwrap().unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&current).unwrap();
        let map = value.as_object_mut().unwrap();
        map.insert("bot".into(), "member".into());
        map.insert(
            "bots".into(),
            serde_json::json!([{"a": "actor-bot", "by": "actor-ada", "at": NOW, "o": "actor-bo", "gr": []}]),
        );
        map.insert("bat".into(), NOW.into());
        serde_json::to_vec(&value).unwrap()
    };
    // Held up while the expired leaf sits in the tree.
    assert!(ada
        .add_bot_with_meta(G, &bot.generate_key_package().unwrap(), &seated(&ada))
        .is_err());
    let (leaf, key) = old_leaf(&bea);
    let out = bea.remove_lagging_leaves(G, &[(leaf, key)]).unwrap();
    bea.merge_pending_commit(G).unwrap();
    ada.process_commit(G, &out.commit).unwrap();
    let add = ada
        .add_bot_with_meta(G, &bot.generate_key_package().unwrap(), &seated(&ada))
        .expect("nothing holds the bot up now");
    ada.merge_pending_commit(G).unwrap();
    bea.process_commit(G, &add.commit).unwrap();
    // Old, still awaited, is admitted beside the bot on a current build.
    assert_eq!(awaited(&bea), vec![OLD.to_owned()]);
    let (_updated, proof, package) = updated_old();
    assert_eq!(
        bea.verify_join_request(G, OLD, "device-old", &proof, &package, &[]),
        JoinRequestVerdict::Accepted
    );
}

/// THE REMOVED DEVICE THAT NEVER ASKS STILL GETS BACK IN (2026-11-30). The
/// builds at the 2026-11-30 minimums drain their own removal and, finding no
/// leaf of their person left, ask nothing. What a fixed build's
/// `askForSeat` and a member's `reseatAwaited` stand on, both shown here:
/// the ended copy the removed device keeps reads the state its removal
/// committed, so it sees its person in `aw`; and a member's plain Add of the
/// updated device's package, with no ask at all, seats it, the Welcome
/// replacing that ended copy.
#[test]
fn an_awaited_persons_only_device_reads_aw_and_comes_back_on_a_plain_add() {
    let (mut ada, mut bea, mut old) = trio();
    let (leaf, key) = old_leaf(&bea);
    let out = bea.remove_lagging_leaves(G, &[(leaf, key)]).unwrap();
    bea.merge_pending_commit(G).unwrap();
    ada.process_commit(G, &out.commit).unwrap();

    // The removed device takes in its own removal: its copy ends, and the
    // tree and state it keeps are the ones the removal left.
    old.process_commit(G, &out.commit)
        .expect("the removed device takes in its own removal");
    assert!(!old.is_active(G).unwrap());
    assert!(old.leaf_of_device(G, "device-old").is_err());
    assert_eq!(awaited(&old), vec![OLD.to_owned()]);

    // Its build updated (the same device and store, a package of a current
    // core), and a member adds it with no ask: an ordinary Add.
    let package = old.generate_key_package().unwrap();
    let back = bea
        .add_member(G, &package)
        .expect("a member adds an awaited person's updated device");
    bea.merge_pending_commit(G).unwrap();
    ada.process_commit(G, &back.commit).unwrap();
    old.join_from_welcome(&back.welcome.unwrap())
        .expect("the Welcome replaces the copy the removal ended");
    assert!(old.is_active(G).unwrap());
    let leaf = ada.leaf_of_device(G, "device-old").unwrap();
    assert!(ada.member_supports_bot(G, leaf).unwrap());
    // It reads the group again.
    let sealed = bea.encrypt(G, b"welcome back").unwrap();
    assert!(matches!(
        old.process_message(G, &sealed),
        Ok(peachy_mls_core::Incoming::Application { .. })
    ));
}

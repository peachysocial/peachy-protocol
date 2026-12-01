// SPDX-License-Identifier: MIT
//! A BOT IS ADDED BESIDE A DEVICE THAT HASN'T UPDATED (docs/bots.md
//! §A leaf that doesn't read bots: no device is removed for being old).
//!
//! A leaf that lacks `peachy_bot_aware` (0xF1AB) is a device on a build from
//! before bots, or on a current one whose leaf has not renewed yet. Once it
//! runs a current build it drains every commit with a core that reads bots.
//! So:
//!
//! - READ, always on: every core takes a bot seated without 0xF1AB required
//!   (the commit, and the Welcome, the bot's own included). Nothing ever
//!   drops 0xF1AB once required;
//! - WRITE, behind `bots.beside_old_devices`: off, the seating commit
//!   requires 0xF1AB, so it is refused while any leaf after it lacks it, the
//!   bot's own included (`ExtensionUnsupportedByMember`); on, a seating
//!   commit requires it only when every leaf after the commit lists it, so
//!   the bot goes in beside the old leaf, and a group where every leaf lists
//!   it keeps requiring it.
//!
//! The old device here is the current core acting as a build without 0xF1AB
//! (`forge_key_package_advertising`): what it does once it has updated and
//! drains. What a core at today's minimum does with these commits is
//! `mls/compat/tests/bots_beside_old_cores.rs`.

#![cfg(feature = "test-forgery")]

mod support;

use std::collections::BTreeMap;

use peachy_mls_core::group_meta::BOTS_BESIDE_OLD_DEVICES_FLAG;
use peachy_mls_core::{leaf_extension_types, Client, ClientConfig, Error, Incoming, PeachyStorage};
use support::{client, device_seed, held_identity, issuer, leaf_key_at, TestClock, DAY, HOUR, NOW};

const GROUP: &[u8] = b"33333333-3333-4333-8333-333333333333";
const ADA: &str = "actor-ada";
const BEA: &str = "actor-bea";
const OLD: &str = "actor-old";
const BOT: &str = "actor-bot";
const BOT_DEVICE: &str = "device-bot";
const BOT_AWARE: u16 = 0xF1AB;

fn meta_with(extra: &str) -> Vec<u8> {
    format!("{{\"v\":1,\"n\":\"Walk\",\"adm\":[\"{ADA}\"],\"pol\":{{\"bot\":\"adm\"}}{extra}}}")
        .into_bytes()
}

fn seated_meta(at: i64) -> Vec<u8> {
    meta_with(&format!(
        ",\"bot\":\"member\",\"bots\":[{{\"a\":\"{BOT}\",\"by\":\"{ADA}\",\"at\":{at},\"o\":\"{BEA}\",\"gr\":[]}}],\"bat\":{at}"
    ))
}

fn bot() -> Client {
    let server = issuer();
    let seed = device_seed(40);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = server
        .issue_bot(BOT, BOT_DEVICE, &public, NOW - HOUR, NOW + 30 * DAY)
        .expect("the test issuer mints a pdc3");
    let mut config = ClientConfig::new(token, seed, server.trusted_keys().expect("keys"))
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held_identity(BOT)));
    config.clock = Some(Box::new(TestClock));
    Client::new(config).expect("a pdc3 builds a client")
}

fn beside_old_devices(client: &mut Client, on: bool) {
    client
        .adopt_remote_flags(BTreeMap::from([(
            BOTS_BESIDE_OLD_DEVICES_FLAG.to_owned(),
            on,
        )]))
        .expect("adopts");
}

/// A key package of a build from before bots: every leaf capability this
/// build lists but 0xF1AB.
fn lagging_package(client: &Client) -> Vec<u8> {
    let lagging: Vec<u16> = leaf_extension_types()
        .into_iter()
        .filter(|t| *t != BOT_AWARE)
        .collect();
    client.forge_key_package_advertising(&lagging).unwrap()
}

/// Ada (admin), Bea, and Old, whose leaf lacks 0xF1AB, in one group with
/// bots on and added by admins. Nobody has handed in any flag.
fn trio() -> (Client, Client, Client) {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bea = client(&server, 2, BEA, "device-bea");
    let mut old = client(&server, 3, OLD, "device-old");
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(GROUP, &meta_with("")).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    let add = ada
        .add_member(GROUP, &bea.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bea.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let add = ada.add_member(GROUP, &lagging_package(&old)).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bea.process_commit(GROUP, &add.commit).unwrap();
    old.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let leaf = ada.leaf_of_device(GROUP, "device-old").unwrap();
    assert!(
        !ada.member_supports_bot(GROUP, leaf).unwrap(),
        "Old's leaf lacks 0xF1AB"
    );
    (ada, bea, old)
}

fn takes(client: &mut Client, commit: &[u8], who: &str) {
    match client.process_commit(GROUP, commit) {
        Ok(Incoming::Commit(_)) => {}
        other => panic!("{who} did not take the commit: {other:?}"),
    }
}

fn says(from: &mut Client, to: &mut Client, words: &[u8]) {
    let message = from.encrypt(GROUP, words).expect("encrypt");
    match to.process_message(GROUP, &message) {
        Ok(Incoming::Application { .. }) => {}
        other => panic!("the message did not open: {other:?}"),
    }
}

/// A stale key package of somebody new: whether the group, as Ada holds it,
/// still takes one (it does exactly when it no longer requires 0xF1AB).
fn takes_a_stale_package(ada: &mut Client, tag: u8) -> bool {
    let newcomer = client(&issuer(), tag, "actor-cy", &format!("device-cy-{tag}"));
    let taken = ada.add_member(GROUP, &lagging_package(&newcomer)).is_ok();
    if taken {
        ada.clear_pending_commit(GROUP).unwrap();
    }
    taken
}

#[test]
fn off_the_add_still_waits_for_every_leaf_and_removes_nobody() {
    let (mut ada, _bea, _old) = trio();
    let bot = bot();
    let refused = ada.add_bot_with_meta(
        GROUP,
        &bot.generate_key_package().unwrap(),
        &seated_meta(NOW),
    );
    assert!(
        matches!(refused, Err(Error::ExtensionUnsupportedByMember(_))),
        "off, a bot's add requires 0xF1AB of every leaf: {refused:?}"
    );
    assert_eq!(ada.roster(GROUP).unwrap().len(), 3, "nobody was taken out");
}

#[test]
fn on_the_bot_goes_in_beside_the_old_leaf_and_every_member_takes_it() {
    let (mut ada, mut bea, mut old) = trio();
    let mut bot = bot();
    // Only the adder's flag is on: Bea, Old and the bot read the new form
    // whatever theirs says (the Read half is always on).
    beside_old_devices(&mut ada, true);
    let bundle = ada
        .add_bot_with_meta(
            GROUP,
            &bot.generate_key_package().unwrap(),
            &seated_meta(NOW),
        )
        .expect("on, the bot is added beside a leaf without 0xF1AB");
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &bundle.commit, "Bea");
    // Old's updated device drains the add in order.
    takes(&mut old, &bundle.commit, "Old, once updated");
    bot.join_from_welcome(&bundle.welcome.expect("an add welcomes"))
        .expect("the bot takes a Welcome that doesn't require 0xF1AB");
    for reader in [&ada, &bea, &old] {
        assert_eq!(
            reader.roster(GROUP).unwrap().len(),
            4,
            "nobody was taken out"
        );
        reader
            .leaf_of_device(GROUP, BOT_DEVICE)
            .expect("the bot's leaf");
        assert_eq!(reader.group_meta(GROUP).unwrap().unwrap(), seated_meta(NOW));
    }
    // The bot's messages reach the old leaf once it drains, and the old
    // leaf's reach the bot.
    says(&mut bot, &mut old, b"hello from the bot");
    says(&mut old, &mut bot, b"back from the updated device");
    says(&mut bot, &mut bea, b"and to everyone");
    // The group doesn't require 0xF1AB: a stale key package is taken.
    assert!(takes_a_stale_package(&mut ada, 9));
    // Old's own leaf update, once it runs a current build, is taken too and
    // now carries 0xF1AB.
    let renewal = old.self_update(GROUP).unwrap();
    takes(&mut ada, &renewal.commit, "Ada");
    takes(&mut bea, &renewal.commit, "Bea");
    takes(&mut bot, &renewal.commit, "the bot");
    old.merge_pending_commit(GROUP).unwrap();
    let leaf = ada.leaf_of_device(GROUP, "device-old").unwrap();
    assert!(ada.member_supports_bot(GROUP, leaf).unwrap());
}

#[test]
fn a_newcomer_takes_a_welcome_into_a_bot_group_that_requires_nothing() {
    let (mut ada, mut bea, mut old) = trio();
    let mut bot = bot();
    beside_old_devices(&mut ada, true);
    let bundle = ada
        .add_bot_with_meta(
            GROUP,
            &bot.generate_key_package().unwrap(),
            &seated_meta(NOW),
        )
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &bundle.commit, "Bea");
    takes(&mut old, &bundle.commit, "Old");
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    let mut cy = client(&issuer(), 4, "actor-cy", "device-cy");
    let add = ada
        .add_member(GROUP, &cy.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    for (who, reader) in [("Bea", &mut bea), ("Old", &mut old), ("the bot", &mut bot)] {
        takes(reader, &add.commit, who);
    }
    cy.join_from_welcome(&add.welcome.unwrap())
        .expect("a joiner takes a Welcome seating a bot without 0xF1AB required");
    says(&mut bot, &mut cy, b"welcome");
}

/// Ada (admin), Bea and a bot, every leaf listing 0xF1AB, the bot seated
/// with Ada's flag as `ada_on` says.
fn capable_group_with_bot(ada_on: bool) -> (Client, Client, Client) {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bea = client(&server, 2, BEA, "device-bea");
    let mut bot = bot();
    beside_old_devices(&mut ada, ada_on);
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(GROUP, &meta_with("")).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    let add = ada
        .add_member(GROUP, &bea.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bea.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let bundle = ada
        .add_bot_with_meta(
            GROUP,
            &bot.generate_key_package().unwrap(),
            &seated_meta(NOW),
        )
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &bundle.commit, "Bea");
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    (ada, bea, bot)
}

#[test]
fn on_a_group_where_every_leaf_reads_bots_keeps_the_requirement() {
    for ada_on in [false, true] {
        // Every leaf lists 0xF1AB, so the seating requires it whatever the
        // adder's flag says, and the group takes no stale key package
        // (OpenMLS refuses the Add).
        let (mut ada, mut bea, mut bot) = capable_group_with_bot(ada_on);
        assert!(
            !takes_a_stale_package(&mut ada, 9),
            "every leaf reads bots, so the seating required 0xF1AB (adder's flag {ada_on})"
        );

        // Bea's flag is on: her rename keeps the requirement, so a member
        // whose core reads a bot's seat only with it (a bot on an older SDK)
        // never meets a change that drops it.
        beside_old_devices(&mut bea, true);
        let renamed = String::from_utf8(seated_meta(NOW))
            .unwrap()
            .replace("Walk", "Hike");
        let commit = bea.set_group_meta(GROUP, renamed.as_bytes()).unwrap();
        bea.merge_pending_commit(GROUP).unwrap();
        takes(&mut ada, &commit.commit, "Ada");
        takes(&mut bot, &commit.commit, "the bot");
        assert!(
            !takes_a_stale_package(&mut ada, 10),
            "a flag-on rename keeps what the group requires"
        );
        says(&mut bot, &mut bea, b"still here");
    }
}

#[test]
fn off_a_second_bots_add_beside_an_old_leaf_waits_again() {
    // Members' flags can differ: a device whose
    // flag is off writes the requirement on a seating, which OpenMLS refuses
    // while the old leaf is there. Nothing is removed.
    let (mut ada, mut bea, mut old) = trio();
    let mut bot = bot();
    beside_old_devices(&mut ada, true);
    let bundle = ada
        .add_bot_with_meta(
            GROUP,
            &bot.generate_key_package().unwrap(),
            &seated_meta(NOW),
        )
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &bundle.commit, "Bea");
    takes(&mut old, &bundle.commit, "Old");
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    // Ada's flag goes off again: the bot's removal and re-add.
    beside_old_devices(&mut ada, false);
    let leaf = ada.leaf_of_device(GROUP, BOT_DEVICE).unwrap();
    let key = leaf_key_at(&ada, GROUP, leaf);
    let after = meta_with(&format!(",\"bot\":\"member\",\"bat\":{NOW}"));
    let removed = ada
        .remove_with_meta(GROUP, &[(leaf, key)], &after)
        .expect("any member removes a bot");
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &removed.commit, "Bea");
    let again = ada.add_bot_with_meta(
        GROUP,
        &bot.generate_key_package().unwrap(),
        &seated_meta(NOW + 60),
    );
    assert!(
        matches!(again, Err(Error::ExtensionUnsupportedByMember(_))),
        "{again:?}"
    );
    assert_eq!(ada.roster(GROUP).unwrap().len(), 3);
}

#[test]
fn on_a_bot_founds_its_chat_with_a_person_whose_package_is_stale() {
    const DM: &[u8] = b"44444444-4444-4444-8444-444444444444";
    let meta = format!(
        "{{\"v\":1,\"dm\":true,\"adm\":[\"{BEA}\"],\"bot\":\"dm\",\"bots\":[{{\"a\":\"{BOT}\",\"by\":\"{BOT}\",\"at\":{NOW},\"o\":\"{BEA}\",\"gr\":[]}}],\"bat\":{NOW}}}"
    );
    for on in [false, true] {
        let mut bea = client(&issuer(), 2, BEA, "device-bea");
        let mut bot = bot();
        beside_old_devices(&mut bot, on);
        bot.create_group(DM).unwrap();
        let own = bot.generate_key_package().unwrap();
        let founded = bot.found_bot_dm(DM, &[lagging_package(&bea)], &own, meta.as_bytes());
        if !on {
            // Off, the founding requires 0xF1AB in the same commit as the
            // add, so every joiner would refuse the Welcome ("Extensions are
            // not acceptable": its tree holds a leaf the requirement
            // refuses): refused before anything is staged.
            assert!(
                matches!(founded, Err(Error::ExtensionUnsupportedByMember(_))),
                "{:?}",
                founded.map(|_| ())
            );
            assert!(!bot.has_pending_commit(DM).unwrap());
            continue;
        }
        let bundle = founded.expect("on, the bot founds beside a stale package");
        bot.merge_pending_commit(DM).unwrap();
        bea.join_from_welcome(&bundle.welcome.unwrap())
            .expect("the person takes the founding Welcome");
        assert_eq!(bea.group_meta(DM).unwrap().unwrap(), meta.as_bytes());
    }
}

/// A bot whose own key package lacks 0xF1AB (a modified bot): every leaf
/// but its own reads bots.
fn lagging_bot_package(bot: &Client) -> Vec<u8> {
    lagging_package(bot)
}

/// Ada (admin) and Bea, every leaf listing 0xF1AB, no bot.
fn capable_pair() -> (Client, Client) {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bea = client(&server, 2, BEA, "device-bea");
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(GROUP, &meta_with("")).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    let add = ada
        .add_member(GROUP, &bea.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bea.join_from_welcome(&add.welcome.unwrap()).unwrap();
    (ada, bea)
}

#[test]
fn off_a_bot_whose_own_package_lacks_it_is_refused_and_the_group_stays_open() {
    // OpenMLS judges the bot's Add against the context before the commit,
    // which requires nothing yet: without the core's own check the commit
    // would seat a leaf without 0xF1AB while starting to require it, and no
    // later meta change of the group would go.
    let (mut ada, mut bea) = capable_pair();
    let bot = bot();
    let refused = ada.add_bot_with_meta(GROUP, &lagging_bot_package(&bot), &seated_meta(NOW));
    assert!(
        matches!(refused, Err(Error::ExtensionUnsupportedByMember(_))),
        "off, a bot package without 0xF1AB is refused: {refused:?}"
    );
    assert!(!ada.group_requires_bot_aware(GROUP).unwrap());
    // Nothing was staged: a rename goes, and Bea takes it.
    let renamed = String::from_utf8(meta_with(""))
        .unwrap()
        .replace("Walk", "Hike");
    let commit = ada.set_group_meta(GROUP, renamed.as_bytes()).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &commit.commit, "Bea");
}

#[test]
fn on_a_bot_whose_own_package_lacks_it_goes_in_without_the_requirement() {
    let (mut ada, mut bea) = capable_pair();
    let mut bot = bot();
    beside_old_devices(&mut ada, true);
    let bundle = ada
        .add_bot_with_meta(GROUP, &lagging_bot_package(&bot), &seated_meta(NOW))
        .expect("on, a seating beside a leaf without 0xF1AB (the bot's own) requires nothing");
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &bundle.commit, "Bea");
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    assert!(!ada.group_requires_bot_aware(GROUP).unwrap());
    // Every later meta change still goes.
    let renamed = String::from_utf8(seated_meta(NOW))
        .unwrap()
        .replace("Walk", "Hike");
    let commit = ada.set_group_meta(GROUP, renamed.as_bytes()).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &commit.commit, "Bea");
    takes(&mut bot, &commit.commit, "the bot");
}

#[test]
fn the_requirement_door_reports_a_seating_and_is_never_dropped() {
    let (mut ada, mut bea) = capable_pair();
    assert!(
        !ada.group_requires_bot_aware(GROUP).unwrap(),
        "no bot yet: nothing required"
    );
    let mut bot = bot();
    let bundle = ada
        .add_bot_with_meta(
            GROUP,
            &bot.generate_key_package().unwrap(),
            &seated_meta(NOW),
        )
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &bundle.commit, "Bea");
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    assert!(ada.group_requires_bot_aware(GROUP).unwrap());
    assert!(bea.group_requires_bot_aware(GROUP).unwrap());
    assert!(!takes_a_stale_package(&mut ada, 9));
    // The bot is taken out, with the flag on: the requirement stays.
    beside_old_devices(&mut ada, true);
    let leaf = ada.leaf_of_device(GROUP, BOT_DEVICE).unwrap();
    let key = leaf_key_at(&ada, GROUP, leaf);
    let after = meta_with(&format!(",\"bot\":\"member\",\"bat\":{NOW}"));
    let removal = ada
        .remove_with_meta(GROUP, &[(leaf, key)], &after)
        .expect("the bot is removed");
    ada.merge_pending_commit(GROUP).unwrap();
    takes(&mut bea, &removal.commit, "Bea");
    assert!(
        ada.group_requires_bot_aware(GROUP).unwrap(),
        "never dropped once required"
    );
    assert!(matches!(
        ada.group_requires_bot_aware(b"44444444-4444-4444-8444-444444444444"),
        Err(Error::NoSuchGroup)
    ));
}

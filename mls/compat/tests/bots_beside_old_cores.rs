// SPDX-License-Identifier: MIT
//! A BOT BESIDE AN OLDER CORE (docs/bots.md §A leaf that doesn't
//! read bots).
//!
//! Every core from this one on takes a bot seated without
//! `peachy_bot_aware` (0xF1AB) required (the Read half). It writes that form
//! only behind `bots.beside_old_devices`, and only where some leaf after the
//! commit lacks 0xF1AB; a group where every leaf lists it keeps requiring
//! it, flag on or off. This holds what an older core does with each form,
//! through real groups, for whichever released core `build/old-core` holds
//! (see Cargo.toml):
//!
//! 1. Flag off, the current core writes what every older core takes: a
//!    core that lists 0xF1AB takes the seat, and a core from before bots is
//!    never put beside one (the add waits for it).
//! 2. Flag on, in a group where every leaf lists 0xF1AB, the current core
//!    writes the same form: a core that lists 0xF1AB takes the seat and every
//!    meta change after it. A bot on an older SDK carries such a core, so it
//!    survives a member's flag-on rename.
//! 3. Flag on, beside a leaf that lacks 0xF1AB, every older core REFUSES the
//!    seat and the Welcome: one that lists 0xF1AB as
//!    `bot_seated_when_disallowed` (28), one from before bots for the bot's
//!    credential. None reads the bot as a person: the commit forks that
//!    device off the group, which is why the server turns the flag on only
//!    once every build it serves carries the Read half.

/// A client of either core, over a store that dies with it, on a credential
/// its own crate's test issuer minted from the same seed (so both cores
/// trust the same key).
macro_rules! open {
    ($core:ident, $tag:expr, $actor:expr, $device:expr) => {{
        let issuer = $core::issuer::TestIssuer::from_seed(&[7u8; 32]);
        let mut seed = [0u8; 32];
        seed[0] = $tag;
        seed[1] = 0xA5;
        let (_, public) = $core::issuer::device_key_pair(&seed);
        let token = issuer
            .issue($actor, $device, &public, now() - 3_600, now() + 30 * 86_400)
            .expect("the test issuer mints");
        let held = $core::account_identity_public_key(
            &$core::issuer::TestIssuer::test_account_key($actor),
        )
        .unwrap();
        let config = $core::ClientConfig::new(token, seed, issuer.trusted_keys().unwrap())
            .with_storage($core::PeachyStorage::in_memory())
            .with_own_account_identity(Some(held));
        $core::Client::new(config).expect("a client opens")
    }};
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

const BASE: &str = r#""v":1,"n":"Walk","adm":["actor-ada"],"pol":{"bot":"adm"}"#;
const SEATED: &str = r#""bot":"member","bots":[{"a":"actor-bot","by":"actor-ada","at":1794400000,"o":"actor-bo","gr":[]}],"bat":1794400000"#;

fn state(extra: &str) -> Vec<u8> {
    if extra.is_empty() {
        format!("{{{BASE}}}").into_bytes()
    } else {
        format!("{{{BASE},{extra}}}").into_bytes()
    }
}

/// A bot on the current core.
fn bot() -> new::Client {
    let issuer = new::issuer::TestIssuer::from_seed(&[7u8; 32]);
    let seed = [0x40u8; 32];
    let (_, public) = new::issuer::device_key_pair(&seed);
    let token = issuer
        .issue_bot(
            "actor-bot",
            "device-bot",
            &public,
            now() - 3_600,
            now() + 86_400,
        )
        .unwrap();
    let held =
        new::account_identity_public_key(&new::issuer::TestIssuer::test_account_key("actor-bot"))
            .unwrap();
    new::Client::new(
        new::ClientConfig::new(token, seed, issuer.trusted_keys().unwrap())
            .with_storage(new::PeachyStorage::in_memory())
            .with_own_account_identity(Some(held)),
    )
    .unwrap()
}

fn beside_old_devices(client: &mut new::Client, on: bool) {
    client
        .adopt_remote_flags(std::collections::BTreeMap::from([(
            new::group_meta::BOTS_BESIDE_OLD_DEVICES_FLAG.to_owned(),
            on,
        )]))
        .unwrap();
}

/// A device on the current core whose leaf lacks 0xF1AB: what a build from
/// before bots, or a current one whose leaf has not renewed yet, puts in a
/// group.
fn lagging(tag: u8, actor: &str, device: &str) -> (new::Client, Vec<u8>) {
    let client = open!(new, tag, actor, device);
    let lagging: Vec<u16> = new::leaf_extension_types()
        .into_iter()
        .filter(|t| *t != 0xF1AB)
        .collect();
    let package = client.forge_key_package_advertising(&lagging).unwrap();
    (client, package)
}

/// Ada (admin, current core), Bo (the older core) and Cy (current core) in
/// `group`, bots on and added by admins, and with `lag` a fourth device
/// whose leaf lacks 0xF1AB. Answers whether Bo's leaf lists 0xF1AB: true
/// for a core that reads bots, false for one from before bots.
fn group_with_bo(group: &[u8], lag: bool) -> (new::Client, old::Client, new::Client, bool) {
    let mut ada = open!(new, 1, "actor-ada", "device-ada");
    let mut bo = open!(old, 2, "actor-bo", "device-bo");
    let mut cy = open!(new, 3, "actor-cy", "device-cy");
    ada.create_group(group).unwrap();
    ada.set_group_meta(group, &state("")).unwrap();
    ada.merge_pending_commit(group).unwrap();
    let add = ada
        .add_member(group, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    bo.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let add = ada
        .add_member(group, &cy.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    bo.process_commit(group, &add.commit).unwrap();
    cy.join_from_welcome(&add.welcome.unwrap()).unwrap();
    if lag {
        let (_, package) = lagging(5, "actor-lag", "device-lag");
        let add = ada.add_member(group, &package).unwrap();
        ada.merge_pending_commit(group).unwrap();
        bo.process_commit(group, &add.commit).unwrap();
        cy.process_commit(group, &add.commit).unwrap();
    }
    let bo_leaf = ada.leaf_of_device(group, "device-bo").unwrap();
    let aware = ada.member_supports_bot(group, bo_leaf).unwrap();
    println!(
        "the older core {} 0xF1AB",
        if aware { "lists" } else { "does not list" }
    );
    (ada, bo, cy, aware)
}

/// The seated state, renamed `to`.
fn renamed(to: &str) -> Vec<u8> {
    String::from_utf8(state(SEATED))
        .unwrap()
        .replace("Walk", to)
        .into_bytes()
}

#[test]
fn off_the_current_core_writes_only_what_an_older_core_takes() {
    let group = b"11111111-1111-4111-8111-0000000000b1";
    let (mut ada, mut bo, mut cy, aware) = group_with_bo(group, false);
    let mut bot = bot();
    beside_old_devices(&mut ada, false);
    let added = ada.add_bot_with_meta(group, &bot.generate_key_package().unwrap(), &state(SEATED));
    if !aware {
        // A core from before bots is never put beside a bot with the flag
        // off: the add waits (the sheet's hold), nothing staged.
        assert!(
            matches!(added, Err(new::Error::ExtensionUnsupportedByMember(_))),
            "{added:?}"
        );
        assert!(!ada.has_pending_commit(group).unwrap());
        println!("a core from before bots: the add waited, nothing staged");
        return;
    }
    let bundle = added.expect("every leaf lists 0xF1AB, so the add goes");
    ada.merge_pending_commit(group).unwrap();
    bo.process_commit(group, &bundle.commit)
        .expect("a core that reads bots takes a seat that requires 0xF1AB");
    cy.process_commit(group, &bundle.commit).unwrap();
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    let message = bot.encrypt(group, b"hello").unwrap();
    bo.process_message(group, &message)
        .expect("the older core reads the bot's message");
}

#[test]
fn on_an_older_core_takes_every_commit_where_every_leaf_reads_bots() {
    let group = b"11111111-1111-4111-8111-0000000000b2";
    let (mut ada, mut bo, mut cy, aware) = group_with_bo(group, false);
    if !aware {
        // A core from before bots lacks 0xF1AB itself, so no group it is in
        // has every leaf reading bots: this case does not arise for it, and
        // the next test holds what it does instead.
        println!("skipped: a core from before bots is never in a group where every leaf reads bots");
        return;
    }
    let mut bot = bot();
    beside_old_devices(&mut ada, true);
    beside_old_devices(&mut cy, true);
    let bundle = ada
        .add_bot_with_meta(group, &bot.generate_key_package().unwrap(), &state(SEATED))
        .expect("every leaf lists 0xF1AB");
    ada.merge_pending_commit(group).unwrap();
    bo.process_commit(group, &bundle.commit)
        .expect("on, a group where every leaf reads bots still requires 0xF1AB, so the older core takes the seat");
    cy.process_commit(group, &bundle.commit).unwrap();
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    let message = bot.encrypt(group, b"hello").unwrap();
    bo.process_message(group, &message)
        .expect("the older core reads the bot's message");

    // A member's flag-on rename keeps the requirement: the older core, which
    // a bot on an older SDK carries too, takes it and stays in the group.
    let commit = cy
        .set_group_meta(group, &renamed("Hike"))
        .unwrap();
    cy.merge_pending_commit(group).unwrap();
    bo.process_commit(group, &commit.commit)
        .expect("a flag-on rename in a group where every leaf reads bots is taken");
    ada.process_commit(group, &commit.commit).unwrap();
    bot.process_commit(group, &commit.commit).unwrap();
    let message = cy.encrypt(group, b"after the rename").unwrap();
    bo.process_message(group, &message)
        .expect("the older core is still in the group");
}

#[test]
fn on_beside_a_leaf_without_it_every_older_core_refuses_the_seat() {
    let group = b"11111111-1111-4111-8111-0000000000b3";
    // Bo's own leaf lacks 0xF1AB on a core from before bots; on one that
    // reads bots, a fourth device's does.
    let (_, _, _, aware) = group_with_bo(b"11111111-1111-4111-8111-0000000000bf", false);
    let (mut ada, mut bo, mut cy, _) = group_with_bo(group, aware);
    let mut bot = bot();
    beside_old_devices(&mut ada, true);
    let bundle = ada
        .add_bot_with_meta(group, &bot.generate_key_package().unwrap(), &state(SEATED))
        .expect("on, the current core seats the bot beside the leaf without 0xF1AB");
    ada.merge_pending_commit(group).unwrap();
    cy.process_commit(group, &bundle.commit)
        .expect("the current core takes it");
    bot.join_from_welcome(&bundle.welcome.unwrap())
        .expect("the bot, on the current core, takes its Welcome");

    let refused = bo.process_commit(group, &bundle.commit);
    let why = format!("{refused:?}");
    println!("the older core's answer to the seat: {why}");
    assert!(
        refused.is_err(),
        "an older core took a bot seat without 0xF1AB required: {why}"
    );
    if aware {
        assert!(
            why.contains("BotSeatedWhenDisallowed"),
            "a core that reads bots refuses it as code 28: {why}"
        );
    }
    // Refused, it holds no bot leaf: nothing it sends could reach the bot.
    assert!(bo.leaf_of_device(group, "device-bot").is_err());
    let message = bot.encrypt(group, b"after the add").unwrap();
    assert!(bo.process_message(group, &message).is_err());
}

#[test]
fn on_an_older_core_refuses_a_welcome_into_a_bot_group_without_the_requirement() {
    let group = b"11111111-1111-4111-8111-0000000000b4";
    let mut ada = open!(new, 1, "actor-ada", "device-ada");
    let mut bot = bot();
    ada.create_group(group).unwrap();
    ada.set_group_meta(group, &state("")).unwrap();
    ada.merge_pending_commit(group).unwrap();
    let (_, package) = lagging(5, "actor-lag", "device-lag");
    ada.add_member(group, &package).unwrap();
    ada.merge_pending_commit(group).unwrap();
    beside_old_devices(&mut ada, true);
    let bundle = ada
        .add_bot_with_meta(group, &bot.generate_key_package().unwrap(), &state(SEATED))
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();

    let mut dee = open!(old, 4, "actor-dee", "device-dee");
    let add = ada
        .add_member(group, &dee.generate_key_package().unwrap())
        .expect("the group requires nothing an older leaf lacks");
    ada.merge_pending_commit(group).unwrap();
    bot.process_commit(group, &add.commit).unwrap();
    let refused = dee.join_from_welcome(&add.welcome.unwrap());
    assert!(
        refused.is_err(),
        "an older core joined a bot group that doesn't require 0xF1AB"
    );
}

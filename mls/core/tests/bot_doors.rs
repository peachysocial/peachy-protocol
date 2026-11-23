// SPDX-License-Identifier: MIT
//! THE BOT DOORS, END TO END.
//!
//! `mls/fixtures/rosters.json` (the `bot/` cases) pins the rule each commit
//! is judged by; this file holds that the doors build commits their peers
//! take, through real groups: a bot seated by `add_bot_with_meta` and taken
//! out by `remove_with_meta`, each one commit carrying the group's state and
//! the membership change together (docs/bots.md §The core's bot
//! rules, docs/mls-core.md §Bot doors).

mod support;

use peachy_mls_core::credential::BotClaim;
use peachy_mls_core::{Client, ClientConfig, DenyReason, Error, Incoming, PeachyStorage};
use support::{client, device_seed, held_identity, issuer, leaf_key_at, TestClock, DAY, HOUR, NOW};

const GROUP: &[u8] = b"11111111-1111-4111-8111-111111111111";
const ADA: &str = "actor-ada";
const BO: &str = "actor-bo";
const BOT: &str = "actor-bot";
const BOT_DEVICE: &str = "device-bot";

fn meta_with(extra: &str) -> Vec<u8> {
    format!("{{\"v\":1,\"n\":\"Walk\",\"adm\":[\"{ADA}\"],\"pol\":{{\"bot\":\"adm\"}}{extra}}}")
        .into_bytes()
}

fn entry(by: &str) -> String {
    format!("{{\"a\":\"{BOT}\",\"by\":\"{by}\",\"at\":{NOW},\"o\":\"{BO}\",\"gr\":[]}}")
}

/// The bot's credential: a `pdc3`, the same bytes on every call.
fn bot_token() -> Vec<u8> {
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&device_seed(40));
    issuer()
        .issue_bot(BOT, BOT_DEVICE, &public, NOW - HOUR, NOW + 30 * DAY)
        .expect("the test issuer mints a pdc3")
}

/// A bot client, on [`bot_token`].
fn bot() -> Client {
    let server = issuer();
    let seed = device_seed(40);
    let mut config = ClientConfig::new(bot_token(), seed, server.trusted_keys().expect("keys"))
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held_identity(BOT)));
    config.clock = Some(Box::new(TestClock));
    Client::new(config).expect("a pdc3 builds a client")
}

/// Ada (admin) and Bo, at the same epoch, in a group whose bots are on and
/// added by admins.
fn two() -> (Client, Client) {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bo = client(&server, 2, BO, "device-bo");
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, &meta_with("")).expect("meta");
    ada.merge_pending_commit(GROUP).expect("merge meta");
    let add_bo = ada
        .add_member(GROUP, &bo.generate_key_package().unwrap())
        .expect("add bo");
    ada.merge_pending_commit(GROUP).unwrap();
    bo.join_from_welcome(&add_bo.welcome.unwrap())
        .expect("bo joins");
    (ada, bo)
}

fn seated_meta() -> Vec<u8> {
    meta_with(&format!(
        ",\"bot\":\"member\",\"bots\":[{}],\"bat\":{NOW}",
        entry(ADA)
    ))
}

/// Ada seats the bot; Bo and the bot take it. Returns all three.
fn with_bot() -> (Client, Client, Client) {
    let (mut ada, mut bo) = two();
    let mut bot = bot();
    let bundle = ada
        .add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), &seated_meta())
        .expect("an admin seats a bot");
    ada.merge_pending_commit(GROUP).unwrap();
    assert!(matches!(
        bo.process_commit(GROUP, &bundle.commit),
        Ok(Incoming::Commit(_))
    ));
    bot.join_from_welcome(&bundle.welcome.expect("an add welcomes"))
        .expect("the bot joins");
    (ada, bo, bot)
}

fn bot_leaf(client: &Client) -> u32 {
    client
        .leaf_of_device(GROUP, BOT_DEVICE)
        .expect("the bot's leaf")
}

#[test]
fn an_admin_seats_a_bot_and_everybody_reads_it_as_one() {
    let (ada, bo, bot) = with_bot();
    for reader in [&ada, &bo, &bot] {
        let leaf = bot_leaf(reader);
        assert_eq!(reader.member_bot(GROUP, leaf).unwrap(), Some(BotClaim));
        let ada_leaf = reader.leaf_of_device(GROUP, "device-ada").unwrap();
        assert_eq!(reader.member_bot(GROUP, ada_leaf).unwrap(), None);
        assert_eq!(reader.group_meta(GROUP).unwrap().unwrap(), seated_meta());
    }
}

#[test]
fn every_member_reads_the_bots_credential_as_the_bot_presented_it() {
    // The bot's credential as every member's tree holds it: the very
    // `pdc3` the bot sat down with.
    let (ada, bo, bot) = with_bot();
    assert!(bot_token().starts_with(b"pdc3."));
    for reader in [&ada, &bo, &bot] {
        let leaf = bot_leaf(reader);
        assert_eq!(reader.member_credential(GROUP, leaf).unwrap(), bot_token());
        let ada_leaf = reader.leaf_of_device(GROUP, "device-ada").unwrap();
        let ada_token = reader.member_credential(GROUP, ada_leaf).unwrap();
        assert!(ada_token.starts_with(b"pdc1."), "a person's leaf is a pdc1");
    }
    assert!(matches!(
        ada.member_credential(GROUP, 99),
        Err(Error::NoSuchMember)
    ));
}

#[test]
fn a_person_key_package_is_not_a_bot() {
    let (mut ada, _bo) = two();
    let cy = client(&issuer(), 3, "actor-cy", "device-cy");
    let refused = ada.add_bot_with_meta(GROUP, &cy.generate_key_package().unwrap(), &seated_meta());
    assert!(
        matches!(refused, Err(Error::InvalidArgument(_))),
        "{refused:?}"
    );
    assert!(!ada.has_pending_commit(GROUP).unwrap());
}

#[test]
fn a_member_cannot_seat_a_bot_while_admins_add_them() {
    let (_ada, mut bo) = two();
    let bot = bot();
    let meta = meta_with(&format!(
        ",\"bot\":\"member\",\"bots\":[{}],\"bat\":{NOW}",
        entry(BO)
    ));
    let refused = bo.add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), &meta);
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::BotMetaNeedsAdder))
        ),
        "{refused:?}"
    );
    assert!(!bo.has_pending_commit(GROUP).unwrap());
}

#[test]
fn a_plain_add_of_a_bot_is_refused_by_the_committer() {
    let (mut ada, _bo) = two();
    let bot = bot();
    let refused = ada.add_member(GROUP, &bot.generate_key_package().unwrap());
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::BotSeatedWhenDisallowed))
        ),
        "{refused:?}"
    );
}

/// The Swift, Kotlin and wasm twins' case: Ada, alone with the bot she
/// seated, removes it; its entry goes and `bat` stays.
#[test]
fn the_adder_removes_the_bot_from_a_chat_of_one_person() {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, &meta_with("")).expect("meta");
    ada.merge_pending_commit(GROUP).expect("merge meta");
    let mut bot = bot();
    let seat = ada
        .add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), &seated_meta())
        .expect("an admin seats a bot");
    ada.merge_pending_commit(GROUP).unwrap();
    bot.join_from_welcome(&seat.welcome.expect("an add welcomes"))
        .expect("the bot joins");
    let leaf = bot_leaf(&ada);
    let key = leaf_key_at(&ada, GROUP, leaf);
    let after = meta_with(&format!(",\"bot\":\"member\",\"bat\":{NOW}"));
    let stale = ada.remove_with_meta(GROUP, &[(leaf, vec![0; 32])], &after);
    assert!(matches!(stale, Err(Error::NoSuchMember)), "{stale:?}");
    assert!(!ada.has_pending_commit(GROUP).unwrap());
    ada.remove_with_meta(GROUP, &[(leaf, key)], &after)
        .expect("the adder removes the bot");
    ada.merge_pending_commit(GROUP).unwrap();
    assert_eq!(ada.group_meta(GROUP).unwrap().unwrap(), after);
}

#[test]
fn any_member_removes_the_bot_and_its_entry_together() {
    let (mut ada, mut bo, _bot) = with_bot();
    let leaf = bot_leaf(&bo);
    let key = leaf_key_at(&bo, GROUP, leaf);
    let after = meta_with(&format!(",\"bot\":\"member\",\"bat\":{NOW}"));
    let bundle = bo
        .remove_with_meta(GROUP, &[(leaf, key)], &after)
        .expect("a member removes a bot");
    bo.merge_pending_commit(GROUP).unwrap();
    assert!(matches!(
        ada.process_commit(GROUP, &bundle.commit),
        Ok(Incoming::Commit(_))
    ));
    assert!(
        ada.leaf_of_device(GROUP, BOT_DEVICE).is_err(),
        "the bot's leaf is gone"
    );
    assert_eq!(ada.group_meta(GROUP).unwrap().unwrap(), after);
}

#[test]
fn removing_the_bot_but_keeping_its_entry_is_refused() {
    let (_ada, mut bo, _bot) = with_bot();
    let leaf = bot_leaf(&bo);
    let key = leaf_key_at(&bo, GROUP, leaf);
    let refused = bo.remove_with_meta(GROUP, &[(leaf, key)], &seated_meta());
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::BotEntryMismatch))
        ),
        "{refused:?}"
    );
}

#[test]
fn remove_with_meta_takes_only_bot_leaves() {
    let (mut ada, bo, _bot) = with_bot();
    let leaf = ada.leaf_of_device(GROUP, "device-bo").unwrap();
    let key = leaf_key_at(&bo, GROUP, leaf);
    let refused = ada.remove_with_meta(GROUP, &[(leaf, key)], &seated_meta());
    assert!(
        matches!(refused, Err(Error::InvalidArgument(_))),
        "{refused:?}"
    );
    let stale = ada.remove_with_meta(GROUP, &[(bot_leaf(&ada), vec![0; 32])], &seated_meta());
    assert!(matches!(stale, Err(Error::NoSuchMember)), "{stale:?}");
    assert!(!ada.has_pending_commit(GROUP).unwrap());
}

#[test]
fn a_bot_adds_where_any_member_may_and_never_renames() {
    // 2026-11-16: a bot adds a person under the rules any member adds
    // by, and is never an admin.
    let (mut ada, mut bo, mut bot) = with_bot();
    let renamed = String::from_utf8(seated_meta())
        .unwrap()
        .replace("Walk", "Run");
    let renaming = bot.set_group_meta(GROUP, renamed.as_bytes());
    assert!(
        matches!(
            renaming,
            Err(Error::PolicyRefused(DenyReason::MetaNeedsAdmin))
        ),
        "{renaming:?}"
    );
    // `pol.add` is absent here, so any member adds: so does the bot, and
    // everybody takes it, the person it added included.
    let mut cy = client(&issuer(), 3, "actor-cy", "device-cy");
    let bundle = bot
        .add_member(GROUP, &cy.generate_key_package().unwrap())
        .expect("the bot adds Cy as any member would");
    bot.merge_pending_commit(GROUP).unwrap();
    for member in [&mut ada, &mut bo] {
        assert!(matches!(
            member.process_commit(GROUP, &bundle.commit),
            Ok(Incoming::Commit(_))
        ));
    }
    cy.join_from_welcome(&bundle.welcome.expect("an add welcomes"))
        .expect("Cy takes the bot's Welcome, as a request on Cy's device");
    // Where only admins add, the bot may not: it is never one.
    let admins_add = format!(
        "{{\"v\":1,\"n\":\"Walk\",\"adm\":[\"{ADA}\"],\"pol\":{{\"bot\":\"adm\",\"add\":\"adm\"}},\"bot\":\"member\",\"bots\":[{}],\"bat\":{NOW}}}",
        entry(ADA)
    );
    let update = ada
        .set_group_meta(GROUP, admins_add.as_bytes())
        .expect("the admin keeps adds to admins");
    ada.merge_pending_commit(GROUP).unwrap();
    for member in [&mut bo, &mut bot, &mut cy] {
        assert!(matches!(
            member.process_commit(GROUP, &update.commit),
            Ok(Incoming::Commit(_))
        ));
    }
    let dee = client(&issuer(), 4, "actor-dee", "device-dee");
    assert_eq!(
        refused(bot.add_member(GROUP, &dee.generate_key_package().unwrap())),
        DenyReason::AddNeedsAdmin
    );
}

fn refused<T: std::fmt::Debug>(result: Result<T, Error>) -> DenyReason {
    match result {
        Err(Error::PolicyRefused(reason)) => reason,
        other => panic!("expected a policy refusal, got {other:?}"),
    }
}

/// The meta of a re-add of the bot after its removal, under `at` and `bat`.
fn readd_meta(at: i64, bat: i64) -> Vec<u8> {
    let entry =
        format!("{{\"a\":\"{BOT}\",\"by\":\"{ADA}\",\"at\":{at},\"o\":\"{BO}\",\"gr\":[]}}");
    meta_with(&format!(
        ",\"bot\":\"member\",\"bots\":[{entry}],\"bat\":{bat}"
    ))
}

#[test]
fn a_re_add_needs_a_new_at() {
    // A member's Stay is keyed by the seating's `at`, so a re-add
    // under the old `at` would skip asking them again.
    let (mut ada, mut bo, _bot) = with_bot();
    let leaf = bot_leaf(&bo);
    let key = leaf_key_at(&bo, GROUP, leaf);
    let after = meta_with(&format!(",\"bot\":\"member\",\"bat\":{NOW}"));
    let removal = bo.remove_with_meta(GROUP, &[(leaf, key)], &after).unwrap();
    bo.merge_pending_commit(GROUP).unwrap();
    ada.process_commit(GROUP, &removal.commit).unwrap();

    let mut again = bot();
    let package = again.generate_key_package().unwrap();
    assert_eq!(
        refused(ada.add_bot_with_meta(GROUP, &package, &readd_meta(NOW, NOW))),
        DenyReason::BotEntryMismatch,
        "the old seating's `at`"
    );
    assert!(!ada.has_pending_commit(GROUP).unwrap());
    let bundle = ada
        .add_bot_with_meta(GROUP, &package, &readd_meta(NOW + 60, NOW + 60))
        .expect("a new seating, under a new `at`");
    ada.merge_pending_commit(GROUP).unwrap();
    assert!(matches!(
        bo.process_commit(GROUP, &bundle.commit),
        Ok(Incoming::Commit(_))
    ));
    again
        .join_from_welcome(&bundle.welcome.unwrap())
        .expect("the bot joins its new seating");
}

#[test]
fn removing_the_bot_cannot_drop_bat() {
    let (_ada, mut bo, _bot) = with_bot();
    let leaf = bot_leaf(&bo);
    let key = leaf_key_at(&bo, GROUP, leaf);
    let refused_removal =
        bo.remove_with_meta(GROUP, &[(leaf, key)], &meta_with(",\"bot\":\"member\""));
    assert_eq!(refused(refused_removal), DenyReason::BotMetaNeedsAdder);
}

#[test]
fn a_bot_is_never_seated_in_a_chat_of_two_people_labeled_a_bot_dm() {
    // `bot: "dm"` makes every member's device send without holding,
    // so it seats a bot only beside exactly one person.
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bo = client(&server, 2, BO, "device-bo");
    let dm = format!("{{\"v\":1,\"dm\":true,\"adm\":[\"{ADA}\",\"{BO}\"],\"bot\":\"dm\"}}");
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(GROUP, dm.as_bytes()).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    let add_bo = ada
        .add_member(GROUP, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bo.join_from_welcome(&add_bo.welcome.unwrap()).unwrap();

    let bot = bot();
    let seat = format!(
        "{{\"v\":1,\"dm\":true,\"adm\":[\"{ADA}\",\"{BO}\"],\"bot\":\"dm\",\"bots\":[{}],\"bat\":{NOW}}}",
        entry(ADA)
    );
    assert_eq!(
        refused(ada.add_bot_with_meta(
            GROUP,
            &bot.generate_key_package().unwrap(),
            seat.as_bytes()
        )),
        DenyReason::BotSeatedWhenDisallowed
    );
    assert!(!ada.has_pending_commit(GROUP).unwrap());
}

#[test]
fn a_person_to_bot_chat_seats_its_bot_and_takes_no_second_person() {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bo = client(&server, 2, BO, "device-bo");
    let dm = format!("{{\"v\":1,\"dm\":true,\"adm\":[\"{ADA}\"],\"bot\":\"dm\"}}");
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(GROUP, dm.as_bytes()).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    let mut bot = bot();
    let seat = format!(
        "{{\"v\":1,\"dm\":true,\"adm\":[\"{ADA}\"],\"bot\":\"dm\",\"bots\":[{}],\"bat\":{NOW}}}",
        entry(ADA)
    );
    let bundle = ada
        .add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), seat.as_bytes())
        .expect("the person seats the bot in their chat with it");
    ada.merge_pending_commit(GROUP).unwrap();
    bot.join_from_welcome(&bundle.welcome.unwrap())
        .expect("the bot joins");

    assert_eq!(
        refused(ada.add_member(GROUP, &bo.generate_key_package().unwrap())),
        DenyReason::BotSeatedWhenDisallowed,
        "a second person"
    );
    // A modified client's add of a second person: the bot itself refuses it.
    let forged = ada
        .forge_commit(GROUP, &[], &[&bo.generate_key_package().unwrap()])
        .unwrap();
    assert_eq!(
        refused(bot.process_commit(GROUP, &forged.commit)),
        DenyReason::BotSeatedWhenDisallowed
    );
    // And the second person's own device refuses the seat.
    assert_eq!(
        refused(bo.join_from_welcome(&forged.welcome.unwrap())),
        DenyReason::BotSeatedWhenDisallowed
    );
}

/// The state of a person-to-bot chat the bot founded with `person`, the
/// person its one admin and the bot's own entry `by` the bot.
fn bot_founded_dm(admin: &str) -> Vec<u8> {
    format!(
        "{{\"v\":1,\"dm\":true,\"adm\":[\"{admin}\"],\"bot\":\"dm\",\"bots\":[{}],\"bat\":{NOW}}}",
        entry(BOT)
    )
    .into_bytes()
}

#[test]
fn a_bot_founds_its_own_chat_with_a_person() {
    // 2026-11-16: a bot writes first as a person does. It founds its
    // person-to-bot chat in one commit that sets the chat's state and seats
    // the person; the person's core takes the Welcome (their device files it
    // as a message request).
    let server = issuer();
    let mut bo = client(&server, 2, BO, "device-bo");
    let mut bot = bot();
    const OTHER: &[u8] = b"22222222-2222-4222-8222-222222222222";
    bot.create_group(OTHER).unwrap();
    // A plain add, with no state, is no founding of its own chat.
    assert_eq!(
        refused(bot.add_member(OTHER, &bo.generate_key_package().unwrap())),
        DenyReason::AddNeedsAdmin
    );
    // Nor is one naming the bot the admin: a bot is never one.
    let own = bot.generate_key_package().unwrap();
    let theirs = bo.generate_key_package().unwrap();
    assert_eq!(
        refused(bot.found_bot_dm(OTHER, &[theirs], &own, &bot_founded_dm(BOT))),
        DenyReason::AddNeedsAdmin
    );
    let meta = bot_founded_dm(BO);
    let own = bot.generate_key_package().unwrap();
    let theirs = bo.generate_key_package().unwrap();
    let bundle = bot
        .found_bot_dm(OTHER, &[theirs], &own, &meta)
        .expect("the bot founds its chat with Bo");
    bot.merge_pending_commit(OTHER).unwrap();
    bo.join_from_welcome(&bundle.welcome.expect("a founding welcomes"))
        .expect("Bo takes the bot's Welcome");
    assert_eq!(bo.group_meta(OTHER).unwrap().unwrap(), meta);
    assert_eq!(bo.epoch(OTHER).unwrap(), bot.epoch(OTHER).unwrap());
}

#[test]
fn a_welcome_from_a_bot_into_a_group_with_no_state_is_refused() {
    // A modified bot client seats Bo with no state at all: its leaf sits in
    // no chat that seats bots, and Bo's own core refuses the seat.
    let server = issuer();
    let mut bo = client(&server, 2, BO, "device-bo");
    let mut bot = bot();
    const OTHER: &[u8] = b"22222222-2222-4222-8222-222222222222";
    bot.create_group(OTHER).unwrap();
    let forged = bot
        .forge_commit(OTHER, &[], &[&bo.generate_key_package().unwrap()])
        .unwrap();
    assert_eq!(
        refused(bo.join_from_welcome(&forged.welcome.unwrap())),
        DenyReason::BotSeatedWhenDisallowed
    );
    assert!(bo.epoch(OTHER).is_err(), "Bo holds no such group");
}

#[test]
fn a_welcome_into_a_tree_seating_an_unnamed_bot_is_refused() {
    // The joiner judges the tree it is joining as a commit is judged.
    let (mut ada, _bo) = two();
    let bot = bot();
    let mut cy = client(&issuer(), 3, "actor-cy", "device-cy");
    let forged = ada
        .forge_commit(
            GROUP,
            &[],
            &[
                &bot.generate_key_package().unwrap(),
                &cy.generate_key_package().unwrap(),
            ],
        )
        .unwrap();
    assert_eq!(
        refused(cy.join_from_welcome(&forged.welcome.unwrap())),
        DenyReason::BotSeatedWhenDisallowed
    );
}

// WHO COMMITTED A REFUSED COMMIT (`Client::refused_committer`;
// docs/bots.md §Stopping a bot). The core names the rule a refused
// commit broke and, beside it, the leaf that committed it and whether that
// leaf is a bot's: a member's device stops a bot only for the bot's own
// refused commit, never for a person's.

#[test]
fn a_persons_refused_commit_names_the_person_not_a_bot() {
    // A plain member's modified client removes the admin, as a bot removing
    // someone would: refused under the same rule (`remove_needs_admin`).
    let (mut ada, mut bo, mut bot) = with_bot();
    let ada_leaf = bo.leaf_of_device(GROUP, "device-ada").unwrap();
    let forged = bo.forge_commit(GROUP, &[ada_leaf], &[]).unwrap();
    for member in [&mut ada, &mut bot] {
        assert_eq!(
            refused(member.process_commit(GROUP, &forged.commit)),
            DenyReason::RemoveNeedsAdmin
        );
        let committer = member
            .refused_committer(GROUP, &forged.commit)
            .expect("a refused commit that opened names its committer");
        assert_eq!(
            committer.leaf_index,
            member.leaf_of_device(GROUP, "device-bo").unwrap()
        );
        assert_eq!(committer.bot, None, "a person's leaf");
        assert!(!committer.is_bot());
    }
}

#[test]
fn a_bots_refused_commit_names_the_bot() {
    // A modified bot client removes the admin: never a bot's to do.
    let (mut ada, mut bo, mut bot) = with_bot();
    let ada_leaf = bot.leaf_of_device(GROUP, "device-ada").unwrap();
    let forged = bot.forge_commit(GROUP, &[ada_leaf], &[]).unwrap();
    for member in [&mut ada, &mut bo] {
        assert_eq!(
            refused(member.process_commit(GROUP, &forged.commit)),
            DenyReason::RemoveNeedsAdmin
        );
        let committer = member
            .refused_committer(GROUP, &forged.commit)
            .expect("the bot's refused commit names it");
        assert_eq!(committer.leaf_index, bot_leaf(member));
        assert_eq!(committer.bot.as_deref(), Some(BOT));
        assert!(committer.is_bot());
    }
}

#[test]
fn only_the_refused_commit_that_opened_names_a_committer() {
    let (mut ada, mut bo, mut bot) = with_bot();
    let bo_leaf = bot.leaf_of_device(GROUP, "device-bo").unwrap();
    let forged = bot.forge_commit(GROUP, &[bo_leaf], &[]).unwrap();
    // Nothing refused yet.
    assert_eq!(ada.refused_committer(GROUP, &forged.commit), None);
    // Bytes that do not open name nobody: their framing is anyone's to write.
    let mut tampered = forged.commit.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(ada.process_commit(GROUP, &tampered).is_err());
    assert_eq!(ada.refused_committer(GROUP, &tampered), None);
    // The real refusal names the bot, only for its own bytes and its own
    // group.
    assert!(ada.process_commit(GROUP, &forged.commit).is_err());
    assert!(ada.refused_committer(GROUP, &forged.commit).is_some());
    assert_eq!(ada.refused_committer(GROUP, &tampered), None);
    assert_eq!(
        ada.refused_committer(b"another-group", &forged.commit),
        None
    );
    // A commit the door takes clears it.
    let update = bo.self_update(GROUP).expect("bo renews");
    bo.merge_pending_commit(GROUP).unwrap();
    assert!(matches!(
        ada.process_commit(GROUP, &update.commit),
        Ok(Incoming::Commit(_))
    ));
    assert_eq!(ada.refused_committer(GROUP, &forged.commit), None);
}

/// A `peopleOnly` capability (0xF1AE, `peachy_posting`) asks people's leaves
/// only: a seated bot, whose device runs none of the community readers, does
/// not make the group look as if somebody must update. Any other capability
/// (0xF1AC, `peachy_probe`) still asks every leaf, the bot's included.
#[test]
fn a_seated_bot_is_not_asked_for_a_people_only_capability() {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bo = client(&server, 2, BO, "device-bo");
    for person in [&mut ada, &mut bo] {
        person
            .declare_app_capabilities(&[0xF1AC, 0xF1AE])
            .expect("both are advertised app capabilities");
    }
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, &meta_with("")).expect("meta");
    ada.merge_pending_commit(GROUP).expect("merge meta");
    let add_bo = ada
        .add_member(GROUP, &bo.generate_key_package().unwrap())
        .expect("add bo");
    ada.merge_pending_commit(GROUP).unwrap();
    bo.join_from_welcome(&add_bo.welcome.unwrap())
        .expect("bo joins");
    assert!(ada.group_supports(GROUP, 0xF1AE).unwrap());
    assert!(ada.group_supports(GROUP, 0xF1AC).unwrap());

    let bot = bot();
    let bundle = ada
        .add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), &seated_meta())
        .expect("an admin seats a bot");
    ada.merge_pending_commit(GROUP).unwrap();
    bo.process_commit(GROUP, &bundle.commit)
        .expect("bo takes the seat");

    for reader in [&ada, &bo] {
        assert!(
            reader.group_supports(GROUP, 0xF1AE).unwrap(),
            "the bot's leaf is not asked for a peopleOnly capability"
        );
        assert!(
            !reader.group_supports(GROUP, 0xF1AC).unwrap(),
            "every other capability still asks the bot's leaf"
        );
    }
}

/// A bot is taken out with `remove_with_meta`, which deletes its `bots`
/// entry in the same commit; the person door refuses it, with nothing staged.
#[test]
fn removing_a_person_refuses_a_bot() {
    let (mut ada, _bo, _bot) = with_bot();
    let refused = ada.remove_person(GROUP, BOT);
    assert!(
        matches!(refused, Err(Error::InvalidArgument(_))),
        "{refused:?}"
    );
    assert!(!ada.has_pending_commit(GROUP).unwrap());
}

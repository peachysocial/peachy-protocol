// SPDX-License-Identifier: MIT
//! A DEVICE BACK IN BY ITSELF, AND WHEN IT COUNTS
//! (docs/delivery.md §A device back in by itself).
//!
//! A device that lost its copy of a governed group asks, and any member's
//! answer at the head seats it at once, own-scope and unstamped. On one
//! person's word the copy is UNCONFIRMED: it stamps nothing, adds no device
//! of its own and confirms nobody, until enough of the people its own
//! account's records name (one in a group of two, else two) confirm it, by
//! a settled answer at the context it joined or by a confirm frame sent in
//! the group. A settled copy that cannot follow the head is held, not
//! forgotten, and is replaced only on as many people's word. Two people who
//! wait below a wedged head bring a returning admin back by a stamped
//! rewind. Every rule here runs through a delivery service that checks
//! stamps and own-scope commits the way the server does.

#![cfg(feature = "test-forgery")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use peachy_mls_core::envelope::group_handle;
use peachy_mls_core::group_meta::authority;
use peachy_mls_core::issuer::TestIssuer;
use peachy_mls_core::rejoin::{
    resync_jitter, RESYNC_ASK_EVERY_MS, RESYNC_ASK_MIN_MS, RESYNC_RETRY_BASE_MS,
    RESYNC_RETRY_CAP_MS, RESYNC_RETRY_STEPS,
};
use peachy_mls_core::stamps::{
    governance_step, set_digest, stamp_message, stamp_verifies, GovernanceStep, StepFacts,
};
use peachy_mls_core::{
    account_identity_public_key, Client, ClientConfig, CommitBundle, DenyReason, Error,
    HeadReadKind, HeadReading, Incoming, MemoryKv, PeachyStorage, RecoveryStep, ResyncJoin,
    RESYNC_CONFIRM_WIRE,
};
use serde_json::{json, Value};
use support::{
    client, client_on, device_seed, head_of, held_identity, issuer, join_at_head, TestClock, DAY,
    HOUR, NOW,
};

const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";
const MAL: &str = "dddddddd-0000-4000-8000-000000000000";
const BOT: &str = "eeeeeeee-0000-4000-8000-000000000000";

const G: &[u8] = b"8e1d6f0a-2b3c-4d5e-8f60-718293a4b5c6";
const G2: &[u8] = b"9e1d6f0a-2b3c-4d5e-8f60-718293a4b5c7";

/// The clock the resync doors are told, in unix milliseconds.
const NOW_MS: u64 = NOW as u64 * 1_000;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;

/// The delivery service's head for G, as in `admin_takeover.rs`: a handle
/// with a set takes a commit stamped by one of its keys, or one marked
/// own-scope; a stamped commit may rewind the head over own-scope commits
/// alone.
struct Server {
    handle: [u8; 32],
    epoch: u64,
    set: Option<Vec<[u8; 32]>>,
    own: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum Refused {
    Stale,
    NeedsStamp,
    NoRewind,
}

impl Server {
    fn new(group: &[u8], epoch: u64) -> Self {
        Self {
            handle: group_handle(group).unwrap(),
            epoch,
            set: None,
            own: Vec::new(),
        }
    }

    fn submit_own(&mut self, built_in: u64) -> Result<(), Refused> {
        if built_in != self.epoch {
            return Err(Refused::Stale);
        }
        self.epoch += 1;
        if self.set.is_some() {
            self.own.push(self.epoch);
        }
        Ok(())
    }

    fn rewind(
        &mut self,
        built_in: u64,
        commit: &[u8],
        stamp: Option<&[u8]>,
    ) -> Result<(), Refused> {
        let Some(set) = &self.set else {
            return Err(Refused::NeedsStamp);
        };
        let message = stamp_message(&self.handle, built_in, commit, None);
        if !stamp.is_some_and(|s| stamp_verifies(set, &message, s)) {
            return Err(Refused::NeedsStamp);
        }
        if built_in >= self.epoch || !(built_in + 1..=self.epoch).all(|e| self.own.contains(&e)) {
            return Err(Refused::NoRewind);
        }
        self.own.retain(|e| *e <= built_in);
        self.epoch = built_in + 1;
        Ok(())
    }

    fn submit(
        &mut self,
        built_in: u64,
        commit: &[u8],
        stamp: Option<&[u8]>,
        new_set: Option<Vec<[u8; 32]>>,
    ) -> Result<(), Refused> {
        if built_in != self.epoch {
            return Err(Refused::Stale);
        }
        let mut sorted = new_set.clone();
        if let Some(keys) = sorted.as_mut() {
            keys.sort_unstable();
        }
        let message = stamp_message(&self.handle, built_in, commit, sorted.as_deref());
        let signers = match (&self.set, &sorted) {
            (Some(set), _) => Some(set.clone()),
            (None, Some(next)) => Some(next.clone()),
            (None, None) => None,
        };
        if let Some(signers) = signers {
            if !stamp.is_some_and(|s| stamp_verifies(&signers, &message, s)) {
                return Err(Refused::NeedsStamp);
            }
        }
        if let Some(next) = sorted {
            self.set = Some(next);
        }
        self.epoch += 1;
        Ok(())
    }

    /// A resync join, the way its client submits it.
    fn take(&mut self, join: &ResyncJoin) -> Result<(), Refused> {
        let stamp = join.stamp.stamp.as_ref().map(|s| s.as_slice());
        if join.rewind {
            self.rewind(join.epoch, &join.commit, stamp)
        } else if join.stamp.own {
            self.submit_own(join.epoch)
        } else {
            self.submit(join.epoch, &join.commit, stamp, None)
        }
    }
}

/// `committer` submits its staged commit with the stamp its core writes,
/// then merges it, or clears it on a refusal.
fn send(
    server: &mut Server,
    committer: &mut Client,
    group: &[u8],
    bundle: &CommitBundle,
) -> Result<(), Refused> {
    let stamp = committer.commit_stamp(group, &bundle.commit).unwrap();
    let sent = if stamp.own {
        server.submit_own(bundle.epoch - 1)
    } else {
        server.submit(
            bundle.epoch - 1,
            &bundle.commit,
            stamp.stamp.as_ref().map(|s| s.as_slice()),
            stamp.set,
        )
    };
    match sent {
        Ok(()) => {
            committer.merge_pending_commit(group).unwrap();
        }
        Err(_) => committer.clear_pending_commit(group).unwrap(),
    }
    sent
}

fn state(admins: &[&str], stk: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1,
        "n": "Hikers",
        "adm": admins,
        "pol": {"meta": "adm", "rm": "adm"},
        "stk": stk,
    }))
    .unwrap()
}

fn meta_of(client: &Client, group: &[u8]) -> Value {
    serde_json::from_slice(&client.group_meta(group).unwrap().unwrap()).unwrap()
}

fn leaf_key(client: &Client, group: &[u8], leaf: u32) -> Vec<u8> {
    client
        .roster(group)
        .unwrap()
        .into_iter()
        .find(|entry| entry.leaf_index == leaf)
        .unwrap()
        .leaf_key
}

fn seat(server: &mut Server, adder: &mut Client, joiner: &mut Client, others: &mut [&mut Client]) {
    let add = adder
        .add_member(G, &joiner.generate_key_package().unwrap())
        .unwrap();
    send(server, adder, G, &add).expect("an admin's add is stamped");
    for other in others.iter_mut() {
        other.process_commit(G, &add.commit).unwrap();
    }
    joiner.join_from_welcome(&add.welcome.unwrap()).unwrap();
}

/// Ada founds G, governed, its sole admin; she seats each of `members` in
/// turn, and every device seated takes each later add.
fn founded(keys: &TestIssuer, members: &mut [&mut Client]) -> (Server, Client) {
    founded_by(keys, &[ADA], members)
}

/// [`founded`], with `admins` in `adm` (only Ada's stamp key named).
fn founded_by(keys: &TestIssuer, admins: &[&str], members: &mut [&mut Client]) -> (Server, Client) {
    let mut ada = client(keys, 1, ADA, "device-ada");
    ada.create_group(G).unwrap();
    let mut server = Server::new(G, ada.epoch(G).unwrap());
    let stk = vec![ada.stamp_key_entry(G).unwrap().to_json()];
    let founding = ada.set_group_meta(G, &state(admins, &stk)).unwrap();
    send(&mut server, &mut ada, G, &founding).unwrap();
    assert!(server.set.is_some());
    for i in 0..members.len() {
        let (before, rest) = members.split_at_mut(i);
        let joiner = &mut *rest[0];
        let mut others: Vec<&mut Client> = before.iter_mut().map(|c| &mut **c).collect();
        seat(&mut server, &mut ada, joiner, &mut others);
    }
    (server, ada)
}

/// Ada, Bo, Cy and Mallory in G, governed, Ada its sole admin.
fn world(keys: &TestIssuer) -> (Server, Client, Client, Client, Client) {
    world_by(keys, &[ADA])
}

/// [`world`], with `admins` in `adm`.
fn world_by(keys: &TestIssuer, admins: &[&str]) -> (Server, Client, Client, Client, Client) {
    let mut bo = client(keys, 2, BO, "device-bo");
    let mut cy = client(keys, 3, CY, "device-cy");
    let mut mal = client(keys, 4, MAL, "device-mal");
    let (server, ada) = founded_by(keys, admins, &mut [&mut bo, &mut cy, &mut mal]);
    (server, ada, bo, cy, mal)
}

fn people(list: &[&str]) -> Vec<String> {
    list.iter().map(|p| (*p).to_owned()).collect()
}

fn offer(joiner: &mut Client, answer: &[u8]) -> Value {
    serde_json::from_str(&joiner.resync_offer(G, answer, NOW_MS).unwrap()).unwrap()
}

/// `joiner` takes G back by resync: its record names `named`, it is
/// offered every one of `answers`, and asks to join told `head`.
fn rejoin(
    joiner: &mut Client,
    named: &[&str],
    answers: &[&[u8]],
    head: (u64, [u8; 32]),
) -> Option<ResyncJoin> {
    joiner.resync_want(G, &people(named)).unwrap();
    for answer in answers {
        joiner.resync_offer(G, answer, NOW_MS).unwrap();
    }
    joiner.resync_join(G, head.0, &head.1, NOW_MS).unwrap()
}

/// The server takes `join`, and every device in `others` takes its commit.
fn land(server: &mut Server, join: &ResyncJoin, others: &mut [&mut Client]) {
    server.take(join).expect("the server takes the join");
    for other in others.iter_mut() {
        let opened = other
            .open_envelope(&join.commit)
            .unwrap()
            .expect("a G envelope");
        other.process_commit(G, &opened.inner).unwrap();
    }
}

/// `from` sends `to`'s device `device` the confirm frame its core writes,
/// and `to` takes it.
fn confirm(from: &mut Client, device: &str, to: &mut Client) {
    let wire = from
        .resync_confirm(G, device)
        .unwrap()
        .expect("a settled device confirms");
    assert_eq!(wire, RESYNC_CONFIRM_WIRE);
    deliver(from, wire.as_bytes(), to);
}

/// `from` seals `plaintext` in G and `to` opens it as an application
/// message.
fn deliver(from: &mut Client, plaintext: &[u8], to: &mut Client) {
    let sealed = from.encrypt(G, plaintext).unwrap();
    assert!(matches!(
        to.process_message(G, &sealed).unwrap(),
        Incoming::Application { .. }
    ));
}

fn status(client: &Client) -> String {
    client.resync_status(G).unwrap()
}

fn asks_due(client: &mut Client, now_ms: u64) -> Value {
    serde_json::from_str(&client.resync_asks_due(now_ms).unwrap()).unwrap()
}

/// The retry ladder's wait after `retries` failures, as `device` jitters it
/// in G: 30 s doubling to an hour, stretched by up to a quarter, then 20 h.
fn ladder_step(device: &str, retries: u8) -> u64 {
    if retries > RESYNC_RETRY_STEPS {
        return RESYNC_ASK_EVERY_MS;
    }
    let step = (RESYNC_RETRY_BASE_MS << (retries - 1)).min(RESYNC_RETRY_CAP_MS);
    step + step * u64::from(resync_jitter(G, device, retries)) / 1000
}

/// What `client`'s core says its step is in G, an admin of the community.
fn step(client: &Client, server: &Server) -> GovernanceStep {
    let own = client.governance_facts(G).unwrap();
    let facts = StepFacts {
        local_epoch: client.epoch(G).unwrap(),
        head_epoch: Some(server.epoch),
        community_admin: true,
        commits: own["commitsHere"].as_bool().unwrap(),
        key_on_leaf: own["keyOnLeaf"].as_bool().unwrap(),
        committers: serde_json::from_value(own["committers"].clone()).unwrap(),
        unconfirmed: own["unconfirmed"].as_bool().unwrap(),
        founded_at: None,
        now: None,
    };
    let digest = server.set.as_deref().map(set_digest);
    governance_step(
        ADA,
        &meta_of(client, G),
        digest.as_ref().map(|d| d.as_slice()),
        false,
        &facts,
    )
}

/// Ada's new phone, seated on `answerer`'s answer alone at the head, its
/// records naming `named`: landed, and taken by every device in `others`.
fn seated_on_one(
    server: &mut Server,
    phone: &mut Client,
    named: &[&str],
    answerer: &mut Client,
    others: &mut [&mut Client],
) -> ResyncJoin {
    let package = phone.generate_key_package().unwrap();
    let answer = answerer.resync_answer(G, &package).unwrap();
    let head = head_of(answerer, G);
    let join = rejoin(phone, named, &[&answer], head).expect("a join at the head");
    assert!(join.stamp.own && join.stamp.stamp.is_none() && !join.rewind);
    land(server, &join, &mut [answerer]);
    land_again(&join, others);
    join
}

/// Every device in `others` takes `join`'s commit (already on the server).
fn land_again(join: &ResyncJoin, others: &mut [&mut Client]) {
    for other in others.iter_mut() {
        let opened = other
            .open_envelope(&join.commit)
            .unwrap()
            .expect("a G envelope");
        other.process_commit(G, &opened.inner).unwrap();
    }
}

/// Mallory wedges G: a forged own-scope removal of Bo, which the server
/// takes and every honest device refuses, waiting at the epoch below.
/// Answers that epoch.
fn wedge(server: &mut Server, mal: &mut Client, honest: &mut [&mut Client]) -> u64 {
    let epoch = server.epoch;
    let bo_leaf = mal.leaf_of_device(G, "device-bo").unwrap();
    let forged = mal.forge_commit(G, &[bo_leaf], &[]).unwrap();
    server.submit_own(epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    for device in honest.iter_mut() {
        assert!(device.process_commit(G, &forged.commit).is_err());
        assert_eq!(device.epoch(G).unwrap(), epoch);
    }
    epoch
}

// ---- Confirmation ---------------------------------------------------------

/// A SOLE ADMIN SEATED ON ONE ANSWER: Ada's new phone joins on Bo's answer
/// and is unconfirmed; it renews its own leaf meanwhile, own-scope. Cy's
/// device confirms it epochs later, by a confirm frame; from then on it
/// commits as the admin, stamped.
#[test]
fn a_sole_admin_seated_on_one_answer_is_settled_when_a_second_person_confirms_later() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let join = seated_on_one(
        &mut server,
        &mut phone,
        &[BO, CY, MAL],
        &mut bo,
        &mut [&mut cy, &mut mal],
    );
    assert!(!join.settled);
    assert_eq!(status(&phone), "unconfirmed");
    assert!(!phone.commits_here(G).unwrap());
    assert_eq!(
        phone.governance_facts(G).unwrap()["unconfirmed"],
        json!(true)
    );
    assert_eq!(step(&phone, &server), GovernanceStep::Confirming);
    // An unconfirmed device confirms nobody.
    assert!(phone.resync_confirm(G, "device-bo").unwrap().is_none());

    for _ in 0..2 {
        let renewal = phone.self_update(G).unwrap();
        assert!(phone.commit_stamp(G, &renewal.commit).unwrap().own);
        send(&mut server, &mut phone, G, &renewal).unwrap();
        for device in [&mut bo, &mut cy, &mut mal] {
            device.process_commit(G, &renewal.commit).unwrap();
        }
    }
    assert_eq!(status(&phone), "unconfirmed");

    confirm(&mut cy, "device-ada-2", &mut phone);
    assert_eq!(status(&phone), "none");
    assert!(phone.commits_here(G).unwrap());
    assert_eq!(
        phone.governance_facts(G).unwrap()["unconfirmed"],
        json!(false)
    );
    let mut next = meta_of(&phone, G);
    next["n"] = json!("Hikers again");
    let rename = phone
        .set_group_meta(G, &serde_json::to_vec(&next).unwrap())
        .unwrap();
    let stamp = phone.commit_stamp(G, &rename.commit).unwrap();
    assert!(
        !stamp.own && stamp.stamp.is_some(),
        "the next commit is stamped"
    );
    send(&mut server, &mut phone, G, &rename).unwrap();
}

/// Two people answered at once: the first seats the device, the second,
/// at the same context, confirms it a moment later.
#[test]
fn the_second_at_once_answer_confirms_after_the_join() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut phone, &[BO, CY, MAL], &[&from_bo], head_of(&bo, G)).unwrap();
    assert!(!join.settled);
    land(&mut server, &join, &mut [&mut bo, &mut cy, &mut mal]);
    let confirmed = offer(&mut phone, &from_cy);
    assert_eq!(confirmed["step"], json!("confirmed"));
    assert_eq!(confirmed["settled"], json!(true));
    assert!(phone.commits_here(G).unwrap());
}

/// Ada's records name only Bo: Need is one, and Bo's settled answer both
/// seats and confirms her phone.
#[test]
fn a_group_of_two_settles_on_the_one_other_person() {
    let keys = issuer();
    let mut bo = client(&keys, 2, BO, "device-bo");
    let (mut server, ada) = founded(&keys, &mut [&mut bo]);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let join = seated_on_one(&mut server, &mut phone, &[BO], &mut bo, &mut []);
    assert!(join.settled);
    assert_eq!(status(&phone), "none");
    assert!(phone.commits_here(G).unwrap());
}

/// Ada's records name Bo and Cy, and the answer's tree holds Bo alone: the
/// count comes from her records, never the tree, so one answer is not
/// enough.
#[test]
fn a_tree_of_two_does_not_make_a_group_of_two() {
    let keys = issuer();
    let mut bo = client(&keys, 2, BO, "device-bo");
    let (mut server, ada) = founded(&keys, &mut [&mut bo]);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let join = seated_on_one(&mut server, &mut phone, &[BO, CY], &mut bo, &mut []);
    assert!(!join.settled);
    // Bo again is still one person.
    confirm(&mut bo, "device-ada-2", &mut phone);
    assert_eq!(status(&phone), "unconfirmed");
    assert!(!phone.commits_here(G).unwrap());
    assert_eq!(
        phone.governance_facts(G).unwrap()["confirmWith"],
        Value::Null,
        "two people are needed, so no one person is named"
    );
}

/// Mallory, a member Ada's records do not name, confirms nothing, by answer
/// or by frame; Cy, whom they name, does.
#[test]
fn an_account_the_records_do_not_name_confirms_nothing() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    assert!(phone.resync_want(G, &people(&[BO, CY])).unwrap());
    assert_eq!(offer(&mut phone, &from_mal)["step"], json!("ignored"));
    let head = head_of(&bo, G);
    assert!(phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .is_none());
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("kept"));
    let join = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .unwrap();
    land(&mut server, &join, &mut [&mut bo, &mut cy, &mut mal]);
    assert_eq!(offer(&mut phone, &from_mal)["step"], json!("ignored"));
    confirm(&mut mal, "device-ada-2", &mut phone);
    assert_eq!(status(&phone), "unconfirmed");
    confirm(&mut cy, "device-ada-2", &mut phone);
    assert_eq!(status(&phone), "none");
}

/// Bo's laptop, itself unconfirmed, answers with the settled bit clear: its
/// answer seats a device but confirms nobody, and it sends no frame.
#[test]
fn an_unconfirmed_devices_answer_and_frame_confirm_nobody() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    seated_on_one(
        &mut server,
        &mut laptop,
        &[ADA, CY, MAL],
        &mut cy,
        &mut [&mut bo, &mut mal],
    );
    assert_eq!(status(&laptop), "unconfirmed");

    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_laptop = laptop.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    // On the laptop's answer alone the phone joins, confirmed by nobody.
    let join = rejoin(&mut phone, &[BO, CY, MAL], &[&from_laptop], head_of(&cy, G)).unwrap();
    assert!(!join.settled);
    land(
        &mut server,
        &join,
        &mut [&mut laptop, &mut bo, &mut cy, &mut mal],
    );
    assert_eq!(offer(&mut phone, &from_laptop)["step"], json!("ignored"));
    assert!(laptop.resync_confirm(G, "device-ada-2").unwrap().is_none());
    // Cy's settled answer at the same context counts once: one of two.
    assert_eq!(offer(&mut phone, &from_cy)["settled"], json!(false));
    assert_eq!(status(&phone), "unconfirmed");
}

/// An unconfirmed device adds no device of its account: that one comes in
/// by its own resync.
#[test]
fn an_unconfirmed_device_adds_no_device_of_its_own() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    seated_on_one(
        &mut server,
        &mut phone,
        &[BO, CY, MAL],
        &mut bo,
        &mut [&mut cy, &mut mal],
    );
    let tablet = client(&keys, 6, ADA, "device-ada-3");
    assert!(matches!(
        phone.add_member(G, &tablet.generate_key_package().unwrap()),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
}

/// A bot's frame and a frame from this account's other device confirm
/// nothing, and a bot's core writes none.
#[test]
fn a_bot_or_this_account_confirms_nothing() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let mut bot = bot_client(&keys);
    let mut with_bot = meta_of(&ada, G);
    with_bot["bot"] = json!("member");
    with_bot["bots"] = json!([{"a": BOT, "by": ADA, "at": NOW, "o": BO, "gr": ["post"]}]);
    with_bot["bat"] = json!(NOW);
    with_bot["pol"]["bot"] = json!("adm");
    let seated = ada
        .add_bot_with_meta(
            G,
            &bot.generate_key_package().unwrap(),
            &serde_json::to_vec(&with_bot).unwrap(),
        )
        .unwrap();
    send(&mut server, &mut ada, G, &seated).unwrap();
    for other in [&mut bo, &mut cy, &mut mal] {
        other.process_commit(G, &seated.commit).unwrap();
    }
    bot.join_from_welcome(&seated.welcome.unwrap()).unwrap();

    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    seated_on_one(
        &mut server,
        &mut phone,
        &[BO, CY, MAL, BOT],
        &mut bo,
        &mut [&mut ada, &mut cy, &mut mal, &mut bot],
    );
    assert!(bot.resync_confirm(G, "device-ada-2").unwrap().is_none());
    deliver(&mut bot, RESYNC_CONFIRM_WIRE.as_bytes(), &mut phone);
    assert_eq!(status(&phone), "unconfirmed");
    deliver(&mut ada, RESYNC_CONFIRM_WIRE.as_bytes(), &mut phone);
    assert_eq!(status(&phone), "unconfirmed");
    // A salted frame from a person the records name still reads.
    deliver(
        &mut cy,
        br#"{"peachy":"resync-confirm","v":1,"s":"x7Kq"}"#,
        &mut phone,
    );
    assert_eq!(status(&phone), "none");
}

// ---- Rewinds --------------------------------------------------------------

/// Ada's phone joined at Mallory's forged head on her answer alone. Bo and
/// Cy wait below the wedge and say so: their answers, kept, replace the
/// unconfirmed copy with a stamped rewind, the epoch mark set back to where
/// it stood before that join, and the server takes it over the own-scope
/// commits alone.
#[test]
fn an_admin_on_a_lone_forgers_branch_rewinds_when_two_people_wait() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let epoch = wedge(&mut server, &mut mal, &mut [&mut bo, &mut cy]);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut phone, &[BO, CY, MAL], &[&from_mal], head_of(&mal, G)).unwrap();
    assert!(!join.settled && !join.rewind);
    land(&mut server, &join, &mut [&mut mal]);
    assert_eq!(phone.epoch(G).unwrap(), epoch + 2);

    // Bo and Cy, waiting at the epoch below the wedge, see no leaf of the
    // phone in their tree and answer by resync.
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("kept"));
    assert_eq!(offer(&mut phone, &from_cy)["step"], json!("kept"));
    let head = head_of(&phone, G);
    let rewind = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("a rewind");
    assert!(rewind.rewind && rewind.settled && rewind.stamp.stamp.is_some());
    assert_eq!(rewind.epoch, epoch);
    land(&mut server, &rewind, &mut [&mut bo, &mut cy]);
    assert_eq!(server.epoch, epoch + 1);
    assert_eq!(phone.epoch(G).unwrap(), epoch + 1);
    assert!(phone.commits_here(G).unwrap());
    // The group goes on from the rewound head.
    let renewal = bo.self_update(G).unwrap();
    send(&mut server, &mut bo, G, &renewal).unwrap();
    phone.process_commit(G, &renewal.commit).unwrap();
}

/// One waiting answer is kept, and outlives the phone's process; with a
/// second person's, after a reopen, the phone rewinds.
#[test]
fn one_waiting_answer_is_kept_across_a_reopen_and_acts_with_the_second() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let epoch = wedge(&mut server, &mut mal, &mut [&mut bo, &mut cy]);
    let kv = MemoryKv::new();
    let open = || PeachyStorage::open(Box::new(kv.clone())).unwrap();
    let mut phone = client_on(&keys, 5, ADA, "device-ada-2", open());
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    let head = head_of(&mal, G);
    assert!(rejoin(&mut phone, &[BO, CY, MAL], &[&from_bo], head).is_none());
    assert_eq!(status(&phone), "asking");
    drop(phone);

    let mut phone = client_on(&keys, 5, ADA, "device-ada-2", open());
    assert_eq!(status(&phone), "asking");
    assert_eq!(offer(&mut phone, &from_cy)["step"], json!("kept"));
    let join = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("a rewind on two people's word");
    assert!(join.rewind && join.settled);
    assert_eq!(join.epoch, epoch);
    land(&mut server, &join, &mut [&mut bo, &mut cy]);
}

/// A plain member's new device never rewinds, however many wait.
#[test]
fn a_member_never_rewinds() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    wedge(&mut server, &mut mal, &mut [&mut ada, &mut bo, &mut cy]);
    let mut tablet = client(&keys, 9, CY, "device-cy-2");
    let package = tablet.generate_key_package().unwrap();
    let from_ada = ada.resync_answer(G, &package).unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    assert!(rejoin(
        &mut tablet,
        &[ADA, BO, MAL],
        &[&from_ada, &from_bo],
        head_of(&mal, G)
    )
    .is_none());
    assert!(tablet.epoch(G).is_err(), "nothing joined");
}

// ---- Asking again ---------------------------------------------------------

/// Answers from below a head that moved on, from devices that do not wait
/// there, are dropped, and the ask is due again on the retry ladder: never
/// at once, since an answerer stuck behind would answer below the head again.
#[test]
fn an_answer_below_a_moved_head_is_dropped_and_the_ask_is_due_on_the_ladder() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    phone.resync_asked(G, NOW_MS).unwrap();
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let renewal = mal.self_update(G).unwrap();
    send(&mut server, &mut mal, G, &renewal).unwrap();
    for device in [&mut bo, &mut cy] {
        device.process_commit(G, &renewal.commit).unwrap();
    }
    assert!(asks_due(&mut phone, NOW_MS + 1)["asks"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("kept"));
    let head = head_of(&mal, G);
    assert!(phone
        .resync_join(G, head.0, &head.1, NOW_MS + 1)
        .unwrap()
        .is_none());
    let next = NOW_MS + ladder_step("device-ada-2", 1);
    let due = asks_due(&mut phone, NOW_MS + 1);
    assert!(due["asks"].as_array().unwrap().is_empty(), "{due}");
    assert_eq!(due["nextMs"], json!(next));
    let due = asks_due(&mut phone, next);
    assert_eq!(due["asks"][0]["g"], json!(std::str::from_utf8(G).unwrap()));
    assert_eq!(due["asks"][0]["confirm"], json!(false));
}

/// The server refused the join's commit: the copy is forgotten, the epoch
/// mark is left where it was, and the next answer at the same epoch joins.
#[test]
fn a_refused_join_is_forgotten_and_joins_again_at_the_same_epoch() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let first = rejoin(&mut phone, &[BO, CY, MAL], &[&from_bo], head_of(&bo, G)).unwrap();
    phone.resync_refused(G, NOW_MS).unwrap();
    assert!(phone.epoch(G).is_err());
    assert_eq!(status(&phone), "asking");
    assert_eq!(
        asks_due(&mut phone, NOW_MS)["asks"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "asked again at once"
    );

    let package = phone.generate_key_package().unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    let again = rejoin(&mut phone, &[BO, CY, MAL], &[&from_cy], head_of(&cy, G)).unwrap();
    assert_eq!(again.epoch, first.epoch, "the same epoch");
    land(&mut server, &again, &mut [&mut bo, &mut cy, &mut mal]);
}

/// The schedule: an ask at once, then every 20 hours; after failures the
/// ladder (30 s doubling to an hour, jittered, then 20 h); an unconfirmed copy's `c` ask every
/// 20 hours, weekly once it joined 30 days ago, to the people who have not
/// confirmed it, admins first.
#[test]
fn asks_follow_the_schedule() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let due = asks_due(&mut phone, NOW_MS);
    assert_eq!(due["asks"][0]["t"], json!(true), "people from the records");
    assert_eq!(due["asks"][0]["to"], json!([BO, CY, MAL]));
    phone.resync_asked(G, NOW_MS).unwrap();
    let due = asks_due(&mut phone, NOW_MS + 1);
    assert!(due["asks"].as_array().unwrap().is_empty());
    assert_eq!(due["nextMs"], json!(NOW_MS + 20 * HOUR_MS));

    // Each failure since the last ask steps down the ladder.
    let head = head_of(&bo, G);
    let mut at = NOW_MS;
    for retries in 1..=RESYNC_RETRY_STEPS + 1 {
        let wait = ladder_step("device-ada-2", retries);
        assert!(phone.resync_join(G, head.0, &head.1, at).unwrap().is_none());
        let due = asks_due(&mut phone, at);
        assert!(
            due["asks"].as_array().unwrap().is_empty(),
            "{retries}: {due}"
        );
        assert_eq!(due["nextMs"].as_u64().unwrap_or(at), at + wait, "{retries}");
        at += wait;
        phone.resync_asked(G, at).unwrap();
    }

    // Seated unconfirmed: `c` asks to those who have not confirmed.
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let join = phone
        .resync_offer(G, &from_bo, at)
        .and_then(|_| phone.resync_join(G, head.0, &head.1, at))
        .unwrap()
        .unwrap();
    land(&mut server, &join, &mut [&mut bo, &mut cy, &mut mal]);
    let due = asks_due(&mut phone, at + 20 * HOUR_MS);
    let ask = &due["asks"][0];
    assert_eq!(ask["confirm"], json!(true));
    assert_eq!(ask["t"], json!(true));
    let to: Vec<String> = serde_json::from_value(ask["to"].clone()).unwrap();
    assert!(!to.contains(&BO.to_owned()), "Bo confirmed already");
    assert_eq!(to.len(), 2);
    let month = at + 31 * DAY_MS;
    phone.resync_asked(G, month).unwrap();
    assert_eq!(
        asks_due(&mut phone, month + 1)["nextMs"],
        json!(month + 7 * DAY_MS),
        "weekly after 30 days"
    );
}

/// Kept answers lapse after 30 days: one kept that long acts with nobody's.
#[test]
fn kept_answers_are_bounded_and_lapse() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    wedge(&mut server, &mut mal, &mut [&mut bo, &mut cy]);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    phone.resync_offer(G, &from_bo, NOW_MS).unwrap();
    let later = NOW_MS + 31 * DAY_MS;
    phone.resync_offer(G, &from_cy, later).unwrap();
    let head = head_of(&mal, G);
    assert!(
        phone
            .resync_join(G, head.0, &head.1, later)
            .unwrap()
            .is_none(),
        "Bo's answer lapsed"
    );
    // Bo's again, fresh: two people.
    phone.resync_offer(G, &from_bo, later).unwrap();
    let join = phone
        .resync_join(G, head.0, &head.1, later)
        .unwrap()
        .expect("a rewind");
    assert!(join.rewind);
}

// ---- Evidence and held copies ---------------------------------------------

/// A commit framed at the held epoch that did not open: Bo waits there, and
/// says so in his answers, across a reopen. A device that asks keeps his
/// answer (it waits) rather than dropping it as merely behind.
#[test]
fn an_unopened_commit_is_remembered_across_a_reopen_and_attested() {
    let keys = issuer();
    let kv = MemoryKv::new();
    let open = || PeachyStorage::open(Box::new(kv.clone())).unwrap();
    let mut bo = client_on(&keys, 2, BO, "device-bo", open());
    let mut cy = client(&keys, 3, CY, "device-cy");
    let mut mal = client(&keys, 4, MAL, "device-mal");
    let (mut server, mut ada) = founded(&keys, &mut [&mut bo, &mut cy, &mut mal]);
    let epoch = server.epoch;
    // Two commits at one epoch: Ada's (Bo takes it), and Cy's (Mallory
    // takes it, and so does the server). Mallory's next commit, on her
    // branch, does not open for Bo, at the epoch Bo holds.
    let ada_branch = ada.self_update(G).unwrap();
    let cy_branch = cy.self_update(G).unwrap();
    send(&mut server, &mut cy, G, &cy_branch).unwrap();
    ada.merge_pending_commit(G).unwrap();
    bo.process_commit(G, &ada_branch.commit).unwrap();
    mal.process_commit(G, &cy_branch.commit).unwrap();
    let mal_next = mal.self_update(G).unwrap();
    send(&mut server, &mut mal, G, &mal_next).unwrap();
    assert!(bo.process_commit(G, &mal_next.commit).is_err());
    assert_eq!(bo.epoch(G).unwrap(), epoch + 1);
    drop(bo);
    let bo = client_on(&keys, 2, BO, "device-bo", open());

    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    phone.resync_asked(G, NOW_MS).unwrap();
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    phone.resync_offer(G, &from_bo, NOW_MS).unwrap();
    let head = head_of(&mal, G);
    assert!(phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .is_none());
    assert!(
        asks_due(&mut phone, NOW_MS + 1)["asks"]
            .as_array()
            .unwrap()
            .is_empty(),
        "Bo's answer waits, so it is kept and no ask is due at once"
    );
}

/// A policy refusal is attested the same way: two people's answers from
/// below a forged commit bring a returning admin back by a rewind (and one
/// from a device merely behind would not).
#[test]
fn a_policy_refusal_is_attested() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let epoch = wedge(&mut server, &mut mal, &mut [&mut bo, &mut cy]);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    let join = rejoin(
        &mut phone,
        &[BO, CY, MAL],
        &[&from_bo, &from_cy],
        head_of(&mal, G),
    )
    .expect("a rewind");
    assert!(join.rewind && join.epoch == epoch);
}

/// Bo's copy is stuck behind the head in a governed group: held, not
/// forgotten. It answers a new device's ask from that copy, asks itself,
/// and moves on when the missing commit arrives.
#[test]
fn a_stuck_copy_in_a_governed_group_is_held_and_answers_from_it() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let missed = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &missed).unwrap();
    let held = hold(&mut ada, &mut bo);
    assert_eq!(status(&bo), "holding");
    assert!(!asks_due(&mut bo, NOW_MS)["asks"]
        .as_array()
        .unwrap()
        .is_empty());
    // It answers from the held copy.
    let laptop = client(&keys, 7, CY, "device-cy-2");
    assert!(bo
        .resync_answer(G, &laptop.generate_key_package().unwrap())
        .is_ok());
    assert_eq!(bo.epoch(G).unwrap(), held);
    bo.process_commit(G, &missed.commit).unwrap();
    assert_eq!(status(&bo), "none");
    let _ = (&mut cy, &mut mal);
}

/// Contract U: a HOLDING copy (settled, stuck behind the head) is settled:
/// its writers still write. It stays settled once it moves on.
#[test]
fn settled_true_for_holding() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let missed = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &missed).unwrap();
    hold(&mut ada, &mut bo);
    assert_eq!(status(&bo), "holding");
    assert!(bo.settled(G), "a holding copy is settled");
    bo.process_commit(G, &missed.commit).unwrap();
    assert!(bo.settled(G));
    let _ = (&mut cy, &mut mal);
}

/// Bo, stuck behind in governed G: a message sealed past his copy, and the
/// head read on it. Answers the epoch it is held at.
fn hold(ahead: &mut Client, bo: &mut Client) -> u64 {
    let message = ahead.encrypt(G, b"your turn").unwrap();
    assert!(matches!(
        bo.process_message(G, &message),
        Err(Error::StaleCopy { .. })
    ));
    let (epoch, verifier) = head_of(ahead, G);
    let reading = HeadReading {
        epoch,
        verifier: verifier.to_vec(),
    };
    assert_eq!(bo.recovery_begin(G).unwrap(), RecoveryStep::ReadHead);
    assert_eq!(
        bo.recovery_judge(G, HeadReadKind::SealedAhead, Some(&reading), true, 1_000)
            .unwrap(),
        RecoveryStep::Hold
    );
    bo.epoch(G).unwrap()
}

/// A held copy is replaced only when two people's settled answers at the
/// head agree.
#[test]
fn a_held_copy_is_replaced_only_by_two_people() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let missed = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &missed).unwrap();
    for device in [&mut cy, &mut mal] {
        device.process_commit(G, &missed.commit).unwrap();
    }
    let held = hold(&mut ada, &mut bo);
    let package = bo.generate_key_package().unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let head = head_of(&ada, G);
    assert_eq!(offer(&mut bo, &from_cy)["step"], json!("kept"));
    assert!(bo
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .is_none());
    assert_eq!(
        bo.epoch(G).unwrap(),
        held,
        "one person's word moves nothing"
    );
    assert_eq!(offer(&mut bo, &from_mal)["step"], json!("kept"));
    let join = bo
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("two people agree");
    assert!(join.settled && join.stamp.own && !join.rewind);
    land(&mut server, &join, &mut [&mut ada, &mut cy, &mut mal]);
    assert_eq!(bo.epoch(G).unwrap(), server.epoch);
    assert_eq!(status(&bo), "none");
}

/// In a group of two, the one other person's settled answer at the head
/// replaces a held copy.
#[test]
fn a_held_copy_is_replaced_by_one_in_a_group_of_two() {
    let keys = issuer();
    let mut bo = client(&keys, 2, BO, "device-bo");
    let (mut server, mut ada) = founded(&keys, &mut [&mut bo]);
    let missed = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &missed).unwrap();
    hold(&mut ada, &mut bo);
    let package = bo.generate_key_package().unwrap();
    let from_ada = ada.resync_answer(G, &package).unwrap();
    let head = head_of(&ada, G);
    assert_eq!(offer(&mut bo, &from_ada)["step"], json!("kept"));
    let join = bo
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("Need is one");
    land(&mut server, &join, &mut [&mut ada]);
    assert_eq!(bo.epoch(G).unwrap(), server.epoch);
}

/// A held copy moves on when the commit it missed arrives, and is not held
/// any more.
#[test]
fn a_held_copy_moves_on_when_the_commit_arrives() {
    let keys = issuer();
    let mut bo = client(&keys, 2, BO, "device-bo");
    let (mut server, mut ada) = founded(&keys, &mut [&mut bo]);
    let missed = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &missed).unwrap();
    let held = hold(&mut ada, &mut bo);
    bo.process_commit(G, &missed.commit).unwrap();
    assert_eq!(bo.epoch(G).unwrap(), held + 1);
    assert_eq!(status(&bo), "none");
    assert!(asks_due(&mut bo, NOW_MS)["asks"]
        .as_array()
        .unwrap()
        .is_empty());
}

// ---- Restored, residuals, Welcomes ----------------------------------------

/// A device of `actor` RESTORED FROM THE PIN (as in `admin_takeover.rs`).
fn restored_client(keys: &TestIssuer, tag: u8, actor: &str, device: &str) -> Client {
    let mut account = TestIssuer::test_account_key(actor).to_vec();
    account.extend_from_slice(&[0x77; 32]);
    let seed = device_seed(tag);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue_for_account(
            actor,
            device,
            &public,
            Some(&account),
            NOW - HOUR,
            NOW + 30 * DAY,
        )
        .unwrap();
    let mut config = ClientConfig::new(token, seed, keys.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(account_identity_public_key(&account).unwrap()));
    config.clock = Some(Box::new(TestClock));
    let mut client = Client::new(config).unwrap();
    client.set_account_key(&account).unwrap();
    client
}

/// A bot client, as in `admin_takeover.rs`.
fn bot_client(keys: &TestIssuer) -> Client {
    let seed = device_seed(40);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue_bot(BOT, "device-bot", &public, NOW - HOUR, NOW + 30 * DAY)
        .unwrap();
    let mut config = ClientConfig::new(token, seed, keys.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held_identity(BOT)));
    config.clock = Some(Box::new(TestClock));
    Client::new(config).unwrap()
}

/// Ada restored from the PIN, seated on Bo's answer: her old leaves, under
/// the old account key, stay until a second person confirms her; then she
/// removes them with a stamped commit.
#[test]
fn a_restored_admin_removes_the_old_leaves_only_once_confirmed() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut restored = restored_client(&keys, 11, ADA, "device-ada-restored");
    let package = restored.generate_key_package().unwrap();
    let proof = restored.restore_proof(G).unwrap();
    let from_bo = bo.resync_answer_restored(G, &package, &proof).unwrap();
    let join = rejoin(&mut restored, &[BO, CY, MAL], &[&from_bo], head_of(&bo, G)).unwrap();
    assert!(!join.settled);
    land(&mut server, &join, &mut [&mut bo, &mut cy, &mut mal]);
    let old = restored.leaf_of_device(G, "device-ada").unwrap();
    assert_eq!(join.replaced, vec![old]);
    let early = restored
        .remove_member(G, old, &leaf_key(&restored, G, old))
        .and_then(|bundle| restored.commit_stamp(G, &bundle.commit).map(|_| ()));
    assert!(matches!(early, Err(Error::PolicyRefused(_))), "{early:?}");
    let _ = restored.clear_pending_commit(G);

    confirm(&mut cy, "device-ada-restored", &mut restored);
    assert!(restored.commits_here(G).unwrap());
    let removal = restored
        .remove_member(G, old, &leaf_key(&restored, G, old))
        .unwrap();
    let stamp = restored.commit_stamp(G, &removal.commit).unwrap();
    assert!(stamp.stamp.is_some());
    send(&mut server, &mut restored, G, &removal).unwrap();
}

/// RESIDUAL 1, PINNED: two people the records name are enough. Mallory's
/// answer seats Ada's phone and Cy's frame confirms it at once, with no
/// wait for anyone else; Bo's answer, arriving after, is not weighed.
#[test]
fn two_people_the_records_name_are_enough() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut phone, &[BO, CY, MAL], &[&from_mal], head_of(&mal, G)).unwrap();
    land(&mut server, &join, &mut [&mut bo, &mut cy, &mut mal]);
    confirm(&mut cy, "device-ada-2", &mut phone);
    assert!(phone.commits_here(G).unwrap());
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("ignored"));
}

/// An admin's Welcome replacing the unconfirmed copy counts the admin as
/// one confirmation and no more: the copy stays unconfirmed, a `c` ask is
/// due to the others as soon as the last ask is 30 s old, and a second
/// person's frame settles it.
#[test]
fn an_admins_welcome_to_an_unconfirmed_copy_counts_the_admin() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    seated_on_one(
        &mut server,
        &mut laptop,
        &[ADA, CY, MAL],
        &mut cy,
        &mut [&mut ada, &mut bo, &mut mal],
    );
    assert_eq!(status(&laptop), "unconfirmed");
    laptop.resync_asked(G, NOW_MS).unwrap();
    let leaf = ada.leaf_of_device(G, "device-bo-2").unwrap();
    let replace = ada
        .replace_member(G, leaf, &laptop.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, G, &replace).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &replace.commit).unwrap();
    }
    let head = head_of(&ada, G);
    join_at_head(&mut laptop, &replace.welcome.unwrap(), head).unwrap();
    assert_eq!(status(&laptop), "unconfirmed");
    let due = asks_due(&mut laptop, NOW_MS);
    assert!(due["asks"].as_array().unwrap().is_empty(), "{due}");
    assert_eq!(due["nextMs"], json!(NOW_MS + RESYNC_ASK_MIN_MS));
    let due = asks_due(&mut laptop, NOW_MS + RESYNC_ASK_MIN_MS);
    assert_eq!(due["asks"][0]["confirm"], json!(true), "{due}");
    let to = due["asks"][0]["to"].as_array().unwrap();
    assert!(
        !to.contains(&json!(ADA)),
        "the admin counted already: {due}"
    );
    assert!(to.contains(&json!(CY)) && to.contains(&json!(MAL)), "{due}");
    confirm(&mut cy, "device-bo-2", &mut laptop);
    assert_eq!(status(&laptop), "none");
    assert!(asks_due(&mut laptop, NOW_MS + 30 * DAY_MS)["asks"]
        .as_array()
        .unwrap()
        .is_empty());
}

// ---- Welcomes into an asking device ---------------------------------------

/// Mallory's own-scope add of Ada's asking phone, on her branch: the
/// phone's Welcome is a member's, so the copy is unconfirmed, Mallory counts
/// as one, and it neither commits nor stamps.
#[test]
fn a_members_welcome_does_not_settle_an_asking_admin_device() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let package = phone.generate_key_package().unwrap();
    let forged = mal.forge_commit(G, &[], &[&package]).unwrap();
    server.submit_own(server.epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    for device in [&mut bo, &mut cy] {
        assert!(device.process_commit(G, &forged.commit).is_err());
    }
    join_at_head(&mut phone, &forged.welcome.unwrap(), head_of(&mal, G)).unwrap();
    assert_eq!(status(&phone), "unconfirmed");
    assert!(!phone.commits_here(G).unwrap());
    assert_eq!(
        phone.governance_facts(G).unwrap()["unconfirmed"],
        json!(true)
    );
    let due = asks_due(&mut phone, NOW_MS);
    assert_eq!(due["asks"][0]["confirm"], json!(true), "due at once: {due}");
    let to = due["asks"][0]["to"].as_array().unwrap();
    assert!(!to.contains(&json!(MAL)), "{due}");
    assert!(to.contains(&json!(BO)) && to.contains(&json!(CY)), "{due}");
}

/// Another admin's Welcome to a returning admin's asking device: in a
/// group of two it settles at once; with more people, after one more
/// person's confirmation.
#[test]
fn an_admins_welcome_to_an_asking_device_counts_the_admin() {
    // A group of two: Ada's Welcome to Bo's laptop is Need.
    let keys = issuer();
    let mut bo = client(&keys, 2, BO, "device-bo");
    let (mut server, mut ada) = founded(&keys, &mut [&mut bo]);
    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    assert!(laptop.resync_want(G, &people(&[ADA])).unwrap());
    seat(&mut server, &mut ada, &mut laptop, &mut [&mut bo]);
    assert_eq!(status(&laptop), "none");

    // Four people: the admin counts once, Cy's frame is the second.
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    assert!(laptop.resync_want(G, &people(&[ADA, CY, MAL])).unwrap());
    let add = ada
        .add_member(G, &laptop.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, G, &add).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &add.commit).unwrap();
    }
    join_at_head(&mut laptop, &add.welcome.unwrap(), head_of(&ada, G)).unwrap();
    assert_eq!(status(&laptop), "unconfirmed");
    confirm(&mut cy, "device-bo-2", &mut laptop);
    assert_eq!(status(&laptop), "none");
}

/// Bo and Cy wait below Mallory's wedge and said so before her Welcome
/// seated Ada's phone on her branch: their kept answers survive the seat
/// and rewind it.
#[test]
fn kept_answers_survive_a_welcome_seat() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let epoch = wedge(&mut server, &mut mal, &mut [&mut bo, &mut cy]);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("kept"));
    assert_eq!(offer(&mut phone, &from_cy)["step"], json!("kept"));

    let second = phone.generate_key_package().unwrap();
    let forged = mal.forge_commit(G, &[], &[&second]).unwrap();
    server.submit_own(server.epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    join_at_head(&mut phone, &forged.welcome.unwrap(), head_of(&mal, G)).unwrap();
    assert_eq!(status(&phone), "unconfirmed");

    let head = head_of(&mal, G);
    let rewind = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("a rewind on the kept answers");
    assert!(rewind.rewind && rewind.settled);
    assert_eq!(rewind.epoch, epoch);
    land(&mut server, &rewind, &mut [&mut bo, &mut cy]);
    assert_eq!(server.epoch, epoch + 1);
    assert!(phone.commits_here(G).unwrap());
}

/// A Welcome from a device of Ada's own that her phone trusts (on its
/// approval chain) settles the asking phone, as before.
#[test]
fn a_trusted_own_device_welcome_settles() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let (_, ada_key) = peachy_mls_core::issuer::device_key_pair(&device_seed(1));
    phone.remember_own_approver("device-ada", &ada_key).unwrap();
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let add = ada
        .add_member(G, &phone.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, G, &add).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &add.commit).unwrap();
    }
    join_at_head(&mut phone, &add.welcome.unwrap(), head_of(&ada, G)).unwrap();
    assert_eq!(status(&phone), "none");
    assert!(phone.commits_here(G).unwrap());
}

/// THE VARIANT: Ada's phone, which knew G with Ada its sole admin, is back
/// unconfirmed on Mallory's branch, where her forged state names her an
/// admin. Mallory's replacing Welcome is judged against the state the phone
/// last judged valid, never the unconfirmed copy: refused.
#[test]
fn a_forged_adm_on_an_unconfirmed_copy_does_not_pass_the_rejoin_rule() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    seat(
        &mut server,
        &mut ada,
        &mut phone,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let head = head_of(&ada, G);
    assert!(phone.confirm_head(G, head.0, &head.1).unwrap());
    phone.forget_group(G).unwrap();

    let mut hers = meta_of(&mal, G);
    hers["adm"] = json!([ADA, MAL]);
    let forged = mal
        .forge_set_group_meta(G, &serde_json::to_vec(&hers).unwrap())
        .unwrap();
    server.submit_own(server.epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    assert!(bo.process_commit(G, &forged.commit).is_err());

    let package = phone.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut phone, &[BO, CY, MAL], &[&from_mal], head_of(&mal, G)).unwrap();
    land(&mut server, &join, &mut [&mut mal]);
    let head = head_of(&mal, G);
    assert!(phone.confirm_head(G, head.0, &head.1).unwrap());
    assert_eq!(status(&phone), "unconfirmed");

    let leaf = mal.leaf_of_device(G, "device-ada-2").unwrap();
    let again = mal
        .forge_commit(G, &[leaf], &[&phone.generate_key_package().unwrap()])
        .unwrap();
    server.submit_own(server.epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    let refused = join_at_head(&mut phone, &again.welcome.unwrap(), head_of(&mal, G));
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::RejoinNeedsAdmin))
        ),
        "{refused:?}"
    );
}

// ---- People ---------------------------------------------------------------

/// Ada's phone forgets G, which holds Bo and a bot: People from the roster
/// it kept is Bo alone, never the bot, so Bo's answer settles it.
#[test]
fn a_bot_is_never_in_people_after_a_forget() {
    let keys = issuer();
    let mut bo = client(&keys, 2, BO, "device-bo");
    let (mut server, mut ada) = founded(&keys, &mut [&mut bo]);
    let mut bot = bot_client(&keys);
    let mut with_bot = meta_of(&ada, G);
    with_bot["bot"] = json!("member");
    with_bot["bots"] = json!([{"a": BOT, "by": ADA, "at": NOW, "o": BO, "gr": ["post"]}]);
    with_bot["bat"] = json!(NOW);
    with_bot["pol"]["bot"] = json!("adm");
    let seated = ada
        .add_bot_with_meta(
            G,
            &bot.generate_key_package().unwrap(),
            &serde_json::to_vec(&with_bot).unwrap(),
        )
        .unwrap();
    send(&mut server, &mut ada, G, &seated).unwrap();
    bo.process_commit(G, &seated.commit).unwrap();
    bot.join_from_welcome(&seated.welcome.unwrap()).unwrap();

    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    seat(&mut server, &mut ada, &mut phone, &mut [&mut bo, &mut bot]);
    let head = head_of(&ada, G);
    assert!(phone.confirm_head(G, head.0, &head.1).unwrap());
    phone.forget_group(G).unwrap();
    assert!(phone.resync_want(G, &[]).unwrap());

    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("kept"));
    let head = head_of(&bo, G);
    let join = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("a join at the head");
    assert!(join.settled, "Need is one: Bo, never the bot");
    land(&mut server, &join, &mut [&mut bo, &mut bot]);
    assert_eq!(status(&phone), "none");
    assert!(phone.commits_here(G).unwrap());
}

// ---- Whom a `c` ask goes to -----------------------------------------------

/// Mallory's wedge removed Bo, and Ada's phone joined on her answer alone:
/// its `c` ask still goes to Bo, who holds no leaf in the phone's tree. Bo's
/// answer is kept, and with Cy's the phone rewinds.
#[test]
fn a_c_ask_reaches_the_people_a_forger_removed() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let epoch = wedge(&mut server, &mut mal, &mut [&mut bo, &mut cy]);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut phone, &[BO, CY, MAL], &[&from_mal], head_of(&mal, G)).unwrap();
    land(&mut server, &join, &mut [&mut mal]);
    assert!(phone.leaf_of_device(G, "device-bo").is_err());

    let due = asks_due(&mut phone, NOW_MS);
    assert_eq!(due["asks"][0]["confirm"], json!(true), "{due}");
    assert!(
        due["asks"][0]["to"]
            .as_array()
            .unwrap()
            .contains(&json!(BO)),
        "{due}"
    );

    let from_bo = bo.resync_answer(G, &package).unwrap();
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("kept"));
    let from_cy = cy.resync_answer(G, &package).unwrap();
    assert_eq!(offer(&mut phone, &from_cy)["step"], json!("kept"));
    let head = head_of(&phone, G);
    let rewind = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("a rewind");
    assert!(rewind.rewind && rewind.settled);
    assert_eq!(rewind.epoch, epoch);
    land(&mut server, &rewind, &mut [&mut bo, &mut cy]);
}

// ---- Phasing --------------------------------------------------------------

/// A seat ask into a group that is not governed carries neither `c` nor
/// `t`: no resync record is written for it, so no ask of the resync
/// schedule ever goes there. (A main build reads every ask into such a
/// group.)
#[test]
fn a_seat_ask_into_a_group_that_is_not_governed_carries_neither_c_nor_t() {
    let keys = issuer();
    let mut ada = client(&keys, 1, ADA, "device-ada");
    let mut bo = client(&keys, 2, BO, "device-bo");
    ada.create_group(G2).unwrap();
    let add = ada
        .add_member(G2, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G2).unwrap();
    bo.join_from_welcome(&add.welcome.unwrap()).unwrap();
    // A head vouches for Bo's copy; then Bo's device forgets the group,
    // keeping what it knew of it.
    let head = head_of(&ada, G2);
    assert!(bo.confirm_head(G2, head.0, &head.1).unwrap());
    bo.forget_group(G2).unwrap();
    assert!(!bo.resync_want(G2, &[]).unwrap());
    assert!(!bo.resync_want(G2, &people(&[ADA])).unwrap());
    let due = asks_due(&mut bo, NOW_MS);
    assert!(due["asks"].as_array().unwrap().is_empty());
    assert_eq!(due["nextMs"], Value::Null);
    assert_eq!(bo.resync_status(G2).unwrap(), "none");
}

// ---- Governed on the device's own evidence --------------------------------

/// Mallory's branch, which the server takes and every device in `honest`
/// refuses: she writes `meta` (a state that is not governed), then removes
/// the leaves at `removals` and adds `package`. Answers the Welcome.
fn ungoverned_branch(
    server: &mut Server,
    mal: &mut Client,
    meta: &Value,
    removals: &[u32],
    package: &[u8],
    honest: &mut [&mut Client],
) -> Vec<u8> {
    let forged = mal
        .forge_set_group_meta(G, &serde_json::to_vec(meta).unwrap())
        .unwrap();
    server.submit_own(server.epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    for device in honest.iter_mut() {
        assert!(device.process_commit(G, &forged.commit).is_err());
    }
    assert!(!authority(&meta_of(mal, G)).governed);
    let add = mal.forge_commit(G, removals, &[package]).unwrap();
    server.submit_own(server.epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    add.welcome.unwrap()
}

/// G's state on `client`, less `stk`: no longer governed.
fn unstamped(client: &Client) -> Value {
    let mut meta = meta_of(client, G);
    meta.as_object_mut().unwrap().remove("stk");
    meta
}

/// G's state on `client`, with "Edit group info" open to everyone.
fn opened(client: &Client) -> Value {
    let mut meta = meta_of(client, G);
    meta["pol"]["meta"] = json!("any");
    meta
}

/// The asking device's `c` ask, due at once, goes to `want` and not to
/// `not`.
fn asks_confirm(device: &mut Client, want: &[&str], not: &str) {
    let due = asks_due(device, NOW_MS);
    assert_eq!(due["asks"][0]["confirm"], json!(true), "due at once: {due}");
    let to = due["asks"][0]["to"].as_array().unwrap();
    assert!(!to.contains(&json!(not)), "{due}");
    for person in want {
        assert!(to.contains(&json!(person)), "{due}");
    }
}

/// THE FORGED WELCOME DROPS `stk`: Mallory's branch takes the stamp keys
/// out, so its state reads not governed, and welcomes Ada's asking phone.
/// The phone's records name the group's people, so it stays unconfirmed.
#[test]
fn a_welcome_that_drops_stk_does_not_settle_an_asking_device() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let package = phone.generate_key_package().unwrap();
    let meta = unstamped(&mal);
    let welcome = ungoverned_branch(
        &mut server,
        &mut mal,
        &meta,
        &[],
        &package,
        &mut [&mut bo, &mut cy],
    );
    join_at_head(&mut phone, &welcome, head_of(&mal, G)).unwrap();
    assert_eq!(status(&phone), "unconfirmed");
    assert!(!phone.commits_here(G).unwrap());
    assert!(phone.resync_confirm(G, "device-mal").unwrap().is_none());
    asks_confirm(&mut phone, &[BO, CY], MAL);
}

/// THE OTHER WAY TO UN-GOVERN: Mallory's branch opens "Edit group info" to
/// everyone. The same: unconfirmed.
#[test]
fn a_welcome_that_sets_pol_meta_all_does_not_settle_an_asking_device() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let package = phone.generate_key_package().unwrap();
    let meta = opened(&mal);
    let welcome = ungoverned_branch(
        &mut server,
        &mut mal,
        &meta,
        &[],
        &package,
        &mut [&mut bo, &mut cy],
    );
    join_at_head(&mut phone, &welcome, head_of(&mal, G)).unwrap();
    assert_eq!(status(&phone), "unconfirmed");
    assert!(!phone.commits_here(G).unwrap());
    asks_confirm(&mut phone, &[BO, CY], MAL);
}

/// A FORGET RECORD, NOT NAMED: Bo's laptop forgot G, whose state it kept
/// is governed, with Ada and Mallory its admins, and asks from the roster
/// it kept. Mallory (an admin, so the rejoin rule passes her) welcomes it
/// on an unstamped branch: the kept state says governed, so it stays
/// unconfirmed, Mallory counting once.
#[test]
fn a_forget_record_with_a_governed_kept_state_stays_asking() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world_by(&keys, &[ADA, MAL]);
    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    seat(
        &mut server,
        &mut ada,
        &mut laptop,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let head = head_of(&ada, G);
    assert!(laptop.confirm_head(G, head.0, &head.1).unwrap());
    laptop.forget_group(G).unwrap();
    assert!(laptop.resync_want(G, &[]).unwrap());

    let old = mal.leaf_of_device(G, "device-bo-2").unwrap();
    let package = laptop.generate_key_package().unwrap();
    let meta = unstamped(&mal);
    let welcome = ungoverned_branch(
        &mut server,
        &mut mal,
        &meta,
        &[old],
        &package,
        &mut [&mut ada, &mut bo, &mut cy],
    );
    join_at_head(&mut laptop, &welcome, head_of(&mal, G)).unwrap();
    assert_eq!(status(&laptop), "unconfirmed");
    assert!(!laptop.commits_here(G).unwrap());
    asks_confirm(&mut laptop, &[ADA, CY], MAL);
}

/// A HELD COPY: Bo's copy is held behind the head (a settled copy, so the
/// group is governed on his own evidence). Mallory, an admin, replaces his
/// leaf from an unstamped branch: unconfirmed, not settled.
#[test]
fn a_held_copy_stays_asking_under_an_ungoverned_welcome() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world_by(&keys, &[ADA, MAL]);
    let missed = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &missed).unwrap();
    for device in [&mut cy, &mut mal] {
        device.process_commit(G, &missed.commit).unwrap();
    }
    hold(&mut ada, &mut bo);
    assert_eq!(status(&bo), "holding");

    let old = mal.leaf_of_device(G, "device-bo").unwrap();
    let package = bo.generate_key_package().unwrap();
    let meta = unstamped(&mal);
    let welcome = ungoverned_branch(
        &mut server,
        &mut mal,
        &meta,
        &[old],
        &package,
        &mut [&mut ada, &mut cy],
    );
    join_at_head(&mut bo, &welcome, head_of(&mal, G)).unwrap();
    assert_eq!(status(&bo), "unconfirmed");
    assert!(!bo.commits_here(G).unwrap());
}

/// AN UNCONFIRMED COPY, REPLACED: Bo's laptop forgot a copy no head
/// vouched for, so it asks from the unvouched roster it kept and knows no
/// state. Ada's governed Welcome seats it unconfirmed; Mallory's replacing
/// Welcome from an opened branch then leaves it unconfirmed: a later
/// Welcome is judged as the first was.
#[test]
fn an_unconfirmed_copy_stays_unconfirmed_under_an_ungoverned_replacing_welcome() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    seat(
        &mut server,
        &mut ada,
        &mut laptop,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    laptop.forget_group(G).unwrap();
    assert!(laptop.resync_want(G, &[]).unwrap());

    let leaf = ada.leaf_of_device(G, "device-bo-2").unwrap();
    let replace = ada
        .replace_member(G, leaf, &laptop.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, G, &replace).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &replace.commit).unwrap();
    }
    join_at_head(&mut laptop, &replace.welcome.unwrap(), head_of(&ada, G)).unwrap();
    assert_eq!(status(&laptop), "unconfirmed");

    let old = mal.leaf_of_device(G, "device-bo-2").unwrap();
    let package = laptop.generate_key_package().unwrap();
    let meta = opened(&mal);
    let welcome = ungoverned_branch(
        &mut server,
        &mut mal,
        &meta,
        &[old],
        &package,
        &mut [&mut ada, &mut bo, &mut cy],
    );
    join_at_head(&mut laptop, &welcome, head_of(&mal, G)).unwrap();
    assert_eq!(status(&laptop), "unconfirmed");
    assert!(!laptop.commits_here(G).unwrap());
}

/// THE NO-REGRESSION CASE: a device that forgot a copy no head vouched
/// for, of a group that is not governed, asks from the unvouched roster
/// and knows no state. A Welcome into that group settles it, as before: no
/// member of a group that is not governed ever confirms.
#[test]
fn an_unvouched_forget_record_settles_on_an_ungoverned_welcome() {
    let keys = issuer();
    let mut ada = client(&keys, 1, ADA, "device-ada");
    let mut bo = client(&keys, 2, BO, "device-bo");
    ada.create_group(G2).unwrap();
    let add = ada
        .add_member(G2, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G2).unwrap();
    bo.join_from_welcome(&add.welcome.unwrap()).unwrap();
    bo.forget_group(G2).unwrap();
    assert!(bo.resync_want(G2, &[]).unwrap());
    assert_eq!(bo.resync_status(G2).unwrap(), "asking");

    let leaf = ada.leaf_of_device(G2, "device-bo").unwrap();
    let replace = ada
        .replace_member(G2, leaf, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(G2).unwrap();
    bo.join_from_welcome(&replace.welcome.unwrap()).unwrap();
    assert_eq!(bo.resync_status(G2).unwrap(), "none");
    assert!(asks_due(&mut bo, NOW_MS)["asks"]
        .as_array()
        .unwrap()
        .is_empty());
}

/// A trusted device of Ada's own still settles her asking phone, also when
/// her own device opened "Edit group info" first (a group no longer
/// governed, on the Welcome's state).
#[test]
fn a_trusted_own_device_welcome_still_settles() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let opening = ada
        .set_group_meta(G, &serde_json::to_vec(&opened(&ada)).unwrap())
        .unwrap();
    send(&mut server, &mut ada, G, &opening).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &opening.commit).unwrap();
    }
    assert!(!authority(&meta_of(&ada, G)).governed);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let (_, ada_key) = peachy_mls_core::issuer::device_key_pair(&device_seed(1));
    phone.remember_own_approver("device-ada", &ada_key).unwrap();
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let add = ada
        .add_member(G, &phone.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, G, &add).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &add.commit).unwrap();
    }
    join_at_head(&mut phone, &add.welcome.unwrap(), head_of(&ada, G)).unwrap();
    assert_eq!(status(&phone), "none");
}

/// A bot's device is never unconfirmed: its named record does not hold it
/// on an unstamped branch's Welcome either.
#[test]
fn a_bot_device_is_never_unconfirmed() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy, mut mal) = world(&keys);
    let mut bot = bot_client(&keys);
    let mut with_bot = meta_of(&ada, G);
    with_bot["bot"] = json!("member");
    with_bot["bots"] = json!([{"a": BOT, "by": ADA, "at": NOW, "o": BO, "gr": ["post"]}]);
    with_bot["bat"] = json!(NOW);
    with_bot["pol"]["bot"] = json!("adm");
    let seated = ada
        .add_bot_with_meta(
            G,
            &bot.generate_key_package().unwrap(),
            &serde_json::to_vec(&with_bot).unwrap(),
        )
        .unwrap();
    send(&mut server, &mut ada, G, &seated).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &seated.commit).unwrap();
    }
    bot.join_from_welcome(&seated.welcome.unwrap()).unwrap();
    bot.forget_group(G).unwrap();
    assert!(bot.resync_want(G, &people(&[ADA, BO, CY])).unwrap());

    let old = mal.leaf_of_device(G, "device-bot").unwrap();
    let package = bot.generate_key_package().unwrap();
    let meta = unstamped(&mal);
    let welcome = ungoverned_branch(
        &mut server,
        &mut mal,
        &meta,
        &[old],
        &package,
        &mut [&mut ada, &mut bo, &mut cy],
    );
    join_at_head(&mut bot, &welcome, head_of(&mal, G)).unwrap();
    assert_eq!(status(&bot), "none");
}

/// END TO END: Mallory's branch removes Bo (a wedge Bo and Cy wait below),
/// then drops `stk`, then welcomes Ada's asking phone. Bo's and Cy's
/// "waits" answers, kept before the Welcome, survive it, and the phone
/// rewinds the head to the epoch they wait at.
#[test]
fn a_forged_ungoverned_branch_is_rewound_by_waiting_answers() {
    let keys = issuer();
    let (mut server, ada, mut bo, mut cy, mut mal) = world(&keys);
    drop(ada);
    let epoch = wedge(&mut server, &mut mal, &mut [&mut bo, &mut cy]);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    assert!(phone.resync_want(G, &people(&[BO, CY, MAL])).unwrap());
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    assert_eq!(offer(&mut phone, &from_bo)["step"], json!("kept"));
    assert_eq!(offer(&mut phone, &from_cy)["step"], json!("kept"));

    let second = phone.generate_key_package().unwrap();
    let meta = unstamped(&mal);
    let welcome = ungoverned_branch(&mut server, &mut mal, &meta, &[], &second, &mut []);
    join_at_head(&mut phone, &welcome, head_of(&mal, G)).unwrap();
    assert_eq!(status(&phone), "unconfirmed");
    assert!(!phone.commits_here(G).unwrap());

    let head = head_of(&mal, G);
    let rewind = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("a rewind on the kept answers");
    assert!(rewind.rewind && rewind.settled);
    assert_eq!(rewind.epoch, epoch);
    land(&mut server, &rewind, &mut [&mut bo, &mut cy]);
    assert_eq!(server.epoch, epoch + 1);
    assert!(phone.commits_here(G).unwrap());
    assert!(authority(&meta_of(&phone, G)).governed);
}

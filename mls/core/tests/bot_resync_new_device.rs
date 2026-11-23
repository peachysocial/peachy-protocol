// SPDX-License-Identifier: MIT
//! A BOT'S RESYNC IS ONLY ITS OWN DEVICE'S RE-SEAT (docs/bots.md
//! §The core's bot rules, rule 4; docs/delivery.md §A device back
//! in by itself).
//!
//! A bot that lost a governed group's state rejoins by resync in its own
//! place: the same device id under the same account key, taking back its
//! own leaf. Another device of the bot, under the same account key (an
//! operator that reuses its account key after a keys reset), is no resync:
//! the answering member's core refuses it, and so does every member's core
//! when a modified build answers and joins anyway. Taken, it seated two
//! leaves of one bot under the one `bots` entry and left the admin's core
//! refusing every later add and removal.

#![cfg(feature = "test-forgery")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use peachy_mls_core::envelope::group_handle;
use peachy_mls_core::issuer::TestIssuer;
use peachy_mls_core::stamps::{stamp_message, stamp_verifies};
use peachy_mls_core::{
    Client, ClientConfig, CommitBundle, DenyReason, Error, PeachyStorage, ResyncJoin,
};
use serde_json::{json, Value};
use support::{client, device_seed, head_of, held_identity, issuer, TestClock, DAY, HOUR, NOW};

const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";
const DEE: &str = "dddddddd-0000-4000-8000-000000000000";
const BOT: &str = "eeeeeeee-0000-4000-8000-000000000000";

const G: &[u8] = b"8e1d6f0a-2b3c-4d5e-8f60-718293a4b5c6";
const NOW_MS: u64 = NOW as u64 * 1_000;

/// The delivery service's head, as the server keeps it: stamps checked,
/// own-scope commits taken unstamped.
struct Server {
    handle: [u8; 32],
    epoch: u64,
    set: Option<Vec<[u8; 32]>>,
}

impl Server {
    fn new(group: &[u8], epoch: u64) -> Self {
        Self {
            handle: group_handle(group).unwrap(),
            epoch,
            set: None,
        }
    }

    fn submit_own(&mut self, built_in: u64) -> Result<(), String> {
        if built_in != self.epoch {
            return Err("stale".into());
        }
        self.epoch += 1;
        Ok(())
    }

    fn submit(
        &mut self,
        built_in: u64,
        commit: &[u8],
        stamp: Option<&[u8]>,
        new_set: Option<Vec<[u8; 32]>>,
    ) -> Result<(), String> {
        if built_in != self.epoch {
            return Err("stale".into());
        }
        let mut sorted = new_set;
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
                return Err("needs stamp".into());
            }
        }
        if let Some(next) = sorted {
            self.set = Some(next);
        }
        self.epoch += 1;
        Ok(())
    }
}

fn send(server: &mut Server, committer: &mut Client, bundle: &CommitBundle) {
    let stamp = committer.commit_stamp(G, &bundle.commit).unwrap();
    if stamp.own {
        server.submit_own(bundle.epoch - 1).unwrap();
    } else {
        server
            .submit(
                bundle.epoch - 1,
                &bundle.commit,
                stamp.stamp.as_ref().map(|s| s.as_slice()),
                stamp.set,
            )
            .unwrap();
    }
    committer.merge_pending_commit(G).unwrap();
}

fn meta_of(client: &Client) -> Value {
    serde_json::from_slice(&client.group_meta(G).unwrap().unwrap()).unwrap()
}

fn bot_client_as(keys: &TestIssuer, tag: u8, device: &str) -> Client {
    let seed = device_seed(tag);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue_bot(BOT, device, &public, NOW - HOUR, NOW + 30 * DAY)
        .unwrap();
    let mut config = ClientConfig::new(token, seed, keys.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held_identity(BOT)));
    config.clock = Some(Box::new(TestClock));
    Client::new(config).unwrap()
}

fn bot_leaves(client: &Client) -> Vec<String> {
    client
        .roster(G)
        .unwrap()
        .into_iter()
        .filter_map(|e| {
            e.identity
                .ok()
                .filter(|id| id.actor_id == BOT)
                .map(|id| id.device_id)
        })
        .collect()
}

/// Ada (sole admin) founds governed G with Bo and Cy, and seats the bot on
/// "device-bot".
fn world_with_bot(keys: &TestIssuer) -> (Server, Client, Client, Client) {
    let mut ada = client(keys, 1, ADA, "device-ada");
    let mut bo = client(keys, 2, BO, "device-bo");
    let mut cy = client(keys, 3, CY, "device-cy");
    ada.create_group(G).unwrap();
    let mut server = Server::new(G, ada.epoch(G).unwrap());
    let stk = vec![ada.stamp_key_entry(G).unwrap().to_json()];
    let state = serde_json::to_vec(&json!({
        "v": 1, "n": "Hikers", "adm": [ADA],
        "pol": {"meta": "adm", "rm": "adm"}, "stk": stk,
    }))
    .unwrap();
    let founding = ada.set_group_meta(G, &state).unwrap();
    send(&mut server, &mut ada, &founding);
    let add = ada
        .add_member(G, &bo.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, &add);
    bo.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let add = ada
        .add_member(G, &cy.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, &add);
    bo.process_commit(G, &add.commit).unwrap();
    cy.join_from_welcome(&add.welcome.unwrap()).unwrap();

    let mut bot = bot_client_as(keys, 40, "device-bot");
    let mut with_bot = meta_of(&ada);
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
    send(&mut server, &mut ada, &seated);
    bo.process_commit(G, &seated.commit).unwrap();
    cy.process_commit(G, &seated.commit).unwrap();
    bot.join_from_welcome(&seated.welcome.unwrap()).unwrap();
    (server, ada, bo, cy)
}

/// `joiner` asks Bo, offers Bo's answer, and joins at Bo's head.
fn resync_on_bos_answer(bo: &Client, joiner: &mut Client) -> ResyncJoin {
    let answer = bo
        .resync_answer(G, &joiner.generate_key_package().unwrap())
        .unwrap();
    joiner
        .resync_want(G, &[ADA.to_string(), BO.to_string(), CY.to_string()])
        .unwrap();
    joiner.resync_offer(G, &answer, NOW_MS).unwrap();
    let head = head_of(bo, G);
    joiner
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("the joiner joins at the head")
}

#[test]
fn a_members_core_answers_no_new_device_of_a_bot() {
    let keys = issuer();
    let (_server, _ada, bo, cy) = world_with_bot(&keys);
    let fresh = bot_client_as(&keys, 41, "device-bot-2");
    assert!(matches!(
        bo.resync_answer(G, &fresh.generate_key_package().unwrap()),
        Err(Error::PolicyRefused(DenyReason::ExternalJoin))
    ));
    assert_eq!(bot_leaves(&cy), vec!["device-bot".to_string()]);
}

#[test]
fn every_member_refuses_a_bots_new_device_by_resync() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy) = world_with_bot(&keys);
    let entry_before = meta_of(&cy)["bots"].clone();

    // A modified build answers and joins without the members' judgement.
    bo.act_as_build_skipping_resync_judge();
    let mut fresh = bot_client_as(&keys, 41, "device-bot-2");
    fresh.act_as_build_skipping_resync_judge();
    let join = resync_on_bos_answer(&bo, &mut fresh);
    for member in [&mut ada, &mut bo, &mut cy] {
        let opened = member
            .open_envelope(&join.commit)
            .unwrap()
            .expect("a G envelope");
        assert!(
            matches!(
                member.process_commit(G, &opened.inner),
                Err(Error::PolicyRefused(DenyReason::ExternalJoin))
            ),
            "a member's core took a bot's new device by resync"
        );
    }
    for member in [&ada, &bo, &cy] {
        assert_eq!(bot_leaves(member), vec!["device-bot".to_string()]);
    }
    assert_eq!(meta_of(&cy)["bots"], entry_before);

    // The admin still governs: adding a person, and removing one, go
    // through at every member.
    let mut dee = client(&keys, 5, DEE, "device-dee");
    let add = ada
        .add_member(G, &dee.generate_key_package().unwrap())
        .unwrap();
    send(&mut server, &mut ada, &add);
    bo.process_commit(G, &add.commit).unwrap();
    cy.process_commit(G, &add.commit).unwrap();
    dee.join_from_welcome(&add.welcome.unwrap()).unwrap();
    let removal = ada.remove_person(G, DEE).unwrap();
    send(&mut server, &mut ada, &removal);
    bo.process_commit(G, &removal.commit).unwrap();
    cy.process_commit(G, &removal.commit).unwrap();
    assert!(!cy
        .roster(G)
        .unwrap()
        .into_iter()
        .any(|e| e.identity.is_ok_and(|id| id.actor_id == DEE)));
}

#[test]
fn a_bots_same_device_still_rejoins_in_its_own_place() {
    let keys = issuer();
    let (mut server, mut ada, mut bo, mut cy) = world_with_bot(&keys);
    let entry_before = meta_of(&cy)["bots"].clone();
    // The same device (seed and id) that lost the group's state.
    let mut again = bot_client_as(&keys, 40, "device-bot");
    let join = resync_on_bos_answer(&bo, &mut again);
    server.submit_own(join.epoch).unwrap();
    for member in [&mut ada, &mut bo, &mut cy] {
        let opened = member
            .open_envelope(&join.commit)
            .unwrap()
            .expect("a G envelope");
        member.process_commit(G, &opened.inner).unwrap();
    }
    for member in [&ada, &bo, &cy] {
        assert_eq!(bot_leaves(member), vec!["device-bot".to_string()]);
    }
    assert_eq!(meta_of(&cy)["bots"], entry_before);
}

// SPDX-License-Identifier: MIT
//! A BOT IN A CALL GETS A PERSON'S MEDIA ONLY BY THEIR OK, AND A REMOVED BOT
//! STAYS OUT (docs/bots.md §What a bot receives, §Removing a bot
//! from a call).
//!
//! 1. A bot leaf is bound like any participant (its tile shows, a `Remove`
//!    names it), but a device seals it no grant until the client names its
//!    account in `grantBots`: a server that hands the bot every envelope
//!    still gives it no key and no session.
//! 2. Named, it gets the secret one step on, as a newcomer does. Dropped
//!    again, the secret rotates past it.
//! 3. A `Remove` of a bot's participant keeps that bot out of the call by
//!    its account: its signed `Joined` under a new participant id is
//!    refused.
//! 4. All of it only while the app has handed the core `bots.calls` on. Off,
//!    or not handed in yet, a device binds no bot leaf and grants it
//!    nothing: its signed `Joined` is refused, and one bound while it was on
//!    is unbound and rotated past at the next door.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use peachy_mls_core::call::{CallSignal, CallSignalBody, OpenedCallSignal};
use peachy_mls_core::{Client, ClientConfig, Incoming, PeachyStorage};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use support::{client, device_seed, held_identity, issuer, TestClock, DAY, HOUR, NOW};

const GROUP: &[u8] = b"22222222-2222-4222-8222-222222222222";
const CALL_ID: [u8; 16] = *b"0123456789abcdef";
const ADA: &str = "actor-ada";
const BO: &str = "actor-bo";
const BOT: &str = "actor-bot";
const BOT_DEVICE: &str = "device-bot";

fn meta_with(extra: &str) -> Vec<u8> {
    format!("{{\"v\":1,\"n\":\"Walk\",\"adm\":[\"{ADA}\"],\"pol\":{{\"bot\":\"adm\"}}{extra}}}")
        .into_bytes()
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

/// Hand `member`'s core `bots.calls` as the app would: on, off, or (None)
/// no value at all, as before the app's first evaluation.
fn bots_calls(member: &mut Client, on: Option<bool>) {
    let values: BTreeMap<String, bool> = on
        .map(|on| (peachy_mls_core::policy::BOTS_CALLS_FLAG.to_string(), on))
        .into_iter()
        .collect();
    member.adopt_remote_flags(values).unwrap();
}

/// Ada (admin), Bo and a bot seated by Ada, all at one epoch, each handed
/// `bots.calls` on.
fn three() -> Vec<Client> {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "device-ada");
    let mut bo = client(&server, 2, BO, "device-bo");
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(GROUP, &meta_with("")).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    let add_bo = ada
        .add_member(GROUP, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bo.join_from_welcome(&add_bo.welcome.unwrap()).unwrap();
    let mut bot = bot();
    let entry =
        format!("{{\"a\":\"{BOT}\",\"by\":\"{ADA}\",\"at\":{NOW},\"o\":\"{BO}\",\"gr\":[]}}");
    let meta = meta_with(&format!(
        ",\"bot\":\"member\",\"bots\":[{entry}],\"bat\":{NOW}"
    ));
    let bundle = ada
        .add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), &meta)
        .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    assert!(matches!(
        bo.process_commit(GROUP, &bundle.commit),
        Ok(Incoming::Commit(_))
    ));
    bot.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    let mut all = vec![ada, bo, bot];
    for member in &mut all {
        bots_calls(member, Some(true));
    }
    all
}

/// Each person's device names the bot (its person said OK).
fn ok_the_bot(all: &mut [Client], people: &[usize]) {
    for &i in people {
        let answer = media(
            &mut all[i],
            json!({"op": "grantBots", "callId": call_hex(), "actors": [BOT]}),
        );
        settle(all, i, sent(&answer));
    }
}

fn leaf(member: &Client) -> u32 {
    let device = member.identity().device_id.clone();
    member.leaf_of_device(GROUP, &device).unwrap()
}

fn try_open(member: &mut Client, envelope: &[u8]) -> Option<OpenedCallSignal> {
    let inner = member.open_envelope(envelope).unwrap().unwrap().inner;
    member.open_call_signal(GROUP, &inner).ok()
}

/// Deliver to every other member, the bot included (a server that copies
/// every envelope to the bot's device), until nobody owes anything.
fn settle(all: &mut [Client], from: usize, envelopes: Vec<Vec<u8>>) {
    let mut queue = vec![(from, envelopes)];
    while let Some((from, envelopes)) = queue.pop() {
        for envelope in &envelopes {
            for (i, member) in all.iter_mut().enumerate() {
                if i == from {
                    continue;
                }
                if let Some(opened) = try_open(member, envelope) {
                    if !opened.send.is_empty() {
                        queue.push((i, opened.send));
                    }
                }
            }
        }
    }
}

fn joined_envelope(member: &mut Client, participant: &str, session: &str) -> Vec<u8> {
    let signal = CallSignal::new(
        CALL_ID,
        CallSignalBody::Joined {
            participant_id: participant.into(),
            session_id: String::new(),
            track_names: vec![format!("{session}-audio")],
            leaf_index: leaf(member),
            media_key: Vec::new(),
            started_at_ms: 0,
            media_key_pq: Vec::new(),
            participation: None,
        },
    );
    member.seal_call_signal_on_mls_lane(GROUP, &signal).unwrap()
}

fn join(all: &mut [Client], i: usize, participant: &str, session: &str) {
    all[i]
        .call_media_start(
            GROUP,
            &CALL_ID,
            participant,
            session,
            &[format!("{session}-audio")],
        )
        .unwrap();
    let envelope = joined_envelope(&mut all[i], participant, session);
    settle(all, i, vec![envelope]);
    let grants = all[i].call_media_share(GROUP, &CALL_ID).unwrap();
    settle(all, i, grants);
}

fn media(member: &mut Client, request: Value) -> Value {
    let answer = member.call_media_json(GROUP, &request.to_string()).unwrap();
    serde_json::from_str(&answer).unwrap()
}

fn sent(answer: &Value) -> Vec<Vec<u8>> {
    answer["send"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hex| {
            let hex = hex.as_str().unwrap();
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect()
}

fn call_hex() -> String {
    CALL_ID.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `member` holds a key for the participant at `of`'s leaf.
fn keyed_for(member: &mut Client, of: u32) -> Option<bool> {
    member
        .call_media_keys(GROUP, &CALL_ID, false)
        .unwrap()
        .participants
        .iter()
        .find(|p| p.leaf_index == of)
        .map(|p| p.keyed)
}

#[test]
fn a_bot_nobody_said_ok_to_is_bound_but_sealed_no_grant() {
    let mut all = three();
    let (ada_leaf, bo_leaf, bot_leaf) = (leaf(&all[0]), leaf(&all[1]), leaf(&all[2]));
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 2, "p-bot", "s-bot");
    join(&mut all, 1, "p-bo", "s-bo");
    // Ada and Bo bound the bot: its tile shows.
    assert!(keyed_for(&mut all[0], bot_leaf).is_some());
    assert!(keyed_for(&mut all[1], bot_leaf).is_some());
    // Every envelope reached the bot, and it holds no key of theirs.
    assert_eq!(keyed_for(&mut all[2], ada_leaf), Some(false));
    assert_eq!(keyed_for(&mut all[2], bo_leaf), Some(false));
    // Ada and Bo hold each other's.
    assert_eq!(keyed_for(&mut all[0], bo_leaf), Some(true));
    assert_eq!(keyed_for(&mut all[1], ada_leaf), Some(true));
}

#[test]
fn naming_a_bot_grants_it_and_dropping_it_rotates_past_it() {
    let mut all = three();
    let (ada_leaf, bo_leaf, bot_leaf) = (leaf(&all[0]), leaf(&all[1]), leaf(&all[2]));
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 1, "p-bo", "s-bo");
    join(&mut all, 2, "p-bot", "s-bot");
    assert_eq!(keyed_for(&mut all[2], ada_leaf), Some(false));
    // Ada said OK: her device names the bot, and grants it.
    let answer = media(
        &mut all[0],
        json!({"op": "grantBots", "callId": call_hex(), "actors": [BOT]}),
    );
    settle(&mut all, 0, sent(&answer));
    assert_eq!(keyed_for(&mut all[2], ada_leaf), Some(true));
    assert_eq!(keyed_for(&mut all[2], bo_leaf), Some(false));
    // Bo, who never said OK, still reads Ada.
    assert_eq!(keyed_for(&mut all[1], ada_leaf), Some(true));
    // Naming it again owes nothing.
    let again = media(
        &mut all[0],
        json!({"op": "grantBots", "callId": call_hex(), "actors": [BOT]}),
    );
    assert!(sent(&again).is_empty());
    // Dropped: a rotation, granted to Bo and not to the bot.
    let dropped = media(
        &mut all[0],
        json!({"op": "grantBots", "callId": call_hex(), "actors": []}),
    );
    let rotation = sent(&dropped);
    assert!(!rotation.is_empty(), "dropping a granted bot rotates");
    settle(&mut all, 0, rotation);
    assert!(keyed_for(&mut all[0], bot_leaf).is_some(), "still bound");
}

#[test]
fn a_removed_bot_stays_out_under_a_new_participant_id() {
    let mut all = three();
    let bot_leaf = leaf(&all[2]);
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 2, "p-bot", "s-bot");
    assert!(keyed_for(&mut all[0], bot_leaf).is_some());
    // Bo, not an admin, removes it: any participant can.
    join(&mut all, 1, "p-bo", "s-bo");
    for i in [0, 1] {
        let answer = media(
            &mut all[i],
            json!({"op": "remove", "callId": call_hex(), "participantId": "p-bot"}),
        );
        settle(&mut all, i, sent(&answer));
        assert!(keyed_for(&mut all[i], bot_leaf).is_none(), "unbound");
    }
    // The bot's leaf comes back under the id its operator's own person
    // account joined with: refused at both.
    all[2].call_media_end(GROUP, &CALL_ID).unwrap();
    all[2]
        .call_media_start(
            GROUP,
            &CALL_ID,
            "p-operator",
            "s-op",
            &["s-op-audio".into()],
        )
        .unwrap();
    let envelope = joined_envelope(&mut all[2], "p-operator", "s-op");
    for i in [0, 1] {
        assert!(try_open(&mut all[i], &envelope).is_none(), "refused at {i}");
        assert!(keyed_for(&mut all[i], bot_leaf).is_none());
    }
    // And naming it again grants nothing.
    let answer = media(
        &mut all[0],
        json!({"op": "grantBots", "callId": call_hex(), "actors": [BOT]}),
    );
    assert!(sent(&answer).is_empty());
}

#[test]
fn a_device_that_never_bound_the_bot_keeps_it_out_when_told_whose_it_was() {
    let mut all = three();
    let bot_leaf = leaf(&all[2]);
    join(&mut all, 0, "p-ada", "s-ada");
    // Bo honors the Remove before the bot's Joined reaches him.
    let answer = media(
        &mut all[1],
        json!({"op": "remove", "callId": call_hex(), "participantId": "p-bot", "botActor": BOT}),
    );
    assert!(sent(&answer).is_empty());
    all[2]
        .call_media_start(GROUP, &CALL_ID, "p-bot-2", "s-bot", &["s-bot-audio".into()])
        .unwrap();
    let envelope = joined_envelope(&mut all[2], "p-bot-2", "s-bot");
    assert!(try_open(&mut all[1], &envelope).is_none());
    assert!(
        try_open(&mut all[0], &envelope).is_some(),
        "Ada never removed it"
    );
    let _ = bot_leaf;
}

#[test]
fn with_bots_calls_off_a_bots_joined_binds_nowhere_and_it_is_granted_nothing() {
    let mut all = three();
    let (ada_leaf, bo_leaf, bot_leaf) = (leaf(&all[0]), leaf(&all[1]), leaf(&all[2]));
    // Ada's app handed in off; Bo's has handed in nothing yet.
    bots_calls(&mut all[0], Some(false));
    bots_calls(&mut all[1], None);
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 1, "p-bo", "s-bo");
    // Both said OK to the bot: only the flag keeps it out.
    ok_the_bot(&mut all, &[0, 1]);
    join(&mut all, 2, "p-bot", "s-bot");
    let again = joined_envelope(&mut all[2], "p-bot", "s-bot");
    for i in [0, 1] {
        assert!(
            try_open(&mut all[i], &again).is_none(),
            "the bot's Joined is refused at {i}"
        );
        assert!(
            keyed_for(&mut all[i], bot_leaf).is_none(),
            "the bot is not bound at {i}"
        );
    }
    // Every envelope reached the bot, and it holds no key of theirs.
    assert_ne!(keyed_for(&mut all[2], ada_leaf), Some(true));
    assert_ne!(keyed_for(&mut all[2], bo_leaf), Some(true));
    // The people's call is whole.
    assert_eq!(keyed_for(&mut all[0], bo_leaf), Some(true));
    assert_eq!(keyed_for(&mut all[1], ada_leaf), Some(true));
}

#[test]
fn devices_that_disagree_on_bots_calls_keep_the_peoples_call_whole() {
    let mut all = three();
    let (ada_leaf, bo_leaf, bot_leaf) = (leaf(&all[0]), leaf(&all[1]), leaf(&all[2]));
    // Ada's device has not refreshed past off; Bo's sees on.
    bots_calls(&mut all[0], Some(false));
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 1, "p-bo", "s-bo");
    ok_the_bot(&mut all, &[0, 1]);
    join(&mut all, 2, "p-bot", "s-bot");
    assert!(keyed_for(&mut all[0], bot_leaf).is_none(), "off: not bound");
    assert!(keyed_for(&mut all[1], bot_leaf).is_some(), "on: bound");
    // The bot reads Bo, who sees on and said OK, and not Ada.
    assert_eq!(keyed_for(&mut all[2], bo_leaf), Some(true));
    assert_ne!(keyed_for(&mut all[2], ada_leaf), Some(true));
    // Ada and Bo still read each other.
    assert_eq!(keyed_for(&mut all[0], bo_leaf), Some(true));
    assert_eq!(keyed_for(&mut all[1], ada_leaf), Some(true));
}

#[test]
fn bots_calls_turned_off_mid_call_unbinds_the_bot_and_rotates_past_it() {
    let mut all = three();
    let (ada_leaf, bo_leaf, bot_leaf) = (leaf(&all[0]), leaf(&all[1]), leaf(&all[2]));
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 1, "p-bo", "s-bo");
    ok_the_bot(&mut all, &[0, 1]);
    join(&mut all, 2, "p-bot", "s-bot");
    assert_eq!(keyed_for(&mut all[2], ada_leaf), Some(true), "on: granted");
    // The kill switch reaches Ada's device.
    bots_calls(&mut all[0], Some(false));
    let answer = media(&mut all[0], json!({"op": "epoch", "callId": call_hex()}));
    let rotation = sent(&answer);
    assert!(
        !rotation.is_empty(),
        "turning it off rotates past a granted bot"
    );
    assert!(keyed_for(&mut all[0], bot_leaf).is_none(), "unbound");
    let mut to_bo = 0;
    for envelope in &rotation {
        let at_bo = try_open(&mut all[1], envelope).expect("Bo opens the rotation");
        to_bo += usize::from(at_bo.media.is_some());
        let at_bot = try_open(&mut all[2], envelope).expect("the bot opens the signal");
        assert!(at_bot.media.is_none(), "no grant to the bot");
    }
    assert!(to_bo >= 1, "the fresh secret goes to Bo");
    // Bo, still on, keeps the bot and Ada.
    assert!(keyed_for(&mut all[1], bot_leaf).is_some());
    assert_eq!(keyed_for(&mut all[1], ada_leaf), Some(true));
    assert_eq!(keyed_for(&mut all[0], bo_leaf), Some(true));
}

#[test]
fn a_bots_joined_before_the_flags_arrive_is_dropped_and_binds_when_sent_again() {
    let mut all = three();
    let (bo_leaf, bot_leaf) = (leaf(&all[1]), leaf(&all[2]));
    bots_calls(&mut all[1], None);
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 1, "p-bo", "s-bo");
    ok_the_bot(&mut all, &[1]);
    join(&mut all, 2, "p-bot", "s-bot");
    assert!(
        keyed_for(&mut all[1], bot_leaf).is_none(),
        "refused: no flags yet"
    );
    // The flags arrive: nothing held is judged again.
    bots_calls(&mut all[1], Some(true));
    assert!(
        keyed_for(&mut all[1], bot_leaf).is_none(),
        "the refused Joined is gone"
    );
    assert_ne!(keyed_for(&mut all[2], bo_leaf), Some(true));
    // The bot's next signed Joined binds it, and Bo's OK grants it.
    let envelope = joined_envelope(&mut all[2], "p-bot", "s-bot");
    let opened = try_open(&mut all[1], &envelope).expect("bound now");
    settle(&mut all, 1, opened.send);
    assert!(keyed_for(&mut all[1], bot_leaf).is_some());
    assert_eq!(keyed_for(&mut all[2], bo_leaf), Some(true));
}

#[test]
fn bots_calls_turned_off_rotates_past_the_bot_at_the_next_door_of_any_kind() {
    for door in ["apply", "grantBots", "a signal opened"] {
        let mut all = three();
        let (ada_leaf, bot_leaf) = (leaf(&all[0]), leaf(&all[2]));
        join(&mut all, 0, "p-ada", "s-ada");
        join(&mut all, 1, "p-bo", "s-bo");
        ok_the_bot(&mut all, &[0, 1]);
        join(&mut all, 2, "p-bot", "s-bot");
        assert_eq!(keyed_for(&mut all[2], ada_leaf), Some(true), "on: granted");
        bots_calls(&mut all[0], Some(false));
        let rotation = match door {
            "apply" => sent(&media(
                &mut all[0],
                json!({"op": "apply", "callId": call_hex()}),
            )),
            "grantBots" => sent(&media(
                &mut all[0],
                json!({"op": "grantBots", "callId": call_hex(), "actors": [BOT]}),
            )),
            _ => {
                // Bo's next beat, as a heartbeat reaches Ada every 10 s.
                let beat = joined_envelope(&mut all[1], "p-bo", "s-bo");
                try_open(&mut all[0], &beat).expect("Ada opens it").send
            }
        };
        assert!(!rotation.is_empty(), "{door} rotates past the bot");
        assert!(
            keyed_for(&mut all[0], bot_leaf).is_none(),
            "{door}: unbound"
        );
        let mut to_bo = 0;
        for envelope in &rotation {
            if let Some(at_bo) = try_open(&mut all[1], envelope) {
                to_bo += usize::from(at_bo.media.is_some());
            }
            if let Some(at_bot) = try_open(&mut all[2], envelope) {
                assert!(at_bot.media.is_none(), "{door}: no grant to the bot");
            }
        }
        assert!(to_bo >= 1, "{door}: the fresh secret goes to Bo");
        let again = sent(&media(
            &mut all[0],
            json!({"op": "apply", "callId": call_hex()}),
        ));
        assert!(again.is_empty(), "{door}: one rotation, nothing owed after");
    }
}

#[test]
fn bots_calls_off_then_on_binds_the_bot_again_at_its_next_joined() {
    let mut all = three();
    let bot_leaf = leaf(&all[2]);
    join(&mut all, 0, "p-ada", "s-ada");
    join(&mut all, 1, "p-bo", "s-bo");
    ok_the_bot(&mut all, &[0, 1]);
    join(&mut all, 2, "p-bot", "s-bot");
    bots_calls(&mut all[0], Some(false));
    let rotation = sent(&media(
        &mut all[0],
        json!({"op": "epoch", "callId": call_hex()}),
    ));
    let grants_bot = |bot: &mut Client, envelopes: &[Vec<u8>]| {
        envelopes
            .iter()
            .filter_map(|envelope| try_open(bot, envelope))
            .any(|opened| opened.media.is_some())
    };
    assert!(!rotation.is_empty(), "off: rotates past the bot");
    assert!(
        !grants_bot(&mut all[2], &rotation),
        "off: no grant to the bot"
    );
    for envelope in &rotation {
        try_open(&mut all[1], envelope).expect("Bo opens the rotation");
    }
    assert!(keyed_for(&mut all[0], bot_leaf).is_none(), "off: unbound");
    bots_calls(&mut all[0], Some(true));
    // The bot's next beat binds it, and Ada's OK grants it the new secret.
    let envelope = joined_envelope(&mut all[2], "p-bot", "s-bot");
    let mut out = try_open(&mut all[0], &envelope).expect("bound again").send;
    assert!(keyed_for(&mut all[0], bot_leaf).is_some(), "on: bound");
    out.extend(sent(&media(
        &mut all[0],
        json!({"op": "grantBots", "callId": call_hex(), "actors": [BOT]}),
    )));
    assert!(grants_bot(&mut all[2], &out), "on: granted again");
}

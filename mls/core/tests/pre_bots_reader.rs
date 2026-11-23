// SPDX-License-Identifier: MIT
//! A PRE-BOTS READER IS NEVER HANDED A BOT.
//!
//! `mls/fixtures/pre-bots-reader.json` is what the oldest core on people's
//! devices advertises and reads, generated from that core's own code
//! (`pre_bots_reader_gen.rs`). This replay holds the current core to it:
//!
//! 1. the current core's leaves advertise the release's extension types plus
//!    `peachy_bot_aware` (0xF1AB), `peachy_large_trees` (0xF1B0),
//!    `peachy_stamp_key` (0xF1B2) and `peachy_kt_proofs` (0xF1B6), and
//!    nothing else (the release carries an unknown code point, which a
//!    separate guard of the apps' cores checks);
//! 2. the release refuses every bot credential, so it can never read a bot
//!    as a person, and the current core reads the same `pdc3` as a bot;
//! 3. a leaf advertising only the release's set joins a bot-free group as
//!    before, stops a bot from being seated while it is in the group, and
//!    cannot be added to a group that seats one: OpenMLS refuses requiring
//!    0xF1AB while a leaf lacks it, and an Add of a leaf that lacks it.

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

use peachy_mls_core::credential::BotClaim;
use peachy_mls_core::issuer::device_key_pair;
use peachy_mls_core::{leaf_extension_types, DeviceCredential};
use serde_json::Value;
use support::issuer;

const BOT_AWARE: u16 = 0xF1AB;
const LARGE_TREES: u16 = 0xF1B0;
const STAMP_KEY: u16 = peachy_mls_core::stamps::PEACHY_STAMP_KEY;
const KT_PROOFS: u16 = peachy_mls_core::capabilities::PEACHY_KT_PROOFS;
const LONG_DIRECTORY: u16 = peachy_mls_core::capabilities::PEACHY_LONG_DIRECTORY;

// The probe's inputs, as `pre_bots_reader_gen.rs` mints them.
const PROBE_IAT: i64 = 1_789_513_200;
const PROBE_EXP: i64 = 1_792_108_800;
const PROBE_ACTOR: &str = "actor-bot";
const PROBE_DEVICE: &str = "device-bot";
const PROBE_SEED: [u8; 32] = [0x55; 32];

fn fixture() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/pre-bots-reader.json"
    );
    serde_json::from_slice(&std::fs::read(path).expect("the fixture")).expect("JSON")
}

fn release_types() -> Vec<u16> {
    let fixture = fixture();
    let mut types: Vec<u16> = fixture["core"]["leafExtensionTypes"]
        .as_array()
        .expect("leafExtensionTypes")
        .iter()
        .map(|t| u16::from_str_radix(t.as_str().unwrap(), 16).expect("hex"))
        .collect();
    types.sort();
    types
}

fn read_of(id: &str) -> (Vec<u8>, String) {
    let fixture = fixture();
    let read = fixture["core"]["credentialReads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no {id} read"))
        .clone();
    (
        // Split at its dots in the fixture (see the generator).
        read["token"]
            .as_array()
            .unwrap()
            .iter()
            .map(|part| part.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(".")
            .into_bytes(),
        read["verdict"].as_str().unwrap().to_string(),
    )
}

#[test]
fn the_fixture_is_from_the_oldest_core_in_use() {
    // The oldest core on people's devices.
    assert_eq!(fixture()["release"]["core"], "0.1.0");
}

#[test]
fn this_core_advertises_the_release_set_plus_bot_aware_large_trees_the_stamp_key_kt_proofs_and_the_long_directory_and_nothing_else(
) {
    let release = release_types();
    assert!(!release.contains(&BOT_AWARE), "the release advertises f1ab");
    assert!(
        !release.contains(&LARGE_TREES),
        "the release advertises f1b0"
    );
    assert!(!release.contains(&STAMP_KEY), "the release advertises f1b2");
    assert!(!release.contains(&KT_PROOFS), "the release advertises f1b6");
    assert!(
        !release.contains(&LONG_DIRECTORY),
        "the release advertises f1b7"
    );
    let mut ours = leaf_extension_types();
    ours.sort();
    let mut expected = release;
    expected.push(BOT_AWARE);
    expected.push(LARGE_TREES);
    expected.push(STAMP_KEY);
    expected.push(KT_PROOFS);
    expected.push(LONG_DIRECTORY);
    expected.sort();
    assert_eq!(ours, expected);
}

#[test]
fn the_release_refuses_every_bot_credential_and_this_core_reads_them_as_bots() {
    let (person, verdict) = read_of("pdc1");
    assert_eq!(verdict, "accepted");
    let parsed = DeviceCredential::parse(&person).expect("this core reads a pdc1");
    assert_eq!(parsed.bot(), None);

    let (bot, verdict) = read_of("pdc3");
    assert_ne!(verdict, "accepted", "the release reads a pdc3");
    let (_, public) = device_key_pair(&PROBE_SEED);
    let minted = issuer()
        .issue_bot(PROBE_ACTOR, PROBE_DEVICE, &public, PROBE_IAT, PROBE_EXP)
        .unwrap();
    assert_eq!(
        String::from_utf8(minted).unwrap(),
        String::from_utf8(bot.clone()).unwrap(),
        "the probe is the canonical pdc3 this core mints"
    );
    let parsed = DeviceCredential::parse(&bot).expect("this core reads a pdc3");
    assert_eq!(parsed.bot(), Some(&BotClaim));

    let (mixed, verdict) = read_of("pdc1-with-bot-keys");
    assert_ne!(verdict, "accepted");
    assert!(
        DeviceCredential::parse(&mixed).is_err(),
        "a pdc1 with bot keys reads"
    );
}

#[cfg(feature = "test-forgery")]
mod with_a_release_leaf {
    use super::*;
    use peachy_mls_core::{Client, ClientConfig, PeachyStorage};
    use support::{client, device_seed, held_identity, TestClock, DAY, HOUR, NOW};

    const GROUP: &[u8] = b"11111111-1111-4111-8111-111111111111";

    fn meta(extra: &str) -> Vec<u8> {
        format!(
            "{{\"v\":1,\"n\":\"Walk\",\"adm\":[\"actor-ada\"],\"pol\":{{\"bot\":\"adm\"}}{extra}}}"
        )
        .into_bytes()
    }

    fn seated_meta() -> Vec<u8> {
        meta(&format!(
            ",\"bot\":\"member\",\"bots\":[{{\"a\":\"actor-bot\",\"by\":\"actor-ada\",\"at\":{NOW},\"o\":\"actor-bo\",\"gr\":[]}}],\"bat\":{NOW}"
        ))
    }

    fn bot() -> Client {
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
    }

    /// Ada's group with `extra` in its state, and Old, a device of the
    /// release (its leaf advertising only the release's set), seated in it.
    fn group_with_release_leaf(extra: &str) -> (Client, Client) {
        let server = issuer();
        let mut ada = client(&server, 1, "actor-ada", "device-ada");
        let mut old = client(&server, 2, "actor-old", "device-old");
        ada.create_group(GROUP).unwrap();
        ada.set_group_meta(GROUP, &meta(extra)).unwrap();
        ada.merge_pending_commit(GROUP).unwrap();
        let package = old.forge_key_package_advertising(&release_types()).unwrap();
        let add = ada
            .add_member(GROUP, &package)
            .expect("a release leaf joins a group with no bots seated");
        ada.merge_pending_commit(GROUP).unwrap();
        old.join_from_welcome(&add.welcome.unwrap())
            .expect("the release leaf takes the Welcome");
        (ada, old)
    }

    #[test]
    fn a_release_leaf_joins_a_bot_free_group() {
        group_with_release_leaf("");
        group_with_release_leaf(",\"bot\":\"off\"");
    }

    #[test]
    fn a_group_holding_a_release_leaf_cannot_seat_a_bot() {
        let (mut ada, _old) = group_with_release_leaf("");
        let bot = bot();
        let refused =
            ada.add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), &seated_meta());
        assert!(refused.is_err(), "{refused:?}");
        assert!(!ada.has_pending_commit(GROUP).unwrap());
    }

    #[test]
    fn a_release_leaf_cannot_join_a_group_that_seats_a_bot() {
        let server = issuer();
        let mut ada = client(&server, 1, "actor-ada", "device-ada");
        ada.create_group(GROUP).unwrap();
        ada.set_group_meta(GROUP, &meta("")).unwrap();
        ada.merge_pending_commit(GROUP).unwrap();
        let bot = bot();
        ada.add_bot_with_meta(GROUP, &bot.generate_key_package().unwrap(), &seated_meta())
            .expect("an admin seats a bot");
        ada.merge_pending_commit(GROUP).unwrap();

        let old = client(&server, 2, "actor-old", "device-old");
        let package = old.forge_key_package_advertising(&release_types()).unwrap();
        let refused = ada.add_member(GROUP, &package);
        assert!(refused.is_err(), "{refused:?}");
        assert!(!ada.has_pending_commit(GROUP).unwrap());
    }

    #[test]
    fn every_member_reads_which_leaves_can_sit_beside_a_bot() {
        // What "Can't add @tower until Old updates Peachy" counts: the
        // release's leaf lacks f1ab, this core's carries it, and both
        // devices read the same answer at the same roster entry.
        let (ada, old) = group_with_release_leaf("");
        for reader in [&ada, &old] {
            let roster = reader.roster(GROUP).unwrap();
            assert_eq!(roster.len(), 2);
            for entry in &roster {
                let device = entry.identity.as_ref().unwrap().device_id.as_str();
                let supports = reader.member_supports_bot(GROUP, entry.leaf_index).unwrap();
                assert_eq!(supports, device == "device-ada", "{device}");
            }
            assert!(matches!(
                reader.member_supports_bot(GROUP, 7),
                Err(peachy_mls_core::Error::NoSuchMember)
            ));
            assert!(matches!(
                reader.member_supports_bot(b"no-such-group", 0),
                Err(peachy_mls_core::Error::NoSuchGroup)
            ));
        }
    }

    #[test]
    fn a_release_leaf_is_never_renewed_for_bots() {
        // Old's device upgraded: its leaf, made by the release, lacks f1ab.
        // No group renews it for that, whatever its bot mode: the release
        // that brings f1ab causes no renewal of its own, and the periodic
        // rotation brings it in.
        for extra in ["", ",\"bot\":\"off\"", ",\"bot\":\"member\""] {
            let (_ada, old) = group_with_release_leaf(extra);
            assert!(!old.leaf_capabilities_stale(GROUP).unwrap(), "{extra}");
        }
    }
}

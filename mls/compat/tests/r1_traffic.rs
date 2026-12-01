// SPDX-License-Identifier: MIT
//! R1 TRAFFIC THROUGH AN OLD CORE.
//!
//! The release that brings bots (core 0.3.0, R1) must change nothing a
//! device on a released core sees while bots are off. Its key packages, leaf
//! renewals and Welcomes differ from a released core's in one way, the
//! `peachy_bot_aware` (0xF1AB) capability every leaf now advertises, and this
//! holds that a released core takes all three, and that the current core
//! takes the released one's, through real groups:
//!
//! 1. an old group seats an R1 device from its key package, and the two talk;
//! 2. the R1 device renews its leaf and the old member takes the commit;
//! 3. an R1 group seats an old device by Welcome, goes on adding and
//!    renewing, and takes the old device's own renewal;
//! 4. an R1 group holding an old device reads its leaf as lacking the
//!    capability, and never seats a bot;
//! 5. under `pol.meta: "adm"` and `pol.acp: "any"` a released core refuses
//!    a plain member's `bot` (`"off"` included), which R1 allows her: so
//!    builds up to 2026-11-30 wrote it only where every leaf carried the
//!    capability. Since then a client writes it whatever the leaves say: no
//!    core before 0.3.0 is served (docs/bots.md §A leaf that
//!    doesn't read bots).
//!
//! `old` is whichever released core `build/old-core` holds (see Cargo.toml):
//! the `old-cores` CI job runs this once per core still on people's devices,
//! and once against 0.2.0. Tests 4 and 5 are about a core from before bots
//! and pass trivially against one that lists 0xF1AB (a core at today's
//! minimum), whose own cases are `tests/bots_beside_old_cores.rs`.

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
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let token = issuer
            .issue($actor, $device, &public, now - 3_600, now + 30 * 86_400)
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

const META: &[u8] = br#"{"v":1,"n":"Walk","adm":["actor-ada"]}"#;

macro_rules! says {
    ($from:expr, $to:expr, $group:expr, $words:expr) => {{
        let message = $from.encrypt($group, $words).expect("encrypt");
        match $to.process_message($group, &message) {
            Ok(incoming) => {
                let text = format!("{incoming:?}");
                assert!(
                    text.contains("Application"),
                    "not an application message: {text}"
                );
            }
            Err(err) => panic!("the message did not open: {err}"),
        }
    }};
}

#[test]
fn an_old_group_seats_an_r1_device_and_takes_its_renewal() {
    let group = b"11111111-1111-4111-8111-000000000001";
    let mut ada = open!(old, 1, "actor-ada", "device-ada");
    let mut bo = open!(new, 2, "actor-bo", "device-bo");
    ada.create_group(group).unwrap();
    ada.set_group_meta(group, META).unwrap();
    ada.merge_pending_commit(group).unwrap();

    let add = ada
        .add_member(group, &bo.generate_key_package().unwrap())
        .expect("an old core adds an R1 key package");
    ada.merge_pending_commit(group).unwrap();
    bo.join_from_welcome(&add.welcome.expect("a Welcome"))
        .expect("the R1 device takes the old core's Welcome");
    says!(bo, ada, group, b"hello from R1");
    says!(ada, bo, group, b"hello from the release");

    let renewal = bo.self_update(group).expect("an R1 renewal");
    ada.process_commit(group, &renewal.commit)
        .expect("the old core takes the R1 leaf renewal");
    bo.merge_pending_commit(group).unwrap();
    says!(bo, ada, group, b"after the renewal");

    let renewal = ada.self_update(group).expect("an old renewal");
    bo.process_commit(group, &renewal.commit)
        .expect("the R1 core takes the old leaf renewal");
    ada.merge_pending_commit(group).unwrap();
    says!(ada, bo, group, b"and back");
}

#[test]
fn an_r1_group_seats_an_old_device_by_welcome_and_goes_on() {
    let group = b"11111111-1111-4111-8111-000000000002";
    let mut ada = open!(new, 1, "actor-ada", "device-ada");
    let mut bo = open!(old, 2, "actor-bo", "device-bo");
    let mut cy = open!(new, 3, "actor-cy", "device-cy");
    ada.create_group(group).unwrap();
    ada.set_group_meta(group, META).unwrap();
    ada.merge_pending_commit(group).unwrap();

    let add_bo = ada
        .add_member(group, &bo.generate_key_package().unwrap())
        .expect("an R1 core adds an old key package");
    ada.merge_pending_commit(group).unwrap();
    bo.join_from_welcome(&add_bo.welcome.expect("a Welcome"))
        .expect("the old core takes the R1 Welcome");
    says!(ada, bo, group, b"welcome");

    let add_cy = ada
        .add_member(group, &cy.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    bo.process_commit(group, &add_cy.commit)
        .expect("the old core takes an R1 add");
    cy.join_from_welcome(&add_cy.welcome.unwrap()).unwrap();

    let renewal = cy.self_update(group).expect("an R1 renewal");
    ada.process_commit(group, &renewal.commit).unwrap();
    bo.process_commit(group, &renewal.commit)
        .expect("the old core takes the R1 leaf renewal");
    cy.merge_pending_commit(group).unwrap();

    let renewal = bo.self_update(group).expect("an old renewal");
    ada.process_commit(group, &renewal.commit)
        .expect("the R1 core takes the old leaf renewal");
    cy.process_commit(group, &renewal.commit).unwrap();
    bo.merge_pending_commit(group).unwrap();
    says!(bo, cy, group, b"from the release");
    says!(cy, bo, group, b"from R1");
}

#[test]
fn an_r1_group_holding_an_old_device_never_seats_a_bot() {
    let group = b"11111111-1111-4111-8111-000000000003";
    let mut ada = open!(new, 1, "actor-ada", "device-ada");
    let mut bo = open!(old, 2, "actor-bo", "device-bo");
    ada.create_group(group).unwrap();
    ada.set_group_meta(
        group,
        br#"{"v":1,"n":"Walk","adm":["actor-ada"],"pol":{"bot":"adm"}}"#,
    )
    .unwrap();
    ada.merge_pending_commit(group).unwrap();
    let add = ada
        .add_member(group, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    bo.join_from_welcome(&add.welcome.unwrap()).unwrap();
    if released_core_lists_bot_aware(&ada, group) {
        println!("the old core lists 0xF1AB: tests/bots_beside_old_cores.rs covers it");
        return;
    }

    // The leaf a released core made reads as one that cannot sit beside a
    // bot; the current core's own reads as one that can.
    for entry in ada.roster(group).unwrap() {
        let device = entry.identity.as_ref().unwrap().device_id.clone();
        let supports = ada.member_supports_bot(group, entry.leaf_index).unwrap();
        assert_eq!(supports, device == "device-ada", "{device}");
    }

    let issuer = new::issuer::TestIssuer::from_seed(&[7u8; 32]);
    let seed = [0x40u8; 32];
    let (_, public) = new::issuer::device_key_pair(&seed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let token = issuer
        .issue_bot(
            "actor-bot",
            "device-bot",
            &public,
            now - 3_600,
            now + 86_400,
        )
        .unwrap();
    let held =
        new::account_identity_public_key(&new::issuer::TestIssuer::test_account_key("actor-bot"))
            .unwrap();
    let bot = new::Client::new(
        new::ClientConfig::new(token, seed, issuer.trusted_keys().unwrap())
            .with_storage(new::PeachyStorage::in_memory())
            .with_own_account_identity(Some(held)),
    )
    .unwrap();
    let seated = br#"{"v":1,"n":"Walk","adm":["actor-ada"],"pol":{"bot":"adm"},"bot":"member","bots":[{"a":"actor-bot","by":"actor-ada","at":1794400000,"o":"actor-bo","gr":[]}],"bat":1794400000}"#;
    let refused = ada.add_bot_with_meta(group, &bot.generate_key_package().unwrap(), seated);
    // Refused for the one reason that matters: the old leaf lacks
    // `peachy_bot_aware`, which a group seating a bot requires.
    assert!(
        matches!(refused, Err(new::Error::ExtensionUnsupportedByMember(_))),
        "a bot was seated beside an old device, or refused for another reason: {refused:?}"
    );
    assert!(!ada.has_pending_commit(group).unwrap());
}

/// Whether the released core's leaf (`device-bo`) lists 0xF1AB: a core at
/// or after 0.3.0, for which tests 4 and 5 say nothing.
fn released_core_lists_bot_aware(client: &new::Client, group: &[u8]) -> bool {
    client
        .roster(group)
        .unwrap()
        .iter()
        .find(|entry| entry.identity.as_ref().unwrap().device_id == "device-bo")
        .is_some_and(|entry| client.member_supports_bot(group, entry.leaf_index).unwrap())
}

/// Whether every leaf of `group` advertises `peachy_bot_aware` (0xF1AB), as
/// an R1 client asked before it wrote the chat's `bot` key.
fn all_leaves_bot_aware(client: &new::Client, group: &[u8]) -> bool {
    client
        .roster(group)
        .unwrap()
        .iter()
        .all(|entry| client.member_supports_bot(group, entry.leaf_index).unwrap())
}

/// Ada (admin, R1), Bo (a released core) and Cy (a plain member, R1) in
/// `group`, whose state is `{<base>}`. Cy's write of `{<base>,<write>}`,
/// which R1 lets her make, is refused by the released core as an admin's
/// change, and the leaf rule holds it back while Bo's leaf lacks 0xF1AB.
/// With Bo's leaf removed, every leaf carries it and the same write is taken.
fn held_back_beside_a_released_leaf(group: &[u8], base: &str, write: &str) {
    let mut ada = open!(new, 1, "actor-ada", "device-ada");
    let mut bo = open!(old, 2, "actor-bo", "device-bo");
    let mut cy = open!(new, 3, "actor-cy", "device-cy");
    ada.create_group(group).unwrap();
    ada.set_group_meta(group, format!("{{{base}}}").as_bytes())
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    let add_bo = ada
        .add_member(group, &bo.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    bo.join_from_welcome(&add_bo.welcome.unwrap()).unwrap();
    let add_cy = ada
        .add_member(group, &cy.generate_key_package().unwrap())
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    bo.process_commit(group, &add_cy.commit).unwrap();
    cy.join_from_welcome(&add_cy.welcome.unwrap()).unwrap();

    let next = format!("{{{base},{write}}}");
    if released_core_lists_bot_aware(&ada, group) {
        // A core at 0.3.0 or later takes it, which is why a client no longer
        // holds the write back beside any leaf.
        let commit = cy.set_group_meta(group, next.as_bytes()).unwrap();
        bo.process_commit(group, &commit.commit)
            .unwrap_or_else(|err| panic!("a 0.3.0 core refused a plain member's {write}: {err}"));
        return;
    }

    // Bo's leaf lacks the capability, so Cy's client holds the write back.
    assert!(!all_leaves_bot_aware(&cy, group));
    assert!(!all_leaves_bot_aware(&ada, group));
    // What it holds back: R1 builds the write, and the released core
    // refuses it as an admin's change.
    let commit = cy
        .set_group_meta(group, next.as_bytes())
        .unwrap_or_else(|err| panic!("R1 refused a plain member's {write}: {err}"));
    let refused = bo.process_commit(group, &commit.commit);
    assert!(
        matches!(
            refused,
            Err(old::Error::PolicyRefused(
                old::rules::DenyReason::MetaNeedsAdmin
            ))
        ),
        "the released core took a plain member's {write}, or refused it for another reason: {refused:?}"
    );
    cy.clear_pending_commit(group).unwrap();

    // With Bo's leaf gone every leaf carries 0xF1AB, and the same write is
    // taken.
    let bo_leaf = ada
        .roster(group)
        .unwrap()
        .into_iter()
        .find(|entry| entry.identity.as_ref().unwrap().device_id == "device-bo")
        .unwrap();
    let removal = ada
        .remove_member(group, bo_leaf.leaf_index, &bo_leaf.leaf_key)
        .unwrap();
    ada.merge_pending_commit(group).unwrap();
    cy.process_commit(group, &removal.commit).unwrap();
    assert!(all_leaves_bot_aware(&cy, group));
    let commit = cy.set_group_meta(group, next.as_bytes()).unwrap();
    ada.process_commit(group, &commit.commit)
        .unwrap_or_else(|err| panic!("an R1 admin refused a plain member's {write}: {err}"));
    cy.merge_pending_commit(group).unwrap();
    says!(cy, ada, group, b"written");
}

#[test]
fn a_released_core_refuses_a_members_bot_mode_under_open_acp_so_r1_writes_none_beside_it() {
    // Under `pol.acp: "any"` R1 lets any member change `bot`, as it does
    // `acp`; under `pol.meta: "adm"` a released core reads it as a key it
    // does not know, an admin's. Turning bots off included.
    held_back_beside_a_released_leaf(
        b"11111111-1111-4111-8111-000000000005",
        r#""v":1,"n":"Walk","adm":["actor-ada"],"pol":{"meta":"adm","acp":"any"}"#,
        r#""bot":"off""#,
    );
}

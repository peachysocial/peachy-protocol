// SPDX-License-Identifier: MIT
//! A GROUP'S NAME AND PHOTO, CARRIED IN ITS OWN STATE.
//!
//! `mls/core/src/group_meta.rs` says why the name is a GroupContext extension
//! (docs/sealed-messages.md §The name is in the group). This
//! file holds the two claims that decision rests on, over the real wire bytes:
//!
//! 1. **The commit that sets it does not carry it readably.** The delivery
//!    service stores every commit verbatim (the delivery service's stored commit bytes); a
//!    rename whose bytes contain the name would be a rename the server can
//!    read. Planted beside a CONTROL that proves the scan can see it: the same
//!    commit built under the plaintext-handshake policy builds used before
//!    handshakes were sealed DOES contain the name, found by the same function.
//! 2. **A member added later learns it from the Welcome, which does not carry
//!    it readably either.** The server routes Welcomes verbatim too.
//!
//! And the parts that make it usable: any member may rename (it is not an
//! admin act), a second rename replaces the first, and a leaf seated before
//! the extension existed is renewed by the path every client already runs.

mod support;

use openmls::prelude::MIXED_PLAINTEXT_WIRE_FORMAT_POLICY;
use peachy_mls_core::{DenyReason, Error, Incoming};
use support::{client, issuer};

const GROUP: &[u8] = b"peachy-group-meta";

/// The value every client's codec writes (mls/fixtures/formats/group-meta.json).
const NAMED: &[u8] = "{\"v\":1,\"n\":\"Alice's cardiology results\"}".as_bytes();
const NEEDLE: &[u8] = b"cardiology";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    assert!(!needle.is_empty(), "an empty needle is in everything");
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn two_member_group() -> (peachy_mls_core::Client, peachy_mls_core::Client) {
    let server = issuer();
    let mut ada = client(&server, 1, "actor-ada", "device-ada-phone");
    let mut bo = client(&server, 2, "actor-bo", "device-bo-phone");
    ada.create_group(GROUP).expect("create");
    let bo_kp = bo.generate_key_package().expect("bo key package");
    let added = ada.add_member(GROUP, &bo_kp).expect("add bo");
    ada.merge_pending_commit(GROUP).expect("merge the add");
    bo.join_from_welcome(&added.welcome.expect("welcome"))
        .expect("bo joins");
    (ada, bo)
}

#[test]
fn a_new_group_has_no_meta_and_costs_nothing() {
    let (ada, bo) = two_member_group();
    assert_eq!(ada.group_meta(GROUP).expect("meta"), None);
    assert_eq!(bo.group_meta(GROUP).expect("meta"), None);
    assert!(!ada.leaf_capabilities_stale(GROUP).expect("caps"));
    assert!(!bo.leaf_capabilities_stale(GROUP).expect("caps"));
}

#[test]
fn a_rename_reaches_the_other_member_and_its_bytes_do_not_carry_the_name() {
    let (mut ada, mut bo) = two_member_group();

    let bundle = ada
        .set_group_meta(GROUP, NAMED)
        .expect("any member may rename");
    assert!(bundle.welcome.is_none(), "a rename invites nobody");
    assert!(
        !contains(&bundle.commit, NEEDLE),
        "the rename commit carries the name where the delivery service can read it"
    );
    // Staged, not merged.
    assert_eq!(ada.group_meta(GROUP).expect("meta"), None);
    ada.merge_pending_commit(GROUP).expect("merge");
    assert_eq!(ada.group_meta(GROUP).expect("meta").as_deref(), Some(NAMED));

    match bo
        .process_commit(GROUP, &bundle.commit)
        .expect("bo processes it")
    {
        Incoming::Commit(outcome) => {
            assert_eq!(outcome.sender.actor_id, "actor-ada");
        }
        other => panic!("expected a commit, got {other:?}"),
    }
    assert_eq!(bo.group_meta(GROUP).expect("meta").as_deref(), Some(NAMED));
}

#[test]
fn the_control_a_plaintext_handshake_would_have_carried_the_name() {
    // Without this, the absence above could be a scan that finds nothing.
    let (mut ada, _bo) = two_member_group();
    ada.forge_stored_wire_format_policy(GROUP, MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .expect("a plaintext-handshake wire format policy");
    let leaky = ada.set_group_meta(GROUP, NAMED).expect("rename");
    assert!(
        contains(&leaky.commit, NEEDLE),
        "the fixture is not a fixture: a plaintext GroupContextExtensions commit did not carry the name"
    );
    ada.clear_pending_commit(GROUP).expect("throw it away");
}

#[test]
fn a_member_added_later_reads_the_name_from_a_welcome_that_does_not_carry_it() {
    let server = issuer();
    let mut ada = client(&server, 1, "actor-ada", "device-ada-phone");
    let mut cy = client(&server, 3, "actor-cy", "device-cy-phone");
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, NAMED).expect("name it");
    ada.merge_pending_commit(GROUP).expect("merge");

    let cy_kp = cy.generate_key_package().expect("cy key package");
    let seat = ada.add_member(GROUP, &cy_kp).expect("add cy");
    let welcome = seat.welcome.expect("welcome");
    assert!(
        !contains(&welcome, NEEDLE),
        "the Welcome carries the group's name where the delivery service can read it"
    );
    assert!(!contains(&seat.commit, NEEDLE));
    ada.merge_pending_commit(GROUP).expect("merge");
    cy.join_from_welcome(&welcome).expect("cy joins");
    // Nobody re-sent anything: the name is in the state Cy joined.
    assert_eq!(cy.group_meta(GROUP).expect("meta").as_deref(), Some(NAMED));
}

/// A topic (docs/sealed-messages.md §The value): the same value, key `t`.
const WITH_TOPIC: &[u8] =
    "{\"v\":1,\"n\":\"\",\"t\":\"Planning the oncology referral\"}".as_bytes();
const TOPIC_NEEDLE: &[u8] = b"oncology";

#[test]
fn a_topic_rides_the_commit_and_the_welcome_where_the_delivery_service_cannot_read_it() {
    let server = issuer();
    let mut ada = client(&server, 1, "actor-ada", "device-ada-phone");
    let mut bo = client(&server, 2, "actor-bo", "device-bo-phone");
    let mut cy = client(&server, 3, "actor-cy", "device-cy-phone");
    ada.create_group(GROUP).expect("create");
    let bo_kp = bo.generate_key_package().expect("bo key package");
    let added = ada.add_member(GROUP, &bo_kp).expect("add bo");
    ada.merge_pending_commit(GROUP).expect("merge the add");
    bo.join_from_welcome(&added.welcome.expect("welcome"))
        .expect("bo joins");

    let set = ada.set_group_meta(GROUP, WITH_TOPIC).expect("set a topic");
    assert!(
        !contains(&set.commit, TOPIC_NEEDLE),
        "the topic commit carries the topic where the delivery service can read it"
    );
    ada.merge_pending_commit(GROUP).expect("merge");
    bo.process_commit(GROUP, &set.commit)
        .expect("bo processes it");
    assert_eq!(
        bo.group_meta(GROUP).expect("meta").as_deref(),
        Some(WITH_TOPIC)
    );

    let cy_kp = cy.generate_key_package().expect("cy key package");
    let seat = ada.add_member(GROUP, &cy_kp).expect("add cy");
    let welcome = seat.welcome.expect("welcome");
    assert!(
        !contains(&welcome, TOPIC_NEEDLE),
        "the Welcome carries the topic in the clear"
    );
    assert!(!contains(&seat.commit, TOPIC_NEEDLE));
    ada.merge_pending_commit(GROUP).expect("merge");
    cy.join_from_welcome(&welcome).expect("cy joins");
    assert_eq!(
        cy.group_meta(GROUP).expect("meta").as_deref(),
        Some(WITH_TOPIC)
    );
}

#[test]
fn the_control_a_plaintext_handshake_would_have_carried_the_topic() {
    let (mut ada, _bo) = two_member_group();
    ada.forge_stored_wire_format_policy(GROUP, MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .expect("a plaintext-handshake wire format policy");
    let leaky = ada.set_group_meta(GROUP, WITH_TOPIC).expect("set a topic");
    assert!(
        contains(&leaky.commit, TOPIC_NEEDLE),
        "the fixture is not a fixture: a plaintext commit did not carry the topic"
    );
    ada.clear_pending_commit(GROUP).expect("throw it away");
}

#[test]
fn the_longest_name_and_topic_fit_the_cap() {
    // 100 four-byte scalars of name, 4,000 bytes of topic (1,000 four-byte
    // scalars, the long topic's cap) and a photo pointer, with the JSON
    // around them, fit MAX_GROUP_META_BYTES — the arithmetic the 16,384-byte
    // cap rests on.
    let name = "\u{1F351}".repeat(100);
    let topic = "\u{1F351}".repeat(1000);
    let value = format!(
        "{{\"v\":1,\"n\":\"{name}\",\"t\":\"{topic}\",\"a\":{}}}",
        worst_photo()
    );
    assert!(value.len() <= peachy_mls_core::group_meta::MAX_GROUP_META_BYTES);
    let (mut ada, _bo) = two_member_group();
    ada.set_group_meta(GROUP, value.as_bytes()).expect("fits");
}

/// A photo pointer with all nine of its keys at their longest
/// (mls/fixtures/formats/group-meta.json, `a`).
fn worst_photo() -> serde_json::Value {
    serde_json::json!({
        "v": 3,
        "o": "sealed-meta/0f8e2a1c-5b7d-4e9a-8c3f-2d1b6a9e7c40.bin",
        "k": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=",
        "n": "AQIDBA==",
        "d": "3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "s": 5_000_000,
        "m": "image/jpeg",
        "cs": 65_536,
        "x": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA",
    })
}

/// A policy group's state with every key but the topic at its longest,
/// written as a client's codec writes it (serde_json escapes as every
/// client's does), and `topic` as given: the longest name; the photo;
/// MAX_ADMINS admins and MAX_BANNED bans, all distinct; `stk`, the stamp key
/// of every admin, which the core writes itself on every change in a governed
/// group (MAX_STAMP_KEYS of them); `own`; every policy key; the group link;
/// the timer at its longest; Advanced Chat Privacy; and an event chat's tag.
/// `glk` is left out: the core drops its links while the state is over its
/// cap (`with_state_link`), so it never makes a change fail.
fn worst_state(topic: &str) -> String {
    let uuid = |i: usize| format!("{i:08x}-0000-4000-8000-000000000000");
    let name = "\u{1F351}".repeat(100);
    let admins: Vec<String> = (0..peachy_mls_core::policy::MAX_ADMINS).map(uuid).collect();
    let banned: Vec<String> = (0..peachy_mls_core::policy::MAX_BANNED)
        .map(|i| uuid(1_000 + i))
        .collect();
    let stamp_keys: Vec<serde_json::Value> = (0..peachy_mls_core::stamps::MAX_STAMP_KEYS)
        .map(|i| serde_json::json!({"a": uuid(i), "k": "A".repeat(43)}))
        .collect();
    serde_json::json!({
        "v": 1,
        "n": name,
        "t": topic,
        "a": worst_photo(),
        "acp": true,
        "adm": admins,
        "stk": stamp_keys,
        "own": uuid(0),
        "pol": {"add": "adm", "meta": "adm", "acp": "adm", "rm": "any"},
        "lk": {"k": "AAECAwQFBgcICQoLDA0ODw", "r": "EBESExQVFhcYGRobHB0eHw", "a": "adm"},
        "ban": banned,
        "dis": 2_419_200,
        "ev": {"i": uuid(9_999), "k": "ICEiIyQlJicoKSorLC0uLw"},
        // The link's refusal list at its longest: an entry per ban
        // (docs/sealed-messages.md §The refusal list).
        "lb": worst_link_bans(),
    })
    .to_string()
}

/// `lb` with [`peachy_mls_core::link_ban::LINK_BAN_SLOTS`] entries.
fn worst_link_bans() -> serde_json::Value {
    use peachy_mls_core::link_ban::{LinkBans, LINK_BAN_ENTRY_BYTES, LINK_BAN_SLOTS};
    LinkBans {
        secret: [7; 32],
        entries: vec![[0xab; LINK_BAN_ENTRY_BYTES]; LINK_BAN_SLOTS],
    }
    .to_json()
}

#[test]
fn the_longest_preview_with_its_refusal_block_fits_the_servers_cap() {
    // The link's preview (docs/sealed-messages.md §The preview) at its longest:
    // a 100-emoji name, a large count, approval, the photo pointer without
    // its delete token, and the refusal block. It must fit the fixed pad, so
    // its envelope (1,856 bytes) fits the server's 2,048.
    use peachy_mls_core::link_ban::{link_preview_with_block, LINK_PREVIEW_BLOCK_PAD};
    let mut photo = worst_photo();
    photo.as_object_mut().expect("an object").remove("x");
    let inner = serde_json::json!({
        "v": 1,
        "n": "\u{1F351}".repeat(100),
        "c": 99_999,
        "ap": false,
        "a": photo,
    })
    .to_string();
    let state = serde_json::json!({"v": 1, "ban": [], "lb": worst_link_bans()}).to_string();
    let with = link_preview_with_block(inner.as_bytes(), state.as_bytes()).expect("writes");
    assert_eq!(
        with.len(),
        LINK_PREVIEW_BLOCK_PAD,
        "the block was left out: {} bytes before",
        inner.len()
    );
    assert!(
        peachy_mls_core::envelope::padded_envelope_len(with.len()) <= 2048,
        "the server's MAX_LINK_PREVIEW_BYTES"
    );
}

#[test]
fn a_policy_groups_state_at_every_cap_at_once_fits_the_cap_with_a_shipping_topic() {
    // What MAX_GROUP_META_BYTES holds at its worst for every topic a writer
    // may set while `communities.long_topics` is off. x quotes and y
    // four-byte scalars: x + y <= 500 scalars, x + 4y <= 1000 bytes; escaped,
    // 2x + 4y is largest at x = 334, y = 166 (1,332 bytes).
    let topic = format!("{}{}", "\"".repeat(334), "\u{1F351}".repeat(166));
    assert!(
        topic.chars().count() <= peachy_mls_core::orders::SHIPPING_MAX_TOPIC_SCALARS
            && topic.len() <= peachy_mls_core::orders::SHIPPING_MAX_TOPIC_BYTES
    );
    let value = worst_state(&topic);
    assert!(
        value.len() <= peachy_mls_core::group_meta::MAX_GROUP_META_BYTES,
        "the worst case is {} bytes",
        value.len()
    );
    peachy_mls_core::group_meta::check_group_meta_value(value.as_bytes())
        .expect("the core takes the worst case");
}

#[test]
fn a_long_topic_beside_every_other_cap_fits_only_while_its_escaped_bytes_do() {
    // With everything else at its cap the state leaves about 2,900 bytes for
    // the topic, so a 1,000-character topic in plain letters fits, and one at
    // the long topic's 4,000-byte cap does not (nor 1,000 CJK characters, at
    // 3,000 bytes): the core refuses that change
    // on the writer (check_group_meta_value), so no member ever receives it
    // and the group does not split. The topic's own caps are a reader's rule
    // that every reader already holds, so they stay; it is the whole state
    // that a writer measures.
    let plain = "a".repeat(1000);
    let value = worst_state(&plain);
    assert!(
        value.len() <= peachy_mls_core::group_meta::MAX_GROUP_META_BYTES,
        "a plain long topic: {} bytes",
        value.len()
    );
    peachy_mls_core::group_meta::check_group_meta_value(value.as_bytes())
        .expect("the core takes a plain long topic beside every cap");

    let widest = "\u{1F351}".repeat(1000);
    assert!(widest.chars().count() <= 1000 && widest.len() <= 4000);
    let value = worst_state(&widest);
    assert!(
        value.len() > peachy_mls_core::group_meta::MAX_GROUP_META_BYTES,
        "the widest long topic: {} bytes",
        value.len()
    );
    assert!(
        peachy_mls_core::group_meta::check_group_meta_value(value.as_bytes()).is_err(),
        "the writer's core refuses it"
    );
}

#[test]
fn any_member_may_rename_and_a_second_rename_replaces_the_first() {
    let (mut ada, mut bo) = two_member_group();
    let first = ada.set_group_meta(GROUP, NAMED).expect("ada renames");
    ada.merge_pending_commit(GROUP).expect("merge");
    bo.process_commit(GROUP, &first.commit)
        .expect("bo processes it");

    // Bo, who created nothing, renames too.
    let second_value = "{\"v\":1,\"n\":\"Results\"}".as_bytes();
    let second = bo
        .set_group_meta(GROUP, second_value)
        .expect("a plain member renames");
    bo.merge_pending_commit(GROUP).expect("merge");
    ada.process_commit(GROUP, &second.commit)
        .expect("ada accepts a rename from a plain member");
    for member in [&ada, &bo] {
        assert_eq!(
            member.group_meta(GROUP).expect("meta").as_deref(),
            Some(second_value)
        );
    }
}

#[test]
fn an_empty_or_oversized_value_is_refused_before_any_commit() {
    let (mut ada, _bo) = two_member_group();
    assert!(matches!(
        ada.set_group_meta(GROUP, b""),
        Err(Error::InvalidArgument(_))
    ));
    let huge = vec![b'x'; peachy_mls_core::MAX_GROUP_META_BYTES + 1];
    assert!(matches!(
        ada.set_group_meta(GROUP, &huge),
        Err(Error::InvalidArgument(_))
    ));
    assert!(!ada.has_pending_commit(GROUP).expect("pending"));
}

#[test]
fn the_policy_lets_a_rename_through_and_nothing_riding_with_it() {
    use peachy_mls_core::rules::{PeachyMlsRules, PolicyDecision, ProposalContext, ProposalKind};
    let rules = PeachyMlsRules::default();
    let rename = ProposalContext {
        sets_group_meta: true,
        ..ProposalContext::from_member(ProposalKind::GroupContextExtensions)
    };
    assert_eq!(rules.evaluate(&rename), PolicyDecision::Allow);
    let neither = ProposalContext::from_member(ProposalKind::GroupContextExtensions);
    assert_eq!(
        rules.evaluate(&neither),
        PolicyDecision::Deny(DenyReason::GroupContextExtensionsUnsupported)
    );
}

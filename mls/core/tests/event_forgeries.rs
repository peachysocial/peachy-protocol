// SPDX-License-Identifier: MIT
//! THE EVENT RULES AGAINST A MODIFIED APP: a resync never seats a device in
//! an event state a guest wrote on one person's word, nor in one naming a
//! guest a host or dropping `ee`; an event is never re-founded; a guest's
//! fork never replaces a copy, confirmed or not; and a guest's state
//! proposal is refused whoever commits it (docs/events.md §Governed
//! by its hosts). The handle's live stamp set (the server's head) is data a
//! joiner checks a state against.

#![cfg(feature = "test-forgery")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use peachy_mls_core::event::event_codec_json;
use peachy_mls_core::group_meta::PEACHY_EVENTS;
use peachy_mls_core::Incoming;
use serde_json::{json, Value};
use support::{client, issuer};

const GROUP: &[u8] = b"0e0e0e0e-0000-4000-8000-000000000001";
const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";
const NOW_MS: u64 = support::NOW as u64 * 1_000;
const REAL_START: u64 = 1795312800000;
const FORGED_START: u64 = 1795999999000;

fn state(start: u64, place: Option<&str>) -> Vec<u8> {
    let p = place
        .map(|p| format!(",\"p\":{{\"n\":\"{p}\",\"c\":\"{p} street\"}}"))
        .unwrap_or_default();
    format!(
        "{{\"v\":1,\"n\":\"Rooftop\",\"adm\":[\"{ADA}\"],\"stk\":[],\"pol\":{{\"add\":\"adm\",\"meta\":\"adm\"}},\"acp\":true,\"ee\":{{\"v\":1,\"s\":{start},\"z\":\"UTC\"{p}}}}}"
    )
    .into_bytes()
}

fn app(tag: u8, actor: &str, device: &str) -> peachy_mls_core::Client {
    let mut made = client(&issuer(), tag, actor, device);
    made.declare_app_capabilities(&[PEACHY_EVENTS]).unwrap();
    made
}

fn event_of(member: &peachy_mls_core::Client) -> Value {
    let meta = member.group_meta(GROUP).unwrap().unwrap();
    let request = json!({"op": "readState", "meta": String::from_utf8(meta).unwrap()});
    serde_json::from_str::<Value>(&event_codec_json(&request.to_string()).unwrap()).unwrap()
        ["event"]
        .clone()
}

fn apply(to: &mut peachy_mls_core::Client, commit: &[u8]) {
    match to.process_commit(GROUP, commit).expect("taken") {
        Incoming::Commit(_) => {}
        other => panic!("not a commit: {other:?}"),
    }
}

/// Ada founds the event and hosts; Bo and Cy are guests.
fn world() -> (
    peachy_mls_core::Client,
    peachy_mls_core::Client,
    peachy_mls_core::Client,
) {
    world_with(app(3, CY, "device-cy-phone"))
}

/// [`world`] with Cy's device as given.
fn world_with(
    mut cy: peachy_mls_core::Client,
) -> (
    peachy_mls_core::Client,
    peachy_mls_core::Client,
    peachy_mls_core::Client,
) {
    let mut ada = app(1, ADA, "device-ada-phone");
    let mut bo = app(2, BO, "device-bo-phone");
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(GROUP, &state(REAL_START, None)).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    let kp = bo.generate_key_package().unwrap();
    let added = ada.add_member(GROUP, &kp).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bo.join_from_welcome(&added.welcome.unwrap()).unwrap();
    let kp = cy.generate_key_package().unwrap();
    let added = ada.add_member(GROUP, &kp).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    apply(&mut bo, &added.commit);
    cy.join_from_welcome(&added.welcome.unwrap()).unwrap();
    (ada, bo, cy)
}

/// F1. A RESYNC SEATS A DEVICE IN A STATE NO HOST WROTE. Cy, a guest, builds a
/// commit that rewrites `ee` (another start time and a place), as a modified
/// client can, and submits it as own-scope: the server cannot read it and
/// takes it, so it is the head (docs/delivery.md §Own-scope
/// commits). Every honest member refuses it, but Bo's new tablet, joining by
/// resync, takes Cy's answer at that head: the joiner never judges the
/// answer's state against the event rules (only a host writes `ee`).
#[test]
fn f1_a_resync_never_seats_a_device_in_an_event_state_a_guest_wrote() {
    let (mut ada, mut bo, mut cy) = world();
    // Cy's forged edit: a guest's commit changing `ee`.
    // The state as it stands (its real `stk`), with `ee` rewritten.
    let mut now: Value = serde_json::from_slice(&cy.group_meta(GROUP).unwrap().unwrap()).unwrap();
    now["ee"] = json!({"v": 1, "s": FORGED_START, "z": "UTC",
        "p": {"n": "Fake Place", "c": "1 Fake Street"}});
    let forged = cy
        .forge_set_group_meta(GROUP, &serde_json::to_vec(&now).unwrap())
        .expect("a modified client builds it");
    cy.merge_pending_commit(GROUP).expect("Cy merges his own");
    // Every honest member refuses it.
    for member in [&mut ada, &mut bo] {
        assert!(member.process_commit(GROUP, &forged.commit).is_err());
    }
    // Bo's new tablet asks, and Cy answers at the (forged) head.
    let mut tablet = app(4, BO, "device-bo-tablet");
    let package = tablet.generate_key_package().unwrap();
    let answer = cy.resync_answer(GROUP, &package).expect("Cy answers");
    tablet
        .resync_want(GROUP, &[ADA.to_string(), CY.to_string()])
        .unwrap();
    tablet.resync_offer(GROUP, &answer, NOW_MS).unwrap();
    let head = support::head_of(&cy, GROUP);
    let joined = tablet
        .resync_join(GROUP, head.0, &head.1, NOW_MS)
        .expect("asked");
    assert!(
        joined.is_none(),
        "the tablet joined an event on one guest's word, at a head a guest wrote"
    );
    // Ada refused the forged commit, so her answer is below the head and
    // agrees with nothing at it: the tablet still waits for a host's rewind.
    let below = ada.resync_answer(GROUP, &package).expect("Ada answers");
    tablet.resync_offer(GROUP, &below, NOW_MS).expect("offered");
    assert!(
        tablet
            .resync_join(GROUP, head.0, &head.1, NOW_MS)
            .expect("asked")
            .is_none(),
        "an honest answer below the head made the guest's head agreed"
    );
}

fn key(seed: u8) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

/// F2. "UPDATE THIS GROUP" TURNS AN EVENT INTO A CHAT. A host founds a
/// successor of the event (`prev`), seats every guest, and every guest's
/// device honors it: `honor_refounding` reads governance only, so the
/// successor may drop `ee` and `acp` (Peachy AI, bots), which no commit in
/// the event itself may (docs/design/encrypted-events.md: "Irreversible ...
/// neither a guest's modified app nor a host's can make an honest device see
/// the event as a chat").
#[test]
fn f2_a_refounding_never_turns_an_event_into_a_chat() {
    let k = key(7);
    let stk = json!([{"a": ADA, "k": k}]);
    let old = json!({
        "v": 1, "n": "Rooftop", "adm": [ADA], "stk": stk,
        "pol": {"add": "adm", "meta": "adm"}, "acp": true,
        "ee": {"v": 1, "s": REAL_START, "z": "UTC"},
    });
    let successor_chat = json!({
        "v": 1, "n": "Rooftop", "adm": [ADA], "stk": stk,
        "pol": {"add": "any", "meta": "adm"},
        "prev": String::from_utf8(GROUP.to_vec()).unwrap(),
    });
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&k)
        .unwrap();
    let raw: [u8; 32] = raw.try_into().unwrap();
    let digest = peachy_mls_core::stamps::set_digest(&[raw]);
    let account = [9u8; 32];
    let facts = peachy_mls_core::orders::RefoundingFacts {
        founder: ADA,
        founder_is_bot: false,
        founder_keys: vec![account],
        old_founder_keys: vec![account],
        new_set_digest: Some(&digest),
        new_set_unknown: false,
    };
    let honored = peachy_mls_core::orders::honor_refounding(
        std::str::from_utf8(GROUP).unwrap(),
        Some(&old),
        Some(&successor_chat),
        &facts,
    );
    assert!(
        !honored,
        "a guest's device follows an event into a successor that is a chat (no ee, no acp)"
    );
}

/// F3 (probe). A GUEST'S FORK, WELCOMED INTO A DEVICE THAT HOLDS THE EVENT.
/// Cy renews his leaf (so it carries his stamp key), names himself a host
/// with his key in `stk`, re-seats Bo's device from a fresh package of it,
/// all in a fork only he holds, and hands Bo the Welcome. Bo's device holds
/// the real event, in which Cy is no host: it must refuse to be moved into
/// Cy's copy.
#[test]
fn f3_a_guests_fork_never_replaces_a_confirmed_event_copy() {
    let (ada, mut bo, mut cy) = world();
    // Bo's app read the real head, as apps do with every head they read.
    let real = support::head_of(&ada, GROUP);
    bo.confirm_head(GROUP, real.0, &real.1).expect("confirmed");
    cy.forge_self_update(GROUP).expect("Cy renews");
    cy.merge_pending_commit(GROUP).unwrap();
    let mut now: Value = serde_json::from_slice(&cy.group_meta(GROUP).unwrap().unwrap()).unwrap();
    let mut stk = now["stk"].as_array().unwrap().clone();
    stk.push(cy.stamp_key_entry(GROUP).unwrap().to_json());
    now["stk"] = Value::Array(stk);
    now["adm"] = json!([ADA, CY]);
    now["ee"] = json!({"v": 1, "s": FORGED_START, "z": "UTC",
        "p": {"n": "Fake Place", "c": "1 Fake Street"}});
    cy.forge_set_group_meta(GROUP, &serde_json::to_vec(&now).unwrap())
        .expect("forged");
    cy.merge_pending_commit(GROUP).unwrap();
    let bo_index = cy
        .roster(GROUP)
        .unwrap()
        .into_iter()
        .find(|e| e.identity.as_ref().is_ok_and(|id| id.actor_id == BO))
        .unwrap()
        .leaf_index;
    let kp = bo.generate_key_package().unwrap();
    let reseat = cy
        .forge_commit(GROUP, &[bo_index], &[&kp])
        .expect("forged reseat");
    cy.merge_pending_commit(GROUP).unwrap();
    let welcome = reseat.welcome.unwrap();
    // Cy submitted his fork as own-scope: the server's head is his.
    let head = support::head_of(&cy, GROUP);
    let _refused = bo.join_from_welcome_at_head(&welcome, head.0, &head.1);
    assert_eq!(
        event_of(&bo)["s"],
        REAL_START,
        "Bo's device took a guest's fork of the event"
    );
}

/// F4 (probe). A GUEST'S GroupContextExtensions PROPOSAL BY REFERENCE,
/// committed by a host's device: every member refuses the commit.
#[test]
fn f4_a_guests_state_proposal_committed_by_a_host_is_refused() {
    let (mut ada, mut bo, mut cy) = world();
    let mut now: Value = serde_json::from_slice(&cy.group_meta(GROUP).unwrap().unwrap()).unwrap();
    now["ee"] = json!({"v": 1, "s": FORGED_START, "z": "UTC"});
    let proposal = cy
        .forge_propose_group_meta(GROUP, &serde_json::to_vec(&now).unwrap())
        .unwrap();
    // (An honest host's device refuses it on arrival: ProposalByReference.)
    // A modified host's device stores and commits it anyway.
    ada.forge_store_proposal(GROUP, &proposal).unwrap();
    let commit = ada.forge_commit_with_queued(GROUP, &[]).unwrap();
    // Bo holds the proposal too, as a carried commit would hand it over.
    bo.forge_store_proposal(GROUP, &proposal).unwrap();
    let taken = bo.process_commit(GROUP, &commit.commit);
    assert!(taken.is_err(), "Bo took a guest's ee edit, by reference");
    assert_eq!(event_of(&bo)["s"], REAL_START);
}

/// THE HANDLE'S LIVE STAMP SET, as the server's head reports its digest:
/// the keys an honest host's state names (`stk`), which only a stamped
/// commit moves.
fn live_set(host: &peachy_mls_core::Client) -> Vec<u8> {
    let meta: Value = serde_json::from_slice(&host.group_meta(GROUP).unwrap().unwrap()).unwrap();
    let entries = peachy_mls_core::stamps::entries_of(&meta).expect("a governed state");
    assert!(!entries.is_empty(), "the event names its host's stamp key");
    peachy_mls_core::stamps::set_digest(&peachy_mls_core::stamps::key_set(&entries)).to_vec()
}

/// Cy's own-scope forgery at the real head: the state as it stands with
/// `edit` applied, which every honest member refuses.
fn forge_head(cy: &mut peachy_mls_core::Client, edit: impl FnOnce(&mut Value)) {
    let mut now: Value = serde_json::from_slice(&cy.group_meta(GROUP).unwrap().unwrap()).unwrap();
    edit(&mut now);
    cy.forge_set_group_meta(GROUP, &serde_json::to_vec(&now).unwrap())
        .expect("a modified client builds it");
    cy.merge_pending_commit(GROUP).expect("Cy merges his own");
}

/// F3U. A GUEST'S FORK REPLACES A COPY NO HEAD HAS
/// CONFIRMED YET. As F3, but Bo's device never read a head that matched its
/// copy, so the rejoin judge has no state of its own to hold Cy's Welcome
/// to (an unconfirmed copy could be a forger's branch). The head's live
/// stamp set settles it: Cy's own-scope fork moved no set, and his Welcome's
/// state names him a host, as rule 8 needs of a Welcome's signer.
#[test]
fn f3u_a_guests_fork_never_replaces_an_unconfirmed_event_copy() {
    let (ada, mut bo, mut cy) = world();
    let set = live_set(&ada);
    cy.forge_self_update(GROUP).expect("Cy renews");
    cy.merge_pending_commit(GROUP).unwrap();
    let entry = cy.stamp_key_entry(GROUP).unwrap().to_json();
    forge_head(&mut cy, |now| {
        now["stk"].as_array_mut().unwrap().push(entry);
        now["adm"] = json!([ADA, CY]);
        now["ee"] = json!({"v": 1, "s": FORGED_START, "z": "UTC",
            "p": {"n": "Fake Place", "c": "1 Fake Street"}});
    });
    let bo_index = cy
        .roster(GROUP)
        .unwrap()
        .into_iter()
        .find(|e| e.identity.as_ref().is_ok_and(|id| id.actor_id == BO))
        .unwrap()
        .leaf_index;
    let kp = bo.generate_key_package().unwrap();
    let reseat = cy
        .forge_commit(GROUP, &[bo_index], &[&kp])
        .expect("forged reseat");
    cy.merge_pending_commit(GROUP).unwrap();
    let welcome = reseat.welcome.unwrap();
    // Cy submitted his fork as own-scope: the server's head is his, and its
    // stamp set is still Ada's.
    let head = support::head_of(&cy, GROUP);
    let refused = bo.join_from_welcome_at_head_set(&welcome, head.0, &head.1, &set);
    assert!(
        matches!(
            refused,
            Err(peachy_mls_core::Error::PolicyRefused(
                peachy_mls_core::DenyReason::StampKeysInvalid
            ))
        ),
        "Bo's device took a Welcome whose hosts are not the head's stamp set: {refused:?}"
    );
    assert_eq!(
        event_of(&bo)["s"],
        REAL_START,
        "Bo's device took a guest's fork of the event"
    );
}

/// F1C. A GUEST'S STATE THAT NAMES THE
/// GUEST A HOST, ANSWERED TO A DEVICE THAT ASKS ONLY HIM. Need is one, so
/// agreement binds nothing; the head's live stamp set does: no own-scope
/// commit moves it, so Cy's state, naming his own key, never counts.
#[test]
fn f1c_a_resync_never_seats_a_device_in_a_state_naming_a_guest_a_host() {
    let (ada, _bo, mut cy) = world();
    let set = live_set(&ada);
    cy.forge_self_update(GROUP).expect("Cy renews");
    cy.merge_pending_commit(GROUP).unwrap();
    let entry = cy.stamp_key_entry(GROUP).unwrap().to_json();
    forge_head(&mut cy, |now| {
        now["stk"].as_array_mut().unwrap().push(entry);
        now["adm"] = json!([ADA, CY]);
        now["ee"] = json!({"v": 1, "s": FORGED_START, "z": "UTC"});
    });
    let mut tablet = app(4, BO, "device-bo-tablet");
    let package = tablet.generate_key_package().unwrap();
    let answer = cy.resync_answer(GROUP, &package).expect("Cy answers");
    tablet.resync_want(GROUP, &[CY.to_string()]).unwrap();
    tablet.resync_offer(GROUP, &answer, NOW_MS).unwrap();
    let head = support::head_of(&cy, GROUP);
    assert!(
        tablet
            .resync_join_set(GROUP, head.0, &head.1, &set, NOW_MS)
            .expect("asked")
            .is_none(),
        "the tablet joined a state naming a guest a host the head's set does not"
    );
}

/// F1D. A GUEST'S STATE THAT DROPS `ee`.
/// Taken on its own it reads as a chat, so the event's agreement rule never
/// ran. Once an answer that carries `ee` is kept (Ada's, below the forged
/// head), the group is an event's: the stripped answer counts for nothing,
/// and a copy already taken on it goes.
#[test]
fn f1d_a_resync_never_keeps_a_device_in_an_event_state_without_ee() {
    let (ada, _bo, mut cy) = world();
    let set = live_set(&ada);
    forge_head(&mut cy, |now| {
        now.as_object_mut().unwrap().remove("ee");
    });
    let mut tablet = app(4, BO, "device-bo-tablet");
    let package = tablet.generate_key_package().unwrap();
    let stripped = cy.resync_answer(GROUP, &package).expect("Cy answers");
    let head = support::head_of(&cy, GROUP);
    // The stripped answer arrives first, alone: nothing says yet that the
    // group is an event's, so the tablet takes it, unconfirmed.
    tablet
        .resync_want(GROUP, &[ADA.to_string(), CY.to_string()])
        .unwrap();
    tablet.resync_offer(GROUP, &stripped, NOW_MS).unwrap();
    let first = tablet
        .resync_join_set(GROUP, head.0, &head.1, &set, NOW_MS)
        .expect("asked");
    if let Some(join) = &first {
        assert!(!join.settled, "one answer settled a seat");
    }
    // Ada's answer, below the forged head, carries `ee`.
    let below = ada.resync_answer(GROUP, &package).expect("Ada answers");
    tablet
        .resync_offer(GROUP, &below, NOW_MS)
        .expect("an answer that says the group is an event's is kept");
    assert!(
        tablet
            .resync_join_set(GROUP, head.0, &head.1, &set, NOW_MS)
            .expect("asked")
            .is_none(),
        "the tablet joined on a guest's state without ee"
    );
    let held = tablet.group_meta(GROUP).ok().flatten();
    assert!(
        held.is_none_or(|meta| peachy_mls_core::event::carries_event_key(&meta)),
        "the tablet kept a copy of the event without ee"
    );
}

/// The honest paths, told the live set: a host's Welcome at the head, and a
/// new device's resync on two agreeing answers.
#[test]
fn the_live_set_lets_every_honest_join_through() {
    let (mut ada, mut bo, mut cy) = world();
    let set = live_set(&ada);
    let mut tablet = app(4, BO, "device-bo-tablet");
    let package = tablet.generate_key_package().unwrap();
    let from_cy = cy.resync_answer(GROUP, &package).unwrap();
    let from_ada = ada.resync_answer(GROUP, &package).unwrap();
    tablet
        .resync_want(GROUP, &[ADA.to_string(), CY.to_string()])
        .unwrap();
    tablet.resync_offer(GROUP, &from_cy, NOW_MS).unwrap();
    tablet.resync_offer(GROUP, &from_ada, NOW_MS).unwrap();
    let head = support::head_of(&ada, GROUP);
    let join = tablet
        .resync_join_set(GROUP, head.0, &head.1, &set, NOW_MS)
        .expect("asked")
        .expect("two agreeing answers at the head");
    assert!(join.settled);
    assert_eq!(event_of(&tablet)["s"], REAL_START);
    // A host's Welcome at the head.
    let mut laptop = app(5, CY, "device-cy-laptop");
    let kp = laptop.generate_key_package().unwrap();
    let added = ada.add_member(GROUP, &kp).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    apply(&mut bo, &added.commit);
    apply(&mut cy, &added.commit);
    let head = support::head_of(&ada, GROUP);
    laptop
        .join_from_welcome_at_head_set(&added.welcome.unwrap(), head.0, &head.1, &set)
        .expect("a host's Welcome at the head names the live set");
    assert_eq!(event_of(&laptop)["s"], REAL_START);
}

/// Cy's device whose leaf carries ADA'S PUBLIC stamp key for the group, as a
/// modified client can write into its own leaf: a leaf's stamp key comes
/// with no proof that the device holds the private half. Only the public
/// half is used below (Cy's own-scope commits are unstamped, and his Welcome
/// is signed by his own leaf).
fn cloning_cy(tag: u8) -> peachy_mls_core::Client {
    let iss = issuer();
    let seed = support::device_seed(tag);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let ada_account = peachy_mls_core::issuer::TestIssuer::test_account_key(ADA);
    let token = iss
        .issue_for_account(
            CY,
            "device-cy-phone",
            &public,
            Some(&ada_account),
            support::NOW - support::HOUR,
            support::NOW + 30 * support::DAY,
        )
        .unwrap();
    let mut config = peachy_mls_core::ClientConfig::new(token, seed, iss.trusted_keys().unwrap())
        .with_storage(peachy_mls_core::PeachyStorage::in_memory())
        .with_own_account_identity(Some(support::held_identity(ADA)));
    config.clock = Some(Box::new(support::TestClock));
    let mut made = peachy_mls_core::Client::new(config).unwrap();
    made.set_account_key(&ada_account).unwrap();
    made.declare_app_capabilities(&[PEACHY_EVENTS]).unwrap();
    made
}

/// F3K. A GUEST WHOSE LEAF COPIES A HOST'S STAMP KEY. As F3U, but Cy's leaf
/// carries Ada's public key, so a state naming him a host beside Ada still
/// names exactly the head's live set (`keys_from_leaves` gives Ada's key
/// once). Two hosts never share a key, so his Welcome is refused.
#[test]
fn f3k_a_guest_copying_a_hosts_stamp_key_never_replaces_an_unconfirmed_copy() {
    let (ada, mut bo, mut cy) = world_with(cloning_cy(3));
    let set = live_set(&ada);
    cy.forge_self_update(GROUP)
        .expect("Cy renews: his leaf now carries Ada's key");
    cy.merge_pending_commit(GROUP).unwrap();
    forge_head(&mut cy, |now| {
        now["adm"] = json!([ADA, CY]);
        now["ee"] = json!({"v": 1, "s": FORGED_START, "z": "UTC",
            "p": {"n": "Fake Place", "c": "1 Fake Street"}});
    });
    let bo_index = cy
        .roster(GROUP)
        .unwrap()
        .into_iter()
        .find(|e| e.identity.as_ref().is_ok_and(|id| id.actor_id == BO))
        .unwrap()
        .leaf_index;
    let kp = bo.generate_key_package().unwrap();
    let reseat = cy
        .forge_commit(GROUP, &[bo_index], &[&kp])
        .expect("forged reseat");
    cy.merge_pending_commit(GROUP).unwrap();
    let head = support::head_of(&cy, GROUP);
    let _ = bo.join_from_welcome_at_head_set(&reseat.welcome.unwrap(), head.0, &head.1, &set);
    assert_eq!(
        event_of(&bo)["s"],
        REAL_START,
        "Bo's device took the fork of a guest holding a copy of a host's key"
    );
}

/// The judge itself: two hosts whose leaves carry one key are refused.
#[test]
fn two_hosts_never_share_a_stamp_key() {
    use peachy_mls_core::stamps::LeafKey;
    let ada_key = peachy_mls_core::stamps::stamp_public_key(
        &peachy_mls_core::issuer::TestIssuer::test_account_key(ADA),
        GROUP,
    )
    .unwrap();
    let k = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ada_key);
    let state = json!({"v":1,"n":"R","adm":[ADA, CY],"stk":[{"a":ADA,"k":k}],
        "pol":{"add":"adm","meta":"adm"},"acp":true,"ee":{"v":1,"s":FORGED_START,"z":"UTC"}});
    let meta = serde_json::to_vec(&state).unwrap();
    let leaves = vec![
        LeafKey {
            actor: ADA.into(),
            issued_at: 1,
            key: ada_key,
        },
        LeafKey {
            actor: CY.into(),
            issued_at: 1,
            key: ada_key,
        },
    ];
    let judged = peachy_mls_core::policy::judge_event_hosts(
        state.as_object().unwrap(),
        &meta,
        CY,
        false,
        BO,
        &leaves,
    );
    assert!(
        !matches!(judged, peachy_mls_core::PolicyDecision::Allow),
        "a guest holding a copy of a host's key passed as a host: {judged:?}"
    );
    // The host alone, with her own key, still passes.
    let state = json!({"v":1,"n":"R","adm":[ADA],"stk":[{"a":ADA,"k":k}],
        "pol":{"add":"adm","meta":"adm"},"acp":true,"ee":{"v":1,"s":REAL_START,"z":"UTC"}});
    let meta = serde_json::to_vec(&state).unwrap();
    let judged = peachy_mls_core::policy::judge_event_hosts(
        state.as_object().unwrap(),
        &meta,
        ADA,
        false,
        BO,
        &leaves[..1],
    );
    assert!(
        matches!(judged, peachy_mls_core::PolicyDecision::Allow),
        "{judged:?}"
    );
}

/// A chat (no `ee`) whose new device is answered by Ada at the head and by
/// Cy from a fork of his own, one epoch past it, that adds `ee`.
fn chats_resync(with_cys_answer: bool) -> bool {
    let mut ada = app(1, ADA, "device-ada-phone");
    let mut bo = app(2, BO, "device-bo-phone");
    let mut cy = app(3, CY, "device-cy-phone");
    ada.create_group(GROUP).unwrap();
    ada.set_group_meta(
        GROUP,
        format!("{{\"v\":1,\"n\":\"Chat\",\"adm\":[\"{ADA}\"],\"stk\":[],\"pol\":{{\"add\":\"adm\",\"meta\":\"adm\"}}}}").as_bytes(),
    )
    .unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    for joiner in [&mut bo, &mut cy] {
        let kp = joiner.generate_key_package().unwrap();
        let added = ada.add_member(GROUP, &kp).unwrap();
        ada.merge_pending_commit(GROUP).unwrap();
        joiner.join_from_welcome(&added.welcome.unwrap()).unwrap();
    }
    let head = support::head_of(&ada, GROUP);
    forge_head(&mut cy, |now| {
        now["ee"] = json!({"v": 1, "s": FORGED_START, "z": "UTC"});
    });
    let mut tablet = app(4, BO, "device-bo-tablet");
    let package = tablet.generate_key_package().unwrap();
    let from_cy = cy
        .resync_answer(GROUP, &package)
        .expect("Cy answers from his fork");
    let from_ada = ada
        .resync_answer(GROUP, &package)
        .expect("Ada answers at the head");
    tablet
        .resync_want(GROUP, &[ADA.to_string(), CY.to_string()])
        .unwrap();
    if with_cys_answer {
        let _ = tablet.resync_offer(GROUP, &from_cy, NOW_MS);
    }
    let _ = tablet.resync_offer(GROUP, &from_ada, NOW_MS);
    let meta: Value = serde_json::from_slice(&ada.group_meta(GROUP).unwrap().unwrap()).unwrap();
    let set = peachy_mls_core::stamps::set_digest(&peachy_mls_core::stamps::key_set(
        &peachy_mls_core::stamps::entries_of(&meta).unwrap_or_default(),
    ))
    .to_vec();
    tablet
        .resync_join_set(GROUP, head.0, &head.1, &set, NOW_MS)
        .expect("asked")
        .is_some()
}

/// F5. ONE MEMBER'S ANSWER NEVER MAKES A CHAT AN EVENT'S. An answer from a
/// fork above the head that carries `ee` is no word on what the group is:
/// the chat's new device still joins on Ada's answer at the head.
#[test]
fn f5_one_members_answer_from_above_the_head_never_makes_a_chat_an_event() {
    assert!(chats_resync(false), "the control never joined");
    assert!(
        chats_resync(true),
        "one member's ee answer from above the head blocked a chat's resync"
    );
}

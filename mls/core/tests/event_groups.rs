// SPDX-License-Identifier: MIT
//! AN ENCRYPTED EVENT IS A PRIVATE GROUP (docs/events.md), held
//! here over real groups and real commits: the founding requires
//! `peachy_events`, which only an app that draws events declares; a joiner
//! reads the event from its Welcome; only a host's device changes the
//! event or seats anyone, a guest's committing only its own leaves, as in
//! any governed group; and no commit turns an event into a chat or a chat
//! into an event.

mod support;

use peachy_mls_core::event::event_codec_json;
use peachy_mls_core::group_meta::PEACHY_EVENTS;
use peachy_mls_core::{DenyReason, Error, Incoming};
use serde_json::{json, Value};
use support::{client, issuer};

const GROUP: &[u8] = b"0e0e0e0e-0000-4000-8000-000000000001";
const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";

/// A state as an app hands it to the core: `stk` empty, for the core to
/// fill from the hosts' leaves.
fn state(ee: Option<&str>, acp: bool, name: &str) -> Vec<u8> {
    let mut out = format!(
        "{{\"v\":1,\"n\":\"{name}\",\"adm\":[\"{ADA}\"],\"stk\":[],\"pol\":{{\"add\":\"adm\",\"meta\":\"adm\"}}"
    );
    if acp {
        out.push_str(",\"acp\":true");
    }
    if let Some(ee) = ee {
        out.push_str(&format!(",\"ee\":{ee}"));
    }
    out.push('}');
    out.into_bytes()
}

const EE: &str = "{\"v\":1,\"s\":1795312800000,\"z\":\"UTC\"}";

fn event() -> Vec<u8> {
    state(Some(EE), true, "Rooftop")
}

/// A plain chat's state: no stamp keys, nobody's policy but the default.
fn chat(name: &str) -> Vec<u8> {
    format!("{{\"v\":1,\"n\":\"{name}\",\"adm\":[\"{ADA}\"]}}").into_bytes()
}

fn refused(result: Result<impl Sized, Error>) -> DenyReason {
    match result {
        Err(Error::PolicyRefused(reason)) => reason,
        Err(other) => panic!("refused, but not by the policy: {other}"),
        Ok(_) => panic!("the commit was built"),
    }
}

/// The `ee` a member's device reads from the group's state, as the apps
/// read it: through the codec's door.
fn event_of(member: &peachy_mls_core::Client) -> Value {
    let meta = member.group_meta(GROUP).expect("meta").expect("a state");
    let request = json!({"op": "readState", "meta": String::from_utf8(meta).unwrap()});
    let response: Value =
        serde_json::from_str(&event_codec_json(&request.to_string()).unwrap()).unwrap();
    response["event"].clone()
}

/// A device whose app draws events: it declares `peachy_events`.
fn app(tag: u8, actor: &str, device: &str) -> peachy_mls_core::Client {
    let mut made = client(&issuer(), tag, actor, device);
    made.declare_app_capabilities(&[PEACHY_EVENTS])
        .expect("an app capability");
    made
}

/// Ada and Bo in a group with no state yet: a chat's beginning.
fn pair() -> (peachy_mls_core::Client, peachy_mls_core::Client) {
    let mut ada = app(1, ADA, "device-ada-phone");
    let mut bo = app(2, BO, "device-bo-phone");
    ada.create_group(GROUP).expect("create");
    seat(&mut ada, &mut bo);
    (ada, bo)
}

/// `host` adds `guest`, who joins from the Welcome.
fn seat(host: &mut peachy_mls_core::Client, guest: &mut peachy_mls_core::Client) {
    let kp = guest.generate_key_package().expect("key package");
    let added = host.add_member(GROUP, &kp).expect("the host adds");
    host.merge_pending_commit(GROUP).expect("merge the add");
    guest
        .join_from_welcome(&added.welcome.expect("welcome"))
        .expect("the guest joins");
}

fn apply(to: &mut peachy_mls_core::Client, commit: &[u8]) {
    match to
        .process_commit(GROUP, commit)
        .expect("the commit is taken")
    {
        Incoming::Commit(_) => {}
        other => panic!("not a commit: {other:?}"),
    }
}

/// Ada founds `state` alone, as an event is founded, then seats Bo.
fn founded_as(state: &[u8]) -> (peachy_mls_core::Client, peachy_mls_core::Client) {
    let mut ada = app(1, ADA, "device-ada-phone");
    let mut bo = app(2, BO, "device-bo-phone");
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, state).expect("the founding");
    ada.merge_pending_commit(GROUP).expect("merge");
    seat(&mut ada, &mut bo);
    (ada, bo)
}

fn founded() -> (peachy_mls_core::Client, peachy_mls_core::Client) {
    founded_as(&event())
}

#[test]
fn the_core_lists_peachy_events_on_no_leaf_by_itself() {
    assert!(!peachy_mls_core::leaf_extension_types().contains(&PEACHY_EVENTS));
    let plain = client(&issuer(), 9, CY, "device-cy-phone");
    assert!(!plain
        .advertised_capabilities()
        .expect("advertised")
        .contains(&PEACHY_EVENTS));
    let drawing = app(8, CY, "device-cy-pad");
    assert!(drawing
        .advertised_capabilities()
        .expect("advertised")
        .contains(&PEACHY_EVENTS));
}

#[test]
fn the_founding_requires_peachy_events_and_every_member_reads_the_event() {
    let (ada, bo) = founded();
    for member in [&ada, &bo] {
        assert_eq!(
            event_of(member),
            json!({"v": 1, "s": 1795312800000u64, "z": "UTC", "pa": "rsvp"})
        );
        assert!(
            member.group_requires_events(GROUP).expect("required"),
            "an event's group requires f1b9"
        );
    }
}

#[test]
fn an_event_is_governed_from_its_founding() {
    let (ada, _bo) = founded();
    let meta: Value =
        serde_json::from_slice(&ada.group_meta(GROUP).expect("meta").expect("a state")).unwrap();
    let keys = meta["stk"].as_array().expect("stk");
    assert_eq!(keys.len(), 1, "the core names the host's stamp key");
    assert_eq!(keys[0]["a"], ADA);
}

#[test]
fn a_chat_requires_nothing_new() {
    let (mut ada, _bo) = pair();
    ada.set_group_meta(GROUP, &chat("Climbers"))
        .expect("a chat's state");
    ada.merge_pending_commit(GROUP).expect("merge");
    assert!(!ada.group_requires_events(GROUP).expect("required"));
}

#[test]
fn a_founding_that_is_not_a_state_an_event_keeps_is_never_built() {
    let mut ada = app(1, ADA, "device-ada-phone");
    ada.create_group(GROUP).expect("create");
    let no_acp = state(Some("{\"v\":1}"), false, "Rooftop");
    assert_eq!(
        refused(ada.set_group_meta(GROUP, &no_acp)),
        DenyReason::EventStateInvalid
    );
    let unreadable = state(Some("{\"v\":2}"), true, "Rooftop");
    assert_eq!(
        refused(ada.set_group_meta(GROUP, &unreadable)),
        DenyReason::EventStateInvalid
    );
    let ungoverned = String::from_utf8(event())
        .unwrap()
        .replace("\"stk\":[],", "");
    assert_eq!(
        refused(ada.set_group_meta(GROUP, ungoverned.as_bytes())),
        DenyReason::EventStateInvalid
    );
}

#[test]
fn a_display_field_that_does_not_read_refuses_nothing() {
    let odd = state(
        Some("{\"v\":1,\"pa\":\"now\",\"cap\":0,\"s\":5}"),
        true,
        "Rooftop",
    );
    let (_ada, bo) = founded_as(&odd);
    assert_eq!(event_of(&bo), json!({"v": 1, "s": 5, "pa": "rsvp"}));
}

#[test]
fn an_event_is_founded_alone_never_over_people_already_seated() {
    // A group with no state that already seats somebody else: the policy
    // judges no founding of a plain chat there, and must not let it become
    // an event either.
    let (mut ada, _bo) = pair();
    assert_eq!(
        refused(ada.set_group_meta(GROUP, &event())),
        DenyReason::EventStateInvalid
    );
}

#[test]
fn an_event_never_becomes_a_chat_and_acp_stays_on() {
    let (mut ada, _bo) = founded();
    assert_eq!(
        refused(ada.set_group_meta(GROUP, &state(None, true, "Rooftop"))),
        DenyReason::EventStateInvalid
    );
    assert_eq!(
        refused(ada.set_group_meta(GROUP, &state(Some(EE), false, "Rooftop"))),
        DenyReason::EventStateInvalid
    );
}

#[test]
fn a_chat_never_becomes_an_event() {
    let (mut ada, mut bo) = pair();
    let named = ada
        .set_group_meta(GROUP, &state(None, true, "Climbers"))
        .expect("a governed chat's state");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &named.commit);
    assert_eq!(
        refused(ada.set_group_meta(GROUP, &event())),
        DenyReason::EventStateInvalid
    );
}

#[test]
fn a_host_edits_the_event_and_a_guest_commits_nothing() {
    let (mut ada, mut bo) = founded();
    let later = state(
        Some("{\"v\":1,\"s\":1795399200000,\"z\":\"UTC\"}"),
        true,
        "Rooftop",
    );
    assert_eq!(
        refused(bo.set_group_meta(GROUP, &later)),
        DenyReason::CommitNeedsAdmin
    );
    let edit = ada.set_group_meta(GROUP, &later).expect("the host edits");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &edit.commit);
    assert_eq!(event_of(&bo)["s"], 1795399200000u64);
}

#[test]
fn only_a_host_seats_anyone_whatever_the_link_says() {
    // Approve Guests off: the link needs no approval.
    let open = String::from_utf8(event()).unwrap().replacen(
        "{\"v\":1,",
        "{\"v\":1,\"lk\":{\"k\":\"AAECAwQFBgcICQoLDA0ODw\",\"r\":\"EBESExQVFhcYGRobHB0eHw\",\"a\":\"any\"},",
        1,
    );
    let (mut ada, mut bo) = founded_as(open.as_bytes());

    let mut cy = app(3, CY, "device-cy-phone");
    let kp = cy.generate_key_package().expect("key package");
    // A guest commits nothing in an event, whatever the link says.
    assert_eq!(
        refused(bo.add_member(GROUP, &kp)),
        DenyReason::CommitNeedsAdmin
    );
    seat(&mut ada, &mut cy);
    assert_eq!(event_of(&cy)["s"], 1795312800000u64);
}

#[test]
fn a_device_whose_app_draws_no_events_is_never_seated_in_one() {
    let (mut ada, _bo) = founded();
    let plain = client(&issuer(), 3, CY, "device-cy-phone");
    let kp = plain.generate_key_package().expect("key package");
    assert!(
        ada.add_member(GROUP, &kp).is_err(),
        "a leaf that does not list f1b9 was added to an event"
    );
}

#[test]
fn an_event_names_its_founder_its_one_host() {
    // Bo makes up an event of his own that names Ada a host beside him. Ada
    // holds no leaf in it, so no key of hers is in the tree: the founding is
    // never built, and nobody is drawn an event "hosted by Ada" on a claim.
    let mut bo = app(2, BO, "device-bo-phone");
    bo.create_group(GROUP).expect("create");
    let claimed = String::from_utf8(event())
        .unwrap()
        .replace(&format!("[\"{ADA}\"]"), &format!("[\"{BO}\",\"{ADA}\"]"));
    assert_eq!(
        refused(bo.set_group_meta(GROUP, claimed.as_bytes())),
        DenyReason::EventStateInvalid
    );
    // Nor one that names only somebody else.
    assert_eq!(
        refused(bo.set_group_meta(GROUP, &event())),
        DenyReason::EventStateInvalid
    );
}

#[test]
fn a_seat_knows_which_key_package_its_welcome_opened() {
    let mut ada = app(1, ADA, "device-ada-phone");
    let mut bo = app(2, BO, "device-bo-phone");
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, &event()).expect("the founding");
    ada.merge_pending_commit(GROUP).expect("merge");
    // Bo's ask carries a package he never published; another he did publish.
    let asked = bo.generate_key_package().expect("the ask's package");
    let published = bo.generate_key_package().expect("a published package");
    let added = ada
        .add_member(GROUP, &asked)
        .expect("the host seats the asker");
    ada.merge_pending_commit(GROUP).expect("merge");
    bo.join_from_welcome(&added.welcome.expect("welcome"))
        .expect("bo joins");
    assert!(bo.seat_opened_by(GROUP, &asked).expect("asked"));
    assert!(!bo.seat_opened_by(GROUP, &published).expect("published"));
    assert!(!bo
        .seat_opened_by(GROUP, b"not a key package")
        .expect("junk"));
    // The founder took no seat from a Welcome.
    assert!(!ada.seat_opened_by(GROUP, &asked).expect("the founder"));
}

/// A seat refused over its verified tree leaves the device as it was: the
/// copy the Welcome would have replaced is still held, and the Welcome's
/// key package is spent.
#[cfg(feature = "test-forgery")]
#[test]
fn a_seat_refused_after_its_group_was_built_keeps_the_copy_it_would_replace() {
    let (mut ada, mut bo) = founded();
    // Bo is removed, and keeps the copy it held, inactive.
    let removal = ada.remove_person(GROUP, BO).expect("the host removes");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &removal.commit);
    assert!(
        !bo.is_active(GROUP).expect("held"),
        "removed, the copy kept"
    );
    let kept_epoch = bo.epoch(GROUP).expect("the kept copy's epoch");

    // Seated again, with the later refusal forced.
    let kp = bo.generate_key_package().expect("key package");
    let added = ada.add_member(GROUP, &kp).expect("the host adds");
    ada.merge_pending_commit(GROUP).expect("merge the add");
    let welcome = added.welcome.expect("welcome");
    bo.act_as_reader_refusing_event_seats(true);
    assert_eq!(
        refused(bo.join_from_welcome(&welcome)),
        DenyReason::StampKeysInvalid
    );
    assert!(
        bo.group_ids().iter().any(|id| id == GROUP),
        "the copy the refused Welcome would have replaced is still held"
    );
    assert!(!bo.is_active(GROUP).expect("held"));
    assert_eq!(bo.epoch(GROUP).expect("epoch"), kept_epoch);
    assert_eq!(event_of(&bo)["s"], 1795312800000u64, "and still reads");

    // The refused Welcome spent its key package: it opens nothing again.
    bo.act_as_reader_refusing_event_seats(false);
    assert!(
        bo.join_from_welcome(&welcome).is_err(),
        "a refused Welcome's key package stays spent"
    );
    assert!(bo.group_ids().iter().any(|id| id == GROUP));
}

/// With nothing held, a seat refused over its verified tree leaves nothing.
#[cfg(feature = "test-forgery")]
#[test]
fn a_seat_refused_after_its_group_was_built_leaves_nothing_behind() {
    let (mut ada, _bo) = founded();
    let mut cy = app(3, CY, "device-cy-phone");
    let kp = cy.generate_key_package().expect("key package");
    let added = ada.add_member(GROUP, &kp).expect("the host adds");
    ada.merge_pending_commit(GROUP).expect("merge the add");
    cy.act_as_reader_refusing_event_seats(true);
    assert_eq!(
        refused(cy.join_from_welcome(&added.welcome.expect("welcome"))),
        DenyReason::StampKeysInvalid
    );
    assert!(cy.group_ids().is_empty(), "nothing is held under the id");
}

/// A host's own leaf update goes out under its stamp, never marked
/// own-scope. A guest's own update is own-scope, unstamped, as a member's
/// is in any governed group (docs/delivery.md §Own-scope commits),
/// and so is a host's device's that holds no stamp key.
#[test]
fn a_hosts_own_update_is_stamped() {
    let (mut ada, mut bo) = founded();
    let update = ada.self_update(GROUP).expect("the host's own update");
    let stamp = ada
        .commit_stamp(GROUP, &update.commit)
        .expect("the host stamps it");
    assert!(stamp.stamp.is_some(), "stamped");
    assert!(!stamp.own, "never own-scope");
    ada.clear_pending_commit(GROUP).expect("clear");

    let renewal = bo.self_update(GROUP).expect("a guest's own update");
    let stamp = bo
        .commit_stamp(GROUP, &renewal.commit)
        .expect("a guest holds no stamp");
    assert!(stamp.stamp.is_none() && stamp.own);
    bo.clear_pending_commit(GROUP).expect("clear");

    // A HOST'S DEVICE THAT CANNOT STAMP (no account key yet: an extension's
    // process, a sign-in with no PIN) renews its own leaf unstamped, as in
    // any governed group, and every member takes it.
    let mut extension = keyless(9, ADA, "device-ada-extension");
    let kp = extension.generate_key_package().expect("key package");
    let seated = ada
        .add_member(GROUP, &kp)
        .expect("the host seats her other device");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &seated.commit);
    extension
        .join_from_welcome(&seated.welcome.expect("welcome"))
        .expect("it joins");
    let own = extension.self_update(GROUP).expect("its own update");
    let stamp = extension
        .commit_stamp(GROUP, &own.commit)
        .expect("a host's device with no key commits its own leaf");
    assert!(stamp.stamp.is_none() && stamp.own, "unstamped, own-scope");
    extension.merge_pending_commit(GROUP).expect("merge");
    apply(&mut ada, &own.commit);
    apply(&mut bo, &own.commit);
}

/// A device of `actor` not yet handed its account key, as an extension's
/// process or a sign-in with no PIN is: it derives no stamp key.
fn keyless(tag: u8, actor: &str, device: &str) -> peachy_mls_core::Client {
    let keys = issuer();
    let seed = support::device_seed(tag);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue(
            actor,
            device,
            &public,
            support::NOW - support::HOUR,
            support::NOW + 30 * support::DAY,
        )
        .expect("a credential");
    let mut config =
        peachy_mls_core::ClientConfig::new(token, seed, keys.trusted_keys().expect("keys"))
            .with_storage(peachy_mls_core::PeachyStorage::in_memory())
            .with_own_account_identity(Some(support::held_identity(actor)));
    config.clock = Some(Box::new(support::TestClock));
    let mut made = peachy_mls_core::Client::new(config).expect("a client");
    made.declare_app_capabilities(&[PEACHY_EVENTS])
        .expect("an app capability");
    made
}

/// A KEY PACKAGE SEATS ONCE. An ask replayed after
/// its asker left names a package a member already saw seat a leaf, whose
/// private key the asker's device forgot when that Welcome opened: every
/// member's device refuses to seat it again, the one that committed the
/// seat and one that only received it, so no device seats a leaf nobody
/// holds, by itself or on a host's tap. A fresh ask's package seats the
/// same person at once: leaving and asking back in is not held back.
#[test]
fn a_replayed_ask_after_a_leave_seats_nobody() {
    let mut ada = app(1, ADA, "device-ada-phone");
    let mut tablet = app(3, ADA, "device-ada-tablet");
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, &event()).expect("the founding");
    ada.merge_pending_commit(GROUP).expect("merge");
    seat(&mut ada, &mut tablet);

    let mut bo = app(2, BO, "device-bo-phone");
    let asked = bo.generate_key_package().expect("the ask's package");
    let added = ada
        .add_member(GROUP, &asked)
        .expect("the host seats the asker");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut tablet, &added.commit);
    bo.join_from_welcome(&added.welcome.expect("welcome"))
        .expect("Bo joins");

    for proposal in bo.begin_leave(GROUP).expect("Bo begins the leave") {
        ada.process_message(GROUP, &proposal).expect("queued");
        tablet.process_message(GROUP, &proposal).expect("queued");
    }
    let left = ada
        .commit_proposals(GROUP)
        .expect("commit")
        .expect("a leave is always committed");
    ada.merge_pending_commit(GROUP).expect("merge the leave");
    apply(&mut tablet, &left.commit);
    bo.follow_leave(GROUP, &left.commit)
        .expect("Bo follows his leave");

    for (who, device) in [("the committer", &mut ada), ("a receiver", &mut tablet)] {
        match device.add_member(GROUP, &asked) {
            Err(Error::InvalidArgument(why)) => assert!(why.contains("seats once"), "{who}: {why}"),
            other => panic!("{who} seated a spent package again: {other:?}"),
        }
        match device.add_members(GROUP, std::slice::from_ref(&asked)) {
            Err(Error::InvalidArgument(why)) => assert!(why.contains("seats once"), "{who}: {why}"),
            other => panic!("{who} seated a spent package again in a batch: {other:?}"),
        }
    }

    // THE APP ASKS FIRST: the client's door says the ask's package is
    // spent, so a host's device clears the replay before it lists it or
    // claims any of the person's other devices' packages.
    let spent = |device: &peachy_mls_core::Client, package: &[u8]| -> bool {
        device.key_package_spent(GROUP, package).expect("asked")
    };
    assert!(spent(&ada, &asked), "the committer's notes");
    assert!(spent(&tablet, &asked), "a receiver's notes");
    let mut back = app(4, BO, "device-bo-phone");
    let fresh = back.generate_key_package().expect("a fresh ask's package");
    assert!(!spent(&ada, &fresh), "a fresh package is not");
    assert!(
        !spent(&ada, b"not a key package"),
        "nor bytes that are none"
    );
    let again = ada
        .add_member(GROUP, &fresh)
        .expect("a fresh package seats him at once");
    ada.merge_pending_commit(GROUP).expect("merge");
    back.join_from_welcome(&again.welcome.expect("welcome"))
        .expect("Bo is back");
}

/// THE NOTE IS THE COMMITTER'S, NEVER A RECEIVER'S. Every device notes the packages the commits it
/// merges seat, but only the device building a commit reads its notes. A
/// device seated after the first seat holds no note and can seat the same
/// package again; a device holding the note still merges that commit, as a
/// device that never noted it does, so the notes, which differ from device to device, can
/// never split the group. Moving the check into the judge would fail here.
/// (A replay like this one seats a leaf nobody holds; the test pins only
/// that the devices still agree.)
#[test]
fn a_device_holding_the_note_still_merges_a_commit_that_seats_the_package() {
    let mut ada = app(1, ADA, "device-ada-phone");
    let mut tablet = app(3, ADA, "device-ada-tablet");
    ada.create_group(GROUP).expect("create");
    ada.set_group_meta(GROUP, &event()).expect("the founding");
    ada.merge_pending_commit(GROUP).expect("merge");
    seat(&mut ada, &mut tablet);

    let mut bo = app(2, BO, "device-bo-phone");
    let asked = bo.generate_key_package().expect("the ask's package");
    let added = ada
        .add_member(GROUP, &asked)
        .expect("the host seats the asker");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut tablet, &added.commit);
    bo.join_from_welcome(&added.welcome.expect("welcome"))
        .expect("Bo joins");

    // Ada's laptop, seated after Bo: it holds no note of his package.
    let mut laptop = app(5, ADA, "device-ada-laptop");
    let kp = laptop.generate_key_package().expect("key package");
    let seated = ada
        .add_member(GROUP, &kp)
        .expect("the host seats her laptop");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut tablet, &seated.commit);
    apply(&mut bo, &seated.commit);
    laptop
        .join_from_welcome(&seated.welcome.expect("welcome"))
        .expect("the laptop joins");

    for proposal in bo.begin_leave(GROUP).expect("Bo begins the leave") {
        ada.process_message(GROUP, &proposal).expect("queued");
        tablet.process_message(GROUP, &proposal).expect("queued");
        laptop.process_message(GROUP, &proposal).expect("queued");
    }
    let left = ada
        .commit_proposals(GROUP)
        .expect("commit")
        .expect("a leave is always committed");
    ada.merge_pending_commit(GROUP).expect("merge the leave");
    apply(&mut tablet, &left.commit);
    apply(&mut laptop, &left.commit);

    // The phone's own door refuses to build that seat.
    match ada.add_member(GROUP, &asked) {
        Err(Error::InvalidArgument(why)) => assert!(why.contains("seats once"), "{why}"),
        other => panic!("the phone seated a spent package: {other:?}"),
    }
    // The laptop, with no note, seats the package again.
    let again = laptop
        .add_member(GROUP, &asked)
        .expect("a device with no note builds the seat");
    laptop.merge_pending_commit(GROUP).expect("merge");
    // The phone and the tablet hold the note, and merge it all the same.
    apply(&mut ada, &again.commit);
    apply(&mut tablet, &again.commit);
    for device in [&ada, &tablet] {
        assert_eq!(
            device.epoch(GROUP).expect("epoch"),
            laptop.epoch(GROUP).expect("epoch"),
            "every device follows the commit"
        );
    }
}

/// The clock the resync doors are told, in unix milliseconds.
const NOW_MS: u64 = support::NOW as u64 * 1_000;

/// Ada hosts; Bo and Cy are her guests.
fn founded_with_cy() -> (
    peachy_mls_core::Client,
    peachy_mls_core::Client,
    peachy_mls_core::Client,
) {
    let (mut ada, mut bo) = founded();
    let mut cy = app(3, CY, "device-cy-phone");
    let kp = cy.generate_key_package().expect("key package");
    let added = ada.add_member(GROUP, &kp).expect("the host adds Cy");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &added.commit);
    cy.join_from_welcome(&added.welcome.expect("welcome"))
        .expect("Cy joins");
    (ada, bo, cy)
}

fn leaves_of(member: &peachy_mls_core::Client, actor: &str) -> usize {
    member
        .roster(GROUP)
        .expect("roster")
        .into_iter()
        .filter(|e| e.identity.as_ref().is_ok_and(|id| id.actor_id == actor))
        .count()
}

/// A host's edit reaches every device in `others`.
fn an_edit_reaches(ada: &mut peachy_mls_core::Client, others: &mut [&mut peachy_mls_core::Client]) {
    let later = state(
        Some("{\"v\":1,\"s\":1795399200000,\"z\":\"UTC\"}"),
        true,
        "Rooftop",
    );
    let edit = ada.set_group_meta(GROUP, &later).expect("the host edits");
    ada.merge_pending_commit(GROUP).expect("merge");
    for other in others.iter_mut() {
        apply(other, &edit.commit);
        assert_eq!(event_of(other)["s"], 1795399200000u64);
    }
}

/// A GUEST'S SECOND DEVICE, the paths the apps take (docs/events.md
/// §Governed by its hosts; docs/delivery.md §A device back in by
/// itself). Bo's tablet holds no copy of the event, so it asks the people
/// his account's records name (`resync_want`): never Bo himself. What a
/// device does with the ask is the core's `seat_ask_step`: a device that
/// commits here (a host's) adds the tablet by a Welcome; any other answers
/// with a resync. Here another guest's phone answers, and the tablet joins
/// by itself, an own-scope commit every member's device takes. An event is
/// joined only on Need people's agreeing word, so a second person's answer
/// at the same head comes with it; one guest's alone seats nothing
/// (event_forgeries.rs).
#[test]
fn a_guests_second_device_joins_on_another_guests_resync_answer() {
    let (mut ada, mut bo, mut cy) = founded_with_cy();
    let mut tablet = app(4, BO, "device-bo-tablet");
    assert!(
        !cy.commits_here(GROUP).expect("held"),
        "a guest's phone commits in the event"
    );
    let package = tablet.generate_key_package().expect("key package");
    let answer = cy
        .resync_answer(GROUP, &package)
        .expect("another guest's phone answers");
    let second = ada
        .resync_answer(GROUP, &package)
        .expect("a second person's device answers at the same head");
    tablet
        .resync_want(GROUP, &[ADA.to_string(), CY.to_string()])
        .expect("the tablet asks");
    tablet
        .resync_offer(GROUP, &answer, NOW_MS)
        .expect("the answer is offered");
    let head = support::head_of(&cy, GROUP);
    assert!(
        tablet
            .resync_join(GROUP, head.0, &head.1, NOW_MS)
            .expect("asked")
            .is_none(),
        "the tablet joined an event on one person's word"
    );
    tablet
        .resync_offer(GROUP, &second, NOW_MS)
        .expect("the second answer is offered");
    let join = tablet
        .resync_join(GROUP, head.0, &head.1, NOW_MS)
        .expect("the tablet joins")
        .expect("at the head");
    assert!(
        join.stamp.own && join.stamp.stamp.is_none(),
        "the join is own-scope and unstamped"
    );
    for member in [&mut ada, &mut bo, &mut cy] {
        let opened = member
            .open_envelope(&join.commit)
            .expect("opens")
            .expect("an envelope of the event");
        member
            .process_commit(GROUP, &opened.inner)
            .expect("every member's device takes the guest's second device");
    }
    assert_eq!(event_of(&tablet)["s"], 1795312800000u64);
    assert_eq!(leaves_of(&ada, BO), 2, "Bo holds two leaves");
    assert!(
        !tablet.commits_here(GROUP).expect("held"),
        "the tablet is a guest's, and no host"
    );
    an_edit_reaches(&mut ada, &mut [&mut bo, &mut cy, &mut tablet]);
}

/// The same ask, taken by a host's device: it commits here, so it adds the
/// tablet, and the Welcome the tablet takes is a host's.
#[test]
fn a_host_seats_a_guests_second_device_by_a_welcome_the_host_signed() {
    let (mut ada, mut bo) = founded();
    let mut tablet = app(4, BO, "device-bo-tablet");
    let kp = tablet.generate_key_package().expect("key package");
    let added = ada
        .add_member(GROUP, &kp)
        .expect("the host adds the guest's tablet");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &added.commit);
    tablet
        .join_from_welcome(&added.welcome.expect("welcome"))
        .expect("the tablet takes a host's Welcome");
    assert_eq!(event_of(&tablet)["s"], 1795312800000u64);
    an_edit_reaches(&mut ada, &mut [&mut bo, &mut tablet]);
}

/// Bo's own phone's resync answer lets nothing in: a device's own person
/// never vouches for it (`resync_want`), in an event as in any governed
/// group. With only Bo's devices about, the tablet waits for a host's or
/// another guest's device.
#[test]
fn a_guests_own_phone_answers_nothing_its_sibling_joins_on() {
    let (_ada, bo) = founded();
    let mut tablet = app(4, BO, "device-bo-tablet");
    let package = tablet.generate_key_package().expect("key package");
    let answer = bo
        .resync_answer(GROUP, &package)
        .expect("the guest's phone answers");
    tablet
        .resync_want(GROUP, &[ADA.to_string()])
        .expect("the tablet asks Ada");
    tablet
        .resync_offer(GROUP, &answer, NOW_MS)
        .expect("the answer is offered");
    let head = support::head_of(&bo, GROUP);
    assert!(
        tablet
            .resync_join(GROUP, head.0, &head.1, NOW_MS)
            .expect("asked")
            .is_none(),
        "the tablet joined on its own person's word"
    );
}

/// A GUEST'S DEVICE ADDING ITS OWN PERSON'S NEW DEVICE: the own-scope commit
/// docs/delivery.md §Own-scope commits allows in any governed
/// group, which the core builds and every member takes. Its Welcome is
/// signed by the joiner's own account, not a host, and the tablet takes it
/// all the same: what the host rule stops is a guest seating SOMEBODY ELSE
/// into a copy it made up (`only_a_host_seats_anyone_whatever_the_link_says`),
/// and a person's own device can fool nobody but that person. Every host
/// must still hold a keyed leaf in the tree.
#[test]
fn a_guests_phone_seats_its_own_new_device() {
    let (mut ada, mut bo) = founded();
    let mut tablet = app(4, BO, "device-bo-tablet");
    let kp = tablet.generate_key_package().expect("key package");
    let added = bo
        .add_member(GROUP, &kp)
        .expect("a guest's phone adds its own person's device");
    let stamp = bo
        .commit_stamp(GROUP, &added.commit)
        .expect("a guest's own-scope commit");
    assert!(stamp.own && stamp.stamp.is_none(), "unstamped, own-scope");
    bo.merge_pending_commit(GROUP).expect("merge");
    apply(&mut ada, &added.commit);
    tablet
        .join_from_welcome(&added.welcome.expect("welcome"))
        .expect("the tablet takes its own person's Welcome");
    assert_eq!(event_of(&tablet)["s"], 1795312800000u64);
    assert_eq!(leaves_of(&ada, BO), 2, "Bo holds two leaves");
    an_edit_reaches(&mut ada, &mut [&mut bo, &mut tablet]);
}

/// The same once the guest's phone has renewed its leaf in the event, so
/// that leaf carries its stamp key: the Welcome's signer and its tree agree
/// on that key, and the tablet is seated as before.
#[test]
fn a_guests_renewed_phone_seats_its_own_new_device() {
    let (mut ada, mut bo) = founded();
    let renewal = bo.self_update(GROUP).expect("the guest's own update");
    bo.merge_pending_commit(GROUP).expect("merge");
    apply(&mut ada, &renewal.commit);
    let mut tablet = app(4, BO, "device-bo-tablet");
    let kp = tablet.generate_key_package().expect("key package");
    let added = bo
        .add_member(GROUP, &kp)
        .expect("a guest's phone adds its own person's device");
    bo.merge_pending_commit(GROUP).expect("merge");
    apply(&mut ada, &added.commit);
    tablet
        .join_from_welcome(&added.welcome.expect("welcome"))
        .expect("the tablet takes its own person's Welcome");
    assert_eq!(event_of(&tablet)["s"], 1795312800000u64);
    an_edit_reaches(&mut ada, &mut [&mut bo, &mut tablet]);
}

/// A HOST'S PHONE SEATS THE HOST'S OWN NEW DEVICE (a browser signed in
/// after the founding): the Welcome is a host's, and the tree it brings
/// holds the host twice, the phone's leaf with its stamp key and the new
/// leaf, from a key package, with none. The new device takes it.
#[test]
fn a_hosts_phone_seats_the_hosts_own_new_device() {
    let (mut ada, mut bo) = founded();
    let mut browser = app(4, ADA, "device-ada-browser");
    let kp = browser.generate_key_package().expect("key package");
    let added = ada
        .add_member(GROUP, &kp)
        .expect("the host's phone adds the host's browser");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &added.commit);
    browser
        .join_from_welcome(&added.welcome.expect("welcome"))
        .expect("the host's browser takes the host's Welcome");
    assert_eq!(event_of(&browser)["s"], 1795312800000u64);
    assert_eq!(leaves_of(&bo, ADA), 2, "Ada holds two leaves");
}

/// The same as a browser seats it: the browser lists the web's app
/// capabilities, its package is the last-resort one the directory hands out
/// when the one-time ones are spent, and a guest has renewed in the event.
#[test]
fn a_hosts_phone_seats_the_hosts_browser_from_its_last_resort_package() {
    let (mut ada, mut bo) = founded();
    let renewal = bo.self_update(GROUP).expect("the guest's own update");
    bo.merge_pending_commit(GROUP).expect("merge");
    apply(&mut ada, &renewal.commit);
    let renewal = ada.self_update(GROUP).expect("the host's own update");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &renewal.commit);
    for (tag, last_resort) in [(4u8, false), (5u8, true)] {
        let mut browser = client(&issuer(), tag, ADA, &format!("device-ada-browser-{tag}"));
        browser
            .declare_app_capabilities(&[0xf1ad, 0xf1ae, 0xf1af, 0xf1b1, 0xf1b5, 0xf1b9])
            .expect("the web's app capabilities");
        let kp = if last_resort {
            browser
                .generate_last_resort_key_package_with_ref()
                .expect("key package")
                .0
        } else {
            browser.generate_key_package().expect("key package")
        };
        let added = ada
            .add_member(GROUP, &kp)
            .expect("the host's phone adds the host's browser");
        let welcome = added.welcome.expect("welcome");
        let taken = browser.join_from_welcome(&welcome);
        ada.clear_pending_commit(GROUP).expect("cleared");
        if let Err(err) = taken {
            panic!("last resort {last_resort}: the browser refused the host's Welcome: {err}");
        }
    }
}

#[cfg(feature = "test-forgery")]
const BOT: &str = "eeeeeeee-0000-4000-8000-000000000000";

/// A bot's device whose app draws events, holding the bot's account key.
#[cfg(feature = "test-forgery")]
fn bot_app(
    keys: &peachy_mls_core::issuer::TestIssuer,
    tag: u8,
    device: &str,
) -> peachy_mls_core::Client {
    use support::{device_seed, held_identity, TestClock, DAY, HOUR, NOW};
    let seed = device_seed(tag);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue_bot(BOT, device, &public, NOW - HOUR, NOW + 30 * DAY)
        .expect("a bot credential");
    let mut config =
        peachy_mls_core::ClientConfig::new(token, seed, keys.trusted_keys().expect("trusted keys"))
            .with_storage(peachy_mls_core::PeachyStorage::in_memory())
            .with_own_account_identity(Some(held_identity(BOT)));
    config.clock = Some(Box::new(TestClock));
    let mut made = peachy_mls_core::Client::new(config).expect("a bot's client");
    made.set_account_key(&peachy_mls_core::issuer::TestIssuer::test_account_key(BOT))
        .expect("the bot's account key");
    made.declare_app_capabilities(&[PEACHY_EVENTS])
        .expect("an app capability");
    made
}

/// NEVER A BOT, IN THE JUDGEMENT OVER THE VERIFIED TREE TOO. A bot founds a
/// copy of an event naming itself its host
/// and seats its own other device. The check before staging refuses that
/// Welcome (a bot signer). With that check let through, as a build whose
/// two judgements read the signer differently would, the judgement over the
/// verified tree still refuses it: it reads the signer's leaf as a bot's,
/// so the bot is neither a host nor its own person there. It used to be
/// handed `false` for the bot flag, so the bot passed as the host and only
/// the stamp-key rule (a bot's leaf key is no person's) happened to refuse
/// the seat.
#[cfg(feature = "test-forgery")]
#[test]
fn a_bots_event_welcome_is_refused_over_the_verified_tree_too() {
    let keys = issuer();
    let mut first = bot_app(&keys, 20, "device-bot-one");
    first.create_group(GROUP).expect("create");
    let founding = format!(
        "{{\"v\":1,\"n\":\"Rooftop\",\"adm\":[\"{BOT}\"],\"stk\":[],\"pol\":{{\"add\":\"adm\",\"meta\":\"adm\"}},\"acp\":true,\"ee\":{EE}}}"
    );
    // No honest core founds an event for a bot (the founding needs a
    // person), so the bot's own forged founding, its stamp key in `stk` as
    // a host's must be.
    let mut founding: Value = serde_json::from_str(&founding).expect("json");
    founding["stk"] = json!([first
        .stamp_key_entry(GROUP)
        .expect("the bot's stamp key")
        .to_json()]);
    first
        .forge_set_group_meta(GROUP, founding.to_string().as_bytes())
        .expect("the bot's founding");
    first.merge_pending_commit(GROUP).expect("merge");

    // As every honest core reads it: refused before staging.
    let mut second = bot_app(&keys, 21, "device-bot-two");
    let kp = second.generate_key_package().expect("key package");
    let added = first
        .forge_commit(GROUP, &[], &[&kp])
        .expect("the bot adds its own device");
    first.merge_pending_commit(GROUP).expect("merge the add");
    assert!(second
        .join_from_welcome(&added.welcome.expect("welcome"))
        .is_err());
    assert!(second.group_ids().is_empty());

    // With the check before staging let through: refused over the verified
    // tree, and nothing is held under the id.
    let mut third = bot_app(&keys, 22, "device-bot-three");
    let kp = third.generate_key_package().expect("key package");
    let added = first
        .forge_commit(GROUP, &[], &[&kp])
        .expect("the bot adds another device");
    first.merge_pending_commit(GROUP).expect("merge the add");
    third.act_as_reader_skipping_welcome_rules(true);
    assert_eq!(
        refused(third.join_from_welcome(&added.welcome.expect("welcome"))),
        DenyReason::AddNeedsAdmin
    );
    assert!(third.group_ids().is_empty(), "nothing is held under the id");
}

/// A HOST'S NEW DEVICE SEATING THE HOST'S OTHER NEW DEVICE before its first
/// renewal in the event (the web's states journey: Bo's phone seats Bo's
/// browser, which seats Bo's second browser). The signer's leaf carries no
/// stamp key yet, and the tree shows the host's key on the phone's leaf: the
/// Welcome agrees with its tree and is taken. Until 2026-11-30 the check
/// before staging judged the signer's keyless leaf against the person and
/// refused it, `stamp_keys_invalid`.
#[test]
fn a_hosts_unrenewed_browser_seats_the_hosts_other_browser() {
    let (mut ada, mut bo) = founded();
    let mut first = app(4, ADA, "device-ada-browser-1");
    let kp = first.generate_key_package().expect("key package");
    let added = ada
        .add_member(GROUP, &kp)
        .expect("the phone adds the first browser");
    ada.merge_pending_commit(GROUP).expect("merge");
    apply(&mut bo, &added.commit);
    first
        .join_from_welcome(&added.welcome.expect("welcome"))
        .expect("the first browser is seated");
    let mut second = app(5, ADA, "device-ada-browser-2");
    let kp = second.generate_key_package().expect("key package");
    let added = first
        .add_member(GROUP, &kp)
        .expect("the first browser adds its own person's second browser");
    first.merge_pending_commit(GROUP).expect("merge");
    let taken = second.join_from_welcome(&added.welcome.expect("welcome"));
    if let Err(err) = taken {
        panic!(
            "the second browser refused its own person's Welcome: {err} ({:?})",
            second.event_refusal_detail()
        );
    }
    assert_eq!(event_of(&second)["s"], 1795312800000u64);
}

/// WHAT THE RELAXATION ABOVE DOES NOT LET THROUGH, ONE: a guest's device
/// whose leaf carries no stamp key (seated from a key package, never
/// renewed) seating SOMEBODY ELSE. The check before staging takes the
/// tree's keys for a keyless signer whose own device is a keyless leaf, as
/// above, and still judges the signer: not a host, and not seating its own
/// person, so `AddNeedsAdmin`. The judgement over the verified tree says the
/// same with the check before staging let through, and nothing is held.
/// (The negative case for `stamp_keys_invalid`'s fix.)
#[cfg(feature = "test-forgery")]
#[test]
fn a_keyless_guest_device_seating_somebody_else_is_refused() {
    let (mut ada, mut bo) = founded();
    // Bo's phone joined from a key package and never renewed: a keyless leaf.
    for (tag, skip) in [(6u8, false), (7u8, true)] {
        let mut cy = app(tag, CY, &format!("device-cy-{tag}"));
        let kp = cy.generate_key_package().expect("key package");
        let added = bo
            .forge_commit(GROUP, &[], &[&kp])
            .expect("the guest's forged add of somebody else");
        bo.clear_pending_commit(GROUP).expect("cleared");
        cy.act_as_reader_skipping_welcome_rules(skip);
        assert_eq!(
            refused(cy.join_from_welcome(&added.welcome.expect("welcome"))),
            DenyReason::AddNeedsAdmin,
            "skipping the check before staging: {skip}"
        );
        assert!(cy.group_ids().is_empty(), "nothing is held under the id");
    }
    // The host still seats Cy.
    let mut cy = app(8, CY, "device-cy-phone");
    seat(&mut ada, &mut cy);
    assert_eq!(event_of(&cy)["s"], 1795312800000u64);
}

/// WHAT THE RELAXATION DOES NOT LET THROUGH, TWO: a host's keyless device
/// seating the host's own new device when NO leaf of the host carries a
/// stamp key. The signer agrees with its tree (both show the host no key),
/// so the check before staging takes the tree as it is; but every host must
/// hold a keyed leaf, so the seat is refused `StampKeysInvalid`, before
/// staging and over the verified tree alike, and nothing is held.
#[cfg(feature = "test-forgery")]
#[test]
fn a_keyless_host_device_with_no_keyed_leaf_for_its_person_is_refused() {
    let mut founder = keyless(10, ADA, "device-ada-extension");
    founder.create_group(GROUP).expect("create");
    // No honest core founds an event from a device that cannot stamp: the
    // forged founding names Ada its host with no stamp key anywhere.
    founder
        .forge_set_group_meta(GROUP, &event())
        .expect("the forged founding");
    founder.merge_pending_commit(GROUP).expect("merge");
    for (tag, skip) in [(11u8, false), (12u8, true)] {
        let mut browser = app(tag, ADA, &format!("device-ada-browser-{tag}"));
        let kp = browser.generate_key_package().expect("key package");
        let added = founder
            .forge_commit(GROUP, &[], &[&kp])
            .expect("the keyless device seats its own person's browser");
        founder.clear_pending_commit(GROUP).expect("cleared");
        browser.act_as_reader_skipping_welcome_rules(skip);
        assert_eq!(
            refused(browser.join_from_welcome(&added.welcome.expect("welcome"))),
            DenyReason::StampKeysInvalid,
            "skipping the check before staging: {skip}"
        );
        assert!(
            browser.group_ids().is_empty(),
            "nothing is held under the id"
        );
    }
}

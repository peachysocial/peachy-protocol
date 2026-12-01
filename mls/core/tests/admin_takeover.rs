// SPDX-License-Identifier: MIT
//! A PLAIN MEMBER TRYING TO TAKE A GOVERNED GROUP OVER.
//!
//! In a governed group (its state names admins and their accounts' stamp
//! keys, `stk`), only an admin commits, and the delivery service takes a
//! commit for the group's handle only with a stamp by one of the keys it
//! holds for it (docs/delivery.md §Commit stamps). A stamp key is
//! the admin's ACCOUNT's, so every device of theirs derives it.
//! These tests run every commit through a delivery service that checks
//! stamps the way the server does, and prove:
//!
//! - a member's forged commit is refused by the server and never reaches
//!   anyone, and a device refuses it too should it arrive;
//! - a squatted handle reads as ungoverned on every device, keys never go
//!   on a group in place, and an admin founds the group again,
//!   by hand;
//! - a demotion drops the key with no client editing `stk`, and the last
//!   admin key never goes;
//! - `stk` is the leaves': nobody is made an admin until a leaf
//!   of theirs carries their key, and a planted key is refused by every
//!   receiver;
//! - a lost phone's new device stamps with the account's key at once;
//! - no member seats an admin's device: that is another admin's, or the
//!   sole admin's own "Update this group";
//! - an admin with no seated device holding their key is told to run
//!   "Update this group", and a sole admin who lost every device founds it
//!   again from a new one, which every member follows;
//! - a device behind the head never reads "Update this group", nor does a
//!   governed one whatever the server answers;
//! - a member's directory proposal is judged and committed by an admin's
//!   device;
//! - one bad proposal never holds back the rest;
//! - a 2,500-member "Update this group" completes in batches;
//! - members still leave, renew their leaves and add, by proposal;
//! - a member commits its own leaves (a renewal, its own devices) with no
//!   admin online, unstamped and marked own-scope, and nothing beyond them;
//! - a person's new device joins by itself from any member's answer to its
//!   seat ask, and a sole admin's new device comes back an admin, stamping
//!   only once a second person confirms the seat;
//! - an answer whose tree holds a leaf passing for another person under
//!   the answerer's key is refused;
//! - an admin's resync below the head rewinds only on two people's word
//!   that they wait there, never over an honest commit that merely moved
//!   the head on;
//! - a bot renews its own leaf and rejoins by resync with no admin online,
//!   and gains no other authority;
//! - a device restored from the PIN, under a new account key, joins the
//!   same way, proven by its account's stamp key, and keeps the role;
//! - a modified client's own-scope commit that every honest device refuses
//!   strands nobody, and an admin's device rewinds the head past it.
//!
//! That a member's enrollment is refused is the delivery
//! service's, as docs/delivery.md §Commit stamps says.

#![cfg(feature = "test-forgery")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use ed25519_dalek::{Signer, SigningKey};
use peachy_mls_core::envelope::group_handle;
use peachy_mls_core::issuer::TestIssuer;
use peachy_mls_core::orders::{
    directory_ask_status, encode_directory_ask, honor_refounding, judge_directory_ask,
    listing_moved, refounding_batches, refounding_bot_entry, refounding_meta, ships_readable,
    Refounding, RefoundingFacts, MAX_FETCH_PEOPLE,
};
use peachy_mls_core::stamps::{
    governance_step, key_set, set_digest, stamp_message, stamp_set_honored, stamp_verifies,
    GovernanceStep, StepFacts,
};
use peachy_mls_core::{
    account_identity_public_key, Client, ClientConfig, CommitBundle, DenyReason, Error, Incoming,
    PeachyStorage,
};
use serde_json::{json, Value};
use support::{
    advance_ms, client, device_seed, head_of, held_identity, issuer, TestClock, DAY, HOUR, NOW,
};

// (The orders rules read actors as the server issues them, UUIDs.)
const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";
const MAL: &str = "dddddddd-0000-4000-8000-000000000000";

const G: &[u8] = b"8e1d6f0a-2b3c-4d5e-8f60-718293a4b5c6";
const G2: &[u8] = b"9e1d6f0a-2b3c-4d5e-8f60-718293a4b5c7";

fn id(group: &[u8]) -> &str {
    std::str::from_utf8(group).unwrap()
}

/// The delivery service's head for one handle, checking stamps as the
/// server does: a handle with a set takes only a commit stamped by one of
/// its keys (a new set with it, when the commit changes the keys), or one
/// marked own-scope, unstamped; a handle without one takes any
/// commit, and takes a set only with a stamp by a key of that set (its
/// enrollment). A stamped commit may rewind the head over own-scope commits
/// alone.
struct Server {
    handle: [u8; 32],
    epoch: u64,
    set: Option<Vec<[u8; 32]>>,
    /// The epochs own-scope commits made on a handle with a set.
    own: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum Refused {
    Stale,
    /// `PermissionDenied`: "this conversation takes only a commit an admin
    /// device stamped".
    NeedsStamp,
    /// `FailedPrecondition`: a rewind over anything but own-scope commits.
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

    /// `SubmitCommit` with `scope = own`: no stamp, no set.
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

    /// `SubmitCommit` with `rewind`: a stamped commit built below the head,
    /// over own-scope commits alone.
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

    fn digest(&self) -> Option<[u8; 32]> {
        self.set.as_deref().map(set_digest)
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
            let ok = stamp.is_some_and(|s| stamp_verifies(&signers, &message, s));
            if !ok {
                return Err(Refused::NeedsStamp);
            }
        }
        if let Some(next) = sorted {
            self.set = Some(next);
        }
        self.epoch += 1;
        Ok(())
    }
}

/// `committer` submits the commit it staged in `group` with the stamp its
/// own core writes (marked own-scope when the core says so), then merges
/// it, or clears it on a refusal.
fn send(
    server: &mut Server,
    committer: &mut Client,
    group: &[u8],
    bundle: &CommitBundle,
) -> Result<(), Refused> {
    let stamp = committer.commit_stamp(group, &bundle.commit).unwrap_or(
        peachy_mls_core::stamps::CommitStamp {
            stamp: None,
            set: None,
            own: false,
        },
    );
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
    let mut meta = json!({
        "v": 1,
        "n": "Hikers",
        "adm": admins,
        "pol": {"meta": "adm", "rm": "adm"},
    });
    if !stk.is_empty() {
        meta["stk"] = json!(stk);
    }
    serde_json::to_vec(&meta).unwrap()
}

fn meta_of(client: &Client, group: &[u8]) -> Value {
    serde_json::from_slice(&client.group_meta(group).unwrap().unwrap()).unwrap()
}

fn people(client: &Client, group: &[u8]) -> Vec<String> {
    let mut actors: Vec<String> = client
        .roster(group)
        .unwrap()
        .into_iter()
        .filter_map(|entry| entry.identity.ok().map(|id| id.actor_id))
        .collect();
    actors.sort();
    actors.dedup();
    actors
}

/// This device's own facts for `group`, from its core
/// (`governance_facts`), at the server's head, the community's roster naming
/// `me` an admin.
fn facts_of(client: &Client, group: &[u8], server: &Server) -> StepFacts {
    let own = client.governance_facts(group).unwrap();
    StepFacts {
        local_epoch: client.epoch(group).unwrap(),
        head_epoch: Some(server.epoch),
        community_admin: true,
        commits: own["commitsHere"].as_bool().unwrap(),
        key_on_leaf: own["keyOnLeaf"].as_bool().unwrap(),
        committers: serde_json::from_value(own["committers"].clone()).unwrap(),
        unconfirmed: own["unconfirmed"].as_bool().unwrap(),
        founded_at: None,
        now: None,
    }
}

/// The tree signature key of `leaf` in `client`'s copy of `group`.
fn leaf_key(client: &Client, group: &[u8], leaf: u32) -> Vec<u8> {
    client
        .roster(group)
        .unwrap()
        .into_iter()
        .find(|entry| entry.leaf_index == leaf)
        .unwrap()
        .leaf_key
}

fn step(client: &Client, me: &str, group: &[u8], server: &Server) -> GovernanceStep {
    let digest = server.digest();
    governance_step(
        me,
        &meta_of(client, group),
        digest.as_ref().map(|d| d.as_slice()),
        false,
        &facts_of(client, group, server),
    )
}

/// `adder` seats `joiner` in `group` through `server`; every device in
/// `others` takes the add.
fn seat(
    server: &mut Server,
    group: &[u8],
    adder: &mut Client,
    joiner: &mut Client,
    others: &mut [&mut Client],
) {
    let add = adder
        .add_member(group, &joiner.generate_key_package().unwrap())
        .unwrap();
    send(server, adder, group, &add).expect("an admin's add is stamped");
    for other in others.iter_mut() {
        other.process_commit(group, &add.commit).unwrap();
    }
    joiner.join_from_welcome(&add.welcome.unwrap()).unwrap();
}

/// `committer` changes `group`'s state to `next` through `server`, and
/// every device in `others` takes it.
fn change(
    server: &mut Server,
    group: &[u8],
    committer: &mut Client,
    next: &Value,
    others: &mut [&mut Client],
) {
    let bundle = committer
        .set_group_meta(group, &serde_json::to_vec(next).unwrap())
        .unwrap();
    send(server, committer, group, &bundle).expect("an admin's change is stamped");
    for other in others.iter_mut() {
        other.process_commit(group, &bundle.commit).unwrap();
    }
}

struct World {
    server: Server,
    ada: Client,
    bo: Client,
    cy: Client,
    mal: Client,
}

/// `member` renews its leaf by proposal and `admin`'s device commits it, so
/// the leaf carries the member's stamp key: a leaf seated from a
/// key package carries none. Every device in `others` takes the commit.
fn renew_by_proposal(
    server: &mut Server,
    group: &[u8],
    member: &mut Client,
    admin: &mut Client,
    others: &mut [&mut Client],
) {
    assert!(
        member.leaf_capabilities_stale(group).unwrap(),
        "a leaf seated from a key package carries no stamp key"
    );
    let renew = member.propose_update(group).unwrap();
    admin.process_message(group, &renew).unwrap();
    let bundle = admin.commit_proposals(group).unwrap().expect("the renewal");
    send(server, admin, group, &bundle).expect("an admin's commit is stamped");
    member.process_commit(group, &bundle.commit).unwrap();
    for other in others.iter_mut() {
        other.process_commit(group, &bundle.commit).unwrap();
    }
    assert!(!member.leaf_capabilities_stale(group).unwrap());
}

/// Ada founds G with `admins`, governed (each admin's stamp key named) when
/// `governed`, else in the shape a group had before stamps (`pol.meta`
/// `"adm"`, no keys); she seats Bo, Cy and Mallory. When `admins` names Cy
/// in a governed group, Cy renews his leaf so it carries his key, and Ada
/// then makes him an admin.
fn world(keys: &TestIssuer, admins: &[&str], governed: bool) -> World {
    let mut ada = client(keys, 1, ADA, "device-ada");
    let mut bo = client(keys, 2, BO, "device-bo");
    let mut cy = client(keys, 3, CY, "device-cy");
    let mut mal = client(keys, 4, MAL, "device-mal");
    ada.create_group(G).unwrap();
    let mut server = Server::new(G, ada.epoch(G).unwrap());
    let (founders, stk): (Vec<&str>, Vec<Value>) = if governed {
        (
            admins.iter().copied().filter(|a| *a != CY).collect(),
            vec![ada.stamp_key_entry(G).unwrap().to_json()],
        )
    } else {
        (admins.to_vec(), Vec::new())
    };
    let founding = ada.set_group_meta(G, &state(&founders, &stk)).unwrap();
    send(&mut server, &mut ada, G, &founding).unwrap();
    assert_eq!(
        server.set.is_some(),
        governed,
        "the founding enrolls its keys"
    );
    seat(&mut server, G, &mut ada, &mut bo, &mut []);
    seat(&mut server, G, &mut ada, &mut cy, &mut [&mut bo]);
    seat(&mut server, G, &mut ada, &mut mal, &mut [&mut bo, &mut cy]);
    if governed && admins.contains(&CY) {
        renew_by_proposal(&mut server, G, &mut cy, &mut ada, &mut [&mut bo, &mut mal]);
        let mut next = meta_of(&ada, G);
        next["adm"] = json!(admins);
        change(
            &mut server,
            G,
            &mut ada,
            &next,
            &mut [&mut bo, &mut cy, &mut mal],
        );
    }
    World {
        server,
        ada,
        bo,
        cy,
        mal,
    }
}

fn refounding<'a>(me: &'a str, stamp: peachy_mls_core::stamps::StampEntry) -> Refounding<'a> {
    Refounding {
        me,
        old_group: id(G),
        stamp,
        community: None,
        mirror_owner: None,
        owner_seated: false,
        og_founded_here: false,
        held: Default::default(),
    }
}

/// Whether `device`, seated in `next`, follows it from G: the core honors
/// the re-founding against its own copy of G, with the facts its core reads
/// (`refounding_facts`) and the set `next_server` holds for the new handle.
fn follows(device: &Client, next: &[u8], next_server: &Server) -> bool {
    let facts = device.refounding_facts(G, next).unwrap();
    let keys = |name: &str| -> Vec<[u8; 32]> {
        use base64::Engine as _;
        facts[name]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(k.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect()
    };
    let digest = next_server.digest();
    honor_refounding(
        id(G),
        Some(&meta_of(device, G)),
        Some(&meta_of(device, next)),
        &RefoundingFacts {
            founder: facts["founder"].as_str().unwrap_or_default(),
            founder_is_bot: facts["founderBot"].as_bool().unwrap(),
            founder_keys: keys("founderKeys"),
            old_founder_keys: keys("oldFounderKeys"),
            new_set_digest: digest.as_ref().map(|d| d.as_slice()),
            new_set_unknown: false,
        },
    )
}

#[test]
fn a_members_forged_commit_is_refused_by_the_server_and_reaches_nobody() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    for (device, me) in [(&ada, ADA), (&bo, BO), (&cy, CY), (&mal, MAL)] {
        assert!(peachy_mls_core::group_meta::authority(&meta_of(device, G)).governed);
        assert_eq!(step(device, me, G, &server), GovernanceStep::Governed);
    }
    let epoch = server.epoch;

    // Mallory's modified client commits a state naming herself the only
    // admin. Her own core writes no stamp (her key is not in the set)…
    let mut hers = meta_of(&mal, G);
    hers["adm"] = json!([MAL]);
    hers["own"] = json!(MAL);
    let forged = mal
        .forge_set_group_meta(G, &serde_json::to_vec(&hers).unwrap())
        .unwrap();
    assert!(matches!(
        mal.commit_stamp(G, &forged.commit),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
    // …and the server takes it neither bare nor under a key of her own.
    assert_eq!(
        server.submit(epoch, &forged.commit, None, None),
        Err(Refused::NeedsStamp)
    );
    let her_key = SigningKey::from_bytes(&[7; 32]);
    let message = stamp_message(&server.handle, epoch, &forged.commit, None);
    let her_stamp = her_key.sign(&message).to_bytes();
    assert_eq!(
        server.submit(epoch, &forged.commit, Some(&her_stamp), None),
        Err(Refused::NeedsStamp)
    );
    let her_set = vec![her_key.verifying_key().to_bytes()];
    let message = stamp_message(&server.handle, epoch, &forged.commit, Some(&her_set));
    assert_eq!(
        server.submit(
            epoch,
            &forged.commit,
            Some(&her_key.sign(&message).to_bytes()),
            Some(her_set)
        ),
        Err(Refused::NeedsStamp),
        "a handle with a set takes no new one from outside it"
    );
    assert_eq!(server.epoch, epoch, "the head never moved");
    mal.clear_pending_commit(G).unwrap();

    // Nothing beyond her own leaves: removing Bo is an admin's.
    // Her own core builds no such commit, the server refuses the one her
    // modified client builds, and every device judges that too, should a
    // commit arrive.
    let bo_leaf = mal.leaf_of_device(G, "device-bo").unwrap();
    assert!(matches!(
        mal.remove_member(G, bo_leaf, &leaf_key(&mal, G, bo_leaf)),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
    let update = mal.forge_commit(G, &[bo_leaf], &[]).unwrap();
    assert_eq!(
        send(&mut server, &mut mal, G, &update),
        Err(Refused::NeedsStamp)
    );
    for device in [&mut bo, &mut cy] {
        let refused = device.process_commit(G, &update.commit);
        assert!(
            matches!(
                refused,
                Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
            ),
            "{refused:?}"
        );
    }

    // A device that refused a commit takes no Welcome back from somebody
    // who was no admin of the state it kept (the signer rule).
    device_refuses_rejoin_from(&mut mal, &mut bo);

    // The group carries on: Ada's commits are stamped and every device
    // takes them.
    let renewed = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &renewed).unwrap();
    cy.process_commit(G, &renewed.commit).unwrap();
    assert_eq!(meta_of(&cy, G)["adm"], json!([ADA]));
}

/// Mallory re-seats `device` in G by replacing the leaf it left behind, the
/// way a seat ask is answered; the device's core judges the Welcome against
/// the state it kept.
fn device_refuses_rejoin_from(mal: &mut Client, device: &mut Client) {
    let device_id = device
        .roster(G)
        .unwrap()
        .into_iter()
        .find_map(|e| {
            e.identity
                .ok()
                .filter(|i| i.actor_id == BO)
                .map(|i| i.device_id)
        })
        .unwrap();
    device.forget_group(G).unwrap();
    let leaf = mal.leaf_of_device(G, &device_id).unwrap();
    let add = mal
        .forge_commit(G, &[leaf], &[&device.generate_key_package().unwrap()])
        .unwrap();
    mal.clear_pending_commit(G).unwrap();
    let back = device.join_from_welcome(&add.welcome.unwrap());
    assert!(
        matches!(
            back,
            Err(Error::PolicyRefused(DenyReason::RejoinNeedsAdmin))
        ),
        "{back:?}"
    );
}

#[test]
fn a_squatted_enrollment_reads_as_ungoverned_and_an_admin_founds_the_group_again() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], false);
    assert_eq!(step(&ada, ADA, G, &server), GovernanceStep::Update);
    assert_eq!(step(&bo, BO, G, &server), GovernanceStep::None);

    // Mallory hands the server a set of her own with an ordinary key update
    // every device takes: the handle's first set.
    let update = mal.self_update(G).unwrap();
    let her_key = SigningKey::from_bytes(&[9; 32]);
    let her_set = vec![her_key.verifying_key().to_bytes()];
    let message = stamp_message(&server.handle, server.epoch, &update.commit, Some(&her_set));
    server
        .submit(
            server.epoch,
            &update.commit,
            Some(&her_key.sign(&message).to_bytes()),
            Some(her_set),
        )
        .unwrap();
    mal.merge_pending_commit(G).unwrap();
    for device in [&mut ada, &mut bo, &mut cy] {
        device.process_commit(G, &update.commit).unwrap();
    }

    // No device honors it: the sealed state names no stamp key, so the
    // group is ungoverned, and Ada's device says "Update this group".
    let digest = server.digest().unwrap();
    for device in [&ada, &bo, &cy] {
        let meta = meta_of(device, G);
        assert!(!stamp_set_honored(&meta, Some(&digest)));
        assert!(!peachy_mls_core::group_meta::authority(&meta).governed);
    }
    assert_eq!(step(&ada, ADA, G, &server), GovernanceStep::Update);

    // Naming keys in place is closed to her: keys go on a group only with
    // its founding, and her own core refuses it.
    let mut in_place = meta_of(&ada, G);
    in_place["stk"] = json!([ada.stamp_key_entry(G).unwrap().to_json()]);
    let refused = ada.set_group_meta(G, &serde_json::to_vec(&in_place).unwrap());
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::StampKeysInvalid))
        ),
        "{refused:?}"
    );

    // So she founds it again: governed from its first commit, without
    // Mallory, and every member follows, the old state being ungoverned.
    let mut next_server = Server::new(G2, 0);
    let meta = refounding_meta(
        &meta_of(&ada, G),
        &refounding(ADA, ada.stamp_key_entry(G2).unwrap()),
    )
    .unwrap();
    assert_eq!(meta["prev"], json!(id(G)));
    ada.create_group(G2).unwrap();
    let founding = ada
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    send(&mut next_server, &mut ada, G2, &founding).unwrap();
    seat(&mut next_server, G2, &mut ada, &mut bo, &mut []);
    seat(&mut next_server, G2, &mut ada, &mut cy, &mut [&mut bo]);
    for (device, me) in [(&bo, BO), (&cy, CY)] {
        assert!(follows(device, G2, &next_server));
        assert_eq!(step(device, me, G2, &next_server), GovernanceStep::Governed);
    }
    assert_eq!(people(&bo, G2), vec![ADA, BO, CY]);
}

#[test]
fn a_demotion_drops_the_key_with_no_client_editing_stk() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mal: _,
    } = world(&keys, &[ADA, CY], true);
    assert_eq!(server.set.as_ref().map(Vec::len), Some(2));
    assert!(ada.commits_here(G).unwrap() && cy.commits_here(G).unwrap());
    assert!(!bo.commits_here(G).unwrap(), "a member proposes");

    // Ada takes Cy out of `adm` and leaves `stk` as it stands: her core
    // drops Cy's key in the same commit, and the server's set follows.
    let mut without_cy = meta_of(&ada, G);
    without_cy["adm"] = json!([ADA]);
    change(
        &mut server,
        G,
        &mut ada,
        &without_cy,
        &mut [&mut bo, &mut cy],
    );
    for device in [&ada, &bo, &cy] {
        let stk = meta_of(device, G)["stk"].clone();
        assert_eq!(stk, json!([ada.stamp_key_entry(G).unwrap().to_json()]));
    }
    assert_eq!(
        server.set.as_deref(),
        Some(key_set(&[ada.stamp_key_entry(G).unwrap()]).as_slice())
    );

    // Cy's device commits nothing beyond his own leaves any more: his renewal
    // goes unstamped, marked own-scope, and anything else
    // takes a stamp his key no longer makes.
    assert!(!cy.commits_here(G).unwrap());
    let renewal = cy.self_update(G).unwrap();
    let stamp = cy.commit_stamp(G, &renewal.commit).unwrap();
    assert!(stamp.own && stamp.stamp.is_none());
    send(&mut server, &mut cy, G, &renewal).unwrap();
    for device in [&mut ada, &mut bo] {
        device.process_commit(G, &renewal.commit).unwrap();
    }
    let bo_leaf = cy.leaf_of_device(G, "device-bo").unwrap();
    let update = cy.forge_commit(G, &[bo_leaf], &[]).unwrap();
    assert!(matches!(
        cy.commit_stamp(G, &update.commit),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
    assert_eq!(
        send(&mut server, &mut cy, G, &update),
        Err(Refused::NeedsStamp)
    );

    // The last admin's key never goes: Ada handing `adm` to Bo, whose leaf
    // carries no key, would leave none, and her own core refuses it.
    let mut to_bo = meta_of(&ada, G);
    to_bo["adm"] = json!([BO]);
    let refused = ada.set_group_meta(G, &serde_json::to_vec(&to_bo).unwrap());
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::AdminNeedsStampKey))
        ),
        "{refused:?}"
    );
}

/// THE STAMP KEYS ARE THE LEAVES': every device judges a new
/// state's `stk` against the leaves the commit leaves in place, so an
/// admin's modified client that names a key under another admin's name, or
/// makes an admin of a person whose leaves carry no key, is refused by
/// every receiver.
#[test]
fn a_planted_stamp_key_is_refused_by_every_receiver() {
    let keys = issuer();
    let World {
        mut ada,
        mut bo,
        mut cy,
        mut mal,
        ..
    } = world(&keys, &[ADA, CY], true);
    let mut posing = bo.stamp_key_entry(G).unwrap().to_json();
    posing["a"] = json!(CY);
    let mut planted = meta_of(&ada, G);
    planted["stk"] = json!([ada.stamp_key_entry(G).unwrap().to_json(), posing]);
    let mut unkeyed = meta_of(&ada, G);
    unkeyed["adm"] = json!([ADA, CY, MAL]);
    for (next, reason) in [
        (&planted, DenyReason::StampKeysInvalid),
        (&unkeyed, DenyReason::AdminNeedsStampKey),
    ] {
        let forged = ada
            .forge_set_group_meta(G, &serde_json::to_vec(next).unwrap())
            .unwrap();
        for receiver in [&mut bo, &mut cy, &mut mal] {
            let refused = receiver.process_commit(G, &forged.commit);
            assert!(
                matches!(&refused, Err(Error::PolicyRefused(r)) if *r == reason),
                "{refused:?}"
            );
        }
        ada.clear_pending_commit(G).unwrap();
    }
}

/// A founding names at least one admin's key: a device whose leaf carries
/// none (its account key not handed in yet) cannot found a governed group,
/// so no state reads as governed on its face while naming no key.
#[test]
fn a_founding_with_no_keyed_leaf_is_refused() {
    let keys = issuer();
    let seed = device_seed(1);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue(ADA, "device-ada", &public, NOW - HOUR, NOW + 30 * DAY)
        .unwrap();
    let mut config = ClientConfig::new(token, seed, keys.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held_identity(ADA)));
    config.clock = Some(Box::new(TestClock));
    let mut keyless = Client::new(config).unwrap();
    keyless.create_group(G).unwrap();
    let posing = json!({"a": ADA, "k": "CR0McgQz-Gy1Hn7YotjZX9N56t67sdosH9PxCjnRgtA"});
    let refused = keyless.set_group_meta(G, &state(&[ADA], &[posing]));
    assert!(
        matches!(
            &refused,
            Err(Error::PolicyRefused(DenyReason::StampKeysInvalid))
        ),
        "{refused:?}"
    );
    assert!(keyless.group_meta(G).unwrap().is_none(), "nothing merged");
    // The same device founds the group ungoverned.
    let founding = keyless.set_group_meta(G, &state(&[ADA], &[])).unwrap();
    assert!(founding.welcome.is_none());
}

/// A REMOVED ADMIN LEAVES THE SET BEFORE THE REMOVE. An admin's removal
/// strips them from `adm` in the ban commit (or in
/// a commit of its own, where there is no ban), while their leaf is still in
/// the tree: every device takes it, every `stk` drops their key, and the
/// server's set follows, so no epoch exists where their stamp key, plus a
/// send key any member could lend them, still passes the server. The
/// Remove after it carries no set and changes nothing there. The control:
/// a Remove first leaves their key in the set until a state commit.
#[test]
fn a_removed_admins_key_leaves_the_set_in_the_ban_commit_before_the_remove() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mal: _,
    } = world(&keys, &[ADA, CY], true);
    let only_ada = key_set(&[ada.stamp_key_entry(G).unwrap()]);
    let cy_key = cy.stamp_key_entry(G).unwrap().key;
    assert!(server.set.as_ref().unwrap().contains(&cy_key));

    // 1. The ban with the strip, Cy still in the tree.
    let mut banned = meta_of(&ada, G);
    banned["adm"] = json!([ADA]);
    banned["ban"] = json!([CY]);
    change(&mut server, G, &mut ada, &banned, &mut [&mut bo, &mut cy]);
    assert!(
        people(&ada, G).contains(&CY.to_string()),
        "Cy is still seated"
    );
    assert_eq!(server.set.as_deref(), Some(only_ada.as_slice()));
    for device in [&ada, &bo, &cy] {
        assert_eq!(
            meta_of(device, G)["stk"],
            json!([ada.stamp_key_entry(G).unwrap().to_json()])
        );
    }
    assert!(!cy.commits_here(G).unwrap());

    // 2. The Remove: no set, and the set already lacks Cy's key.
    let removal = ada.remove_person(G, CY).unwrap();
    assert!(ada.commit_stamp(G, &removal.commit).unwrap().set.is_none());
    send(&mut server, &mut ada, G, &removal).expect("an admin's Remove is stamped");
    bo.process_commit(G, &removal.commit).unwrap();
    assert!(!people(&ada, G).contains(&CY.to_string()));
    assert_eq!(server.set.as_deref(), Some(only_ada.as_slice()));

    // THE CONTROL, the order before this fix: a Remove first sends no set,
    // so the removed admin's key stays in the server's set past the Remove.
    let World {
        server: mut before,
        ada: mut ada2,
        bo: mut bo2,
        cy: cy2,
        mal: _,
    } = world(&keys, &[ADA, CY], true);
    let cy2_key = cy2.stamp_key_entry(G).unwrap().key;
    let removal = ada2.remove_person(G, CY).unwrap();
    send(&mut before, &mut ada2, G, &removal).unwrap();
    bo2.process_commit(G, &removal.commit).unwrap();
    assert!(
        before.set.as_ref().unwrap().contains(&cy2_key),
        "a Remove alone leaves the removed admin's key in the set"
    );
}

#[test]
fn a_lost_phones_new_device_stamps_with_the_accounts_key_at_once() {
    let keys = issuer();
    let World {
        mut server,
        ada: lost,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA, CY], true);
    let named = lost.stamp_key_entry(G).unwrap();
    drop(lost);

    // Ada's new device, seated by Cy, derives the same key from the same
    // account: no ask, no commit of a new key.
    let mut ada_new = client(&keys, 5, ADA, "device-ada-2");
    seat(
        &mut server,
        G,
        &mut cy,
        &mut ada_new,
        &mut [&mut bo, &mut mal],
    );
    assert_eq!(ada_new.stamp_key_entry(G).unwrap(), named);
    assert!(ada_new.commits_here(G).unwrap());
    let update = ada_new.self_update(G).unwrap();
    send(&mut server, &mut ada_new, G, &update).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &update.commit).unwrap();
    }

    // Nobody is made an admin before a leaf of theirs carries their key: Bo's,
    // seated from a key package, carries none yet.
    let mut with_bo = meta_of(&cy, G);
    with_bo["adm"] = json!([ADA, CY, BO]);
    let refused = cy.set_group_meta(G, &serde_json::to_vec(&with_bo).unwrap());
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::AdminNeedsStampKey))
        ),
        "{refused:?}"
    );
    // Once his renewal is in, the same change names his key, as his leaf
    // carries it: no ask, and no client writes it.
    renew_by_proposal(
        &mut server,
        G,
        &mut bo,
        &mut cy,
        &mut [&mut mal, &mut ada_new],
    );
    change(
        &mut server,
        G,
        &mut cy,
        &with_bo,
        &mut [&mut bo, &mut mal, &mut ada_new],
    );
    let bo_entry = bo.stamp_key_entry(G).unwrap().to_json();
    assert!(meta_of(&mal, G)["stk"]
        .as_array()
        .unwrap()
        .contains(&bo_entry));
    assert!(bo.commits_here(G).unwrap());
    let update = bo.self_update(G).unwrap();
    send(&mut server, &mut bo, G, &update).unwrap();
}

/// NO MEMBER SEATS AN ADMIN: a plain member's add of an admin's
/// new device is refused like any member's commit, by the member's own core
/// and by every receiver. Another admin's device seats it; a sole admin with
/// no device left runs "Update this group".
#[test]
fn a_members_add_of_an_admins_device_is_refused_like_any_members_commit() {
    let keys = issuer();
    let World {
        ada: lost, mut bo, ..
    } = world(&keys, &[ADA], true);
    drop(lost);
    let ada_new = client(&keys, 5, ADA, "device-ada-2");
    let refused = bo.add_member(G, &ada_new.generate_key_package().unwrap());
    assert!(
        matches!(
            refused,
            Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
        ),
        "{refused:?}"
    );
}

/// A DEVICE BEHIND THE HEAD NEVER READS "Update this group":
/// the step is judged at the head's epoch only, and a governed state is
/// never updated, whatever set the server answers.
#[test]
fn a_device_behind_the_head_never_reads_update() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], false);
    assert_eq!(step(&ada, ADA, G, &server), GovernanceStep::Update);

    // Bo commits; Ada's device has not taken it yet.
    let update = bo.self_update(G).unwrap();
    send(&mut server, &mut bo, G, &update).unwrap();
    assert_eq!(step(&ada, ADA, G, &server), GovernanceStep::None);
    for device in [&mut ada, &mut cy, &mut mal] {
        device.process_commit(G, &update.commit).unwrap();
    }
    assert_eq!(step(&ada, ADA, G, &server), GovernanceStep::Update);

    // Nobody the community's roster does not name an admin.
    let facts = facts_of(&ada, G, &server);
    let meta = meta_of(&ada, G);
    let not_admin = StepFacts {
        community_admin: false,
        ..facts.clone()
    };
    assert_eq!(
        governance_step(ADA, &meta, None, false, &not_admin),
        GovernanceStep::None
    );
    let unread = StepFacts {
        head_epoch: None,
        ..facts.clone()
    };
    assert_eq!(
        governance_step(ADA, &meta, None, false, &unread),
        GovernanceStep::None
    );

    // A governed state whose handle holds another set: nothing
    // behind the head; at it, an admin seated with her key founds it
    // again, and every other device flags it.
    let World {
        ada,
        bo,
        server: governed_server,
        ..
    } = world(&keys, &[ADA], true);
    let governed = meta_of(&ada, G);
    let foreign = set_digest(&[[9; 32]]);
    let head = facts_of(&ada, G, &governed_server);
    let behind = StepFacts {
        local_epoch: head.local_epoch - 1,
        ..head.clone()
    };
    for digest in [Some(&foreign[..]), None] {
        assert_eq!(
            governance_step(ADA, &governed, digest, false, &behind),
            GovernanceStep::None
        );
        assert_eq!(
            governance_step(ADA, &governed, digest, false, &head),
            GovernanceStep::Update
        );
        assert_eq!(
            governance_step(
                BO,
                &governed,
                digest,
                false,
                &facts_of(&bo, G, &governed_server)
            ),
            GovernanceStep::Mismatch
        );
    }
}

/// AN ADMIN WHOSE KEY IS NOT IN YET WAITS: a founding names Bo
/// an admin before he is seated, so `stk` names only Ada's key; seated from
/// a key package, his device does not commit, and with Ada's device seated
/// the step tells him to wait for it, never to update the group. Once his
/// renewal is in, his key is named and his device commits.
#[test]
fn an_admin_whose_key_is_not_in_yet_waits_for_another_admins_device() {
    let keys = issuer();
    let mut ada = client(&keys, 1, ADA, "device-ada");
    let mut bo = client(&keys, 2, BO, "device-bo");
    ada.create_group(G).unwrap();
    let mut server = Server::new(G, ada.epoch(G).unwrap());
    let founding = ada
        .set_group_meta(
            G,
            &state(&[ADA, BO], &[ada.stamp_key_entry(G).unwrap().to_json()]),
        )
        .unwrap();
    send(&mut server, &mut ada, G, &founding).unwrap();
    assert_eq!(
        meta_of(&ada, G)["stk"],
        json!([ada.stamp_key_entry(G).unwrap().to_json()]),
        "a founding names only the keys its leaves carry"
    );
    seat(&mut server, G, &mut ada, &mut bo, &mut []);
    assert!(!bo.commits_here(G).unwrap());
    let own = bo.governance_facts(G).unwrap();
    assert_eq!(own["keyOnLeaf"], json!(false));
    assert_eq!(own["committers"], json!([ADA]));
    assert_eq!(step(&bo, BO, G, &server), GovernanceStep::Waiting);
    assert_eq!(step(&ada, ADA, G, &server), GovernanceStep::Governed);

    renew_by_proposal(&mut server, G, &mut bo, &mut ada, &mut []);
    assert!(meta_of(&bo, G)["stk"]
        .as_array()
        .unwrap()
        .contains(&bo.stamp_key_entry(G).unwrap().to_json()));
    assert!(bo.commits_here(G).unwrap());
    assert_eq!(step(&bo, BO, G, &server), GovernanceStep::Governed);
    let update = bo.self_update(G).unwrap();
    send(&mut server, &mut bo, G, &update).unwrap();
}

/// A LAPSED ADMIN LEAF IS NO COMMITTER: Ada founds with Bo an admin
/// before he is seated, so Bo waits for her device. Ada's account is gone;
/// a month on, Bo's renewal moves the tree clock past her leaf's end, and
/// her leaf no longer counts: Bo is offered Update, not "Waiting" for good.
#[test]
fn a_lapsed_admins_leaf_keeps_no_co_admin_waiting() {
    let keys = issuer();
    let mut ada = client(&keys, 1, ADA, "device-ada");
    let mut bo = client(&keys, 2, BO, "device-bo");
    ada.create_group(G).unwrap();
    let mut server = Server::new(G, ada.epoch(G).unwrap());
    let founding = ada
        .set_group_meta(
            G,
            &state(&[ADA, BO], &[ada.stamp_key_entry(G).unwrap().to_json()]),
        )
        .unwrap();
    send(&mut server, &mut ada, G, &founding).unwrap();
    seat(&mut server, G, &mut ada, &mut bo, &mut []);
    let own = bo.governance_facts(G).unwrap();
    assert_eq!(own["committers"], json!([ADA]));
    assert_eq!(
        own["committerDevices"],
        json!([{"a": ADA, "d": "device-ada"}])
    );
    assert_eq!(step(&bo, BO, G, &server), GovernanceStep::Waiting);

    drop(ada);
    // Bo renews before his own leaf lapses, then again past Ada's.
    let seed = device_seed(2);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    for (advance, day) in [(29, 29), (2, 31)] {
        advance_ms(u64::try_from(advance * DAY * 1000).unwrap());
        let token = keys
            .issue(
                BO,
                "device-bo",
                &public,
                NOW + day * DAY,
                NOW + (day + 30) * DAY,
            )
            .unwrap();
        bo.update_credential(&token, None).unwrap();
        let renewal = bo.refresh_credential(G).unwrap();
        send(&mut server, &mut bo, G, &renewal).unwrap();
    }
    let own = bo.governance_facts(G).unwrap();
    assert_eq!(own["committers"], json!([]));
    assert_eq!(own["committerDevices"], json!([]));
    assert_eq!(step(&bo, BO, G, &server), GovernanceStep::Update);
}

/// A SOLE ADMIN WHO LOST EVERY DEVICE: nobody can commit in the
/// governed group any more, so Ada founds it again from her new device,
/// with the state her old one held, and every member follows: by account,
/// though the old group was governed and never seated that device.
#[test]
fn a_sole_admin_who_lost_every_device_founds_the_group_again_and_everyone_follows() {
    let keys = issuer();
    let World {
        ada: lost,
        mut bo,
        mut cy,
        mut mal,
        ..
    } = world(&keys, &[ADA], true);
    let kept = meta_of(&lost, G);
    drop(lost);

    let mut ada_new = client(&keys, 5, ADA, "device-ada-2");
    let mut next_server = Server::new(G2, 0);
    let meta = refounding_meta(
        &kept,
        &refounding(ADA, ada_new.stamp_key_entry(G2).unwrap()),
    )
    .unwrap();
    ada_new.create_group(G2).unwrap();
    let founding = ada_new
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    send(&mut next_server, &mut ada_new, G2, &founding).unwrap();
    seat(&mut next_server, G2, &mut ada_new, &mut bo, &mut []);
    seat(&mut next_server, G2, &mut ada_new, &mut cy, &mut [&mut bo]);
    seat(
        &mut next_server,
        G2,
        &mut ada_new,
        &mut mal,
        &mut [&mut bo, &mut cy],
    );
    for device in [&bo, &cy, &mal] {
        assert!(follows(device, G2, &next_server));
        assert_eq!(
            step(device, MAL, G2, &next_server),
            GovernanceStep::Governed
        );
    }
    assert_eq!(people(&mal, G2), vec![ADA, BO, CY, MAL]);
}

/// THE CLOSING LINE NAMES ONLY A FOUNDER THE DEVICE CAN PROVE: Ada
/// founds G again, seats Bo and Cy, and Cy, an admin of both, seats Mallory.
/// Everyone follows, and each device's facts name who seated it
/// (`seatedBy`, the `founder` the honor check judges). But no seat after the
/// founding commit proves who made it, so `foundedBy` is Ada only on her own
/// device. Mallory's Welcome is Cy's and names Cy, and Cy never founded
/// anything. A Welcome into epoch 1, which only the founding commit makes,
/// names its committer.
#[test]
fn a_refounded_groups_founder_is_named_only_where_this_device_can_prove_it() {
    let keys = issuer();
    let World {
        mut ada,
        mut bo,
        mut cy,
        mut mal,
        ..
    } = world(&keys, &[ADA, CY], true);
    let kept = meta_of(&ada, G);
    let mut next_server = Server::new(G2, 0);
    let meta = refounding_meta(&kept, &refounding(ADA, ada.stamp_key_entry(G2).unwrap())).unwrap();
    ada.create_group(G2).unwrap();
    let founding = ada
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    send(&mut next_server, &mut ada, G2, &founding).unwrap();
    seat(&mut next_server, G2, &mut ada, &mut bo, &mut []);
    seat(&mut next_server, G2, &mut ada, &mut cy, &mut [&mut bo]);
    // Cy's leaf takes his stamp key, and the state names it, so his
    // device commits as an admin of the new group.
    renew_by_proposal(&mut next_server, G2, &mut cy, &mut ada, &mut [&mut bo]);
    let now = meta_of(&ada, G2);
    change(
        &mut next_server,
        G2,
        &mut ada,
        &now,
        &mut [&mut bo, &mut cy],
    );
    seat(
        &mut next_server,
        G2,
        &mut cy,
        &mut mal,
        &mut [&mut ada, &mut bo],
    );

    for (device, seated_by) in [(&bo, ADA), (&cy, ADA), (&mal, CY)] {
        assert!(follows(device, G2, &next_server));
        let facts = device.refounding_facts(G, G2).unwrap();
        assert_eq!(facts["seatedBy"], json!(seated_by));
        assert_eq!(facts["founder"], facts["seatedBy"]);
        assert_eq!(
            facts["foundedBy"],
            Value::Null,
            "a seat after the founding commit proves nobody founded it"
        );
    }
    let own = ada.refounding_facts(G, G2).unwrap();
    assert_eq!(own["foundedBy"], json!(ADA));
    assert_eq!(own["seatedBy"], Value::Null);

    // SEATED BY THE FOUNDING COMMIT ITSELF: epoch 0 is Ada's leaf alone.
    const G3: &[u8] = b"ae1d6f0a-2b3c-4d5e-8f60-718293a4b5c8";
    let mut first_server = Server::new(G3, 0);
    ada.create_group(G3).unwrap();
    seat(&mut first_server, G3, &mut ada, &mut mal, &mut []);
    assert_eq!(mal.epoch(G3).unwrap(), 1);
    assert_eq!(mal.founded_by(G3).unwrap().as_deref(), Some(ADA));
    seat(&mut first_server, G3, &mut ada, &mut bo, &mut [&mut mal]);
    assert_eq!(
        bo.founded_by(G3).unwrap(),
        None,
        "a later seat proves nothing"
    );
    // Forgotten with the group.
    mal.forget_group(G3).unwrap();
    assert_eq!(mal.founded_by(G3).unwrap(), None);
}

/// A RE-FOUNDING BY A CREDENTIAL THE SERVER MINTED MOVES NOBODY:
/// a device certified under a NEW account key for Ada founds a successor of
/// the governed group while her real device is still seated there. Members
/// are Welcomed into it, but none follows: the old tree seats Ada under
/// another account key. Nor does anyone follow a successor whose handle
/// holds no set, or one the server answers another set for.
#[test]
fn a_refounding_by_a_minted_credential_or_without_its_set_moves_nobody() {
    let keys = issuer();
    let World {
        ada,
        mut bo,
        mut cy,
        ..
    } = world(&keys, &[ADA], true);
    let kept = meta_of(&ada, G);

    let minted_account = [42u8; 32];
    let seed = device_seed(9);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue_for_account(
            ADA,
            "device-ada-minted",
            &public,
            Some(&minted_account),
            NOW - HOUR,
            NOW + 30 * DAY,
        )
        .unwrap();
    let mut config = ClientConfig::new(token, seed, keys.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(
            peachy_mls_core::account_identity_public_key(&minted_account).unwrap(),
        ));
    config.clock = Some(Box::new(TestClock));
    let mut minted = Client::new(config).unwrap();
    minted.set_account_key(&minted_account).unwrap();

    let mut next_server = Server::new(G2, 0);
    let meta =
        refounding_meta(&kept, &refounding(ADA, minted.stamp_key_entry(G2).unwrap())).unwrap();
    minted.create_group(G2).unwrap();
    let founding = minted
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    send(&mut next_server, &mut minted, G2, &founding).unwrap();
    seat(&mut next_server, G2, &mut minted, &mut bo, &mut []);
    seat(&mut next_server, G2, &mut minted, &mut cy, &mut [&mut bo]);
    for device in [&bo, &cy] {
        let facts = device.refounding_facts(G, G2).unwrap();
        assert_eq!(facts["founder"], json!(ADA));
        assert_ne!(facts["founderKeys"], facts["oldFounderKeys"]);
        assert!(
            !follows(device, G2, &next_server),
            "nobody follows a minted founder"
        );
    }

    // Ada's own new device founds one, but submits it with no set, or the
    // server answers another: nobody follows that either.
    let World {
        ada,
        mut bo,
        mut cy,
        ..
    } = world(&keys, &[ADA], true);
    let kept = meta_of(&ada, G);
    let mut ada_new = client(&keys, 5, ADA, "device-ada-2");
    let mut next_server = Server::new(G2, 0);
    let meta = refounding_meta(
        &kept,
        &refounding(ADA, ada_new.stamp_key_entry(G2).unwrap()),
    )
    .unwrap();
    ada_new.create_group(G2).unwrap();
    let founding = ada_new
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    // Submitted with no stamp and no set: a server that takes it holds none.
    next_server
        .submit(next_server.epoch, &founding.commit, None, None)
        .unwrap();
    ada_new.merge_pending_commit(G2).unwrap();
    seat(&mut next_server, G2, &mut ada_new, &mut bo, &mut []);
    seat(&mut next_server, G2, &mut ada_new, &mut cy, &mut [&mut bo]);
    assert!(next_server.set.is_none());
    for device in [&bo, &cy] {
        assert!(!follows(device, G2, &next_server), "no set, no follow");
        assert_eq!(
            step(device, CY, G2, &next_server),
            GovernanceStep::Mismatch,
            "and every device flags it"
        );
    }
    next_server.set = Some(vec![[7; 32]]);
    assert!(!follows(&bo, G2, &next_server), "another set, no follow");
    next_server.set = Some(key_set(
        &peachy_mls_core::stamps::entries_of(&meta_of(&bo, G2)).unwrap(),
    ));
    assert!(follows(&bo, G2, &next_server), "the sealed set: followed");
}

const ROOM: &str = "12345678-0000-4000-8000-00000000abcd";
const COMMUNITY: &str = "abcdef01-0000-4000-8000-000000000000";

/// DIRECTORY ASKS: in a governed community group a
/// member's device commits no directory change; it asks, and an admin's
/// device judges the ask and commits it. Only a community admin lists a new
/// room or changes `ra`; a room's admin moves only its key, name and topic;
/// an ask made from an older entry, a removed room admin's and an expired
/// one are refused, and the asker's own device reads the same answer.
#[test]
fn directory_asks_are_judged_by_who_may_list_and_by_the_entry_they_replace() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    let now = u64::try_from(NOW).unwrap();
    let mut community = meta_of(&ada, G);
    community["cg"] = json!(COMMUNITY);
    change(
        &mut server,
        G,
        &mut ada,
        &community,
        &mut [&mut bo, &mut cy, &mut mal],
    );

    // Bo lists his new open room: his core commits no change…
    let entry = json!({"g": ROOM, "n": "Trail talk", "k": "AAAAAAAAAAAAAAAAAAAAAA", "ra": [BO]});
    let mut listed = meta_of(&bo, G);
    listed["dir"] = json!([entry]);
    assert!(matches!(
        bo.set_group_meta(G, &serde_json::to_vec(&listed).unwrap()),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
    // …and his ask lists nothing: only admins add groups.
    let ask = encode_directory_ask(&entry, false, Some(&meta_of(&bo, G)), None, now)
        .expect("an entry that ships");
    assert!(judge_directory_ask(&meta_of(&ada, G), &ask, BO, now, None).is_none());
    assert_eq!(
        directory_ask_status(&meta_of(&bo, G), &ask, BO, now, None),
        "refused"
    );
    // A community admin's ask lists it.
    let next = judge_directory_ask(&meta_of(&ada, G), &ask, ADA, now, None)
        .expect("a community admin lists a room");
    assert!(ships_readable(&next));
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let after = meta_of(&bo, G);
    assert_eq!(after["dir"], json!([entry]));
    assert_eq!(directory_ask_status(&after, &ask, ADA, now, None), "landed");
    assert!(listing_moved(Some(&after), ROOM, "AAAAAAAAAAAAAAAAAAAAAA"));

    // Bo, the room's admin, resets its link: the old listing stays until
    // the move lands, and Mallory, whom the entry's `ra` does not name,
    // moves nothing.
    let mut moved = entry.clone();
    moved["k"] = json!("BBBBBBBBBBBBBBBBBBBBBB");
    let reset = encode_directory_ask(&moved, false, Some(&after), None, now).unwrap();
    assert!(!listing_moved(Some(&after), ROOM, "BBBBBBBBBBBBBBBBBBBBBB"));
    assert!(judge_directory_ask(&after, &reset, MAL, now, None).is_none());
    let room_with_bo = json!({"v": 1, "adm": [BO]});
    assert_eq!(
        directory_ask_status(&after, &reset, BO, now, Some(&room_with_bo)),
        "waiting"
    );
    // A device that does not hold the room leaves a key change waiting:
    // only the room's own state says Bo still admins it.
    assert!(judge_directory_ask(&after, &reset, BO, now, None).is_none());
    // Removed from the room, as a device holding the room reads it: refused.
    let room_without_bo = json!({"v": 1, "adm": [CY]});
    assert!(judge_directory_ask(&after, &reset, BO, now, Some(&room_without_bo)).is_none());
    // Past its week: refused, and the asker stops.
    let late = now + peachy_mls_core::orders::ASK_MAX_AGE_SECONDS;
    assert!(judge_directory_ask(&after, &reset, BO, late, None).is_none());
    assert_eq!(
        directory_ask_status(&after, &reset, BO, late, None),
        "expired"
    );
    // He may not rewrite `ra`: that is a community admin's.
    let mut taken = moved.clone();
    taken["ra"] = json!([BO, MAL]);
    let take = encode_directory_ask(&taken, false, Some(&after), None, now).unwrap();
    assert!(judge_directory_ask(&after, &take, BO, now, None).is_none());
    assert!(judge_directory_ask(&after, &take, ADA, now, None).is_some());

    let next = judge_directory_ask(&meta_of(&ada, G), &reset, BO, now, Some(&room_with_bo))
        .expect("its admin moves its key");
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let reset_landed = meta_of(&cy, G);
    assert!(listing_moved(
        Some(&reset_landed),
        ROOM,
        "BBBBBBBBBBBBBBBBBBBBBB"
    ));
    // An ask made from the older entry never lands on the newer one: Bo's other
    // device's kept ask back to key A is refused.
    let mut back = entry.clone();
    back["k"] = json!("CCCCCCCCCCCCCCCCCCCCCC");
    let stale = encode_directory_ask(&back, false, Some(&after), None, now).unwrap();
    assert!(judge_directory_ask(&reset_landed, &stale, BO, now, None).is_none());
    assert_eq!(
        directory_ask_status(&reset_landed, &stale, BO, now, None),
        "refused"
    );

    // Following "Update this group" re-points the entry; it never lists a
    // new room, and only a community admin's ask does it.
    const NEXT_ROOM: &str = "12345678-0000-4000-8000-00000000abce";
    let mut successor =
        json!({"g": NEXT_ROOM, "n": "Trail talk", "k": "BBBBBBBBBBBBBBBBBBBBBB", "ra": [BO]});
    let repoint =
        encode_directory_ask(&successor, false, Some(&reset_landed), Some(ROOM), now).unwrap();
    assert!(judge_directory_ask(&reset_landed, &repoint, BO, now, None).is_none());
    let followed = judge_directory_ask(&reset_landed, &repoint, ADA, now, None)
        .expect("a community admin re-points the entry");
    assert_eq!(followed["dir"], json!([successor]));
    // The same entry without `f` is a new listing beside the old one: refused
    // to a member.
    successor["n"] = json!("Trail talk 2");
    let beside = encode_directory_ask(&successor, false, Some(&reset_landed), None, now).unwrap();
    assert!(judge_directory_ask(&reset_landed, &beside, BO, now, None).is_none());

    // An entry a shipping reader would refuse is never asked for.
    assert!(
        encode_directory_ask(&json!({"g": ROOM, "n": "No key"}), false, None, None, now).is_none()
    );
}
/// ONE BAD PROPOSAL NEVER HOLDS BACK THE REST: a member
/// proposes her own new device twice, and a renewal waits beside them; the
/// admin's device commits what it can and leaves the rest out.
#[test]
fn commit_proposals_skips_a_bad_proposal_and_commits_the_rest() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    let mut open = meta_of(&ada, G);
    open["pol"]["add"] = json!("any");
    change(
        &mut server,
        G,
        &mut ada,
        &open,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let cy_new = client(&keys, 6, CY, "device-cy-2");
    let first = cy
        .propose_add(G, &cy_new.generate_key_package().unwrap())
        .unwrap();
    let second = cy
        .propose_add(G, &cy_new.generate_key_package().unwrap())
        .unwrap();
    let renew = bo.propose_update(G).unwrap();
    for message in [&first, &second, &renew] {
        ada.process_message(G, message).unwrap();
    }
    let bundle = ada
        .commit_proposals(G)
        .unwrap()
        .expect("Ada commits what she can");
    assert_eq!(
        ada.staged_joiners(G).unwrap().len(),
        1,
        "Cy's new device, once"
    );
    send(&mut server, &mut ada, G, &bundle).unwrap();
    for (device, mine) in [
        (&mut bo, vec![&renew]),
        (&mut cy, vec![&first, &second]),
        (&mut mal, vec![]),
    ] {
        for message in [&first, &second, &renew] {
            if !mine.contains(&message) {
                let _ = device.process_message(G, message);
            }
        }
        device.process_commit(G, &bundle.commit).unwrap();
    }
    assert_eq!(
        cy.roster(G).unwrap().len(),
        5,
        "four people, Cy on two devices"
    );
}

/// A KEY PACKAGE SEATS ONCE AT THE PROPOSAL DOOR TOO. Cy's second phone is seated from package P and later removed. Her
/// third device, seated after P and so holding no note of it, proposes P
/// again, as a modified device or one without the note would: the admin's
/// device, which noted P when it seated it, leaves that Add out of its
/// commit instead of seating a leaf whose private key is gone.
#[test]
fn commit_proposals_leaves_out_a_spent_key_package() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    let mut open = meta_of(&ada, G);
    open["pol"]["add"] = json!("any");
    change(
        &mut server,
        G,
        &mut ada,
        &open,
        &mut [&mut bo, &mut cy, &mut mal],
    );

    // Cy's second phone, seated from P.
    let mut cy_two = client(&keys, 6, CY, "device-cy-2");
    let spent = cy_two.generate_key_package().unwrap();
    let asked = cy.propose_add(G, &spent).unwrap();
    ada.process_message(G, &asked).unwrap();
    let seated = ada.commit_proposals(G).unwrap().expect("Ada seats it");
    send(&mut server, &mut ada, G, &seated).unwrap();
    for device in [&mut bo, &mut mal] {
        let _ = device.process_message(G, &asked);
        device.process_commit(G, &seated.commit).unwrap();
    }
    cy.process_commit(G, &seated.commit).unwrap();
    cy_two.join_from_welcome(&seated.welcome.unwrap()).unwrap();

    // Her third device, seated after P: it holds no note of P.
    let mut cy_three = client(&keys, 7, CY, "device-cy-3");
    let third = cy
        .propose_add(G, &cy_three.generate_key_package().unwrap())
        .unwrap();
    ada.process_message(G, &third).unwrap();
    let added = ada.commit_proposals(G).unwrap().expect("Ada seats it");
    send(&mut server, &mut ada, G, &added).unwrap();
    for device in [&mut bo, &mut mal, &mut cy_two] {
        let _ = device.process_message(G, &third);
        device.process_commit(G, &added.commit).unwrap();
    }
    cy.process_commit(G, &added.commit).unwrap();
    cy_three.join_from_welcome(&added.welcome.unwrap()).unwrap();

    // The second phone's leaf goes.
    let leaf = ada.leaf_of_device(G, "device-cy-2").unwrap();
    let removal = ada
        .remove_member(G, leaf, &leaf_key(&ada, G, leaf))
        .unwrap();
    send(&mut server, &mut ada, G, &removal).unwrap();
    for device in [&mut bo, &mut mal, &mut cy, &mut cy_three] {
        device.process_commit(G, &removal.commit).unwrap();
    }

    // The third device proposes P again; it holds no note, so it builds it.
    let replay = cy_three
        .propose_add(G, &spent)
        .expect("a device with no note proposes it");
    ada.process_message(G, &replay).unwrap();
    let after = ada.commit_proposals(G).unwrap();
    if let Some(bundle) = after {
        assert!(
            ada.staged_joiners(G).unwrap().is_empty(),
            "the spent package seats nobody"
        );
        assert!(bundle.welcome.is_none(), "and no Welcome goes out for it");
        ada.clear_pending_commit(G).unwrap();
    }
    // Cy's own device, which noted P when it merged that seat, would not
    // have proposed it at all.
    match cy.propose_add(G, &spent) {
        Err(Error::InvalidArgument(why)) => assert!(why.contains("seats once"), "{why}"),
        other => panic!("Cy's device proposed a spent package: {other:?}"),
    }
}

/// A DEVICE THE CALLER WILL NOT SEAT IS LEFT OUT: the admin's
/// device commits the queued proposals without the Add of a device it
/// names, and commits the rest. With nothing else queued it commits its
/// own update alone, so the epoch moves and the left-out Add lapses on
/// every member.
#[test]
fn commit_proposals_without_leaves_out_the_named_devices() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    let mut open = meta_of(&ada, G);
    open["pol"]["add"] = json!("any");
    change(
        &mut server,
        G,
        &mut ada,
        &open,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let cy_new = client(&keys, 6, CY, "device-cy-2");
    let add = cy
        .propose_add(G, &cy_new.generate_key_package().unwrap())
        .unwrap();
    ada.process_message(G, &add).unwrap();
    bo.process_message(G, &add).unwrap();
    let dee_device = vec!["device-cy-2".to_string()];
    let lapse = ada
        .commit_proposals_without(G, &dee_device)
        .unwrap()
        .expect("only Cy's new device's add is queued: Ada's own update moves the epoch");
    assert!(lapse.welcome.is_none(), "nobody is added");
    assert!(ada.staged_joiners(G).unwrap().is_empty());
    send(&mut server, &mut ada, G, &lapse).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &lapse.commit).unwrap();
    }
    assert_eq!(
        cy.roster(G).unwrap().len(),
        4,
        "Cy's new device is not seated"
    );
    for (device, words) in [
        (&mut bo, &b"from Bo"[..]),
        (&mut cy, &b"from Cy"[..]),
        (&mut ada, &b"from Ada"[..]),
    ] {
        let message = device.encrypt(G, words).expect("every member sends again");
        assert!(matches!(
            mal.process_message(G, &message).unwrap(),
            Incoming::Application { .. }
        ));
    }
    let renew = bo.propose_update(G).unwrap();
    ada.process_message(G, &renew).unwrap();
    let bundle = ada
        .commit_proposals_without(G, &dee_device)
        .unwrap()
        .expect("Ada commits the renewal");
    assert!(bundle.welcome.is_none(), "nobody is added");
    assert!(ada.staged_joiners(G).unwrap().is_empty());
    send(&mut server, &mut ada, G, &bundle).unwrap();
    cy.process_message(G, &renew).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &bundle.commit).unwrap();
    }
    assert_eq!(
        cy.roster(G).unwrap().len(),
        4,
        "Cy's new device is not seated"
    );
}

/// A MEMBER'S PROPOSALS: leaves, renewals and an add of their own new
/// device, which an admin's device commits. Never an add of anybody else:
/// in a group whose admins alone commit, a member asks nobody to add anyone,
/// even where its policy lets members add.
#[test]
fn members_leave_renew_and_add_by_proposal_and_an_admin_commits_them() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);

    // Bo renews his leaf and Mallory leaves, each by proposal.
    let renew = bo.propose_update(G).unwrap();
    let mal_leaf = mal.leaf_of_device(G, "device-mal").unwrap();
    let leave = mal.propose_leave(G, mal_leaf).unwrap();
    for proposal in [&renew, &leave] {
        for device in [&mut ada, &mut cy] {
            assert!(matches!(
                device.process_message(G, proposal).unwrap(),
                Incoming::ProposalQueued { .. }
            ));
        }
    }
    assert!(matches!(
        bo.process_message(G, &leave).unwrap(),
        Incoming::ProposalQueued { .. }
    ));

    // A plain member's device may not commit them; Ada's does.
    assert!(matches!(
        cy.commit_proposals(G),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
    let bundle = ada.commit_proposals(G).unwrap().expect("Ada commits them");
    send(&mut server, &mut ada, G, &bundle).unwrap();
    for device in [&mut bo, &mut cy] {
        device.process_commit(G, &bundle.commit).unwrap();
    }
    assert_eq!(people(&cy, G), vec![ADA, BO, CY]);

    // Even where members may add, Cy proposes no add of Dee, nor of a bot.
    let mut open = meta_of(&ada, G);
    open["pol"]["add"] = json!("any");
    change(&mut server, G, &mut ada, &open, &mut [&mut bo, &mut cy]);
    let dee = client(
        &keys,
        6,
        "ffffffff-0000-4000-8000-000000000000",
        "device-dee",
    );
    assert!(matches!(
        cy.propose_add(G, &dee.generate_key_package().unwrap()),
        Err(Error::PolicyRefused(DenyReason::AddNeedsAdmin))
    ));
    assert!(matches!(
        cy.propose_add(G, &bot_client(&keys).generate_key_package().unwrap()),
        Err(Error::PolicyRefused(DenyReason::AddNeedsAdmin))
    ));

    // Her own new device she proposes: Ada commits the Add, and its Welcome
    // seats it.
    let mut cy_new = client(&keys, 7, CY, "device-cy-2");
    let add = cy
        .propose_add(G, &cy_new.generate_key_package().unwrap())
        .unwrap();
    for device in [&mut ada, &mut bo] {
        device.process_message(G, &add).unwrap();
    }
    let bundle = ada
        .commit_proposals(G)
        .unwrap()
        .expect("Ada commits the add");
    assert_eq!(ada.staged_joiners(G).unwrap().len(), 1);
    send(&mut server, &mut ada, G, &bundle).unwrap();
    for device in [&mut bo, &mut cy] {
        device.process_commit(G, &bundle.commit).unwrap();
    }
    cy_new.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    assert_eq!(people(&cy_new, G), vec![ADA, BO, CY]);
    // Its adder is Ada, whose device signed the Welcome: no name a signer
    // writes into its GroupInfo stands in for it, since re-founding trust
    // and the message-request rule both read this value.
    assert_eq!(cy_new.welcome_sender(G).unwrap().as_deref(), Some(ADA));
}

/// ONLY AN ADMIN CHANGES A GOVERNED GROUP'S LINK: the server takes
/// `SetGroupLink` on a governed handle only under a stamp by a key of its
/// set over the link's fields; a member's core writes none.
#[test]
fn only_an_admin_stamps_a_governed_groups_link() {
    let keys = issuer();
    let World {
        server, ada, mal, ..
    } = world(&keys, &[ADA], true);
    let (jkh, rkh) = ([1u8; 32], [2u8; 32]);
    let stamp = ada
        .link_stamp(G, &jkh, false, b"preview", &rkh)
        .unwrap()
        .expect("a governed group's link is stamped");
    let statement = peachy_mls_core::stamps::link_statement(&jkh, false, b"preview", &rkh).unwrap();
    let message = stamp_message(&server.handle, server.epoch, &statement, None);
    assert!(stamp_verifies(
        server.set.as_ref().unwrap(),
        &message,
        &stamp
    ));
    let closed = peachy_mls_core::stamps::link_statement(&jkh, true, b"preview", &rkh).unwrap();
    let other = stamp_message(&server.handle, server.epoch, &closed, None);
    assert!(!stamp_verifies(
        server.set.as_ref().unwrap(),
        &other,
        &stamp
    ));
    assert!(matches!(
        mal.link_stamp(G, &jkh, false, b"preview", &rkh),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));

    // An ungoverned group's link takes no stamp.
    let World { bo, .. } = world(&keys, &[ADA], false);
    assert_eq!(bo.link_stamp(G, &[], false, &[], &[]).unwrap(), None);
}

/// A GOVERNED INBOX ANSWERS TO ITS GROUP'S HANDLE (docs/protocol/
/// sealed-messages.md §A governed inbox): a call to it is stamped as a
/// governed group's link change is, by a key of the handle's live set at its
/// current epoch, over the inbox statement (its domain, the inbox's handle,
/// the call's op). A member's core writes none, and the stamp names this
/// inbox and op only.
#[test]
fn only_an_admin_stamps_a_call_to_the_groups_inbox() {
    let keys = issuer();
    let World {
        server, ada, mal, ..
    } = world(&keys, &[ADA], true);
    let inbox = [7u8; 32];
    let (stamp, _) = ada
        .inbox_proof(G, &inbox, b"peachy inbox close v1")
        .unwrap();
    let statement =
        peachy_mls_core::listing_inbox::inbox_statement(&inbox, b"peachy inbox close v1");
    assert!(statement.starts_with(b"peachy governed inbox v1"));
    let message = stamp_message(&server.handle, server.epoch, &statement, None);
    assert!(stamp_verifies(
        server.set.as_ref().unwrap(),
        &message,
        &stamp
    ));
    // Not another inbox's, not another op's, not another epoch's.
    for other in [
        peachy_mls_core::listing_inbox::inbox_statement(&[8u8; 32], b"peachy inbox close v1"),
        peachy_mls_core::listing_inbox::inbox_statement(&inbox, b"peachy inbox fetch v2"),
    ] {
        let message = stamp_message(&server.handle, server.epoch, &other, None);
        assert!(!stamp_verifies(
            server.set.as_ref().unwrap(),
            &message,
            &stamp
        ));
    }
    let later = stamp_message(&server.handle, server.epoch + 1, &statement, None);
    assert!(!stamp_verifies(
        server.set.as_ref().unwrap(),
        &later,
        &stamp
    ));
    assert!(matches!(
        mal.inbox_proof(G, &inbox, b"peachy inbox close v1")
            .map(|_| ()),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
}

/// A REMOVED ADMIN'S INBOX POWERS END IN THE REMOVE ITSELF
/// (docs/sealed-messages.md §A governed inbox). A Remove changes no
/// state, so the handle's stamp set still names the removed admin's key
/// after it, and that key is derived from their account: a stamp alone
/// would still verify. The inbox therefore also takes the event's send key
/// at the same epoch, as a governed group's own link does, and the proof
/// the core writes carries exactly the send key every member at that epoch
/// holds. The removed admin's device holds no copy past the Remove, so it
/// computes no proof and no send key there.
#[test]
fn an_inbox_proof_carries_the_epochs_send_key_and_a_removed_admin_has_none() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA, CY], true);
    let inbox = [7u8; 32];
    let cy_key = cy.stamp_key_entry(G).unwrap().key;
    assert!(
        server.set.as_ref().unwrap().contains(&cy_key),
        "Cy is a host"
    );
    let (_, before) = cy.inbox_proof(G, &inbox, b"peachy inbox fetch v2").unwrap();

    // Ada removes Cy: a Remove, with no state in it.
    let removal = ada.remove_person(G, CY).unwrap();
    let stamp = ada.commit_stamp(G, &removal.commit).unwrap();
    assert!(stamp.set.is_none(), "a Remove hands the server no new set");
    send(&mut server, &mut ada, G, &removal).unwrap();
    for other in [&mut bo, &mut mal] {
        other.process_commit(G, &removal.commit).unwrap();
    }
    let _ = cy.process_commit(G, &removal.commit);
    assert!(
        server.set.as_ref().unwrap().contains(&cy_key),
        "the server's set still names the removed host's key until a state commit strips it"
    );

    // The remaining host's proof: a stamp under the live set at the new
    // epoch, and the send key every member now holds.
    let (stamp, send_key) = ada
        .inbox_proof(G, &inbox, b"peachy inbox fetch v2")
        .unwrap();
    let statement =
        peachy_mls_core::listing_inbox::inbox_statement(&inbox, b"peachy inbox fetch v2");
    let message = stamp_message(&server.handle, server.epoch, &statement, None);
    assert!(stamp_verifies(
        server.set.as_ref().unwrap(),
        &message,
        &stamp
    ));
    assert_eq!(
        &send_key[..],
        &bo.export_secret(G, peachy_mls_core::SEND_KEY_LABEL, G, 32)
            .unwrap()[..],
        "the proof's send key is the epoch's, as every member exports it"
    );
    assert_ne!(&send_key[..], &before[..], "the Remove moved the send key");
    // The removed host: no proof, and no send key at the new epoch.
    assert!(cy.inbox_proof(G, &inbox, b"peachy inbox fetch v2").is_err());
    assert!(cy
        .export_secret(G, peachy_mls_core::SEND_KEY_LABEL, G, 32)
        .map_or(true, |k| k[..] != send_key[..]));
}

#[test]
fn a_2500_member_update_completes_in_batches() {
    // Who each step seats: one key-package fetch of at most 128 people,
    // the founder first and the people whose keys it holds next.
    let members: Vec<String> = (0..2500)
        .map(|i| format!("{i:08x}-0000-4000-8000-000000000000"))
        .collect();
    let keyed: Vec<String> = members.iter().rev().take(30).cloned().collect();
    let batches = refounding_batches(ADA, &members, &keyed, MAX_FETCH_PEOPLE);
    assert_eq!(batches.len(), 2501usize.div_ceil(MAX_FETCH_PEOPLE));
    assert!(batches
        .iter()
        .all(|b| !b.is_empty() && b.len() <= MAX_FETCH_PEOPLE));
    assert_eq!(batches[0][0], ADA);
    assert!(batches[0][1..31].iter().all(|p| keyed.contains(p)));
    let mut all: Vec<&String> = batches.iter().flatten().collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 2501, "every person once");
    assert_eq!(
        refounding_batches(ADA, &members, &keyed, 100_000)[0].len(),
        MAX_FETCH_PEOPLE,
        "the cap is the fetch's"
    );

    // The same steps in real MLS, at a cap of two: the founding, then one
    // stamped add per person of each batch, every one taken.
    let keys = issuer();
    let World {
        server: _,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], false);
    let others = [BO.to_owned(), CY.to_owned(), MAL.to_owned()];
    let batches = refounding_batches(ADA, &others, &[], 2);
    assert_eq!(
        batches,
        vec![
            vec![ADA.to_owned(), BO.to_owned()],
            vec![CY.to_owned(), MAL.to_owned()]
        ]
    );
    let mut server = Server::new(G2, 0);
    let meta = refounding_meta(
        &meta_of(&ada, G),
        &refounding(ADA, ada.stamp_key_entry(G2).unwrap()),
    )
    .unwrap();
    ada.create_group(G2).unwrap();
    let founding = ada
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    send(&mut server, &mut ada, G2, &founding).unwrap();
    seat(&mut server, G2, &mut ada, &mut bo, &mut []);
    seat(&mut server, G2, &mut ada, &mut cy, &mut [&mut bo]);
    seat(&mut server, G2, &mut ada, &mut mal, &mut [&mut bo, &mut cy]);
    assert_eq!(people(&mal, G2), vec![ADA, BO, CY, MAL]);
    assert_eq!(server.epoch, 4);
}

const BOT: &str = "eeeeeeee-0000-4000-8000-000000000000";
const BOT_DEVICE: &str = "device-bot";

/// A bot client: a `pdc3` from the test issuer, on the test clock.
fn bot_client(keys: &TestIssuer) -> Client {
    let seed = device_seed(40);
    let (_, public) = peachy_mls_core::issuer::device_key_pair(&seed);
    let token = keys
        .issue_bot(BOT, BOT_DEVICE, &public, NOW - HOUR, NOW + 30 * DAY)
        .unwrap();
    let mut config = ClientConfig::new(token, seed, keys.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held_identity(BOT)));
    config.clock = Some(Box::new(TestClock));
    Client::new(config).unwrap()
}

/// A bot is re-seated like a person when an admin updates the
/// group by hand: the successor's state leaves the old entries out, and
/// the re-founder seats the old group's bot by an add of its own, the
/// entry's owner and grants kept, which every member and the bot take.
/// The old entry carried as it stood would not be: its `at` is no new
/// seating above `bat`.
#[test]
fn a_bot_of_the_old_group_is_seated_again_in_the_successor() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], false);
    let mut bot = bot_client(&keys);
    let mut with_bot = meta_of(&ada, G);
    with_bot["bot"] = json!("member");
    with_bot["bots"] = json!([{"a": BOT, "by": ADA, "at": NOW, "o": BO, "gr": ["post"]}]);
    with_bot["bat"] = json!(NOW);
    with_bot["pol"]["bot"] = json!("adm");
    let seated_bot = ada
        .add_bot_with_meta(
            G,
            &bot.generate_key_package().unwrap(),
            &serde_json::to_vec(&with_bot).unwrap(),
        )
        .unwrap();
    send(&mut server, &mut ada, G, &seated_bot).unwrap();
    for other in [&mut bo, &mut cy, &mut mal] {
        other.process_commit(G, &seated_bot.commit).unwrap();
    }
    bot.join_from_welcome(&seated_bot.welcome.unwrap()).unwrap();

    let mut next_server = Server::new(G2, 0);
    let meta = refounding_meta(
        &meta_of(&ada, G),
        &refounding(ADA, ada.stamp_key_entry(G2).unwrap()),
    )
    .unwrap();
    ada.create_group(G2).unwrap();
    let founding = ada
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    send(&mut next_server, &mut ada, G2, &founding).unwrap();
    seat(&mut next_server, G2, &mut ada, &mut bo, &mut []);
    seat(&mut next_server, G2, &mut ada, &mut cy, &mut [&mut bo]);
    let carried = meta_of(&ada, G2);
    assert!(carried.get("bots").is_none(), "{carried}");
    assert_eq!(carried["bat"], json!(NOW));

    // The old entry as it stood: no new seating, refused by the re-founder's
    // own judge before anything is sent.
    let mut as_it_stood = carried.clone();
    as_it_stood["bots"] = meta_of(&ada, G)["bots"].clone();
    let refused = ada.add_bot_with_meta(
        G2,
        &bot.generate_key_package().unwrap(),
        &serde_json::to_vec(&as_it_stood).unwrap(),
    );
    assert!(
        matches!(refused, Err(Error::PolicyRefused(_))),
        "{refused:?}"
    );

    // The re-founder's own seating, written by the core.
    let now = u64::try_from(NOW).unwrap() + 60;
    let next = refounding_bot_entry(&carried, &meta_of(&ada, G), BOT, ADA, now)
        .expect("the old group seated it");
    let again = ada
        .add_bot_with_meta(
            G2,
            &bot.generate_key_package().unwrap(),
            &serde_json::to_vec(&next).unwrap(),
        )
        .unwrap();
    send(&mut next_server, &mut ada, G2, &again).unwrap();
    for member in [&mut bo, &mut cy] {
        member.process_commit(G2, &again.commit).unwrap();
    }
    bot.join_from_welcome(&again.welcome.unwrap()).unwrap();
    for device in [&ada, &bo, &cy, &bot] {
        assert!(device.leaf_of_device(G2, BOT_DEVICE).is_ok());
        let entry = &meta_of(device, G2)["bots"][0];
        assert_eq!(entry["a"], json!(BOT));
        assert_eq!(entry["by"], json!(ADA));
        assert_eq!(entry["o"], json!(BO));
        assert_eq!(entry["gr"], json!(["post"]));
    }
}

/// PROPOSALS NEVER HOLD UP A MESSAGE: in a governed
/// group with no admin's device online, a member's renewal waits for one,
/// and meanwhile every member holding it, its proposer included, still
/// sends and reads. The admin's commit, when it comes, applies on every
/// device that held the proposal through those sends.
#[test]
fn members_send_while_a_proposal_waits_for_an_admin() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    let renewal = bo.propose_update(G).unwrap();
    for device in [&mut cy, &mut mal] {
        device.process_message(G, &renewal).unwrap();
    }
    for _ in 0..2 {
        let from_cy = cy.encrypt(G, b"still talking").expect("Cy sends");
        let from_bo = bo.encrypt(G, b"me too").expect("Bo, who proposed, sends");
        for message in [&from_cy, &from_bo] {
            assert!(matches!(
                mal.process_message(G, message).unwrap(),
                Incoming::Application { .. }
            ));
        }
    }
    // The admin's device comes back and commits the renewal; every device
    // that held it applies the commit.
    ada.process_message(G, &renewal).unwrap();
    let bundle = ada.commit_proposals(G).unwrap().expect("the renewal");
    send(&mut server, &mut ada, G, &bundle).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &bundle.commit).unwrap();
    }
    let after = mal.encrypt(G, b"after").unwrap();
    assert!(matches!(
        ada.process_message(G, &after).unwrap(),
        Incoming::Application { .. }
    ));
}

/// OWN-SCOPE COMMITS: with no admin's device online, a member
/// renews its leaf, seats a device of its own and removes one, each
/// unstamped and marked own-scope, and every device takes them. Anything
/// beyond the committer's own leaves stays an admin's.
#[test]
fn a_member_commits_its_own_leaves_with_no_admin_online() {
    let keys = issuer();
    let World {
        mut server,
        ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    drop(ada);

    let renewal = bo.self_update(G).unwrap();
    assert!(bo.commit_stamp(G, &renewal.commit).unwrap().own);
    send(&mut server, &mut bo, G, &renewal).unwrap();
    for device in [&mut cy, &mut mal] {
        device.process_commit(G, &renewal.commit).unwrap();
    }

    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    let add = bo
        .add_member(G, &laptop.generate_key_package().unwrap())
        .unwrap();
    assert!(bo.commit_stamp(G, &add.commit).unwrap().own);
    send(&mut server, &mut bo, G, &add).unwrap();
    for device in [&mut cy, &mut mal] {
        device.process_commit(G, &add.commit).unwrap();
    }
    laptop.join_from_welcome(&add.welcome.unwrap()).unwrap();

    // The lost phone goes, from the laptop.
    let phone = laptop.leaf_of_device(G, "device-bo").unwrap();
    let removal = laptop
        .remove_member(G, phone, &leaf_key(&laptop, G, phone))
        .unwrap();
    send(&mut server, &mut laptop, G, &removal).unwrap();
    for device in [&mut cy, &mut mal] {
        device.process_commit(G, &removal.commit).unwrap();
    }
    assert_eq!(people(&cy, G), vec![ADA, BO, CY, MAL]);
    assert_eq!(server.own.len(), 3, "each one own-scope on the handle");

    // Another person's leaf, or another person's device, is an admin's.
    let mal_leaf = cy.leaf_of_device(G, "device-mal").unwrap();
    assert!(matches!(
        cy.remove_member(G, mal_leaf, &leaf_key(&cy, G, mal_leaf)),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
    let not_his = client(&keys, 8, MAL, "device-mal-2");
    assert!(matches!(
        cy.add_member(G, &not_his.generate_key_package().unwrap()),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
}

/// The clock the resync doors are told, in unix milliseconds.
const NOW_MS: u64 = NOW as u64 * 1_000;

/// `joiner` takes G back by resync: its record names `people`, it is
/// offered every one of `answers`, and asks to join told the head `head`
/// (epoch and verifier). `None`: nothing to join by yet.
fn rejoin(
    joiner: &mut Client,
    people: &[&str],
    answers: &[&[u8]],
    head: (u64, [u8; 32]),
) -> Option<peachy_mls_core::ResyncJoin> {
    let people: Vec<String> = people.iter().map(|p| (*p).to_owned()).collect();
    joiner.resync_want(G, &people).unwrap();
    for answer in answers {
        joiner.resync_offer(G, answer, NOW_MS).unwrap();
    }
    joiner.resync_join(G, head.0, &head.1, NOW_MS).unwrap()
}

/// Every device in `others` takes `join`'s commit from its envelope.
fn take_join(join: &peachy_mls_core::ResyncJoin, others: &mut [&mut Client]) {
    for other in others.iter_mut() {
        let opened = other
            .open_envelope(&join.commit)
            .unwrap()
            .expect("a G envelope");
        other.process_commit(G, &opened.inner).unwrap();
    }
}

/// `answerer` answers `joiner`'s seat ask in G with a resync, at the head;
/// the joiner, whose records name `people`, joins by itself, submits its
/// external commit, and the answerer and every device in `others` take it
/// from the envelope.
fn resync(
    server: &mut Server,
    answerer: &mut Client,
    joiner: &mut Client,
    people: &[&str],
    others: &mut [&mut Client],
) -> peachy_mls_core::ResyncJoin {
    let package = joiner.generate_key_package().unwrap();
    let answer = answerer.resync_answer(G, &package).unwrap();
    let head = head_of(answerer, G);
    let join = rejoin(joiner, people, &[&answer], head).expect("a join at the head");
    let sent = if join.stamp.own {
        server.submit_own(join.epoch)
    } else {
        server.submit(
            join.epoch,
            &join.commit,
            join.stamp.stamp.as_ref().map(|s| s.as_slice()),
            None,
        )
    };
    sent.expect("a resync is taken");
    take_join(&join, &mut [answerer]);
    take_join(&join, others);
    join
}

/// A DEVICE BACK IN BY ITSELF: a person's new device, certified
/// by the account key that person's leaves carry, joins a governed group by
/// an external commit from any member's answer to its seat ask, with no
/// admin's device online; the sole admin's new device comes back an admin
/// once a second person confirms it. Nobody else joins that way.
#[test]
fn a_new_device_joins_by_itself_and_a_sole_admins_comes_back_an_admin() {
    let keys = issuer();
    let World {
        mut server,
        ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    drop(ada);

    // Bo's laptop, from Cy's answer: own-scope, unstamped.
    let mut laptop = client(&keys, 7, BO, "device-bo-2");
    let join = resync(
        &mut server,
        &mut cy,
        &mut laptop,
        &[ADA, CY, MAL],
        &mut [&mut bo, &mut mal],
    );
    assert!(join.stamp.own);
    assert_eq!(people(&cy, G), vec![ADA, BO, CY, MAL]);
    let hello = laptop.encrypt(G, b"back").unwrap();
    assert!(matches!(
        cy.process_message(G, &hello).unwrap(),
        Incoming::Application { .. }
    ));

    // Ada lost every device; her new one, from Mallory's answer alone,
    // joins own-scope like anyone's (so the commit stays rewindable). On
    // one person's word it is unconfirmed: it commits its own leaves only,
    // unstamped, until another person's settled answer at the joined epoch
    // agrees.
    let mut ada_new = client(&keys, 5, ADA, "device-ada-2");
    let package = ada_new.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut ada_new, &[BO, CY, MAL], &[&from_mal], head_of(&mal, G))
        .expect("a join at the head");
    assert!(join.stamp.own && join.stamp.stamp.is_none() && !join.rewind);
    assert!(!join.settled);
    assert_eq!(ada_new.resync_status(G).unwrap(), "unconfirmed");
    server.submit_own(join.epoch).unwrap();
    take_join(&join, &mut [&mut bo, &mut cy, &mut mal, &mut laptop]);
    assert!(!ada_new.commits_here(G).unwrap());
    let old = ada_new.leaf_of_device(G, "device-ada").unwrap();
    let removal = ada_new
        .remove_member(G, old, &leaf_key(&ada_new, G, old))
        .unwrap();
    assert!(ada_new.commit_stamp(G, &removal.commit).unwrap().own);
    send(&mut server, &mut ada_new, G, &removal).unwrap();
    for device in [&mut bo, &mut cy, &mut mal, &mut laptop] {
        device.process_commit(G, &removal.commit).unwrap();
    }
    let mut renamed = meta_of(&ada_new, G);
    renamed["n"] = json!("Mallory's");
    let rename = ada_new
        .set_group_meta(G, &serde_json::to_vec(&renamed).unwrap())
        .unwrap();
    assert!(matches!(
        ada_new.commit_stamp(G, &rename.commit),
        Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
    ));
    ada_new.clear_pending_commit(G).unwrap();
    // Mallory's answer again confirms nothing more; Bo's, at the joined
    // epoch, does, and the device commits as an admin, stamped, from then
    // on.
    let again: Value =
        serde_json::from_str(&ada_new.resync_offer(G, &from_mal, NOW_MS).unwrap()).unwrap();
    assert_eq!(again["settled"], json!(false));
    assert!(!ada_new.commits_here(G).unwrap());
    let confirmed: Value =
        serde_json::from_str(&ada_new.resync_offer(G, &from_bo, NOW_MS).unwrap()).unwrap();
    assert_eq!(confirmed["step"], json!("confirmed"));
    assert_eq!(confirmed["settled"], json!(true));
    assert!(ada_new.commits_here(G).unwrap());
    renamed["n"] = json!("Hikers again");
    change(
        &mut server,
        G,
        &mut ada_new,
        &renamed,
        &mut [&mut bo, &mut cy, &mut mal, &mut laptop],
    );
    assert_eq!(meta_of(&cy, G)["n"], json!("Hikers again"));

    // A stranger is answered by nobody.
    let eve = client(
        &keys,
        8,
        "eeeeeeee-0000-4000-8000-000000000001",
        "device-eve",
    );
    assert!(matches!(
        cy.resync_answer(G, &eve.generate_key_package().unwrap()),
        Err(Error::PolicyRefused(DenyReason::ExternalJoin))
    ));
    // An answer from below a head that moved on joins nothing.
    let mut phone = client(&keys, 9, CY, "device-cy-2");
    let package = phone.generate_key_package().unwrap();
    let first = bo.resync_answer(G, &package).unwrap();
    let renewal = ada_new.self_update(G).unwrap();
    send(&mut server, &mut ada_new, G, &renewal).unwrap();
    bo.process_commit(G, &renewal.commit).unwrap();
    assert!(rejoin(&mut phone, &[ADA, BO, MAL], &[&first], head_of(&bo, G)).is_none());
    assert!(phone.epoch(G).is_err(), "nothing joined");

    // An ungoverned group takes no external commit.
    let World { bo, .. } = world(&keys, &[ADA], false);
    let laptop = client(&keys, 10, BO, "device-bo-3");
    assert!(matches!(
        bo.resync_answer(G, &laptop.generate_key_package().unwrap()),
        Err(Error::PolicyRefused(DenyReason::ExternalJoin))
    ));
}

/// A WEDGER CANNOT KEEP AN ADMIN'S NEW DEVICE: Mallory wedges the
/// head with a forged own-scope removal of Bo, and Ada, the sole admin,
/// lost every device. A resync answered from Mallory's branch is
/// own-scope and unconfirmed, never stamped, so the head over the wedge
/// stays rewindable; once two people answer from below the wedge, each
/// saying it waits there, the device replaces that copy with an admin's
/// rewind, which the server takes over the own-scope commits and every
/// honest device takes where it waited. One waiting answer is not enough.
#[test]
fn a_resync_is_own_scope_and_an_admins_answer_below_the_head_rewinds() {
    let keys = issuer();
    let World {
        mut server,
        ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    drop(ada);
    let epoch = server.epoch;
    let bo_leaf = mal.leaf_of_device(G, "device-bo").unwrap();
    let forged = mal.forge_commit(G, &[bo_leaf], &[]).unwrap();
    server.submit_own(epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    for device in [&mut bo, &mut cy] {
        assert!(device.process_commit(G, &forged.commit).is_err());
        assert_eq!(device.epoch(G).unwrap(), epoch);
    }

    // Ada's phone, answered from Mallory's branch, at the head: own-scope,
    // and on one person's word it never stamps, so its upkeep stays
    // rewindable too.
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let wedged = mal.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut phone, &[BO, CY, MAL], &[&wedged], head_of(&mal, G))
        .expect("a join at the head");
    assert!(join.stamp.own && join.stamp.stamp.is_none() && !join.rewind);
    assert!(!join.settled);
    assert!(join.replaced.is_empty());
    assert_eq!(join.epoch, epoch + 1);
    server.submit_own(join.epoch).unwrap();
    assert!(!phone.commits_here(G).unwrap());
    let old = phone.leaf_of_device(G, "device-ada").unwrap();
    let upkeep = phone
        .remove_member(G, old, &leaf_key(&phone, G, old))
        .unwrap();
    let stamp = phone.commit_stamp(G, &upkeep.commit).unwrap();
    assert!(stamp.own && stamp.stamp.is_none());
    send(&mut server, &mut phone, G, &upkeep).unwrap();
    assert!((epoch + 1..=server.epoch).all(|e| server.own.contains(&e)));

    // Bo and Cy wait at the epoch below the wedge and say so. Bo's answer
    // alone confirms nothing and rewinds nothing; it is kept.
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let kept: Value =
        serde_json::from_str(&phone.resync_offer(G, &from_bo, NOW_MS).unwrap()).unwrap();
    assert_eq!(kept["step"], json!("kept"));
    let head = head_of(&phone, G);
    assert!(phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .is_none());
    assert_eq!(phone.resync_status(G).unwrap(), "unconfirmed");

    // With Cy's, two people: a stamped rewind, in place of the copy on
    // Mallory's branch.
    let from_cy = cy.resync_answer(G, &package).unwrap();
    phone.resync_offer(G, &from_cy, NOW_MS).unwrap();
    let join = phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .expect("a rewind");
    assert!(join.rewind && !join.stamp.own && join.stamp.stamp.is_some());
    assert!(join.settled);
    assert_eq!(join.epoch, epoch);
    server
        .rewind(
            join.epoch,
            &join.commit,
            join.stamp.stamp.as_ref().map(|s| s.as_slice()),
        )
        .unwrap();
    assert_eq!(server.epoch, epoch + 1);
    take_join(&join, &mut [&mut bo, &mut cy]);
    for device in [&bo, &cy] {
        assert_eq!(device.epoch(G).unwrap(), epoch + 1);
    }
    assert!(phone.commits_here(G).unwrap());
    assert_eq!(phone.resync_status(G).unwrap(), "none");
}

/// A FORGED SECOND PERSON: Mallory's branch seats a leaf carrying Bo's
/// real credential under a key of her own. Nothing verified would pass it
/// for Bo: a sole admin's new device refuses an answer whose tree holds it,
/// so Mallory can neither seat Ada's device on her branch nor pass her
/// answer off as Bo's.
#[test]
fn a_forged_leaf_claiming_another_person_is_refused_by_the_joiner() {
    let keys = issuer();
    let World {
        mut server,
        ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    drop(ada);
    let epoch = server.epoch;
    let mal_spare = client(&keys, 12, MAL, "device-mal-2");
    let fake_bo = mal_spare.forge_key_package_claiming(&bo).unwrap();
    let bo_leaf = mal.leaf_of_device(G, "device-bo").unwrap();
    let forged = mal.forge_commit(G, &[bo_leaf], &[&fake_bo]).unwrap();
    server.submit_own(epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    for device in [&mut bo, &mut cy] {
        assert!(device.process_commit(G, &forged.commit).is_err());
    }

    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    assert!(phone
        .resync_want(G, &[BO.to_owned(), CY.to_owned(), MAL.to_owned()])
        .unwrap());
    let refused = phone.resync_offer(G, &from_mal, NOW_MS);
    assert!(
        matches!(refused, Err(Error::CredentialRejected(_))),
        "the forged leaf does not verify: {:?}",
        refused.err()
    );
    let head = head_of(&mal, G);
    assert!(phone
        .resync_join(G, head.0, &head.1, NOW_MS)
        .unwrap()
        .is_none());
    assert!(phone.epoch(G).is_err(), "nothing joined");
    assert_eq!(server.epoch, epoch + 1);
}

/// A HEAD THAT MOVED ON IS NO WEDGE: Ada's new device is answered by Bo and
/// Cy at the head, and an honest renewal lands before it reads the head.
/// Neither answerer waits at a refused commit, so neither says it waits:
/// the answers are dropped, nothing joins, and the renewal stands. Asked
/// again at once, the device is answered at the new head, joins, and is
/// settled by the two answers that agree.
#[test]
fn an_honest_commit_between_the_answers_and_the_head_is_never_rewound() {
    let keys = issuer();
    let World {
        mut server,
        ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    drop(ada);
    let mut phone = client(&keys, 5, ADA, "device-ada-2");
    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    let renewal = mal.self_update(G).unwrap();
    send(&mut server, &mut mal, G, &renewal).unwrap();
    for device in [&mut bo, &mut cy] {
        device.process_commit(G, &renewal.commit).unwrap();
    }
    let head = server.epoch;

    assert!(rejoin(
        &mut phone,
        &[BO, CY, MAL],
        &[&from_bo, &from_cy],
        head_of(&mal, G)
    )
    .is_none());
    assert_eq!(server.epoch, head, "the renewal stands");
    let due: Value = serde_json::from_str(&phone.resync_asks_due(NOW_MS).unwrap()).unwrap();
    assert_eq!(due["asks"][0]["g"], json!(id(G)), "asked again at once");

    let package = phone.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let from_cy = cy.resync_answer(G, &package).unwrap();
    let join = rejoin(
        &mut phone,
        &[BO, CY, MAL],
        &[&from_bo, &from_cy],
        head_of(&mal, G),
    )
    .expect("a join at the head");
    assert!(!join.rewind && join.settled);
    server.submit_own(join.epoch).unwrap();
    take_join(&join, &mut [&mut bo, &mut cy, &mut mal]);
    assert!(phone.commits_here(G).unwrap());
}

/// A BOT KEEPS ITSELF IN LIKE A PERSON: in a governed group with no admin's
/// device online, a bot renews its own leaf with an own-scope commit,
/// unstamped, and every member takes it; a bot that lost its state rejoins
/// by resync from members' answers, in its own place. Its authority is
/// unchanged: it removes nobody else, and answers nobody's seat ask.
#[test]
fn a_bot_renews_its_own_leaf_and_rejoins_by_resync_with_no_admin_online() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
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
    drop(ada);

    let renewal = bot.self_update(G).unwrap();
    let stamp = bot.commit_stamp(G, &renewal.commit).unwrap();
    assert!(stamp.own && stamp.stamp.is_none());
    send(&mut server, &mut bot, G, &renewal).unwrap();
    for other in [&mut bo, &mut cy, &mut mal] {
        other.process_commit(G, &renewal.commit).unwrap();
    }
    assert!(server.own.contains(&server.epoch));

    // Nobody else's leaf, and no seat ask answered.
    let mal_leaf = bot.leaf_of_device(G, "device-mal").unwrap();
    let removal = bot.remove_member(G, mal_leaf, &leaf_key(&bot, G, mal_leaf));
    let refused = match removal {
        Err(err) => Err(err),
        Ok(bundle) => bot.commit_stamp(G, &bundle.commit).map(|_| ()),
    };
    assert!(
        matches!(refused, Err(Error::PolicyRefused(_))),
        "{refused:?}"
    );
    let _ = bot.clear_pending_commit(G);
    let laptop = client(&keys, 7, BO, "device-bo-2");
    assert!(bot
        .resync_answer(G, &laptop.generate_key_package().unwrap())
        .is_err());

    // It lost its state: the same device, its store gone, rejoins in its
    // own place from Bo's and Cy's answers.
    let mut again = bot_client(&keys);
    let package = again.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let join = rejoin(
        &mut again,
        &[ADA, BO, CY, MAL],
        &[&from_bo],
        head_of(&bo, G),
    )
    .expect("a join at the head");
    assert!(join.stamp.own && !join.rewind && join.replaced.is_empty());
    // A bot holds no unconfirmed seat: it has no authority to wait for.
    assert!(join.settled);
    assert_eq!(again.resync_status(G).unwrap(), "none");
    server.submit_own(join.epoch).unwrap();
    take_join(&join, &mut [&mut bo, &mut cy, &mut mal]);
    let hello = again.encrypt(G, b"back").unwrap();
    assert!(matches!(
        cy.process_message(G, &hello).unwrap(),
        Incoming::Application { .. }
    ));
    assert_eq!(
        cy.roster(G)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.identity.as_ref().is_ok_and(|id| id.actor_id == BOT))
            .count(),
        1,
        "one leaf per bot"
    );
}

/// A device of `actor` RESTORED FROM THE PIN: the account's store key
/// (the test account key) under a new identity root, so its credential
/// carries a new account key while its stamp keys are the account's.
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

/// A SOLE ADMIN RESTORED FROM THE PIN: every device of Ada's is gone, and
/// her new one holds the account's store key under a new identity root.
/// No leaf of hers carries its account key, so an ask without a proof is
/// refused; one with a proof signed by another account's stamp key, or for
/// another group, too. With her own, members answer, her resync lands on
/// every device, and she still commits as the group's admin.
#[test]
fn a_device_restored_from_the_pin_rejoins_by_its_stamp_key_and_stays_an_admin() {
    let keys = issuer();
    let World {
        mut server,
        ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    drop(ada);
    let mut restored = restored_client(&keys, 11, ADA, "device-ada-restored");
    let package = restored.generate_key_package().unwrap();
    assert!(matches!(
        bo.resync_answer(G, &package),
        Err(Error::PolicyRefused(DenyReason::ExternalJoin))
    ));
    let (_, device_key) = peachy_mls_core::issuer::device_key_pair(&device_seed(11));
    let by_mallory =
        peachy_mls_core::stamps::sign_restore(&TestIssuer::test_account_key(MAL), G, &device_key)
            .unwrap();
    assert!(bo.resync_answer_restored(G, &package, &by_mallory).is_err());
    let for_another_group = restored.restore_proof(G2).unwrap();
    assert!(bo
        .resync_answer_restored(G, &package, &for_another_group)
        .is_err());

    let proof = restored.restore_proof(G).unwrap();
    let from_bo = bo.resync_answer_restored(G, &package, &proof).unwrap();
    let from_cy = cy.resync_answer_restored(G, &package, &proof).unwrap();
    let join = rejoin(
        &mut restored,
        &[BO, CY, MAL],
        &[&from_bo, &from_cy],
        head_of(&bo, G),
    )
    .expect("a join at the head");
    assert!(join.stamp.own && !join.rewind && join.settled);
    server.submit_own(join.epoch).unwrap();
    take_join(&join, &mut [&mut bo, &mut cy, &mut mal]);
    for device in [&bo, &cy, &mal] {
        assert_eq!(device.epoch(G).unwrap(), server.epoch);
    }
    // Still the admin: the role is the account's, and so is the key.
    assert!(restored.commits_here(G).unwrap());
    assert_eq!(meta_of(&bo, G)["adm"], json!([ADA]));
    let mut next = meta_of(&restored, G);
    next["n"] = json!("Restored");
    change(
        &mut server,
        G,
        &mut restored,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    assert_eq!(meta_of(&cy, G)["n"], json!("Restored"));
    // Her lost phone's leaf, under the old account key, is hers to remove.
    let old = restored.leaf_of_device(G, "device-ada").unwrap();
    assert_eq!(join.replaced, vec![old]);
    let removal = restored
        .remove_member(G, old, &leaf_key(&restored, G, old))
        .unwrap();
    send(&mut server, &mut restored, G, &removal).unwrap();
    for device in [&mut bo, &mut cy, &mut mal] {
        device.process_commit(G, &removal.commit).unwrap();
    }
    assert_eq!(people(&bo, G), vec![ADA, BO, CY, MAL]);
}

/// A WEDGED HEAD REWOUND: Mallory's modified client marks her
/// removal of Bo own-scope, and the server, which reads no commit, takes
/// it. Every honest device refuses it and strands nowhere: it keeps its
/// epoch. Ada's device names the committer, removes her in a stamped commit
/// built at that epoch, and rewinds the head over the own-scope commits;
/// every honest device takes it where it waited.
#[test]
fn a_forged_own_scope_commit_strands_nobody_and_an_admin_rewinds_it() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    let epoch = server.epoch;

    let bo_leaf = mal.leaf_of_device(G, "device-bo").unwrap();
    let forged = mal.forge_commit(G, &[bo_leaf], &[]).unwrap();
    server.submit_own(epoch).unwrap();
    mal.merge_pending_commit(G).unwrap();
    // And one more of hers on top, own-scope on her branch.
    let more = mal.self_update(G).unwrap();
    send(&mut server, &mut mal, G, &more).unwrap();
    assert_eq!(server.epoch, epoch + 2);

    for device in [&mut ada, &mut bo, &mut cy] {
        let refused = device.process_commit(G, &forged.commit);
        assert!(
            matches!(
                refused,
                Err(Error::PolicyRefused(DenyReason::CommitNeedsAdmin))
            ),
            "{refused:?}"
        );
        assert!(
            !device.commit_strands(G, &forged.commit).unwrap(),
            "it waits"
        );
        assert!(device.refused_committer(G, &forged.commit).is_some());
        assert_eq!(device.epoch(G).unwrap(), epoch);
    }

    let committer = ada.refused_committer(G, &forged.commit).unwrap();
    assert_eq!(
        committer.leaf_index,
        ada.leaf_of_device(G, "device-mal").unwrap()
    );
    assert!(committer.bot.is_none());
    let rewind = ada
        .remove_member(
            G,
            committer.leaf_index,
            &leaf_key(&ada, G, committer.leaf_index),
        )
        .unwrap();
    let stamp = ada.commit_stamp(G, &rewind.commit).unwrap();
    // Unstamped, no rewind; stamped, the head goes back under it.
    assert_eq!(
        server.rewind(epoch, &rewind.commit, None),
        Err(Refused::NeedsStamp)
    );
    server
        .rewind(
            epoch,
            &rewind.commit,
            stamp.stamp.as_ref().map(|s| s.as_slice()),
        )
        .unwrap();
    ada.merge_pending_commit(G).unwrap();
    assert_eq!(server.epoch, epoch + 1);
    for device in [&mut bo, &mut cy] {
        device.process_commit(G, &rewind.commit).unwrap();
        assert_eq!(device.epoch(G).unwrap(), epoch + 1);
    }
    assert_eq!(people(&cy, G), vec![ADA, BO, CY]);

    // The group goes on, and a stamped commit is never rewound.
    let renewal = ada.self_update(G).unwrap();
    let stamp = ada.commit_stamp(G, &renewal.commit).unwrap();
    send(&mut server, &mut ada, G, &renewal).unwrap();
    assert_eq!(
        server.rewind(
            epoch + 1,
            &renewal.commit,
            stamp.stamp.as_ref().map(|s| s.as_slice())
        ),
        Err(Refused::NoRewind)
    );
}

// ---- Contract U: an unconfirmed copy speaks only for itself ---------------

/// Ada's phone, back in G on Mallory's answer alone: unconfirmed. The
/// answers are drawn before the join, so a later offer of Bo's confirms it.
struct Unconfirmed {
    server: Server,
    ada_new: Client,
    bo: Client,
    cy: Client,
    mal: Client,
    from_bo: Vec<u8>,
}

fn unconfirmed_phone(keys: &TestIssuer, admins: &[&str]) -> Unconfirmed {
    let World {
        mut server,
        ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(keys, admins, true);
    drop(ada);
    let mut ada_new = client(keys, 5, ADA, "device-ada-2");
    let package = ada_new.generate_key_package().unwrap();
    let from_mal = mal.resync_answer(G, &package).unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let join = rejoin(&mut ada_new, &[BO, CY, MAL], &[&from_mal], head_of(&mal, G))
        .expect("a join at the head");
    assert!(!join.settled);
    server.submit_own(join.epoch).unwrap();
    take_join(&join, &mut [&mut bo, &mut cy, &mut mal]);
    assert_eq!(ada_new.resync_status(G).unwrap(), "unconfirmed");
    Unconfirmed {
        server,
        ada_new,
        bo,
        cy,
        mal,
        from_bo,
    }
}

/// `settled` is false for an unconfirmed copy and true once a second
/// person confirms it; a copy that never had a resync record (every other
/// member's) is settled, and a group this device holds nothing of is not.
#[test]
fn settled_false_for_an_unconfirmed_copy() {
    let keys = issuer();
    let Unconfirmed {
        mut ada_new,
        bo,
        cy,
        mal,
        from_bo,
        ..
    } = unconfirmed_phone(&keys, &[ADA]);
    assert!(!ada_new.settled(G), "on one person's word: not settled");
    for device in [&bo, &cy, &mal] {
        assert!(device.settled(G), "no resync record: settled as today");
    }
    assert!(!bo.settled(G2), "a group it holds nothing of");
    let confirmed: Value =
        serde_json::from_str(&ada_new.resync_offer(G, &from_bo, NOW_MS).unwrap()).unwrap();
    assert_eq!(confirmed["settled"], json!(true));
    assert!(ada_new.settled(G), "confirmed: settled");
}

/// A copy removed while unconfirmed keeps its record's seat: `resyncStatus`
/// answers `asking` (the lens's gate would let it drop `rejoin`), while
/// `settled` stays false. Once removed, a settled copy is still settled.
#[test]
fn settled_false_for_a_removed_unconfirmed_copy() {
    let keys = issuer();
    let Unconfirmed {
        mut server,
        mut ada_new,
        mut cy,
        mut bo,
        ..
    } = unconfirmed_phone(&keys, &[ADA, CY]);
    let leaf = cy.leaf_of_device(G, "device-ada-2").unwrap();
    let removal = cy.remove_member(G, leaf, &leaf_key(&cy, G, leaf)).unwrap();
    send(&mut server, &mut cy, G, &removal).expect("an admin's removal is stamped");
    ada_new.process_commit(G, &removal.commit).unwrap();
    bo.process_commit(G, &removal.commit).unwrap();
    assert!(!ada_new.is_active(G).unwrap(), "removed");
    assert_eq!(ada_new.resync_status(G).unwrap(), "asking");
    assert!(!ada_new.settled(G), "the record still holds the seat");

    // Bo's copy, removed while settled, is still settled: it drops.
    let bo_leaf = cy.leaf_of_device(G, "device-bo").unwrap();
    let removal = cy
        .remove_member(G, bo_leaf, &leaf_key(&cy, G, bo_leaf))
        .unwrap();
    send(&mut server, &mut cy, G, &removal).expect("an admin's removal is stamped");
    bo.process_commit(G, &removal.commit).unwrap();
    assert!(!bo.is_active(G).unwrap());
    assert!(bo.settled(G), "a settled copy, removed, still drops");
}

/// A re-founding is judged only against a SETTLED old copy. Cy (an
/// admin of G) re-founds it and seats Ada's unconfirmed phone and Bo: Bo
/// follows; the phone reads the old group as not held and follows nothing,
/// until a second person confirms it, when it honors at the next sweep.
#[test]
fn an_unconfirmed_old_copy_honors_no_refounding() {
    let keys = issuer();
    let Unconfirmed {
        mut ada_new,
        mut bo,
        mut cy,
        from_bo,
        ..
    } = unconfirmed_phone(&keys, &[ADA, CY]);
    let kept = meta_of(&cy, G);
    let mut next_server = Server::new(G2, 0);
    let meta = refounding_meta(&kept, &refounding(CY, cy.stamp_key_entry(G2).unwrap())).unwrap();
    cy.create_group(G2).unwrap();
    let founding = cy
        .set_group_meta(G2, &serde_json::to_vec(&meta).unwrap())
        .unwrap();
    send(&mut next_server, &mut cy, G2, &founding).unwrap();
    seat(&mut next_server, G2, &mut cy, &mut bo, &mut []);
    seat(&mut next_server, G2, &mut cy, &mut ada_new, &mut [&mut bo]);

    assert!(follows(&bo, G2, &next_server), "a settled copy follows");
    let facts = ada_new.refounding_facts(G, G2).unwrap();
    assert_eq!(facts["founder"], json!(CY));
    assert_eq!(
        facts["oldHeld"],
        json!(false),
        "an unconfirmed copy is not held"
    );
    assert_eq!(facts["oldFounderKeys"], json!([]));
    assert!(
        !follows(&ada_new, G2, &next_server),
        "nothing is honored from an unconfirmed copy"
    );

    // Confirmed later: honored at the next sweep.
    ada_new.resync_offer(G, &from_bo, NOW_MS).unwrap();
    assert!(ada_new.settled(G));
    assert_eq!(
        ada_new.refounding_facts(G, G2).unwrap()["oldHeld"],
        json!(true)
    );
    assert!(
        follows(&ada_new, G2, &next_server),
        "confirmed later honors"
    );
}

/// `settled` true for a bot: it rejoins by resync on one answer and holds
/// no unconfirmed seat.
#[test]
fn settled_true_for_a_bot() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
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
    assert!(bot.settled(G));
    drop(bot);

    let mut again = bot_client(&keys);
    let package = again.generate_key_package().unwrap();
    let from_bo = bo.resync_answer(G, &package).unwrap();
    let join = rejoin(
        &mut again,
        &[ADA, BO, CY, MAL],
        &[&from_bo],
        head_of(&bo, G),
    )
    .expect("a join at the head");
    assert!(join.settled);
    assert!(again.settled(G), "a bot's copy is always settled");
}

/// A KvStore that fails every read once told to: the core's store "cannot
/// answer".
#[derive(Debug, Clone)]
struct FailingReads {
    inner: peachy_mls_core::MemoryKv,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl peachy_mls_core::KvStore for FailingReads {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, peachy_mls_core::KvError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(peachy_mls_core::KvError::new(
                "injected: the store cannot read",
            ));
        }
        self.inner.get(key)
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), peachy_mls_core::KvError> {
        self.inner.put(key, value)
    }
    fn delete(&self, key: &[u8]) -> Result<(), peachy_mls_core::KvError> {
        self.inner.delete(key)
    }
    fn scan(
        &self,
        prefix: &[u8],
    ) -> Result<Vec<peachy_mls_core::KvEntry>, peachy_mls_core::KvError> {
        self.inner.scan(prefix)
    }
    fn flush(&self) -> Result<(), peachy_mls_core::KvError> {
        self.inner.flush()
    }
    fn rollback(&self) -> Result<(), peachy_mls_core::KvError> {
        self.inner.rollback()
    }
}

/// A store that cannot answer reads as not settled.
#[test]
fn settled_false_on_a_store_error() {
    let keys = issuer();
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kv = FailingReads {
        inner: peachy_mls_core::MemoryKv::new(),
        fail: fail.clone(),
    };
    let mut ada = support::client_on(
        &keys,
        1,
        ADA,
        "device-ada",
        PeachyStorage::open(Box::new(kv)).unwrap(),
    );
    ada.create_group(G).unwrap();
    assert!(ada.settled(G));
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!ada.settled(G), "a store that cannot answer: not settled");
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(ada.settled(G));
}

// ---- Contract L: the key links in the guest group's own state -------------

/// The links `client`'s copy of G holds, and the chain of them that leads to
/// its `stk`.
fn links_of(client: &Client) -> (Vec<peachy_mls_core::guest_orders::GuestLink>, usize) {
    let meta = meta_of(client, G);
    let links = peachy_mls_core::guest_orders::state_links(&meta);
    let stk = peachy_mls_core::stamps::entries_of(&meta).unwrap();
    let chain = peachy_mls_core::guest_orders::chain_to(id(G), &links, &stk);
    (links, chain.len())
}

/// Every `stk` change writes one link, from the set before, signed by the
/// committing admin: a promotion, a demotion and an admin stepping down,
/// each leading to the state's `stk`; every device holds the same `glk`.
#[test]
fn stk_change_commit_writes_one_link() {
    let keys = issuer();
    // `world` makes Cy an admin: the promotion.
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA, CY], true);
    let ada_set = vec![ada.stamp_key_entry(G).unwrap()];
    let (links, chain) = links_of(&ada);
    assert_eq!(links.len(), 1, "the promotion's link");
    assert_eq!(chain, 1, "and it leads to the state's stk");
    assert_eq!(links[0].from, ada_set, "from the set before");
    for device in [&bo, &cy, &mal] {
        assert_eq!(meta_of(device, G)["glk"], meta_of(&ada, G)["glk"]);
    }

    // The demotion.
    let mut next = meta_of(&ada, G);
    next["adm"] = json!([ADA]);
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let (links, chain) = links_of(&ada);
    assert_eq!((links.len(), chain), (2, 2));
    assert_eq!(meta_of(&cy, G)["glk"], meta_of(&ada, G)["glk"]);

    // Promoted again, then Ada steps down (Cy is the sole admin), from her
    // own device: her key signs the link out of the set she leaves.
    let mut next = meta_of(&ada, G);
    next["adm"] = json!([ADA, CY]);
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let mut next = meta_of(&ada, G);
    next["adm"] = json!([CY]);
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let (links, chain) = links_of(&cy);
    assert_eq!((links.len(), chain), (4, 4));
    assert_eq!(
        meta_of(&cy, G)["stk"].as_array().unwrap().len(),
        1,
        "Cy alone"
    );
}

/// A leaf renewal, a rename and a client that leaves `glk` out of the
/// state it writes all leave `glk` exactly as it was.
#[test]
fn leaf_renewal_leaves_glk_alone() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA, CY], true);
    let before = meta_of(&ada, G)["glk"].clone();
    assert!(before.is_array());
    let renewal = ada.self_update(G).unwrap();
    send(&mut server, &mut ada, G, &renewal).unwrap();
    for other in [&mut bo, &mut cy, &mut mal] {
        other.process_commit(G, &renewal.commit).unwrap();
    }
    assert_eq!(meta_of(&ada, G)["glk"], before);
    let mut renamed = meta_of(&ada, G);
    renamed["n"] = json!("Hikers, renamed");
    renamed.as_object_mut().unwrap().remove("glk");
    change(
        &mut server,
        G,
        &mut ada,
        &renamed,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    assert_eq!(meta_of(&cy, G)["n"], json!("Hikers, renamed"));
    assert_eq!(meta_of(&cy, G)["glk"], before, "no client writes glk");
}

/// The signing door attaches the chain itself, from the founder's device
/// and from a just-promoted co-admin's, after the first change and after a
/// later one; a `keys` order needs no links from the caller.
#[test]
fn guest_sign_attaches_the_glk_chain() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA, CY], true);
    let order = |client: &Client| -> peachy_mls_core::guest_orders::GuestOrder {
        let request = json!({
            "call": "order",
            "guestGroup": id(G),
            "body": {
                "at": NOW,
                "g": "50000000-0000-4000-8000-000000000001",
                "c": COMMUNITY,
                "k": "keys",
            },
        });
        let wire = client.guest_sign(&request.to_string()).unwrap();
        peachy_mls_core::guest_orders::parse_guest_order(wire.as_bytes()).unwrap()
    };
    let ada_set = vec![ada.stamp_key_entry(G).unwrap()];
    for device in [&ada, &cy] {
        let o = order(device);
        assert_eq!(o.links.len(), 1, "after the first change");
        assert_eq!(o.links[0].from, ada_set);
    }
    let mut next = meta_of(&ada, G);
    next["adm"] = json!([CY]);
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let o = order(&cy);
    assert_eq!(o.links.len(), 2, "after a later change: the whole chain");
    assert_eq!(o.links[0].from, ada_set);
    assert_eq!(
        peachy_mls_core::guest_orders::chain_to(id(G), &o.links, &o.keys).len(),
        2,
        "it leads to the order's keys"
    );
}

/// A pending order's request, the same `o` and `at` each time it is signed.
fn pending_rm(o: &str, at: u64) -> String {
    json!({
        "call": "order",
        "guestGroup": id(G),
        "body": {
            "o": o,
            "at": at,
            "g": "50000000-0000-4000-8000-000000000001",
            "c": COMMUNITY,
            "k": "rm",
            "p": [MAL],
        },
    })
    .to_string()
}

/// CONTRACT G1: re-signing a pending order after the guest's admins change
/// keeps its `o` and `at`, and signs under the new set with the guest
/// group's chain of links leading to it.
#[test]
fn guest_sign_keeps_o_and_at() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA], true);
    const O: &str = "cGVuZGluZy1vcmRlci0wMQ";
    let at = NOW as u64 - 600;
    let parse = |wire: &str| {
        peachy_mls_core::guest_orders::parse_guest_order(wire.as_bytes()).expect("an order")
    };
    let first = parse(&ada.guest_sign(&pending_rm(O, at)).unwrap());
    assert_eq!((first.body.o.as_str(), first.body.at), (O, at));
    assert_eq!(first.keys.len(), 1, "signed under Ada's set alone");

    // Ada promotes Cy: the set moves, and the state's `glk` gains a link.
    renew_by_proposal(&mut server, G, &mut cy, &mut ada, &mut [&mut bo, &mut mal]);
    let mut next = meta_of(&ada, G);
    next["adm"] = json!([ADA, CY]);
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    let again = parse(&ada.guest_sign(&pending_rm(O, at)).unwrap());
    assert_eq!(
        (again.body.o.as_str(), again.body.at),
        (O, at),
        "o and at kept"
    );
    assert_eq!(again.body.kind, first.body.kind);
    assert_eq!(again.keys.len(), 2, "signed under the new set");
    assert_eq!(again.links.len(), 1, "with the promotion's link");
    assert_eq!(
        again.links[0].from, first.keys,
        "from the set it was signed under"
    );
    assert_eq!(
        peachy_mls_core::guest_orders::chain_to(id(G), &again.links, &again.keys).len(),
        1,
        "leading to the new set"
    );
}

/// `guest_sign`'s `signer`: whether this device may sign for the guest
/// group, as the word a client shows and the sent book's `tick` reads.
fn signer(client: &Client, group: &str) -> String {
    client
        .guest_sign(&json!({"call": "signer", "guestGroup": group}).to_string())
        .expect("signer always answers")
}

/// CONTRACT G1: a demoted signer's device re-signs nothing (the design's
/// §4: a demoted admin's pending orders lapse). The admin who stays signs.
/// `signer` says so before any signing: `ok`, then `not-admin`; a group the
/// device holds no copy of is `not-held`.
#[test]
fn guest_sign_refuses_a_demoted_signer() {
    let keys = issuer();
    let World {
        mut server,
        mut ada,
        mut bo,
        mut cy,
        mut mal,
    } = world(&keys, &[ADA, CY], true);
    const O: &str = "cGVuZGluZy1vcmRlci0wMg";
    let at = NOW as u64 - 600;
    assert_eq!(signer(&cy, id(G)), "ok");
    assert_eq!(signer(&bo, id(G)), "not-admin", "a member who is no admin");
    assert_eq!(
        signer(&cy, "50000000-0000-4000-8000-0000000000ff"),
        "not-held"
    );
    cy.guest_sign(&pending_rm(O, at)).expect("an admin signs");
    let mut next = meta_of(&ada, G);
    next["adm"] = json!([ADA]);
    change(
        &mut server,
        G,
        &mut ada,
        &next,
        &mut [&mut bo, &mut cy, &mut mal],
    );
    assert!(
        cy.guest_sign(&pending_rm(O, at)).is_err(),
        "the demoted signer's re-sign is refused"
    );
    assert_eq!(signer(&cy, id(G)), "not-admin", "after the demotion");
    assert_eq!(signer(&ada, id(G)), "ok");
    ada.guest_sign(&pending_rm(O, at))
        .expect("the admin who stays still signs");
}

/// An unconfirmed copy signs no guest order and no link: its `stk` and
/// `glk` may be a forged branch's. Once confirmed, the same request signs.
#[test]
fn an_unconfirmed_copy_signs_no_guest_order() {
    let keys = issuer();
    let Unconfirmed {
        mut ada_new,
        from_bo,
        ..
    } = unconfirmed_phone(&keys, &[ADA, CY]);
    let order = json!({
        "call": "order",
        "guestGroup": id(G),
        "body": {
            "at": NOW,
            "g": "50000000-0000-4000-8000-000000000001",
            "c": COMMUNITY,
            "k": "keys",
        },
    })
    .to_string();
    let link = json!({
        "call": "link",
        "guestGroup": id(G),
        "from": [ada_new.stamp_key_entry(G).unwrap().to_json()],
    })
    .to_string();
    for request in [&order, &link] {
        assert!(
            ada_new.guest_sign(request).is_err(),
            "unconfirmed: nothing signed"
        );
    }
    assert_eq!(signer(&ada_new, id(G)), "not-settled");
    ada_new.resync_offer(G, &from_bo, NOW_MS).unwrap();
    assert!(ada_new.settled(G));
    assert_eq!(signer(&ada_new, id(G)), "ok");
    ada_new
        .guest_sign(&order)
        .expect("settled: the order signs");
}

/// An unconfirmed device signs no link: a change it stages and merges on
/// its own keeps `glk` as it was (and the server would take no such
/// commit from it anyway).
#[test]
fn an_unconfirmed_device_writes_no_glk() {
    let keys = issuer();
    let Unconfirmed { mut ada_new, .. } = unconfirmed_phone(&keys, &[ADA, CY]);
    let before = meta_of(&ada_new, G)["glk"].clone();
    assert!(before.is_array(), "the promotion's link, from the Welcome");
    let mut next = meta_of(&ada_new, G);
    next["adm"] = json!([ADA]);
    ada_new
        .set_group_meta(G, &serde_json::to_vec(&next).unwrap())
        .unwrap();
    ada_new.merge_pending_commit(G).unwrap();
    let after = meta_of(&ada_new, G);
    assert_eq!(after["stk"].as_array().unwrap().len(), 1, "the set moved");
    assert_eq!(after["glk"], before, "but no link was signed");
}

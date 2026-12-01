// SPDX-License-Identifier: MIT
//! The tree clock's bounds.
//!
//! The tree clock is the latest issuer-signed `iat` among a group's person
//! leaves and the leaves a commit brings in, and every verdict on a received
//! commit is judged at it
//! (docs/identity.md §A received commit is judged on the tree clock).
//! These are the ways it could be pushed, or read, wrong. Each test goes red
//! without the bound it names.

mod support;
use support::RemoveLeaf;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::{
    Client, ClientConfig, Clock, CredentialRejection, DenyReason, Error, PeachyStorage,
    EXPIRED_LEAF_GRACE_SECONDS, MAX_RECEIVED_IAT_LEAD_SECONDS, MAX_TREE_CLOCK_JUMP_SECONDS,
    RENEWAL_CUTOFF_MARGIN_SECONDS,
};
use support::{device_seed, issuer, DAY, HOUR, NOW};

const GROUP: &[u8] = b"peachy-group-tree-clock-bounds";

#[derive(Debug, Clone)]
struct SharedClock(Arc<AtomicI64>);

impl SharedClock {
    fn at(unix: i64) -> Self {
        Self(Arc::new(AtomicI64::new(unix)))
    }
    fn set(&self, unix: i64) {
        self.0.store(unix, Ordering::SeqCst);
    }
}

impl Clock for SharedClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn token(server: &TestIssuer, tag: u8, actor: &str, device: &str, iat: i64, exp: i64) -> Vec<u8> {
    let (_, public) = device_key_pair(&device_seed(tag));
    server
        .issue(actor, device, &public, iat, exp)
        .expect("the test issuer should mint")
}

/// A person's client on `clock`, holding a credential minted at `iat`.
#[allow(clippy::too_many_arguments)]
fn person(
    server: &TestIssuer,
    clock: &SharedClock,
    tag: u8,
    actor: &str,
    device: &str,
    iat: i64,
    exp: i64,
) -> Client {
    let mut config = ClientConfig::new(
        token(server, tag, actor, device, iat, exp),
        device_seed(tag),
        server.trusted_keys().expect("trusted keys"),
    )
    .with_storage(PeachyStorage::in_memory())
    .with_own_account_identity(Some(support::held_identity(actor)));
    config.clock = Some(Box::new(clock.clone()));
    Client::new(config).expect("a live credential builds a client")
}

/// Ada and Bo in one group.
fn pair(ada: &mut Client, bo: &mut Client) {
    ada.create_group(GROUP).expect("create");
    let add = ada
        .add_member(GROUP, &bo.generate_key_package().expect("kp"))
        .expect("add bo");
    ada.merge_pending_commit(GROUP).expect("merge");
    bo.join_from_welcome(&add.welcome.expect("welcome"))
        .expect("bo joins");
}

/// The jump bound. No commit may carry the tree clock forward by the
/// issuer's shortest lifetime plus the grace less the renewal margin
/// (eighty-five days) or more — whatever the committer's own grace would
/// allow. With a bound of eighty-six, a leaf at the clock plus 85.9 days
/// would put the group's newest thirty-day leaf past its renewal cutoff
/// (exp + grace - margin = clock + 85), so nobody could renew and membership
/// would freeze until the forger stepped again. A committer holding a credential
/// longer than the others (31 days against 30) could get there through a
/// lapsed renewal; a modified client is refused by every receiver.
#[cfg(feature = "test-forgery")]
#[test]
fn a_commit_may_not_jump_the_tree_clock_eighty_five_days() {
    assert_eq!(MAX_TREE_CLOCK_JUMP_SECONDS, 85 * DAY);
    let server = issuer();
    let clock = SharedClock::at(NOW);
    // Both issued yesterday at midnight; Ada's is the issuer's longest.
    let issued = NOW - DAY;
    let mut ada = person(
        &server,
        &clock,
        1,
        "actor-ada",
        "device-ada-phone",
        issued,
        issued + 31 * DAY,
    );
    let mut bo = person(
        &server,
        &clock,
        2,
        "actor-bo",
        "device-bo-phone",
        issued,
        issued + 30 * DAY,
    );
    pair(&mut ada, &mut bo);

    // Exactly 85 days past the clock: inside Ada's own grace (31 + 56 = 87),
    // and exactly Bo's renewal cutoff (30 + 56 - 1), so only the bound
    // refuses it.
    let jump = issued + 30 * DAY + EXPIRED_LEAF_GRACE_SECONDS - RENEWAL_CUTOFF_MARGIN_SECONDS;
    let far = token(
        &server,
        1,
        "actor-ada",
        "device-ada-phone",
        jump,
        jump + 30 * DAY,
    );
    let forged = ada
        .forge_refresh_credential(GROUP, &far)
        .expect("a modified client builds it");
    assert!(matches!(
        bo.process_commit(GROUP, &forged.commit),
        Err(Error::CredentialRejected(CredentialRejection::Expired))
    ));
    ada.clear_pending_commit(GROUP).expect("clear");

    // A second short of it is an ordinary (if late) renewal — and Bo, the
    // newest thirty-day leaf, is still short of his cutoff on the clock it
    // leaves behind, so he can renew after it.
    let near = token(
        &server,
        1,
        "actor-ada",
        "device-ada-phone",
        jump - 1,
        jump - 1 + 30 * DAY,
    );
    let renewal = ada.forge_refresh_credential(GROUP, &near).expect("built");
    // Bo reads it on the day it was issued: the wall bound
    // (`a_commit_may_not_bring_in_a_leaf_dated_past_the_receivers_wall`) is
    // not what this test is about.
    clock.set(jump - 1);
    bo.process_commit(GROUP, &renewal.commit)
        .expect("inside the bound, a lapsed leaf's renewal is taken");
    ada.merge_pending_commit(GROUP).expect("merge");
    clock.set(jump - 1);
    assert!(
        !bo.leaf_credential_past_grace(GROUP).expect("past?"),
        "the newest thirty-day leaf keeps a second of its renewal window"
    );
    bo.update_credential(
        &token(
            &server,
            2,
            "actor-bo",
            "device-bo-phone",
            jump - 1,
            jump - 1 + 30 * DAY,
        ),
        None,
    )
    .expect("bo's fresh credential");
    let bo_renewal = bo.refresh_credential(GROUP).expect("bo can still renew");
    bo.merge_pending_commit(GROUP).expect("merge");
    ada.process_commit(GROUP, &bo_renewal.commit)
        .expect("and every receiver takes it");
}

/// The lifetime bound, through a group rather than the fixture: a credential longer
/// than the issuer ever gives is refused at the door where it would first be
/// believed, however well it is signed.
#[test]
fn a_key_package_with_an_implausible_lifetime_is_refused_at_the_add() {
    let server = issuer();
    let clock = SharedClock::at(NOW);
    let mut ada = person(
        &server,
        &clock,
        1,
        "actor-ada",
        "device-ada-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    ada.create_group(GROUP).expect("create");
    let seed = device_seed(2);
    let (_, public) = device_key_pair(&seed);
    let long = server
        .issue(
            "actor-bo",
            "device-bo-phone",
            &public,
            NOW - HOUR,
            NOW + 365 * DAY,
        )
        .expect("mint");
    // Bo cannot even open a client on it.
    let mut config = ClientConfig::new(long, seed, server.trusted_keys().expect("trusted"))
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(support::held_identity("actor-bo")));
    config.clock = Some(Box::new(clock.clone()));
    assert!(matches!(
        Client::new(config),
        Err(Error::CredentialRejected(
            CredentialRejection::ImplausibleLifetime
        ))
    ));
}

/// A slow wall clock. A device whose clock runs slow read only its own wall when deciding
/// whether it was past its grace, so it built a renewal every receiver
/// refuses — they judge it on the tree clock — while the delivery service took
/// it: a fork. Bo's credential lapsed on day 30; the group's tree clock reads
/// day 86 (Ada renewed that day), past his grace; his wall reads day 60.
#[test]
fn a_device_whose_clock_runs_slow_does_not_build_a_renewal_past_the_grace() {
    let server = issuer();
    let ada_clock = SharedClock::at(NOW);
    let bo_clock = SharedClock::at(NOW);
    let mut ada = person(
        &server,
        &ada_clock,
        1,
        "actor-ada",
        "device-ada-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    let mut bo = person(
        &server,
        &bo_clock,
        2,
        "actor-bo",
        "device-bo-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    pair(&mut ada, &mut bo);
    for day in [25, 50, 75, 86] {
        ada_clock.set(NOW + day * DAY);
        ada.update_credential(
            &token(
                &server,
                1,
                "actor-ada",
                "device-ada-phone",
                NOW + day * DAY,
                NOW + (day + 30) * DAY,
            ),
            None,
        )
        .expect("ada's fresh credential");
        let renewal = ada.refresh_credential(GROUP).expect("ada renews");
        ada.merge_pending_commit(GROUP).expect("merge");
        // Bo takes each renewal on its day; his clock is set back after.
        bo_clock.set(NOW + day * DAY);
        bo.process_commit(GROUP, &renewal.commit).expect("bo");
    }

    bo_clock.set(NOW + 60 * DAY);
    bo.update_credential(
        &token(
            &server,
            2,
            "actor-bo",
            "device-bo-phone",
            NOW + 59 * DAY,
            NOW + 89 * DAY,
        ),
        None,
    )
    .expect("a credential his own wall calls live");
    assert!(
        bo.leaf_credential_past_grace(GROUP).expect("past?"),
        "the tree clock is past his grace even though his wall is not"
    );
    assert!(matches!(
        bo.refresh_credential(GROUP),
        Err(Error::CredentialRejected(CredentialRejection::Expired))
    ));
    assert!(!bo.has_pending_commit(GROUP).expect("pending?"));
}

/// The tree clock a renewal is judged on includes the renewal's OWN leaf.
/// A device whose wall runs slow, in a group nobody else has touched
/// since its leaf lapsed, read the wall and the pre-commit tree clock — both
/// short of its cutoff — and answered "not past the grace". Its renewal, whose
/// `iat` is past the cutoff, was then refused by its own mirror of the
/// receivers' tests, so it could neither renew nor learn to ask for a seat.
/// Bo's leaf lapsed on day 30; he holds a credential issued on day 86 (his
/// wall read that when he fetched it, and has since been set back to day 60).
#[test]
fn a_held_credential_past_the_cutoff_reads_as_past_the_grace() {
    let server = issuer();
    let ada_clock = SharedClock::at(NOW);
    let bo_clock = SharedClock::at(NOW);
    let mut ada = person(
        &server,
        &ada_clock,
        1,
        "actor-ada",
        "device-ada-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    let mut bo = person(
        &server,
        &bo_clock,
        2,
        "actor-bo",
        "device-bo-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    pair(&mut ada, &mut bo);

    let held_iat = NOW + 30 * DAY + EXPIRED_LEAF_GRACE_SECONDS;
    bo_clock.set(held_iat);
    bo.update_credential(
        &token(
            &server,
            2,
            "actor-bo",
            "device-bo-phone",
            held_iat,
            held_iat + 30 * DAY,
        ),
        None,
    )
    .expect("a credential his wall called live when he fetched it");
    bo_clock.set(NOW + 60 * DAY);

    assert!(
        bo.leaf_credential_past_grace(GROUP).expect("past?"),
        "the renewal would carry the clock past his cutoff, so he must ask for a seat"
    );
    assert!(bo.refresh_credential(GROUP).is_err());
    assert!(!bo.has_pending_commit(GROUP).expect("pending?"));
}

/// The wall bound. The jump bound caps how far one commit moves the tree clock
/// and not where it may go, and the issuer signs every `iat`: a credential
/// dated eighty days ahead, inside the jump bound, put the tree clock past
/// every other leaf's `exp` in one renewal. Every other member then read as
/// lapsed — the admin could no longer remove anyone, a plain member could
/// remove the admin (a lapsed leaf identifies nobody, so `pol.rm` never
/// asked), and an honest renewal dated today stayed behind the clock for
/// fifty days. Every receiver now refuses a leaf whose `iat` is more than two
/// days past its own wall, and takes one exactly two days ahead. (An added
/// key package's leaf goes through the same check, `introduced_credentials`;
/// an honest adder refuses a future-dated one on its own clock first.)
#[cfg(feature = "test-forgery")]
#[test]
fn a_commit_may_not_bring_in_a_leaf_dated_past_the_receivers_wall() {
    assert_eq!(MAX_RECEIVED_IAT_LEAD_SECONDS, 2 * DAY);
    let server = issuer();
    let clock = SharedClock::at(NOW);
    let mut ada = person(
        &server,
        &clock,
        1,
        "actor-ada",
        "device-ada-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    let mut bo = person(
        &server,
        &clock,
        2,
        "actor-bo",
        "device-bo-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    let mut cy = person(
        &server,
        &clock,
        3,
        "actor-cy",
        "device-cy-phone",
        NOW - HOUR,
        NOW + 30 * DAY,
    );
    ada.create_group(GROUP).expect("create");
    let meta = serde_json::json!({"v": 1, "n": "Walk", "adm": ["actor-ada"]});
    ada.set_group_meta(GROUP, &serde_json::to_vec(&meta).expect("json"))
        .expect("adm");
    ada.merge_pending_commit(GROUP).expect("merge adm");
    let add_bo = ada
        .add_member(GROUP, &bo.generate_key_package().expect("kp"))
        .expect("add bo");
    ada.merge_pending_commit(GROUP).expect("merge");
    bo.join_from_welcome(&add_bo.welcome.expect("welcome"))
        .expect("bo joins");
    let add_cy = ada
        .add_member(GROUP, &cy.generate_key_package().expect("kp"))
        .expect("add cy");
    ada.merge_pending_commit(GROUP).expect("merge");
    bo.process_commit(GROUP, &add_cy.commit)
        .expect("bo takes cy");
    cy.join_from_welcome(&add_cy.welcome.expect("welcome"))
        .expect("cy joins");

    // Eighty days ahead: inside the jump bound, past the wall bound.
    let far_iat = NOW + 80 * DAY;
    let far = token(
        &server,
        2,
        "actor-bo",
        "device-bo-phone",
        far_iat,
        far_iat + 30 * DAY,
    );
    let forged = bo
        .forge_refresh_credential(GROUP, &far)
        .expect("a modified client builds it");
    for receiver in [&mut ada, &mut cy] {
        assert!(matches!(
            receiver.process_commit(GROUP, &forged.commit),
            Err(Error::CredentialRejected(CredentialRejection::NotYetValid))
        ));
    }
    bo.clear_pending_commit(GROUP).expect("clear");

    // One second past the bound is refused; exactly at it is taken.
    let over = NOW + 2 * DAY + 1;
    let over = token(
        &server,
        2,
        "actor-bo",
        "device-bo-phone",
        over,
        over + 30 * DAY,
    );
    let forged = bo.forge_refresh_credential(GROUP, &over).expect("built");
    assert!(matches!(
        cy.process_commit(GROUP, &forged.commit),
        Err(Error::CredentialRejected(CredentialRejection::NotYetValid))
    ));
    bo.clear_pending_commit(GROUP).expect("clear");
    let edge = NOW + 2 * DAY;
    let edge = token(
        &server,
        2,
        "actor-bo",
        "device-bo-phone",
        edge,
        edge + 30 * DAY,
    );
    let renewal = bo.forge_refresh_credential(GROUP, &edge).expect("built");
    for receiver in [&mut ada, &mut cy] {
        receiver
            .process_commit(GROUP, &renewal.commit)
            .expect("two days ahead is a skewed clock, and taken");
    }
    bo.merge_pending_commit(GROUP).expect("merge");

    // Which lapses nobody: the admin still alone removes, and still sends.
    let ada_leaf = bo
        .leaf_of_device(GROUP, "device-ada-phone")
        .expect("ada's leaf");
    assert!(matches!(
        bo.remove_leaf(GROUP, ada_leaf),
        Err(Error::PolicyRefused(DenyReason::RemoveNeedsAdmin))
    ));
    let _ = bo.clear_pending_commit(GROUP);
    let message = ada
        .encrypt(GROUP, b"still here")
        .expect("the admin still sends");
    cy.process_message(GROUP, &message).expect("and is read");
}

// SPDX-License-Identifier: MIT
//! The two-key form of a held account key (mls/core/src/account_store.rs,
//! "The two forms of a held account key"; docs/account-store.md
//! §The held account key).
//!
//! What the PIN vault holds is the store key alone. In the one-key form that
//! key is also the identity root, so whoever opens the vault's copy derives
//! the person's identity key and can vouch for a device of their own under an
//! unchanged security code. In the two-key form the identity root is 32 bytes
//! of its own: the store key opens the store and nothing else, a box carries
//! the whole key so a linked device holds the root too, and a device that
//! restores from the PIN mints a new root, which every peer sees as a
//! security-code change.

#![cfg(all(feature = "test-forgery", feature = "fixture"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use peachy_mls_core::account_store::{
    account_key_accept_hybrid, account_key_open, account_key_seal, account_key_seal_hybrid,
    account_store_key, note_open_signed, note_seal_signed, store_open, store_seal,
    ACCOUNT_KEYS_BOX_BYTES, ACCOUNT_KEYS_BOX_HYBRID_BYTES, ACCOUNT_KEY_BOX_BYTES,
    ACCOUNT_KEY_BOX_HYBRID_BYTES,
};
use peachy_mls_core::device_link::device_link_kem_public_key;
use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::{
    account_identity_public_key, account_identity_root, sign_account_device,
    sign_device_revocation, stamps::stamp_public_key, verify_account_device, Client, ClientConfig,
    DenyReason, Error, FixedClock, PeachyStorage,
};
use support::{client, device_seed, issuer, RemoveLeaf, DAY, HOUR, NOW};

const GROUP: &[u8] = b"33333333-3333-4333-8333-333333333333";
const STORE_KEY: [u8; 32] = [0xa1; 32];
const ROOT: [u8; 32] = [0xb1; 32];
const NEW_ROOT: [u8; 32] = [0xb2; 32];
const DEVICE_ID: &str = "00000000-0000-4000-8000-000000000044";
const NEW_SEED: [u8; 32] = [0x04; 32];
const NEW_LINK_SEED: [u8; 32] = [0x14; 32];
const PHONE_SEED: [u8; 32] = [0x11; 32];

fn two_key(store: [u8; 32], root: [u8; 32]) -> Vec<u8> {
    [store, root].concat()
}

fn public(seed: &[u8; 32]) -> [u8; 32] {
    device_key_pair(seed).1
}

#[test]
fn the_store_key_opens_the_store_and_derives_no_identity() {
    let held = two_key(STORE_KEY, ROOT);
    assert_eq!(account_store_key(&held).unwrap(), &STORE_KEY[..]);
    assert_eq!(account_identity_root(&held).unwrap(), &ROOT[..]);
    assert_eq!(account_store_key(&STORE_KEY).unwrap(), &STORE_KEY[..]);
    assert_eq!(account_identity_root(&STORE_KEY).unwrap(), &STORE_KEY[..]);

    // The store moves with the store key alone: either form seals for the other.
    let id = [0x22; 16];
    let sealed = store_seal(&held, &id, b"labels").unwrap();
    assert_eq!(store_open(&STORE_KEY, &id, &sealed).unwrap(), b"labels");
    let sealed = store_seal(&STORE_KEY, &id, b"blocks").unwrap();
    assert_eq!(store_open(&held, &id, &sealed).unwrap(), b"blocks");
    let note =
        note_seal_signed(&held, &id, b"hi", "phone", 1_790_000_000_000, &PHONE_SEED).unwrap();
    assert_eq!(
        note_open_signed(
            &STORE_KEY,
            &id,
            &note,
            "phone",
            &public(&PHONE_SEED),
            1_790_000_000_000
        )
        .unwrap(),
        b"hi"
    );

    // The identity is the root's, and the store key's own derivation (what a
    // holder of the vault's copy computes) is some other key.
    let identity = account_identity_public_key(&held).unwrap();
    assert_eq!(identity, account_identity_public_key(&ROOT).unwrap());
    assert_ne!(identity, account_identity_public_key(&STORE_KEY).unwrap());
    let device = public(&NEW_SEED);
    let by_vault_copy = sign_account_device(&STORE_KEY, &device).unwrap();
    assert!(!verify_account_device(&identity, &device, &by_vault_copy));
    assert!(verify_account_device(
        &identity,
        &device,
        &sign_account_device(&held, &device).unwrap()
    ));
    // A revocation is the identity's too.
    assert_eq!(
        sign_device_revocation(&held, &device).unwrap(),
        sign_device_revocation(&ROOT, &device).unwrap()
    );

    // Stamps follow the store key, so a restore (same store key, new root)
    // keeps every stamp key an admin's handle names.
    assert_eq!(
        stamp_public_key(&held, GROUP).unwrap(),
        stamp_public_key(&two_key(STORE_KEY, NEW_ROOT), GROUP).unwrap()
    );
    assert_eq!(
        stamp_public_key(&held, GROUP).unwrap(),
        stamp_public_key(&STORE_KEY, GROUP).unwrap()
    );

    for bad in [31usize, 33, 63, 65] {
        assert!(account_store_key(&vec![1u8; bad]).is_err(), "{bad}");
        assert!(
            account_identity_public_key(&vec![1u8; bad]).is_err(),
            "{bad}"
        );
        assert!(store_seal(&vec![1u8; bad], &id, b"x").is_err(), "{bad}");
    }
}

#[test]
fn a_box_carries_the_whole_held_key() {
    let held = two_key(STORE_KEY, ROOT);
    let plain = account_key_seal(&PHONE_SEED, &public(&NEW_SEED), DEVICE_ID, &held).unwrap();
    assert_eq!(plain.len(), ACCOUNT_KEYS_BOX_BYTES);
    assert_eq!(
        account_key_open(&NEW_SEED, &public(&PHONE_SEED), DEVICE_ID, &plain).unwrap(),
        held
    );

    let link_key = device_link_kem_public_key(&NEW_LINK_SEED).unwrap();
    let hybrid =
        account_key_seal_hybrid(&PHONE_SEED, &public(&NEW_SEED), &link_key, DEVICE_ID, &held)
            .unwrap();
    assert_eq!(hybrid.len(), ACCOUNT_KEYS_BOX_HYBRID_BYTES);
    let opened = account_key_accept_hybrid(
        &NEW_SEED,
        &public(&PHONE_SEED),
        DEVICE_ID,
        &hybrid,
        &NEW_LINK_SEED,
        &public(&PHONE_SEED),
        false,
    )
    .unwrap();
    assert_eq!(opened, held);

    // The one-key form is unchanged, byte for byte in length.
    let one = account_key_seal_hybrid(
        &PHONE_SEED,
        &public(&NEW_SEED),
        &link_key,
        DEVICE_ID,
        &STORE_KEY,
    )
    .unwrap();
    assert_eq!(one.len(), ACCOUNT_KEY_BOX_HYBRID_BYTES);
    assert_eq!(
        account_key_seal(&PHONE_SEED, &public(&NEW_SEED), DEVICE_ID, &STORE_KEY)
            .unwrap()
            .len(),
        ACCOUNT_KEY_BOX_BYTES
    );

    // Neither size cut or grown by a byte is a box.
    for wrong in [
        &hybrid[..hybrid.len() - 1],
        &[hybrid.as_slice(), &[0]].concat()[..],
    ] {
        assert!(account_key_accept_hybrid(
            &NEW_SEED,
            &public(&PHONE_SEED),
            DEVICE_ID,
            wrong,
            &NEW_LINK_SEED,
            &public(&PHONE_SEED),
            false,
        )
        .is_err());
    }
    assert!(account_key_seal(&PHONE_SEED, &public(&NEW_SEED), DEVICE_ID, &[1u8; 48]).is_err());
}

fn certified(server: &TestIssuer, tag: u8, actor: &str, device: &str, held: &[u8]) -> Client {
    let seed = device_seed(tag);
    let (_, public) = device_key_pair(&seed);
    let token = server
        .issue_for_account(
            actor,
            device,
            &public,
            Some(held),
            NOW - HOUR,
            NOW + 30 * DAY,
        )
        .expect("mint");
    let mut config = ClientConfig::new(token, seed, server.trusted_keys().expect("keys"))
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(account_identity_public_key(held).expect("derive")));
    config.clock = Some(Box::new(FixedClock(NOW)));
    Client::new(config).expect("client")
}

#[test]
fn the_client_takes_the_two_key_form_and_checks_its_root() {
    let server = issuer();
    let held = two_key(STORE_KEY, ROOT);
    let mut ada = certified(&server, 7, "actor-ada", "device-ada-two", &held);
    ada.set_account_key(&held)
        .expect("the key it is certified under");
    // The store key alone derives another identity: refused, as any key
    // this device is not certified under.
    assert!(ada.set_account_key(&STORE_KEY).is_err());
    assert!(ada.set_account_key(&two_key(STORE_KEY, NEW_ROOT)).is_err());
    assert!(ada.set_account_key(&[0xb1; 48]).is_err());
}

#[test]
fn a_restore_under_a_new_root_is_a_security_code_change_and_reseats() {
    // Ada's phone holds the two-key form; she loses it, restores the store
    // key from the PIN on a new phone, and mints a new root. Bo's device sees
    // her new device under a new account key: refused beside her old leaf,
    // seated once the old leaf is gone, and reported as a code change.
    let server = issuer();
    let mut ada = certified(
        &server,
        1,
        "actor-ada",
        "device-ada-phone",
        &two_key(STORE_KEY, ROOT),
    );
    let mut bo = client(&server, 2, "actor-bo", "device-bo-phone");
    ada.create_group(GROUP).unwrap();
    let kp = bo.generate_key_package().unwrap();
    let bundle = ada.add_member(GROUP, &kp).unwrap();
    ada.merge_pending_commit(GROUP).unwrap();
    bo.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
    assert!(bo.observe_account_keys(GROUP).unwrap().is_empty());

    let mut restored = certified(
        &server,
        5,
        "actor-ada",
        "device-ada-restored",
        &two_key(STORE_KEY, NEW_ROOT),
    );
    let key_package = restored.generate_key_package().unwrap();
    match bo.add_member(GROUP, &key_package) {
        Err(Error::PolicyRefused(reason)) => assert_eq!(reason, DenyReason::AccountKeyConflict),
        other => panic!("expected the account key conflict, got {other:?}"),
    }
    let old_leaf = bo.leaf_of_device(GROUP, "device-ada-phone").unwrap();
    let removal = bo.remove_leaf(GROUP, old_leaf).unwrap();
    bo.merge_pending_commit(GROUP).unwrap();
    ada.process_commit(GROUP, &removal.commit).unwrap();
    let bundle = bo.add_member(GROUP, &key_package).unwrap();
    bo.merge_pending_commit(GROUP).unwrap();
    restored
        .join_from_welcome(&bundle.welcome.unwrap())
        .unwrap();
    assert_eq!(
        bo.observe_account_keys(GROUP).unwrap(),
        vec!["actor-ada".to_owned()]
    );
}

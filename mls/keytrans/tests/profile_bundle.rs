// SPDX-License-Identifier: MIT
//! The transparency proof bundle, end to end: a log holding an account
//! value, a device's bundle made from the log's proof, and a receiver
//! checking it against its own view.

#![cfg(feature = "prover")]

mod verify_support;

use peachy_keytrans::profile::proof_bundle::{
    verify_bundle, BundleAction, BundleError, DeviceClaim, DeviceProof, ProofBundle, BUNDLE_FORMAT,
    MAX_BUNDLE_BYTES,
};
use peachy_keytrans::profile::rpc::{KtAnswer, KtQuery, KtRequest, KtResponse, ProofRequest};
use peachy_keytrans::profile::rpc::{KtGate, ProofUpdateRequest};
use peachy_keytrans::profile::{AccountValue, DeviceEntry, DeviceSet, Label};
use peachy_keytrans::verify::{ClientState, Verifier};
use verify_support::{synced, ToyLog};

const ACTOR: [u8; 16] = [7; 16];
const ACCOUNT_KEY: [u8; 32] = [0xaa; 32];

fn entry(i: u8) -> DeviceEntry {
    DeviceEntry {
        device_id: format!("device-{i}").into_bytes(),
        device_key: [i; 32],
        account_sig: [0x40 + i; 64],
    }
}

fn set(n: u8) -> DeviceSet {
    DeviceSet::new((1..=n).map(entry).collect()).unwrap()
}

fn value(key: [u8; 32], set: &DeviceSet) -> Vec<u8> {
    AccountValue::Live {
        account_identity_key: key,
        device_set_root: set.root(),
    }
    .to_bytes()
}

fn label() -> Vec<u8> {
    Label::account(ACTOR).to_bytes().unwrap()
}

fn claim(id: &[u8], i: u8) -> DeviceClaim<'_> {
    DeviceClaim {
        actor_id: ACTOR,
        account_identity_key: ACCOUNT_KEY,
        device_id: id,
        device_key: [i; 32],
    }
}

fn yes(_: &[u8; 32], _: &[u8; 32], _: &[u8; 64]) -> bool {
    true
}

/// A log whose account label holds `set(devices)`, and a receiver synced to
/// it.
fn world(seed: u8, devices: u8) -> (ToyLog, Verifier, ClientState, DeviceSet) {
    let mut log = ToyLog::new(seed, 1);
    let s = set(devices);
    log.append(&[(label().as_slice(), value(ACCOUNT_KEY, &s).as_slice())]);
    log.idle(20);
    let (verifier, state) = synced(&mut log);
    (log, verifier, state, s)
}

fn bundle_for(log: &mut ToyLog, state: &ClientState, s: &DeviceSet, i: u8) -> ProofBundle {
    let d = state.distinguished.last().unwrap().position;
    let credential = log.credential(&label(), d);
    let device = DeviceProof::for_device(s, &[i; 32]).unwrap().unwrap();
    ProofBundle::new(credential, device)
}

#[test]
fn a_standard_bundle_verifies_offline_and_round_trips() {
    let (mut log, verifier, state, s) = world(41, 3);
    let bundle = bundle_for(&mut log, &state, &s, 2);
    assert!(bundle.is_standard());
    let bytes = bundle.to_bytes().unwrap();
    assert!(bytes.len() <= MAX_BUNDLE_BYTES);
    assert_eq!(&bytes[..5], &[0, 0, 0, 1, BUNDLE_FORMAT]);
    let read = ProofBundle::from_bytes(&bytes).unwrap();
    assert_eq!(read, bundle);

    let before = state.clone();
    let got = verify_bundle(&verifier, &state, &read, &claim(b"device-2", 2), yes).unwrap();
    assert_eq!(state, before, "a bundle changes no state");
    assert_eq!(got.version, 0);
    assert_eq!(got.account_identity_key, ACCOUNT_KEY);
    assert_eq!(got.device_set_root, s.root());
    assert!(got.pending.is_none());

    // The certificate check sees the logged key and the entry's own fields.
    let seen = |k: &[u8; 32], d: &[u8; 32], sig: &[u8; 64]| {
        *k == ACCOUNT_KEY && *d == [2; 32] && *sig == [0x42; 64]
    };
    verify_bundle(&verifier, &state, &read, &claim(b"device-2", 2), seen).unwrap();
}

#[test]
fn a_provisional_bundle_verifies_and_names_what_completes_it() {
    let (mut log, verifier, mut state, _) = world(42, 2);
    // A device is added after the receiver's newest distinguished entry.
    let s = set(3);
    log.append(&[(label().as_slice(), value(ACCOUNT_KEY, &s).as_slice())]);
    let bundle = bundle_for(&mut log, &state, &s, 3);
    assert!(!bundle.is_standard());
    let bytes = bundle.to_bytes().unwrap();
    let read = ProofBundle::from_bytes(&bytes).unwrap();
    let got = verify_bundle(&verifier, &state, &read, &claim(b"device-3", 3), yes).unwrap();
    assert_eq!(got.version, 1);
    let pending = got.pending.unwrap();

    // The request for its update names the label, version and tree size.
    let ask = ProofUpdateRequest::for_pending(&pending);
    assert_eq!(
        (ask.label.as_slice(), ask.version, ask.tree_size),
        (label().as_slice(), 1, pending.tree_size)
    );

    // Once a distinguished entry covers the version, a fresh standard bundle
    // replaces the provisional one.
    log.idle(12);
    let request = state.distinguished_request();
    let response = log.distinguished(&request);
    verifier
        .verify_distinguished(&mut state, &request, &response, log.now())
        .unwrap();
    let fresh = bundle_for(&mut log, &state, &s, 3);
    assert!(fresh.is_standard());
    let got = verify_bundle(&verifier, &state, &fresh, &claim(b"device-3", 3), yes).unwrap();
    assert_eq!(got.version, 1);
    assert!(got.pending.is_none());
}

#[test]
fn a_bundle_that_does_not_verify_is_missing_not_a_verdict() {
    let (mut log, verifier, state, s) = world(43, 3);
    let bundle = bundle_for(&mut log, &state, &s, 2);
    let c = claim(b"device-2", 2);

    // For another actor.
    let other = DeviceClaim {
        actor_id: [8; 16],
        ..c
    };
    let err = verify_bundle(&verifier, &state, &bundle, &other, yes).unwrap_err();
    assert_eq!(err, BundleError::WrongAccount);
    assert_eq!(err.action(), BundleAction::Missing);

    // A changed value: the commitment no longer opens.
    let mut bad = bundle.clone();
    bad.credential.value.value = value([0xab; 32], &s);
    let err = verify_bundle(&verifier, &state, &bad, &c, yes).unwrap_err();
    assert!(matches!(err, BundleError::Verify(_)), "{err:?}");
    assert_eq!(err.action(), BundleAction::Missing);

    // Another device's proof under this device's claim, and a bent path.
    let mut bad = bundle.clone();
    bad.device = DeviceProof::for_device(&s, &[1; 32]).unwrap().unwrap();
    let err = verify_bundle(&verifier, &state, &bad, &c, yes).unwrap_err();
    assert_eq!(err, BundleError::WrongDevice);
    let mut bad = bundle.clone();
    bad.device.path[0][0] ^= 1;
    let err = verify_bundle(&verifier, &state, &bad, &c, yes).unwrap_err();
    assert_eq!(err, BundleError::DeviceNotInSet);
    assert_eq!(err.action(), BundleAction::Missing);

    // An anchor the receiver does not hold: refresh heads, then retry.
    let mut bad = bundle.clone();
    bad.credential.position += 1;
    let err = verify_bundle(&verifier, &state, &bad, &c, yes).unwrap_err();
    assert_eq!(err.action(), BundleAction::NeedDistinguished);

    // A configuration version or format this build does not carry.
    let mut bad = bundle.clone();
    bad.config_version = 2;
    let err = verify_bundle(&verifier, &state, &bad, &c, yes).unwrap_err();
    assert_eq!(err, BundleError::UnsupportedConfig { version: 2 });
    assert_eq!(err.action(), BundleAction::Missing);
    let mut bytes = bundle.to_bytes().unwrap();
    bytes[3] = 2;
    assert_eq!(
        ProofBundle::from_bytes(&bytes).unwrap_err(),
        BundleError::UnsupportedConfig { version: 2 }
    );
    let mut bytes = bundle.to_bytes().unwrap();
    bytes[4] = 2;
    assert_eq!(
        ProofBundle::from_bytes(&bytes).unwrap_err(),
        BundleError::UnsupportedFormat { format: 2 }
    );
    let mut bad = bundle.clone();
    bad.format = 2;
    assert_eq!(
        verify_bundle(&verifier, &state, &bad, &c, yes).unwrap_err(),
        BundleError::UnsupportedFormat { format: 2 }
    );

    // Truncated anywhere, a trailing byte, and past the bound.
    let bytes = bundle.to_bytes().unwrap();
    for n in 0..bytes.len() {
        assert!(ProofBundle::from_bytes(&bytes[..n]).is_err(), "prefix {n}");
    }
    let mut long = bytes.clone();
    long.push(0);
    assert!(ProofBundle::from_bytes(&long).is_err());
    assert!(ProofBundle::from_bytes(&vec![0; MAX_BUNDLE_BYTES + 1]).is_err());
}

#[test]
fn a_verified_bundle_for_another_key_is_not_in_the_log() {
    let (mut log, verifier, state, s) = world(44, 3);
    let bundle = bundle_for(&mut log, &state, &s, 2);
    let c = claim(b"device-2", 2);

    // The device presents an account key the log does not hold.
    let minted = DeviceClaim {
        account_identity_key: [0xab; 32],
        ..c
    };
    let err = verify_bundle(&verifier, &state, &bundle, &minted, yes).unwrap_err();
    assert_eq!(err, BundleError::AccountKeyMismatch);
    assert_eq!(err.action(), BundleAction::NotInLog);

    // The logged entry was not signed by the logged account key.
    let err = verify_bundle(&verifier, &state, &bundle, &c, |_, _, _| false).unwrap_err();
    assert_eq!(err, BundleError::BadAccountSignature);
    assert_eq!(err.action(), BundleAction::NotInLog);

    // The account was closed.
    let mut log = ToyLog::new(45, 1);
    log.append(&[(label().as_slice(), value(ACCOUNT_KEY, &s).as_slice())]);
    log.append(&[(
        label().as_slice(),
        AccountValue::Closed.to_bytes().as_slice(),
    )]);
    log.idle(20);
    let (verifier, state) = synced(&mut log);
    let closed = bundle_for(&mut log, &state, &s, 2);
    let err = verify_bundle(&verifier, &state, &closed, &c, yes).unwrap_err();
    assert_eq!(err, BundleError::Closed);
    assert_eq!(err.action(), BundleAction::NotInLog);
}

#[test]
fn the_proof_rpc_answer_is_the_bundle() {
    let (mut log, verifier, state, s) = world(46, 4);
    let d = state.distinguished.last().unwrap().position;
    let request = KtRequest::new(
        KtQuery::Proof {
            request: ProofRequest {
                label: label(),
                position: d,
                device_key: [4; 32],
            },
        },
        KtGate::AccountKey {
            account_identity_key: ACCOUNT_KEY,
        },
    );
    let request = KtRequest::from_bytes(&request.to_bytes().unwrap()).unwrap();
    // The log's side.
    let answer = KtAnswer::Proof {
        credential: log.credential(&label(), d),
        device: DeviceProof::for_device(&s, &[4; 32]).unwrap(),
    };
    let bytes = KtResponse::ok(answer).to_bytes().unwrap();
    // The device's side.
    let response = KtResponse::from_bytes(&bytes, &request).unwrap();
    let peachy_keytrans::profile::rpc::KtOutcome::Ok(answer) = response.outcome else {
        panic!("not ok");
    };
    let bundle = answer.into_bundle().unwrap();
    verify_bundle(&verifier, &state, &bundle, &claim(b"device-4", 4), yes).unwrap();
}

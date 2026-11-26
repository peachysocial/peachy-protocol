// SPDX-License-Identifier: MIT
//! A sibling learned from the device list (`own_devices.rs` §Which keys this
//! device trusts, `vouch_own_device_key`).
//!
//! The case: a person's phone linked both their Mac and a browser. The
//! browser comes back from a long sleep behind the head in every group, asks
//! back in, and the Mac answers each seat ask. The browser never seated the
//! Mac itself, and saw it seated only by contacts, so without this the Mac is
//! on no chain there, and every group draws "A device that isn't one of yours
//! added this device back to the chat" about the person's own Mac.
//!
//! The device list carries the approval the phone made for the Mac. Checked
//! under the phone's key, which the browser holds as its own approver, it is
//! the evidence the seat check records for a key package. Recorded from the
//! list's row, the Mac's Welcome is one of the browser's own; an approval no
//! chain key made still vouches for nothing.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::{
    generate_account_key, sign_device_approval, Client, ClientConfig, FixedClock, OwnDeviceVerdict,
    PeachyStorage,
};
use support::{device_seed, issuer, DAY, HOUR, NOW};

const G: &[u8] = b"66666666-6666-4666-8666-666666666666";

const PHONE: &str = "device-ada-phone";
const MAC: &str = "device-ada-mac";
const BROWSER: &str = "device-ada-browser";

fn public(tag: u8) -> [u8; 32] {
    device_key_pair(&device_seed(tag)).1
}

fn certified(server: &TestIssuer, tag: u8, actor: &str, device: &str, account: &[u8]) -> Client {
    let seed = device_seed(tag);
    let (_, public) = device_key_pair(&seed);
    let token = server
        .issue_for_account(
            actor,
            device,
            &public,
            Some(account),
            NOW - HOUR,
            NOW + 30 * DAY,
        )
        .expect("mint");
    let mut config = ClientConfig::new(token, seed, server.trusted_keys().expect("keys"))
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(
            peachy_mls_core::account_identity_public_key(account).expect("derive"),
        ));
    config.clock = Some(Box::new(FixedClock(NOW)));
    Client::new(config).expect("client")
}

fn add(adder: &mut Client, joiner: &mut Client, group: &[u8]) -> Vec<u8> {
    let key_package = joiner.generate_key_package().expect("key package");
    let bundle = adder.add_member(group, &key_package).expect("add");
    adder.merge_pending_commit(group).expect("merge");
    support::join_at_head(
        joiner,
        &bundle.welcome.expect("welcome"),
        support::head_of(adder, group),
    )
    .expect("join");
    bundle.commit
}

/// Bo's group G holds Ada's browser and Mac, both linked by her phone, each
/// seated by Bo. Answers (mac, browser, bo).
fn one_persons_devices() -> (Client, Client, Client) {
    let server = issuer();
    let ada = generate_account_key().unwrap();
    let mut mac = certified(&server, 2, "actor-ada", MAC, &ada);
    let mut browser = certified(&server, 3, "actor-ada", BROWSER, &ada);
    let mut bo = certified(
        &server,
        4,
        "actor-bo",
        "device-bo",
        &generate_account_key().unwrap(),
    );
    mac.remember_own_approver(PHONE, &public(1)).unwrap();
    browser.remember_own_approver(PHONE, &public(1)).unwrap();
    bo.create_group(G).unwrap();
    add(&mut bo, &mut browser, G);
    let c = add(&mut bo, &mut mac, G);
    browser.process_commit(G, &c).unwrap();
    (mac, browser, bo)
}

/// The browser forgets G and the Mac seats it again, as it answers a seat
/// ask. Answers whether the report drew the Mac as untrusted.
fn mac_reseats_browser(mac: &mut Client, browser: &mut Client, bo: &mut Client) -> bool {
    browser.forget_group(G).unwrap();
    let leaf = mac.leaf_of_device(G, BROWSER).unwrap();
    let bundle = mac
        .replace_member(G, leaf, &browser.generate_key_package().unwrap())
        .unwrap();
    mac.merge_pending_commit(G).unwrap();
    bo.process_commit(G, &bundle.commit).unwrap();
    assert_eq!(
        browser.join_from_welcome(&bundle.welcome.unwrap()).unwrap(),
        G
    );
    let report = browser.take_rejoin_report(G).unwrap().expect("a report");
    assert_eq!(report.readded_by_device, MAC);
    report.readded_by_untrusted
}

#[test]
fn a_sibling_seen_only_in_a_tree_draws_the_untrusted_line() {
    let (mut mac, mut browser, mut bo) = one_persons_devices();
    assert!(mac_reseats_browser(&mut mac, &mut browser, &mut bo));
}

#[test]
fn a_sibling_whose_listed_approval_verifies_is_one_of_this_devices_own() {
    let (mut mac, mut browser, mut bo) = one_persons_devices();
    let approval = sign_device_approval(&device_seed(1), MAC, &public(2)).unwrap();
    // Reading the row records nothing.
    assert_eq!(
        browser.check_own_device_key(MAC, &public(2), PHONE, &approval),
        OwnDeviceVerdict::Approved
    );
    assert_eq!(
        browser.vouch_own_device_key(MAC, &public(2), PHONE, &approval),
        OwnDeviceVerdict::Approved
    );
    assert_eq!(
        browser.check_own_device_key(MAC, &public(2), "", &[]),
        OwnDeviceVerdict::Known
    );
    assert_eq!(
        browser.vouch_own_device_key(MAC, &public(2), PHONE, &approval),
        OwnDeviceVerdict::Known
    );
    assert!(!mac_reseats_browser(&mut mac, &mut browser, &mut bo));
}

#[test]
fn an_approval_no_chain_key_made_vouches_for_nothing() {
    let (mut mac, mut browser, mut bo) = one_persons_devices();
    // Signed by a key the browser never took as its approver, under the
    // phone's id: the server's word, not the phone's.
    let forged = sign_device_approval(&device_seed(9), MAC, &public(2)).unwrap();
    assert_eq!(
        browser.vouch_own_device_key(MAC, &public(2), PHONE, &forged),
        OwnDeviceVerdict::BadApproval
    );
    // Named by a device the browser does not trust at all.
    let by_stranger = sign_device_approval(&device_seed(9), MAC, &public(2)).unwrap();
    assert_eq!(
        browser.vouch_own_device_key(MAC, &public(2), "device-ada-stranger", &by_stranger),
        OwnDeviceVerdict::Unanchored
    );
    // The phone's approval of another key under the Mac's id.
    let other_key = sign_device_approval(&device_seed(1), MAC, &public(8)).unwrap();
    assert_eq!(
        browser.vouch_own_device_key(MAC, &public(2), PHONE, &other_key),
        OwnDeviceVerdict::BadApproval
    );
    assert!(mac_reseats_browser(&mut mac, &mut browser, &mut bo));
}

#[test]
fn a_forgotten_sibling_is_never_vouched_from_the_list() {
    let (mut mac, mut browser, mut bo) = one_persons_devices();
    assert!(browser.forget_own_device_with_key(MAC, &public(2)).unwrap());
    let approval = sign_device_approval(&device_seed(1), MAC, &public(2)).unwrap();
    assert_eq!(
        browser.vouch_own_device_key(MAC, &public(2), PHONE, &approval),
        OwnDeviceVerdict::Unanchored
    );
    // Its Welcome is refused outright, as before.
    browser.forget_group(G).unwrap();
    let leaf = mac.leaf_of_device(G, BROWSER).unwrap();
    let bundle = mac
        .replace_member(G, leaf, &browser.generate_key_package().unwrap())
        .unwrap();
    mac.merge_pending_commit(G).unwrap();
    bo.process_commit(G, &bundle.commit).unwrap();
    assert!(browser.join_from_welcome(&bundle.welcome.unwrap()).is_err());
}

/// The chain grows through the list one approval at a time: a browser the
/// Mac linked is vouched once the Mac is.
#[test]
fn the_list_vouches_in_approval_order() {
    let (_mac, mut browser, _bo) = one_persons_devices();
    let by_mac = sign_device_approval(&device_seed(2), "device-ada-tablet", &public(5)).unwrap();
    assert_eq!(
        browser.vouch_own_device_key("device-ada-tablet", &public(5), MAC, &by_mac),
        OwnDeviceVerdict::Unanchored
    );
    let approval = sign_device_approval(&device_seed(1), MAC, &public(2)).unwrap();
    assert_eq!(
        browser.vouch_own_device_key(MAC, &public(2), PHONE, &approval),
        OwnDeviceVerdict::Approved
    );
    assert_eq!(
        browser.vouch_own_device_key("device-ada-tablet", &public(5), MAC, &by_mac),
        OwnDeviceVerdict::Approved
    );
}

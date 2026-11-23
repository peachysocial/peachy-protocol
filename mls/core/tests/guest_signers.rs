// SPDX-License-Identifier: MIT
//! WHO PROVES A GUEST ORDER'S SIGNER (docs/sealed-messages.md
//! §Guest orders, step 5b): `guest_sign`'s `signers` call, the only place a
//! device decides that a signer certificate's identity key is the named
//! person's. It is proven by this device's own account key, a current pin
//! (under `Require`, only one that is itself proven), or, for a person this
//! device has never pinned, a key transparency search it made within the
//! day, and by nothing else: a proof bundle never proves, a retired pin and a
//! closed log value never prove, the log never proves another key for a
//! person this device pinned (nor a key they moved away from), a wire that
//! fails its signatures adds nothing, and a search is asked only for a pair
//! the log could prove, never with key transparency off.

#![cfg(all(feature = "development-keys", feature = "test-issuer"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod kt_support;
mod support;

use kt_support::{account_key, device_key, entry, head, json, set, KtLog};
use peachy_keytrans::profile::DeviceEntry;
use peachy_mls_core::guest_orders::{sign_guest_order, GuestKind, GuestOrderBody, SignerCert};
use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::keytrans::{KtMode, KT_DEVELOPMENT};
use peachy_mls_core::stamps::{stamp_signing_key, StampEntry};
use peachy_mls_core::{account_identity_public_key, Client, ClientConfig, PeachyStorage};
use serde_json::{json, Value};
use support::{client, device_seed, issuer, DAY, NOW};

const G: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-00000000d1d1";
const G2: &[u8] = b"7b0c2d1e-4f5a-4b6c-8d7e-00000000d2d2";
const GG: &str = "66000000-0000-4000-8000-000000000002";
const SHARED: &str = "50000000-0000-4000-8000-000000000001";
const GUEST: &str = "0c000000-0000-4000-8000-000000000002";
const ADA: &str = "aaaaaaaa-0000-4000-8000-0000000000a1";
const BO: &str = "bbbbbbbb-0000-4000-8000-0000000000b2";
const CY: &str = "cccccccc-0000-4000-8000-0000000000c3";
/// Bo's account after he starts over.
const BO_NEW: [u8; 32] = [0x61; 32];

/// A guest order signed as `actor` with the stamp key of `stamp_account`
/// in [`GG`], its certificate made by `cert_account`'s identity key.
fn wire(actor: &str, stamp_account: &[u8], cert_account: &[u8]) -> String {
    let key = stamp_signing_key(stamp_account, GG.as_bytes()).unwrap();
    let public = key.verifying_key().to_bytes();
    let cert = SignerCert::sign(cert_account, GG, actor, &public).unwrap();
    let body = GuestOrderBody {
        o: "Z3Vlc3Qtb3JkZXItMDAwMQ".into(),
        at: u64::try_from(NOW).unwrap(),
        g: SHARED.into(),
        c: GUEST.into(),
        gg: GG.into(),
        kind: GuestKind::Leave,
    };
    let keys = vec![StampEntry {
        actor: actor.into(),
        key: public,
    }];
    sign_guest_order(&key, actor, body, keys, vec![], cert)
        .unwrap()
        .encode()
}

/// `actor`'s own wire, under the account key its test client holds.
fn own_wire(actor: &str) -> String {
    let account = TestIssuer::test_account_key(actor);
    wire(actor, &account, &account)
}

fn signers(c: &Client, wires: &[&String]) -> Value {
    json(
        &c.guest_sign(&json!({"call": "signers", "wires": wires}).to_string())
            .unwrap(),
    )
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn add(adder: &mut Client, joiner: &mut Client, group: &[u8]) {
    let kp = joiner.generate_key_package().unwrap();
    let bundle = adder.add_member(group, &kp).unwrap();
    adder.merge_pending_commit(group).unwrap();
    joiner.join_from_welcome(&bundle.welcome.unwrap()).unwrap();
}

/// A device of `actor` certified under `account`.
fn client_under(server: &TestIssuer, tag: u8, actor: &str, device: &str, account: &[u8]) -> Client {
    let (_, public) = device_key_pair(&device_seed(tag));
    let token = server
        .issue_for_account(
            actor,
            device,
            &public,
            Some(account),
            NOW - 120,
            NOW + 30 * DAY,
        )
        .unwrap();
    let held = account_identity_public_key(account).unwrap();
    let mut config = ClientConfig::new(token, device_seed(tag), server.trusted_keys().unwrap())
        .with_storage(PeachyStorage::in_memory())
        .with_own_account_identity(Some(held));
    config.clock = Some(Box::new(support::TestClock));
    let mut c = Client::new(config).unwrap();
    c.set_account_key(account).unwrap();
    c
}

/// Ada's own account proves her own certificate, and nobody else's; a
/// signer she shares no group with is unproven, and with key transparency
/// off she asks no search for them.
#[test]
fn the_own_account_proves_itself_and_off_asks_nothing() {
    let server = issuer();
    let ada = client(&server, 1, ADA, "ada-phone");
    assert_eq!(ada.kt_mode(), KtMode::Off);
    let mine = own_wire(ADA);
    let bos = own_wire(BO);
    let out = signers(&ada, &[&mine, &bos]);
    assert_eq!(
        out,
        json!({"signerKeys": {ADA: [b64(&account_key(ADA))]}, "search": []})
    );
    // Ada's name on a certificate made by another identity key: unproven.
    let borrowed = wire(
        ADA,
        &TestIssuer::test_account_key(ADA),
        &TestIssuer::test_account_key(BO),
    );
    assert_eq!(signers(&ada, &[&borrowed])["signerKeys"], json!({}));
}

/// A current pin proves; once Bo starts over and his pin moves, the old key
/// (retired) proves nothing and the new one does.
#[test]
fn a_current_pin_proves_and_a_retired_one_never_does() {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    let mut bo = client(&server, 2, BO, "bo-phone");
    let old = own_wire(BO);
    assert_eq!(
        signers(&ada, &[&old])["signerKeys"],
        json!({}),
        "no pin yet"
    );
    ada.create_group(G).unwrap();
    add(&mut ada, &mut bo, G);
    ada.observe_account_keys(G).unwrap();
    assert_eq!(
        signers(&ada, &[&old])["signerKeys"],
        json!({BO: [b64(&account_key(BO))]})
    );

    let mut bo_new = client_under(&server, 6, BO, "bo-phone-2", &BO_NEW);
    ada.create_group(G2).unwrap();
    add(&mut ada, &mut bo_new, G2);
    assert_eq!(ada.observe_account_keys(G2).unwrap(), vec![BO]);
    let new = wire(BO, &BO_NEW, &BO_NEW);
    let new_ik = account_identity_public_key(&BO_NEW).unwrap();
    assert_eq!(
        signers(&ada, &[&old, &new]),
        json!({"signerKeys": {BO: [b64(&new_ik)]}, "search": []}),
        "the retired key proves nothing"
    );
}

/// With key transparency on, an unproven signer gets one search; a
/// verified answer for that key proves it, and a closed value never does.
/// A wire whose certificate doesn't verify adds nothing, not even a search.
#[test]
fn the_log_proves_a_verified_value_and_never_a_closed_one() {
    let mut log = KtLog::new();
    log.put_account(BO, account_key(BO), set(vec![entry(BO, 2, "bo-phone")]));
    log.put_account(CY, account_key(CY), set(vec![entry(CY, 3, "cy-phone")]));
    log.settle(60 * 60 * 1000);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);

    let bos = own_wire(BO);
    let cys = own_wire(CY);
    let pasted = {
        let mut o = peachy_mls_core::guest_orders::parse_guest_order(bos.as_bytes()).unwrap();
        o.cert = peachy_mls_core::guest_orders::parse_guest_order(cys.as_bytes())
            .unwrap()
            .cert;
        o.encode()
    };
    let out = signers(&ada, &[&bos, &cys, &pasted, &"nope".to_owned()]);
    assert_eq!(out["signerKeys"], json!({}));
    let search = out["search"].as_array().unwrap().clone();
    assert_eq!(
        search,
        vec![
            json!({"kind": "account", "actorId": BO, "accountKey": kt_support::hex(&account_key(BO))}),
            json!({"kind": "account", "actorId": CY, "accountKey": kt_support::hex(&account_key(CY))}),
        ],
        "one search per unproven pair, none for the pasted certificate"
    );

    // Bo's search verifies; Cy's account is closed before hers is asked.
    log.close_account(CY);
    log.settle(2 * 60 * 60 * 1000);
    head(&mut ada, &log);
    let outcomes: Vec<String> = search
        .iter()
        .map(|label| {
            let request = ada.kt_search_request(&label.to_string()).unwrap();
            let answer = log.answer(&request);
            json(&ada.kt_apply_search(&request, &answer).unwrap())["outcome"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(outcomes, vec!["verified", "not_in_log"]);
    let out = signers(&ada, &[&bos, &cys]);
    assert_eq!(out["signerKeys"], json!({BO: [b64(&account_key(BO))]}));
    assert_eq!(
        out["search"],
        json!([{"kind": "account", "actorId": CY, "accountKey": kt_support::hex(&account_key(CY))}])
    );

    // Off: the stored value is not read, and nothing is asked.
    ada.set_kt_mode(KtMode::Off, KT_DEVELOPMENT).unwrap();
    assert_eq!(
        signers(&ada, &[&bos, &cys]),
        json!({"signerKeys": {}, "search": []})
    );
}

/// Asks the log `label` for Ada and applies the answer: its outcome.
fn search(ada: &mut Client, log: &KtLog, label: &Value) -> String {
    let request = ada.kt_search_request(&label.to_string()).unwrap();
    let answer = log.answer(&request);
    json(&ada.kt_apply_search(&request, &answer).unwrap())["outcome"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn label(actor: &str, ik: &[u8; 32]) -> Value {
    json!({"kind": "account", "actorId": actor, "accountKey": kt_support::hex(ik)})
}

/// Bo's account under `account` in the log, its device certified by it.
fn put_bo(log: &mut KtLog, account: &[u8]) {
    let key = device_key(2);
    let e = DeviceEntry {
        device_id: b"bo-phone".to_vec(),
        device_key: key,
        account_sig: peachy_mls_core::sign_account_device(account, &key).unwrap(),
    };
    log.put_account(
        BO,
        account_identity_public_key(account).unwrap(),
        set(vec![e]),
    );
}

/// The log proves a key for a person this device never pinned; once it
/// pins Bo at his real key, a log value naming another key for him proves
/// nothing and names no search: the pin alone decides.
#[test]
fn a_pinned_person_is_never_proven_by_the_log_under_another_key() {
    let mut log = KtLog::new();
    put_bo(&mut log, &BO_NEW);
    log.settle(60 * 60 * 1000);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    let mut bo = client(&server, 2, BO, "bo-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);
    let borrowed = wire(BO, &BO_NEW, &BO_NEW);
    let ik_m = account_identity_public_key(&BO_NEW).unwrap();
    assert_eq!(
        signers(&ada, &[&borrowed]),
        json!({"signerKeys": {}, "search": [label(BO, &ik_m)]}),
        "never pinned: the log may prove him"
    );
    assert_eq!(search(&mut ada, &log, &label(BO, &ik_m)), "verified");
    assert_eq!(
        signers(&ada, &[&borrowed])["signerKeys"],
        json!({BO: [b64(&ik_m)]}),
        "the log proves a person this device never pinned"
    );

    ada.create_group(G).unwrap();
    add(&mut ada, &mut bo, G);
    ada.observe_account_keys(G).unwrap();
    let real = own_wire(BO);
    assert_eq!(
        signers(&ada, &[&borrowed, &real]),
        json!({"signerKeys": {BO: [b64(&account_key(BO))]}, "search": []}),
        "pinned: the log's other key proves nothing and is not searched"
    );
}

/// A member replays Bo's honest order with its certificate re-made under an
/// identity key she minted, naming Bo: the copy passes its signatures and
/// names a search for (Bo, her key), next to the honest copy's (Bo, his
/// key). Against a log that gates as production does, her search answers
/// `not_found` and stores nothing, so it proves nothing for either copy;
/// the honest copy is proven only by its own search, and her pair stays
/// unproven and searchable.
#[test]
fn a_recertified_copy_is_refused_by_the_gate_and_proves_nothing() {
    let real = TestIssuer::test_account_key(BO);
    let mut log = KtLog::new().gated();
    put_bo(&mut log, &real);
    log.settle(60 * 60 * 1000);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);

    let honest = own_wire(BO);
    let fresh = [0x7e; 32];
    let forged = wire(BO, &real, &fresh);
    let ik_fresh = account_identity_public_key(&fresh).unwrap();
    let ik_real = account_key(BO);
    let (f, h) = (label(BO, &ik_fresh), label(BO, &ik_real));

    let before = signers(&ada, &[&forged, &honest]);
    assert_eq!(before["signerKeys"], json!({}), "nothing proven yet");
    let asked = before["search"].as_array().unwrap();
    assert_eq!(asked.len(), 2, "{before}");
    assert!(asked.contains(&f) && asked.contains(&h), "{before}");

    assert_eq!(
        search(&mut ada, &log, &f),
        "not_found",
        "the gate shuts on a key the log never held for Bo"
    );
    assert_eq!(
        signers(&ada, &[&forged, &honest]),
        before,
        "the refused search stored nothing"
    );

    assert_eq!(search(&mut ada, &log, &h), "verified");
    let after = signers(&ada, &[&forged, &honest]);
    assert_eq!(
        after,
        json!({"signerKeys": {BO: [b64(&ik_real)]}, "search": [f]}),
        "only the honest copy's own search proves it"
    );
}

/// Bo starts over: the pin moves to his new key and the old one is retired.
/// A log record still holding the old key proves it no more.
#[test]
fn a_retired_key_is_never_proven_by_a_stale_log_record() {
    let mut log = KtLog::new();
    log.put_account(BO, account_key(BO), set(vec![entry(BO, 2, "bo-phone")]));
    log.settle(60 * 60 * 1000);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    let mut bo = client(&server, 2, BO, "bo-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);
    assert_eq!(
        search(&mut ada, &log, &label(BO, &account_key(BO))),
        "verified"
    );
    let old = own_wire(BO);
    ada.create_group(G).unwrap();
    add(&mut ada, &mut bo, G);
    ada.observe_account_keys(G).unwrap();
    let mut bo_new = client_under(&server, 6, BO, "bo-phone-2", &BO_NEW);
    ada.create_group(G2).unwrap();
    add(&mut ada, &mut bo_new, G2);
    assert_eq!(ada.observe_account_keys(G2).unwrap(), vec![BO]);
    let new = wire(BO, &BO_NEW, &BO_NEW);
    let new_ik = account_identity_public_key(&BO_NEW).unwrap();
    assert_eq!(
        signers(&ada, &[&old, &new]),
        json!({"signerKeys": {BO: [b64(&new_ik)]}, "search": []}),
        "the stale record's retired key proves nothing"
    );
}

/// This device's own name on a certificate made by another identity key
/// is never proven, and never searched: it knows its own key.
#[test]
fn the_own_name_under_another_key_is_never_searched() {
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    let borrowed = wire(
        ADA,
        &TestIssuer::test_account_key(ADA),
        &TestIssuer::test_account_key(BO),
    );
    assert_eq!(
        signers(&ada, &[&borrowed]),
        json!({"signerKeys": {}, "search": []})
    );
}

/// The door reads what it is given and refuses what it can't.
#[test]
fn the_signers_door_reads_its_input() {
    let server = issuer();
    let ada = client(&server, 1, ADA, "ada-phone");
    assert_eq!(signers(&ada, &[]), json!({"signerKeys": {}, "search": []}));
    assert_eq!(
        json(&ada.guest_sign(r#"{"call":"signers"}"#).unwrap()),
        json!({"signerKeys": {}, "search": []})
    );
    assert!(ada.guest_sign(r#"{"call":"signers","wires":"x"}"#).is_err());
}

/// One hour, in milliseconds.
const HOUR_MS: u64 = 3_600_000;

/// Bo's account key before and after he starts over, as the log holds it.
fn bo_ik(account: &[u8]) -> [u8; 32] {
    account_identity_public_key(account).unwrap()
}

/// A PIN restore moves Bo's account to a new key. His bundle from before it,
/// replayed to a host that has no pin for him, still verifies (it was the
/// greatest version at its anchor), but it proves nothing about who may give
/// orders: the old key is offered for a search, the search shows the new
/// key, and only the new key is proven.
#[test]
fn an_old_bundle_never_proves_a_replaced_signer() {
    let old_account = TestIssuer::test_account_key(BO);
    let mut log = KtLog::new().gated();
    put_bo(&mut log, &old_account);
    log.settle(HOUR_MS);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);
    let old = log.bundle(BO, device_key(2));
    // The restore.
    put_bo(&mut log, &BO_NEW);
    log.settle(0);
    head(&mut ada, &log);

    assert_eq!(
        json(&ada.kt_receive_proof(&old).unwrap())["outcome"],
        "verified",
        "the replay verifies"
    );
    let (ik_old, ik_new) = (bo_ik(&old_account), bo_ik(&BO_NEW));
    let lost = own_wire(BO);
    assert_eq!(
        signers(&ada, &[&lost]),
        json!({"signerKeys": {}, "search": [label(BO, &ik_old)]}),
        "a bundle proves no signer"
    );
    assert_eq!(search(&mut ada, &log, &label(BO, &ik_old)), "not_in_log");
    assert_eq!(signers(&ada, &[&lost])["signerKeys"], json!({}));
    let restored = wire(BO, &BO_NEW, &BO_NEW);
    assert_eq!(search(&mut ada, &log, &label(BO, &ik_new)), "verified");
    assert_eq!(
        signers(&ada, &[&lost, &restored])["signerKeys"],
        json!({BO: [b64(&ik_new)]}),
        "only the key the search found"
    );
}

/// A fixed-version search shows the value at that version, not that it is
/// the newest: answered for Bo's key from before his restore, on a host
/// with no record for him, it proves no signer, and the pair stays offered
/// for a search.
#[test]
fn a_fixed_version_search_never_proves_a_signer() {
    let old_account = TestIssuer::test_account_key(BO);
    let mut log = KtLog::new().gated();
    put_bo(&mut log, &old_account);
    put_bo(&mut log, &BO_NEW);
    log.settle(HOUR_MS);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);
    let ik_old = bo_ik(&old_account);
    let mut fixed = label(BO, &ik_old);
    fixed["version"] = json!(0);
    let request = ada.kt_search_request(&fixed.to_string()).unwrap();
    ada.kt_apply_search(&request, &log.answer(&request))
        .unwrap();
    let lost = own_wire(BO);
    assert_eq!(
        signers(&ada, &[&lost]),
        json!({"signerKeys": {}, "search": [label(BO, &ik_old)]}),
        "a fixed-version search proves no signer"
    );
}

/// A search proves an unpinned signer for a day from the head it answered
/// under; then the pair is offered again, and a bundle at the same version,
/// anchored before the search, does not prove it again.
#[test]
fn a_signer_search_lapses_and_is_offered_again() {
    let account = TestIssuer::test_account_key(BO);
    let mut log = KtLog::new().gated();
    put_bo(&mut log, &account);
    log.settle(HOUR_MS);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);
    let bundle = log.bundle(BO, device_key(2));
    let ik = bo_ik(&account);
    let w = own_wire(BO);
    let unproven = json!({"signerKeys": {}, "search": [label(BO, &ik)]});

    assert_eq!(
        json(&ada.kt_receive_proof(&bundle).unwrap())["outcome"],
        "verified"
    );
    assert_eq!(
        signers(&ada, &[&w]),
        unproven,
        "a bundle alone proves nothing"
    );
    assert_eq!(search(&mut ada, &log, &label(BO, &ik)), "verified");
    assert_eq!(signers(&ada, &[&w])["signerKeys"], json!({BO: [b64(&ik)]}));

    // The head the search answered under was an hour old; 22 more hours
    // keep it inside the day, two more pass it.
    support::advance_ms(22 * HOUR_MS);
    assert_eq!(signers(&ada, &[&w])["signerKeys"], json!({BO: [b64(&ik)]}));
    support::advance_ms(2 * HOUR_MS);
    assert_eq!(signers(&ada, &[&w]), unproven, "lapsed, and offered again");
    let _ = ada.kt_receive_proof(&bundle).unwrap();
    assert_eq!(
        signers(&ada, &[&w]),
        unproven,
        "an older bundle at the same version does not renew it"
    );
}

/// Under `Require`, a key pinned on first sight after this store first ran
/// `Require` proves an order's signer only when the pin is itself proven: a
/// search within the day, or the person's verified mark for that key. A
/// bundle never does. Until then the pair is offered for a search. In
/// `Compare` the pin proves, as before.
#[test]
fn under_require_a_pin_proves_only_once_it_is_proven() {
    let account = TestIssuer::test_account_key(BO);
    let mut log = KtLog::new().gated();
    put_bo(&mut log, &account);
    log.settle(HOUR_MS);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    let mut bo = client(&server, 2, BO, "bo-phone");
    ada.set_kt_mode(KtMode::Require, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);
    ada.create_group(G).unwrap();
    add(&mut ada, &mut bo, G);
    ada.observe_account_keys(G).unwrap();
    let ik = bo_ik(&account);
    let w = own_wire(BO);
    let unproven = json!({"signerKeys": {}, "search": [label(BO, &ik)]});
    let proven = json!({"signerKeys": {BO: [b64(&ik)]}, "search": []});
    assert_eq!(signers(&ada, &[&w]), unproven, "pinned after the mark");

    assert_eq!(
        json(
            &ada.kt_receive_proof(&log.bundle(BO, device_key(2)))
                .unwrap()
        )["outcome"],
        "verified"
    );
    assert_eq!(signers(&ada, &[&w]), unproven, "a bundle proves no pin");

    let marked = |c: &Client, key: &[u8; 32]| {
        json(
            &c.guest_sign(
                &json!({"call": "signers", "wires": [&w], "verified": {BO: kt_support::hex(key)}})
                    .to_string(),
            )
            .unwrap(),
        )
    };
    assert_eq!(marked(&ada, &ik), proven, "the person verified this key");
    assert_eq!(
        marked(&ada, &[9; 32]),
        unproven,
        "another key marked proves nothing"
    );
    assert_eq!(
        json(
            &ada.guest_sign(
                &json!({"call": "signers", "wires": [&w], "verified": "nope"}).to_string()
            )
            .unwrap()
        ),
        unproven,
        "a malformed map reads as empty"
    );

    assert_eq!(search(&mut ada, &log, &label(BO, &ik)), "verified");
    assert_eq!(signers(&ada, &[&w]), proven, "a search within the day");
    support::advance_ms(24 * HOUR_MS);
    assert_eq!(signers(&ada, &[&w]), unproven, "and only within the day");
    assert_eq!(marked(&ada, &ik), proven);

    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    assert_eq!(signers(&ada, &[&w]), proven, "Compare: the pin proves");
}

/// A pin made before this store first ran `Require` keeps its standing when
/// the mode becomes `Require`, until this device holds a proven mismatch for
/// it. The mark outlives `kt_wipe`: a pin made after it, even while the core
/// reads `Off`, is not from before.
#[test]
fn a_pin_from_before_require_proves_until_a_mismatch() {
    let account = TestIssuer::test_account_key(BO);
    let mut log = KtLog::new().gated();
    put_bo(&mut log, &account);
    log.settle(HOUR_MS);
    let server = issuer();
    let mut ada = client(&server, 1, ADA, "ada-phone");
    let mut bo = client(&server, 2, BO, "bo-phone");
    let mut cy = client(&server, 3, CY, "cy-phone");
    ada.set_kt_mode(KtMode::Compare, KT_DEVELOPMENT).unwrap();
    head(&mut ada, &log);
    ada.create_group(G).unwrap();
    add(&mut ada, &mut bo, G);
    ada.observe_account_keys(G).unwrap();
    let ik = bo_ik(&account);
    let w = own_wire(BO);

    ada.set_kt_mode(KtMode::Require, KT_DEVELOPMENT).unwrap();
    assert_eq!(
        signers(&ada, &[&w]),
        json!({"signerKeys": {BO: [b64(&ik)]}, "search": []}),
        "pinned before Require"
    );

    // This device verifies Bo's key, then sees his account move: the key
    // is replaced, a proven mismatch, and the pin proves nothing.
    assert_eq!(search(&mut ada, &log, &label(BO, &ik)), "verified");
    put_bo(&mut log, &BO_NEW);
    log.settle(0);
    head(&mut ada, &log);
    assert_eq!(search(&mut ada, &log, &label(BO, &ik)), "not_in_log");
    assert_eq!(
        signers(&ada, &[&w]),
        json!({"signerKeys": {}, "search": [label(BO, &ik)]}),
        "a proven mismatch outweighs a pin from before Require"
    );

    // The wipe drops the log's records (and the mismatch with them), and
    // keeps the mark: Cy, pinned while the core reads Off, is not from
    // before; Bo's pin still is.
    ada.kt_wipe().unwrap();
    ada.create_group(G2).unwrap();
    add(&mut ada, &mut cy, G2);
    ada.observe_account_keys(G2).unwrap();
    ada.set_kt_mode(KtMode::Require, KT_DEVELOPMENT).unwrap();
    let cys = own_wire(CY);
    assert_eq!(
        signers(&ada, &[&w, &cys]),
        json!({"signerKeys": {BO: [b64(&ik)]}, "search": [label(CY, &account_key(CY))]})
    );
}

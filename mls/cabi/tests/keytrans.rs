// SPDX-License-Identifier: MIT
//! The key transparency doors through the C entry points
//! (docs/transparency.md §The core's doors). What they verify is the core's,
//! tested in `mls/core/tests/keytrans_*.rs`; this holds the boundary: every
//! door is reachable, the mode crosses as its code and back, a code that
//! names no mode is refused with nothing changed, the read doors answer while
//! key transparency is off, and the request and apply doors refuse then with
//! their status code and a message.

use std::ffi::{CStr, CString};

use peachy_mls_cabi::*;
use peachy_mls_core::issuer::{device_key_pair, TestIssuer};
use peachy_mls_core::keytrans::KtMode;

const DAY: i64 = 24 * 3_600;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn last_error() -> String {
    let ptr = peachy_mls_last_error();
    if ptr.is_null() {
        return "(no error)".to_string();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

fn empty_buffer() -> PeachyMlsBuffer {
    PeachyMlsBuffer {
        data: std::ptr::null_mut(),
        len: 0,
    }
}

/// The buffer's bytes, and the buffer freed.
fn take(buffer: &mut PeachyMlsBuffer) -> Vec<u8> {
    let bytes = if buffer.data.is_null() || buffer.len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(buffer.data, buffer.len) }.to_vec()
    };
    unsafe { peachy_mls_buffer_free(buffer) };
    bytes
}

fn json(buffer: &mut PeachyMlsBuffer) -> serde_json::Value {
    serde_json::from_slice(&take(buffer)).expect("the door answers JSON")
}

/// A client in memory, certified under the stand-in account key it holds.
fn client(actor: &str, device: &str) -> *mut PeachyMlsClient {
    let issuer = TestIssuer::from_seed(&[7u8; 32]);
    let trusted = CString::new(issuer.published_json()).expect("no NUL");
    let mut seed = [0u8; 32];
    seed[0] = 41;
    seed[1] = 0xA5;
    let (_, public) = device_key_pair(&seed);
    let token = issuer
        .issue(
            actor,
            device,
            &public,
            now_unix() - DAY,
            now_unix() + 30 * DAY,
        )
        .expect("mint");
    let held = peachy_mls_core::account_identity_public_key(&TestIssuer::test_account_key(actor))
        .expect("derive");
    let mut client: *mut PeachyMlsClient = std::ptr::null_mut();
    let status = unsafe {
        peachy_mls_client_open(
            token.as_ptr(),
            token.len(),
            seed.as_ptr(),
            seed.len(),
            trusted.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            held.as_ptr(),
            held.len(),
            &mut client,
        )
    };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert!(!client.is_null());
    client
}

fn mode_of(client: *mut PeachyMlsClient) -> u32 {
    let mut mode = u32::MAX;
    let status = unsafe { peachy_mls_kt_mode(client, &mut mode) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    mode
}

#[test]
fn the_mode_codes_are_the_cores() {
    assert_eq!(PEACHY_MLS_KT_MODE_OFF, KtMode::Off.code());
    assert_eq!(PEACHY_MLS_KT_MODE_COMPARE, KtMode::Compare.code());
    assert_eq!(PEACHY_MLS_KT_MODE_REQUIRE, KtMode::Require.code());
    assert_eq!(KtMode::ALL.len(), 3, "a new mode needs its constant here");
}

#[test]
fn the_mode_crosses_and_comes_back() {
    let client = client("actor-ada", "device-ada-phone");
    assert_eq!(
        mode_of(client),
        PEACHY_MLS_KT_MODE_OFF,
        "off until the build says"
    );

    let development = CString::new("development").expect("no NUL");
    let status =
        unsafe { peachy_mls_kt_set_mode(client, PEACHY_MLS_KT_MODE_COMPARE, development.as_ptr()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    // What was asked, or `OFF` when this build carries no log for the
    // server (the development set needs `development-keys`): never another
    // mode.
    let mode = mode_of(client);
    assert!(
        mode == PEACHY_MLS_KT_MODE_COMPARE || mode == PEACHY_MLS_KT_MODE_OFF,
        "mode {mode}"
    );

    let status =
        unsafe { peachy_mls_kt_set_mode(client, PEACHY_MLS_KT_MODE_OFF, development.as_ptr()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert_eq!(mode_of(client), PEACHY_MLS_KT_MODE_OFF);

    // A code that names no mode is refused, and nothing changes.
    let status = unsafe { peachy_mls_kt_set_mode(client, 3, development.as_ptr()) };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);
    assert!(
        last_error().contains("not a key transparency mode"),
        "{}",
        last_error()
    );
    assert_eq!(mode_of(client), PEACHY_MLS_KT_MODE_OFF);

    // Null arguments are errors, not faults.
    let status = unsafe { peachy_mls_kt_set_mode(client, 1, std::ptr::null()) };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);
    let status = unsafe { peachy_mls_kt_mode(client, std::ptr::null_mut()) };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);
    let mut mode = u32::MAX;
    let status = unsafe { peachy_mls_kt_mode(std::ptr::null_mut(), &mut mode) };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);
    assert_eq!(mode, PEACHY_MLS_KT_MODE_OFF, "a failed read leaves OFF");

    unsafe { peachy_mls_client_free(client) };
}

#[test]
fn the_read_doors_answer_while_off() {
    let client = client("actor-ada", "device-ada-phone");
    let actor = CString::new("actor-bo").expect("no NUL");
    let device = CString::new("device-bo-phone").expect("no NUL");
    let account_key = [3u8; 32];
    let device_key = [4u8; 32];

    let mut out = empty_buffer();
    let status = unsafe {
        peachy_mls_kt_status(
            client,
            actor.as_ptr(),
            account_key.as_ptr(),
            account_key.len(),
            device.as_ptr(),
            device_key.as_ptr(),
            device_key.len(),
            &mut out,
        )
    };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert_eq!(json(&mut out)["state"], "not_ready");

    // Empty keys cross as a null pointer and a zero length.
    let mut out = empty_buffer();
    let status = unsafe {
        peachy_mls_kt_status(
            client,
            actor.as_ptr(),
            std::ptr::null(),
            0,
            device.as_ptr(),
            std::ptr::null(),
            0,
            &mut out,
        )
    };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert!(json(&mut out)["state"].is_string());

    let mut proof = empty_buffer();
    let status = unsafe { peachy_mls_kt_own_proof(client, &mut proof) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert!(
        proof.data.is_null() && proof.len == 0,
        "no proof is an empty buffer"
    );

    unsafe { peachy_mls_client_free(client) };
}

/// Each request and apply door, called once while key transparency is off:
/// it answers, or refuses with `UNSUPPORTED` and a message. Never a panic,
/// never an argument refusal of arguments that are all there.
#[test]
fn every_door_is_reachable_and_off_refuses_with_its_code() {
    let client = client("actor-ada", "device-ada-phone");
    let bytes = [1u8, 2, 3];
    let input = CString::new("{}").expect("no NUL");
    let label = CString::new(r#"{"actorId":"actor-bo"}"#).expect("no NUL");

    let mut outcomes: Vec<(&str, i32)> = Vec::new();
    let mut out = empty_buffer();
    unsafe {
        outcomes.push(("head_request", peachy_mls_kt_head_request(client, &mut out)));
        take(&mut out);
        outcomes.push((
            "apply_head",
            peachy_mls_kt_apply_head(client, bytes.as_ptr(), 3, bytes.as_ptr(), 3, &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "accept_auditor_key",
            peachy_mls_kt_accept_auditor_key(client, [5u8; 32].as_ptr(), 32),
        ));
        outcomes.push((
            "auditor_check_request",
            peachy_mls_kt_auditor_check_request(client, &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "apply_auditor_check",
            peachy_mls_kt_apply_auditor_check(
                client,
                bytes.as_ptr(),
                3,
                bytes.as_ptr(),
                3,
                &mut out,
            ),
        ));
        take(&mut out);
        outcomes.push((
            "self_check_request",
            peachy_mls_kt_self_check_request(client, input.as_ptr(), &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "apply_self_check",
            peachy_mls_kt_apply_self_check(client, input.as_ptr(), input.as_ptr(), &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "proof_request",
            peachy_mls_kt_proof_request(client, &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "apply_proof",
            peachy_mls_kt_apply_proof(client, bytes.as_ptr(), 3, bytes.as_ptr(), 3, &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "receive_proof",
            peachy_mls_kt_receive_proof(client, bytes.as_ptr(), 3, &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "receive_proof_set",
            peachy_mls_kt_receive_proof_set(client, bytes.as_ptr(), 3, &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "search_request",
            peachy_mls_kt_search_request(client, label.as_ptr(), &mut out),
        ));
        take(&mut out);
        outcomes.push((
            "apply_search",
            peachy_mls_kt_apply_search(client, bytes.as_ptr(), 3, bytes.as_ptr(), 3, &mut out),
        ));
        take(&mut out);
    }
    for (door, status) in outcomes {
        assert!(
            status == PEACHY_MLS_OK || status == PEACHY_MLS_ERR_UNSUPPORTED,
            "{door}: status {status}"
        );
    }

    // The head request is the one every client sends first: off, it refuses
    // with UNSUPPORTED and says why.
    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_head_request(client, &mut out) };
    assert_eq!(status, PEACHY_MLS_ERR_UNSUPPORTED);
    assert!(out.data.is_null(), "nothing is handed out on a refusal");
    assert!(
        last_error().contains("key transparency"),
        "{}",
        last_error()
    );

    // The two whole-client reads answer JSON whatever the mode.
    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_pending_checks(client, &mut out) };
    if status == PEACHY_MLS_OK {
        let pending = json(&mut out);
        assert!(pending.is_object() || pending.is_array(), "{pending}");
    } else {
        assert_eq!(status, PEACHY_MLS_ERR_UNSUPPORTED, "{}", last_error());
    }
    // Off, the tallies are empty.
    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_counts_take(client, &mut out) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert_eq!(json(&mut out), serde_json::json!({"counts": []}));
    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_evidence(client, &mut out) };
    if status == PEACHY_MLS_OK {
        assert_eq!(json(&mut out), serde_json::json!([]));
    } else {
        assert_eq!(status, PEACHY_MLS_ERR_UNSUPPORTED, "{}", last_error());
    }

    // A null out-parameter is refused before the door runs.
    let status = unsafe { peachy_mls_kt_own_proof(client, std::ptr::null_mut()) };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);

    unsafe { peachy_mls_client_free(client) };
}

/// The attested auditor's key crosses as pending: on the production set (an
/// attested auditor) the check request is a `KtSearch` for its `k` label,
/// and an answer that is not the log's is an argument refusal, not an
/// outcome. Nothing is pending before a key is taken.
#[test]
fn the_auditor_key_is_checked_before_it_is_trusted() {
    let client = client("actor-ada", "device-ada-phone");
    let production = CString::new("production").expect("no NUL");
    let status =
        unsafe { peachy_mls_kt_set_mode(client, PEACHY_MLS_KT_MODE_COMPARE, production.as_ptr()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());

    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_auditor_check_request(client, &mut out) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert!(take(&mut out).is_empty(), "nothing pending yet");

    let key = device_key_pair(&[9u8; 32]).1;
    let status = unsafe { peachy_mls_kt_accept_auditor_key(client, key.as_ptr(), key.len()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_auditor_check_request(client, &mut out) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    let request = take(&mut out);
    let mut label = vec![0x6bu8];
    label.extend_from_slice(&key);
    assert!(
        request.windows(label.len()).any(|w| w == label.as_slice()),
        "the request names the key's k label"
    );

    let mut out = empty_buffer();
    let status = unsafe {
        peachy_mls_kt_apply_auditor_check(
            client,
            request.as_ptr(),
            request.len(),
            [1u8, 2, 3].as_ptr(),
            3,
            &mut out,
        )
    };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);
    assert!(out.data.is_null(), "nothing is handed out on a refusal");
    let status = unsafe {
        peachy_mls_kt_apply_auditor_check(
            client,
            request.as_ptr(),
            request.len(),
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);

    unsafe { peachy_mls_client_free(client) };
}

/// The wipe crosses: the mode is `OFF` after it, a pending auditor key (a
/// `kt` record) is gone, a second wipe and a wipe while off both answer
/// `OK`, and a null client is an argument refusal.
#[test]
fn the_wipe_forgets_what_key_transparency_kept() {
    let client = client("actor-ada", "device-ada-phone");
    let production = CString::new("production").expect("no NUL");
    let status =
        unsafe { peachy_mls_kt_set_mode(client, PEACHY_MLS_KT_MODE_COMPARE, production.as_ptr()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    let key = device_key_pair(&[9u8; 32]).1;
    let status = unsafe { peachy_mls_kt_accept_auditor_key(client, key.as_ptr(), key.len()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_auditor_check_request(client, &mut out) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert!(!take(&mut out).is_empty(), "a key is pending");

    let status = unsafe { peachy_mls_kt_wipe(client) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert_eq!(
        mode_of(client),
        PEACHY_MLS_KT_MODE_OFF,
        "key transparency stops"
    );
    let status =
        unsafe { peachy_mls_kt_set_mode(client, PEACHY_MLS_KT_MODE_COMPARE, production.as_ptr()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    let mut out = empty_buffer();
    let status = unsafe { peachy_mls_kt_auditor_check_request(client, &mut out) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert!(take(&mut out).is_empty(), "nothing pending after the wipe");

    let status = unsafe { peachy_mls_kt_wipe(client) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    let status = unsafe { peachy_mls_kt_wipe(client) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());

    let status = unsafe { peachy_mls_kt_wipe(std::ptr::null_mut()) };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);

    unsafe { peachy_mls_client_free(client) };
}

/// The in-band doors cross: off, a held group gets `{}` and writes nothing,
/// the mark is accepted and changes nothing, with recipients or without, a
/// group this client does not hold is refused by the reads and ignored by
/// the mark, and a null client or recipients that are not an array of
/// strings are an argument refusal.
#[test]
fn the_in_band_doors_answer_for_a_held_group() {
    let client = client("actor-ada", "device-ada-phone");
    let group = b"group-kt-in-band";
    let status = unsafe { peachy_mls_group_create(client, group.as_ptr(), group.len()) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());

    let mut out = empty_buffer();
    let status =
        unsafe { peachy_mls_kt_frame_proofs(client, group.as_ptr(), group.len(), &mut out) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    assert_eq!(json(&mut out), serde_json::json!({}), "off: no kt key");

    let mut out = empty_buffer();
    let status =
        unsafe { peachy_mls_kt_in_band_state(client, group.as_ptr(), group.len(), &mut out) };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
    let state = json(&mut out);
    assert_eq!(state["writes"], false);
    assert_eq!(state["why"], "off");

    let recipients = CString::new(r#"["device-bo-phone"]"#).expect("no NUL");
    for value in ["not base64", "", "AAAA"] {
        let value = CString::new(value).expect("no NUL");
        for to in [std::ptr::null(), recipients.as_ptr()] {
            let status = unsafe {
                peachy_mls_kt_frame_proofs_sent(
                    client,
                    group.as_ptr(),
                    group.len(),
                    value.as_ptr(),
                    to,
                )
            };
            assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());
        }
    }
    let value = CString::new("AAAA").expect("no NUL");
    for bad in [r#"{"to": 1}"#, "[1]", "not json"] {
        let bad = CString::new(bad).expect("no NUL");
        let status = unsafe {
            peachy_mls_kt_frame_proofs_sent(
                client,
                group.as_ptr(),
                group.len(),
                value.as_ptr(),
                bad.as_ptr(),
            )
        };
        assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);
    }

    let unknown = b"group-nobody-holds";
    let mut out = empty_buffer();
    let status =
        unsafe { peachy_mls_kt_frame_proofs(client, unknown.as_ptr(), unknown.len(), &mut out) };
    assert_eq!(status, PEACHY_MLS_ERR_NO_SUCH_GROUP);
    let mut out = empty_buffer();
    let status =
        unsafe { peachy_mls_kt_in_band_state(client, unknown.as_ptr(), unknown.len(), &mut out) };
    assert_eq!(status, PEACHY_MLS_ERR_NO_SUCH_GROUP);
    let status = unsafe {
        peachy_mls_kt_frame_proofs_sent(
            client,
            unknown.as_ptr(),
            unknown.len(),
            value.as_ptr(),
            std::ptr::null(),
        )
    };
    assert_eq!(status, PEACHY_MLS_OK, "{}", last_error());

    let status = unsafe {
        peachy_mls_kt_frame_proofs_sent(
            std::ptr::null_mut(),
            group.as_ptr(),
            group.len(),
            value.as_ptr(),
            std::ptr::null(),
        )
    };
    assert_eq!(status, PEACHY_MLS_ERR_INVALID_ARGUMENT);

    unsafe { peachy_mls_client_free(client) };
}

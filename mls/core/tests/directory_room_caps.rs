// SPDX-License-Identifier: MIT
//! A DIRECTORY'S CAPS HOLD TOGETHER (docs/sealed-messages.md §A long
//! directory). A state at each form's byte cap, less the headroom a client
//! leaves for what the core adds in the commit, with a full `dir`, is one the
//! core writes, and one entry or byte past either cap is not.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use peachy_mls_core::group_meta::{check_directory_form, check_group_meta_value, fits_its_form};
use peachy_mls_core::orders::{MAX_DIRECTORY, SHIPPING_MAX_DIRECTORY};
use peachy_mls_core::{MAX_COMMUNITY_META_BYTES, MAX_GROUP_META_BYTES};
use serde_json::json;

/// What a client leaves under each byte cap for what the core adds in the
/// commit (stamp keys, key links).
const HEADROOM: usize = 1024;

/// A community group's state of exactly `len` bytes, with `n` entries.
fn state(n: usize, long: bool, len: usize) -> Vec<u8> {
    let mut meta = json!({
        "v": 1, "n": "", "cg": "c0c0c0c0-0000-4000-8000-000000000001",
        "dir": (0..n).map(|i| json!({"g": format!("{i:08x}-0000-4000-8000-000000000000"), "n": "r", "k": "AAECAwQFBgcICQoLDA0ODw"})).collect::<Vec<_>>(),
        "x": "",
    });
    if long {
        meta["dl"] = json!(true);
    }
    let base = serde_json::to_vec(&meta).unwrap().len();
    assert!(base <= len, "{n} entries take {base} bytes, past {len}");
    meta["x"] = json!("a".repeat(len - base));
    let out = serde_json::to_vec(&meta).unwrap();
    assert_eq!(out.len(), len);
    out
}

#[test]
fn a_full_state_of_each_form_is_one_the_core_writes() {
    for (n, long, len) in [
        (
            SHIPPING_MAX_DIRECTORY,
            false,
            MAX_GROUP_META_BYTES - HEADROOM,
        ),
        (MAX_DIRECTORY, true, MAX_COMMUNITY_META_BYTES - HEADROOM),
    ] {
        let value = state(n, long, len);
        assert!(
            check_group_meta_value(&value).is_ok(),
            "{n} entries in {len} bytes"
        );
        assert!(
            check_directory_form(&value).is_ok(),
            "{n} entries in {len} bytes"
        );
        assert!(fits_its_form(&serde_json::from_slice(&value).unwrap()));
    }
    // And one past either cap is not.
    assert!(check_directory_form(&state(SHIPPING_MAX_DIRECTORY + 1, false, 8_000)).is_err());
    assert!(check_group_meta_value(&state(10, false, MAX_GROUP_META_BYTES + 1)).is_err());
    assert!(check_directory_form(&state(MAX_DIRECTORY + 1, true, 30_000)).is_err());
    assert!(check_group_meta_value(&state(10, true, MAX_COMMUNITY_META_BYTES + 1)).is_err());
}

// SPDX-License-Identifier: MIT
//! `mls/fixtures/link-ban.json`, the `"link_ban"` kind ([`crate::link_ban`];
//! docs/sealed-messages.md §The refusal list).
//!
//! | `call` | needs | returns |
//! | --- | --- | --- |
//! | `public` | `secretHex` | `{"publicHex"}` |
//! | `beacon` | `secretHex`, `identityKeyHex` or `accountKeyHex`, `groupId` | `{"beaconHex"}`, or `{"beaconHex": null}` for a key that gives none |
//! | `entry` | `actor`, `beaconHex` | `{"entryHex"}` |
//! | `live` | `meta` | `{"beaconsHex": [...]}` |
//! | `block` | `secretHex`, `beaconsHex`, `seedHex` | `{"block"}` |
//! | `previewWithBlock` | `inner`, `meta`, `seedHex` | `{"inner"}` |
//! | `test` | `accountKeyHex`, `groupId`, `inner` | `{"banned"}` |
//! | `afterBan` | `meta`, `actor`, `identityKeyHex` or `accountKeyHex`, `groupId`, `freshSecretHex` | `{"lb"}`, null when the device bans without an entry |
//!
//! `groupId` is a string whose UTF-8 bytes are the group id; `meta` and
//! `inner` are text (a group's state, a preview's inner bytes). Other bytes
//! are hex. `accountKeyHex` is a HELD account key in either form (32 or 64
//! bytes); where a call needs a public identity key, `accountKeyHex` stands
//! for the key it derives, and `identityKeyHex` gives one outright (a bad one,
//! for the refusals). The randomness a writer draws fresh comes in as
//! `seedHex` and `freshSecretHex`, so the bytes are pinned.

use serde_json::{json, Value};

use super::hex_bytes;
use crate::account_identity::account_identity_public_key;
use crate::error::{Error, Result};
use crate::link_ban;

fn text<'a>(case: &'a Value, key: &str) -> Result<&'a str> {
    case.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid(format!("a link_ban case needs `{key}`")))
}

fn bytes(case: &Value, key: &str) -> Result<Vec<u8>> {
    hex_bytes(text(case, key)?, key)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn identity_key(case: &Value) -> Result<Vec<u8>> {
    if case.get("identityKeyHex").is_some() {
        return bytes(case, "identityKeyHex");
    }
    Ok(account_identity_public_key(&bytes(case, "accountKeyHex")?)?.to_vec())
}

fn beacon6(raw: &[u8]) -> Result<[u8; link_ban::LINK_BAN_BEACON_BYTES]> {
    raw.try_into()
        .map_err(|_| Error::invalid("a beacon is 6 bytes"))
}

pub(super) fn evaluate_link_ban_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the link_ban case: {err}")))?;
    let call = text(&case, "call")?;
    let verdict = match call {
        "public" => {
            json!({"publicHex": hex(&link_ban::link_ban_public(&bytes(&case, "secretHex")?)?)})
        }
        "beacon" => {
            let key = identity_key(&case)?;
            let beacon = link_ban::link_ban_beacon(
                &bytes(&case, "secretHex")?,
                &key,
                text(&case, "groupId")?.as_bytes(),
            );
            json!({"beaconHex": beacon.ok().map(|b| hex(&b))})
        }
        "entry" => {
            let beacon = beacon6(&bytes(&case, "beaconHex")?)?;
            json!({"entryHex": hex(&link_ban::link_ban_entry(text(&case, "actor")?, &beacon))})
        }
        "live" => {
            let meta: Value = serde_json::from_str(text(&case, "meta")?)
                .map_err(|_| Error::invalid("`meta` is JSON"))?;
            let beacons = meta
                .as_object()
                .map(link_ban::live_beacons)
                .unwrap_or_default();
            json!({"beaconsHex": beacons.iter().map(|b| hex(b)).collect::<Vec<_>>()})
        }
        "block" => {
            let beacons = case
                .get("beaconsHex")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::invalid("a block case needs `beaconsHex`"))?
                .iter()
                .map(|v| beacon6(&hex_bytes(v.as_str().unwrap_or_default(), "beaconsHex")?))
                .collect::<Result<Vec<_>>>()?;
            let block = link_ban::link_ban_block_seeded(
                &bytes(&case, "secretHex")?,
                &beacons,
                &bytes(&case, "seedHex")?,
            )?;
            json!({"block": block})
        }
        "previewWithBlock" => {
            let out = link_ban::link_preview_with_block_seeded(
                text(&case, "inner")?.as_bytes(),
                text(&case, "meta")?.as_bytes(),
                &bytes(&case, "seedHex")?,
            )?;
            let inner = String::from_utf8(out).map_err(|_| Error::invalid("a preview is UTF-8"))?;
            json!({"inner": inner})
        }
        "test" => json!({
            "banned": link_ban::link_ban_test(
                &bytes(&case, "accountKeyHex")?,
                text(&case, "groupId")?.as_bytes(),
                text(&case, "inner")?.as_bytes(),
            )
        }),
        "afterBan" => {
            let lb = link_ban::link_bans_after_ban_minting(
                text(&case, "meta")?.as_bytes(),
                text(&case, "actor")?,
                &identity_key(&case)?,
                text(&case, "groupId")?.as_bytes(),
                &bytes(&case, "freshSecretHex")?,
            )?;
            json!({"lb": lb})
        }
        other => {
            return Err(Error::invalid(format!(
                "unknown link_ban call {other:?}; known: public, beacon, entry, live, block, \
                 previewWithBlock, test, afterBan"
            )))
        }
    };
    serde_json::to_string(&verdict)
        .map_err(|err| Error::invalid(format!("could not write the verdict: {err}")))
}

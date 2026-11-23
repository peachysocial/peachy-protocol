// SPDX-License-Identifier: MIT
//! `mls/fixtures/stamps.json`, the `"stamp"` kind ([`crate::stamps`];
//! docs/delivery.md §Commit stamps).
//!
//! | `call` | needs | returns |
//! | --- | --- | --- |
//! | `key` | `accountKeyHex`, `groupId` | `{"k"}` |
//! | `handle` | `groupId` | `{"handleHex"}` |
//! | `setDigest` | `keys` | `{"digest"}` |
//! | `stamp` | `accountKeyHex`, `groupId`, `epoch`, `submittedHex`, `newSet` | `{"messageHex","stamp"}` |
//! | `verify` | `set`, `messageHex`, `stamp` | `{"verifies"}` |
//! | `link` | `joinKeyHashHex`, `closed`, `previewHex`, `readerKeyHashHex` | `{"statementHex"}`: what a governed group's link change is stamped over in a commit's place |
//!
//! `groupId` is a string whose UTF-8 bytes are the group id, as the bindings
//! pass it. Keys, digests and stamps are base64url without padding; other
//! bytes are hex. `accountKeyHex` is the admin's account key in either form
//! (32 or 64 bytes); their stamp key for a group derives from its store key,
//! the first 32 bytes, on every device of the account
//! ([`crate::stamps::stamp_signing_key`]). A set (`keys`, and a `newSet` that
//! is not null) is written as the spec writes it: strictly ascending, 1 to 64
//! keys. The caller sorts; the door refuses one that is not sorted rather
//! than sort it. `verify`'s `set` is the keys a stamp may be by, in any
//! order.

use base64::Engine as _;
use serde_json::{json, Value};

use super::hex_bytes;
use crate::error::{Error, Result};
use crate::stamps;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn key_of(value: &Value, field: &str) -> Result<[u8; 32]> {
    let text = value
        .as_str()
        .ok_or_else(|| Error::invalid(format!("each of `{field}` is a string")))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|err| Error::invalid(format!("`{field}` holds bad base64url: {err}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::invalid(format!("each of `{field}` is 32 bytes")))
}

fn keys_of(value: &Value, field: &str) -> Result<Vec<[u8; 32]>> {
    value
        .as_array()
        .ok_or_else(|| Error::invalid(format!("`{field}` is a list")))?
        .iter()
        .map(|k| key_of(k, field))
        .collect()
}

/// A set as the spec writes it: 1 to 64 keys, strictly ascending.
fn set_of(value: &Value, field: &str) -> Result<Vec<[u8; 32]>> {
    let keys = keys_of(value, field)?;
    if keys.is_empty() || keys.len() > stamps::MAX_STAMP_KEYS {
        return Err(Error::invalid(format!(
            "`{field}` holds 1 to {} keys",
            stamps::MAX_STAMP_KEYS
        )));
    }
    if !keys.windows(2).all(|w| w[0] < w[1]) {
        return Err(Error::invalid(format!(
            "`{field}` is strictly ascending; the caller sorts it"
        )));
    }
    Ok(keys)
}

pub(super) fn evaluate_stamp_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the stamp case: {err}")))?;
    let call = case
        .get("call")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("a stamp case needs a `call`"))?;
    let field = |key: &str| -> Result<&Value> {
        case.get(key)
            .ok_or_else(|| Error::invalid(format!("a `{call}` case needs `{key}`")))
    };
    let text = |key: &str| -> Result<&str> {
        field(key)?
            .as_str()
            .ok_or_else(|| Error::invalid(format!("`{key}` is a string")))
    };
    let group_id = || -> Result<Vec<u8>> {
        let id = text("groupId")?;
        if id.is_empty() {
            return Err(Error::invalid("`groupId` must not be empty"));
        }
        Ok(id.as_bytes().to_vec())
    };
    let signing_key = || -> Result<ed25519_dalek::SigningKey> {
        let account_key = hex_bytes(text("accountKeyHex")?, "`accountKeyHex`")?;
        stamps::stamp_signing_key(&account_key, &group_id()?)
    };
    let verdict = match call {
        "key" => json!({ "k": b64(&signing_key()?.verifying_key().to_bytes()) }),
        "handle" => {
            json!({ "handleHex": hex(&crate::envelope::group_handle(&group_id()?)?) })
        }
        "setDigest" => {
            json!({ "digest": b64(&stamps::set_digest(&set_of(field("keys")?, "keys")?)) })
        }
        "stamp" => {
            let key = signing_key()?;
            let handle = crate::envelope::group_handle(&group_id()?)?;
            let epoch = field("epoch")?
                .as_u64()
                .ok_or_else(|| Error::invalid("`epoch` is a whole number"))?;
            let submitted = hex_bytes(text("submittedHex")?, "`submittedHex`")?;
            let new_set = match field("newSet")? {
                Value::Null => None,
                value => Some(set_of(value, "newSet")?),
            };
            let message = stamps::stamp_message(&handle, epoch, &submitted, new_set.as_deref());
            json!({
                "messageHex": hex(&message),
                "stamp": b64(&stamps::sign(&key, &message)),
            })
        }
        "verify" => {
            let set = keys_of(field("set")?, "set")?;
            let message = hex_bytes(text("messageHex")?, "`messageHex`")?;
            let stamp = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(text("stamp")?)
                .map_err(|err| Error::invalid(format!("`stamp` is bad base64url: {err}")))?;
            json!({ "verifies": stamps::stamp_verifies(&set, &message, &stamp) })
        }
        "link" => {
            let closed = field("closed")?
                .as_bool()
                .ok_or_else(|| Error::invalid("`closed` is a bool"))?;
            let statement = stamps::link_statement(
                &hex_bytes(text("joinKeyHashHex")?, "`joinKeyHashHex`")?,
                closed,
                &hex_bytes(text("previewHex")?, "`previewHex`")?,
                &hex_bytes(text("readerKeyHashHex")?, "`readerKeyHashHex`")?,
            )?;
            json!({ "statementHex": hex(&statement) })
        }
        other => {
            return Err(Error::invalid(format!(
                "unknown stamp call {other:?}; known: key, handle, setDigest, stamp, verify, link"
            )))
        }
    };
    Ok(verdict.to_string())
}

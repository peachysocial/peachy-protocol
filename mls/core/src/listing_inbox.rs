// SPDX-License-Identifier: MIT
//! A LISTED GROUP'S INBOX (docs/sealed-messages.md §A listed group's
//! inbox).
//!
//! A listed group (a community's open group, `cm` with `jk`, or a group
//! brought in, `lst`) takes asks in an inbox that is a head of its own: its
//! handle comes from the listing's join key `k`, and the send key that opens
//! and changes it from the group's reader key `lr`. Every client derives the
//! inbox through [`listing_inbox`], across the door (C, wasm, JNI), so no two
//! clients can disagree on where a listing's asks go or who opens its head.
//!
//! | Value | Derivation |
//! |---|---|
//! | listing id | HMAC-SHA256(`k`, `peachy listing id v1`), first 16 bytes, version-4 and variant bits set, as a lowercase UUID |
//! | handle | SHA-256(`peachy handle v1` ‖ listing id) |
//! | approval key | HMAC-SHA256(`k`, `peachy listing approval v1`), first 16 bytes |
//! | send key | HMAC-SHA256(`lr`, `peachy listing head v1`), all 32 bytes |
//! | verifier | SHA-256(send key) |
//! | join key hash, approval key hash, reader key hash | SHA-256 of each key's 16 bytes |
//!
//! An asker holds only `k` (from the community's directory), so `lr` is
//! optional: without it the answer has the handle and the two keys an ask may
//! go under, and nothing that opens or reads the head. A reset is a fresh `k`
//! and `lr`, so a new listing id, a new handle and a new send key: whoever
//! held the old keys addresses only the abandoned inbox.
//!
//! Golden vectors: `mls/fixtures/listing-inbox.json`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::envelope::group_handle;
use crate::error::{Error, Result};

/// The listing id's label, HMAC-SHA256 keyed with `k`.
pub const LISTING_ID_LABEL: &[u8] = b"peachy listing id v1";
/// The approval key's label, HMAC-SHA256 keyed with `k`
/// (docs/sealed-messages.md §A listed group's inbox).
pub const LISTING_APPROVAL_LABEL: &[u8] = b"peachy listing approval v1";
/// The inbox head's send key label, HMAC-SHA256 keyed with `lr`.
pub const LISTING_HEAD_LABEL: &[u8] = b"peachy listing head v1";

/// A listing key (`k`, `jk`, `lst.k` or `lr`): 16 bytes.
pub const LISTING_KEY_BYTES: usize = 16;
/// Its text: unpadded base64url.
pub const LISTING_KEY_CHARS: usize = 22;

/// Everything a device needs about one listing's inbox head.
#[derive(Clone, PartialEq, Eq)]
pub struct ListingInbox {
    /// The listing id, a lowercase version-4 UUID.
    pub listing_id: String,
    /// SHA-256(`peachy handle v1` ‖ listing id): the head's handle.
    pub handle: [u8; 32],
    /// SHA-256(`k`): what an ask presents while approval is off.
    pub join_key_hash: [u8; 32],
    /// The approval key, the inbox's key while `pol.join` is `"adm"`.
    pub approval_key: [u8; LISTING_KEY_BYTES],
    /// SHA-256(approval key).
    pub approval_key_hash: [u8; 32],
    /// What only a holder of `lr` derives: the head's send key, its
    /// verifier, and `lr`'s hash. `None` for an asker's call.
    pub reader: Option<ListingReader>,
}

/// The reader half of a listing's inbox: only the group's members hold `lr`.
#[derive(Clone, PartialEq, Eq)]
pub struct ListingReader {
    /// HMAC-SHA256(`lr`, `peachy listing head v1`): opens and changes the head.
    pub send_key: [u8; 32],
    /// SHA-256(send key): `CreateHandleRequest.verifier`.
    pub verifier: [u8; 32],
    /// SHA-256(`lr`): `CreateHandleRequest.reader_key_hash`.
    pub reader_key_hash: [u8; 32],
}

/// The send key is a secret: never in a debug line.
impl std::fmt::Debug for ListingReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListingReader").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ListingInbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListingInbox")
            .field("listing_id", &self.listing_id)
            .finish_non_exhaustive()
    }
}

impl Drop for ListingReader {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.send_key);
    }
}

fn hmac(key: &[u8], label: &[u8]) -> Result<[u8; 32]> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|_| Error::invalid("a listing key must not be empty"))?;
    mac.update(label);
    Ok(mac.finalize().into_bytes().into())
}

fn sha256(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

/// A listing key from its text: exactly 22 unpadded base64url characters
/// that decode, canonically, to 16 bytes. Anything else is refused, never
/// repaired: two devices must never derive two inboxes from one value.
pub fn decode_listing_key(text: &str, name: &str) -> Result<[u8; LISTING_KEY_BYTES]> {
    if text.len() != LISTING_KEY_CHARS {
        return Err(Error::invalid(format!(
            "{name} is {LISTING_KEY_CHARS} base64url characters"
        )));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Error::invalid(format!("{name} is not canonical unpadded base64url")))?;
    bytes
        .try_into()
        .map_err(|_| Error::invalid(format!("{name} is {LISTING_KEY_BYTES} bytes")))
}

/// The listing id: the first 16 bytes of HMAC-SHA256(`k`, `peachy listing id
/// v1`) with the version-4 and variant bits set, as a lowercase UUID (as the
/// community link's id is made).
fn listing_id(join_key: &[u8; LISTING_KEY_BYTES]) -> Result<String> {
    let mut b = [0u8; 16];
    b.copy_from_slice(&hmac(join_key, LISTING_ID_LABEL)?[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Derive a listing's inbox from its join key `k` and, for a member, its
/// reader key `lr`, both as the group's state carries them (22 unpadded
/// base64url characters). `lr` equal to `k` is refused: the server refuses a
/// reader hash equal to the join hash, and a device that wrote one would
/// strand its listing.
pub fn listing_inbox(join_key: &str, reader_key: Option<&str>) -> Result<ListingInbox> {
    let k = decode_listing_key(join_key, "the join key")?;
    let reader = match reader_key {
        None => None,
        Some(text) => {
            let lr = decode_listing_key(text, "the reader key")?;
            if lr == k {
                return Err(Error::invalid("the reader key is not the join key"));
            }
            let send_key = hmac(&lr, LISTING_HEAD_LABEL)?;
            Some(ListingReader {
                verifier: sha256(&send_key),
                send_key,
                reader_key_hash: sha256(&lr),
            })
        }
    };
    let id = listing_id(&k)?;
    let mut approval_key = [0u8; LISTING_KEY_BYTES];
    approval_key.copy_from_slice(&hmac(&k, LISTING_APPROVAL_LABEL)?[..LISTING_KEY_BYTES]);
    Ok(ListingInbox {
        handle: group_handle(id.as_bytes())?,
        listing_id: id,
        join_key_hash: sha256(&k),
        approval_key_hash: sha256(&approval_key),
        approval_key,
        reader,
    })
}

/// [`listing_inbox`] as the door hands it out: JSON, every byte value as
/// unpadded base64url.
///
/// ```json
/// {"listingId":"…","handle":"…","joinKeyHash":"…","approvalKey":"…",
///  "approvalKeyHash":"…","sendKey":"…","verifier":"…","readerKeyHash":"…"}
/// ```
///
/// The last three only when `reader_key` is given. An empty `reader_key` is
/// the same as none, so a door with no optional string can pass `""`.
pub fn listing_inbox_json(join_key: &str, reader_key: Option<&str>) -> Result<String> {
    let reader_key = reader_key.filter(|r| !r.is_empty());
    let inbox = listing_inbox(join_key, reader_key)?;
    let b = |bytes: &[u8]| serde_json::Value::String(URL_SAFE_NO_PAD.encode(bytes));
    let mut out = serde_json::Map::new();
    out.insert(
        "listingId".into(),
        serde_json::Value::String(inbox.listing_id.clone()),
    );
    out.insert("handle".into(), b(&inbox.handle));
    out.insert("joinKeyHash".into(), b(&inbox.join_key_hash));
    out.insert("approvalKey".into(), b(&inbox.approval_key));
    out.insert("approvalKeyHash".into(), b(&inbox.approval_key_hash));
    if let Some(reader) = &inbox.reader {
        out.insert("sendKey".into(), b(&reader.send_key));
        out.insert("verifier".into(), b(&reader.verifier));
        out.insert("readerKeyHash".into(), b(&reader.reader_key_hash));
    }
    serde_json::to_string(&serde_json::Value::Object(out))
        .map_err(|e| Error::invalid(format!("the listing inbox did not encode: {e}")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const K: &str = "AAECAwQFBgcICQoLDA0ODw";
    const LR: &str = "EBESExQVFhcYGRobHB0eHw";

    #[test]
    fn the_listing_id_is_a_version_4_uuid_and_the_handle_is_its_handle() {
        let inbox = listing_inbox(K, None).unwrap();
        assert_eq!(inbox.listing_id.len(), 36);
        assert_eq!(&inbox.listing_id[14..15], "4");
        assert!(matches!(&inbox.listing_id[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(
            inbox.handle,
            group_handle(inbox.listing_id.as_bytes()).unwrap()
        );
        assert!(inbox.reader.is_none());
    }

    #[test]
    fn the_reader_half_comes_only_from_lr_and_never_moves_the_handle() {
        let asker = listing_inbox(K, None).unwrap();
        let member = listing_inbox(K, Some(LR)).unwrap();
        assert_eq!(asker.handle, member.handle);
        let reader = member.reader.as_ref().unwrap();
        assert_eq!(reader.verifier, sha256(&reader.send_key));
        // A new lr alone moves the send key, never the handle; a new k moves the handle.
        let other = listing_inbox(K, Some("ICEiIyQlJicoKSorLC0uLw")).unwrap();
        assert_ne!(other.reader.as_ref().unwrap().send_key, reader.send_key);
        let reset = listing_inbox("MDEyMzQ1Njc4OTo7PD0-Pw", Some(LR)).unwrap();
        assert_ne!(reset.handle, member.handle);
    }

    #[test]
    fn a_key_that_is_not_22_canonical_characters_is_refused() {
        for bad in [
            "",
            "AAECAwQFBgcICQoLDA0OD",
            "AAECAwQFBgcICQoLDA0ODw=",
            "AAECAwQFBgcICQoLDA0ODx",
            "AAECAwQFBgcICQoLDA0OD+",
        ] {
            assert!(listing_inbox(bad, None).is_err(), "{bad:?} was taken");
            assert!(listing_inbox(K, Some(bad)).is_err() || bad.is_empty());
        }
        assert!(listing_inbox(K, Some(K)).is_err());
    }

    #[test]
    fn the_json_carries_the_reader_half_only_with_lr() {
        let asker: serde_json::Value =
            serde_json::from_str(&listing_inbox_json(K, None).unwrap()).unwrap();
        assert!(asker.get("sendKey").is_none());
        let empty: serde_json::Value =
            serde_json::from_str(&listing_inbox_json(K, Some("")).unwrap()).unwrap();
        assert_eq!(asker, empty);
        let member: serde_json::Value =
            serde_json::from_str(&listing_inbox_json(K, Some(LR)).unwrap()).unwrap();
        assert_eq!(member["handle"], asker["handle"]);
        assert!(member["sendKey"].is_string());
    }
}

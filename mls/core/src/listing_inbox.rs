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
//! A GOVERNED INBOX is a listing head that answers to a governed group's own
//! handle rather than to `lr` (docs/sealed-messages.md §A governed
//! inbox): its link (version 2, no group id), the admins' ask keys `lk.ak`
//! and the statement an admin stamps its calls over are below, with the
//! codec every client reads them through ([`governed_inbox_json`]).
//!
//! Golden vectors: `mls/fixtures/listing-inbox.json` (`cases`, and
//! `governed` for a governed inbox).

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

// ---- A governed inbox ------------------------------------------------------
//
// docs/sealed-messages.md §A governed inbox. A governed group (one
// whose state names stamp keys, `stk`) may take its link's asks in an inbox
// that answers to the GROUP'S OWN HANDLE (`CreateHandleRequest.governed_by`):
// the reader key `lr` alone neither changes nor reads it, and every call to
// it carries a governor proof, an admin's stamp over the inbox statement and
// the group's send key at that epoch. What every client shares, read here:
//
// - the GOVERNED LINK: version byte 2 and the join key `lk.k`, never the
//   group id ([`encode_link`], [`decode_link`]); its inbox is the listing
//   head [`listing_inbox`] derives from that key;
// - the ADMINS' ASK KEYS, `lk.ak`, and asks sealed to them, which only an
//   admin opens ([`ask_public_key`], [`seal_ask`], [`open_ask`],
//   [`ask_keys_of`]);
// - the INBOX STATEMENT an admin stamps a call over ([`inbox_statement`]).

/// The governed link's version byte. A group link's (docs/sealed-messages.md
/// §The link) is 1.
pub const GOVERNED_LINK_VERSION: u8 = 0x02;
/// The governed link's fragment, in characters: 17 bytes as unpadded
/// base64url.
pub const GOVERNED_LINK_FRAGMENT_CHARS: usize = 23;

/// A governed link's fragment: base64url, no padding, of the version byte 2
/// and the link's 16-byte join key (`lk.k`): 17 bytes, 23 characters. The
/// group id is not in it; everything a link holder needs is derived from
/// the key ([`listing_inbox`]).
pub fn encode_link(join_key: &str) -> Result<String> {
    let key = decode_listing_key(join_key, "the join key")?;
    let mut bytes = Vec::with_capacity(1 + LISTING_KEY_BYTES);
    bytes.push(GOVERNED_LINK_VERSION);
    bytes.extend_from_slice(&key);
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Read a governed link's fragment: the join key, as `lk.k` writes it, or
/// `None` for any other version byte (a group link's 1 included), a wrong
/// length, or a fragment that is not canonical unpadded base64url. Text up
/// to and including a `#` is skipped, so a whole link reads too.
pub fn decode_link(fragment: &str) -> Option<String> {
    let fragment = fragment.rsplit('#').next()?;
    if fragment.len() != GOVERNED_LINK_FRAGMENT_CHARS {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(fragment).ok()?;
    if URL_SAFE_NO_PAD.encode(&bytes) != fragment {
        return None;
    }
    let (&version, key) = bytes.split_first()?;
    if version != GOVERNED_LINK_VERSION || key.len() != LISTING_KEY_BYTES {
        return None;
    }
    Some(URL_SAFE_NO_PAD.encode(key))
}

/// The most ask keys read from `lk.ak` or sealed to: one per admin.
pub const MAX_ASK_KEYS: usize = 64;

/// The HKDF `info` prefix of an ask key's secret: `"peachy admin ask key
/// v1" ‖ 0x00 ‖ listing id`.
pub const ASK_KEY_DOMAIN: &str = "peachy admin ask key v1";
/// The HKDF `info` prefix of the key that wraps an ask's content key to one
/// admin: `"peachy admin ask v1" ‖ 0x00 ‖ E ‖ R`.
pub const ASK_SEAL_DOMAIN: &str = "peachy admin ask v1";
/// The version byte a sealed ask opens with. Version 2 names, in each slot,
/// the ask key it was sealed to (version 1, which did not, is refused).
pub const ASK_SEAL_VERSION: u8 = 0x02;
/// A wrapped content key: 32 bytes and AES-GCM's tag.
const WRAPPED_KEY_BYTES: usize = 32 + 16;
/// One admin's slot in a sealed ask: `R ‖ E ‖ w`.
const ASK_SLOT_BYTES: usize = 32 + 32 + WRAPPED_KEY_BYTES;

/// A 32-byte key as the state writes it: 43 canonical unpadded base64url
/// characters.
fn key32(v: &serde_json::Value) -> Option<[u8; 32]> {
    let text = v.as_str().filter(|t| t.len() == 43)?;
    let bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()?;
    (URL_SAFE_NO_PAD.encode(bytes) == text).then_some(bytes)
}

/// A lowercase hyphenated UUID.
fn is_actor(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

/// THE ADMINS' ASK KEYS a state names for its link's inbox, `lk.ak`:
/// `[{"a": actor, "e": ask key}]`, read leniently (an entry that does not
/// read is left out, as is a second entry for one actor, and an `ak` that
/// is not a list reads as none), then cut to the entries of the state's
/// admins, in `adm` order. An entry for anybody else is never a key of the
/// inbox, so no member who is not an admin is ever handed an asker's ask.
pub fn ask_keys_of(state: &serde_json::Map<String, serde_json::Value>) -> Vec<serde_json::Value> {
    let mut listed: Vec<(&str, &serde_json::Value)> = Vec::new();
    let entries = state
        .get("lk")
        .and_then(|lk| lk.get("ak"))
        .and_then(serde_json::Value::as_array);
    for entry in entries.into_iter().flatten().take(MAX_ASK_KEYS) {
        let Some(actor) = entry
            .get("a")
            .and_then(serde_json::Value::as_str)
            .filter(|a| is_actor(a))
        else {
            continue;
        };
        let Some(key) = entry.get("e").filter(|e| key32(e).is_some()) else {
            continue;
        };
        if listed.iter().all(|(seen, _)| *seen != actor) {
            listed.push((actor, key));
        }
    }
    crate::orders::admins(&serde_json::Value::Object(state.clone()))
        .iter()
        .filter_map(|admin| {
            listed
                .iter()
                .find(|(actor, _)| *actor == admin.as_str())
                .map(|(actor, key)| serde_json::json!({"a": actor, "e": key}))
        })
        .collect()
}

fn ask_secret(account_key: &[u8], listing_id: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let store_key = crate::account_store::account_store_key(account_key)?;
    if listing_id.is_empty() {
        return Err(Error::invalid("a listing id must not be empty"));
    }
    let mut info = Vec::with_capacity(ASK_KEY_DOMAIN.len() + 1 + listing_id.len());
    info.extend_from_slice(ASK_KEY_DOMAIN.as_bytes());
    info.push(0);
    info.extend_from_slice(listing_id);
    crate::account_store::hkdf32(store_key, &info)
}

/// An admin's ASK KEY for the inbox of `listing_id`: the public half, X25519
/// of the clamped secret `HKDF-SHA256(store key, salt = empty, info =
/// "peachy admin ask key v1" ‖ 0x00 ‖ listing id)`. Derived from the
/// account, so the same on all of a person's devices, and per listing, so
/// unlinkable across a group's links and to the person's stamp key.
pub fn ask_public_key(account_key: &[u8], listing_id: &[u8]) -> Result<[u8; 32]> {
    let secret = ask_secret(account_key, listing_id)?;
    Ok(curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*secret).to_bytes())
}

/// The key that wraps an ask's content key for the admin whose ask key is
/// `recipient`, from the X25519 secret both sides compute. `None` for a
/// shared secret of all zeros (a low-order point): nothing is sealed to it
/// and nothing opens under it.
fn ask_wrap_key(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    if shared.iter().all(|byte| *byte == 0) {
        return None;
    }
    let mut info = Vec::with_capacity(ASK_SEAL_DOMAIN.len() + 1 + 64);
    info.extend_from_slice(ASK_SEAL_DOMAIN.as_bytes());
    info.push(0);
    info.extend_from_slice(ephemeral);
    info.extend_from_slice(recipient);
    crate::account_store::hkdf32(shared, &info).ok()
}

/// AES-256-GCM under a key used for exactly one message, so with the zero
/// nonce the format names.
fn one_shot(key: &[u8; 32]) -> Result<aes_gcm::Aes256Gcm> {
    use aes_gcm::aead::KeyInit as _;
    aes_gcm::Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::invalid("an AES-256 key is 32 bytes"))
}

/// SEAL AN ASK TO THE ADMINS, with the content key and the ephemeral
/// secrets given (one per ask key): `0x02 ‖ n ‖ n × (R ‖ E ‖ w) ‖ c`, where
/// per ask key `R` with ephemeral pair `(e, E)`, `w = AES-256-GCM(HKDF-SHA256(
/// X25519(e, R), salt = empty, info = "peachy admin ask v1" ‖ 0x00 ‖ E ‖ R,
/// 32), nonce = 0^12, content key)` and `c = AES-256-GCM(content key, nonce
/// = 0^12, ask)`. Each slot names the ask key it is for, so an admin's device
/// tells an ask sealed to another admin from one sealed to nobody without
/// opening it ([`ask_fate`]). Every secret here is used once. [`seal_ask`]
/// draws them; this form exists so the fixture can pin the bytes.
pub fn seal_ask_with(
    ask_keys: &[[u8; 32]],
    ask: &[u8],
    content_key: &[u8; 32],
    ephemerals: &[[u8; 32]],
) -> Result<Vec<u8>> {
    use aes_gcm::aead::Aead as _;
    use curve25519_dalek::montgomery::MontgomeryPoint;
    if ask_keys.is_empty() || ask_keys.len() > MAX_ASK_KEYS || ask_keys.len() != ephemerals.len() {
        return Err(Error::invalid("an ask is sealed to 1 to 64 ask keys"));
    }
    let nonce = aes_gcm::Nonce::default();
    let mut out = Vec::with_capacity(2 + ask_keys.len() * ASK_SLOT_BYTES + ask.len() + 16);
    out.push(ASK_SEAL_VERSION);
    out.push(ask_keys.len() as u8);
    for (recipient, secret) in ask_keys.iter().zip(ephemerals) {
        let public = MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
        let shared = MontgomeryPoint(*recipient).mul_clamped(*secret).to_bytes();
        let wrap = ask_wrap_key(&shared, &public, recipient)
            .ok_or_else(|| Error::invalid("an ask key is not a usable X25519 key"))?;
        let wrapped = one_shot(&wrap)?
            .encrypt(&nonce, content_key.as_slice())
            .map_err(|_| Error::invalid("could not seal an ask"))?;
        out.extend_from_slice(recipient);
        out.extend_from_slice(&public);
        out.extend_from_slice(&wrapped);
    }
    let sealed = one_shot(content_key)?
        .encrypt(&nonce, ask)
        .map_err(|_| Error::invalid("could not seal an ask"))?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// SEAL AN ASK TO THE ADMINS ([`seal_ask_with`]) under a fresh content key
/// and a fresh ephemeral pair per admin. What an asker does before it seals
/// the ask under the listing id: a member who is not an admin, who could
/// derive the inbox from the state or be handed what waits in it, cannot
/// open it.
pub fn seal_ask(ask_keys: &[[u8; 32]], ask: &[u8]) -> Result<Vec<u8>> {
    let fill = |out: &mut [u8]| {
        getrandom::fill(out)
            .map_err(|err| Error::invalid(format!("no system randomness available: {err}")))
    };
    let mut content_key = zeroize::Zeroizing::new([0u8; 32]);
    fill(content_key.as_mut_slice())?;
    let mut ephemerals = zeroize::Zeroizing::new(vec![[0u8; 32]; ask_keys.len()]);
    for secret in ephemerals.iter_mut() {
        fill(secret)?;
    }
    seal_ask_with(ask_keys, ask, &content_key, &ephemerals)
}

/// The slots of a sealed ask, `(R, E, w)` each, and its body `c`; `None` for
/// bytes that are no version-2 sealed ask.
fn ask_slots(sealed: &[u8]) -> Option<(Vec<&[u8; ASK_SLOT_BYTES]>, &[u8])> {
    let (&[version, count], rest) = sealed.split_first_chunk::<2>()?;
    let slots = usize::from(count) * ASK_SLOT_BYTES;
    if version != ASK_SEAL_VERSION
        || count == 0
        || usize::from(count) > MAX_ASK_KEYS
        || rest.len() < slots
    {
        return None;
    }
    let (slots, body) = rest.split_at(slots);
    Some((slots.as_chunks::<ASK_SLOT_BYTES>().0.iter().collect(), body))
}

/// The ask key a slot names.
fn slot_key(slot: &[u8; ASK_SLOT_BYTES]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key.copy_from_slice(&slot[..32]);
    key
}

/// OPEN AN ASK sealed to this account's ask key for `listing_id`, or `None`
/// when no slot of it names that key, or the slot that does does not open
/// (it was sealed to other admins, or is not a sealed ask at all). Only a
/// slot naming this admin's key is tried.
pub fn open_ask(account_key: &[u8], listing_id: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>> {
    use aes_gcm::aead::Aead as _;
    use curve25519_dalek::montgomery::MontgomeryPoint;
    let secret = ask_secret(account_key, listing_id)?;
    let own = MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
    let Some((slots, body)) = ask_slots(sealed) else {
        return Ok(None);
    };
    let nonce = aes_gcm::Nonce::default();
    for slot in slots.into_iter().filter(|slot| slot_key(slot) == own) {
        let (ephemeral, wrapped) = slot[32..].split_at(32);
        let Ok(ephemeral) = <[u8; 32]>::try_from(ephemeral) else {
            continue;
        };
        let shared = MontgomeryPoint(ephemeral).mul_clamped(*secret).to_bytes();
        let Some(wrap) = ask_wrap_key(&shared, &ephemeral, &own) else {
            continue;
        };
        let Ok(content_key) = one_shot(&wrap)?.decrypt(&nonce, wrapped) else {
            continue;
        };
        let content_key = zeroize::Zeroizing::new(content_key);
        let Ok(content_key) = <[u8; 32]>::try_from(content_key.as_slice()) else {
            continue;
        };
        if let Ok(ask) = one_shot(&content_key)?.decrypt(&nonce, body) {
            return Ok(Some(ask));
        }
    }
    Ok(None)
}

/// WHAT AN ADMIN'S DEVICE DOES WITH AN ASK it took out of the inbox, read
/// from the ask keys its slots name ([`ask_fate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskFate {
    /// A slot names this admin's key: open it ([`open_ask`]). One that then
    /// does not open is junk, cleared at once: nobody else was meant to.
    Mine,
    /// No slot names this admin's key, but one names another admin's key the
    /// state lists now: left for that admin, whose device opens it or
    /// clears it as junk.
    Others,
    /// No slot names any key the state lists now, or it is no sealed ask:
    /// no admin can ever open it, so it is cleared at once.
    Nobody,
}

impl AskFate {
    /// The name the codec answers with.
    pub fn name(self) -> &'static str {
        match self {
            Self::Mine => "mine",
            Self::Others => "others",
            Self::Nobody => "nobody",
        }
    }
}

/// THE FATE OF A SEALED ASK for the admin whose ask key is `mine`, given the
/// ask keys the group's state lists now (`current`, [`ask_keys_of`]; this
/// admin's own entry may be among them).
pub fn ask_fate(sealed: &[u8], mine: &[u8; 32], current: &[[u8; 32]]) -> AskFate {
    let Some((slots, _)) = ask_slots(sealed) else {
        return AskFate::Nobody;
    };
    let named: Vec<[u8; 32]> = slots.into_iter().map(slot_key).collect();
    if named.contains(mine) {
        AskFate::Mine
    } else if named.iter().any(|key| current.contains(key)) {
        AskFate::Others
    } else {
        AskFate::Nobody
    }
}

/// The domain of an admin's stamp over a call to a governed inbox.
pub const INBOX_STATEMENT_DOMAIN: &str = "peachy governed inbox v1";

/// WHAT AN ADMIN STAMPS FOR A CALL TO A GOVERNED INBOX (docs/protocol/
/// sealed-messages.md §A governed inbox): the domain, the inbox's own handle
/// (so a stamp for one inbox never lands on another), then the call's op (a
/// link statement, an open, a close, a fetch, an acknowledgement's digest).
/// The stamp is the commit stamp over the GOVERNING group's handle at its
/// current epoch, by the admin's stamp key for that group, with this in a
/// commit's place and no set ([`crate::Client::inbox_proof`]); the server
/// takes it under that handle's live set, building these same bytes itself.
pub fn inbox_statement(inbox: &[u8; 32], op: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(INBOX_STATEMENT_DOMAIN.len() + 32 + op.len());
    out.extend_from_slice(INBOX_STATEMENT_DOMAIN.as_bytes());
    out.extend_from_slice(inbox);
    out.extend_from_slice(op);
    out
}

fn door_text<'a>(
    request: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<&'a str> {
    request
        .get(key)
        .ok_or_else(|| Error::invalid(format!("the request names no `{key}`")))?
        .as_str()
        .ok_or_else(|| Error::invalid(format!("`{key}` is not a string")))
}

/// THE GOVERNED INBOX CODEC: one request object in, one response object out,
/// both JSON text, like the event codec and for the same reason (a string
/// crosses the C ABI, JNI and wasm unchanged). Needs no client. `op` names
/// the call:
///
/// | `op` | Request | Response |
/// |---|---|---|
/// | `encodeLink` | `k`: the join key, 22 base64url characters | `fragment` |
/// | `decodeLink` | `fragment` | `link`: `{k}` or null |
/// | `askKeys` | `meta`: the group's state, as text | `keys`: `lk.ak` cut to the state's admins ([`ask_keys_of`]); empty for a state that does not read |
/// | `sealAsk` | `keys`: the preview's `ak`; `ask`: the signed seat ask, base64url | `sealed`, base64url: the ask sealed to the admins, to seal again under the listing id |
/// | `askFate` | `sealed`: an ask as it opened under the listing id, base64url; `mine`: this admin's ask key; `keys`: the ask keys the state lists now (`askKeys`' `e`s) | `fate`: `"mine"`, `"others"` or `"nobody"` ([`ask_fate`]); `"nobody"` for bytes that are no sealed ask |
///
/// A request that is not an object, names no known `op`, or lacks an
/// argument is an error ([`Error::InvalidArgument`]); a value that merely
/// does not read is a null in the response. Golden vectors: the `governed`
/// cases of `mls/fixtures/listing-inbox.json`.
pub fn governed_inbox_json(request_json: &str) -> Result<String> {
    use serde_json::{json, Value};
    let Ok(Value::Object(request)) = serde_json::from_str::<Value>(request_json) else {
        return Err(Error::invalid("a governed inbox request is a JSON object"));
    };
    let response = match door_text(&request, "op")? {
        "encodeLink" => json!({"fragment": encode_link(door_text(&request, "k")?)?}),
        "decodeLink" => {
            let link = decode_link(door_text(&request, "fragment")?).map(|k| json!({"k": k}));
            json!({"link": link})
        }
        "askKeys" => {
            let state = serde_json::from_str::<Value>(door_text(&request, "meta")?).ok();
            let keys = match state {
                Some(Value::Object(state)) => ask_keys_of(&state),
                _ => Vec::new(),
            };
            json!({"keys": keys})
        }
        "sealAsk" => {
            let keys = request
                .get("keys")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::invalid("`keys` is not a list"))?
                .iter()
                .map(|key| key32(key).ok_or_else(|| Error::invalid("an ask key is 32 bytes")))
                .collect::<Result<Vec<_>>>()?;
            let ask = URL_SAFE_NO_PAD
                .decode(door_text(&request, "ask")?)
                .map_err(|_| Error::invalid("`ask` is not base64url"))?;
            json!({"sealed": URL_SAFE_NO_PAD.encode(seal_ask(&keys, &ask)?)})
        }
        "askFate" => {
            let mine = request
                .get("mine")
                .and_then(key32)
                .ok_or_else(|| Error::invalid("`mine` is an ask key of 32 bytes"))?;
            let current: Vec<[u8; 32]> = request
                .get("keys")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::invalid("`keys` is not a list"))?
                .iter()
                .filter_map(key32)
                .collect();
            let sealed = URL_SAFE_NO_PAD
                .decode(door_text(&request, "sealed")?)
                .unwrap_or_default();
            json!({"fate": ask_fate(&sealed, &mine, &current).name()})
        }
        other => {
            return Err(Error::invalid(format!(
                "unknown governed inbox op {other:?}"
            )))
        }
    };
    serde_json::to_string(&response).map_err(|err| Error::invalid(err.to_string()))
}

/// What the fixture door asks as an ADMIN holding `account_key` (`actor`, its
/// actor id): `askKey{listingId}` → `{entry: {a, e}}`, the admin's `lk.ak`
/// entry; `openAsk{listingId, sealed}` → `{ask}`, null when it was not
/// sealed to this admin. Apps ask the same through a client
/// ([`crate::Client::ask_key`], [`crate::Client::open_ask`]).
#[cfg(feature = "fixture")]
pub(crate) fn admin_inbox_json(
    account_key: &[u8],
    actor: &str,
    request_json: &str,
) -> Result<String> {
    use serde_json::{json, Value};
    let Ok(Value::Object(request)) = serde_json::from_str::<Value>(request_json) else {
        return Err(Error::invalid("an admin inbox request is a JSON object"));
    };
    let listing_id = door_text(&request, "listingId")?.as_bytes();
    let b64 = |bytes: &[u8]| Value::String(URL_SAFE_NO_PAD.encode(bytes));
    let response = match door_text(&request, "op")? {
        "askKey" => json!({"entry": {
            "a": actor.to_ascii_lowercase(),
            "e": b64(&ask_public_key(account_key, listing_id)?),
        }}),
        "openAsk" => {
            let sealed = URL_SAFE_NO_PAD
                .decode(door_text(&request, "sealed")?)
                .map_err(|_| Error::invalid("`sealed` is not base64url"))?;
            let ask = open_ask(account_key, listing_id, &sealed)?;
            json!({"ask": ask.map(|ask| b64(&ask))})
        }
        other => return Err(Error::invalid(format!("unknown admin inbox op {other:?}"))),
    };
    serde_json::to_string(&response).map_err(|err| Error::invalid(err.to_string()))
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
    fn a_governed_link_is_the_key_alone_and_a_group_link_is_refused() {
        let fragment = encode_link(K).unwrap();
        assert_eq!(fragment.len(), GOVERNED_LINK_FRAGMENT_CHARS);
        assert_eq!(decode_link(&fragment).as_deref(), Some(K));
        let whole = format!("https://pchy.app/g/#{fragment}");
        assert_eq!(decode_link(&whole).as_deref(), Some(K));
        let mut bytes = URL_SAFE_NO_PAD.decode(&fragment).unwrap();
        bytes[0] = 1;
        assert_eq!(decode_link(&URL_SAFE_NO_PAD.encode(bytes)), None);
    }

    #[test]
    fn only_an_admins_ask_key_is_a_key_of_the_inbox() {
        let admin = "aaaaaaaa-0000-4000-8000-000000000000";
        let guest = "bbbbbbbb-0000-4000-8000-000000000000";
        let key = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let state = serde_json::json!({
            "v": 1, "adm": [admin],
            "lk": {"k": K, "r": LR, "a": "adm", "ak": [
                {"a": guest, "e": key}, {"a": admin, "e": "short"}, {"a": admin, "e": key}
            ]}
        });
        let keys = ask_keys_of(state.as_object().unwrap());
        assert_eq!(keys, vec![serde_json::json!({"a": admin, "e": key})]);
    }

    #[test]
    fn an_ask_opens_only_for_an_admin_it_was_sealed_to() {
        let (ada, cy) = ([1u8; 32], [2u8; 32]);
        let listing = b"e65eb28b-e9ab-4a01-96e3-cd051cff7523";
        let sealed = seal_ask(&[ask_public_key(&ada, listing).unwrap()], b"ask").unwrap();
        assert_eq!(
            open_ask(&ada, listing, &sealed).unwrap().as_deref(),
            Some(&b"ask"[..])
        );
        assert_eq!(open_ask(&cy, listing, &sealed).unwrap(), None);
        assert_eq!(open_ask(&ada, b"another listing", &sealed).unwrap(), None);
    }

    /// Junk in an admin's slot, an ask naming a co-host, and an ask
    /// naming nobody the state lists are told apart
    /// without opening anything, so no admin's device leaves junk in the
    /// inbox for a day.
    #[test]
    fn every_admin_tells_junk_from_a_co_hosts_ask() {
        let (ada, bo) = ([1u8; 32], [2u8; 32]);
        let listing = b"e65eb28b-e9ab-4a01-96e3-cd051cff7523";
        let ada_key = ask_public_key(&ada, listing).unwrap();
        let bo_key = ask_public_key(&bo, listing).unwrap();
        let current = [ada_key, bo_key];
        // A real ask to both.
        let both = seal_ask(&current, b"ask").unwrap();
        assert_eq!(ask_fate(&both, &ada_key, &current), AskFate::Mine);
        assert_eq!(ask_fate(&both, &bo_key, &current), AskFate::Mine);
        // Junk naming Bo: Ada leaves it for Bo, Bo's device finds it does
        // not open and clears it.
        let mut junk = seal_ask(&[bo_key], b"ask").unwrap();
        let wrapped = 2 + 64;
        junk[wrapped] ^= 0xff;
        assert_eq!(ask_fate(&junk, &ada_key, &current), AskFate::Others);
        assert_eq!(ask_fate(&junk, &bo_key, &current), AskFate::Mine);
        assert_eq!(open_ask(&bo, listing, &junk).unwrap(), None);
        // Sealed to a key nobody lists now (a former host, a made-up key).
        let stray = seal_ask(&[ask_public_key(&[9u8; 32], listing).unwrap()], b"ask").unwrap();
        assert_eq!(ask_fate(&stray, &ada_key, &current), AskFate::Nobody);
        // Bo alone left: an ask sealed to Ada only is sealed to nobody.
        let to_ada = seal_ask(&[ada_key], b"ask").unwrap();
        assert_eq!(ask_fate(&to_ada, &bo_key, &[bo_key]), AskFate::Nobody);
        assert_eq!(ask_fate(b"not an ask", &ada_key, &current), AskFate::Nobody);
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

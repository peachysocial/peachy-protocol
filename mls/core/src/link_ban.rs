// SPDX-License-Identifier: MIT
//! The link's refusal list: how a person a group banned is told so by their
//! own apps when they open the group's link, while nobody else can tell who
//! is on the list (docs/sealed-messages.md §The refusal list).
//!
//! A link holder has only the link's fragment, so a ban cannot be checked
//! against the link alone: the banned person holds the same fragment. It is
//! checked against WHO OPENS IT, with the one secret every device of an
//! account holds and nobody else does, the account identity key
//! ([`crate::account_identity`]). The server is not asked: it cannot open the
//! preview, and it never learns who is banned.
//!
//! ## The group's list: the state's key `lb`
//!
//! ```text
//! lb      {"s": <32-byte secret>, "b": <entries, 9 bytes each>}   (base64url)
//! S       X25519(s, 9)
//! beacon  HKDF-SHA256(ikm = X25519(s, P), salt = group id,
//!                     info = "peachy link ban v1" || S, L = 6)
//! check   SHA-256("peachy link ban entry v1" || actor id || beacon)[..3]
//! entry   beacon || check
//! ```
//!
//! `P` is the banned person's account identity key (Ed25519) through the
//! birational map. An entry is LIVE while its check matches an actor the
//! state's `ban` names, so it needs no position, and a ban lifted by any
//! build, one that does not know `lb` included, kills its entry at once.
//!
//! `lb` is a top-level key of its own, and `ban` and `lk` are untouched,
//! because every core and every client before this one carries an unknown
//! top-level key whole, and judges it as it judges any unknown key; a new
//! form inside `ban` or `lk` would split groups with builds no minimum moves
//! (docs/sealed-messages.md §The refusal list). A value that does not read is NO
//! list, never an unreadable state.
//!
//! ## The preview's block: its key `b`
//!
//! ```text
//! tag     HMAC-SHA256(beacon, "peachy link ban tag v1" || n)[..6]
//! b       {"s": S, "n": <16 fresh bytes>, "t": <100 slots of 6 bytes>}
//! ```
//!
//! Each live entry's tag sits in a random slot, every other slot is random
//! bytes, and `n` is fresh at each write, so a block says neither how many
//! people are banned nor, across two writes, whether anybody was added. A
//! preview carrying one is padded to [`LINK_PREVIEW_BLOCK_PAD`] bytes.
//!
//! ## Who can test whom
//!
//! A link holder sees `S` and the tags, never `s`, so it cannot test
//! anybody. The banned person computes `X25519(a, S)` with their own identity
//! secret `a`, the same point as `X25519(s, P)`. A holder of `s` (a member, or
//! a former member who kept it) can test anybody whose identity key it knows.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::account_identity::identity_seed;
use crate::credential::ED25519_PUBLIC_KEY_BYTES;
use crate::error::{Error, Result};

/// The state's key for the group's refusal list.
pub const LINK_BANS_KEY: &str = "lb";
/// The preview's key for its block.
pub const LINK_BAN_BLOCK_KEY: &str = "b";
/// The group's ban secret, `lb.s`: 32 bytes.
pub const LINK_BAN_KEY_BYTES: usize = 32;
/// `lb.s` as the state writes it: 32 bytes as unpadded base64url.
pub const LINK_BAN_KEY_CHARS: usize = 43;
/// A beacon: what a banned person's own app finds again.
pub const LINK_BAN_BEACON_BYTES: usize = 6;
/// An entry's check, binding it to the actor it bans.
pub const LINK_BAN_CHECK_BYTES: usize = 3;
/// An entry of `lb.b`: beacon, then check.
pub const LINK_BAN_ENTRY_BYTES: usize = LINK_BAN_BEACON_BYTES + LINK_BAN_CHECK_BYTES;
/// The most entries `lb.b` holds, and the block's slots: as many as `ban`
/// may hold ([`crate::policy::MAX_BANNED`]).
pub const LINK_BAN_SLOTS: usize = crate::policy::MAX_BANNED;
/// A slot of the block.
pub const LINK_BAN_TAG_BYTES: usize = 6;
/// The block's fresh nonce.
pub const LINK_BAN_NONCE_BYTES: usize = 16;
/// The block's length as JSON text, whatever it holds.
pub const LINK_BAN_BLOCK_JSON_BYTES: usize = 887;
/// A preview carrying a block is padded with spaces to exactly this many
/// bytes: its envelope is then 1,856 bytes, under the delivery service's
/// 2,048-byte cap on a preview, where the next 256-byte step would pad to
/// 2,176 and be refused.
pub const LINK_PREVIEW_BLOCK_PAD: usize = 1792;
/// Without a block, a preview is padded to a multiple of this, as every
/// client has always padded it (docs/sealed-messages.md §The preview).
pub const LINK_PREVIEW_BLOCK: usize = 256;

/// The HKDF `info` of a beacon, followed by `S`.
pub const LINK_BAN_BEACON_INFO: &[u8] = b"peachy link ban v1";
/// The SHA-256 label of an entry's check, followed by the actor id and the
/// beacon.
pub const LINK_BAN_CHECK_LABEL: &[u8] = b"peachy link ban entry v1";
/// The HMAC label of a tag, followed by the block's nonce.
pub const LINK_BAN_TAG_LABEL: &[u8] = b"peachy link ban tag v1";
/// The HKDF `info` that expands a block's seed into its nonce, its decoys
/// and its order ([`link_ban_block_seeded`]).
pub const LINK_BAN_BLOCK_INFO: &[u8] = b"peachy link ban block v1";

type HmacSha256 = Hmac<Sha256>;
type Beacon = [u8; LINK_BAN_BEACON_BYTES];
type Entry = [u8; LINK_BAN_ENTRY_BYTES];

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Unpadded base64url in its one spelling.
fn unb64(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

fn secret32(secret: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if secret.len() != LINK_BAN_KEY_BYTES {
        return Err(Error::invalid(format!(
            "a link ban secret is {LINK_BAN_KEY_BYTES} bytes, got {}",
            secret.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(secret);
    Ok(out)
}

fn object(bytes: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

// ---- The group's list --------------------------------------------------------

/// `lb` read: the secret and the entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkBans {
    pub secret: [u8; LINK_BAN_KEY_BYTES],
    pub entries: Vec<Entry>,
}

impl LinkBans {
    /// `lb` as the state writes it.
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "s": b64(&self.secret),
            "b": b64(&self.entries.concat()),
        })
    }
}

/// `lb` out of a state, when it reads: an object whose `s` is 43 characters
/// of 32 bytes and whose `b` is whole entries, at most [`LINK_BAN_SLOTS`].
pub fn read_link_bans(meta: &Map<String, Value>) -> Option<LinkBans> {
    let lb = meta.get(LINK_BANS_KEY)?.as_object()?;
    let s = lb.get("s")?.as_str()?;
    if s.len() != LINK_BAN_KEY_CHARS {
        return None;
    }
    let secret: [u8; 32] = unb64(s)?.try_into().ok()?;
    let raw = unb64(lb.get("b")?.as_str()?)?;
    if raw.len() % LINK_BAN_ENTRY_BYTES != 0 || raw.len() / LINK_BAN_ENTRY_BYTES > LINK_BAN_SLOTS {
        return None;
    }
    let entries = raw.as_chunks::<LINK_BAN_ENTRY_BYTES>().0.to_vec();
    Some(LinkBans { secret, entries })
}

/// The actors `ban` names, read leniently: the strings of a list, whatever
/// else it holds. (Whether `ban` reads is the policy's question; here a ban
/// only makes an entry live.)
fn banned_actors(meta: &Map<String, Value>) -> Vec<&str> {
    match meta.get("ban") {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn check_of(actor: &str, beacon: &Beacon) -> [u8; LINK_BAN_CHECK_BYTES] {
    let mut h = Sha256::new();
    h.update(LINK_BAN_CHECK_LABEL);
    h.update(actor.as_bytes());
    h.update(beacon);
    let full = h.finalize();
    let mut out = [0u8; LINK_BAN_CHECK_BYTES];
    out.copy_from_slice(&full[..LINK_BAN_CHECK_BYTES]);
    out
}

/// An entry of `lb.b` for `actor`.
pub fn link_ban_entry(actor: &str, beacon: &Beacon) -> Entry {
    let mut out = [0u8; LINK_BAN_ENTRY_BYTES];
    out[..LINK_BAN_BEACON_BYTES].copy_from_slice(beacon);
    out[LINK_BAN_BEACON_BYTES..].copy_from_slice(&check_of(actor, beacon));
    out
}

fn beacon_of_entry(entry: &Entry) -> Beacon {
    let mut b = [0u8; LINK_BAN_BEACON_BYTES];
    b.copy_from_slice(&entry[..LINK_BAN_BEACON_BYTES]);
    b
}

fn is_live(entry: &Entry, actors: &[&str]) -> bool {
    let beacon = beacon_of_entry(entry);
    actors
        .iter()
        .any(|a| check_of(a, &beacon)[..] == entry[LINK_BAN_BEACON_BYTES..])
}

/// The beacons of the state's LIVE entries: those whose check matches an
/// actor `ban` names. Empty without a readable `lb`.
pub fn live_beacons(meta: &Map<String, Value>) -> Vec<Beacon> {
    let Some(bans) = read_link_bans(meta) else {
        return Vec::new();
    };
    let actors = banned_actors(meta);
    bans.entries
        .iter()
        .filter(|e| is_live(e, &actors))
        .map(beacon_of_entry)
        .collect()
}

// ---- Beacons -----------------------------------------------------------------

/// `S`: the block's public point for `secret`.
pub fn link_ban_public(secret: &[u8]) -> Result<[u8; 32]> {
    let s = secret32(secret)?;
    Ok(X25519_BASEPOINT.mul_clamped(*s).to_bytes())
}

/// An Ed25519 account identity key as its X25519 point: in its one canonical
/// spelling, on the curve, of the prime order (as [`crate::device_seal`]
/// takes a device key).
fn montgomery(key: &[u8]) -> Result<MontgomeryPoint> {
    let key: [u8; ED25519_PUBLIC_KEY_BYTES] = key
        .try_into()
        .map_err(|_| Error::invalid("an account identity key is 32 bytes"))?;
    let point = CompressedEdwardsY(key)
        .decompress()
        .ok_or_else(|| Error::invalid("an account identity key is not a point on the curve"))?;
    if point.compress().to_bytes() != key {
        return Err(Error::invalid(
            "an account identity key is not canonically encoded",
        ));
    }
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(Error::invalid(
            "an account identity key is not of the prime order",
        ));
    }
    Ok(point.to_montgomery())
}

fn beacon_from(shared: &[u8; 32], public: &[u8; 32], group_id: &[u8]) -> Result<Beacon> {
    if shared.iter().all(|b| *b == 0) {
        return Err(Error::invalid("a link ban agreement is all zeros"));
    }
    let mut info = Vec::with_capacity(LINK_BAN_BEACON_INFO.len() + 32);
    info.extend_from_slice(LINK_BAN_BEACON_INFO);
    info.extend_from_slice(public);
    let mut out = [0u8; LINK_BAN_BEACON_BYTES];
    Hkdf::<Sha256>::new(Some(group_id), shared)
        .expand(&info, &mut out)
        .map_err(|_| Error::invalid("HKDF refused a beacon"))?;
    Ok(out)
}

/// The beacon of a ban, from the group's `secret` and the banned person's
/// account identity key (the `pdc1`'s account key on their leaf at a
/// removal, or on the KeyPackage that checked their seat ask at a denial).
pub fn link_ban_beacon(
    secret: &[u8],
    account_identity_key: &[u8],
    group_id: &[u8],
) -> Result<Beacon> {
    if group_id.is_empty() {
        return Err(Error::invalid("a link ban beacon needs a group id"));
    }
    let s = secret32(secret)?;
    let public = X25519_BASEPOINT.mul_clamped(*s).to_bytes();
    let point = montgomery(account_identity_key)?;
    let shared = Zeroizing::new(point.mul_clamped(*s).to_bytes());
    beacon_from(&shared, &public, group_id)
}

/// The beacon this account's own identity key finds under the block's `S`,
/// from the HELD account key in either form ([`crate::account_identity`]):
/// the X25519 secret is the Ed25519 signing scalar, the first half of
/// SHA-512 over the identity seed, clamped.
fn own_beacon(held_account_key: &[u8], public: &[u8; 32], group_id: &[u8]) -> Result<Beacon> {
    let seed = identity_seed(held_account_key)?;
    let mut digest = Sha512::digest(seed.as_slice());
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&digest[..32]);
    digest.as_mut_slice().zeroize();
    let shared = Zeroizing::new(MontgomeryPoint(*public).mul_clamped(*scalar).to_bytes());
    beacon_from(&shared, public, group_id)
}

// ---- The block ---------------------------------------------------------------

fn tag_of(beacon: &Beacon, nonce: &[u8]) -> Result<[u8; LINK_BAN_TAG_BYTES]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(beacon)
        .map_err(|_| Error::invalid("HMAC refused a beacon"))?;
    mac.update(LINK_BAN_TAG_LABEL);
    mac.update(nonce);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; LINK_BAN_TAG_BYTES];
    out.copy_from_slice(&full[..LINK_BAN_TAG_BYTES]);
    Ok(out)
}

fn fresh_seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::invalid("could not draw a seed"))?;
    Ok(seed)
}

/// The block (the preview's `b`) as JSON text, with its randomness (nonce,
/// decoys, order) expanded from `seed`, so a golden fixture can pin the
/// bytes. A writer passes a fresh seed every time ([`link_preview_with_block`]).
pub fn link_ban_block_seeded(secret: &[u8], beacons: &[Beacon], seed: &[u8]) -> Result<String> {
    if beacons.len() > LINK_BAN_SLOTS {
        return Err(Error::invalid(format!(
            "a link ban block holds at most {LINK_BAN_SLOTS} tags, got {}",
            beacons.len()
        )));
    }
    if seed.len() != 32 {
        return Err(Error::invalid("a block seed is 32 bytes"));
    }
    let public = link_ban_public(secret)?;
    // The nonce, a slot of random bytes per slot, then four bytes per swap.
    let decoy_bytes = LINK_BAN_SLOTS * LINK_BAN_TAG_BYTES;
    let mut stream = Zeroizing::new(vec![
        0u8;
        LINK_BAN_NONCE_BYTES + decoy_bytes + LINK_BAN_SLOTS * 4
    ]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(LINK_BAN_BLOCK_INFO, stream.as_mut_slice())
        .map_err(|_| Error::invalid("HKDF refused a block stream"))?;
    let nonce = &stream[..LINK_BAN_NONCE_BYTES];
    let decoys = &stream[LINK_BAN_NONCE_BYTES..LINK_BAN_NONCE_BYTES + decoy_bytes];
    let swaps = &stream[LINK_BAN_NONCE_BYTES + decoy_bytes..];

    let mut slots: Vec<[u8; LINK_BAN_TAG_BYTES]> = Vec::with_capacity(LINK_BAN_SLOTS);
    for beacon in beacons {
        slots.push(tag_of(beacon, nonce)?);
    }
    for i in beacons.len()..LINK_BAN_SLOTS {
        let mut decoy = [0u8; LINK_BAN_TAG_BYTES];
        decoy.copy_from_slice(&decoys[i * LINK_BAN_TAG_BYTES..(i + 1) * LINK_BAN_TAG_BYTES]);
        slots.push(decoy);
    }
    // Fisher-Yates. A 32-bit draw modulo at most 100 is biased by under
    // 2^-25 per swap, which names nothing.
    for i in (1..LINK_BAN_SLOTS).rev() {
        let at = i * 4;
        let draw = u32::from_be_bytes([swaps[at], swaps[at + 1], swaps[at + 2], swaps[at + 3]]);
        slots.swap(i, (draw as usize) % (i + 1));
    }
    let text = format!(
        "{{\"s\":\"{}\",\"n\":\"{}\",\"t\":\"{}\"}}",
        b64(&public),
        b64(nonce),
        b64(&slots.concat())
    );
    debug_assert_eq!(text.len(), LINK_BAN_BLOCK_JSON_BYTES);
    Ok(text)
}

/// A finished preview (its inner bytes, a JSON object padded with spaces)
/// with the group's block written in: unchanged when the state `meta` holds
/// no readable `lb`, or when the inner bytes are not a JSON object, or when
/// the preview with its block would pass [`LINK_PREVIEW_BLOCK_PAD`] (a name
/// escaped past the worst case the core pins). Otherwise the object gains
/// `"b"` as its last key (a `b` already there is replaced) and is padded to
/// exactly [`LINK_PREVIEW_BLOCK_PAD`] bytes. Every preview writer passes its
/// preview through here before sealing it (docs/sealed-messages.md §The preview).
pub fn link_preview_with_block(inner: &[u8], meta: &[u8]) -> Result<Vec<u8>> {
    let seed = fresh_seed()?;
    link_preview_with_block_seeded(inner, meta, seed.as_slice())
}

/// [`link_preview_with_block`] with the block's randomness from `seed`.
pub fn link_preview_with_block_seeded(inner: &[u8], meta: &[u8], seed: &[u8]) -> Result<Vec<u8>> {
    let Some(state) = object(meta) else {
        return Ok(inner.to_vec());
    };
    let Some(bans) = read_link_bans(&state) else {
        return Ok(inner.to_vec());
    };
    let Some(mut preview) = object(inner) else {
        return Ok(inner.to_vec());
    };
    let block = link_ban_block_seeded(&bans.secret, &live_beacons(&state), seed)?;
    // The client's keys, in the client's order and spelling: the text up to
    // its closing brace, then the block.
    preview.remove(LINK_BAN_BLOCK_KEY);
    let mut text = serde_json::to_string(&Value::Object(preview))
        .map_err(|_| Error::invalid("a preview writes as JSON"))?;
    if let Some(kept) = verbatim_without_block(inner) {
        text = kept;
    }
    let head = text
        .trim_end()
        .strip_suffix('}')
        .unwrap_or(&text)
        .to_owned();
    let sep = if head.trim_end().ends_with('{') {
        ""
    } else {
        ","
    };
    let mut out = format!("{head}{sep}\"{LINK_BAN_BLOCK_KEY}\":{block}}}").into_bytes();
    if out.len() > LINK_PREVIEW_BLOCK_PAD {
        return Ok(inner.to_vec());
    }
    out.resize(LINK_PREVIEW_BLOCK_PAD, b' ');
    Ok(out)
}

/// The client's own text, trailing spaces gone, when it carries no `b`
/// (the usual case): written byte for byte so its keys keep their order.
fn verbatim_without_block(inner: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(inner).ok()?.trim_end();
    let map = object(text.as_bytes())?;
    (!map.contains_key(LINK_BAN_BLOCK_KEY) && text.ends_with('}')).then(|| text.to_owned())
}

/// Whether the preview `preview_inner` (its inner bytes) refuses the account
/// whose HELD account key is `held_account_key`, for the group `group_id`:
/// its block holds this account's tag. Anything that does not read (no
/// block, a malformed one, an all-zero agreement) answers false, and the
/// preview opens as it did before there were blocks.
pub fn link_ban_test(held_account_key: &[u8], group_id: &[u8], preview_inner: &[u8]) -> bool {
    test_inner(held_account_key, group_id, preview_inner).unwrap_or(false)
}

fn test_inner(held_account_key: &[u8], group_id: &[u8], preview_inner: &[u8]) -> Option<bool> {
    if group_id.is_empty() {
        return None;
    }
    let preview = object(preview_inner)?;
    let block = preview.get(LINK_BAN_BLOCK_KEY)?.as_object()?;
    let public: [u8; 32] = unb64(block.get("s")?.as_str()?)?.try_into().ok()?;
    let nonce = unb64(block.get("n")?.as_str()?)?;
    if nonce.len() != LINK_BAN_NONCE_BYTES {
        return None;
    }
    let tags = unb64(block.get("t")?.as_str()?)?;
    if tags.len() != LINK_BAN_SLOTS * LINK_BAN_TAG_BYTES {
        return None;
    }
    let beacon = own_beacon(held_account_key, &public, group_id).ok()?;
    let mine = tag_of(&beacon, &nonce).ok()?;
    Some(tags.as_chunks::<LINK_BAN_TAG_BYTES>().0.contains(&mine))
}

// ---- The write (behind `groups.link_ban_refusal`) -----------------------------

/// The state's next `lb` (JSON text) after an admin's device bans `actor`,
/// whose account identity key is `account_identity_key`: the state's own
/// secret (a fresh one when it has no readable `lb`), its entries that are
/// still live once `actor` is banned, and `actor`'s entry (not twice).
/// `meta` is the state AS IT WILL BE COMMITTED, `actor` already in its
/// `ban`. `None` when the key gives no beacon (not a canonical prime-order
/// point) or the state with the new `lb` would pass
/// [`crate::group_meta::MAX_GROUP_META_BYTES`]: the device then bans
/// without an entry, as every build before this one does.
pub fn link_bans_after_ban(
    meta: &[u8],
    actor: &str,
    account_identity_key: &[u8],
    group_id: &[u8],
) -> Result<Option<String>> {
    let mut secret = Zeroizing::new([0u8; LINK_BAN_KEY_BYTES]);
    getrandom::fill(secret.as_mut_slice())
        .map_err(|_| Error::invalid("could not draw a link ban secret"))?;
    link_bans_after_ban_minting(
        meta,
        actor,
        account_identity_key,
        group_id,
        secret.as_slice(),
    )
}

/// [`link_bans_after_ban`], minting `fresh_secret` when the state has no
/// readable `lb`.
pub fn link_bans_after_ban_minting(
    meta: &[u8],
    actor: &str,
    account_identity_key: &[u8],
    group_id: &[u8],
    fresh_secret: &[u8],
) -> Result<Option<String>> {
    let state = object(meta).ok_or_else(|| Error::invalid("a group's state is a JSON object"))?;
    let actors = banned_actors(&state);
    if !actors.contains(&actor) {
        return Err(Error::invalid(
            "the state passed in does not ban the actor yet",
        ));
    }
    let (secret, mut entries) = match read_link_bans(&state) {
        Some(bans) => (bans.secret, bans.entries),
        None => (*secret32(fresh_secret)?, Vec::new()),
    };
    let Ok(beacon) = link_ban_beacon(&secret, account_identity_key, group_id) else {
        return Ok(None);
    };
    entries.retain(|e| is_live(e, &actors));
    let entry = link_ban_entry(actor, &beacon);
    if !entries.contains(&entry) {
        entries.push(entry);
    }
    // `ban` holds at most as many, so this drops nothing an honest state
    // holds; a state carrying more is cut, oldest first.
    if entries.len() > LINK_BAN_SLOTS {
        entries.drain(..entries.len() - LINK_BAN_SLOTS);
    }
    let next = LinkBans { secret, entries }.to_json();
    let text = serde_json::to_string(&next).map_err(|_| Error::invalid("lb writes as JSON"))?;
    let old_len = state
        .get(LINK_BANS_KEY)
        .map(|v| serde_json::to_string(v).map(|s| s.len() + 5).unwrap_or(0))
        .unwrap_or(0);
    let new_len = meta.len() - old_len.min(meta.len()) + text.len() + 6;
    if new_len > crate::group_meta::MAX_GROUP_META_BYTES {
        return Ok(None);
    }
    Ok(Some(text))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::account_identity::account_identity_public_key;

    const GROUP: &[u8] = b"0f0e0d0c-0b0a-4908-8706-050403020100";
    const SECRET: [u8; 32] = [0x5a; 32];
    const CY: &str = "cccccccc-0000-4000-8000-000000000000";
    const DE: &str = "dddddddd-0000-4000-8000-000000000000";

    fn account(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn public(byte: u8) -> [u8; 32] {
        account_identity_public_key(&account(byte)).unwrap()
    }

    fn preview() -> Vec<u8> {
        let mut p = br#"{"v":1,"n":"Book club","c":3,"ap":false}"#.to_vec();
        p.resize(256, b' ');
        p
    }

    /// A state banning `bans`, with the `lb` that bans each one with an entry.
    fn state(bans: &[(&str, u8)], entries: &[(&str, u8)]) -> Vec<u8> {
        let lb = LinkBans {
            secret: SECRET,
            entries: entries
                .iter()
                .map(|(a, k)| {
                    link_ban_entry(a, &link_ban_beacon(&SECRET, &public(*k), GROUP).unwrap())
                })
                .collect(),
        };
        serde_json::json!({
            "v": 1,
            "n": "Book club",
            "lk": {"k": "AAAAAAAAAAAAAAAAAAAAAA", "r": "RRRRRRRRRRRRRRRRRRRRRR", "a": "any"},
            "ban": bans.iter().map(|(a, _)| *a).collect::<Vec<_>>(),
            "lb": lb.to_json(),
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn the_banned_account_finds_its_tag_and_nobody_else_does() {
        let meta = state(&[(CY, 1), (DE, 2)], &[(CY, 1), (DE, 2)]);
        let p = link_preview_with_block(&preview(), &meta).unwrap();
        assert_eq!(p.len(), LINK_PREVIEW_BLOCK_PAD);
        assert!(p.starts_with(br#"{"v":1,"n":"Book club","c":3,"ap":false,"b":{"s":""#));
        assert!(link_ban_test(&account(1), GROUP, &p));
        assert!(link_ban_test(&account(2), GROUP, &p));
        assert!(!link_ban_test(&account(3), GROUP, &p));
        assert!(!link_ban_test(&account(1), b"another group", &p));
        // The preview still reads as one: an old reader ignores `b`.
        let read: Value = serde_json::from_slice(&p).unwrap();
        assert_eq!(read["n"], "Book club");
    }

    #[test]
    fn a_lifted_ban_kills_its_entry_whoever_lifted_it() {
        // DE's ban lifted by a build that carried `lb` without knowing it.
        let meta = state(&[(CY, 1)], &[(CY, 1), (DE, 2)]);
        let p = link_preview_with_block(&preview(), &meta).unwrap();
        assert!(link_ban_test(&account(1), GROUP, &p));
        assert!(!link_ban_test(&account(2), GROUP, &p));
        // An entry moved onto another actor is dead too.
        let swapped = state(&[(DE, 1)], &[(CY, 1)]);
        let p = link_preview_with_block(&preview(), &swapped).unwrap();
        assert!(!link_ban_test(&account(1), GROUP, &p));
    }

    #[test]
    fn the_two_key_form_tests_by_its_identity_root() {
        let mut two = [0u8; 64];
        two[..32].copy_from_slice(&[9; 32]);
        two[32..].copy_from_slice(&account(4));
        let key = account_identity_public_key(&two).unwrap();
        let lb = LinkBans {
            secret: SECRET,
            entries: vec![link_ban_entry(
                CY,
                &link_ban_beacon(&SECRET, &key, GROUP).unwrap(),
            )],
        };
        let meta = serde_json::json!({"v": 1, "ban": [CY], "lb": lb.to_json()}).to_string();
        let p = link_preview_with_block(&preview(), meta.as_bytes()).unwrap();
        assert!(link_ban_test(&two, GROUP, &p));
        assert!(!link_ban_test(&[9; 32], GROUP, &p));
    }

    #[test]
    fn a_block_is_fresh_at_each_write_and_the_same_size_whatever_it_holds() {
        let meta = state(&[(CY, 1)], &[(CY, 1)]);
        let a = link_preview_with_block(&preview(), &meta).unwrap();
        let b = link_preview_with_block(&preview(), &meta).unwrap();
        let none = link_preview_with_block(&preview(), &state(&[], &[])).unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), none.len());
        assert!(!link_ban_test(&account(1), GROUP, &none));
    }

    #[test]
    fn without_a_list_the_preview_is_untouched() {
        let plain = br#"{"v":1,"n":"x","lk":{"k":"AAAAAAAAAAAAAAAAAAAAAA","r":"RRRRRRRRRRRRRRRRRRRRRR","a":"any"}}"#;
        assert_eq!(
            link_preview_with_block(&preview(), plain).unwrap(),
            preview()
        );
        let junk = br#"{"v":1,"lb":{"s":"short","b":""}}"#;
        assert_eq!(
            link_preview_with_block(&preview(), junk).unwrap(),
            preview()
        );
        assert_eq!(
            link_preview_with_block(b"not json", &state(&[], &[])).unwrap(),
            b"not json"
        );
    }

    #[test]
    fn a_block_that_does_not_read_names_nobody() {
        for junk in [
            "".to_owned(),
            "{}".to_owned(),
            r#"{"v":1,"b":[]}"#.to_owned(),
            r#"{"v":1,"b":{"s":"x","n":"y","t":"z"}}"#.to_owned(),
            // An all-zero point agrees to zeros: not banned.
            format!(
                r#"{{"v":1,"b":{{"s":"{}","n":"{}","t":"{}"}}}}"#,
                b64(&[0; 32]),
                b64(&[0; 16]),
                b64(&[0; 600])
            ),
        ] {
            assert!(
                !link_ban_test(&account(1), GROUP, junk.as_bytes()),
                "{junk}"
            );
        }
    }

    #[test]
    fn the_write_mints_once_keeps_live_entries_and_adds_one() {
        let first = serde_json::json!({"v": 1, "ban": [CY]}).to_string();
        let lb = link_bans_after_ban_minting(first.as_bytes(), CY, &public(1), GROUP, &SECRET)
            .unwrap()
            .unwrap();
        let lb: Value = serde_json::from_str(&lb).unwrap();
        assert_eq!(lb["s"], b64(&SECRET));
        // DE banned next; CY's entry stays, DE's is added, once.
        let second = serde_json::json!({"v": 1, "ban": [CY, DE], "lb": lb}).to_string();
        let lb2 = link_bans_after_ban_minting(second.as_bytes(), DE, &public(2), GROUP, &[1; 32])
            .unwrap()
            .unwrap();
        let again = serde_json::json!({"v": 1, "ban": [CY, DE], "lb": serde_json::from_str::<Value>(&lb2).unwrap()}).to_string();
        let lb3 = link_bans_after_ban_minting(again.as_bytes(), DE, &public(2), GROUP, &[1; 32])
            .unwrap()
            .unwrap();
        assert_eq!(lb2, lb3);
        let read = read_link_bans(&object(again.as_bytes()).unwrap()).unwrap();
        assert_eq!(read.secret, SECRET);
        assert_eq!(read.entries.len(), 2);
        // CY lifted (by anybody), then EF banned: CY's dead entry goes.
        let ef = "efefefef-0000-4000-8000-000000000000";
        let third = serde_json::json!({"v": 1, "ban": [DE, ef], "lb": serde_json::from_str::<Value>(&lb2).unwrap()}).to_string();
        let lb4 = link_bans_after_ban_minting(third.as_bytes(), ef, &public(3), GROUP, &[1; 32])
            .unwrap()
            .unwrap();
        let state4 = serde_json::json!({"ban": [DE, ef], "lb": serde_json::from_str::<Value>(&lb4).unwrap()});
        assert_eq!(
            read_link_bans(state4.as_object().unwrap())
                .unwrap()
                .entries
                .len(),
            2
        );
    }

    #[test]
    fn the_write_refuses_a_state_that_does_not_ban_the_actor_and_skips_a_bad_key() {
        let none = serde_json::json!({"v": 1, "ban": [DE]}).to_string();
        assert!(
            link_bans_after_ban_minting(none.as_bytes(), CY, &public(1), GROUP, &SECRET).is_err()
        );
        let banned = serde_json::json!({"v": 1, "ban": [CY]}).to_string();
        let mut identity = [0u8; 32];
        identity[0] = 1;
        for bad in [&identity[..], &[0xff; 32][..], &[1; 31][..]] {
            assert_eq!(
                link_bans_after_ban_minting(banned.as_bytes(), CY, bad, GROUP, &SECRET).unwrap(),
                None
            );
        }
    }

    #[test]
    fn the_write_skips_an_entry_past_the_states_cap() {
        let filler = "x".repeat(crate::group_meta::MAX_GROUP_META_BYTES - 60);
        let big = serde_json::json!({"v": 1, "t": filler, "ban": [CY]}).to_string();
        assert_eq!(
            link_bans_after_ban_minting(big.as_bytes(), CY, &public(1), GROUP, &SECRET).unwrap(),
            None
        );
    }
}

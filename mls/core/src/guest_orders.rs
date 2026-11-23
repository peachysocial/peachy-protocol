// SPDX-License-Identifier: MIT
//! A GUEST COMMUNITY'S ORDERS in a shared group
//! (docs/sealed-messages.md §Guest orders).
//!
//! A group shared from its owner community into guest communities is the
//! owner's: in an admin-run group only its admins remove anyone, and they
//! seldom hold a guest community's group. So a guest's admins remove their
//! own people the way a community's admins manage its groups from outside
//! (`crate::orders`), with two changes that let an owner admin's device check
//! the order without holding the guest's group:
//!
//! - THE SHARE RECORD. The group's own `sh` entry for the guest names the
//!   guest's pinned group (`gg`), a digest of its admins and their stamp keys
//!   for that group (`sd`, [`admins_digest`]) and the people the share placed
//!   in the group (`p`, [`placement_tag`]). It is the group's sealed state:
//!   only its admins write it, and every device of the group holds it.
//! - THE SIGNATURE. A `guest-order` frame is signed with the guest admin's
//!   STAMP KEY for the guest's group (`crate::stamps`), named in `ks` (the
//!   guest group's `stk`). The record's digest anchors `ks`; a chain of
//!   links (`l`), each signed by a key of the set before, moves it when the
//!   guest's admins change. The server's stamp set for the guest group's
//!   handle must equal `ks`, which can only make a device wait.
//! - THE SIGNER CERTIFICATE (`ac`). The record, the links and the server's
//!   set say which keys are the guest's admins' keys; none of them can say
//!   whose a key is, since one guest admin can sign a link and replace the
//!   server's set. So every order also carries the signer's ACCOUNT
//!   IDENTITY KEY saying "this stamp key is mine in this group"
//!   ([`crate::account_identity::guest_signer_statement`]), and a host
//!   treats a copy as verified only once it has proven that identity key is
//!   the named person's, from its own pins or the key transparency log,
//!   never from anything the guest's admins or the server say
//!   ([`SignerKeys`], `crate::group::Client::guest_sign`'s `signers`).
//! - THE KEY LINKS IN THE GUEST GROUP'S OWN STATE (contract L). Every
//!   commit that changes a governed group's `stk` carries, in the same
//!   state, a link from the set before to the set after, signed by the
//!   committing device's stamp key ([`with_state_link`], `glk`, the newest
//!   [`MAX_GUEST_LINKS`] within [`MAX_STATE_LINKS_BYTES`]). So every guest
//!   admin's device holds every link it needs, and the signing door attaches
//!   the chain to each order itself ([`chain_to`]): no client signs one.
//!   A host that can't reach an order's keys yet HOLDS it (`wait`), and
//!   judges it again with the links of the other copies it holds for the
//!   same guest (`heldLinks`).
//!
//! [`judge_guest_order`] decides, for one device, what a frame does in the
//! shared group: drop it, wait, leave it to another device, or carry it out,
//! with the people to remove and the group's whole next state. It never adds,
//! bans or makes anyone anything, and it never names an owner member, one of
//! the group's admins, or a person another community placed.
//! [`guest_leavers`] is the same "who goes" rule for the owner's own Stop
//! sharing. Nothing here commits, sends or remembers.

use std::collections::BTreeMap;

use base64::Engine as _;
use ed25519_dalek::{SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::orders::{
    admins, is_order_id, strict_object, ORDER_MAX_AGE_SECONDS, ORDER_MAX_AHEAD_SECONDS,
    ORDER_MAX_PEOPLE,
};
use crate::stamps::StampEntry;

/// The label of the statement a guest order's signature covers.
pub const GUEST_ORDER_LABEL: &[u8] = b"peachy guest order v1";
/// The label of a link between two of a guest group's admin sets.
pub const GUEST_KEYS_LABEL: &[u8] = b"peachy guest keys v1";
/// The label of a guest group's admins digest.
pub const GUEST_ADMINS_LABEL: &[u8] = b"peachy guest admins v1";
/// The label of a placement tag.
pub const GUEST_SEAT_LABEL: &[u8] = b"peachy guest seat v1";
/// The label of a guest order's local id ([`guest_order_id`]).
pub const GUEST_ORDER_ID_LABEL: &[u8] = b"peachy guest order id v1";
/// A placement tag's length, in base64url characters (6 bytes).
pub const GUEST_TAG_CHARS: usize = 8;
/// The most placement tags a group's `sh` holds, across all its guests.
pub const MAX_GUEST_TAGS: usize = 512;
/// The most links one order carries, and the most a state's `glk` keeps.
pub const MAX_GUEST_LINKS: usize = 4;
/// The state key holding a governed group's key links (contract L): the
/// newest links between its admin sets, oldest first, each `{f, s}` as an
/// order's `l` writes it. Positional: link i leads to link i+1's `f`, the
/// last to the state's `stk`.
pub const GUEST_LINKS_KEY: &str = "glk";
/// The most bytes `glk` takes; the oldest links go first, the newest stays.
pub const MAX_STATE_LINKS_BYTES: usize = 6 * 1024;
/// The most links of other held copies a judge searches with an order's own
/// (`heldLinks`).
pub const MAX_HELD_LINKS: usize = 16;
/// A signer certificate's bytes: the identity key (32), then its signature
/// (64).
pub const GUEST_SIGNER_CERT_BYTES: usize = 96;
/// A signer certificate as the frame's `ac` writes it, base64url without
/// padding.
pub const GUEST_SIGNER_CERT_CHARS: usize = 128;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// What a guest order does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestKind {
    /// Remove these people (lowercase actor ids, distinct, sorted).
    Remove(Vec<String>),
    /// The guest stops sharing the group: every person its record places
    /// goes, and the guest leaves `sh`.
    Leave,
    /// Move the record to the guest's admins now; nobody is removed.
    Keys,
}

impl GuestKind {
    fn name(&self) -> &'static str {
        match self {
            GuestKind::Remove(_) => "rm",
            GuestKind::Leave => "leave",
            GuestKind::Keys => "keys",
        }
    }
}

/// One link: an admin set of the guest's group, and a signature by one of
/// its keys over the move to the next set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestLink {
    pub from: Vec<StampEntry>,
    pub sig: [u8; 64],
}

/// THE SIGNER CERTIFICATE (`ac`): the signer's account identity key, and
/// its signature over [`crate::account_identity::guest_signer_statement`]
/// for the guest group, the signer and the stamp key `ks` gives them.
/// Neither the order's signature nor its id covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerCert {
    /// The signer's public account identity key.
    pub ik: [u8; 32],
    pub sig: [u8; 64],
}

impl SignerCert {
    /// Made with the identity key of `account_key` (either form): the
    /// certificate `guest_sign` attaches to every order it signs.
    pub fn sign(account_key: &[u8], gg: &str, actor: &str, stamp_key: &[u8; 32]) -> Result<Self> {
        Ok(SignerCert {
            ik: crate::account_identity::account_identity_public_key(account_key)?,
            sig: crate::account_identity::sign_guest_signer(account_key, gg, actor, stamp_key)?,
        })
    }

    /// Made with an identity signing key already derived
    /// (`crate::account_identity::identity_signing_key`).
    pub(crate) fn sign_by(
        identity: &SigningKey,
        gg: &str,
        actor: &str,
        stamp_key: &[u8; 32],
    ) -> Result<Self> {
        Ok(SignerCert {
            ik: identity.verifying_key().to_bytes(),
            sig: crate::account_identity::sign_guest_signer_by(identity, gg, actor, stamp_key)?,
        })
    }

    /// `ik ‖ sig`.
    pub fn to_bytes(&self) -> [u8; GUEST_SIGNER_CERT_BYTES] {
        let mut out = [0u8; GUEST_SIGNER_CERT_BYTES];
        out[..32].copy_from_slice(&self.ik);
        out[32..].copy_from_slice(&self.sig);
        out
    }

    /// The frame's `ac`.
    pub fn encode(&self) -> String {
        B64.encode(self.to_bytes())
    }

    /// Reads an `ac`: exactly 128 base64url characters, 96 bytes, an `ik`
    /// that is a usable Ed25519 point.
    pub fn decode(text: &str) -> Option<Self> {
        if text.len() != GUEST_SIGNER_CERT_CHARS {
            return None;
        }
        let bytes = B64.decode(text).ok()?;
        let bytes: [u8; GUEST_SIGNER_CERT_BYTES] = bytes.try_into().ok()?;
        let mut ik = [0u8; 32];
        ik.copy_from_slice(&bytes[..32]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[32..]);
        crate::stamps::usable_key(&ik).then_some(SignerCert { ik, sig })
    }

    /// Whether it says `stamp_key` is `actor`'s in `gg`, under its own `ik`.
    pub fn verifies(&self, gg: &str, actor: &str, stamp_key: &[u8; 32]) -> bool {
        crate::account_identity::verify_guest_signer(&self.ik, gg, actor, stamp_key, &self.sig)
    }
}

/// THE PROVEN SIGNERS a host judges with (`signerKeys`): for each actor, the
/// account identity keys this device proved are that person's
/// (`crate::group::Client::guest_sign`'s `signers`, the only writer). A
/// client passes the object through unchanged and never builds one.
pub type SignerKeys = BTreeMap<String, Vec<[u8; 32]>>;

/// Reads `signerKeys`, `{actor: [ik base64url…]}`; absent or null is empty.
/// An entry that does not read is refused.
pub fn signer_keys_from_json(v: Option<&Value>) -> Result<SignerKeys> {
    let mut out = SignerKeys::new();
    let map = match v {
        None | Some(Value::Null) => return Ok(out),
        Some(Value::Object(m)) => m,
        Some(_) => return Err(Error::invalid("`signerKeys` is an object")),
    };
    for (actor, keys) in map {
        let actor = actor.to_ascii_lowercase();
        if !crate::orders::is_actor(&actor) {
            return Err(Error::invalid("`signerKeys` is keyed by actor ids"));
        }
        let list = keys
            .as_array()
            .ok_or_else(|| Error::invalid("`signerKeys` holds arrays of keys"))?;
        let held = out.entry(actor).or_default();
        for k in list {
            let key: [u8; 32] = k
                .as_str()
                .and_then(|t| B64.decode(t).ok())
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| Error::invalid("a `signerKeys` key is 32 bytes, base64url"))?;
            if !held.contains(&key) {
                held.push(key);
            }
        }
    }
    Ok(out)
}

/// `signerKeys` as the door writes it, each actor's keys sorted and
/// distinct.
pub fn signer_keys_to_json(keys: &SignerKeys) -> Value {
    let mut m = Map::new();
    for (actor, list) in keys {
        let mut l: Vec<String> = list.iter().map(|k| B64.encode(k)).collect();
        l.sort();
        l.dedup();
        m.insert(actor.clone(), json!(l));
    }
    Value::Object(m)
}

/// Whether `keys` proves the order's signer: it lists the certificate's
/// `ik` under `a` (the judge's step 5b).
pub fn signer_proven(order: &GuestOrder, keys: &SignerKeys) -> bool {
    keys.get(&order.signer)
        .is_some_and(|l| l.contains(&order.cert.ik))
}

/// The fields of a guest order its signer chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestOrderBody {
    pub o: String,
    pub at: u64,
    /// The shared group, lowercase.
    pub g: String,
    /// The guest community, lowercase.
    pub c: String,
    /// The guest community's pinned group, lowercase.
    pub gg: String,
    pub kind: GuestKind,
}

/// A guest order as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestOrder {
    pub body: GuestOrderBody,
    /// The guest group's admins and their stamp keys, as the signer holds it.
    pub keys: Vec<StampEntry>,
    /// The signer's actor; `keys` names them.
    pub signer: String,
    pub sig: [u8; 64],
    pub links: Vec<GuestLink>,
    /// The signer certificate (`ac`).
    pub cert: SignerCert,
}

impl GuestOrder {
    /// This order's local id ([`guest_order_id`]).
    pub fn id(&self) -> String {
        guest_order_id(&self.body, &self.signer)
    }

    /// The read form a client keeps and draws: the wire's keys without
    /// `peachy`, `v`, `ks`, `s`, `l` and `ac`, and the order's local `id`
    /// ([`guest_order_id`]), which never goes on the wire.
    pub fn to_json(&self) -> Value {
        let mut m = self.fields();
        m.insert("id".into(), json!(self.id()));
        Value::Object(m)
    }

    /// The signed fields as the wire writes them.
    fn fields(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("o".into(), json!(self.body.o));
        m.insert("at".into(), json!(self.body.at));
        m.insert("g".into(), json!(self.body.g));
        m.insert("c".into(), json!(self.body.c));
        m.insert("gg".into(), json!(self.body.gg));
        m.insert("k".into(), json!(self.body.kind.name()));
        if let GuestKind::Remove(p) = &self.body.kind {
            m.insert("p".into(), json!(p));
        }
        m.insert("a".into(), json!(self.signer));
        m
    }

    /// The wire frame.
    pub fn encode(&self) -> String {
        let mut m = Map::new();
        m.insert("peachy".into(), json!("guest-order"));
        m.insert("v".into(), json!(1));
        m.extend(self.fields());
        m.insert(
            "ks".into(),
            Value::Array(self.keys.iter().map(StampEntry::to_json).collect()),
        );
        m.insert("s".into(), json!(B64.encode(self.sig)));
        m.insert("ac".into(), json!(self.cert.encode()));
        if !self.links.is_empty() {
            m.insert(
                "l".into(),
                Value::Array(
                    self.links
                        .iter()
                        .map(|l| {
                            json!({
                                "f": l.from.iter().map(StampEntry::to_json).collect::<Vec<_>>(),
                                "s": B64.encode(l.sig),
                            })
                        })
                        .collect(),
                ),
            );
        }
        Value::Object(m).to_string()
    }
}

fn id(v: Option<&Value>) -> Option<String> {
    let lower = v?.as_str()?.to_ascii_lowercase();
    crate::orders::is_actor(&lower).then_some(lower)
}

fn sig_of(v: Option<&Value>) -> Option<[u8; 64]> {
    let bytes = B64.decode(v?.as_str()?).ok()?;
    bytes.try_into().ok()
}

/// An admin set as `stk` writes it: 1 to 64 entries, no key or actor twice.
fn entries_of(v: Option<&Value>) -> Option<Vec<StampEntry>> {
    let items = v?.as_array()?;
    if items.is_empty() || items.len() > crate::stamps::MAX_STAMP_KEYS {
        return None;
    }
    let mut out: Vec<StampEntry> = Vec::with_capacity(items.len());
    for item in items {
        let e = StampEntry::from_json(item)?;
        if out.iter().any(|x| x.key == e.key || x.actor == e.actor) {
            return None;
        }
        out.push(e);
    }
    Some(out)
}

/// Parses a `guest-order` frame: strict JSON, `v` 1, a kind this build knows,
/// `ks` naming the signer, and a signer certificate `ac` (128 base64url
/// characters, 96 bytes, its key a usable point): a frame without one is not
/// an order. Neither signature is checked here ([`judge_guest_order`] does).
pub fn parse_guest_order(bytes: &[u8]) -> Option<GuestOrder> {
    let map = strict_object(bytes)?;
    if map.get("peachy")?.as_str()? != "guest-order" || map.get("v")?.as_u64()? != 1 {
        return None;
    }
    let o = map.get("o")?.as_str()?;
    if !is_order_id(o) {
        return None;
    }
    let at = map.get("at")?.as_u64()?;
    let g = id(map.get("g"))?;
    let c = id(map.get("c"))?;
    let gg = id(map.get("gg"))?;
    let kind = match map.get("k")?.as_str()? {
        "rm" => {
            let p = map.get("p")?.as_array()?;
            if p.is_empty() || p.len() > ORDER_MAX_PEOPLE {
                return None;
            }
            let mut out: Vec<String> = Vec::with_capacity(p.len());
            for v in p {
                let a = id(Some(v))?;
                if out.contains(&a) {
                    return None;
                }
                out.push(a);
            }
            out.sort();
            GuestKind::Remove(out)
        }
        "leave" if !map.contains_key("p") => GuestKind::Leave,
        "keys" if !map.contains_key("p") => GuestKind::Keys,
        _ => return None,
    };
    let keys = entries_of(map.get("ks"))?;
    let signer = id(map.get("a"))?;
    if !keys.iter().any(|e| e.actor == signer) {
        return None;
    }
    let sig = sig_of(map.get("s"))?;
    let cert = SignerCert::decode(map.get("ac")?.as_str()?)?;
    let links = match map.get("l") {
        None => Vec::new(),
        Some(Value::Array(items)) if !items.is_empty() && items.len() <= MAX_GUEST_LINKS => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let lm = item.as_object()?;
                if lm.len() != 2 {
                    return None;
                }
                out.push(GuestLink {
                    from: entries_of(lm.get("f"))?,
                    sig: sig_of(lm.get("s"))?,
                });
            }
            out
        }
        Some(_) => return None,
    };
    if matches!(kind, GuestKind::Keys) && links.is_empty() {
        return None;
    }
    Some(GuestOrder {
        body: GuestOrderBody {
            o: o.to_owned(),
            at,
            g,
            c,
            gg,
            kind,
        },
        keys,
        signer,
        sig,
        links,
        cert,
    })
}

/// THE GUEST ADMINS DIGEST of an admin set: `SHA-256("peachy guest admins
/// v1" ‖ 0x00 ‖ for each entry, sorted by key: key ‖ u8 len(actor) ‖
/// actor)`. A share record's `sd` is it, base64url (43 characters).
pub fn admins_digest(entries: &[StampEntry]) -> [u8; 32] {
    let mut sorted: Vec<&StampEntry> = entries.iter().collect();
    sorted.sort_by_key(|a| a.key);
    let mut h = Sha256::new();
    h.update(GUEST_ADMINS_LABEL);
    h.update([0u8]);
    for e in sorted {
        h.update(e.key);
        h.update([u8::try_from(e.actor.len()).unwrap_or(u8::MAX)]);
        h.update(e.actor.as_bytes());
    }
    h.finalize().into()
}

fn lp(out: &mut Vec<u8>, s: &str) {
    out.push(u8::try_from(s.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(s.as_bytes());
}

/// What a guest order's signature covers: `"peachy guest order v1" ‖ 0x00 ‖
/// lp(o) ‖ BE64(at) ‖ lp(g) ‖ lp(c) ‖ lp(gg) ‖ lp(k) ‖ BE16(n) ‖ lp(p)… ‖
/// admins digest of `ks`` (`lp`: a u8 length, then the bytes; `p` sorted).
pub fn guest_order_statement(body: &GuestOrderBody, keys: &[StampEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(GUEST_ORDER_LABEL);
    out.push(0);
    body_bytes(&mut out, body);
    out.extend_from_slice(&admins_digest(keys));
    out
}

/// AN ORDER'S LOCAL ID: base64url of the first 16 bytes of
/// `SHA-256("peachy guest order id v1" ‖ 0x00 ‖ lp(o) ‖ BE64(at) ‖ lp(g) ‖
/// lp(c) ‖ lp(gg) ‖ lp(k) ‖ BE16(n) ‖ lp(p)… ‖ lp(a))`: the statement its
/// signature covers without the key set, plus the signer. A copy re-signed
/// under a new key set keeps it; another group, guest, kind, people or
/// signer changes it. Never on the wire: every cap, close and `seen` a
/// device keeps is by it (`crate::guest_host`), so one signer's copies can
/// never close, evict or shut out another signer's order that shares its
/// `o`.
pub fn guest_order_id(body: &GuestOrderBody, signer: &str) -> String {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(GUEST_ORDER_ID_LABEL);
    out.push(0);
    body_bytes(&mut out, body);
    lp(&mut out, &signer.to_ascii_lowercase());
    let d: [u8; 32] = Sha256::digest(&out).into();
    B64.encode(&d[..16])
}

/// `lp(o) ‖ BE64(at) ‖ lp(g) ‖ lp(c) ‖ lp(gg) ‖ lp(k) ‖ BE16(n) ‖ lp(p)…`.
fn body_bytes(out: &mut Vec<u8>, body: &GuestOrderBody) {
    lp(out, &body.o);
    out.extend_from_slice(&body.at.to_be_bytes());
    lp(out, &body.g);
    lp(out, &body.c);
    lp(out, &body.gg);
    lp(out, body.kind.name());
    let people: &[String] = match &body.kind {
        GuestKind::Remove(p) => p,
        _ => &[],
    };
    let mut sorted: Vec<&String> = people.iter().collect();
    sorted.sort();
    out.extend_from_slice(
        &u16::try_from(sorted.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    for p in sorted {
        lp(out, p);
    }
}

/// What a link's signature covers: `"peachy guest keys v1" ‖ 0x00 ‖ lp(gg) ‖
/// admins digest(from) ‖ admins digest(to)`.
pub fn guest_keys_statement(gg: &str, from: &[StampEntry], to: &[StampEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(GUEST_KEYS_LABEL);
    out.push(0);
    lp(&mut out, &gg.to_ascii_lowercase());
    out.extend_from_slice(&admins_digest(from));
    out.extend_from_slice(&admins_digest(to));
    out
}

/// Signs a guest order with `key`, the signer's stamp key for the guest's
/// group (`crate::stamps::stamp_signing_key`), carrying `cert`. Refused when
/// `keys` does not name `signer` with that key, or `cert` does not verify
/// for that entry ([`SignerCert::verifies`]).
pub fn sign_guest_order(
    key: &SigningKey,
    signer: &str,
    body: GuestOrderBody,
    keys: Vec<StampEntry>,
    links: Vec<GuestLink>,
    cert: SignerCert,
) -> Result<GuestOrder> {
    let signer = signer.to_ascii_lowercase();
    let public = key.verifying_key().to_bytes();
    if !keys.iter().any(|e| e.actor == signer && e.key == public) {
        return Err(Error::invalid(
            "the guest group's stamp keys do not name this person with this key",
        ));
    }
    if !cert.verifies(&body.gg, &signer, &public) {
        return Err(Error::invalid(
            "the signer certificate does not name this person with this key",
        ));
    }
    if links.len() > MAX_GUEST_LINKS || (matches!(body.kind, GuestKind::Keys) && links.is_empty()) {
        return Err(Error::invalid(
            "a guest order carries at most 4 links, and `keys` at least one",
        ));
    }
    let sig = crate::stamps::sign(key, &guest_order_statement(&body, &keys));
    Ok(GuestOrder {
        body,
        keys,
        signer,
        sig,
        links,
        cert,
    })
}

/// Signs a link from `from` to `to` with `key`; refused when `key` is not
/// one of `from`'s.
pub fn sign_guest_link(
    key: &SigningKey,
    gg: &str,
    from: Vec<StampEntry>,
    to: &[StampEntry],
) -> Result<GuestLink> {
    let public = key.verifying_key().to_bytes();
    if !from.iter().any(|e| e.key == public) {
        return Err(Error::invalid(
            "a link is signed by a key of the set it leaves",
        ));
    }
    let sig = crate::stamps::sign(key, &guest_keys_statement(gg, &from, to));
    Ok(GuestLink { from, sig })
}

fn verifies(key: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
    let signature = ed25519_dalek::Signature::from_bytes(sig);
    VerifyingKey::from_bytes(key).is_ok_and(|k| k.verify(message, &signature).is_ok())
}

/// Whether the order's two signatures verify (the judge's step 4): its own
/// under its signer's key in its own `ks`, and the certificate's under the
/// certificate's own `ik`, over `(gg, a, the key ks gives a)`. Reads no
/// state: a real certificate pasted onto another key, name or group fails
/// here.
pub fn signature_verifies(order: &GuestOrder) -> bool {
    order
        .keys
        .iter()
        .find(|e| e.actor == order.signer)
        .is_some_and(|e| {
            verifies(
                &e.key,
                &guest_order_statement(&order.body, &order.keys),
                &order.sig,
            ) && order.cert.verifies(&order.body.gg, &order.signer, &e.key)
        })
}

/// What [`reach`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reached {
    /// `ks` is not the record: a path of links leads to it.
    moved: bool,
}

/// The record `ks` reaches from `sd`. `ks` IS the record (not moved,
/// whatever links ride along: links from before the record moved stay on
/// later orders), or a PATH of links leads from it to `ks` (moved). The
/// links searched are the order's own and `pool`, the links of other copies
/// this device holds for the same guest (at most [`MAX_HELD_LINKS`]); each
/// proves itself, a signature by a key of its `from` naming the next set,
/// so a path built from links of different orders carries the same trust
/// as one from a single order. A step takes a link whose `from` is the set
/// the path is at and whose signature verifies for `ks` or for another
/// link's `from`, which it reaches.
///
/// A KEY KEEPS ITS ACTOR ALONG THE PATH. The path carries a name map, key
/// to actor, seeded from the record set (the `from` whose digest is `sd`)
/// and growing with each set it reaches. A step to a set that names a key
/// already on the map under another actor is not taken: a stamp key derives
/// from (account key, group), so an honest guest group never gives one key
/// two actors, while an actor may change keys. So no link, however signed,
/// records a set naming a co-admin's key under another name, directly or
/// through a detour of sets with no key in common. The path decides which
/// keys are the guest's admins' keys, never whose a key is: the signer
/// certificate does that (the judge's step 5b). The search backtracks: a
/// step that fails leaves the other paths open, so links in the pool can't
/// block an honest path. Each set is visited at most once per path (a cycle
/// only adds names to the map, which can only refuse more), and with at
/// most 20 links the paths are few.
///
/// `unknown-keys` when no link leaves the record, else `bad-link` (no path
/// found: an incomplete chain gives it as well as a forged one, so the judge
/// holds the order rather than dropping it).
fn reach(
    order: &GuestOrder,
    sd: &[u8; 32],
    pool: &[GuestLink],
) -> std::result::Result<Reached, &'static str> {
    let target = admins_digest(&order.keys);
    if target == *sd {
        return Ok(Reached { moved: false });
    }
    let mut links: Vec<&GuestLink> = Vec::new();
    for l in order.links.iter().chain(pool.iter().take(MAX_HELD_LINKS)) {
        if !links.contains(&l) {
            links.push(l);
        }
    }
    let froms: Vec<[u8; 32]> = links.iter().map(|l| admins_digest(&l.from)).collect();
    let Some(first) = froms.iter().position(|d| d == sd) else {
        return Err("unknown-keys");
    };
    let record: &[StampEntry] = &links[first].from;
    // The sets a step may name: the order's keys (0), or another link's
    // `from`. The record is one of them.
    let mut sets: Vec<(&[StampEntry], [u8; 32])> = vec![(&order.keys, target)];
    for (l, d) in links.iter().zip(&froms) {
        if !sets.iter().any(|(_, x)| x == d) {
            sets.push((&l.from, *d));
        }
    }
    let node = |d: &[u8; 32]| sets.iter().position(|(_, x)| x == d).unwrap_or(0);
    let mut walk = Walk {
        gg: &order.body.gg,
        links: &links,
        from_node: froms.iter().map(node).collect(),
        to_node: vec![None; links.len()],
        sets: &sets,
        on_path: vec![false; sets.len()],
        names: record.iter().map(|e| (e.key, e.actor.as_str())).collect(),
    };
    if !walk.from(node(sd)) {
        return Err("bad-link");
    }
    Ok(Reached { moved: true })
}

/// Whether a path of the order's OWN links leads from the set whose digest
/// is `from` to its `ks` (or `ks` is that set), every key keeping one actor
/// along it: [`reach`] with no held links. `unknown-keys` or `bad-link`
/// when not.
pub(crate) fn reach_from(
    order: &GuestOrder,
    from: &[u8; 32],
) -> std::result::Result<(), &'static str> {
    reach(order, from, &[]).map(|_| ())
}

/// [`reach`]'s backtracking search, from a set (by its index in `sets`) to
/// the order's keys (index 0).
struct Walk<'a> {
    gg: &'a str,
    links: &'a [&'a GuestLink],
    /// Each link's `from`, as an index into `sets`.
    from_node: Vec<usize>,
    /// The set each link's signature names, worked out once: `Some(None)`
    /// for none.
    to_node: Vec<Option<Option<usize>>>,
    sets: &'a [(&'a [StampEntry], [u8; 32])],
    on_path: Vec<bool>,
    /// Key to actor, along the path.
    names: BTreeMap<[u8; 32], &'a str>,
}

impl Walk<'_> {
    /// The set link `i`'s signature names, if any.
    fn to(&mut self, i: usize) -> Option<usize> {
        if let Some(t) = self.to_node[i] {
            return t;
        }
        let link = self.links[i];
        let found = self.sets.iter().position(|(to, _)| {
            let message = guest_keys_statement(self.gg, &link.from, to);
            link.from
                .iter()
                .any(|e| verifies(&e.key, &message, &link.sig))
        });
        self.to_node[i] = Some(found);
        found
    }

    /// Whether a path from set `at` reaches the order's keys.
    fn from(&mut self, at: usize) -> bool {
        self.on_path[at] = true;
        for i in 0..self.links.len() {
            if self.from_node[i] != at {
                continue;
            }
            let Some(t) = self.to(i) else { continue };
            if self.on_path[t] {
                continue;
            }
            let entries = self.sets[t].0;
            // Every key the path already names keeps its actor.
            if entries
                .iter()
                .any(|e| self.names.get(&e.key).is_some_and(|a| *a != e.actor))
            {
                continue;
            }
            if t == 0 {
                return true;
            }
            let added: Vec<[u8; 32]> = entries
                .iter()
                .filter(|e| !self.names.contains_key(&e.key))
                .map(|e| e.key)
                .collect();
            for e in entries {
                self.names.entry(e.key).or_insert(e.actor.as_str());
            }
            if self.from(t) {
                return true;
            }
            for k in added {
                self.names.remove(&k);
            }
        }
        self.on_path[at] = false;
        false
    }
}

/// THE CHAIN AN ORDER CARRIES (contract L3): the longest suffix of `links`
/// (a state's `glk`, oldest first) whose positional chain ends at `to` and
/// whose every signature verifies, at most [`MAX_GUEST_LINKS`]. Empty when
/// the last link does not lead to `to`.
pub fn chain_to(gg: &str, links: &[GuestLink], to: &[StampEntry]) -> Vec<GuestLink> {
    let gg = gg.to_ascii_lowercase();
    let mut out: Vec<GuestLink> = Vec::new();
    let mut next: Vec<StampEntry> = to.to_vec();
    for l in links.iter().rev() {
        if out.len() >= MAX_GUEST_LINKS {
            break;
        }
        let message = guest_keys_statement(&gg, &l.from, &next);
        if !l.from.iter().any(|e| verifies(&e.key, &message, &l.sig)) {
            break;
        }
        next.clone_from(&l.from);
        out.push(l.clone());
    }
    out.reverse();
    out
}

/// The links a state's `glk` holds, oldest first; none when absent or
/// unreadable.
pub fn state_links(meta: &Value) -> Vec<GuestLink> {
    links_from_json(meta.get(GUEST_LINKS_KEY)).unwrap_or_default()
}

/// THE STATE AS THE CORE COMMITS IT, for its key links (contract L1):
/// `next` with `glk` from `prior`. When `next` names stamp keys and its set
/// differs from `prior`'s, the chain kept from `prior` (its suffix that
/// leads to `prior`'s `stk`) gains one link, `prior`'s set to `next`'s,
/// signed with `key` (this device's stamp key for the group, a key of the
/// set it leaves; none when this device holds no such key or is
/// unconfirmed), then keeps the newest [`MAX_GUEST_LINKS`] and drops the
/// oldest while over [`MAX_STATE_LINKS_BYTES`], always keeping the newest.
/// Otherwise `glk` stays exactly as `prior` holds it, whatever `next` says:
/// no client writes it. Either way the oldest links go while the whole
/// state would pass its cap ([`crate::group_meta::max_group_meta_bytes`]). A state
/// naming no stamp keys is left as it is.
pub fn with_state_link(gg: &str, prior: &Value, next: Value, key: Option<&SigningKey>) -> Value {
    let gg = gg.to_ascii_lowercase();
    let Value::Object(mut out) = next else {
        return next;
    };
    if !out.contains_key(crate::stamps::STAMP_KEYS_KEY) {
        return Value::Object(out);
    }
    let prior_set = crate::stamps::entries_of(prior).filter(|e| !e.is_empty());
    let next_set = crate::stamps::entries(&out).filter(|e| !e.is_empty());
    let moved = match (prior_set, next_set) {
        (Some(p), Some(n)) if admins_digest(&p) != admins_digest(&n) => Some((p, n)),
        _ => None,
    };
    let Some((from, to)) = moved else {
        match prior.get(GUEST_LINKS_KEY) {
            Some(v) => {
                out.insert(GUEST_LINKS_KEY.into(), v.clone());
            }
            None => {
                out.remove(GUEST_LINKS_KEY);
            }
        }
        return within_state_cap(out);
    };
    let mut chain = chain_to(&gg, &state_links(prior), &from);
    if let Some(link) = key.and_then(|k| sign_guest_link(k, &gg, from, &to).ok()) {
        chain.push(link);
    }
    while chain.len() > MAX_GUEST_LINKS {
        chain.remove(0);
    }
    let bytes = |c: &[GuestLink]| -> usize {
        Value::Array(c.iter().map(link_to_json).collect())
            .to_string()
            .len()
    };
    while chain.len() > 1 && bytes(&chain) > MAX_STATE_LINKS_BYTES {
        chain.remove(0);
    }
    if chain.is_empty() {
        out.remove(GUEST_LINKS_KEY);
    } else {
        out.insert(
            GUEST_LINKS_KEY.into(),
            Value::Array(chain.iter().map(link_to_json).collect()),
        );
    }
    within_state_cap(out)
}

/// `out` with the oldest key links dropped while the state is over its cap
/// ([`crate::group_meta::max_group_meta_bytes`]): the links never make a
/// state change fail that would fit without them.
fn within_state_cap(mut out: Map<String, Value>) -> Value {
    while out.contains_key(GUEST_LINKS_KEY) && {
        let bytes = Value::Object(out.clone()).to_string().into_bytes();
        bytes.len() > crate::group_meta::max_group_meta_bytes(&bytes)
    } {
        let mut links = links_from_json(out.get(GUEST_LINKS_KEY)).unwrap_or_default();
        if links.len() <= 1 {
            out.remove(GUEST_LINKS_KEY);
        } else {
            links.remove(0);
            out.insert(
                GUEST_LINKS_KEY.into(),
                Value::Array(links.iter().map(link_to_json).collect()),
            );
        }
    }
    Value::Object(out)
}

/// A PLACEMENT TAG: `base64url(SHA-256("peachy guest seat v1" ‖ 0x00 ‖
/// group ‖ 0x00 ‖ actor)[..6])`, 8 characters, lowercase ids. Per group,
/// so one person's tags in two groups never match.
pub fn placement_tag(group: &str, actor: &str) -> String {
    let mut h = Sha256::new();
    h.update(GUEST_SEAT_LABEL);
    h.update([0u8]);
    h.update(group.to_ascii_lowercase().as_bytes());
    h.update([0u8]);
    h.update(actor.to_ascii_lowercase().as_bytes());
    let d: [u8; 32] = h.finalize().into();
    B64.encode(&d[..6])
}

/// The tags an `sh` entry's `p` holds; none when absent or unreadable.
pub(crate) fn tags_of(entry: &Value) -> Vec<String> {
    let Some(p) = entry.get("p").and_then(Value::as_str) else {
        return Vec::new();
    };
    if p.len() % GUEST_TAG_CHARS != 0
        || !p
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Vec::new();
    }
    p.as_bytes()
        .chunks(GUEST_TAG_CHARS)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect()
}

pub(crate) fn sh_entries(meta: &Value) -> Vec<&Value> {
    meta.get("sh")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|e| e.is_object()).collect())
        .unwrap_or_default()
}

pub(crate) fn entry_c(e: &Value) -> Option<String> {
    e.get("c")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
}

/// The `sh` entry for `guest`.
pub(crate) fn entry_for<'a>(meta: &'a Value, guest: &str) -> Option<&'a Value> {
    let guest = guest.to_ascii_lowercase();
    sh_entries(meta)
        .into_iter()
        .find(|e| entry_c(e).as_deref() == Some(guest.as_str()))
}

/// The share record a guest's accepting device writes on the invitation
/// (`sg`, `sd`) and the owner's device copies into `sh` (`gg`, `sd`): its
/// pinned group's id and admins digest, from that group's `stk`. `None` when
/// the guest's group names no stamp keys.
pub fn guest_record(guest_meta: &Value, guest_group: &str) -> Option<Value> {
    let entries = crate::stamps::entries_of(guest_meta)?;
    if entries.is_empty() {
        return None;
    }
    let gg = guest_group.to_ascii_lowercase();
    crate::orders::is_actor(&gg)
        .then(|| json!({"gg": gg, "sd": B64.encode(admins_digest(&entries))}))
}

/// What a device holds to judge who a guest's removal takes
/// ([`guest_leavers`], [`judge_guest_order`]).
#[derive(Debug, Clone, Copy)]
pub struct Placing<'a> {
    pub group: &'a str,
    /// The actor of every person leaf in the group (bots left out).
    pub members: &'a [String],
    pub me: &'a str,
    /// The owner community's pinned group's tree, as this device holds it.
    pub owner_tree: Option<&'a [String]>,
    /// The tree of each guest whose pinned group this device holds.
    pub held_guest_trees: &'a BTreeMap<String, Vec<String>>,
}

/// WHO A GUEST'S REMOVAL TAKES: of `named` (everyone in the group when
/// `None`), each person seated in the group, not this device's, in neither
/// the owner's tree nor the group's `adm`, whom `guest`'s record places (a
/// tag in its `p`, or its tree this device holds) and nobody else does (no
/// tag in another guest's `p`, in no other guest's tree this device holds).
/// Read against the state before the guest left `sh`. Empty when this
/// device holds no owner tree: it can't tell an owner member from a guest.
/// In a state that is not governed ([`crate::group_meta::authority`]) any
/// member may write `sh`, so its tags place nobody: only held trees do.
/// The owner's Stop sharing, a carried `leave`, a guest's `rm` and a guest
/// group's commit that removed people all take this one rule, so stopping
/// a share with one guest never takes another guest's people.
pub fn guest_leavers(
    meta: &Value,
    guest: &str,
    named: Option<&[String]>,
    at: &Placing<'_>,
) -> Vec<String> {
    let Some(owner_tree) = at.owner_tree else {
        return Vec::new();
    };
    let guest = guest.to_ascii_lowercase();
    let group = at.group.to_ascii_lowercase();
    let me = at.me.to_ascii_lowercase();
    let low = |v: &[String]| -> Vec<String> { v.iter().map(|a| a.to_ascii_lowercase()).collect() };
    let members = low(at.members);
    let owner = low(owner_tree);
    let group_admins = admins(meta);
    let governed = crate::group_meta::authority(meta).governed;
    let mut mine: Vec<String> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    let mut guests: Vec<String> = Vec::new();
    for e in sh_entries(meta) {
        let Some(c) = entry_c(e) else { continue };
        guests.push(c.clone());
        if !governed {
            continue;
        }
        if c == guest {
            mine.extend(tags_of(e));
        } else {
            others.extend(tags_of(e));
        }
    }
    let in_tree = |c: &str, a: &str| {
        at.held_guest_trees
            .iter()
            .any(|(k, t)| k.eq_ignore_ascii_case(c) && t.iter().any(|x| x.eq_ignore_ascii_case(a)))
    };
    let candidates: Vec<String> = match named {
        Some(n) => low(n),
        None => members.clone(),
    };
    let mut out: Vec<String> = candidates
        .into_iter()
        .filter(|p| *p != me && members.contains(p))
        .filter(|p| !owner.contains(p) && !group_admins.contains(p))
        .filter(|p| {
            let tag = placement_tag(&group, p);
            let placed = mine.contains(&tag) || in_tree(&guest, p);
            let elsewhere =
                others.contains(&tag) || guests.iter().any(|c| *c != guest && in_tree(c, p));
            placed && !elsewhere
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn total_tags(sh: &[Value]) -> usize {
    sh.iter().map(|e| tags_of(e).len()).sum()
}

fn with_tags(entry: &Value, tags: &[String]) -> Value {
    let mut e = entry.as_object().cloned().unwrap_or_default();
    let mut t: Vec<String> = tags.to_vec();
    t.sort();
    t.dedup();
    if t.is_empty() {
        e.remove("p");
    } else {
        e.insert("p".into(), json!(t.concat()));
    }
    Value::Object(e)
}

/// THE SEAT RECORDS A PLACEMENT: `meta` with each of `people`'s tags under
/// `guest`'s `sh` entry, taken out of every other guest's, so the record
/// names the community that placed them last. `None` when nothing changes,
/// `guest` is not in `sh`, or the tags would pass [`MAX_GUEST_TAGS`] (the
/// seat goes unrecorded). A person in the owner's tree is the caller's to
/// leave out: an owner member is never recorded under a guest.
pub fn guest_seat_record(
    meta: &Value,
    group: &str,
    guest: &str,
    people: &[String],
) -> Option<Value> {
    let map = meta.as_object()?;
    let sh = map.get("sh")?.as_array()?;
    let guest = guest.to_ascii_lowercase();
    if !sh
        .iter()
        .any(|e| entry_c(e).as_deref() == Some(guest.as_str()))
    {
        return None;
    }
    let tags: Vec<String> = people.iter().map(|p| placement_tag(group, p)).collect();
    let next: Vec<Value> = sh
        .iter()
        .map(|e| {
            if !e.is_object() {
                return e.clone();
            }
            let have = tags_of(e);
            if entry_c(e).as_deref() == Some(guest.as_str()) {
                let mut t = have;
                t.extend(tags.iter().cloned());
                with_tags(e, &t)
            } else if have.iter().any(|t| tags.contains(t)) {
                let t: Vec<String> = have.into_iter().filter(|t| !tags.contains(t)).collect();
                with_tags(e, &t)
            } else {
                e.clone()
            }
        })
        .collect();
    if next == *sh || total_tags(&next) > MAX_GUEST_TAGS {
        return None;
    }
    let mut out = map.clone();
    out.insert("sh".into(), Value::Array(next));
    Some(Value::Object(out))
}

/// `meta` with `people`'s tags taken out of every `sh` entry (a commit that
/// removes them carries it), or `None` when no entry names one.
pub fn guest_unrecord(meta: &Value, group: &str, people: &[String]) -> Option<Value> {
    let map = meta.as_object()?;
    let sh = map.get("sh")?.as_array()?;
    let tags: Vec<String> = people.iter().map(|p| placement_tag(group, p)).collect();
    let next: Vec<Value> = sh
        .iter()
        .map(|e| {
            let have = tags_of(e);
            if e.is_object() && have.iter().any(|t| tags.contains(t)) {
                let t: Vec<String> = have.into_iter().filter(|t| !tags.contains(t)).collect();
                with_tags(e, &t)
            } else {
                e.clone()
            }
        })
        .collect();
    if next == *sh {
        return None;
    }
    let mut out = map.clone();
    out.insert("sh".into(), Value::Array(next));
    Some(Value::Object(out))
}

/// What [`judge_guest_order`] answers.
#[derive(Debug, Clone, PartialEq)]
pub struct GuestCarry {
    /// `drop`, `wait`, `leave` or `carry`.
    pub verdict: &'static str,
    /// Why (docs/sealed-messages.md §Guest orders).
    pub why: &'static str,
    /// The actors whose leaves the commit removes: sorted, distinct.
    pub remove: Vec<String>,
    /// The group's whole next state, `None` when it does not change.
    pub meta: Option<Value>,
    /// The read form, when the frame parses.
    pub order: Option<Value>,
}

impl GuestCarry {
    fn no(verdict: &'static str, why: &'static str, order: Option<&GuestOrder>) -> Self {
        GuestCarry {
            verdict,
            why,
            remove: Vec::new(),
            meta: None,
            order: order.map(GuestOrder::to_json),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "verdict": self.verdict,
            "why": self.why,
            "remove": self.remove,
            "meta": self.meta,
            "order": self.order,
        })
    }
}

/// The rest of what [`judge_guest_order`] is told.
#[derive(Debug, Clone, Copy)]
pub struct GuestJudge<'a> {
    pub at: Placing<'a>,
    /// The shared group's state, `None` when this device is not in it.
    pub meta: Option<&'a Value>,
    /// The digest the server answers for the guest group's handle
    /// (`crate::stamps::set_digest`), `None` when not read.
    pub server_keys: Option<[u8; 32]>,
    pub now: u64,
    /// The ids ([`guest_order_id`]) of the guest orders closed here in this
    /// group (the host book's `seen`, kept 7 days and 5 minutes).
    pub seen: &'a [String],
    /// The links (`l`) of the other copies this device holds for the same
    /// `(g, c)`, at most [`MAX_HELD_LINKS`], as the host book's `pool`
    /// answers them ([`crate::guest_host`]): searched with the order's own
    /// ([`reach`]).
    pub held_links: &'a [GuestLink],
    /// The signers this device proved ([`SignerKeys`], `signerKeys`): an
    /// order whose certificate's key is not listed under its signer waits
    /// `signer-unproven` (step 5b).
    pub signer_keys: &'a SignerKeys,
}

/// THE JUDGE: what a device does about a `guest-order` frame it opened in a
/// shared group, or holds and is about to carry out
/// (docs/sealed-messages.md §Guest orders, in order):
///
/// 1. `drop`: not a guest order, another group, `stale` or `ahead`;
/// 2. `leave` `not-held`: no state for the group;
/// 3. `drop` `not-a-guest` (`sh` does not name `c` with that `gg`); `leave`
///    `no-record` (no `sd`: the owner's admins remove by hand);
/// 4. `drop` `bad-signature`: the order's own signature, by its signer's
///    key in `ks`, or the signer certificate's, by its own `ik` over
///    `(gg, a, the key ks gives a)` ([`signature_verifies`]);
/// 5. `drop` `seen`: the order's id ([`guest_order_id`]) is closed here.
///    Only now, so a copy that does not verify is never dropped as seen
///    ahead of one that does (an id closes only on what this device
///    observed: a verified copy it carried, or one judged `leave` `in-place`
///    on a settled copy of the group);
///
///    5a. `wait` `unknown-keys` or `bad-link`: no path of links, the
///    order's own and `heldLinks`, leads from the record to `ks` yet, with
///    every key keeping one actor along it ([`reach`]). HELD, never
///    dropped: an incomplete chain looks the same as a forged one. The host
///    book ([`crate::guest_host`]) holds the copy, ranked by the frame's
///    MLS sender, never by `at`, and judges it again on the next pass with
///    the links of the other copies it holds;
///
///    5b. `wait` `signer-unproven`: `signerKeys` does not list the signer
///    certificate's `ik` under `a`. Held, like every `wait`, closing
///    nothing, and judged again once the key is proven. Every answer after
///    this one is about a proven signer;
/// 6. `leave` `ungoverned`: the group's state is not governed, so no
///    community's authority acts in it (docs/sealed-messages.md
///    §Guest orders);
/// 7. `wait` `checking` (the server's set unread) or `keys-moved` (another);
/// 8. `leave` `no-owner-tree`, or `cannot` (this device may not remove, or
///    write the state the order changes);
/// 9. `carry` with [`guest_leavers`]' people and the next state (`leave`:
///    `sh` without the guest; a moved record: its `sd`; removed people's
///    tags stripped), or `leave` `in-place` when nothing changes.
///
/// No ban: a guest's removal follows its roster, and the person asks back in
/// through any other community of the group that places them.
pub fn judge_guest_order(wire: &[u8], j: &GuestJudge<'_>) -> GuestCarry {
    let Some(order) = parse_guest_order(wire) else {
        return GuestCarry::no("drop", "not-an-order", None);
    };
    let o = Some(&order);
    let group = j.at.group.to_ascii_lowercase();
    if order.body.g != group {
        return GuestCarry::no("drop", "other-group", o);
    }
    if order.body.at.saturating_add(ORDER_MAX_AGE_SECONDS) < j.now {
        return GuestCarry::no("drop", "stale", o);
    }
    if order.body.at > j.now.saturating_add(ORDER_MAX_AHEAD_SECONDS) {
        return GuestCarry::no("drop", "ahead", o);
    }
    let Some(meta) = j.meta.filter(|m| m.is_object()) else {
        return GuestCarry::no("leave", "not-held", o);
    };
    let Some(entry) = entry_for(meta, &order.body.c) else {
        return GuestCarry::no("drop", "not-a-guest", o);
    };
    let gg = entry
        .get("gg")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let sd = entry
        .get("sd")
        .and_then(Value::as_str)
        .and_then(|s| B64.decode(s).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    let (Some(gg), Some(sd)) = (gg, sd) else {
        return GuestCarry::no("leave", "no-record", o);
    };
    if gg != order.body.gg {
        return GuestCarry::no("drop", "not-a-guest", o);
    }
    if !signature_verifies(&order) {
        return GuestCarry::no("drop", "bad-signature", o);
    }
    if j.seen.contains(&order.id()) {
        return GuestCarry::no("drop", "seen", o);
    }
    let Reached { moved } = match reach(&order, &sd, j.held_links) {
        Ok(r) => r,
        Err(why) => return GuestCarry::no("wait", why, o),
    };
    if !signer_proven(&order, j.signer_keys) {
        return GuestCarry::no("wait", "signer-unproven", o);
    }
    let no = |verdict: &'static str, why: &'static str| GuestCarry::no(verdict, why, o);
    if !crate::group_meta::authority(meta).governed {
        return no("leave", "ungoverned");
    }
    match j.server_keys {
        None => return no("wait", "checking"),
        Some(server) => {
            if server != crate::stamps::set_digest(&crate::stamps::key_set(&order.keys)) {
                return no("wait", "keys-moved");
            }
        }
    }
    if j.at.owner_tree.is_none() {
        return no("leave", "no-owner-tree");
    }
    let map = meta.as_object().cloned().unwrap_or_default();
    let me = j.at.me.to_ascii_lowercase();
    let is_admin = admins(meta).contains(&me);
    let pol = crate::orders::Rules::of(&map);
    let may_remove = pol.rm_any || is_admin;
    let may_write = pol.meta_any || is_admin;

    let remove = match &order.body.kind {
        GuestKind::Remove(p) => guest_leavers(meta, &order.body.c, Some(p), &j.at),
        GuestKind::Leave => guest_leavers(meta, &order.body.c, None, &j.at),
        GuestKind::Keys => Vec::new(),
    };
    // The next state: the record moved, the guest gone (`leave`), the
    // removed people's tags stripped.
    let mut next = meta.clone();
    if moved {
        let digest = B64.encode(admins_digest(&order.keys));
        if let Some(Value::Array(sh)) = next.get_mut("sh") {
            for e in sh.iter_mut() {
                if entry_c(e).as_deref() == Some(order.body.c.as_str()) {
                    if let Some(m) = e.as_object_mut() {
                        m.insert("sd".into(), json!(digest));
                    }
                }
            }
        }
    }
    if matches!(order.body.kind, GuestKind::Leave) {
        if let Some(m) = next.as_object_mut() {
            let kept: Vec<Value> = sh_entries(meta)
                .into_iter()
                .filter(|e| entry_c(e).as_deref() != Some(order.body.c.as_str()))
                .cloned()
                .collect();
            if kept.is_empty() {
                m.remove("sh");
            } else {
                m.insert("sh".into(), Value::Array(kept));
            }
        }
    }
    if !remove.is_empty() {
        if let Some(stripped) = guest_unrecord(&next, &group, &remove) {
            next = stripped;
        }
    }
    let changed = next != *meta;
    if remove.is_empty() && !changed {
        return no("leave", "in-place");
    }
    if (!remove.is_empty() && !may_remove) || (changed && !may_write) {
        return no("leave", "cannot");
    }
    GuestCarry {
        verdict: "carry",
        why: "carry",
        remove,
        meta: changed.then_some(next),
        order: Some(order.to_json()),
    }
}

/// THE RELAY: a device that holds a guest community's pinned group and took
/// a `guest-order` frame there (its MLS sender, `sender`, a person in that
/// group's `adm`; fresh; its id not in `seen`, the host book's closed
/// ids) forwards the same bytes into each
/// shared group it holds whose `sh` names the guest with that group as
/// `gg` and which is the order's `g`. The signature, not the forwarder, is
/// the proof. Answered sorted; empty when not taken.
#[allow(clippy::too_many_arguments)]
pub fn guest_order_relay(
    wire: &[u8],
    sender: &str,
    sender_is_bot: bool,
    guest: &str,
    guest_meta: &Value,
    now: u64,
    seen: &[String],
    groups: &[(String, Value)],
) -> Vec<String> {
    let Some(order) = parse_guest_order(wire) else {
        return Vec::new();
    };
    let guest = guest.to_ascii_lowercase();
    if sender_is_bot
        || order.body.c != guest
        || !admins(guest_meta).contains(&sender.to_ascii_lowercase())
        || order.body.at.saturating_add(ORDER_MAX_AGE_SECONDS) < now
        || order.body.at > now.saturating_add(ORDER_MAX_AHEAD_SECONDS)
        || seen.contains(&order.id())
    {
        return Vec::new();
    }
    let mut out: Vec<String> = groups
        .iter()
        .filter(|(g, _)| g.eq_ignore_ascii_case(&order.body.g))
        .filter(|(_, meta)| {
            entry_for(meta, &guest)
                .and_then(|e| e.get("gg").and_then(Value::as_str))
                .is_some_and(|gg| gg.eq_ignore_ascii_case(&order.body.gg))
        })
        .map(|(g, _)| g.to_ascii_lowercase())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Reads `{c: [actor]}`.
pub(crate) fn trees_from_json(v: Option<&Value>) -> Result<BTreeMap<String, Vec<String>>> {
    let mut out = BTreeMap::new();
    match v {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            for (k, t) in m {
                let list = t
                    .as_array()
                    .ok_or_else(|| Error::invalid("a held tree is an array"))?
                    .iter()
                    .map(|a| {
                        a.as_str()
                            .map(str::to_ascii_lowercase)
                            .ok_or_else(|| Error::invalid("a held tree holds actor ids"))
                    })
                    .collect::<Result<Vec<String>>>()?;
                out.insert(k.to_ascii_lowercase(), list);
            }
        }
        Some(_) => return Err(Error::invalid("`heldGuestTrees` is an object")),
    }
    Ok(out)
}

/// The body a client hands the signing door: `{o?, at, g, c, k, p?}`.
pub fn body_from_json(v: &Value, gg: &str) -> Result<GuestOrderBody> {
    let bad = |m: &str| Error::invalid(format!("a guest order body {m}"));
    let o = match v.get("o").and_then(Value::as_str) {
        Some(o) if is_order_id(o) => o.to_owned(),
        Some(_) => return Err(bad("has an `o` that is not 16 bytes base64url")),
        None => {
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).map_err(|_| bad("could not draw an id"))?;
            B64.encode(b)
        }
    };
    let at = v
        .get("at")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("needs `at`"))?;
    let g = id(v.get("g")).ok_or_else(|| bad("needs a group id `g`"))?;
    let c = id(v.get("c")).ok_or_else(|| bad("needs a community id `c`"))?;
    let gg = id(Some(&json!(gg))).ok_or_else(|| bad("needs the guest group's id"))?;
    let kind = match v.get("k").and_then(Value::as_str) {
        Some("rm") => {
            let mut p: Vec<String> = v
                .get("p")
                .and_then(Value::as_array)
                .ok_or_else(|| bad("`rm` needs `p`"))?
                .iter()
                .map(|a| id(Some(a)).ok_or_else(|| bad("`p` holds actor ids")))
                .collect::<Result<Vec<String>>>()?;
            p.sort();
            p.dedup();
            if p.is_empty() || p.len() > ORDER_MAX_PEOPLE {
                return Err(bad("`p` names 1 to 50 people"));
            }
            GuestKind::Remove(p)
        }
        Some("leave") => GuestKind::Leave,
        Some("keys") => GuestKind::Keys,
        _ => return Err(bad("needs `k`: rm, leave or keys")),
    };
    Ok(GuestOrderBody {
        o,
        at,
        g,
        c,
        gg,
        kind,
    })
}

/// Reads links `[{f, s}]` as the wire writes them.
pub fn links_from_json(v: Option<&Value>) -> Result<Vec<GuestLink>> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|l| {
                Ok(GuestLink {
                    from: entries_of(l.get("f"))
                        .ok_or_else(|| Error::invalid("a link's `f` is an admin set"))?,
                    sig: sig_of(l.get("s"))
                        .ok_or_else(|| Error::invalid("a link's `s` is 64 bytes"))?,
                })
            })
            .collect(),
        Some(_) => Err(Error::invalid("`links` is an array")),
    }
}

/// A link as the wire writes it.
pub fn link_to_json(l: &GuestLink) -> Value {
    json!({"f": l.from.iter().map(StampEntry::to_json).collect::<Vec<_>>(), "s": B64.encode(l.sig)})
}

fn req_str<'a>(req: &'a Value, name: &str) -> Result<&'a str> {
    req.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid(format!("a roots request needs `{name}` as a string")))
}

fn req_strings(req: &Value, name: &str) -> Result<Vec<String>> {
    match req.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_ascii_lowercase)
                    .ok_or_else(|| Error::invalid(format!("`{name}` holds strings")))
            })
            .collect(),
        Some(_) => Err(Error::invalid(format!("`{name}` is an array"))),
    }
}

fn req_now(req: &Value) -> Result<u64> {
    req.get("now")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::invalid("`now` is unix seconds"))
}

fn req_seen(req: &Value) -> Vec<String> {
    match req.get("seen") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn digest_field(req: &Value, name: &str) -> Result<Option<[u8; 32]>> {
    match req.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => B64
            .decode(s)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(Some)
            .ok_or_else(|| Error::invalid(format!("`{name}` is a 32-byte digest, base64url"))),
        Some(_) => Err(Error::invalid(format!("`{name}` is a string or null"))),
    }
}

fn owner_tree_field(req: &Value) -> Result<Option<Vec<String>>> {
    Ok(match req.get("ownerTree") {
        None | Some(Value::Null) => None,
        Some(_) => Some(req_strings(req, "ownerTree")?),
    })
}

/// The guest order calls of the roots door (`crate::roots`): `None` for a
/// call that is not one of them.
pub(crate) fn evaluate(call: &str, req: &Value) -> Option<Result<Value>> {
    let answer = match call {
        "guestOrderParse" => guest_order_parse_call(req),
        "guestOrder" => judge_call(req),
        "guestOrderRelay" => relay_call(req),
        "guestSigner" => signer_call(req),
        "guestLeavers" => leavers_call(req),
        "guestSeatRecord" => (|| {
            Ok(guest_seat_record(
                req.get("groupMeta").unwrap_or(&Value::Null),
                req_str(req, "group")?,
                req_str(req, "guest")?,
                &req_strings(req, "people")?,
            )
            .unwrap_or(Value::Null))
        })(),
        "guestUnrecord" => (|| {
            Ok(guest_unrecord(
                req.get("groupMeta").unwrap_or(&Value::Null),
                req_str(req, "group")?,
                &req_strings(req, "people")?,
            )
            .unwrap_or(Value::Null))
        })(),
        "guestRecord" => (|| {
            Ok(guest_record(
                req.get("guestMeta").unwrap_or(&Value::Null),
                req_str(req, "guestGroup")?,
            )
            .unwrap_or(Value::Null))
        })(),
        "guestHandle" => (|| {
            let gg = req_str(req, "guestGroup")?.to_ascii_lowercase();
            Ok(json!(
                B64.encode(crate::envelope::group_handle(gg.as_bytes())?)
            ))
        })(),
        #[cfg(feature = "fixture")]
        "guestOrderSignForTest" => sign_for_test(req),
        _ => return None,
    };
    Some(answer)
}

fn guest_order_parse_call(req: &Value) -> Result<Value> {
    Ok(parse_guest_order(req_str(req, "wire")?.as_bytes()).map_or(Value::Null, |o| o.to_json()))
}

fn judge_call(req: &Value) -> Result<Value> {
    let members = req_strings(req, "members")?;
    let owner = owner_tree_field(req)?;
    let held = trees_from_json(req.get("heldGuestTrees"))?;
    let seen = req_seen(req);
    let mut held_links = links_from_json(req.get("heldLinks"))?;
    held_links.truncate(MAX_HELD_LINKS);
    let signer_keys = signer_keys_from_json(req.get("signerKeys"))?;
    let j = GuestJudge {
        at: Placing {
            group: req_str(req, "group")?,
            members: &members,
            me: req_str(req, "me")?,
            owner_tree: owner.as_deref(),
            held_guest_trees: &held,
        },
        meta: req.get("groupMeta").filter(|m| !m.is_null()),
        server_keys: digest_field(req, "serverKeys")?,
        now: req_now(req)?,
        seen: &seen,
        held_links: &held_links,
        signer_keys: &signer_keys,
    };
    Ok(judge_guest_order(req_str(req, "wire")?.as_bytes(), &j).to_json())
}

/// `guestSigner`: `{gg, a, k, ac}` (`k` the stamp key, `ac` a certificate,
/// both base64url) → `{statement, ok}`: the statement's bytes, base64url,
/// and whether `ac` reads and verifies for them. Pure: it exists so every
/// language pins the same bytes and the same check.
fn signer_call(req: &Value) -> Result<Value> {
    let k: [u8; 32] = B64
        .decode(req_str(req, "k")?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::invalid("`k` is a 32-byte key, base64url"))?;
    let gg = req_str(req, "gg")?;
    let a = req_str(req, "a")?;
    let statement = crate::account_identity::guest_signer_statement(gg, a, &k)?;
    let ok = req
        .get("ac")
        .and_then(Value::as_str)
        .and_then(SignerCert::decode)
        .is_some_and(|c| c.verifies(gg, a, &k));
    Ok(json!({"statement": B64.encode(statement), "ok": ok}))
}

fn relay_call(req: &Value) -> Result<Value> {
    let groups: Vec<(String, Value)> = match req.get("groups") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|g| {
                Ok((
                    req_str(g, "group")?.to_owned(),
                    g.get("groupMeta").cloned().unwrap_or(Value::Null),
                ))
            })
            .collect::<Result<Vec<_>>>()?,
        Some(_) => return Err(Error::invalid("`groups` is an array")),
    };
    Ok(json!(guest_order_relay(
        req_str(req, "wire")?.as_bytes(),
        req_str(req, "sender")?,
        req.get("senderBot")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        req_str(req, "guest")?,
        req.get("guestMeta").unwrap_or(&Value::Null),
        req_now(req)?,
        &req_seen(req),
        &groups,
    )))
}

fn leavers_call(req: &Value) -> Result<Value> {
    let members = req_strings(req, "members")?;
    let owner = owner_tree_field(req)?;
    let held = trees_from_json(req.get("heldGuestTrees"))?;
    let named = match req.get("named") {
        None | Some(Value::Null) => None,
        Some(_) => Some(req_strings(req, "named")?),
    };
    let at = Placing {
        group: req_str(req, "group")?,
        members: &members,
        me: req_str(req, "me")?,
        owner_tree: owner.as_deref(),
        held_guest_trees: &held,
    };
    Ok(json!(guest_leavers(
        req.get("groupMeta").unwrap_or(&Value::Null),
        req_str(req, "guest")?,
        named.as_deref(),
        &at,
    )))
}

/// THE FIXTURE'S SIGNER (feature `fixture` only: no shipped build signs
/// with an account key handed in as data). `accountKey` (32 bytes, 64 hex
/// characters, the one-key form: the stamp key and the identity key both
/// derive from it), `guestGroup`, `body` (`{o, at, g, c, k, p?}`), `keys`?
/// (the admin set, `[{a, k}]`; absent: the signer alone, with this key),
/// `signer`, `links`? (`[{f, by}]`: each link's set and the hex account key
/// that signs it), `identityKey`? (another hex account key whose identity
/// key makes the certificate), `badSignature`? (flip a bit): `{wire}`.
#[cfg(feature = "fixture")]
fn sign_for_test(req: &Value) -> Result<Value> {
    let hex32 = |s: &str| -> Result<[u8; 32]> {
        if s.len() != 64 {
            return Err(Error::invalid("an account key is 64 hex characters"));
        }
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2).unwrap_or("zz"), 16)
                .map_err(|_| Error::invalid("an account key is hex"))?;
        }
        Ok(out)
    };
    let gg = req_str(req, "guestGroup")?.to_ascii_lowercase();
    let account = hex32(req_str(req, "accountKey")?)?;
    let key = crate::stamps::stamp_signing_key(&account, gg.as_bytes())?;
    let signer = req_str(req, "signer")?.to_ascii_lowercase();
    let keys = match req.get("keys") {
        None | Some(Value::Null) => vec![StampEntry {
            actor: signer.clone(),
            key: key.verifying_key().to_bytes(),
        }],
        v => entries_of(v).ok_or_else(|| Error::invalid("`keys` is an admin set"))?,
    };
    let identity = match req.get("identityKey").and_then(Value::as_str) {
        Some(h) => hex32(h)?,
        None => account,
    };
    let cert = SignerCert::sign(&identity, &gg, &signer, &key.verifying_key().to_bytes())?;
    let body = body_from_json(req.get("body").unwrap_or(&Value::Null), &gg)?;
    let raw: Vec<Value> = req
        .get("links")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut links: Vec<GuestLink> = Vec::new();
    for (i, l) in raw.iter().enumerate() {
        let from =
            entries_of(l.get("f")).ok_or_else(|| Error::invalid("a link's `f` is an admin set"))?;
        let next = match raw.get(i + 1) {
            Some(n) => entries_of(n.get("f"))
                .ok_or_else(|| Error::invalid("a link's `f` is an admin set"))?,
            None => keys.clone(),
        };
        let by = crate::stamps::stamp_signing_key(&hex32(req_str(l, "by")?)?, gg.as_bytes())?;
        links.push(sign_guest_link(&by, &gg, from, &next)?);
    }
    let mut order = sign_guest_order(&key, &signer, body, keys, links, cert)?;
    if req.get("badSignature").and_then(Value::as_bool) == Some(true) {
        order.sig[0] ^= 1;
    }
    Ok(json!({"wire": order.encode()}))
}

/// A stamp key entry for a fixture: `accountKey` (hex) and `guestGroup`
/// derive the key, named for `actor`.
#[cfg(feature = "fixture")]
pub fn entry_for_test(
    account_key: &[u8; 32],
    guest_group: &str,
    actor: &str,
) -> Result<StampEntry> {
    let key =
        crate::stamps::stamp_signing_key(account_key, guest_group.to_ascii_lowercase().as_bytes())?;
    Ok(StampEntry {
        actor: actor.to_ascii_lowercase(),
        key: key.verifying_key().to_bytes(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const S: &str = "50000000-0000-4000-8000-000000000001";
    const GUEST: &str = "0c000000-0000-4000-8000-000000000002";
    const OTHER: &str = "0c000000-0000-4000-8000-000000000003";
    const GG: &str = "66000000-0000-4000-8000-000000000002";
    const GADMIN: &str = "a0000000-0000-4000-8000-0000000000a1";
    const GADMIN2: &str = "a0000000-0000-4000-8000-0000000000a2";
    const OADMIN: &str = "a0000000-0000-4000-8000-0000000000b1";
    const OMEMBER: &str = "a0000000-0000-4000-8000-0000000000b2";
    const GPERSON: &str = "a0000000-0000-4000-8000-0000000000c1";
    const HPERSON: &str = "a0000000-0000-4000-8000-0000000000d1";
    const NOW: u64 = 1_800_000_000;

    fn key(seed: u8) -> SigningKey {
        crate::stamps::stamp_signing_key(&[seed; 32], GG.as_bytes()).unwrap()
    }
    /// The identity key of the test account `[seed; 32]` (the one-key form:
    /// its stamp key is [`key`]).
    fn ik(seed: u8) -> [u8; 32] {
        crate::account_identity::account_identity_public_key(&[seed; 32]).unwrap()
    }
    /// The signer certificate of the test account whose stamp key is `key`.
    fn cert(key: &SigningKey, gg: &str, signer: &str) -> SignerCert {
        let public = key.verifying_key().to_bytes();
        let seed = (0..=u8::MAX)
            .find(|s| {
                crate::stamps::stamp_signing_key(&[*s; 32], gg.as_bytes())
                    .unwrap()
                    .verifying_key()
                    .to_bytes()
                    == public
            })
            .expect("a test account's key");
        SignerCert::sign(&[seed; 32], gg, signer, &public).unwrap()
    }
    /// [`super::sign_guest_order`] with the signer's own certificate.
    fn sign_guest_order(
        key: &SigningKey,
        signer: &str,
        body: GuestOrderBody,
        keys: Vec<StampEntry>,
        links: Vec<GuestLink>,
    ) -> Result<GuestOrder> {
        let c = cert(key, &body.gg, signer);
        super::sign_guest_order(key, signer, body, keys, links, c)
    }
    /// The test admins' identity keys, as a host proved them.
    fn proven() -> SignerKeys {
        SignerKeys::from([
            (GADMIN.to_owned(), vec![ik(1)]),
            (GADMIN2.to_owned(), vec![ik(2)]),
        ])
    }
    fn entry(actor: &str, seed: u8) -> StampEntry {
        StampEntry {
            actor: actor.into(),
            key: key(seed).verifying_key().to_bytes(),
        }
    }
    fn meta(sd: &[StampEntry]) -> Value {
        let mut m = json!({
            "adm": [OADMIN],
            "pol": {"meta": "adm", "rm": "adm"},
            "stk": [entry(OADMIN, 5).to_json()],
            "sh": [
                {"c": GUEST, "n": "Noasis", "gg": GG, "sd": B64.encode(admins_digest(sd))},
                {"c": OTHER, "n": "Other"}
            ]
        });
        m = guest_seat_record(&m, S, GUEST, &[GPERSON.into()]).unwrap();
        guest_seat_record(&m, S, OTHER, &[HPERSON.into()]).unwrap()
    }
    fn body(kind: GuestKind) -> GuestOrderBody {
        GuestOrderBody {
            o: B64.encode([7u8; 16]),
            at: NOW,
            g: S.into(),
            c: GUEST.into(),
            gg: GG.into(),
            kind,
        }
    }

    #[test]
    fn an_owner_admin_carries_a_guest_admins_removal_of_their_own_person_only() {
        let sk = proven();
        let ks = vec![entry(GADMIN, 1)];
        let m = meta(&ks);
        let order = sign_guest_order(
            &key(1),
            GADMIN,
            body(GuestKind::Remove(vec![
                GPERSON.into(),
                HPERSON.into(),
                OMEMBER.into(),
            ])),
            ks.clone(),
            vec![],
        )
        .unwrap();
        let members: Vec<String> = [OADMIN, OMEMBER, GPERSON, HPERSON]
            .map(String::from)
            .to_vec();
        let owner_tree: Vec<String> = vec![OADMIN.into(), OMEMBER.into()];
        let held = BTreeMap::new();
        let j = GuestJudge {
            at: Placing {
                group: S,
                members: &members,
                me: OADMIN,
                owner_tree: Some(&owner_tree),
                held_guest_trees: &held,
            },
            meta: Some(&m),
            server_keys: Some(crate::stamps::set_digest(&crate::stamps::key_set(&ks))),
            now: NOW,
            seen: &[],
            held_links: &[],
            signer_keys: &sk,
        };
        let out = judge_guest_order(order.encode().as_bytes(), &j);
        assert_eq!(out.verdict, "carry", "{out:?}");
        assert_eq!(out.remove, vec![GPERSON.to_string()]);
        // A demoted admin: the server's set moved on.
        let j2 = GuestJudge {
            server_keys: Some([9; 32]),
            ..j
        };
        assert_eq!(
            judge_guest_order(order.encode().as_bytes(), &j2).why,
            "keys-moved"
        );
        // A link moves the record to a new admin.
        let ks2 = vec![entry(GADMIN2, 2)];
        let link = sign_guest_link(&key(1), GG, ks.clone(), &ks2).unwrap();
        let o2 = sign_guest_order(
            &key(2),
            GADMIN2,
            body(GuestKind::Leave),
            ks2.clone(),
            vec![link],
        )
        .unwrap();
        let j3 = GuestJudge {
            server_keys: Some(crate::stamps::set_digest(&crate::stamps::key_set(&ks2))),
            ..j
        };
        let out = judge_guest_order(o2.encode().as_bytes(), &j3);
        assert_eq!(out.verdict, "carry");
        assert_eq!(out.remove, vec![GPERSON.to_string()]);
        let next = out.meta.unwrap();
        assert_eq!(next["sh"].as_array().unwrap().len(), 1);
        assert_eq!(next["sh"][0]["c"], OTHER);
    }

    #[test]
    fn a_forged_signature_is_dropped_and_unanchored_keys_are_held() {
        let sk = proven();
        let ks = vec![entry(GADMIN, 1)];
        let m = meta(&ks);
        let rogue = vec![entry(GADMIN, 3)];
        let order = sign_guest_order(
            &key(3),
            GADMIN,
            body(GuestKind::Leave),
            rogue.clone(),
            vec![],
        )
        .unwrap();
        let members: Vec<String> = vec![OADMIN.into(), GPERSON.into()];
        let owner_tree: Vec<String> = vec![OADMIN.into()];
        let held = BTreeMap::new();
        let j = GuestJudge {
            at: Placing {
                group: S,
                members: &members,
                me: OADMIN,
                owner_tree: Some(&owner_tree),
                held_guest_trees: &held,
            },
            meta: Some(&m),
            server_keys: Some(crate::stamps::set_digest(&crate::stamps::key_set(&rogue))),
            now: NOW,
            seen: &[],
            held_links: &[],
            signer_keys: &sk,
        };
        let held = judge_guest_order(order.encode().as_bytes(), &j);
        assert_eq!(
            (held.verdict, held.why),
            ("wait", "unknown-keys"),
            "held, never dropped: the chain may still come"
        );
        let mut bad =
            sign_guest_order(&key(1), GADMIN, body(GuestKind::Leave), ks.clone(), vec![]).unwrap();
        bad.sig[0] ^= 1;
        assert_eq!(
            judge_guest_order(bad.encode().as_bytes(), &j).why,
            "bad-signature"
        );
    }

    /// A state with `adm` and `stk` naming `set`, and `glk` as `links`.
    fn keyed(set: &[StampEntry], links: Option<&Value>) -> Value {
        let mut m = json!({
            "adm": set.iter().map(|e| e.actor.clone()).collect::<Vec<_>>(),
            "pol": {"meta": "adm"},
            "stk": set.iter().map(StampEntry::to_json).collect::<Vec<_>>(),
        });
        if let Some(l) = links {
            m[GUEST_LINKS_KEY] = l.clone();
        }
        m
    }

    fn actor(n: usize) -> String {
        format!("{n:08x}-0000-4000-8000-000000000000")
    }

    /// Contract L1: `glk` keeps the newest four links, oldest first, a
    /// positional chain to the state's `stk`; past 6 KiB the oldest go and
    /// the newest stays.
    #[test]
    fn glk_keeps_the_newest_four_within_6k() {
        let sets: Vec<Vec<StampEntry>> = (0..7u8)
            .map(|i| vec![entry(&actor(usize::from(i) + 1), i + 1)])
            .collect();
        let mut state = keyed(&sets[0], None);
        for i in 1..sets.len() {
            let next = keyed(&sets[i], None);
            state = with_state_link(GG, &state, next, Some(&key(u8::try_from(i).unwrap())));
            let links = state_links(&state);
            assert_eq!(links.len(), i.min(MAX_GUEST_LINKS), "after change {i}");
            assert_eq!(
                links.last().unwrap().from,
                sets[i - 1],
                "the newest is last"
            );
            assert_eq!(
                chain_to(GG, &links, &sets[i]).len(),
                links.len(),
                "a whole chain to stk"
            );
        }
        // Wide sets: each link's `f` names 40 admins, so four pass 6 KiB.
        let wide = |base: usize, seed: u8| -> Vec<StampEntry> {
            (0..40)
                .map(|n| StampEntry {
                    actor: actor(base + n),
                    key: crate::stamps::stamp_signing_key(
                        &[seed.wrapping_add(u8::try_from(n).unwrap()); 32],
                        GG.as_bytes(),
                    )
                    .unwrap()
                    .verifying_key()
                    .to_bytes(),
                })
                .collect()
        };
        let signer =
            |seed: u8| crate::stamps::stamp_signing_key(&[seed; 32], GG.as_bytes()).unwrap();
        let mut state = keyed(&wide(100, 10), None);
        for (i, seed) in [60u8, 110, 160, 210].into_iter().enumerate() {
            let prior_seed = [10u8, 60, 110, 160][i];
            let next = keyed(&wide(100 + (i + 1) * 100, seed), None);
            state = with_state_link(GG, &state, next, Some(&signer(prior_seed)));
        }
        let links = state_links(&state);
        let bytes = Value::Array(links.iter().map(link_to_json).collect())
            .to_string()
            .len();
        assert!(
            !links.is_empty() && links.len() < MAX_GUEST_LINKS,
            "{}",
            links.len()
        );
        assert!(bytes <= MAX_STATE_LINKS_BYTES, "{bytes}");
        let stk = crate::stamps::entries_of(&state).unwrap();
        assert_eq!(
            chain_to(GG, &links, &stk).len(),
            links.len(),
            "the newest kept"
        );
    }

    /// No key (an unconfirmed device, or one outside the set it leaves)
    /// signs no link; a state whose `stk` does not move keeps `glk` exactly,
    /// whatever the caller wrote there.
    #[test]
    fn glk_moves_only_with_a_key_of_the_set_left() {
        let a = vec![entry(GADMIN, 1)];
        let b = vec![entry(GADMIN2, 2)];
        let start = keyed(&a, None);
        assert!(with_state_link(GG, &start, keyed(&b, None), None)
            .get(GUEST_LINKS_KEY)
            .is_none());
        // Key 2 is not one of the set it would leave.
        assert!(with_state_link(GG, &start, keyed(&b, None), Some(&key(2)))
            .get(GUEST_LINKS_KEY)
            .is_none());
        let linked = with_state_link(GG, &start, keyed(&b, None), Some(&key(1)));
        let glk = linked[GUEST_LINKS_KEY].clone();
        let forged = keyed(&b, Some(&json!([{"f": [], "s": ""}])));
        assert_eq!(
            with_state_link(GG, &linked, forged, Some(&key(2)))[GUEST_LINKS_KEY],
            glk,
            "stk unchanged: glk as it was"
        );
        let dropped = keyed(&b, None);
        assert_eq!(
            with_state_link(GG, &linked, dropped, Some(&key(2)))[GUEST_LINKS_KEY],
            glk
        );
    }

    /// Contract L5: an order the record can't reach yet is held, and a held
    /// copy's links complete its chain.
    #[test]
    fn an_unreached_order_is_held_and_the_pool_completes_it() {
        let sk = proven();
        let a = vec![entry(GADMIN, 1)];
        let ab = vec![entry(GADMIN, 1), entry(GADMIN2, 2)];
        let b = vec![entry(GADMIN2, 2)];
        let m = meta(&a);
        let a_ab = sign_guest_link(&key(1), GG, a.clone(), &ab).unwrap();
        let ab_b = sign_guest_link(&key(2), GG, ab.clone(), &b).unwrap();
        let order = sign_guest_order(
            &key(2),
            GADMIN2,
            body(GuestKind::Leave),
            b.clone(),
            vec![ab_b],
        )
        .unwrap();
        let members: Vec<String> = vec![OADMIN.into(), GPERSON.into()];
        let owner_tree: Vec<String> = vec![OADMIN.into()];
        let trees = BTreeMap::new();
        let j = GuestJudge {
            at: Placing {
                group: S,
                members: &members,
                me: OADMIN,
                owner_tree: Some(&owner_tree),
                held_guest_trees: &trees,
            },
            meta: Some(&m),
            server_keys: Some(crate::stamps::set_digest(&crate::stamps::key_set(&b))),
            now: NOW,
            seen: &[],
            held_links: &[],
            signer_keys: &sk,
        };
        let alone = judge_guest_order(order.encode().as_bytes(), &j);
        assert_eq!((alone.verdict, alone.why), ("wait", "unknown-keys"));
        let pool = [a_ab];
        let pooled = judge_guest_order(
            order.encode().as_bytes(),
            &GuestJudge {
                held_links: &pool,
                ..j
            },
        );
        assert_eq!(pooled.verdict, "carry", "{pooled:?}");
    }

    /// The signer certificate: a frame without one is not an order, a real
    /// one pasted onto another key is dropped, and a signer this device has
    /// not proven waits.
    #[test]
    fn the_certificate_is_required_bound_to_its_key_and_proven() {
        let ks = vec![entry(GADMIN, 1)];
        let m = meta(&ks);
        let order =
            sign_guest_order(&key(1), GADMIN, body(GuestKind::Leave), ks.clone(), vec![]).unwrap();
        let wire = order.encode();
        let frame: Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(frame["ac"].as_str().unwrap().len(), GUEST_SIGNER_CERT_CHARS);
        let mut bare = frame.clone();
        bare.as_object_mut().unwrap().remove("ac");
        assert!(parse_guest_order(bare.to_string().as_bytes()).is_none());
        let mut short = frame.clone();
        short["ac"] = json!(&frame["ac"].as_str().unwrap()[..127]);
        assert!(parse_guest_order(short.to_string().as_bytes()).is_none());
        // The statement and the id don't cover `ac`.
        let mut other = order.clone();
        other.cert = cert(&key(2), GG, GADMIN2);
        assert_eq!(other.id(), order.id());
        assert!(!signature_verifies(&other), "a pasted certificate");
        // A fresh key named Gil, signed as Gil, carrying Gil's real `ac`.
        let fresh = vec![entry(GADMIN, 13)];
        let mut pasted = super::sign_guest_order(
            &key(13),
            GADMIN,
            body(GuestKind::Leave),
            fresh.clone(),
            vec![],
            cert(&key(13), GG, GADMIN),
        )
        .unwrap();
        pasted.cert = order.cert;
        assert!(!signature_verifies(&pasted));
        assert!(super::sign_guest_order(
            &key(13),
            GADMIN,
            body(GuestKind::Leave),
            fresh,
            vec![],
            order.cert
        )
        .is_err());
        let members: Vec<String> = vec![OADMIN.into(), GPERSON.into()];
        let owner_tree: Vec<String> = vec![OADMIN.into()];
        let held = BTreeMap::new();
        let none = SignerKeys::new();
        let j = GuestJudge {
            at: Placing {
                group: S,
                members: &members,
                me: OADMIN,
                owner_tree: Some(&owner_tree),
                held_guest_trees: &held,
            },
            meta: Some(&m),
            server_keys: Some(crate::stamps::set_digest(&crate::stamps::key_set(&ks))),
            now: NOW,
            seen: &[],
            held_links: &[],
            signer_keys: &none,
        };
        let out = judge_guest_order(wire.as_bytes(), &j);
        assert_eq!((out.verdict, out.why), ("wait", "signer-unproven"));
        let wrong = SignerKeys::from([(GADMIN.to_owned(), vec![ik(2)])]);
        let out = judge_guest_order(
            wire.as_bytes(),
            &GuestJudge {
                signer_keys: &wrong,
                ..j
            },
        );
        assert_eq!((out.verdict, out.why), ("wait", "signer-unproven"));
        let sk = proven();
        let out = judge_guest_order(
            wire.as_bytes(),
            &GuestJudge {
                signer_keys: &sk,
                ..j
            },
        );
        assert_eq!(out.verdict, "carry");
        assert_eq!(
            judge_guest_order(
                pasted.encode().as_bytes(),
                &GuestJudge {
                    signer_keys: &sk,
                    ..j
                }
            )
            .why,
            "bad-signature"
        );
        // signerKeys reads and writes the same object.
        let json_keys = signer_keys_to_json(&sk);
        assert_eq!(signer_keys_from_json(Some(&json_keys)).unwrap(), sk);
        assert!(signer_keys_from_json(Some(&json!({"nope": []}))).is_err());
        assert!(signer_keys_from_json(Some(&json!({GADMIN: ["AA"]}))).is_err());
    }

    #[test]
    fn stopping_one_guest_keeps_another_guests_people() {
        let ks = vec![entry(GADMIN, 1)];
        let m = meta(&ks);
        let members: Vec<String> = [OADMIN, OMEMBER, GPERSON, HPERSON]
            .map(String::from)
            .to_vec();
        let owner_tree: Vec<String> = vec![OADMIN.into(), OMEMBER.into()];
        let held = BTreeMap::new();
        let at = Placing {
            group: S,
            members: &members,
            me: OADMIN,
            owner_tree: Some(&owner_tree),
            held_guest_trees: &held,
        };
        assert_eq!(
            guest_leavers(&m, GUEST, None, &at),
            vec![GPERSON.to_string()]
        );
        assert_eq!(
            guest_leavers(&m, OTHER, None, &at),
            vec![HPERSON.to_string()]
        );
        let none = Placing {
            owner_tree: None,
            ..at
        };
        assert!(guest_leavers(&m, GUEST, None, &none).is_empty());
    }
}

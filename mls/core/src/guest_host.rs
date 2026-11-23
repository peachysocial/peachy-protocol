// SPDX-License-Identifier: MIT
//! THE HOST BOOK: every guest order copy a device holds for the shared
//! groups it is in, and what it has closed and drawn
//! (docs/sealed-messages.md §Guest orders, steps 5 and 5a). One
//! pure reducer, bound under one name on every binding: `guestHost`
//! (`peachy_mls_guest_host`, wasm `guestHost`, Swift
//! `MLSClient.guestHost(_:)`, Kotlin `MlsClient.guestHost`).
//!
//! A client keeps two things: the `book` this door answers (opaque: `null`
//! for a new one, else the last one answered) and `wires[key]`, the bytes
//! of each copy it holds. It feeds events and applies the effects answered:
//! it stores a copy's wire when `take` answers `held`, deletes `wires[key]`
//! for every key in `evict`, commits a `carry`, and writes `rows`. Nothing
//! about holding, closing, attributing or ranking is decided in client
//! code, and nothing here stores, sends or reads the network.
//!
//! A COPY is one wire, keyed `id + "." + hex(SHA-256(wire))`; its `id` is the
//! order's local id ([`crate::guest_orders::guest_order_id`]): the signed
//! statement without the key set, plus the signer. Every cap, close and
//! `seen` is by id, so one signer's copies never close, evict or shut out
//! another signer's order that shares its `o`.
//!
//! A copy is UNVERIFIED (held, nothing known of its signer), VERIFIED (its
//! latest judging, against a settled copy of the group, passed the
//! signature, `reach` AND the signer certificate: this device proved the
//! certificate's identity key is the signer's, `signerKeys`) or STANDING
//! (verified, and its latest judging had the server's digest and got past
//! it: `carry`, or `leave` `cannot`, `no-owner-tree` or `in-place`). A copy
//! is ranked by its signer only once verified ([`ranks_verified`]); until
//! then it ranks under its MLS sender. So a name is never borrowed: a copy
//! whose certificate this device can't prove yet (`wait`
//! `signer-unproven`) never carries, never takes an id and draws no row.
//!
//! An id CLOSES only on what this device
//! observed: it carried a verified copy (`carried`), or a verified copy
//! judged `leave` `in-place` on a settled copy of the group. Never on a
//! lapse, never on an `order-done` (no guest order sends or reads one), and
//! never on any other verdict. Closing an id removes every copy of it and
//! refuses later ones; it touches no other id.
//!
//! | `call` | In | Out |
//! |---|---|---|
//! | `take` | `book`, `now`, `group` (the frame's group), `wire`, `sender` (the frame's MLS sender; this account for its own sends and forwards), `settled`, `facts`?, `signerKeys`?, `signerSearch`? | `{book, key, id, held, why, evict, search}` |
//! | `due` | `book`, `now`, `group`? | `{book, keys, evict}`: the open copies, oldest `rx` first |
//! | `judge` | `book`, `now`, `key`, `wire`, `settled`, `facts`, `serverKeys`, `signerKeys`?, `signerSearch`?, `left`? | `{book, verdict, why, remove, meta, closed, evict, rows, search}`; `verdict` `skip` (why `not-settled`, or `gone` for a key not held) changes nothing |
//! | `carried` | `book`, `now`, `key`, `removed` | `{book, evict, rows}` |
//! | `seen` | `book`, `now`, `group`? | `[id]`: the closed ids, for `guestOrderRelay` |
//! | `pool` | `book`, `key` | `[{f, s}]`: the links the judge searches beside the copy's own |
//!
//! `facts` is `{groupMeta, members, me, ownerTree, heldGuestTrees}` as the
//! judge (`guestOrder`) takes them; `settled` is the core's `settled` for
//! this device's copy of the group (absent reads false); `signerKeys` is the
//! object `guestSign`'s `signers` answered for the wires about to be taken
//! or judged, passed through unchanged (absent reads empty; it is not read
//! for a group that is not settled), and `signerSearch` the `search` array
//! it answered beside it, passed through the same way.
//!
//! ONLY THIS BOOK NAMES A SIGNER SEARCH. `take` and `judge` answer
//! `search`: the one label of `signerSearch` for the copy's own signer and
//! certificate key (`actorId` its `a`, `accountKey` its `ik`), and only
//! when the judge reached the copy's signer and it waits `signer-unproven`
//! and the copy is still held. Every other answer (a refusal, a drop,
//! `not-a-guest`, `other-group`, `stale`, `unknown-keys` or any other wait,
//! a copy held unjudged for a group not settled, a `skip`, a copy a cap
//! took) answers `search: []`. A client hands its key transparency lane
//! that answer's `search` and nothing else; `signers` only says which pairs
//! may be searched. So a frame that never reached a guest's record (junk in
//! any conversation, another group's, a stale one, a stranger's set) never
//! makes this device ask the log anything. Every call takes
//! `now` (unix seconds) and lapses first: a copy past `at` + 7 days goes, a
//! closed id past `at` + 7 days + 5 minutes. `take`'s `why`: `held`,
//! `not-an-order`, `other-group`, `stale`, `ahead`, `bad-signature`,
//! `not-a-guest`, `dup` (this copy is held already), `closed`, `same-o` (a
//! third unverified copy of one id from one sender) or `cap` (taken, then a
//! cap took it). A `rows` item is `{id, o, g, c, k, a, n, people, shGone}`:
//! "`a` removed each of `people`", `n` the guest's name in the group's `sh`,
//! `shGone` whether the group's state no longer shares it with the guest
//! (a `leave`'s row waits on it; a client draws one line per person).
//!
//! THE CAPS, per `(g, c)` unless said, ranked by `rx` (this device's receipt
//! order, never `at`; ties to the smaller key):
//! 1. An unverified copy never evicts or shuts out a verified one.
//! 2. Per id, verified: at most [`MAX_VERIFIED_PER_ID`]; past that the
//!    oldest that doesn't carry goes.
//! 3. Per id, unverified: at most [`MAX_UNVERIFIED_PER_ID_SENDER`] from one
//!    MLS sender; a newcomer past that is refused (`same-o`), and a copy
//!    demoted past it goes, oldest first. A copy that verifies takes its
//!    id's unverified copies.
//! 4. Per signer, verified: at most [`MAX_VERIFIED_PER_SIGNER`] open; past
//!    that the signer's oldest that doesn't carry goes. No total cap.
//! 5. Unverified, a fair share: at most [`MAX_UNVERIFIED`] in all; past that
//!    the fullest sender's oldest goes, the newcomer's sender first among
//!    equals, then the bucket whose oldest is older, then the smaller sender.
//! 6. Global: over [`MAX_ROWS`] copies, the fullest sender's oldest
//!    unverified copy goes, across every group. Never a verified copy.
//! 7. The pool ([`MAX_HELD_LINKS`] links): verified copies first, one link a
//!    turn round-robin across signers (each signer's newest copy first, the
//!    signer with the newest copy first), then unverified copies the same
//!    way across senders. A link is taken once.
//!
//! ROWS come from exactly two places, each person once per id: `carried`
//! (the people this device committed out, the copy's signer as actor), and
//! a `judge` of a standing copy (the people `guest_leavers` named for it at
//! any judging on a settled copy of the group who are no longer seated,
//! less `left`; a standing copy the judge now drops draws from what it
//! stood on). An unverified copy, one that never stood and a closed id draw
//! nothing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::guest_orders::{
    entry_for, guest_leavers, judge_guest_order, links_from_json, parse_guest_order,
    signature_verifies, signer_keys_from_json, trees_from_json, GuestCarry, GuestJudge, GuestKind,
    GuestOrder, Placing, SignerKeys, MAX_HELD_LINKS,
};
use crate::orders::{ORDER_MAX_AGE_SECONDS, ORDER_MAX_AHEAD_SECONDS};

/// Verified copies of one id kept at most (cap 2).
pub const MAX_VERIFIED_PER_ID: usize = 4;
/// Unverified copies of one id from one MLS sender (cap 3).
pub const MAX_UNVERIFIED_PER_ID_SENDER: usize = 2;
/// Open verified copies from one signer for one `(g, c)` (cap 4).
pub const MAX_VERIFIED_PER_SIGNER: usize = 64;
/// Unverified copies for one `(g, c)` in all (cap 5).
pub const MAX_UNVERIFIED: usize = 64;
/// Copies a book holds before the global cap takes unverified ones (cap 6).
pub const MAX_ROWS: usize = 512;
/// How long past an order's lapse its closed id is still refused.
pub const CLOSED_GRACE_SECONDS: u64 = 300;

fn is_false(b: &bool) -> bool {
    !*b
}

/// One held copy.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Copy {
    key: String,
    id: String,
    o: String,
    g: String,
    c: String,
    k: String,
    a: String,
    sender: String,
    rx: u64,
    at: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    verified: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    standing: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    carries: bool,
    /// Everyone `guest_leavers` named for this copy on a settled copy of
    /// the group, at any judging.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    would: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    n: Option<String>,
    /// The copy's links, `[{f, s}]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    l: Vec<Value>,
}

impl Copy {
    fn age(&self) -> (u64, &str) {
        (self.rx, self.key.as_str())
    }
}

/// A closed id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Closed {
    id: String,
    g: String,
    at: u64,
}

/// What an id has drawn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Drawn {
    id: String,
    at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    people: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    sh: bool,
}

/// The book.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Book {
    v: u32,
    /// The next copy's `rx`.
    rx: u64,
    #[serde(default)]
    copies: Vec<Copy>,
    #[serde(default)]
    closed: Vec<Closed>,
    #[serde(default)]
    drawn: Vec<Drawn>,
}

impl Default for Book {
    fn default() -> Self {
        Book {
            v: 1,
            rx: 1,
            copies: Vec::new(),
            closed: Vec::new(),
            drawn: Vec::new(),
        }
    }
}

impl Book {
    fn read(v: Option<&Value>) -> Result<Self> {
        match v {
            None | Some(Value::Null) => Ok(Book::default()),
            Some(v) => {
                let book: Book = serde_json::from_value(v.clone())
                    .map_err(|e| Error::invalid(format!("the host book does not read: {e}")))?;
                if book.v != 1 {
                    return Err(Error::invalid("the host book is of another version"));
                }
                Ok(book)
            }
        }
    }

    fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Lapses: every copy past `at` + 7 days, every closed and drawn id
    /// past `at` + 7 days + 5 minutes. Answers the keys that went.
    fn lapse(&mut self, now: u64) -> Vec<String> {
        let mut gone: Vec<String> = Vec::new();
        self.copies.retain(|c| {
            let keep = c.at.saturating_add(ORDER_MAX_AGE_SECONDS) >= now;
            if !keep {
                gone.push(c.key.clone());
            }
            keep
        });
        let grace = |at: u64| {
            at.saturating_add(ORDER_MAX_AGE_SECONDS)
                .saturating_add(CLOSED_GRACE_SECONDS)
                >= now
        };
        self.closed.retain(|c| grace(c.at));
        self.drawn.retain(|d| grace(d.at));
        gone
    }

    fn find(&self, key: &str) -> Option<usize> {
        self.copies.iter().position(|c| c.key == key)
    }

    fn is_closed(&self, id: &str) -> bool {
        self.closed.iter().any(|c| c.id == id)
    }

    fn closed_ids(&self, group: Option<&str>) -> Vec<String> {
        let mut out: Vec<String> = self
            .closed
            .iter()
            .filter(|c| group.is_none_or(|g| c.g == g))
            .map(|c| c.id.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Removes every copy whose key is in `keys`.
    fn remove(&mut self, keys: &BTreeSet<String>) {
        self.copies.retain(|c| !keys.contains(&c.key));
    }

    /// CLOSES `id`: every copy of it goes, and later ones are refused.
    fn close(&mut self, id: &str, g: &str, at: u64) -> Vec<String> {
        let gone: BTreeSet<String> = self
            .copies
            .iter()
            .filter(|c| c.id == id)
            .map(|c| c.key.clone())
            .collect();
        self.remove(&gone);
        if !self.is_closed(id) {
            self.closed.push(Closed {
                id: id.to_owned(),
                g: g.to_owned(),
                at,
            });
        }
        gone.into_iter().collect()
    }

    /// "A copy that verifies takes its id's unverified copies."
    fn verified_takes_its_id(&mut self, key: &str, id: &str) -> Vec<String> {
        let gone: BTreeSet<String> = self
            .copies
            .iter()
            .filter(|c| c.id == id && c.key != key && !c.verified)
            .map(|c| c.key.clone())
            .collect();
        self.remove(&gone);
        gone.into_iter().collect()
    }
}

/// The oldest of `rows` that does not carry, else the oldest of all.
fn oldest_not_carrying<'a>(rows: &[&'a Copy]) -> Option<&'a Copy> {
    rows.iter()
        .filter(|r| !r.carries)
        .min_by(|a, b| a.age().cmp(&b.age()))
        .or_else(|| rows.iter().min_by(|a, b| a.age().cmp(&b.age())))
        .copied()
}

/// The oldest copy of the fullest bucket: the newcomer's sender first among
/// the fullest, then the bucket whose oldest is older, then the smaller
/// name.
fn fullest_oldest<'a>(
    buckets: &BTreeMap<String, Vec<&'a Copy>>,
    newcomer: Option<&str>,
) -> Option<&'a Copy> {
    let most = buckets.values().map(Vec::len).max()?;
    if most == 0 {
        return None;
    }
    let oldest = |rows: &[&'a Copy]| rows.iter().min_by(|a, b| a.age().cmp(&b.age())).copied();
    if let Some(n) = newcomer {
        if let Some(rows) = buckets.get(n).filter(|r| r.len() == most) {
            return oldest(rows);
        }
    }
    buckets
        .iter()
        .filter(|(_, rows)| rows.len() == most)
        .filter_map(|(name, rows)| oldest(rows).map(|o| (o, name)))
        .min_by(|(a, na), (b, nb)| a.age().cmp(&b.age()).then_with(|| na.cmp(nb)))
        .map(|(o, _)| o)
}

/// THE CAPS (2 to 6): removes what they take and answers the keys.
/// `newcomer` is the sender of a copy just taken (cap 5's tie).
fn enforce(book: &mut Book, newcomer: Option<&str>) -> Vec<String> {
    type Cap = fn(&[Copy], Option<&str>) -> BTreeSet<String>;
    let caps: [Cap; 5] = [
        cap_same_id,
        cap_verified_id,
        cap_signer,
        cap_fair_share,
        cap_global,
    ];
    let mut gone: BTreeSet<String> = BTreeSet::new();
    for cap in caps {
        let out = cap(&book.copies, newcomer);
        book.remove(&out);
        gone.extend(out);
    }
    gone.into_iter().collect()
}

/// Cap 3: a demoted copy past two unverified of one id from one sender.
fn cap_same_id(copies: &[Copy], _: Option<&str>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut by: BTreeMap<(&str, &str), Vec<&Copy>> = BTreeMap::new();
    for c in copies.iter().filter(|c| !c.verified) {
        by.entry((c.id.as_str(), c.sender.as_str()))
            .or_default()
            .push(c);
    }
    for rows in by.values_mut() {
        rows.sort_by(|a, b| a.age().cmp(&b.age()));
        while rows.len() > MAX_UNVERIFIED_PER_ID_SENDER {
            out.insert(rows.remove(0).key.clone());
        }
    }
    out
}

/// Past `max` in a bucket, its oldest that doesn't carry goes.
fn cap_verified<'a, K: Ord>(
    copies: &'a [Copy],
    bucket: impl Fn(&'a Copy) -> K,
    max: usize,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut by: BTreeMap<K, Vec<&Copy>> = BTreeMap::new();
    for c in copies.iter().filter(|c| c.verified) {
        by.entry(bucket(c)).or_default().push(c);
    }
    for rows in by.values_mut() {
        while rows.len() > max {
            let Some(o) = oldest_not_carrying(rows) else {
                break;
            };
            out.insert(o.key.clone());
            rows.retain(|r| r.key != o.key);
        }
    }
    out
}

/// Cap 2: verified copies per id.
fn cap_verified_id(copies: &[Copy], _: Option<&str>) -> BTreeSet<String> {
    cap_verified(copies, |c| c.id.as_str(), MAX_VERIFIED_PER_ID)
}

/// Cap 4: verified copies per signer, per (g, c).
fn cap_signer(copies: &[Copy], _: Option<&str>) -> BTreeSet<String> {
    cap_verified(
        copies,
        |c| (c.g.as_str(), c.c.as_str(), c.a.as_str()),
        MAX_VERIFIED_PER_SIGNER,
    )
}

/// Takes the fullest sender's oldest from `buckets` until `total` is at
/// most `max`.
fn trim_fullest(
    mut buckets: BTreeMap<String, Vec<&Copy>>,
    mut total: usize,
    max: usize,
    newcomer: Option<&str>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    while total > max {
        let Some(o) = fullest_oldest(&buckets, newcomer) else {
            break;
        };
        let key = o.key.clone();
        if let Some(rows) = buckets.get_mut(&o.sender) {
            rows.retain(|r| r.key != key);
        }
        out.insert(key);
        total -= 1;
    }
    out
}

/// Cap 5: unverified copies per (g, c), a fair share by sender.
fn cap_fair_share(copies: &[Copy], newcomer: Option<&str>) -> BTreeSet<String> {
    let mut by: BTreeMap<(&str, &str), BTreeMap<String, Vec<&Copy>>> = BTreeMap::new();
    for c in copies.iter().filter(|c| !c.verified) {
        by.entry((c.g.as_str(), c.c.as_str()))
            .or_default()
            .entry(c.sender.clone())
            .or_default()
            .push(c);
    }
    let mut out = BTreeSet::new();
    for buckets in by.into_values() {
        let total = buckets.values().map(Vec::len).sum();
        out.extend(trim_fullest(buckets, total, MAX_UNVERIFIED, newcomer));
    }
    out
}

/// Cap 6: the whole book, unverified copies only.
fn cap_global(copies: &[Copy], newcomer: Option<&str>) -> BTreeSet<String> {
    let mut buckets: BTreeMap<String, Vec<&Copy>> = BTreeMap::new();
    for c in copies.iter().filter(|c| !c.verified) {
        buckets.entry(c.sender.clone()).or_default().push(c);
    }
    trim_fullest(buckets, copies.len(), MAX_ROWS, newcomer)
}

/// THE POOL (cap 7): the links the judge searches beside copy `except`'s
/// own, from the other copies held for `(g, c)`.
fn pool(book: &Book, g: &str, c: &str, except: Option<&str>) -> Vec<Value> {
    let mine: Vec<&Copy> = book
        .copies
        .iter()
        .filter(|r| r.g == g && r.c == c && Some(r.key.as_str()) != except)
        .collect();
    let mut out: Vec<Value> = Vec::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for verified in [true, false] {
        // Each bucket's links, newest copy first; buckets by their newest.
        let mut buckets: BTreeMap<&str, Vec<&Copy>> = BTreeMap::new();
        for r in mine.iter().copied().filter(|r| r.verified == verified) {
            let name = if verified {
                r.a.as_str()
            } else {
                r.sender.as_str()
            };
            buckets.entry(name).or_default().push(r);
        }
        let mut streams: Vec<(u64, &str, Vec<&Value>)> = buckets
            .into_iter()
            .map(|(name, mut rows)| {
                rows.sort_by(|a, b| b.rx.cmp(&a.rx).then_with(|| a.key.cmp(&b.key)));
                let top = rows.first().map_or(0, |r| r.rx);
                (
                    top,
                    name,
                    rows.iter().flat_map(|r| r.l.iter()).collect::<Vec<_>>(),
                )
            })
            .collect();
        streams.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        let mut turn = 0;
        while out.len() < MAX_HELD_LINKS && streams.iter().any(|(_, _, ls)| turn < ls.len()) {
            for (_, _, ls) in &streams {
                let Some(l) = ls.get(turn) else { continue };
                if out.len() >= MAX_HELD_LINKS
                    || links_from_json(Some(&Value::Array(vec![(*l).clone()]))).is_err()
                {
                    continue;
                }
                if taken.insert(l.get("s").map(Value::to_string).unwrap_or_default()) {
                    out.push((*l).clone());
                }
            }
            turn += 1;
        }
    }
    out
}

/// What the judge is told about the shared group.
struct Facts {
    meta: Option<Value>,
    members: Vec<String>,
    me: String,
    owner_tree: Option<Vec<String>>,
    held: BTreeMap<String, Vec<String>>,
}

impl Facts {
    fn read(v: &Value) -> Result<Self> {
        if !v.is_object() {
            return Err(Error::invalid("`facts` is an object"));
        }
        Ok(Facts {
            meta: v.get("groupMeta").filter(|m| m.is_object()).cloned(),
            members: strings(v, "members")?,
            me: v
                .get("me")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase(),
            owner_tree: match v.get("ownerTree") {
                None | Some(Value::Null) => None,
                Some(_) => Some(strings(v, "ownerTree")?),
            },
            held: trees_from_json(v.get("heldGuestTrees"))?,
        })
    }

    fn placing<'a>(&'a self, group: &'a str) -> Placing<'a> {
        Placing {
            group,
            members: &self.members,
            me: &self.me,
            owner_tree: self.owner_tree.as_deref(),
            held_guest_trees: &self.held,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn judge(
        &self,
        book: &Book,
        order: &GuestOrder,
        wire: &str,
        server_keys: Option<[u8; 32]>,
        signer_keys: &SignerKeys,
        now: u64,
        except: Option<&str>,
    ) -> Result<GuestCarry> {
        let seen = book.closed_ids(Some(&order.body.g));
        let held_links = links_from_json(Some(&Value::Array(pool(
            book,
            &order.body.g,
            &order.body.c,
            except,
        ))))?;
        let j = GuestJudge {
            at: self.placing(&order.body.g),
            meta: self.meta.as_ref(),
            server_keys,
            now,
            seen: &seen,
            held_links: &held_links,
            signer_keys,
        };
        Ok(judge_guest_order(wire.as_bytes(), &j))
    }

    /// The people `guest_leavers` names for `order` here.
    fn leavers(&self, order: &GuestOrder) -> Vec<String> {
        let Some(meta) = self.meta.as_ref() else {
            return Vec::new();
        };
        let at = self.placing(&order.body.g);
        match &order.body.kind {
            GuestKind::Remove(p) => guest_leavers(meta, &order.body.c, Some(p), &at),
            GuestKind::Leave => guest_leavers(meta, &order.body.c, None, &at),
            GuestKind::Keys => Vec::new(),
        }
    }

    /// The guest's name in the group's `sh`.
    fn name(&self, order: &GuestOrder) -> Option<String> {
        self.meta
            .as_ref()
            .and_then(|m| entry_for(m, &order.body.c))
            .and_then(|e| e.get("n"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// Whether the group's state no longer shares it with the guest's group.
    fn sh_gone(&self, order: &GuestOrder) -> bool {
        let Some(meta) = self.meta.as_ref() else {
            return false;
        };
        !entry_for(meta, &order.body.c).is_some_and(|e| {
            e.get("gg")
                .and_then(Value::as_str)
                .is_some_and(|gg| gg.eq_ignore_ascii_case(&order.body.gg))
        })
    }
}

/// Whether a judge verdict verified the copy: it passed the signature, its
/// keys were reached and its signer is proven. Anything but `drop`, `wait`
/// `unknown-keys`, `bad-link` or `signer-unproven`, and `leave` `not-held`
/// or `no-record`.
pub fn verdict_verified(verdict: &str, why: &str) -> bool {
    match verdict {
        "carry" => true,
        "wait" => !matches!(why, "unknown-keys" | "bad-link" | "signer-unproven"),
        "leave" => !matches!(why, "not-held" | "no-record"),
        _ => false,
    }
}

/// Whether a verdict stands: verified, and past the server's digest.
pub fn verdict_stands(verdict: &str, why: &str) -> bool {
    verdict == "carry"
        || (verdict == "leave" && matches!(why, "cannot" | "no-owner-tree" | "in-place"))
}

/// WHETHER THE BOOK RANKS A COPY AS VERIFIED: its latest judging, on a
/// settled copy of the group, passed the signature, `reach` and the signer
/// certificate ([`verdict_verified`]). A copy whose signer this device has
/// not proven (`wait` `signer-unproven`) ranks as unverified: under its MLS
/// sender's fair share (caps 3, 5 and 6), and it never evicts, takes an id
/// or enters the pool's first tier. Every Peachy account can certify its
/// own key, so the certificate proves a name, never authority: `reach`
/// still decides that.
fn ranks_verified(j: &GuestCarry) -> bool {
    verdict_verified(j.verdict, j.why)
}

/// A copy's key: `id + "." + hex(SHA-256(wire))`.
pub fn copy_key(id: &str, wire: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let d: [u8; 32] = Sha256::digest(wire).into();
    let mut out = String::with_capacity(id.len() + 65);
    out.push_str(id);
    out.push('.');
    for b in d {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 15)]));
    }
    out
}

fn add_people(into: &mut Vec<String>, more: &[String]) {
    for p in more {
        let p = p.to_ascii_lowercase();
        if !into.contains(&p) {
            into.push(p);
        }
    }
    into.sort();
}

/// Draws `people` for `copy`, each once per id, and a `leave`'s row
/// once the group's state shows the share gone.
fn draw(book: &mut Book, copy: &Copy, people: Vec<String>, sh_gone: bool) -> Option<Value> {
    let i = match book.drawn.iter().position(|d| d.id == copy.id) {
        Some(i) => i,
        None => {
            book.drawn.push(Drawn {
                id: copy.id.clone(),
                at: copy.at,
                people: Vec::new(),
                sh: false,
            });
            book.drawn.len() - 1
        }
    };
    let mut fresh: Vec<String> = people
        .into_iter()
        .map(|p| p.to_ascii_lowercase())
        .filter(|p| !book.drawn[i].people.contains(p))
        .collect();
    fresh.sort();
    fresh.dedup();
    let leave_row = copy.k == "leave" && sh_gone && !book.drawn[i].sh;
    if fresh.is_empty() && !leave_row {
        if book.drawn[i].people.is_empty() && !book.drawn[i].sh {
            book.drawn.remove(i);
        }
        return None;
    }
    add_people(&mut book.drawn[i].people, &fresh);
    book.drawn[i].sh |= leave_row;
    Some(json!({
        "id": copy.id, "o": copy.o, "g": copy.g, "c": copy.c, "k": copy.k, "a": copy.a,
        "n": copy.n.clone().unwrap_or_default(), "people": fresh, "shGone": sh_gone,
    }))
}

/// The rows a standing copy draws: its `would` no longer seated, less
/// `left`.
fn standing_rows(
    book: &mut Book,
    copy: &Copy,
    members: &[String],
    left: &[String],
    sh_gone: bool,
) -> Vec<Value> {
    if !copy.standing {
        return Vec::new();
    }
    let people: Vec<String> = copy
        .would
        .iter()
        .filter(|p| !members.contains(p) && !left.contains(p))
        .cloned()
        .collect();
    draw(book, copy, people, sh_gone).into_iter().collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

fn strings(req: &Value, name: &str) -> Result<Vec<String>> {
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

fn text<'a>(req: &'a Value, name: &str) -> Result<&'a str> {
    req.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid(format!("a host request needs `{name}` as a string")))
}

fn now_of(req: &Value) -> Result<u64> {
    req.get("now")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::invalid("`now` is unix seconds"))
}

fn flag(req: &Value, name: &str) -> bool {
    req.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn server_keys(req: &Value) -> Result<Option<[u8; 32]>> {
    use base64::Engine as _;
    match req.get("serverKeys") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(Some)
            .ok_or_else(|| Error::invalid("`serverKeys` is a 32-byte digest, base64url")),
        Some(_) => Err(Error::invalid("`serverKeys` is a string or null")),
    }
}

/// `signerSearch`: the labels `signers` answered, as given (absent or null
/// reads empty).
fn signer_search(req: &Value) -> Result<Vec<Value>> {
    match req.get("signerSearch") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => Ok(items.clone()),
        Some(_) => Err(Error::invalid(
            "`signerSearch` is an array of search labels",
        )),
    }
}

/// The search a judging answers (the module docs): `labels`' one label for
/// `order`'s own signer and certificate key when `judged` waits
/// `signer-unproven`; else none.
fn own_search(order: &GuestOrder, judged: &GuestCarry, labels: &[Value]) -> Vec<Value> {
    if judged.verdict != "wait" || judged.why != "signer-unproven" {
        return Vec::new();
    }
    let ik = crate::keytrans::hex(&order.cert.ik);
    let is = |l: &Value, name: &str, want: &str| {
        l.get(name)
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(want))
    };
    labels
        .iter()
        .find(|l| {
            is(l, "kind", "account") && is(l, "actorId", &order.signer) && is(l, "accountKey", &ik)
        })
        .cloned()
        .into_iter()
        .collect()
}

/// `take` (module table).
fn take(req: &Value) -> Result<Value> {
    let mut book = Book::read(req.get("book"))?;
    let now = now_of(req)?;
    let group = text(req, "group")?.to_ascii_lowercase();
    let wire = text(req, "wire")?;
    let sender = text(req, "sender")?.to_ascii_lowercase();
    let labels = signer_search(req)?;
    let mut evict = book.lapse(now);
    let answer = |book: &Book,
                  key: Option<&str>,
                  id: Option<&str>,
                  held: bool,
                  why: &str,
                  evict: Vec<String>| {
        json!({"book": book.to_json(), "key": key, "id": id, "held": held, "why": why,
            "evict": sorted(evict), "search": []})
    };
    let Some(order) = parse_guest_order(wire.as_bytes()) else {
        return Ok(answer(&book, None, None, false, "not-an-order", evict));
    };
    let id = order.id();
    let key = copy_key(&id, wire.as_bytes());
    let refuse = |book: &Book, why: &str, evict: Vec<String>| {
        answer(book, Some(&key), Some(&id), false, why, evict)
    };
    if order.body.g != group {
        return Ok(refuse(&book, "other-group", evict));
    }
    if order.body.at.saturating_add(ORDER_MAX_AGE_SECONDS) < now {
        return Ok(refuse(&book, "stale", evict));
    }
    if order.body.at > now.saturating_add(ORDER_MAX_AHEAD_SECONDS) {
        return Ok(refuse(&book, "ahead", evict));
    }
    if !signature_verifies(&order) {
        return Ok(refuse(&book, "bad-signature", evict));
    }
    if book.find(&key).is_some() {
        return Ok(answer(&book, Some(&key), Some(&id), true, "dup", evict));
    }
    if book.is_closed(&id) {
        return Ok(refuse(&book, "closed", evict));
    }
    let mut copy = Copy {
        key: key.clone(),
        id: id.clone(),
        o: order.body.o.clone(),
        g: order.body.g.clone(),
        c: order.body.c.clone(),
        k: match &order.body.kind {
            GuestKind::Remove(_) => "rm",
            GuestKind::Leave => "leave",
            GuestKind::Keys => "keys",
        }
        .to_owned(),
        a: order.signer.clone(),
        sender: sender.clone(),
        rx: book.rx,
        at: order.body.at,
        l: order
            .links
            .iter()
            .map(crate::guest_orders::link_to_json)
            .collect(),
        ..Copy::default()
    };
    // A copy of a group whose copy here is not settled is held unverified
    // and unjudged: nothing about the group's state decides it.
    let facts = match req.get("facts").filter(|f| !f.is_null()) {
        Some(f) if flag(req, "settled") => Some(Facts::read(f)?),
        _ => None,
    };
    let mut search: Vec<Value> = Vec::new();
    if let Some(f) = &facts {
        let signer_keys = signer_keys_from_json(req.get("signerKeys"))?;
        let judged = f.judge(&book, &order, wire, None, &signer_keys, now, None)?;
        if judged.verdict == "drop" {
            return Ok(refuse(&book, judged.why, evict));
        }
        search = own_search(&order, &judged, &labels);
        copy.verified = ranks_verified(&judged);
        add_people(&mut copy.would, &f.leavers(&order));
        copy.n = f.name(&order);
    }
    if !copy.verified {
        let same = book
            .copies
            .iter()
            .filter(|c| c.id == id && !c.verified && c.sender == sender)
            .count();
        if same >= MAX_UNVERIFIED_PER_ID_SENDER {
            return Ok(refuse(&book, "same-o", evict));
        }
    }
    book.rx += 1;
    let verified = copy.verified;
    book.copies.push(copy);
    if verified {
        evict.extend(book.verified_takes_its_id(&key, &id));
    }
    let capped = enforce(&mut book, Some(&sender));
    let held = book.find(&key).is_some();
    evict.extend(capped.into_iter().filter(|k| *k != key));
    let mut out = answer(
        &book,
        Some(&key),
        Some(&id),
        held,
        if held { "held" } else { "cap" },
        evict,
    );
    if held {
        out["search"] = Value::Array(search);
    }
    Ok(out)
}

/// `due` (module table).
fn due(req: &Value) -> Result<Value> {
    let mut book = Book::read(req.get("book"))?;
    let evict = book.lapse(now_of(req)?);
    let group = req
        .get("group")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let mut open: Vec<&Copy> = book
        .copies
        .iter()
        .filter(|c| group.as_deref().is_none_or(|g| c.g == g))
        .collect();
    open.sort_by(|a, b| a.age().cmp(&b.age()));
    let keys: Vec<&str> = open.iter().map(|c| c.key.as_str()).collect();
    Ok(json!({"book": book.to_json(), "keys": keys, "evict": sorted(evict)}))
}

/// The held copy `key`, checked against `wire`.
fn held_order(book: &Book, key: &str, wire: &str) -> Result<Option<(usize, GuestOrder)>> {
    let Some(i) = book.find(key) else {
        return Ok(None);
    };
    let order = parse_guest_order(wire.as_bytes())
        .filter(|o| copy_key(&o.id(), wire.as_bytes()) == key)
        .ok_or_else(|| Error::invalid("`wire` is not the copy `key` names"))?;
    Ok(Some((i, order)))
}

/// `judge` (module table).
fn judge(req: &Value) -> Result<Value> {
    let mut book = Book::read(req.get("book"))?;
    let now = now_of(req)?;
    let key = text(req, "key")?;
    let wire = text(req, "wire")?;
    let left = strings(req, "left")?;
    let labels = signer_search(req)?;
    let mut evict = book.lapse(now);
    let skip = |book: &Book, why: &str, evict: Vec<String>| {
        json!({"book": book.to_json(), "verdict": "skip", "why": why, "remove": [],
            "meta": null, "closed": false, "evict": sorted(evict), "rows": [], "search": []})
    };
    let Some((i, order)) = held_order(&book, key, wire)? else {
        return Ok(skip(&book, "gone", evict));
    };
    let facts = match req.get("facts").filter(|f| !f.is_null()) {
        Some(f) if flag(req, "settled") => Facts::read(f)?,
        _ => return Ok(skip(&book, "not-settled", evict)),
    };
    let signer_keys = signer_keys_from_json(req.get("signerKeys"))?;
    let judged = facts.judge(
        &book,
        &order,
        wire,
        server_keys(req)?,
        &signer_keys,
        now,
        Some(key),
    )?;
    let before = book.copies[i].clone();
    let sh_gone = facts.sh_gone(&order);
    let rows: Vec<Value>;
    let mut closed = false;
    if judged.verdict == "drop" {
        book.copies.remove(i);
        evict.push(key.to_owned());
        // A standing copy the judge now drops (its share gone, say) draws
        // what it stood on.
        rows = standing_rows(&mut book, &before, &facts.members, &left, sh_gone);
    } else {
        let copy = &mut book.copies[i];
        copy.verified = ranks_verified(&judged);
        copy.standing = verdict_verified(judged.verdict, judged.why)
            && verdict_stands(judged.verdict, judged.why);
        copy.carries = judged.verdict == "carry";
        add_people(&mut copy.would, &facts.leavers(&order));
        if let Some(n) = facts.name(&order) {
            copy.n = Some(n);
        }
        let now_copy = copy.clone();
        if now_copy.verified && !before.verified {
            evict.extend(book.verified_takes_its_id(key, &now_copy.id));
        }
        rows = standing_rows(&mut book, &now_copy, &facts.members, &left, sh_gone);
        if judged.verdict == "leave" && judged.why == "in-place" {
            evict.extend(book.close(&now_copy.id, &now_copy.g, now_copy.at));
            closed = true;
        }
        evict.extend(enforce(&mut book, None));
    }
    let search = if book.find(key).is_some() {
        own_search(&order, &judged, &labels)
    } else {
        Vec::new()
    };
    Ok(json!({
        "book": book.to_json(), "verdict": judged.verdict, "why": judged.why,
        "remove": judged.remove, "meta": judged.meta, "closed": closed,
        "evict": sorted(evict), "rows": rows, "search": search,
    }))
}

/// `carried` (module table).
fn carried(req: &Value) -> Result<Value> {
    let mut book = Book::read(req.get("book"))?;
    let now = now_of(req)?;
    let key = text(req, "key")?;
    let removed = strings(req, "removed")?;
    let mut evict = book.lapse(now);
    let Some(i) = book.find(key) else {
        return Ok(json!({"book": book.to_json(), "evict": sorted(evict), "rows": []}));
    };
    let copy = book.copies[i].clone();
    let rows: Vec<Value> = draw(&mut book, &copy, removed, copy.k == "leave")
        .into_iter()
        .collect();
    evict.extend(book.close(&copy.id, &copy.g, copy.at));
    Ok(json!({"book": book.to_json(), "evict": sorted(evict), "rows": rows}))
}

/// Answers one `guestHost` request (the module table). Refused for a
/// request that is not an object, names another call, or whose book or
/// fields do not read, and for a `wire` that is not the copy `key` names.
pub fn evaluate_guest_host(request_json: &str) -> Result<String> {
    let req: Value = serde_json::from_str(request_json)
        .map_err(|err| Error::invalid(format!("could not read the host request: {err}")))?;
    if !req.is_object() {
        return Err(Error::invalid("a host request is an object"));
    }
    let answer = match req.get("call").and_then(Value::as_str) {
        Some("take") => take(&req)?,
        Some("due") => due(&req)?,
        Some("judge") => judge(&req)?,
        Some("carried") => carried(&req)?,
        Some("seen") => {
            let mut book = Book::read(req.get("book"))?;
            book.lapse(now_of(&req)?);
            let group = req
                .get("group")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            json!(book.closed_ids(group.as_deref()))
        }
        Some("pool") => {
            let book = Book::read(req.get("book"))?;
            let key = text(&req, "key")?;
            match book.copies.iter().find(|c| c.key == key) {
                Some(c) => json!(pool(&book, &c.g, &c.c, Some(key))),
                None => json!([]),
            }
        }
        Some(other) => return Err(Error::invalid(format!("no host call named {other:?}"))),
        None => return Err(Error::invalid("a host request needs `call`")),
    };
    Ok(answer.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_that_verify_and_stand() {
        assert!(verdict_verified("carry", "carry"));
        assert!(verdict_verified("wait", "checking"));
        assert!(verdict_verified("wait", "keys-moved"));
        assert!(verdict_verified("leave", "cannot"));
        assert!(verdict_verified("leave", "ungoverned"));
        assert!(!verdict_verified("wait", "unknown-keys"));
        assert!(!verdict_verified("wait", "bad-link"));
        assert!(!verdict_verified("wait", "signer-unproven"));
        assert!(!verdict_verified("leave", "not-held"));
        assert!(!verdict_verified("leave", "no-record"));
        assert!(!verdict_verified("drop", "seen"));
        assert!(verdict_stands("carry", "carry"));
        assert!(verdict_stands("leave", "in-place"));
        assert!(verdict_stands("leave", "cannot"));
        assert!(verdict_stands("leave", "no-owner-tree"));
        assert!(!verdict_stands("leave", "ungoverned"));
        assert!(!verdict_stands("wait", "checking"));
        assert!(!verdict_stands("wait", "keys-moved"));
    }

    #[test]
    fn the_door_reads_and_refuses() {
        assert!(evaluate_guest_host("[]").is_err());
        assert!(evaluate_guest_host(r#"{"call":"nope"}"#).is_err());
        assert!(evaluate_guest_host(r#"{"call":"due","book":{"v":9,"rx":1}}"#).is_err());
        assert!(evaluate_guest_host(r#"{"call":"due","book":null}"#).is_err());
        let due: Value = serde_json::from_str(
            &evaluate_guest_host(r#"{"call":"due","book":null,"now":5}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(due["keys"], json!([]));
        assert_eq!(due["evict"], json!([]));
        let took: Value = serde_json::from_str(
            &evaluate_guest_host(
                r#"{"call":"take","book":null,"now":5,"group":"g","wire":"nope","sender":"s"}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(took["why"], json!("not-an-order"));
        assert_eq!(took["held"], json!(false));
        assert_eq!(took["key"], Value::Null);
        let pooled = evaluate_guest_host(r#"{"call":"pool","book":null,"key":"k"}"#).unwrap();
        assert_eq!(pooled, "[]");
        let seen = evaluate_guest_host(r#"{"call":"seen","book":null,"now":1}"#).unwrap();
        assert_eq!(seen, "[]");
    }

    #[test]
    fn a_fair_share_prefers_the_newcomers_sender_among_equals() {
        let c = |key: &str, sender: &str, rx: u64| Copy {
            key: key.into(),
            sender: sender.into(),
            rx,
            ..Copy::default()
        };
        let rows = [
            c("a1", "a", 1),
            c("m1", "m", 2),
            c("m2", "m", 3),
            c("a2", "a", 4),
        ];
        let mut buckets: BTreeMap<String, Vec<&Copy>> = BTreeMap::new();
        for r in &rows {
            buckets.entry(r.sender.clone()).or_default().push(r);
        }
        assert_eq!(fullest_oldest(&buckets, Some("m")).unwrap().key, "m1");
        assert_eq!(fullest_oldest(&buckets, None).unwrap().key, "a1");
    }
}

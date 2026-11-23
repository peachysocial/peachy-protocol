// SPDX-License-Identifier: MIT
//! THE SENT BOOK: the guest orders a guest admin's device owes, and what it
//! observed of each (docs/sealed-messages.md §Guest orders). One
//! pure reducer, bound under one name on every binding: `guestSent`
//! (`peachy_mls_guest_sent`, wasm `guestSent`, Swift
//! `MLSClient.guestSent(_:)`, Kotlin `MlsClient.guestSent`).
//!
//! A client keeps the `sent` book this door answers (opaque: `null` for a
//! new one) and feeds it the tap (`intend`), a co-admin's order it read in
//! the guest's settled group (`note`), every drain and own commit on a guest
//! group (`tick`), and each send's result (`attempted`). It signs and sends
//! what `tick` answers `due`, and draws the log from `status`. Nothing else
//! is an input: no `order-done`, no host book close, no listing.
//!
//! One ENTRY per order per shared group, keyed by its `o`. It exists from
//! the tap, before signing, so every failure is owed. It is DUE when the
//! flag is on, the guest's `signer` is `ok`, it is live (not done, refused
//! or lapsed), its group doesn't read `stays`, and it was never attempted,
//! or its last attempt failed, or the guest's set digest moved off the `sd`
//! it last went under, or a day passed since it last went (the daily
//! resend: a host that lost a copy has it back within a day). It is DONE
//! (latched) only when a settled copy of its group reads `gone`
//! ([`guest_reading`]); REFUSED only on `signer` `not-admin`, which the core
//! answers from a settled guest group alone (`not-settled` and `not-held`
//! owe it); LAPSED at `at` + 7 days. Entries are kept a year, for the log.
//!
//! A group `tick` is told of is one of three: a settled copy (read now), the
//! marker `"unsettled"` (held here, not settled: the entry keeps its last
//! reading, and nothing about the group is decided), or null or absent (not
//! held: the entry's reading is cleared). Only an entry whose group was not
//! held at the last tick reads `not-in-group`.
//!
//! A CO-ADMIN'S ORDER is noted only from a frame in a settled copy of the
//! guest's group whose MLS sender is in that copy's `adm` and is the
//! order's signer, its `at` within 7 days back and 5 minutes ahead; at most
//! [`MAX_NOTED`] are kept, the oldest going first. Anything else is not
//! noted (`noted` false, with a `why`), and the book is unchanged.
//!
//! | `call` | In | Out |
//! |---|---|---|
//! | `intend` | `sent`, `now`, `flag`, `c`, `gg`, `k`, `p`? (an `rm`'s people), `a`? (this account, for the log), `orders` (`[{g, o}]`: a fresh `o` per shared group) | `{sent}`; nothing is recorded with the flag off, or for `keys` |
//! | `note` | `sent`, `now`, `order` (a co-admin's order read in a settled guest group, its read form), `sender` (the frame's MLS sender there), `adm` (that settled copy's admins) | `{sent, noted, why}`; `why`: `noted`, `not-admin` (`sender` is not in `adm`, or absent), `not-signer` (`a` is not `sender`), `stale`, `ahead`, `dup` (this device's own, or noted already) or `keys` |
//! | `tick` | `sent`, `now`, `flag`, `guests` (`{c: {gg, signer, sd}}`), `groups` (`{g: {groupMeta, members, ownerTree?, heldGuestTrees?}, "unsettled" or null}`: a settled copy this device holds; `"unsettled"`, held but not settled; else null) | `{sent, due: [{o, gg, body: {o, at, g, c, k, p?}}], refused: [c]}` (`refused`: stop owing that guest's `keys`) |
//! | `attempted` | `sent`, `now`, `o`, `result` (`sent` or `failed`), `sd` | `{sent}` |
//! | `status` | `sent`, `now`, `c`? | `[{o, at, g, c, k, p?, a, mine, status, why}]` |
//! | `reading` | `g`, `k`, `c`, `gg`, `p`?, `group` (as in `groups`, or null) | `{reading, why}` ([`guest_reading`]; `reading` null without a settled copy) |
//! | `keysSeen` | `now`, `c` (the guest community), `gg` (the guest's group the order names, whose settled copy gives `stk`), `targets` (the shared groups this device would send the guest's `keys` orders to: its `g`s), `wire` (a `keys` order read in the guest's settled group, or in a settled copy of the shared group it names), `stk` (the guest's settled group's `stk`), `priorSd` (the guest's set digest this device last answered for, base64url) or `priorStk` (that set, `[{a, k}]`), `signerKeys` (what `guestSign`'s `signers` answered for the wire) | `{seen, why, g}` ([`keys_seen`]; `g` the target it was seen for, null when not seen) |
//!
//! KEYS SEEN. A co-admin's `keys` order read in the guest's group, or in a
//! settled copy of the shared group it names (where it was delivered), lets
//! this device skip its own for the same change IN THE ONE SHARED GROUP THE
//! ORDER NAMES, so it is taken only when the order would stand on that
//! group's hosts: it names this guest (`c`) and the guest's group whose
//! settled copy gives `stk` (`gg`), its `g` is one of `targets`, its `at`
//! is within 7 days back and 5 minutes ahead (the judge's step 1), both its
//! signatures verify (the order's and the signer certificate's), its `ks`
//! is the set the settled group holds now, a path of the order's own links
//! leads from the set before to it (with every key keeping one actor, as a
//! host's judge walks it), and its signer is proven (`signerKeys`). Nothing
//! here reads the group the frame came in: every co-admin is pinned from
//! the guest's own tree, so `signers` proves them wherever the order was
//! read, and no search is ever made for one. A `keys` order read in any
//! other group is never passed here. A client records it seen for that `g`
//! alone and still sends its own to every other target. `why`: `seen`,
//! `not-an-order`, `not-keys`, `other-guest`, `other-group`, `not-a-target`,
//! `stale`, `ahead`, `bad-signature`, `not-current`, `unknown-keys`,
//! `bad-link` or `signer-unproven`.
//!
//! `status`: `done`, `alreadyDone` (done before any attempt: nothing was
//! sent), `stays`, `waiting`, `sent` (it went, and this device holds no
//! settled copy of the group to show the result) or `notDone`. `why`:
//! `other-community` or `group-admin` (`stays`), `not-in-group` (`sent`,
//! when the group was not held at the last tick; held but not settled, it
//! is empty), `still-there`, `not-sent` or `not-admin` (`notDone`), else
//! empty.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::guest_orders::{
    entry_c, entry_for, placement_tag, sh_entries, tags_of, trees_from_json, GuestKind,
};
use crate::orders::{
    admins, is_actor, is_order_id, ORDER_MAX_AGE_SECONDS, ORDER_MAX_AHEAD_SECONDS, ORDER_MAX_PEOPLE,
};

/// How long after it last went an order is due again: the daily resend.
pub const RESEND_SECONDS: u64 = 86_400;
/// How long an entry is kept for the log.
pub const KEEP_SECONDS: u64 = 365 * 86_400;
/// The most co-admins' orders a book keeps noted; past it the oldest goes.
pub const MAX_NOTED: usize = 256;

fn is_false(b: &bool) -> bool {
    !*b
}

/// One order owed, or noted.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Entry {
    o: String,
    at: u64,
    g: String,
    c: String,
    gg: String,
    k: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    p: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    a: String,
    /// This device owes it (it drew the `o`); else a co-admin's, noted.
    #[serde(default, skip_serializing_if = "is_false")]
    mine: bool,
    /// An attempt was ever made.
    #[serde(default, skip_serializing_if = "is_false")]
    tried: bool,
    /// It went at least once (a co-admin's always did).
    #[serde(default, skip_serializing_if = "is_false")]
    went: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    failed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    done: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    refused: bool,
    /// When it last went.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<u64>,
    /// The guest's set digest it last went under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sd: Option<String>,
    /// The latest reading of its group, `stays` or `there`; none when the
    /// last tick held no settled copy of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    read: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    why: String,
    /// The last tick told of its group held here, settled or not.
    #[serde(default, skip_serializing_if = "is_false")]
    held: bool,
}

impl Entry {
    fn lapsed(&self, now: u64) -> bool {
        self.at.saturating_add(ORDER_MAX_AGE_SECONDS) < now
    }

    fn live(&self, now: u64) -> bool {
        !self.done && !self.refused && !self.lapsed(now)
    }

    fn kind(&self) -> GuestKind {
        kind_of(&self.k, &self.p)
    }

    fn body(&self) -> Value {
        let mut b = json!({"o": self.o, "at": self.at, "g": self.g, "c": self.c, "k": self.k});
        if self.k == "rm" {
            b["p"] = json!(self.p);
        }
        b
    }

    /// The log's status and why (module doc).
    fn status(&self, now: u64) -> (&'static str, &'static str) {
        if self.done {
            return if self.mine && !self.tried {
                ("alreadyDone", "")
            } else {
                ("done", "")
            };
        }
        match self.read.as_deref() {
            Some("stays") => (
                "stays",
                if self.why == "group-admin" {
                    "group-admin"
                } else {
                    "other-community"
                },
            ),
            Some(_) if self.live(now) => ("waiting", ""),
            Some(_) => ("notDone", "still-there"),
            None if self.went => ("sent", if self.held { "" } else { "not-in-group" }),
            None if self.live(now) => ("waiting", ""),
            None if self.refused => ("notDone", "not-admin"),
            None => ("notDone", "not-sent"),
        }
    }
}

fn kind_of(k: &str, p: &[String]) -> GuestKind {
    match k {
        "rm" => GuestKind::Remove(p.to_vec()),
        "keys" => GuestKind::Keys,
        _ => GuestKind::Leave,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SentBook {
    v: u32,
    #[serde(default)]
    entries: Vec<Entry>,
}

impl SentBook {
    fn read(v: Option<&Value>) -> Result<Self> {
        match v {
            None | Some(Value::Null) => Ok(SentBook {
                v: 1,
                entries: Vec::new(),
            }),
            Some(v) => {
                let book: SentBook = serde_json::from_value(v.clone())
                    .map_err(|e| Error::invalid(format!("the sent book does not read: {e}")))?;
                if book.v != 1 {
                    return Err(Error::invalid("the sent book is of another version"));
                }
                Ok(book)
            }
        }
    }

    fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    fn keep(&mut self, now: u64) {
        self.entries
            .retain(|e| e.at.saturating_add(KEEP_SECONDS) >= now);
    }

    fn has(&self, o: &str) -> bool {
        self.entries.iter().any(|e| e.o == o)
    }
}

/// A settled copy of a shared group, as a guest admin's device reads it.
pub struct GroupView {
    /// The shared group's id.
    pub group: String,
    pub meta: Value,
    /// The actor of every person leaf in its tree.
    pub members: Vec<String>,
    /// The owner community's pinned group's tree, when this device holds it.
    pub owner_tree: Option<Vec<String>>,
    /// The tree of each guest whose pinned group this device holds.
    pub held_guest_trees: BTreeMap<String, Vec<String>>,
}

/// A shared group as `tick` is told of it.
enum Told {
    /// Not held here (null or absent).
    NotHeld,
    /// Held here, not settled (`"unsettled"`): nothing is read.
    Unsettled,
    Settled(GroupView),
}

impl Told {
    fn read(group: &str, v: Option<&Value>) -> Result<Self> {
        match v {
            Some(Value::String(m)) if m == "unsettled" => Ok(Told::Unsettled),
            _ => Ok(GroupView::read(group, v)?.map_or(Told::NotHeld, Told::Settled)),
        }
    }
}

impl GroupView {
    fn read(group: &str, v: Option<&Value>) -> Result<Option<Self>> {
        let Some(v) = v.filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        if !v.is_object() {
            return Err(Error::invalid(
                "a group is an object, \"unsettled\" or null",
            ));
        }
        Ok(Some(GroupView {
            group: group.to_ascii_lowercase(),
            meta: v.get("groupMeta").cloned().unwrap_or(Value::Null),
            members: strings(v, "members")?,
            owner_tree: match v.get("ownerTree") {
                None | Some(Value::Null) => None,
                Some(_) => Some(strings(v, "ownerTree")?),
            },
            held_guest_trees: trees_from_json(v.get("heldGuestTrees"))?,
        }))
    }
}

/// WHAT A SENDER OBSERVES of its order in a settled copy of the shared
/// group; `None` without one.
/// - `gone`: `sh` holds no entry for `c` with `gg`; or, for an `rm`, none of
///   `p` is in the tree. The order is done.
/// - `stays` (`rm` only): the group is governed, somebody of `p` is seated,
///   and nobody seated is this guest's to take: each is in the group's
///   `adm` (why `group-admin`), or in `ownerTree` when given, tagged under
///   another guest, in another guest's tree this device holds, or neither
///   tagged under `c` nor in `c`'s tree this device holds (why
///   `other-community`). It is `guest_leavers`' rule with an unknown owner
///   tree read as "not in it": every host closes such an order `in-place`.
/// - `there`: otherwise (a `leave` whose entry is present, an `rm` with
///   someone still to take, anyone seated in a group that is not governed).
///
/// The tree and `sh` are written only by whom the group's policy lets, so
/// the person an order names can't fake what this reads; an `order-done`
/// is never an input.
pub fn guest_reading(
    kind: &GuestKind,
    c: &str,
    gg: &str,
    view: Option<&GroupView>,
) -> Option<(&'static str, &'static str)> {
    let view = view?;
    let meta = &view.meta;
    let c = c.to_ascii_lowercase();
    let shared = meta.is_object()
        && entry_for(meta, &c).is_some_and(|e| {
            e.get("gg")
                .and_then(Value::as_str)
                .is_some_and(|x| x.eq_ignore_ascii_case(gg))
        });
    if !shared {
        return Some(("gone", ""));
    }
    let GuestKind::Remove(p) = kind else {
        return Some(("there", ""));
    };
    let seated: Vec<String> = p
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .filter(|a| view.members.iter().any(|m| m.eq_ignore_ascii_case(a)))
        .collect();
    if seated.is_empty() {
        return Some(("gone", ""));
    }
    if !crate::group_meta::authority(meta).governed {
        return Some(("there", ""));
    }
    let adm = admins(meta);
    let mut mine: Vec<String> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    let mut guests: Vec<String> = Vec::new();
    for e in sh_entries(meta) {
        let Some(ec) = entry_c(e) else { continue };
        if ec == c {
            mine.extend(tags_of(e));
        } else {
            others.extend(tags_of(e));
            guests.push(ec);
        }
    }
    let in_tree = |guest: &str, a: &str| {
        view.held_guest_trees.iter().any(|(k, t)| {
            k.eq_ignore_ascii_case(guest) && t.iter().any(|x| x.eq_ignore_ascii_case(a))
        })
    };
    let owner = view.owner_tree.as_deref().unwrap_or(&[]);
    let takeable = |a: &str| {
        let tag = placement_tag(&view.group, a);
        !(adm.iter().any(|x| x == a)
            || owner.iter().any(|x| x.eq_ignore_ascii_case(a))
            || others.contains(&tag)
            || guests.iter().any(|g| in_tree(g, a))
            || (!mine.contains(&tag) && !in_tree(&c, a)))
    };
    if seated.iter().any(|a| takeable(a)) {
        return Some(("there", ""));
    }
    let why = if seated.iter().any(|a| adm.contains(a)) {
        "group-admin"
    } else {
        "other-community"
    };
    Some(("stays", why))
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

fn actor(req: &Value, name: &str) -> Result<String> {
    req.get(name)
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|a| is_actor(a))
        .ok_or_else(|| Error::invalid(format!("`{name}` is an id")))
}

fn now_of(req: &Value) -> Result<u64> {
    req.get("now")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::invalid("`now` is unix seconds"))
}

fn flag(req: &Value) -> bool {
    req.get("flag").and_then(Value::as_bool).unwrap_or(false)
}

/// `k` and `p` as an order names them: `rm` with 1 to 50 people, `leave`
/// or `keys` with none.
fn kind_fields(req: &Value) -> Result<(String, Vec<String>)> {
    let k = req
        .get("k")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("`k` is rm, leave or keys"))?;
    match k {
        "rm" => {
            let mut p = strings(req, "p")?;
            if p.iter().any(|a| !is_actor(a)) {
                return Err(Error::invalid("`p` holds actor ids"));
            }
            p.sort();
            p.dedup();
            if p.is_empty() || p.len() > ORDER_MAX_PEOPLE {
                return Err(Error::invalid("`rm` names 1 to 50 people in `p`"));
            }
            Ok((k.to_owned(), p))
        }
        "leave" | "keys" => Ok((k.to_owned(), Vec::new())),
        _ => Err(Error::invalid("`k` is rm, leave or keys")),
    }
}

/// `intend` (module table).
fn intend(req: &Value) -> Result<Value> {
    let mut book = SentBook::read(req.get("sent"))?;
    let now = now_of(req)?;
    book.keep(now);
    let c = actor(req, "c")?;
    let gg = actor(req, "gg")?;
    let (k, p) = kind_fields(req)?;
    let orders = req
        .get("orders")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invalid("`orders` is an array of {g, o}"))?;
    let mut fresh: Vec<Entry> = Vec::new();
    for item in orders {
        let g = actor(item, "g")?;
        let o = item
            .get("o")
            .and_then(Value::as_str)
            .filter(|o| is_order_id(o))
            .ok_or_else(|| Error::invalid("an order's `o` is 16 bytes, base64url"))?;
        fresh.push(Entry {
            o: o.to_owned(),
            at: now,
            g,
            c: c.clone(),
            gg: gg.clone(),
            k: k.clone(),
            p: p.clone(),
            a: req
                .get("a")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase)
                .unwrap_or_default(),
            mine: true,
            ..Entry::default()
        });
    }
    // Recorded only while the flag is on; a `keys` order is never an entry.
    if flag(req) && k != "keys" {
        for e in fresh {
            if !book.has(&e.o) {
                book.entries.push(e);
            }
        }
    }
    Ok(json!({"sent": book.to_json()}))
}

/// `note` (module table): a co-admin's order, only from an admin of the
/// settled guest group who signed it, fresh, and at most [`MAX_NOTED`].
fn note(req: &Value) -> Result<Value> {
    let mut book = SentBook::read(req.get("sent"))?;
    let now = now_of(req)?;
    book.keep(now);
    let order = req
        .get("order")
        .filter(|o| o.is_object())
        .ok_or_else(|| Error::invalid("`order` is a guest order's read form"))?;
    let (k, p) = kind_fields(order)?;
    let o = order
        .get("o")
        .and_then(Value::as_str)
        .filter(|o| is_order_id(o))
        .ok_or_else(|| Error::invalid("an order's `o` is 16 bytes, base64url"))?;
    let at = order
        .get("at")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::invalid("an order's `at` is unix seconds"))?;
    let a = actor(order, "a")?;
    let sender = match req.get("sender") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.to_ascii_lowercase()),
        Some(_) => return Err(Error::invalid("`sender` is an actor id")),
    };
    let adm = strings(req, "adm")?;
    let answer = |book: &SentBook, why: &str| json!({"sent": book.to_json(), "noted": why == "noted", "why": why});
    let Some(sender) = sender.filter(|s| adm.contains(s)) else {
        return Ok(answer(&book, "not-admin"));
    };
    if a != sender {
        return Ok(answer(&book, "not-signer"));
    }
    if at.saturating_add(ORDER_MAX_AGE_SECONDS) < now {
        return Ok(answer(&book, "stale"));
    }
    if at > now.saturating_add(ORDER_MAX_AHEAD_SECONDS) {
        return Ok(answer(&book, "ahead"));
    }
    if k == "keys" {
        return Ok(answer(&book, "keys"));
    }
    if book.has(o) {
        return Ok(answer(&book, "dup"));
    }
    book.entries.push(Entry {
        o: o.to_owned(),
        at,
        g: actor(order, "g")?,
        c: actor(order, "c")?,
        gg: actor(order, "gg")?,
        k,
        p,
        a,
        mine: false,
        went: true,
        ..Entry::default()
    });
    // At most MAX_NOTED co-admins' orders: the oldest by `at` goes.
    while book.entries.iter().filter(|e| !e.mine).count() > MAX_NOTED {
        let Some(i) = book
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.mine)
            .min_by(|(_, x), (_, y)| (x.at, &x.o).cmp(&(y.at, &y.o)))
            .map(|(i, _)| i)
        else {
            break;
        };
        book.entries.remove(i);
    }
    Ok(answer(&book, "noted"))
}

/// A guest as `tick` is told of it.
struct Guest {
    gg: Option<String>,
    signer: Option<String>,
    sd: Option<String>,
}

/// `tick` (module table).
fn tick(req: &Value) -> Result<Value> {
    let mut book = SentBook::read(req.get("sent"))?;
    let now = now_of(req)?;
    book.keep(now);
    let on = flag(req);
    // Each guest's `{gg, signer, sd}`, by its lowercased community id.
    let mut guests: BTreeMap<String, Guest> = BTreeMap::new();
    match req.get("guests") {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            for (c, v) in m {
                let field = |name: &str| v.get(name).and_then(Value::as_str).map(str::to_owned);
                guests.insert(
                    c.to_ascii_lowercase(),
                    Guest {
                        gg: field("gg").map(|g| g.to_ascii_lowercase()),
                        signer: field("signer"),
                        sd: field("sd"),
                    },
                );
            }
        }
        Some(_) => return Err(Error::invalid("`guests` is an object")),
    }
    let groups = match req.get("groups") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(Error::invalid("`groups` is an object")),
    };
    let mut views: BTreeMap<String, Told> = BTreeMap::new();
    for (g, v) in &groups {
        views.insert(g.to_ascii_lowercase(), Told::read(g, Some(v))?);
    }
    // Every guest whose signer is no longer an admin: stop owing its keys.
    let refused: Vec<String> = guests
        .iter()
        .filter(|(_, g)| g.signer.as_deref() == Some("not-admin"))
        .map(|(c, _)| c.clone())
        .collect();
    let mut due: Vec<Value> = Vec::new();
    for e in &mut book.entries {
        if e.done {
            continue;
        }
        match views.get(&e.g).unwrap_or(&Told::NotHeld) {
            // Held, not settled: the last reading stands; nothing is read.
            Told::Unsettled => e.held = true,
            Told::NotHeld => {
                e.held = false;
                e.read = None;
                e.why.clear();
            }
            Told::Settled(view) => {
                e.held = true;
                match guest_reading(&e.kind(), &e.c, &e.gg, Some(view)) {
                    Some(("gone", _)) => {
                        e.done = true;
                        e.read = None;
                        e.why.clear();
                        continue;
                    }
                    Some((read, why)) => {
                        e.read = Some(read.to_owned());
                        e.why = why.to_owned();
                    }
                    None => {
                        e.read = None;
                        e.why.clear();
                    }
                }
            }
        }
        let g = guests.get(&e.c);
        let signer = g.and_then(|g| g.signer.as_deref());
        if e.mine && !e.lapsed(now) && !e.refused && signer == Some("not-admin") {
            e.refused = true;
        }
        let set = g.and_then(|g| g.sd.clone());
        let same_group = g.and_then(|g| g.gg.as_deref()) == Some(e.gg.as_str());
        let owed = !e.tried
            || e.failed
            || (e.went && e.sd != set)
            || e.last
                .is_some_and(|last| now.saturating_sub(last) >= RESEND_SECONDS);
        if on
            && e.mine
            && e.live(now)
            && e.read.as_deref() != Some("stays")
            && same_group
            && signer == Some("ok")
            && owed
        {
            due.push(json!({"o": e.o, "gg": e.gg, "body": e.body()}));
        }
    }
    due.sort_by(|a, b| {
        (a["body"]["at"].as_u64(), a["o"].as_str())
            .cmp(&(b["body"]["at"].as_u64(), b["o"].as_str()))
    });
    Ok(json!({"sent": book.to_json(), "due": due, "refused": refused}))
}

/// `attempted` (module table).
fn attempted(req: &Value) -> Result<Value> {
    let mut book = SentBook::read(req.get("sent"))?;
    let now = now_of(req)?;
    book.keep(now);
    let o = req
        .get("o")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("`o` is the order's id"))?;
    let sent = match req.get("result").and_then(Value::as_str) {
        Some("sent") => true,
        Some("failed") => false,
        _ => return Err(Error::invalid("`result` is sent or failed")),
    };
    let sd = req.get("sd").and_then(Value::as_str).map(str::to_owned);
    if let Some(e) = book.entries.iter_mut().find(|e| e.o == o && e.mine) {
        e.tried = true;
        e.failed = !sent;
        if sent {
            e.went = true;
            e.last = Some(now);
            e.sd = sd;
        }
    }
    Ok(json!({"sent": book.to_json()}))
}

/// `status` (module table).
fn status(req: &Value) -> Result<Value> {
    let book = SentBook::read(req.get("sent"))?;
    let now = now_of(req)?;
    let c = req
        .get("c")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let mut rows: Vec<&Entry> = book
        .entries
        .iter()
        .filter(|e| e.at.saturating_add(KEEP_SECONDS) >= now)
        .filter(|e| c.as_deref().is_none_or(|c| e.c == c))
        .collect();
    rows.sort_by(|a, b| (a.at, &a.o).cmp(&(b.at, &b.o)));
    Ok(Value::Array(
        rows.into_iter()
            .map(|e| {
                let (status, why) = e.status(now);
                let mut row = json!({"o": e.o, "at": e.at, "g": e.g, "c": e.c, "k": e.k,
                    "a": e.a, "mine": e.mine, "status": status, "why": why});
                if e.k == "rm" {
                    row["p"] = json!(e.p);
                }
                row
            })
            .collect(),
    ))
}

/// `reading` (module table).
fn reading(req: &Value) -> Result<Value> {
    let g = actor(req, "g")?;
    let (k, p) = kind_fields(req)?;
    let view = match Told::read(&g, req.get("group"))? {
        Told::Settled(v) => Some(v),
        Told::Unsettled | Told::NotHeld => None,
    };
    let gg = actor(req, "gg")?;
    Ok(
        match guest_reading(&kind_of(&k, &p), &actor(req, "c")?, &gg, view.as_ref()) {
            Some((reading, why)) => json!({"reading": reading, "why": why}),
            None => json!({"reading": null, "why": ""}),
        },
    )
}

/// Where a `keys` order was read, and what this device would send it to
/// ([`keys_seen`]).
#[derive(Debug, Clone, Copy)]
pub struct KeysSeenAt<'a> {
    /// The guest community.
    pub c: &'a str,
    /// The guest's group the order names, whose settled copy gives `stk`.
    /// The order was read there or in the shared group it names.
    pub gg: &'a str,
    /// The shared groups this device would send the guest's `keys` orders
    /// to, lowercase.
    pub targets: &'a [String],
    /// Unix seconds.
    pub now: u64,
}

/// KEYS SEEN (the module docs): whether `wire`, a `keys` order naming the
/// guest's group `at.gg` (whose settled copy's `stk` is `stk`), read there
/// or in a settled copy of the shared group it names, may stand for this
/// device's own `keys` order to its `g` for the change from the set whose
/// digest is `prior`. Answers `(seen, why, g)`, `g` the order's shared
/// group when seen.
pub fn keys_seen(
    wire: &[u8],
    stk: &[crate::stamps::StampEntry],
    prior: &[u8; 32],
    signer_keys: &crate::guest_orders::SignerKeys,
    at: &KeysSeenAt<'_>,
) -> (bool, &'static str, Option<String>) {
    use crate::guest_orders::{
        admins_digest, parse_guest_order, reach_from, signature_verifies, signer_proven,
    };
    let no = |why: &'static str| (false, why, None);
    let Some(order) = parse_guest_order(wire) else {
        return no("not-an-order");
    };
    if !matches!(order.body.kind, GuestKind::Keys) {
        return no("not-keys");
    }
    if !order.body.c.eq_ignore_ascii_case(at.c) {
        return no("other-guest");
    }
    if !order.body.gg.eq_ignore_ascii_case(at.gg) {
        return no("other-group");
    }
    if !at
        .targets
        .iter()
        .any(|g| g.eq_ignore_ascii_case(&order.body.g))
    {
        return no("not-a-target");
    }
    if order.body.at.saturating_add(ORDER_MAX_AGE_SECONDS) < at.now {
        return no("stale");
    }
    if order.body.at > at.now.saturating_add(ORDER_MAX_AHEAD_SECONDS) {
        return no("ahead");
    }
    if !signature_verifies(&order) {
        return no("bad-signature");
    }
    if stk.is_empty() || admins_digest(&order.keys) != admins_digest(stk) {
        return no("not-current");
    }
    if let Err(why) = reach_from(&order, prior) {
        return no(why);
    }
    if !signer_proven(&order, signer_keys) {
        return no("signer-unproven");
    }
    (true, "seen", Some(order.body.g))
}

fn keys_seen_call(req: &Value) -> Result<Value> {
    use base64::Engine as _;
    let wire = req
        .get("wire")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("`keysSeen` needs `wire`"))?;
    let set_of = |name: &str| -> Result<Option<Vec<crate::stamps::StampEntry>>> {
        match req.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => crate::stamps::entries_of(&json!({ "stk": v }))
                .map(Some)
                .ok_or_else(|| Error::invalid(format!("`{name}` is an admin set"))),
        }
    };
    let stk = set_of("stk")?.unwrap_or_default();
    let prior: [u8; 32] = match (
        req.get("priorSd").and_then(Value::as_str),
        set_of("priorStk")?,
    ) {
        (Some(sd), None) => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sd)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::invalid("`priorSd` is a 32-byte digest, base64url"))?,
        (None, Some(set)) if !set.is_empty() => crate::guest_orders::admins_digest(&set),
        _ => {
            return Err(Error::invalid(
                "`keysSeen` needs one of `priorSd` or a non-empty `priorStk`",
            ))
        }
    };
    let signer_keys = crate::guest_orders::signer_keys_from_json(req.get("signerKeys"))?;
    let c = actor(req, "c")?;
    let gg = actor(req, "gg")?;
    let targets = strings(req, "targets")?;
    let at = KeysSeenAt {
        c: &c,
        gg: &gg,
        targets: &targets,
        now: now_of(req)?,
    };
    let (seen, why, g) = keys_seen(wire.as_bytes(), &stk, &prior, &signer_keys, &at);
    Ok(json!({"seen": seen, "why": why, "g": g}))
}

/// Answers one `guestSent` request (the module table). Refused for a
/// request that is not an object, names another call, or whose book or
/// fields do not read.
pub fn evaluate_guest_sent(request_json: &str) -> Result<String> {
    let req: Value = serde_json::from_str(request_json)
        .map_err(|err| Error::invalid(format!("could not read the sent request: {err}")))?;
    if !req.is_object() {
        return Err(Error::invalid("a sent request is an object"));
    }
    let answer = match req.get("call").and_then(Value::as_str) {
        Some("intend") => intend(&req)?,
        Some("note") => note(&req)?,
        Some("tick") => tick(&req)?,
        Some("attempted") => attempted(&req)?,
        Some("status") => status(&req)?,
        Some("reading") => reading(&req)?,
        Some("keysSeen") => keys_seen_call(&req)?,
        Some(other) => return Err(Error::invalid(format!("no sent call named {other:?}"))),
        None => return Err(Error::invalid("a sent request needs `call`")),
    };
    Ok(answer.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_door_reads_and_refuses() {
        assert!(evaluate_guest_sent("[]").is_err());
        assert!(evaluate_guest_sent(r#"{"call":"nope"}"#).is_err());
        assert!(evaluate_guest_sent(r#"{"call":"status","sent":{"v":2},"now":1}"#).is_err());
        assert_eq!(
            evaluate_guest_sent(r#"{"call":"status","sent":null,"now":1}"#).unwrap(),
            "[]"
        );
    }

    #[test]
    fn a_status_never_claims_what_was_not_observed() {
        let e = Entry {
            mine: true,
            at: 0,
            ..Entry::default()
        };
        assert_eq!(e.status(1), ("waiting", ""));
        assert_eq!(e.status(8 * 86_400), ("notDone", "not-sent"));
        let went = Entry {
            went: true,
            tried: true,
            ..e.clone()
        };
        assert_eq!(went.status(8 * 86_400), ("sent", "not-in-group"));
        let held = Entry {
            held: true,
            ..went.clone()
        };
        assert_eq!(held.status(1), ("sent", ""), "held here, unsettled");
        let refused = Entry {
            refused: true,
            ..e.clone()
        };
        assert_eq!(refused.status(1), ("notDone", "not-admin"));
        let done = Entry {
            done: true,
            ..e.clone()
        };
        assert_eq!(done.status(1), ("alreadyDone", ""));
    }
}

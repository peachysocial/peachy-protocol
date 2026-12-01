// SPDX-License-Identifier: MIT
//! A community admin's SIGNED ORDERS (docs/sealed-messages.md
//! §Admin orders).
//!
//! An admin of a community manages a group the community owns without being
//! in it: they send an `order` lane frame in the community's own group, and
//! a member's device in the target group carries it out with an ordinary
//! commit. The MLS sender is the signer, checked against the community
//! group's sealed `adm`.
//!
//! Two pure questions, decided here once for every client and the e2e
//! harness:
//!
//! - [`accept_order`]: does a device TAKE a frame the moment it opens it?
//! - [`carry_order`]: what does it do about a taken order in ONE group it
//!   may hold: drop it (void there), leave it, or carry it out, with the
//!   leaves to remove and the group's whole next state?
//!
//! Nothing here commits, sends or remembers: the caller keeps the order ids
//! it took, waits, re-reads, commits and sends the `order-done`. No order
//! adds anyone, seats anyone, makes an admin or reads anything: a kind that
//! would is not a kind, so it never parses. `unban` lifts a ban an `rm` set: it
//! adds nobody, and the person asks to join like anyone.

use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::policy::{MAX_ADMINS, MAX_BANNED};

/// How old an order may be when taken, and when it lapses: 7 days.
pub const ORDER_MAX_AGE_SECONDS: u64 = 7 * 86_400;
/// How far ahead of this device's clock an order may be stamped.
pub const ORDER_MAX_AHEAD_SECONDS: u64 = 300;
/// The most people one removal names.
pub const ORDER_MAX_PEOPLE: usize = 50;
/// The name rule's length, in Unicode scalars, and in UTF-8 bytes (what
/// 100 scalars come to at most).
const MAX_NAME_SCALARS: usize = 100;
const MAX_NAME_BYTES: usize = 400;
/// The topic rule's caps, in Unicode scalars and in UTF-8 bytes: what this
/// core reads ([`topic_ok`]). 4,000 bytes is what 1,000 scalars come to at
/// most, so the scalar count is the cap a person meets.
///
/// PHASED (docs/sealed-messages.md §Long topics): a core or client
/// before this one refuses the whole state for a topic past
/// [`SHIPPING_MAX_TOPIC_SCALARS`] / [`SHIPPING_MAX_TOPIC_BYTES`], so a writer
/// holds a NEW topic to those while `communities.long_topics` is off
/// ([`shipping_topic_ok`], the `long_topics` of [`judge_directory_ask_with`]).
/// Every reader takes the longer one now.
const MAX_TOPIC_SCALARS: usize = 1000;
const MAX_TOPIC_BYTES: usize = 4000;
/// The topic caps of every reader before long topics, and so a writer's
/// while `communities.long_topics` is off.
pub const SHIPPING_MAX_TOPIC_SCALARS: usize = 500;
pub const SHIPPING_MAX_TOPIC_BYTES: usize = 1000;
/// `wj`'s caps: the shipping topic's, which long topics leave alone.
const MAX_WJ_SCALARS: usize = 500;
const MAX_WJ_BYTES: usize = 1000;

/// What an order does in a group it targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderKind {
    /// Remove these people (lowercase actor ids, distinct) and ban them.
    Remove(Vec<String>),
    /// `pol.post`: `"any"` or `"adm"`.
    Post(String),
    /// `pol.join`, and `wj` when set (empty: take it out).
    Join(String, Option<String>),
    /// The group's name.
    Name(String),
    /// Take this guest community out of `sh`.
    Unshare(String),
    /// Lift these people's bans (lowercase actor ids, distinct).
    Unban(Vec<String>),
}

/// One order as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    /// 16 random bytes, 22 unpadded base64url characters.
    pub o: String,
    /// The signer's clock, unix seconds.
    pub at: u64,
    /// A lowercase group id, or `None` for `"*"`: every group the community
    /// owns (only with [`OrderKind::Remove`] and [`OrderKind::Unban`]).
    pub g: Option<String>,
    pub kind: OrderKind,
}

impl Order {
    /// The read form: the frame's keys without `peachy` and `v`.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("o".into(), json!(self.o));
        m.insert("at".into(), json!(self.at));
        m.insert(
            "g".into(),
            json!(self.g.clone().unwrap_or_else(|| "*".into())),
        );
        match &self.kind {
            OrderKind::Remove(p) => {
                m.insert("k".into(), json!("rm"));
                m.insert("p".into(), json!(p));
            }
            OrderKind::Post(to) => {
                m.insert("k".into(), json!("post"));
                m.insert("to".into(), json!(to));
            }
            OrderKind::Join(to, wj) => {
                m.insert("k".into(), json!("join"));
                m.insert("to".into(), json!(to));
                if let Some(wj) = wj {
                    m.insert("wj".into(), json!(wj));
                }
            }
            OrderKind::Name(n) => {
                m.insert("k".into(), json!("name"));
                m.insert("n".into(), json!(n));
            }
            OrderKind::Unshare(c) => {
                m.insert("k".into(), json!("unshare"));
                m.insert("c".into(), json!(c));
            }
            OrderKind::Unban(p) => {
                m.insert("k".into(), json!("unban"));
                m.insert("p".into(), json!(p));
            }
        }
        Value::Object(m)
    }

    /// The wire frame.
    pub fn encode(&self) -> String {
        let mut m = Map::new();
        m.insert("peachy".into(), json!("order"));
        m.insert("v".into(), json!(1));
        if let Value::Object(read) = self.to_json() {
            m.extend(read);
        }
        Value::Object(m).to_string()
    }
}

/// Reads an order from its read form (as [`Order::to_json`] writes it, which
/// is the wire's keys without `peachy` and `v`). Same rules as the wire.
pub fn order_from_json(value: &Value) -> Option<Order> {
    let map = value.as_object()?;
    read_order(map)
}

/// Parses an `order` frame: strict JSON, `v` 1, a kind this build knows.
pub fn parse_order(bytes: &[u8]) -> Option<Order> {
    let map = strict_object(bytes)?;
    if map.get("peachy")?.as_str()? != "order" || map.get("v")?.as_u64()? != 1 {
        return None;
    }
    read_order(&map)
}

fn read_order(map: &Map<String, Value>) -> Option<Order> {
    let o = map.get("o")?.as_str()?;
    if !is_order_id(o) {
        return None;
    }
    let at = map.get("at")?.as_u64()?;
    let g = match map.get("g")?.as_str()? {
        "*" => None,
        g => Some(uuid(g)?),
    };
    let people = || -> Option<Vec<String>> {
        let p = map.get("p")?.as_array()?;
        if p.is_empty() || p.len() > ORDER_MAX_PEOPLE {
            return None;
        }
        let mut out: Vec<String> = Vec::with_capacity(p.len());
        for v in p {
            let a = uuid(v.as_str()?)?;
            if out.contains(&a) {
                return None;
            }
            out.push(a);
        }
        Some(out)
    };
    let kind = match map.get("k")?.as_str()? {
        "rm" => OrderKind::Remove(people()?),
        "unban" => OrderKind::Unban(people()?),
        "post" => OrderKind::Post(rule(map.get("to")?)?),
        "join" => {
            let to = rule(map.get("to")?)?;
            let wj = match map.get("wj") {
                None => None,
                Some(v) => {
                    let s = v.as_str()?;
                    if !text_ok(s, MAX_WJ_SCALARS, MAX_WJ_BYTES, true) {
                        return None;
                    }
                    Some(s.to_owned())
                }
            };
            OrderKind::Join(to, wj)
        }
        "name" => {
            let n = map.get("n")?.as_str()?;
            if !name_ok(n) {
                return None;
            }
            OrderKind::Name(n.to_owned())
        }
        "unshare" => OrderKind::Unshare(uuid(map.get("c")?.as_str()?)?),
        _ => return None,
    };
    if g.is_none() && !matches!(kind, OrderKind::Remove(_) | OrderKind::Unban(_)) {
        return None;
    }
    Some(Order {
        o: o.to_owned(),
        at,
        g,
        kind,
    })
}

/// Parses an `order-done` frame: `(o, g)`, `g` a lowercase group id.
pub fn parse_order_done(bytes: &[u8]) -> Option<(String, String)> {
    let map = strict_object(bytes)?;
    if map.get("peachy")?.as_str()? != "order-done" || map.get("v")?.as_u64()? != 1 {
        return None;
    }
    let o = map.get("o")?.as_str()?;
    if !is_order_id(o) {
        return None;
    }
    Some((o.to_owned(), uuid(map.get("g")?.as_str()?)?))
}

/// The `order-done` wire frame.
pub fn encode_order_done(o: &str, g: &str) -> String {
    json!({"peachy": "order-done", "v": 1, "o": o, "g": g}).to_string()
}

/// Whether a device takes an order frame ([`accept_order`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acceptance {
    pub order: Option<Order>,
    /// `taken`, `not-an-order`, `from-bot`, `not-admin`, `stale`, `ahead` or
    /// `seen`.
    pub why: &'static str,
}

/// Whether a device takes an order frame the moment it opens it.
/// `community_meta` is the community group's state at the frame's epoch;
/// `sender` the actor of the MLS sender's leaf; `seen` the order ids taken
/// from earlier frames (kept [`ORDER_MAX_AGE_SECONDS`]).
pub fn accept_order(
    frame: &[u8],
    sender: &str,
    sender_is_bot: bool,
    community_meta: &Value,
    now: u64,
    seen: &[String],
) -> Acceptance {
    let refuse = |why| Acceptance { order: None, why };
    let Some(order) = parse_order(frame) else {
        return refuse("not-an-order");
    };
    if sender_is_bot {
        return refuse("from-bot");
    }
    let sender = sender.to_ascii_lowercase();
    if !admins(community_meta).contains(&sender) {
        return refuse("not-admin");
    }
    if order.at.saturating_add(ORDER_MAX_AGE_SECONDS) < now {
        return refuse("stale");
    }
    if order.at > now.saturating_add(ORDER_MAX_AHEAD_SECONDS) {
        return refuse("ahead");
    }
    if seen.contains(&order.o) {
        return refuse("seen");
    }
    Acceptance {
        order: Some(order),
        why: "taken",
    }
}

/// What a device does about a taken order in one group ([`carry_order`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Carry {
    /// `drop`, `leave` or `carry`.
    pub verdict: &'static str,
    /// `carry`, `other-group`, `not-held`, `not-owned`, `lapsed`,
    /// `not-listed`, `cannot`, `in-place`, `unbanned` (a later `unban`
    /// cancelled this `rm` for everyone it names), `last-admin` (an `rm`
    /// that would leave no admin with a leaf in the group) or `not-ordered`
    /// (an `unban` naming only bans no earlier `rm` set).
    pub why: &'static str,
    /// The actors whose leaves the commit removes: sorted, distinct.
    pub remove: Vec<String>,
    /// The group's whole next state, `None` when it does not change.
    pub meta: Option<Value>,
}

impl Carry {
    fn no(verdict: &'static str, why: &'static str) -> Self {
        Carry {
            verdict,
            why,
            remove: Vec::new(),
            meta: None,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({"verdict": self.verdict, "why": self.why, "remove": self.remove, "meta": self.meta})
    }
}

/// The inputs of [`carry_order`] about the one group judged.
#[derive(Debug, Clone)]
pub struct CarryTarget<'a> {
    /// The community whose group the order came in.
    pub community: &'a str,
    /// That community's own group's state as this device reads it (its
    /// PINNED group: docs/sealed-messages.md §Admin orders), `None` when
    /// unread. Its `dir`, or an `xdir` entry without `o`, must list the group.
    pub community_meta: Option<&'a Value>,
    /// The group judged.
    pub group: &'a str,
    /// Its state, `None` when this device is not in it.
    pub meta: Option<&'a Value>,
    /// The actor of every person leaf in its tree.
    pub members: &'a [String],
    /// This device's person.
    pub me: &'a str,
    pub now: u64,
    /// Every `rm` and `unban` order this device took from this community,
    /// kept a year (the log's lifetime), IN THE ORDER IT TOOK THEM (the
    /// order judged among them, or taken after all of them when absent). An
    /// `unban` taken later cancels an earlier `rm` for the people it names, and
    /// an `unban` lifts only a ban an `rm` taken
    /// before it set. "Later" is this device's own order of
    /// taking, never the signers' clocks.
    pub held: &'a [Order],
}

/// Whether `other` reaches `group`: its `g` is that group, or `"*"`.
fn reaches(other: &Order, group: &str) -> bool {
    other.g.as_deref().is_none_or(|g| g == group)
}

/// Where `order` stands among `held`, which lists the orders this device
/// took IN THE ORDER IT TOOK THEM: its own place when it is
/// there (by `o`), else after every one of them (taken just now).
fn taken_at(held: &[Order], order: &Order) -> usize {
    held.iter()
        .position(|h| h.o == order.o)
        .unwrap_or(held.len())
}

/// The people a held `unban` this device took AFTER the `rm` at `place`
/// lifts in `group`. Ordered by when this device took them, never by the
/// signers' clocks.
fn unbanned_after(held: &[Order], group: &str, place: usize) -> Vec<String> {
    held.iter()
        .skip(place.saturating_add(1))
        .filter(|h| reaches(h, group))
        .filter_map(|h| match &h.kind {
            OrderKind::Unban(p) => Some(p.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// The people a held `rm` this device took BEFORE the `unban` at `place`
/// banned in `group`.
fn order_banned_before(held: &[Order], group: &str, place: usize) -> Vec<String> {
    held.iter()
        .take(place)
        .filter(|h| reaches(h, group))
        .filter_map(|h| match &h.kind {
            OrderKind::Remove(p) => Some(p.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Whether `group` (its state `group_meta`) is UNDER `community`: the group is
/// governed ([`crate::group_meta::authority`]: only
/// its admins write its state, so its `cm` or `lst.c` is an admin's word),
/// that claim names the community, and the community's PINNED group's
/// directory lists it (`dir`, or an `xdir` entry without `o`). An
/// ungoverned group's `cm` or `lst` binds nothing. Every decision that acts
/// on a group as a community's asks this one function (roots door call
/// `underCommunity`): orders, the cascade, inbox seating, the organization
/// copy targets.
pub fn under_community(
    community: &str,
    community_meta: Option<&Value>,
    group: &str,
    group_meta: Option<&Value>,
) -> bool {
    let Some(map) = group_meta.and_then(Value::as_object) else {
        return false;
    };
    if !crate::group_meta::authority(group_meta.unwrap_or(&Value::Null)).governed {
        return false;
    }
    claims_community(map, community) && directory_lists(community_meta, &group.to_ascii_lowercase())
}

/// Whether a group's own `cm`, or else `lst.c`, names `community`.
fn claims_community(map: &Map<String, Value>, community: &str) -> bool {
    let owner = map.get("cm").and_then(Value::as_str).or_else(|| {
        map.get("lst")
            .and_then(|l| l.get("c"))
            .and_then(Value::as_str)
    });
    owner.is_some_and(|o| o.eq_ignore_ascii_case(community))
}

/// Whether `group` (its state `group_meta`) is under `community` BY ITS OWN
/// WORD (for a device that holds no community group, a bot's
/// among them): the group is governed, so only its admins wrote the claim,
/// and its own `cm` or `lst.c` names the community. A device that holds the
/// community's pinned group asks [`under_community`] instead, which also
/// needs the directory to list it.
pub fn under_own_claim(community: &str, group_meta: Option<&Value>) -> bool {
    let Some(map) = group_meta.and_then(Value::as_object) else {
        return false;
    };
    crate::group_meta::authority(group_meta.unwrap_or(&Value::Null)).governed
        && claims_community(map, community)
}

/// WHO MAY RESET A LISTING: an admin of a governed group.
/// A listed group that is not governed has no reset: its admins bring it
/// under the rule first ([`crate::stamps::governance_step`]), and no device
/// resets it in the background. Every client draws Group link › Reset link only when this
/// answers true, runs the after-removal reset only when it does, and never
/// closes a head otherwise.
pub fn may_reset_listing(me: &str, group_meta: Option<&Value>) -> bool {
    let Some(meta) = group_meta else {
        return false;
    };
    let authority = crate::group_meta::authority(meta);
    authority.governed && authority.admins.contains(&me.to_ascii_lowercase())
}

/// THE DIRECTORY OVERRIDE: whether `me` may unlist
/// `group` from the community, or re-point its entry (`k`, `n`, `t`, `ra`),
/// whatever the entry's `ra` names and whether the room was founded in the
/// community or brought in: `me` is an admin of the governed community group,
/// whose directory lists the group. Only such an admin moves an entry's `g`
/// to a re-founded room; a room admin the entry's current `ra` names
/// re-points its `k`, `n` and `t` and writes `ra` again as the room's `adm`,
/// growing or shrinking (`crate::policy`, the member directory rule).
pub fn may_override_listing(me: &str, community_meta: Option<&Value>, group: &str) -> bool {
    let Some(cm) = community_meta else {
        return false;
    };
    let authority = crate::group_meta::authority(cm);
    authority.governed
        && authority.admins.contains(&me.to_ascii_lowercase())
        && directory_lists(community_meta, &group.to_ascii_lowercase())
}

/// "THIS GROUP NEEDS UPDATING FIRST" (roots door call `needsUpdatingFirst`):
/// whether an order a community admin sends for `group`,
/// a room the community's directory lists, waits on the room being brought
/// under the rule (founded again with "Update this group"). A device that holds the room reads its sealed state
/// (`group_meta`) and the server's set for its handle (`server_digest`;
/// `unknown` when not read, the sealed state taken as it stands): it needs
/// updating unless it is governed with an honored set. A device that does
/// not hold it reads the directory: an entry with no `ra` that reads is
/// from before rooms named their admins there, and a community admin's
/// device writes `ra` into such an entry only once the room it holds reads
/// governed. A group the directory does not list needs nothing here.
pub fn needs_updating_first(
    community_meta: Option<&Value>,
    group: &str,
    group_meta: Option<&Value>,
    server_digest: Option<&[u8]>,
    unknown: bool,
) -> bool {
    let entries = owned_entries(community_meta, group);
    if entries.is_empty() {
        return false;
    }
    match group_meta {
        Some(meta) => {
            !(crate::group_meta::authority(meta).governed
                && (unknown || crate::stamps::stamp_set_honored(meta, server_digest)))
        }
        None => entries
            .iter()
            .all(|e| crate::policy::entry_admins(e).is_none()),
    }
}

/// Whether a community's removal reaches `group` ([`cascade_targets`]):
/// under the community ([`under_community`]), or a room founded in it
/// before rooms were governed: not governed, its own `cm` naming the
/// community, and the community's own `dir` (never a shared-in `xdir` entry)
/// listing it. Never `cm` alone: only the community group's directory makes
/// a group one of its rooms.
pub fn cascade_reaches(
    community: &str,
    community_meta: Option<&Value>,
    group: &str,
    group_meta: Option<&Value>,
) -> bool {
    under_community(community, community_meta, group, group_meta)
        || founded_room_from_before(community, community_meta, group, group_meta)
}

/// A room founded in `community` before rooms were governed: not governed,
/// its own `cm` (never `lst.c` alone) names the community, and the community
/// group's `dir` lists it.
fn founded_room_from_before(
    community: &str,
    community_meta: Option<&Value>,
    group: &str,
    group_meta: Option<&Value>,
) -> bool {
    let Some(meta) = group_meta else {
        return false;
    };
    if crate::group_meta::authority(meta).governed {
        return false;
    }
    let names = meta
        .get("cm")
        .and_then(Value::as_str)
        .is_some_and(|c| c.eq_ignore_ascii_case(community));
    let in_dir = community_meta
        .and_then(|cm| cm.get("dir"))
        .and_then(Value::as_array)
        .is_some_and(|d| {
            d.iter().any(|e| {
                e.get("g")
                    .and_then(Value::as_str)
                    .is_some_and(|g| g.eq_ignore_ascii_case(group))
            })
        });
    names && in_dir
}

/// WHETHER THE OWNER COMMUNITY'S TREE SEATS ASKERS INTO A LISTED GROUP: an
/// asker in `community`'s pinned group (`cg`'s
/// tree) is seated into `group` without its admins' answer only when the
/// group is the community's: under it ([`under_community`]), or a listed
/// group that is not governed (a room plain members founded before this
/// release, or a group brought in before), whose own `cm` or `lst.c` names
/// the community and which the pinned directory lists. That one behaves as
/// a group brought in did on main and does not drop out of seating at the
/// flip; its own admins bring it under the rule (`crate::stamps::governance_step`). A
/// governed group the pinned directory does not list, or one whose own claim
/// names another community, seats nobody from the community's tree. Every
/// client's join-inbox pass and approval ask this, flag on or off.
pub fn owner_tree_seats(
    community: &str,
    community_meta: Option<&Value>,
    group: &str,
    group_meta: Option<&Value>,
) -> bool {
    if under_community(community, community_meta, group, group_meta) {
        return true;
    }
    let Some(map) = group_meta.and_then(Value::as_object) else {
        return false;
    };
    !crate::group_meta::authority(group_meta.unwrap_or(&Value::Null)).governed
        && claims_community(map, community)
        && directory_lists(community_meta, &group.to_ascii_lowercase())
}

/// One group a cascade considers ([`cascade_targets`]).
pub struct CascadeGroup<'a> {
    pub group: &'a str,
    pub meta: Option<&'a Value>,
    /// The actor of every person leaf in the group's tree.
    pub members: Vec<String>,
}

/// THE CASCADE TARGETS: which of
/// `groups` removing `person` from `community` takes them out of, and which
/// it skips because they are the only admin there who holds a leaf. One
/// reading, flag on or off: a group counts when `person` holds a leaf in it
/// and it is the community's ([`cascade_reaches`]): under the community
/// ([`under_community`]), or a room founded in it before rooms were governed
/// (not governed, its own `cm` naming the community, the community's own
/// `dir` listing it), which the roster's removal has always reached and which
/// drops out of nothing before its admins re-found it. A group brought in that
/// is not governed is its own admins'
/// (as on main). Answered sorted, each once. The skipped groups are named to
/// the remover ("Make someone else an admin first"), and a community admin
/// unlists them ([`may_override_listing`]).
pub fn cascade_targets(
    community: &str,
    community_meta: Option<&Value>,
    person: &str,
    groups: &[CascadeGroup<'_>],
) -> (Vec<String>, Vec<String>) {
    let person = person.to_ascii_lowercase();
    let mut remove = Vec::new();
    let mut skipped = Vec::new();
    for g in groups {
        let id = g.group.to_ascii_lowercase();
        let members: Vec<String> = g.members.iter().map(|m| m.to_ascii_lowercase()).collect();
        if !members.contains(&person) || !cascade_reaches(community, community_meta, &id, g.meta) {
            continue;
        }
        let seated_admins: Vec<String> = g
            .meta
            .map(admins)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| members.contains(a))
            .collect();
        if seated_admins.iter().all(|a| *a == person) && seated_admins.contains(&person) {
            skipped.push(id);
        } else {
            remove.push(id);
        }
    }
    remove.sort();
    remove.dedup();
    skipped.sort();
    skipped.dedup();
    (remove, skipped)
}

/// What this device holds of a group a community's directory names, for the
/// re-founding's rewrite ([`refounding_meta`]).
pub struct HeldRoom {
    /// The group's own owner claim (`cm`, else `lst.c`), lowercase.
    pub owner: Option<String>,
    /// Its guests (`sh`), lowercase.
    pub guests: Vec<String>,
    /// Its listing's join key now, or `None` when it is not listed.
    pub k: Option<String>,
    /// Its admins (`adm`), lowercase.
    pub admins: Vec<String>,
}

/// What the governing rewrite is told beside the old state
/// ([`governing_meta`]).
pub struct Refounding<'a> {
    pub me: &'a str,
    pub old_group: &'a str,
    /// This device's stamp key entry for the group the state is written for
    /// (`crate::group::Client::stamp_key_entry`): the first key of `stk`.
    pub stamp: crate::stamps::StampEntry,
    /// The community this group is a room of, with its pinned group's
    /// state as this device holds it, when it claims one.
    pub community: Option<(&'a str, Option<&'a Value>)>,
    /// For a community's own group: the server's owner (a mirror only),
    /// whether that person holds a leaf. Read only when the old state names
    /// no owner among its admins.
    pub mirror_owner: Option<&'a str>,
    pub owner_seated: bool,
    /// Whether this device founded the organization group `og` names.
    pub og_founded_here: bool,
    /// The groups this device holds, by id (lowercase).
    pub held: std::collections::BTreeMap<String, HeldRoom>,
}

/// THE GOVERNING REWRITE: the state a group takes when an admin's device brings it under
/// the rule by founding it again ([`refounding_meta`]), written from
/// admin-held values only:
///
/// - `pol.meta` and `pol.rm` are `"adm"`; `adm` is the old state's, with
///   `me` in it; `stk` names `me`'s stamp key, the only one at first (the
///   core names the others' as their leaves carry them, [`crate::stamps`]);
/// - everything a member sees stays: the name and the rest of the group's
///   info, the link (`lk`), open invitations (`inv`, `pnd`), `bat`;
/// - the listing reader (`lr`), which a plain member may have written, is
///   dropped and none is written in its place: an admin resets the listing
///   once the group is governed;
/// - `own`: the old state's, when it names one of the admins; else the
///   mirror's owner, only when that person is in `adm` and seated; else
///   none;
/// - `og`: only when this device founded the organization group it names;
/// - `cm` / `lst`: only when the community's pinned directory lists the old
///   group; but an invite-only room (no `jk`), which no directory lists,
///   keeps its `cm`, and a `jk` goes with a `cm` that goes;
/// - `dir` / `xdir`: an entry for a group this device holds stays only when
///   that group's own state names this community (for a group shared in,
///   its owner `o` and this community in `sh`), with `k` from that group's
///   state and `ra` its admins, `au` kept; an entry for a group this device
///   does not hold stays as it reads without `ra`, the one authority claim
///   a plain member may have written there. A community admin
///   who holds the room repairs it;
/// - never a state a shipping reader refuses ([`ships_readable`]): an entry
///   that would not read is left out, and the rewrite answers `None` rather
///   than write one.
fn governing_meta(old: &Value, r: &Refounding<'_>) -> Option<Value> {
    let map = old.as_object()?;
    let me = r.me.to_ascii_lowercase();
    let mut adm = admins(old);
    if !adm.contains(&me) || !r.stamp.actor.eq_ignore_ascii_case(&me) {
        return None;
    }
    adm.sort();
    adm.dedup();
    let mut next = map.clone();
    for key in ["lr", "own", "og", crate::stamps::STAMP_KEYS_KEY] {
        next.remove(key);
    }
    next.insert("adm".into(), json!(adm));
    set_pol(&mut next, "meta", "adm");
    set_pol(&mut next, "rm", "adm");
    next.insert(
        crate::stamps::STAMP_KEYS_KEY.into(),
        json!([r.stamp.to_json()]),
    );
    let kept_owner = map
        .get("own")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|o| adm.contains(o));
    let mirror_owner = r
        .mirror_owner
        .map(str::to_ascii_lowercase)
        .filter(|o| r.owner_seated && adm.contains(o));
    if let Some(owner) = kept_owner.or(mirror_owner) {
        next.insert("own".into(), json!(owner));
    }
    if r.og_founded_here {
        if let Some(og) = map.get("og") {
            next.insert("og".into(), og.clone());
        }
    }
    let listed = match r.community {
        Some((_, cm)) => directory_lists(cm, &r.old_group.to_ascii_lowercase()),
        None => false,
    };
    if !listed {
        // AN INVITE-ONLY ROOM STAYS ITS COMMUNITY'S:
        // no directory lists it, and its `cm` binds nothing without a
        // listing (`under_community` reads the directory), so it is kept.
        // A room with a listing join key that the directory does not list
        // claims a listing it does not have: its `cm` goes, and its `jk`
        // with it, which no reader takes without `cm`.
        if map.contains_key("jk") {
            next.remove("cm");
            next.remove("jk");
        }
        next.remove("lst");
    }
    let community = map
        .get("cg")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    for key in ["dir", "xdir"] {
        let Some(items) = map.get(key).and_then(Value::as_array) else {
            continue;
        };
        let mut kept = Vec::new();
        for e in items {
            let Some(entry) = e.as_object() else {
                continue;
            };
            let Some(g) = entry.get("g").and_then(Value::as_str) else {
                continue;
            };
            let out = match r.held.get(&g.to_ascii_lowercase()) {
                // An entry for a group this device does not hold stays as it
                // reads, but for `ra`, the one member-writable authority
                // claim in it: its `k` is what every reader
                // needs, and `au` only an admin writes.
                None => {
                    let mut out = entry.clone();
                    out.remove("ra");
                    out
                }
                Some(h) => {
                    let names = match (key, entry.get("o").and_then(Value::as_str)) {
                        ("xdir", Some(o)) if !o.is_empty() => {
                            h.owner.as_deref() == Some(&o.to_ascii_lowercase())
                                && community.as_ref().is_some_and(|c| h.guests.contains(c))
                        }
                        _ => community.is_some() && h.owner == community,
                    };
                    let Some(k) = h.k.clone().filter(|_| names) else {
                        continue;
                    };
                    let mut out = entry.clone();
                    out.insert("k".into(), json!(k));
                    if h.admins.is_empty() {
                        out.remove("ra");
                    } else {
                        out.insert("ra".into(), json!(h.admins));
                    }
                    out
                }
            };
            // NEVER AN ENTRY A SHIPPING READER REFUSES:
            // one that would not read is left out, never written.
            let out = Value::Object(out);
            if entry_ships(&out) {
                kept.push(out);
            }
        }
        next.insert(key.into(), Value::Array(kept));
    }
    let next = Value::Object(next);
    ships_readable(&next).then_some(next)
}

/// The most entries a reader takes in `dir`, from this build
/// on (docs/sealed-messages.md §A long directory).
pub const MAX_DIRECTORY: usize = 200;

/// The most entries the readers before [`MAX_DIRECTORY`] take in `dir`: a
/// longer one makes them refuse the whole state. No app grows a `dir` past
/// it until the `communities.long_directory` flag is on and every leaf of
/// the community's group, a bot's included, lists `peachy_long_directory`
/// (0xF1B7). The core's own writes hold to it without `dl`
/// ([`crate::group_meta::check_directory_form`]).
pub const SHIPPING_MAX_DIRECTORY: usize = 40;

/// A 16-byte key as states write it: 22 unpadded base64url characters.
fn is_key22(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str).is_some_and(|k| {
        k.len() == 22
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// THE NAME RULE every reader holds a group's name to, and a directory
/// entry's copy of it: not empty, at most 100 Unicode scalars, and
/// none of the banned characters ([`text_ok`]: controls, bidi controls,
/// invisibles, tags). A reader refuses the whole state for one that fails.
pub fn name_ok(s: &str) -> bool {
    !s.is_empty() && text_ok(s, MAX_NAME_SCALARS, MAX_NAME_BYTES, false)
}

/// THE TOPIC RULE every reader holds a group's topic to, and a directory
/// entry's copy of it: at most 1,000 Unicode scalars AND 4,000 bytes
/// of UTF-8, with the name's character bans. Empty reads.
pub fn topic_ok(s: &str) -> bool {
    text_ok(s, MAX_TOPIC_SCALARS, MAX_TOPIC_BYTES, false)
}

/// The topic rule of every reader before long topics: at most 500 scalars
/// AND 1,000 bytes. What a writer holds a new topic to while
/// `communities.long_topics` is off.
pub fn shipping_topic_ok(s: &str) -> bool {
    text_ok(
        s,
        SHIPPING_MAX_TOPIC_SCALARS,
        SHIPPING_MAX_TOPIC_BYTES,
        false,
    )
}

/// WHETHER EVERY READER TAKES A DIRECTORY ENTRY:
/// the fields every reader of a group's state requires of a `dir` entry,
/// refusing the WHOLE state when one fails: `g` an actor-shaped id, `n` a
/// name ([`name_ok`]), `t` a topic when present ([`topic_ok`]), and `k` a
/// 16-byte key. The one check of directory text: every entry the core
/// writes passes it ([`ships_readable`]), and so does every entry a
/// directory ask carries ([`encode_directory_ask`], [`parse_directory_ask`]).
pub fn entry_ships(entry: &Value) -> bool {
    entry.as_object().is_some_and(|e| {
        e.get("g").and_then(Value::as_str).is_some_and(is_actor)
            && e.get("n").and_then(Value::as_str).is_some_and(name_ok)
            && e.get("t").is_none_or(|t| t.as_str().is_some_and(topic_ok))
            && is_key22(e.get("k"))
    })
}

/// WHETHER EVERY READER TAKES A STATE'S COMMUNITY KEYS:
/// what a reader of a group's state refuses the whole state for, beside the
/// entries ([`entry_ships`]): `cg` and `cm` together; `dir` without `cg`, or
/// longer than [`MAX_DIRECTORY`], or naming a group twice; `jk`
/// without `cm`, or not a key; `lk` without both keys, differing, and its
/// access. The core never writes a state that fails it.
pub fn ships_readable(meta: &Value) -> bool {
    let Some(map) = meta.as_object() else {
        return false;
    };
    if map.contains_key("cg") && map.contains_key("cm") {
        return false;
    }
    if let Some(cg) = map.get("cg") {
        if !cg.as_str().is_some_and(is_actor) {
            return false;
        }
    }
    if let Some(dir) = map.get("dir") {
        let Some(items) = dir.as_array() else {
            return false;
        };
        if !map.contains_key("cg") || items.len() > MAX_DIRECTORY {
            return false;
        }
        let mut seen: Vec<&str> = Vec::with_capacity(items.len());
        for e in items {
            if !entry_ships(e) {
                return false;
            }
            let g = e.get("g").and_then(Value::as_str).unwrap_or_default();
            if seen.contains(&g) {
                return false;
            }
            seen.push(g);
        }
    }
    if let Some(cm) = map.get("cm") {
        if !cm.as_str().is_some_and(is_actor) {
            return false;
        }
    }
    if map.contains_key("jk") && (!map.contains_key("cm") || !is_key22(map.get("jk"))) {
        return false;
    }
    if let Some(lk) = map.get("lk") {
        let Some(l) = lk.as_object() else {
            return false;
        };
        let access = l.get("a").and_then(Value::as_str);
        if !is_key22(l.get("k"))
            || !is_key22(l.get("r"))
            || l.get("k") == l.get("r")
            || !matches!(access, Some("any" | "adm" | "off"))
        {
            return false;
        }
    }
    true
}

/// "UPDATE THIS GROUP": the state of a governed group an
/// admin's device founds to replace `old` ([`crate::stamps::governance_step`]
/// says `update`; a group is never brought under the rule in place). [`governing_meta`],
/// with `prev` naming the old group, which a device honors only from a
/// founder who was an admin there in its own judged state
/// ([`honor_refounding`]), without the old listing's join key (`jk`; a
/// listed room gets a new one), and without the bots' entries (`bots`): a
/// seating is its adder's own (`by`, and an `at` above `bat`), so the
/// re-founder seats each of the old group's bots again by an add of its
/// own ([`refounding_bot_entry`]). The founding is batched under the
/// key-package caps by its client: the founder's own devices and whoever
/// it can fetch first, the rest in later adds.
pub fn refounding_meta(old: &Value, r: &Refounding<'_>) -> Option<Value> {
    let mut next = governing_meta(old, r)?;
    let map = next.as_object_mut()?;
    map.remove("jk");
    map.remove("bots");
    map.insert("prev".into(), json!(r.old_group.to_ascii_lowercase()));
    Some(next)
}

/// The most people one key-package fetch names (the server's
/// `FetchKeyPackages` cap): the size of a re-founding's batch.
pub const MAX_FETCH_PEOPLE: usize = 128;

/// THE RE-FOUNDING'S BATCHES: who "Update this group" seats in
/// each step, each batch one key-package fetch of at most `cap` people
/// (1 to [`MAX_FETCH_PEOPLE`]). `me` first (the founder's own other
/// devices found the group with it), then the people whose access keys
/// this device holds (`keyed`: fetched without naming the founder), then
/// everybody else, in the order given, each once. The founding takes the
/// first batch; every later batch is one add. A person whose key package
/// cannot be fetched today stays out of the batch's add and is seated by a
/// later pass, as an invitation would be: the group is never left half
/// founded.
pub fn refounding_batches(
    me: &str,
    people: &[String],
    keyed: &[String],
    cap: usize,
) -> Vec<Vec<String>> {
    let cap = cap.clamp(1, MAX_FETCH_PEOPLE);
    let me = me.to_ascii_lowercase();
    let mut ordered: Vec<String> = vec![me.clone()];
    let lower: Vec<String> = people.iter().map(|p| p.to_ascii_lowercase()).collect();
    let keyed: Vec<String> = keyed.iter().map(|p| p.to_ascii_lowercase()).collect();
    for p in lower.iter().filter(|p| keyed.contains(p)) {
        if !ordered.contains(p) {
            ordered.push(p.clone());
        }
    }
    for p in &lower {
        if !ordered.contains(p) {
            ordered.push(p.clone());
        }
    }
    ordered.chunks(cap).map(<[String]>::to_vec).collect()
}

/// The state that SEATS ONE OF THE OLD GROUP'S BOTS AGAIN in a re-founding:
/// `current`, the successor's state as it stands, with `bot`'s
/// entry from `old`, the kept state of the old group, appended as a seating
/// of `me`'s own: `by` is `me`, `at` is `now` or one above `bat` when that
/// is later, `bat` is raised to it, and the old entry's owner `o` and grants
/// `gr` come along. Committed with the bot's key package through the bot
/// door, it is an ordinary add every receiver judges (docs/bots.md
/// §The core's bot rules). `None` when `old` names no entry for `bot`,
/// `current` already names one, or `bat` is at its ceiling.
pub fn refounding_bot_entry(
    current: &Value,
    old: &Value,
    bot: &str,
    me: &str,
    now: u64,
) -> Option<Value> {
    let entries = |state: &Value| -> Vec<Value> {
        state
            .get("bots")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let names = |entry: &Value| {
        entry
            .get("a")
            .and_then(Value::as_str)
            .is_some_and(|a| a.eq_ignore_ascii_case(bot))
    };
    let old_entry = entries(old).into_iter().find(|entry| names(entry))?;
    let mut seated = entries(current);
    if seated.iter().any(names) {
        return None;
    }
    let bat = match current.get("bat") {
        None => 0,
        Some(value) => value.as_u64()?,
    };
    if bat >= crate::policy::MAX_BOT_TIME {
        return None;
    }
    let at = now.max(bat + 1).min(crate::policy::MAX_BOT_TIME);
    let mut entry = Map::new();
    entry.insert("a".into(), old_entry.get("a")?.clone());
    entry.insert("by".into(), json!(me));
    entry.insert("at".into(), json!(at));
    for key in ["o", "gr"] {
        if let Some(value) = old_entry.get(key) {
            entry.insert(key.into(), value.clone());
        }
    }
    seated.push(Value::Object(entry));
    let mut next = current.as_object()?.clone();
    next.insert("bots".into(), Value::Array(seated));
    next.insert("bat".into(), json!(at));
    Some(Value::Object(next))
}

/// WHO FOUNDED A GROUP, AS THIS DEVICE CAN PROVE IT: the actor whose commit
/// made the group's first epoch, lowercased, or `None` when this device
/// can't tell. What a re-founded group's closing line names ("<who> updated
/// this group."; [`crate::group::Client::refounding_facts`] `foundedBy`).
///
/// - `founded_here`: this device made the group (`create_group`), so `me`
///   founded it.
/// - Otherwise a Welcome seated this device: `welcome_from` is its
///   committer and `seated_epoch` the epoch it seated at. Only a Welcome
///   into epoch 1 names the founder. Epoch 0 holds the creator's leaf alone,
///   and an external commit adds nobody (RFC 9420 §12.4.3.2), so the commit
///   that made epoch 1 is the creator's.
///   A Welcome into any later epoch names whoever committed it, which could
///   be another admin, or the device's own account seating it. Nothing this
///   device holds shows whether that person also made the founding commit.
///   The tree is the one at the seat, `stk` is rewritten in `adm` order, and
///   no state key names the founder. A founding (docs/delivery.md
///   §Founding a conversation) commits its state to nobody first and seats
///   people after it, so every device seated by a Welcome, the founder's
///   own other devices included, reads `None` here. Their closing line names
///   nobody: "This group was updated."
///
/// Never the Welcome's committer under another name: the honor check reads
/// that actor as `founder` ([`RefoundingFacts::founder`]), and only the line
/// reads this.
pub fn founding_committer(
    me: &str,
    founded_here: bool,
    welcome_from: Option<&str>,
    seated_epoch: Option<u64>,
) -> Option<String> {
    if founded_here {
        return Some(me.to_ascii_lowercase()).filter(|m| !m.is_empty());
    }
    match (welcome_from, seated_epoch) {
        (Some(from), Some(1)) if !from.is_empty() => Some(from.to_ascii_lowercase()),
        _ => None,
    }
}

/// What a device knows of a re-founding beside the two states
/// ([`honor_refounding`]; [`crate::group::Client::refounding_facts`]).
#[derive(Debug, Clone, Default)]
pub struct RefoundingFacts<'a> {
    /// The actor whose Welcome seated this device in the new group: whose
    /// seat is judged, and who may or may not have founded it
    /// ([`founding_committer`]).
    pub founder: &'a str,
    /// Whether that actor is a bot.
    pub founder_is_bot: bool,
    /// The account identity keys the new tree's leaves of `founder` carry.
    pub founder_keys: Vec<[u8; 32]>,
    /// The account identity keys the old tree's leaves of `founder` carry, as
    /// this device holds the old tree now.
    pub old_founder_keys: Vec<[u8; 32]>,
    /// The digest of the stamp set the server answers for the NEW group's
    /// handle (`None`: no set).
    pub new_set_digest: Option<&'a [u8]>,
    /// The device has not read the new handle's set.
    pub new_set_unknown: bool,
}

/// Whether a device HONORS a re-founding ("Update this group"): `new_meta`, the
/// state of a group it was
/// seated in by `founder` (the actor whose Welcome seated it, a person),
/// names `old_group` as `prev`, is governed, and names `founder` an admin;
/// `founder` was an admin of the old group in `old_meta`, this device's own
/// judged state of it; and:
///
/// - THE FOUNDER IS WHO THE OLD GROUP KNEW: the old tree, as this
///   device holds it, still seats a leaf of `founder`, and every leaf of
///   theirs in the new tree carries an account key one of those old leaves
///   carries. By account, not by device: an admin's new device, certified by
///   the same account key, founds it as well as the old one. A credential the
///   server minted under a new key moves nobody. An admin who lost every
///   device gets back in first, and a new account key has no way
///   back by founding;
/// - THE SERVER HOLDS THE NEW GROUP'S KEYS: the new
///   handle's set, read, is the one the new state's `stk` names
///   ([`crate::stamps::stamp_set_honored`]), so the group members follow
///   into is one the server protects;
/// - NO ADMIN IS DROPPED: the new state's `adm` keeps every admin
///   the old one names, as [`refounding_meta`] writes it.
///
/// Honored, the device continues the old group's thread in the new one, and
/// the old one ends with one line. A device follows the first successor it
/// honors, and only that one: the account store's record
/// ([`move_chat_record`]) keeps it.
pub fn honor_refounding(
    old_group: &str,
    old_meta: Option<&Value>,
    new_meta: Option<&Value>,
    facts: &RefoundingFacts<'_>,
) -> bool {
    let (Some(old), Some(new)) = (old_meta, new_meta) else {
        return false;
    };
    let known_founder = !facts.founder_keys.is_empty()
        && facts
            .founder_keys
            .iter()
            .all(|k| facts.old_founder_keys.contains(k));
    refounding_reads(old_group, old, new, facts.founder, facts.founder_is_bot)
        && known_founder
        && !facts.new_set_unknown
        && crate::stamps::stamp_set_honored(new, facts.new_set_digest)
}

/// What [`honor_refounding`] reads from the two states alone: `new` names
/// `old_group` as `prev`, is governed and names `founder` (a person) an
/// admin, `old` named them an admin too, and `new` keeps every admin `old`
/// names. The pins ([`crate::anchors`]) read only this for a successor this
/// device founded itself.
pub(crate) fn refounding_reads(
    old_group: &str,
    old: &Value,
    new: &Value,
    founder: &str,
    founder_is_bot: bool,
) -> bool {
    // AN EVENT IS NEVER RE-FOUNDED (docs/events.md §Governed by
    // its hosts): a successor need not
    // carry `ee` or `acp`, so honoring one would let a host's modified app
    // turn the event into a chat, which no commit in the event itself may.
    if old.get("ee").is_some() {
        return false;
    }
    let founder = founder.to_ascii_lowercase();
    let names_prev = new
        .get("prev")
        .and_then(Value::as_str)
        .is_some_and(|p| p.eq_ignore_ascii_case(old_group));
    let authority = crate::group_meta::authority(new);
    let old_admins = admins(old);
    !founder.is_empty()
        && !founder_is_bot
        && names_prev
        && authority.governed
        && authority.admins.contains(&founder)
        && old_admins.contains(&founder)
        && old_admins.iter().all(|a| authority.admins.contains(a))
}

/// The `chat` record fields that follow a chat into its successor:
/// what a member set on it, kept as the account's own settings. `clearedAt`
/// and `leftAt` stay with the group they were written for.
pub const CHAT_FIELDS_THAT_MOVE: [&str; 12] = [
    "mute",
    "mutedUntil",
    "preset",
    "description",
    "muteAllMentions",
    "large",
    "callsWhileMuted",
    "pinnedAt",
    "markedUnread",
    "archivedAt",
    "hiddenAt",
    "hiddenReason",
];

/// The `chat` record field naming the successor an account follows: written on
/// the OLD group's record by the device that honors the
/// successor, read by every device of the account, restores included.
pub const CHAT_SUCCESSOR_KEY: &str = "successor";

/// A RE-FOUNDING IS ONE ACCOUNT FACT: the account store's
/// `chat` records once this account follows `old`'s successor `to`. `old` and
/// `new` are the two groups' records as they stand (`None`: no record).
/// Returns `(old, new)`, each `None` when the record ends up empty (the
/// writer removes it):
///
/// - `old` names `to` under [`CHAT_SUCCESSOR_KEY`], unless it already names
///   a successor: the first one the account followed stays, and every device
///   of the account follows it.
/// - The settings ([`CHAT_FIELDS_THAT_MOVE`]) move from `old` to `new`. A
///   field `new` already holds is its own and stays; every moving field
///   leaves `old` either way. Moving to another successor than the one
///   named moves nothing.
pub fn move_chat_record(
    old: Option<&Value>,
    new: Option<&Value>,
    to: &str,
) -> (Option<Value>, Option<Value>) {
    let mut old_map = old.and_then(Value::as_object).cloned().unwrap_or_default();
    let mut new_map = new.and_then(Value::as_object).cloned().unwrap_or_default();
    let named = old_map
        .get(CHAT_SUCCESSOR_KEY)
        .and_then(Value::as_str)
        .map(str::to_owned);
    let to = to.to_ascii_lowercase();
    let winner = named.map_or_else(|| to.clone(), |n| n.to_ascii_lowercase());
    old_map.insert(CHAT_SUCCESSOR_KEY.into(), json!(winner));
    if winner == to {
        for key in CHAT_FIELDS_THAT_MOVE {
            if let Some(value) = old_map.remove(key) {
                new_map.entry(key.to_owned()).or_insert(value);
            }
        }
    }
    let some = |m: serde_json::Map<String, Value>| (!m.is_empty()).then_some(Value::Object(m));
    (some(old_map), some(new_map))
}

/// THE DIRECTORY MOVES WITH A RE-FOUNDING: the community
/// group's state with every `dir` and `xdir` entry for `from` pointed at
/// `to`, or `None` when no entry names `from`. With `admins`, each moved
/// entry's `ra` becomes them: `ra` follows the room's `adm`. A community
/// admin commits it ([`may_override_listing`]).
pub fn move_listing(
    community_meta: &Value,
    from: &str,
    to: &str,
    admins: Option<&[String]>,
) -> Option<Value> {
    let mut map = community_meta.as_object()?.clone();
    let mut moved = false;
    for key in ["dir", "xdir"] {
        let Some(Value::Array(items)) = map.get_mut(key) else {
            continue;
        };
        for e in items.iter_mut() {
            let names = e
                .get("g")
                .and_then(Value::as_str)
                .is_some_and(|g| g.eq_ignore_ascii_case(from));
            if names {
                if let Some(obj) = e.as_object_mut() {
                    obj.insert("g".into(), json!(to.to_ascii_lowercase()));
                    if let Some(ra) = admins.filter(|a| !a.is_empty()) {
                        let mut ra: Vec<String> =
                            ra.iter().map(|a| a.to_ascii_lowercase()).collect();
                        ra.sort();
                        ra.dedup();
                        obj.insert("ra".into(), json!(ra));
                    }
                    moved = true;
                }
            }
        }
    }
    let next = Value::Object(map);
    (moved && ships_readable(&next)).then_some(next)
}

/// The application message key of a DIRECTORY ASK.
pub const DIRECTORY_ASK_KEY: &str = "dra";

/// How long an ask (a directory ask or a group suggestion) lives: 7 days
/// from when it was made, on every client.
pub const ASK_MAX_AGE_SECONDS: u64 = 7 * 86_400;

/// How far ahead of a reader's clock an ask may be dated.
pub const ASK_MAX_AHEAD_SECONDS: u64 = 300;

const ENTRY_VERSION_LABEL: &[u8] = b"peachy directory entry v1";

/// THE VERSION OF A DIRECTORY ENTRY: 22 base64url characters,
/// the first 16 bytes of `SHA-256("peachy directory entry v1" ‖ the entry as
/// compact JSON with its keys sorted)`. A directory ask names the version of
/// the entry it replaces, so an ask made from an older entry never lands on
/// a newer one.
pub fn entry_version(entry: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(ENTRY_VERSION_LABEL);
    // `serde_json`'s map is ordered by key, so this is canonical.
    h.update(entry.to_string().as_bytes());
    let digest = h.finalize();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..16])
}

/// A DIRECTORY ASK as it reads ([`parse_directory_ask`]).
#[derive(Debug, Clone, PartialEq)]
pub struct DirectoryAsk {
    /// The entry asked for.
    pub entry: Value,
    /// For `xdir`, not `dir`.
    pub xdir: bool,
    /// The [`entry_version`] of the entry it replaces; `None` for a new
    /// listing.
    pub version: Option<String>,
    /// A re-pointing: the group whose entry it replaces, where
    /// that is not the entry's own `g` (a community admin following "Update
    /// this group").
    pub from: Option<String>,
    /// When the asker made it (unix seconds).
    pub at: u64,
}

impl DirectoryAsk {
    /// The group whose entry the ask replaces, or lists.
    pub fn target(&self) -> String {
        self.from.clone().unwrap_or_else(|| {
            self.entry
                .get("g")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase()
        })
    }

    /// `{entry, xdir, v, f, at, g}`: `g` the group whose entry it replaces
    /// or lists. A client keeps only the newest ask (by `at`) per sender and
    /// `g`, and re-sends none it superseded.
    pub fn to_json(&self) -> Value {
        json!({
            "entry": self.entry,
            "xdir": self.xdir,
            "v": self.version,
            "f": self.from,
            "at": self.at,
            "g": self.target(),
        })
    }
}

/// The entry for `group` in the community state's `dir` (`xdir` when
/// `xdir`), as listed.
fn listed_entry<'a>(community_meta: &'a Value, group: &str, xdir: bool) -> Option<&'a Value> {
    community_meta
        .get(if xdir { "xdir" } else { "dir" })?
        .as_array()?
        .iter()
        .find(|e| {
            e.get("g")
                .and_then(Value::as_str)
                .is_some_and(|g| g.eq_ignore_ascii_case(group))
        })
}

/// A DIRECTORY ASK: what a member's device sends a
/// governed community group, where only an admin's device commits, instead
/// of committing a directory change: `{"dra": {"e": <entry>, "x": true?,
/// "v": <version>?, "f": <group>?, "at": <unix seconds>}}`. `v` is the
/// [`entry_version`] of the entry it replaces as the asker's copy of the
/// community's state (`community_meta`) lists it: the entry for `from` when
/// given (a re-pointing), else for the entry's own `g`; absent when none is
/// listed (a new listing, which only a community admin asks for). Who asks
/// is the message's sender. `None` for an entry a shipping reader would
/// refuse ([`entry_ships`]).
pub fn encode_directory_ask(
    entry: &Value,
    xdir: bool,
    community_meta: Option<&Value>,
    from: Option<&str>,
    at: u64,
) -> Option<String> {
    if !entry_ships(entry) {
        return None;
    }
    let g = entry.get("g")?.as_str()?.to_ascii_lowercase();
    let from = from
        .map(str::to_ascii_lowercase)
        .filter(|f| *f != g && is_actor(f));
    let target = from.clone().unwrap_or(g);
    let version = community_meta
        .and_then(|m| listed_entry(m, &target, xdir))
        .map(entry_version);
    let mut ask = Map::new();
    ask.insert("e".into(), entry.clone());
    if xdir {
        ask.insert("x".into(), json!(true));
    }
    if let Some(v) = version {
        ask.insert("v".into(), json!(v));
    }
    if let Some(f) = from {
        ask.insert("f".into(), json!(f));
    }
    ask.insert("at".into(), json!(at));
    Some(json!({ DIRECTORY_ASK_KEY: ask }).to_string())
}

/// A directory ask as it reads, or `None` for a message that is not one.
pub fn parse_directory_ask(wire: &str) -> Option<DirectoryAsk> {
    let map = strict_object(wire.as_bytes())?;
    if map.len() != 1 {
        return None;
    }
    let ask = map.get(DIRECTORY_ASK_KEY)?.as_object()?;
    let mut known = 2;
    let xdir = match ask.get("x") {
        None => false,
        Some(Value::Bool(true)) => {
            known += 1;
            true
        }
        Some(_) => return None,
    };
    let version = match ask.get("v") {
        None => None,
        v @ Some(_) if is_key22(v) => {
            known += 1;
            v.and_then(Value::as_str).map(str::to_owned)
        }
        Some(_) => return None,
    };
    let from = match ask.get("f") {
        None => None,
        Some(Value::String(f)) if is_actor(f) => {
            known += 1;
            Some(f.clone())
        }
        Some(_) => return None,
    };
    let at = ask.get("at")?.as_u64()?;
    if ask.len() != known {
        return None;
    }
    let entry = ask.get("e")?.clone();
    if !entry_ships(&entry) {
        return None;
    }
    let g = entry.get("g")?.as_str()?;
    if from.as_deref().is_some_and(|f| f.eq_ignore_ascii_case(g)) {
        return None;
    }
    Some(DirectoryAsk {
        entry,
        xdir,
        version,
        from,
        at,
    })
}

/// The entry keys a room's own admin's directory ask may change:
/// its join key, name and topic. Its `ra`, `g` and everything else move only
/// by a community admin.
const ENTRY_KEYS_A_ROOM_ADMIN_ASKS: [&str; 3] = ["k", "n", "t"];

/// Whether an ask made at `at` is past its life, or dated ahead, at `now`.
fn ask_out_of_date(at: u64, now: u64) -> bool {
    now >= at.saturating_add(ASK_MAX_AGE_SECONDS) || at > now.saturating_add(ASK_MAX_AHEAD_SECONDS)
}

/// AN ADMIN'S DEVICE JUDGES A DIRECTORY ASK (roots door call
/// `judgeDirectoryAsk`): the community group's
/// state with the ask (`wire`, from `sender`) applied, which an admin's
/// device commits as its own change, or `None` when it is refused:
///
/// - an ask older than [`ASK_MAX_AGE_SECONDS`] at `now`, or dated ahead, is
///   refused;
/// - an ask names the version of the entry it replaces ([`entry_version`]),
///   and is refused once that entry moved on: a newer ask for the same
///   entry supersedes it, and nobody's old ask undoes a newer change;
/// - ONLY ADMINS ADD GROUPS: a new listing, and a
///   re-pointing (`f`, following "Update this group"), are taken only from
///   a sender the community group's `adm` names;
/// - a community admin's ask may change anything in the one entry;
/// - a room admin the entry's CURRENT `ra` names may change only its `k`,
///   `n` and `t`: `ra` changes only by a community admin. With
///   `room_meta`, the room's state as the judging device holds it, the
///   sender must still be one of the room's admins: a removed room admin's
///   asks are refused;
/// - nobody else's ask is taken, and none naming a tombstoned group;
/// - never a state a shipping reader refuses ([`ships_readable`]), with its
///   name and topic under the readers' text rules ([`entry_ships`]);
/// - never a state past its form's caps
///   ([`crate::group_meta::fits_its_form`]): without `"dl": true`, at most
///   [`SHIPPING_MAX_DIRECTORY`] entries in 16 KiB, so a new listing asked
///   into a full short-form directory is refused, not committed and failed.
pub fn judge_directory_ask(
    community_meta: &Value,
    wire: &str,
    sender: &str,
    now: u64,
    room_meta: Option<&Value>,
) -> Option<Value> {
    judge_directory_ask_with(community_meta, wire, sender, now, room_meta, false)
}

/// [`judge_directory_ask`], told whether this device writes long topics
/// (`communities.long_topics` on). Off, an ask that sets an entry's topic to
/// one past [`shipping_topic_ok`] is refused, since the committing device
/// would write what the readers before long topics refuse; a topic the entry
/// already carries is kept whatever its length, so a rename beside a long
/// topic another device wrote still goes.
pub fn judge_directory_ask_with(
    community_meta: &Value,
    wire: &str,
    sender: &str,
    now: u64,
    room_meta: Option<&Value>,
    long_topics: bool,
) -> Option<Value> {
    let ask = parse_directory_ask(wire)?;
    if ask_out_of_date(ask.at, now) {
        return None;
    }
    let map = community_meta.as_object()?;
    map.get("cg")?;
    let sender = sender.to_ascii_lowercase();
    let community_admin = admins(community_meta).contains(&sender);
    let key = if ask.xdir { "xdir" } else { "dir" };
    let target = ask.target();
    let g = ask.entry.get("g")?.as_str()?.to_ascii_lowercase();
    let mut items: Vec<Value> = match map.get(key) {
        None => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return None,
    };
    let tombstones = crate::policy::dir_tombstones(map);
    let at = items.iter().position(|e| {
        e.get("g")
            .and_then(Value::as_str)
            .is_some_and(|x| x.eq_ignore_ascii_case(&target))
    });
    let asked_topic = ask.entry.get("t").and_then(Value::as_str);
    let prior_topic = at.and_then(|i| items[i].get("t")).and_then(Value::as_str);
    if !long_topics
        && asked_topic != prior_topic
        && asked_topic.is_some_and(|t| !shipping_topic_ok(t))
    {
        return None;
    }
    match at {
        Some(i) => {
            let current = &items[i];
            if ask.version.as_deref() != Some(entry_version(current).as_str()) {
                return None;
            }
            if !community_admin {
                if ask.from.is_some() || !room_admin_may_ask(current, &ask.entry, &sender) {
                    return None;
                }
                if room_meta.is_some_and(|room| !admins(room).contains(&sender)) {
                    return None;
                }
                // A JOIN KEY CHANGE is taken only where the room's own state
                // says the sender still admins it: a device that does not
                // hold the room leaves it waiting for one that does, so a
                // removed room admin still named in `ra` cannot point the
                // room's joins at an inbox of her own.
                if room_meta.is_none() && current.get("k") != ask.entry.get("k") {
                    return None;
                }
            }
            if ask.from.is_some() && tombstones.contains(&g) {
                return None;
            }
            items[i] = ask.entry;
        }
        None => {
            if !community_admin
                || ask.version.is_some()
                || ask.from.is_some()
                || tombstones.contains(&g)
            {
                return None;
            }
            items.push(ask.entry);
        }
    }
    let next_dir = Value::Array(items);
    if map.get(key) == Some(&next_dir) {
        return None;
    }
    let mut next = map.clone();
    next.insert(key.into(), next_dir);
    let next = Value::Object(next);
    (ships_readable(&next) && crate::group_meta::fits_its_form(&next)).then_some(next)
}

/// Whether `next` is `prior` (one directory entry) with only its `k`, `n`
/// and `t` changed, by a `sender` its `ra` names.
fn room_admin_may_ask(prior: &Value, next: &Value, sender: &str) -> bool {
    let (Some(p), Some(n)) = (prior.as_object(), next.as_object()) else {
        return false;
    };
    crate::policy::entry_admins(prior).is_some_and(|ra| ra.iter().any(|a| a == sender))
        && p.keys()
            .chain(n.keys())
            .filter(|key| !ENTRY_KEYS_A_ROOM_ADMIN_ASKS.contains(&key.as_str()))
            .all(|key| p.get(key) == n.get(key))
}

/// Two directory entries alike but for the order of `ra`.
fn same_entry(a: &Value, b: &Value) -> bool {
    let norm = |v: &Value| {
        let mut v = v.clone();
        if let Some(Value::Array(ra)) = v.get_mut("ra") {
            ra.sort_by(|x, y| x.as_str().cmp(&y.as_str()));
        }
        v
    };
    norm(a) == norm(b)
}

/// WHERE A DIRECTORY ASK STANDS (roots door call `directoryAskStatus`), as the
/// asker's own device reads it from its copy of the
/// community's state: `"landed"` (the directory lists the entry asked for,
/// `ra` in any order), `"waiting"` (an admin's device would take it:
/// re-send it, "Waiting for an admin of <community>."), `"expired"` (past
/// [`ASK_MAX_AGE_SECONDS`]: stop), or `"refused"` (no admin's device would
/// take it, or a newer change superseded it: stop at once and say
/// "<Community> didn't list <group>."). The same judge as
/// [`judge_directory_ask`], so the asker and the admins agree.
pub fn directory_ask_status(
    community_meta: &Value,
    wire: &str,
    sender: &str,
    now: u64,
    room_meta: Option<&Value>,
) -> &'static str {
    directory_ask_status_with(community_meta, wire, sender, now, room_meta, false)
}

/// [`directory_ask_status`], judged as [`judge_directory_ask_with`] with
/// `long_topics`.
pub fn directory_ask_status_with(
    community_meta: &Value,
    wire: &str,
    sender: &str,
    now: u64,
    room_meta: Option<&Value>,
    long_topics: bool,
) -> &'static str {
    let Some(ask) = parse_directory_ask(wire) else {
        return "refused";
    };
    let g = ask
        .entry
        .get("g")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if listed_entry(community_meta, &g, ask.xdir).is_some_and(|e| same_entry(e, &ask.entry)) {
        return "landed";
    }
    if ask_out_of_date(ask.at, now) {
        return "expired";
    }
    if judge_directory_ask_with(community_meta, wire, sender, now, room_meta, long_topics).is_some()
    {
        "waiting"
    } else {
        "refused"
    }
}

/// The application message key of a GROUP SUGGESTION.
pub const SUGGESTION_ASK_KEY: &str = "sga";

/// The application message key of a suggestion's CLOSE.
pub const SUGGESTION_CLOSE_KEY: &str = "sgc";

/// The most suggestions one member has pending in a community.
pub const MAX_PENDING_SUGGESTIONS: usize = 3;

/// How often a pending suggestion is re-sent to the same admins:
/// at most once a day, and at once when the admin set changes.
pub const SUGGESTION_RESEND_SECONDS: u64 = 86_400;

/// A GROUP SUGGESTION: what a plain member sends a
/// community's admins instead of founding a listed group, `{"sga": {"i":
/// <id>, "n": <name>, "t": <topic>?, "at": <unix seconds>}}`, addressed
/// only to the devices of the community group's admins
/// ([`suggestion_due`]). `i` is 16 random bytes, 22 base64url characters,
/// which the suggestion's close names; a re-send is the same message. Only
/// community admins add a community's groups; an admin's approval is their
/// own Add group, founded governed with this name and topic, with the
/// suggester seated as its admin. Who suggests is the message's sender.
/// `None` for a name or topic the shipping readers' text rules refuse
/// ([`name_ok`], not blank; [`topic_ok`], no line breaks), or an id that is
/// not 22 base64url characters.
pub fn encode_suggestion_ask(id: &str, name: &str, topic: Option<&str>, at: u64) -> Option<String> {
    let mut ask = Map::new();
    ask.insert("i".into(), json!(id));
    ask.insert("n".into(), json!(name));
    if let Some(t) = topic.filter(|t| !t.is_empty()) {
        ask.insert("t".into(), json!(t));
    }
    ask.insert("at".into(), json!(at));
    let wire = json!({ SUGGESTION_ASK_KEY: ask }).to_string();
    parse_suggestion_ask(&wire).map(|_| wire)
}

/// A new suggestion id: 16 random bytes, 22 base64url characters.
pub fn new_suggestion_id() -> crate::error::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| crate::error::Error::invalid("no randomness for a suggestion id"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// The `{i, n, t?, at}` a group suggestion carries, or `None` for a message
/// that is not one or whose name or topic the text rules refuse
/// ([`encode_suggestion_ask`]).
pub fn parse_suggestion_ask(wire: &str) -> Option<Value> {
    let map = strict_object(wire.as_bytes())?;
    if map.len() != 1 {
        return None;
    }
    let ask = map.get(SUGGESTION_ASK_KEY)?.as_object()?;
    let i = ask.get("i").filter(|v| is_key22(Some(v)))?.as_str()?;
    let n = ask.get("n")?.as_str()?;
    if n.trim().is_empty() || !name_ok(n) {
        return None;
    }
    let at = ask.get("at")?.as_u64()?;
    let t = match ask.get("t") {
        None => None,
        Some(v) => {
            let t = v.as_str()?;
            if t.is_empty() || !topic_ok(t) {
                return None;
            }
            Some(t)
        }
    };
    if ask.len() != 3 + usize::from(t.is_some()) {
        return None;
    }
    let mut out = Map::new();
    out.insert("i".into(), json!(i));
    out.insert("n".into(), json!(n));
    if let Some(t) = t {
        out.insert("t".into(), json!(t));
    }
    out.insert("at".into(), json!(at));
    Some(Value::Object(out))
}

/// AN ADMIN'S DEVICE TAKES A SUGGESTION (roots door call `takeSuggestion`): the
/// suggestion's `{i, n, t?, at, s}` (`s` the sender), to keep
/// and show until it is closed or lapses, or `None` when it is dropped on
/// receipt and never shown: not a suggestion; past [`ASK_MAX_AGE_SECONDS`]
/// or dated ahead; from someone no longer seated in the community's group
/// (`seated` false); or from a member who already has
/// [`MAX_PENDING_SUGGESTIONS`] other suggestions pending here (`pending`,
/// counting none with this one's id).
pub fn take_suggestion(
    wire: &str,
    sender: &str,
    seated: bool,
    pending: usize,
    now: u64,
) -> Option<Value> {
    let mut read = parse_suggestion_ask(wire)?;
    let at = read.get("at")?.as_u64()?;
    if !seated || pending >= MAX_PENDING_SUGGESTIONS || ask_out_of_date(at, now) {
        return None;
    }
    let sender = sender.to_ascii_lowercase();
    if !is_actor(&sender) {
        return None;
    }
    read.as_object_mut()?.insert("s".into(), json!(sender));
    Some(read)
}

/// WHEN A PENDING SUGGESTION GOES OUT (roots door call `suggestionDue`), on the
/// suggester's device: `{send, to, expired}`. `to` is the
/// community group's admins (`community_meta`'s `adm`), the only accounts
/// whose devices the suggestion is addressed to. It is sent when it never
/// was (`last_sent_at` `None`), when the admins differ from the ones it last
/// went to (`sent_to`), and otherwise at most once every
/// [`SUGGESTION_RESEND_SECONDS`]; never once it is [`ASK_MAX_AGE_SECONDS`]
/// old (`at`, when it was made), when it lapses (`expired`).
pub fn suggestion_due(
    at: u64,
    last_sent_at: Option<u64>,
    sent_to: &[String],
    community_meta: &Value,
    now: u64,
) -> Value {
    let mut to = admins(community_meta);
    to.sort();
    to.dedup();
    let expired = now >= at.saturating_add(ASK_MAX_AGE_SECONDS);
    let mut before: Vec<String> = sent_to.iter().map(|a| a.to_ascii_lowercase()).collect();
    before.sort();
    before.dedup();
    let send = !expired
        && !to.is_empty()
        && match last_sent_at {
            None => true,
            Some(last) => before != to || now >= last.saturating_add(SUGGESTION_RESEND_SECONDS),
        };
    json!({ "send": send, "to": to, "expired": expired })
}

/// A SUGGESTION'S CLOSE (calls 115a and 125): what an admin's device sends
/// when the admin approves or dismisses a suggestion, `{"sgc": {"i": <the
/// suggestion's id>, "s": <the suggester>, "d": "approved"|"declined", "g":
/// <the group founded>?}}`, `g` exactly when approved. Addressed to the
/// suggester and the community's other admins (`to`: the community group's
/// `adm` and the suggester, less `me`): it closes the suggestion on every
/// admin's device and the suggester's ("<Admin> declined your
/// suggestion."). `None` for a malformed id, suggester or group.
pub fn encode_suggestion_close(
    id: &str,
    suggester: &str,
    approved: bool,
    group: Option<&str>,
) -> Option<String> {
    let mut close = Map::new();
    close.insert("i".into(), json!(id));
    close.insert("s".into(), json!(suggester.to_ascii_lowercase()));
    close.insert(
        "d".into(),
        json!(if approved { "approved" } else { "declined" }),
    );
    if let Some(g) = group {
        close.insert("g".into(), json!(g.to_ascii_lowercase()));
    }
    let wire = json!({ SUGGESTION_CLOSE_KEY: close }).to_string();
    let read = parse_suggestion_close_wire(&wire)?;
    (read.get("d").and_then(Value::as_str) == Some(if approved { "approved" } else { "declined" }))
        .then_some(wire)
}

/// Who a suggestion's close goes to: the community group's admins, the
/// suggester and `me`, the closer, sorted. The closer stays in: its own
/// other devices close the suggestion too. The client sends to every device
/// of these people but the one sending.
pub fn suggestion_close_to(community_meta: &Value, suggester: &str, me: &str) -> Vec<String> {
    let mut to = admins(community_meta);
    to.push(suggester.to_ascii_lowercase());
    to.push(me.to_ascii_lowercase());
    to.sort();
    to.dedup();
    to
}

fn parse_suggestion_close_wire(wire: &str) -> Option<Value> {
    let map = strict_object(wire.as_bytes())?;
    if map.len() != 1 {
        return None;
    }
    let close = map.get(SUGGESTION_CLOSE_KEY)?.as_object()?;
    let i = close.get("i").filter(|v| is_key22(Some(v)))?.as_str()?;
    let s = close.get("s")?.as_str().filter(|s| is_actor(s))?;
    let d = close.get("d")?.as_str()?;
    let g = match (d, close.get("g")) {
        ("approved", Some(Value::String(g))) if is_actor(g) => Some(g.as_str()),
        ("declined", None) => None,
        _ => return None,
    };
    if close.len() != 3 + usize::from(g.is_some()) {
        return None;
    }
    let mut out = Map::new();
    out.insert("i".into(), json!(i));
    out.insert("s".into(), json!(s));
    out.insert("d".into(), json!(d));
    if let Some(g) = g {
        out.insert("g".into(), json!(g));
    }
    Some(Value::Object(out))
}

/// A SUGGESTION'S CLOSE AS A DEVICE TAKES IT (roots door call
/// `parseSuggestionClose`): `{i, s, d, g?, by}` (`by` the sender),
/// or `None` for a message that is not one, or whose sender is not an admin
/// of the community group (`community_meta`'s `adm`): only an admin closes
/// a suggestion. Every admin device marks the suggestion `i` from `s`
/// answered; the suggester's device shows "<by> declined your suggestion."
/// or follows the approval into `g`.
pub fn parse_suggestion_close(wire: &str, sender: &str, community_meta: &Value) -> Option<Value> {
    let mut read = parse_suggestion_close_wire(wire)?;
    let sender = sender.to_ascii_lowercase();
    if !admins(community_meta).contains(&sender) {
        return None;
    }
    read.as_object_mut()?.insert("by".into(), json!(sender));
    Some(read)
}
/// WHETHER A LISTING'S MOVE HAS LANDED (roots door call `listingMoved`): the
/// community group's state lists `group` under the join key
/// `k`. A room admin's Reset closes the old listing inbox only once it does:
/// before, every joiner still asks there.
pub fn listing_moved(community_meta: Option<&Value>, group: &str, k: &str) -> bool {
    owned_entries(community_meta, group)
        .iter()
        .any(|e| e.get("k").and_then(Value::as_str) == Some(k))
}

/// A COMMUNITY ADMIN TAKES A GROUP OUT OF ITS DIRECTORY: the
/// community group's state with every `dir` and `xdir` entry for `group`
/// removed and `group` kept as a tombstone in `dto` (at most
/// [`crate::policy::MAX_DIR_TOMBSTONES`], oldest dropped first), so no
/// holder's device lists it again ([`may_relist`]). `None` when no entry
/// names it. Only an admin of the community group commits it.
pub fn unlist(community_meta: &Value, group: &str) -> Option<Value> {
    let mut map = community_meta.as_object()?.clone();
    let group = group.to_ascii_lowercase();
    let mut removed = false;
    for key in ["dir", "xdir"] {
        let Some(Value::Array(items)) = map.get_mut(key) else {
            continue;
        };
        let before = items.len();
        items.retain(|e| {
            !e.get("g")
                .and_then(Value::as_str)
                .is_some_and(|g| g.eq_ignore_ascii_case(&group))
        });
        removed |= items.len() != before;
    }
    if !removed {
        return None;
    }
    let mut tombs = crate::policy::dir_tombstones(&map);
    tombs.retain(|g| g != &group);
    tombs.push(group);
    let over = tombs
        .len()
        .saturating_sub(crate::policy::MAX_DIR_TOMBSTONES);
    tombs.drain(..over);
    map.insert(crate::policy::DIR_TOMBSTONES_KEY.into(), json!(tombs));
    Some(Value::Object(map))
}

/// WHETHER A HOLDER LISTS A ROOM AGAIN: a group
/// this device holds that claims the community and that the directory does
/// not list is put back only when no community admin removed it (`dto`)
/// and it has no successor this device honors (`succeeded`). Every relist
/// pass asks this.
pub fn may_relist(community_meta: Option<&Value>, group: &str, succeeded: bool) -> bool {
    let group = group.to_ascii_lowercase();
    let tombstoned = community_meta
        .and_then(Value::as_object)
        .is_some_and(|m| crate::policy::dir_tombstones(m).contains(&group));
    !succeeded && !tombstoned && !directory_lists(community_meta, &group)
}

/// THE RE-ADD BAR: the id of a live `rm` order this
/// device took that would remove `actor` from `group` again, so a group
/// admin's re-add would be undone by the next carry. `None` when no live
/// order names them there, or a later `unban` (by when this device took
/// it) cancelled it. A client refuses the re-add and says why, unless its
/// person is a community admin, whose device sends the `unban` first.
/// `held` lists the `rm` and `unban` orders this device took, in the order
/// it took them.
pub fn readd_blocked(held: &[Order], group: &str, actor: &str, now: u64) -> Option<String> {
    standing_removal(held, group, actor, Some(now))
}

/// THE REMOVED MARK: the id of an `rm` order this device took
/// that names `actor` in `group` and that no `unban` taken after it lifted,
/// however old: the mark follows the ban and never lapses on its own. A
/// client draws "An admin removed you" while this answers, until its person
/// is re-added. `held` as for [`readd_blocked`].
pub fn banned_by_orders(held: &[Order], group: &str, actor: &str) -> Option<String> {
    standing_removal(held, group, actor, None)
}

/// An `rm` in `held` naming `actor` in `group` that no later `unban` lifted,
/// live at `now` when given.
fn standing_removal(held: &[Order], group: &str, actor: &str, now: Option<u64>) -> Option<String> {
    let group = group.to_ascii_lowercase();
    let actor = actor.to_ascii_lowercase();
    held.iter().enumerate().find_map(|(place, h)| {
        let OrderKind::Remove(people) = &h.kind else {
            return None;
        };
        let live = now.is_none_or(|now| h.at.saturating_add(ORDER_MAX_AGE_SECONDS) >= now);
        (live
            && reaches(h, &group)
            && people.contains(&actor)
            && !unbanned_after(held, &group, place).contains(&actor))
        .then(|| h.o.clone())
    })
}

/// [`order_refusal`]'s answer for a `join` order asking for approval in a
/// group everyone in the community joins.
pub const REFUSED_AUTO_JOIN: &str = "auto-join";

/// THE SEND RULE: why this device must not send `order`, or `None` to send
/// it. `community_meta` is the community group's own state as this device
/// reads it (`None`: unread, and nothing in it refuses). One refusal today
/// ([`REFUSED_AUTO_JOIN`]): approval and "Groups everyone joins" exclude each
/// other (docs/sealed-messages.md §Admin orders), so a `join`
/// order to `adm` for a group the community's `dir` marks `au` is never sent.
/// Turning approval off always goes, so an admin can undo approval found on
/// in such a group. Only `dir` says `au`; an `xdir` entry never does.
///
/// Refused only here, at the send: a device CARRYING such an order from
/// another sender applies it like any `join` order ([`carry_order`] logs
/// it), so every device reads the same state.
pub fn order_refusal(community_meta: Option<&Value>, order: &Order) -> Option<&'static str> {
    let OrderKind::Join(to, _) = &order.kind else {
        return None;
    };
    if to != "adm" {
        return None;
    }
    let group = order.g.as_deref()?;
    marks_auto_join(community_meta, group).then_some(REFUSED_AUTO_JOIN)
}

/// Whether the community group's `dir` marks `group` `au` (the literal
/// `true`, as every client reads it).
fn marks_auto_join(community_meta: Option<&Value>, group: &str) -> bool {
    community_meta
        .and_then(|m| m.get("dir"))
        .and_then(Value::as_array)
        .is_some_and(|dir| {
            dir.iter().any(|e| {
                e.get("g")
                    .and_then(Value::as_str)
                    .is_some_and(|g| g.eq_ignore_ascii_case(group))
                    && e.get("au") == Some(&Value::Bool(true))
            })
        })
}

/// What a device does about a taken order in one group: drop (the order is
/// void there), leave, or carry it out with the commit's shape. Checked in
/// the fixture's order: other group, not held, not owned here
/// ([`under_community`]: the group governed, its own `cm` or `lst.c` naming
/// the community, AND the community group's directory listing it), lapsed, then the kind's own rule, judged as the
/// core would judge this device's commit. An `order-done` decides nothing
/// here: whether the change is made is read from the group's state and tree, so
/// a forged one stops no carrier.
pub fn carry_order(order: &Order, t: &CarryTarget<'_>) -> Carry {
    let group = t.group.to_ascii_lowercase();
    if let Some(g) = &order.g {
        if *g != group {
            return Carry::no("drop", "other-group");
        }
    }
    let Some(meta) = t.meta else {
        return Carry::no("leave", "not-held");
    };
    let Some(map) = meta.as_object() else {
        return Carry::no("leave", "not-held");
    };
    // UNDER THE COMMUNITY ONLY IF GOVERNED AND LISTED:
    // an ungoverned group's `cm` or `lst` is anybody's to write.
    if !under_community(t.community, t.community_meta, &group, Some(meta)) {
        return Carry::no("drop", "not-owned");
    }
    if order.at.saturating_add(ORDER_MAX_AGE_SECONDS) < t.now {
        return Carry::no("leave", "lapsed");
    }
    let me = t.me.to_ascii_lowercase();
    let is_admin = admins(meta).contains(&me);
    let pol = Rules::of(map);
    let meta_ok = pol.meta_any || is_admin;
    let mut next = map.clone();
    let carry = |next: Map<String, Value>, remove: Vec<String>, changed: bool| Carry {
        verdict: "carry",
        why: "carry",
        remove,
        meta: changed.then_some(Value::Object(next)),
    };

    match &order.kind {
        OrderKind::Remove(people) => {
            // Unban cancels the live removal: a person a later
            // `unban` names for this group is neither removed nor banned.
            let lifted = unbanned_after(t.held, &group, taken_at(t.held, order));
            let mine: Vec<&String> = people.iter().filter(|p| **p != me).collect();
            let targets: Vec<&String> = mine
                .iter()
                .copied()
                .filter(|p| !lifted.contains(p))
                .collect();
            if targets.is_empty() {
                let why = if mine.is_empty() {
                    "cannot"
                } else {
                    "unbanned"
                };
                return Carry::no("leave", why);
            }
            let mut remove: Vec<String> = targets
                .iter()
                .filter(|p| t.members.iter().any(|m| m.eq_ignore_ascii_case(p)))
                .map(|p| (*p).clone())
                .collect();
            remove.sort();
            remove.dedup();
            if !remove.is_empty() && !(pol.rm_any || is_admin) {
                return Carry::no("leave", "cannot");
            }
            // The last admin chooses a successor: a removal that
            // would leave no admin with a leaf in the group is refused.
            let seated_admins = |out: &[String]| {
                admins(meta)
                    .into_iter()
                    .filter(|a| t.members.iter().any(|m| m.eq_ignore_ascii_case(a)))
                    .filter(|a| !out.contains(a))
                    .count()
            };
            if seated_admins(&[]) > 0 && seated_admins(&remove) == 0 {
                return Carry::no("leave", "last-admin");
            }
            // Only admins remove an admin in a governed group, so
            // a plain member's device leaves an order against one to an
            // admin's device.
            let group_admins = admins(meta);
            if !is_admin
                && remove
                    .iter()
                    .any(|p| group_admins.iter().any(|a| a.eq_ignore_ascii_case(p)))
            {
                return Carry::no("leave", "cannot");
            }
            let mut banned = false;
            if is_admin {
                if let Some(mut bans) = bans_of(map) {
                    let room = MAX_BANNED.saturating_sub(bans.len());
                    let add: Vec<String> = targets
                        .iter()
                        .filter(|p| !bans.contains(p))
                        .map(|p| (*p).clone())
                        .take(room)
                        .collect();
                    if !add.is_empty() {
                        bans.extend(add);
                        next.insert("ban".into(), json!(bans));
                        banned = true;
                    }
                }
            }
            if remove.is_empty() && !banned {
                return Carry::no("leave", "in-place");
            }
            carry(next, remove, banned)
        }
        OrderKind::Post(to) => {
            if pol.post == *to {
                return Carry::no("leave", "in-place");
            }
            if !is_admin {
                return Carry::no("leave", "cannot");
            }
            set_pol(&mut next, "post", to);
            carry(next, Vec::new(), true)
        }
        OrderKind::Join(to, wj) => {
            let listed = (map.get("cm").is_some()
                && map.get("jk").and_then(Value::as_str).is_some())
                || map.get("lst").map(Value::is_object) == Some(true);
            if !listed {
                return Carry::no("leave", "not-listed");
            }
            let pol_change = pol.join != *to;
            let current_wj = map.get("wj").and_then(Value::as_str);
            let wj_change = match wj.as_deref() {
                None => false,
                Some("") => map.contains_key("wj"),
                Some(w) => current_wj != Some(w),
            };
            if !pol_change && !wj_change {
                return Carry::no("leave", "in-place");
            }
            if (pol_change && !is_admin) || (wj_change && !meta_ok) {
                return Carry::no("leave", "cannot");
            }
            if pol_change {
                // Carried as every device carries it, so no two devices
                // disagree on the state; the send rule ([`order_refusal`])
                // keeps this device from sending one. The marker is a debug
                // log of one arriving.
                if order_refusal(t.community_meta, order).is_some() {
                    log::warn!(
                        "peachy-mls: carrying a join order asking for approval in a group everyone joins (au)"
                    );
                }
                set_pol(&mut next, "join", to);
            }
            if wj_change {
                match wj.as_deref() {
                    Some("") => {
                        next.remove("wj");
                    }
                    Some(w) => {
                        next.insert("wj".into(), json!(w));
                    }
                    None => {}
                }
            }
            carry(next, Vec::new(), true)
        }
        OrderKind::Name(n) => {
            if map.get("n").and_then(Value::as_str) == Some(n.as_str()) {
                return Carry::no("leave", "in-place");
            }
            if !meta_ok {
                return Carry::no("leave", "cannot");
            }
            next.insert("n".into(), json!(n));
            carry(next, Vec::new(), true)
        }
        OrderKind::Unshare(c) => {
            let sh = map.get("sh").and_then(Value::as_array);
            let names_c = |e: &Value| {
                e.get("c")
                    .and_then(Value::as_str)
                    .is_some_and(|x| x.eq_ignore_ascii_case(c))
            };
            let Some(sh) = sh.filter(|sh| sh.iter().any(names_c)) else {
                return Carry::no("leave", "in-place");
            };
            if !meta_ok {
                return Carry::no("leave", "cannot");
            }
            let kept: Vec<Value> = sh.iter().filter(|e| !names_c(e)).cloned().collect();
            if kept.is_empty() {
                next.remove("sh");
            } else {
                next.insert("sh".into(), Value::Array(kept));
            }
            carry(next, Vec::new(), true)
        }
        OrderKind::Unban(people) => {
            let Some(bans) = bans_of(map) else {
                return Carry::no("leave", "cannot");
            };
            if !bans.iter().any(|b| people.contains(b)) {
                return Carry::no("leave", "in-place");
            }
            // Only a ban an earlier `rm` set: a ban the group's
            // own admins set is theirs to lift.
            let ordered = order_banned_before(t.held, &group, taken_at(t.held, order));
            let lift: Vec<&String> = people
                .iter()
                .filter(|p| bans.contains(p) && ordered.contains(p))
                .collect();
            if lift.is_empty() {
                return Carry::no("leave", "not-ordered");
            }
            if !is_admin {
                return Carry::no("leave", "cannot");
            }
            let kept: Vec<String> = bans.into_iter().filter(|b| !lift.contains(&b)).collect();
            if kept.is_empty() {
                next.remove("ban");
            } else {
                next.insert("ban".into(), json!(kept));
            }
            carry(next, Vec::new(), true)
        }
    }
}

// ---- the group's state, as these rules read it ------------------------------

/// Whether the community group's state lists `group` as one the community
/// owns: a `dir` entry, or an `xdir` entry without `o` (brought in, not
/// shared in). An unread state lists nothing.
fn directory_lists(community_meta: Option<&Value>, group: &str) -> bool {
    !owned_entries(community_meta, group).is_empty()
}

/// The entries of the community group's state that list `group` as one the
/// community owns ([`directory_lists`]).
fn owned_entries<'a>(community_meta: Option<&'a Value>, group: &str) -> Vec<&'a Value> {
    let Some(meta) = community_meta.and_then(Value::as_object) else {
        return Vec::new();
    };
    let names = |e: &&Value| {
        e.get("g")
            .and_then(Value::as_str)
            .is_some_and(|g| g.eq_ignore_ascii_case(group))
    };
    let dir = meta
        .get("dir")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let xdir = meta
        .get("xdir")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|e| e.get("o").and_then(Value::as_str).is_none_or(str::is_empty));
    dir.chain(xdir).filter(names).collect()
}

/// `adm`, lowercase: empty when absent or unreadable (nobody is an admin).
pub(crate) fn admins(meta: &Value) -> Vec<String> {
    match meta.get("adm") {
        Some(Value::Array(items)) if !items.is_empty() && items.len() <= MAX_ADMINS => {
            let mut out = Vec::with_capacity(items.len());
            for v in items {
                match v.as_str().filter(|s| is_actor(s)) {
                    Some(s) if !out.iter().any(|o: &String| o == s) => out.push(s.to_owned()),
                    _ => return Vec::new(),
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn bans_of(map: &Map<String, Value>) -> Option<Vec<String>> {
    match map.get("ban") {
        None => Some(Vec::new()),
        Some(Value::Array(items)) if items.len() <= MAX_BANNED => items
            .iter()
            .map(|v| v.as_str().filter(|s| is_actor(s)).map(str::to_owned))
            .collect(),
        Some(_) => None,
    }
}

/// The `pol` rules a carrying device needs, failing closed as the core does:
/// an unreadable `pol` makes every rule the admins'.
pub(crate) struct Rules {
    pub(crate) rm_any: bool,
    pub(crate) meta_any: bool,
    /// The effective `pol.post` and `pol.join`: absent or `"any"` is `"any"`,
    /// anything else `"adm"`.
    post: String,
    join: String,
}

impl Rules {
    pub(crate) fn of(map: &Map<String, Value>) -> Self {
        let effective = |v: Option<&Value>| match v {
            None => "any".to_owned(),
            Some(Value::String(s)) if s == "any" => "any".to_owned(),
            Some(_) => "adm".to_owned(),
        };
        match map.get("pol") {
            None => Rules {
                rm_any: false,
                meta_any: true,
                post: "any".into(),
                join: "any".into(),
            },
            Some(Value::Object(pol)) => {
                let any = |key: &str, default: bool| match pol.get(key) {
                    None => default,
                    Some(Value::String(s)) if s == "any" => true,
                    Some(Value::String(s)) if s == "adm" => false,
                    Some(_) => false,
                };
                Rules {
                    rm_any: any("rm", false),
                    meta_any: any("meta", true),
                    post: effective(pol.get("post")),
                    join: effective(pol.get("join")),
                }
            }
            Some(_) => Rules {
                rm_any: false,
                meta_any: false,
                post: "adm".into(),
                join: "adm".into(),
            },
        }
    }
}

fn set_pol(next: &mut Map<String, Value>, key: &str, value: &str) {
    let mut pol = match next.get("pol") {
        Some(Value::Object(p)) => p.clone(),
        _ => Map::new(),
    };
    pol.insert(key.into(), json!(value));
    next.insert("pol".into(), Value::Object(pol));
}

// ---- small readers --------------------------------------------------------

/// A strict JSON object: no duplicate key at any depth.
pub(crate) fn strict_object(bytes: &[u8]) -> Option<Map<String, Value>> {
    serde_json::from_slice::<crate::policy::NoDuplicateKeys>(bytes).ok()?;
    match serde_json::from_slice::<Value>(bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// 16 bytes as 22 unpadded base64url characters, canonical.
pub(crate) fn is_order_id(s: &str) -> bool {
    s.len() == 22
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .is_ok_and(|b| b.len() == 16)
}

/// A UUID in either case, lowercased.
fn uuid(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    is_actor(&lower).then_some(lower)
}

/// A lowercase hyphenated UUID.
pub(crate) fn is_actor(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

fn rule(v: &Value) -> Option<String> {
    match v.as_str()? {
        s @ ("any" | "adm") => Some(s.to_owned()),
        _ => None,
    }
}

/// The name rule's character bans (shipping readers' `groupNameIsSafe` and
/// `topicIsSafe`), with its caps; `newline` lets U+000A through, as `wj`
/// does.
fn text_ok(s: &str, max_scalars: usize, max_bytes: usize, newline: bool) -> bool {
    if s.len() > max_bytes || s.chars().count() > max_scalars {
        return false;
    }
    s.chars().all(|ch| {
        let c = ch as u32;
        if newline && c == 0x0a {
            return true;
        }
        !(c <= 0x1f
            || (0x7f..=0x9f).contains(&c)
            || c == 0x200e
            || c == 0x200f
            || (0x202a..=0x202e).contains(&c)
            || (0x2066..=0x2069).contains(&c)
            || c == 0x00ad
            || c == 0x180e
            || c == 0x200b
            || c == 0x200c
            || (0x2060..=0x2064).contains(&c)
            || c == 0xfeff
            || c == 0x115f
            || c == 0x1160
            || c == 0x3164
            || c == 0x2800
            || (0xe0000..=0xe007f).contains(&c))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_order_round_trips() {
        let o = Order {
            o: "AAECAwQFBgcICQoLDA0ODw".into(),
            at: 1,
            g: None,
            kind: OrderKind::Remove(vec!["44444444-4444-4444-8444-444444444444".into()]),
        };
        assert_eq!(parse_order(o.encode().as_bytes()), Some(o));
    }

    #[test]
    fn a_kind_that_would_add_never_parses() {
        let w = r#"{"peachy":"order","v":1,"o":"AAECAwQFBgcICQoLDA0ODw","at":1,"g":"*","k":"add","p":["44444444-4444-4444-8444-444444444444"]}"#;
        assert_eq!(parse_order(w.as_bytes()), None);
    }

    /// A community's directory reads up to 200 entries, and a judged ask
    /// grows it past 40 only in the long form (`"dl": true`).
    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_directory_grows_past_forty_only_in_the_long_form() {
        let admin = "aaaaaaaa-0000-4000-8000-000000000000";
        let entry = |i: usize| json!({"g": format!("00000000-0000-4000-8000-{i:012}"), "n": format!("Room {i}"), "k": "AAAAAAAAAAAAAAAAAAAAAA"});
        let state = |n: usize, dl: bool| {
            let mut v = json!({
                "v": 1, "n": "c", "cg": "cccccccc-0000-4000-8000-000000000000",
                "adm": [admin], "pol": {"meta": "adm"},
                "dir": (0..n).map(entry).collect::<Vec<_>>(),
            });
            if dl {
                v["dl"] = json!(true);
            }
            v
        };
        assert!(ships_readable(&state(MAX_DIRECTORY, false)));
        assert!(!ships_readable(&state(MAX_DIRECTORY + 1, true)));
        let now = 1_789_516_800;
        let ask =
            |meta: &Value| encode_directory_ask(&entry(999), false, Some(meta), None, now).unwrap();
        let short = state(SHIPPING_MAX_DIRECTORY, false);
        assert_eq!(
            judge_directory_ask(&short, &ask(&short), admin, now, None),
            None
        );
        let short = state(SHIPPING_MAX_DIRECTORY - 1, false);
        assert!(judge_directory_ask(&short, &ask(&short), admin, now, None).is_some());
        let long = state(SHIPPING_MAX_DIRECTORY, true);
        let next = judge_directory_ask(&long, &ask(&long), admin, now, None).unwrap();
        assert_eq!(
            next["dir"].as_array().unwrap().len(),
            SHIPPING_MAX_DIRECTORY + 1
        );
        let full = state(MAX_DIRECTORY, true);
        assert_eq!(
            judge_directory_ask(&full, &ask(&full), admin, now, None),
            None
        );
    }
}

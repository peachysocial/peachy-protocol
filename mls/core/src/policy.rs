// SPDX-License-Identifier: MIT
//! Who may change what in a member-rostered group: admins and a small policy,
//! carried in the group's own state (docs/sealed-messages.md §The
//! group's own state; docs/mls-core.md §The group's policy).
//!
//! The server cannot read the group's state, so outside a governed group's
//! stamps it cannot refuse a non-admin's removal. Every member's device
//! refuses it instead,
//! before merging, with this one function — so four clients cannot disagree
//! about it (`mls/fixtures/rosters.json`, replayed through the fixture door in
//! every language).
//!
//! ## What the group state says
//!
//! Three optional keys of the `peachy_group_meta` JSON
//! (`mls/fixtures/formats/group-meta.json`):
//!
//! - `adm`: the actor ids of the group's admins. Every DM and private group a
//!   current client founds carries one. A group whose meta names no `adm`, or
//!   one that does not read, has NO ADMIN: nobody may do what the rule below
//!   gives admins alone (see "A group whose state names no policy"). A group
//!   with no meta at all (a call link's group, whose membership the link
//!   decides) is not judged.
//! - `pol`: `{"add": "any"|"adm", "meta": "any"|"adm", "acp": "any"|"adm",
//!   "rm": "any"|"adm"}`. Absent keys take the defaults: adds and
//!   name/topic/photo by anybody, the `acp` flag by admins — by anybody in a
//!   DM — and removing somebody else by admins. `rm: "any"` lets any
//!   member's device remove somebody else, for a group whose membership is
//!   decided outside it; honest clients then remove only someone who left
//!   there, and offer the Remove control to admins alone.
//! - `dm`: `true` for a two-person conversation (or a note to self).
//! - `lk`: the GROUP LINK (docs/sealed-messages.md), `{"k": <join key>, "r":
//!   <reader key>, "a": "any"|"adm"|"off"}` — who may join by the link
//!   (anyone, with admin approval, nobody). `k` is in the link; `r`
//!   never leaves the group, and is what reads and clears the link's inbox.
//!   Both are 16-byte keys as 22 base64url characters, and differ. Turning
//!   the link off keeps its keys, so turning it back on brings the same link
//!   back.
//! - `ban`: the actor ids (lowercase UUIDs, no duplicates) banned from
//!   joining by the link, oldest first, at most [`MAX_BANNED`]. An empty
//!   list and no list are the same state.
//!
//! ## The rule
//!
//! For a commit by `sender` in a group that carries a meta:
//!
//! - An UNIDENTIFIED sender (`""`: the caller could not name the actor, or
//!   the sender's leaf has lapsed on the tree clock) is nobody: never an
//!   admin, and no added or removed leaf is its own. It may still do what
//!   anybody may.
//! - A Remove of a leaf whose same SEAT the same commit re-adds is a RESEAT
//!   (`replace_member`): allowed to anybody, and neither half is judged again.
//!   The same seat is the same actor, the same device and the same account
//!   identity key. A Remove of one device's leaf with an Add of another
//!   device of that person, or of a leaf under another account key, is no
//!   reseat: both halves are judged on their own, so a member who may not
//!   remove somebody cannot swap that person's device for another device.
//!   The same device id under another DEVICE (signature) key is still a
//!   reseat to this policy; the adder refuses to build one
//!   (`replace_member`), and every receiver refuses it on its own, in every
//!   group, policy or none (`Client::process_commit`).
//! - An Add of the sender's own actor (seating their own new device) and a
//!   Remove of the sender's own leaves: allowed.
//! - A Remove of a leaf nobody can identify: allowed to anybody — an
//!   eviction, not a decision about a person. The caller decides what
//!   "identify" means, and today it counts a leaf whose credential has expired
//!   on the tree clock as unidentified even inside the grace that still lets
//!   its messages read, so a long-offline admin's leaf is removable by any
//!   member (docs/mls-core.md §The group's policy).
//! - An Add of somebody the group has BANNED: refused, whoever commits it,
//!   and checked before reseats cancel out, so not even a reseat.
//!   An admin who means to let them back lifts the ban first (a meta commit
//!   of its own): adding a banned person unbans them, spelled as two
//!   commits.
//! - Any other Add: `pol.add` — or, when the link is on and needs no
//!   approval, anybody: a member's device seats a link joiner off their seat
//!   ask, whoever may otherwise add (`a: "any"`).
//!   Any other Remove: `pol.rm` (admins by default).
//! - A meta change: the new value must read as the normative reader reads
//!   it (strict JSON with no duplicate key at any depth, and `v` exactly 1)
//!   and keep a non-empty `adm` (or none, where the prior meta had none);
//!   changing `adm`, `pol`, `dm`, `lk` or `ban`
//!   needs an admin; changing `acp` needs `pol.acp`; changing the name,
//!   topic, photo or disappearing-message timer (`dis`) needs `pol.meta` —
//!   the "Edit group info" access, which covers the timer too
//!   (docs/mls-core.md §The group's policy). Under `pol.meta: "adm"`, every
//!   other key needs an admin too, `v`, unknown keys and the keys of
//!   features this repository does not specify included, except `inv` (answering an
//!   invitation), and a `dir` (a community group's directory) that only
//!   lists groups it did not list, keeping every entry it had as it was: a
//!   member's device lists a room it founded, and only an admin changes or
//!   takes away an entry ("only admins edit group info"; builds before this
//!   rule list a member's new room on their own, so refusing the addition
//!   would fork their groups).
//!
//! ## A group whose state names no policy
//!
//! A meta with no `adm` is judged as a group with no admin, never as a group
//! where everybody is one: the `pol`, `lk` and `ban` it carries still read as
//! written, with their defaults, so a member may still add, rename and leave,
//! but nobody may remove somebody else (unless `pol.rm` says `any`) or change
//! `adm`, `pol`, `dm`, `lk` or `ban`. A new meta may leave `adm` out only when
//! the prior one did: nobody names the first admins of such a group.
//!
//! A part that does not read FAILS CLOSED: an unreadable `adm` names no admin,
//! an unreadable `pol` makes every rule the admins', an unreadable `lk` seats
//! nobody, an unreadable `ban` makes every add of somebody else the admins'
//! (a ban list nobody can read cannot be checked, and rewriting or dropping
//! it is a change to the bans), and a meta that is not a
//! JSON object at all names no admin and reads every key as changed.
//!
//! The committer refuses to build a commit this rule refuses
//! ([`judge_commit`]), and every receiver refuses it too.
//!
//! ## Bots (docs/bots.md §The core's bot rules)
//!
//! The 0.3.0 rules for bot leaves (a `pdc3`) and the bot keys of the state
//! (`bot`, `pol.bot`, `bots`, `bat`, `bap`). **They fire only when
//! the state before or after the commit holds a bot leaf or one of those
//! keys**; a group with neither is judged exactly as 0.2.0 judged it, line
//! for line (`mls/core/tests/bot_rules_inert.rs` holds that over the whole
//! corpus).
//!
//! - `bot` changes as `acp` does (`pol.acp`); `pol.bot`
//!   lives in `pol` and `bap` is governance, both an admin's.
//! - A bot leaf's Add needs a committer `pol.bot` allows (an admin, or
//!   anybody under `"any"`), else [`DenyReason::BotMetaNeedsAdder`], except
//!   a re-seat (iv below); its Remove is open to any member, whatever
//!   `pol.rm` says. A bot leaf added beside an entry `bots` already names
//!   is [`DenyReason::BotEntryMismatch`], whoever commits it, unless it is
//!   the re-seat of that same device (iv): a bot comes back on a new device
//!   only by a fresh add, under a new `at`.
//! - `bots` changes only (i) in the commit that adds a bot's leaf, appending
//!   exactly that bot's entry with `by` the committer and an `at` above the
//!   group's `bat`, which the same commit sets to that `at` (so every seating
//!   has an `at` no earlier seating in the group had, and a re-add is always
//!   a new seating), or, once `bat` is [`MAX_BOT_TIME`], an `at` of
//!   [`MAX_BOT_TIME`] again: `bat` saturates there, so a seating written at
//!   the ceiling never locks every later seating out; (ii) in the commit
//!   that removes bot leaves, deleting exactly their entries; (iii) by an
//!   admin, changing only entries' `gr`, `o` or both (keeping a bot whose
//!   owner changed). (iv) A commit that removes a bot's leaf and adds a new
//!   leaf of the same bot on the same device id under the same account key,
//!   by any member, leaves its entry byte for byte (a bot that
//!   lost the group's state, seated again; a bot whose keys were reset names
//!   a new device, and comes back only by an add). An entry's `at`, and
//!   `bat`, are non-negative integers at most [`MAX_BOT_TIME`] (2^53 - 1),
//!   or `bots` does not read. Otherwise
//!   [`DenyReason::BotMetaNeedsAdder`], or [`DenyReason::BotEntryMismatch`]
//!   when the entries do not match the leaves added or removed, a removal
//!   that keeps its bot's entry included. `bat` changes only in (i).
//! - `bot` moves to or from `"dm"` only in the commit that first sets the
//!   group's state, else [`DenyReason::BotSeatedWhenDisallowed`].
//! - There are no member sets: `ab`, `nv` and `ctx` left with the person's
//!   bot setting and Recent messages (a bot joins a chat like a person), and
//!   are now keys this build does not know, the admins' under
//!   `pol.meta: "adm"`. [`DenyReason::MemberSetNotOwn`] is never returned.
//! - A commit whose resulting tree seats a bot leaf while `acp` is on, while
//!   `bot` is not absent, `"invoke"` or `"member"` outside a direct chat, or
//!   not `"dm"` in one (a person-to-bot chat), with more than [`MAX_BOT_LEAVES`] bot leaves, with two leaves
//!   of one bot, with a bot leaf `bots` does not name, or, in a person-to-bot
//!   chat, with anything but exactly one person (any number of their devices)
//!   and exactly one bot leaf, is [`DenyReason::BotSeatedWhenDisallowed`],
//!   even in a group with no state at all. In a group with no state, the
//!   commit that sets one seating a bot writes every entry with `by` the
//!   committer and `bat` the latest `at`, else
//!   [`DenyReason::BotEntryMismatch`].
//! - A joiner judges its Welcome the same way ([`judge_welcome`]): it refuses
//!   one whose tree and state break the rule above, or whose `bots` holds an
//!   `at` above `bat` or a `by` naming one of the tree's bot leaves (other
//!   than a person-to-bot chat's bot naming itself: it founded the chat)
//!   ([`DenyReason::BotSeatedWhenDisallowed`]). Who committed it is not
//!   judged: a bot's Welcome is a request on the joiner's device, as a
//!   stranger's is.
//! - A bot leaf is never an admin, whatever `adm` names. It adds a person as
//!   any member does (where `pol.add` or the link lets any member add), and
//!   founds its own person-to-bot chat: in its group of one, one commit
//!   setting that chat's state (the person its one admin, its own entry `by`
//!   itself) and seating that person's devices. Otherwise an add by it (a
//!   bot leaf's above all) is [`DenyReason::AddNeedsAdmin`], a removal of
//!   anyone else [`DenyReason::RemoveNeedsAdmin`], and any meta change
//!   [`DenyReason::MetaNeedsAdmin`], whatever the policy says.
//!
//! ## An own-scope commit
//!
//! Membership and roles belong to the ACCOUNT, not the device.
//! A commit that touches only its committer's own account's leaves
//! ([`is_own_scope`]) changes nobody's membership: in a governed group any
//! member's device commits it unstamped, and [`judge_committer`] is not
//! asked. That is a renewal of the committer's own leaf (its update path),
//! the add of a device certified by the account identity key the
//! committer's leaf carries, and the removal of leaves of the committer's
//! person under that same key. A bot's device keeps itself in the same
//! way: its own leaf's renewal, and the removal of its own bot leaves under
//! its own account key, are own-scope, though a bot adds nobody, its own
//! devices included (a bot holds one leaf). A commit that also sets the
//! state, carries another member's proposal, adds or removes anybody else's
//! leaf, a leaf of the other kind (a bot's for a person, a person's for a
//! bot), or a leaf under another account key is not one, and is judged as
//! any other commit: an admin's. Each change is still judged as its
//! sender's by [`judge_commit`] (a banned person is never added this way
//! either).
//!
//! A RESYNC ([`judge_resync`], RFC 9420 §12.4.3.2) is the one external
//! commit Peachy takes: in a governed group, a new device of a person (or
//! a bot) the tree already holds a leaf of, of the same kind and certified
//! by the same account key, joins by itself from a GroupInfo a member's
//! device handed it. It is an own-scope commit whose committer is the
//! joining leaf: it removes at most leaves of that person under that key,
//! adds nobody else and sets no state. So an admin's new device is back in
//! with its role, a member's with nobody's leave, and a bot that lost its
//! state is back in with no admin's device online, its authority unchanged.
//!
//! ## One person, one account key
//!
//! [`judge_account_keys`], judged on every commit whether or not the group
//! carries a policy: no leaf the commit adds may carry an account identity
//! key other than the one the other leaves of its actor carry, and no leaf it
//! adds for the reader's own actor may carry any key but the reader's own.
//! The server certifies devices, and could certify one of its own under a
//! key of its own making and the person's actor id. Without this rule the
//! person's own devices would seat it in their groups when the server hands
//! them its key package, and nothing would tell them: a device pins no key
//! for its own actor. With it, the add is refused by the person's own
//! device, and by every other member's.
//!
//! Enforced by members, not the server: a member running a modified client
//! can still commit a change this refuses, and every honest member then
//! refuses to merge it — the group is wedged at that epoch, which is the cost
//! of members enforcing the policy (docs/mls-core.md §Security
//! considerations).

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::rules::{DenyReason, PolicyDecision};

/// The most admins a group's state may name. With [`MAX_BANNED`], what keeps
/// a policy group's meta under [`crate::group_meta::MAX_GROUP_META_BYTES`]
/// with every other key at its longest and a topic a writer may set while
/// long topics are held (`mls/core/tests/group_meta.rs`).
pub const MAX_ADMINS: usize = 64;

/// The most people a group's state may ban (docs/sealed-messages.md §Bans).
/// A cap at the group size limit could not be reached inside
/// [`crate::group_meta::MAX_GROUP_META_BYTES`]; past the cap, a client
/// banning one more drops the oldest first.
pub const MAX_BANNED: usize = 100;

/// Whose a leaf is: the actor its credential names, and the device, account
/// identity key and device (signature) key it carries. `None` for a device or
/// key the caller does not know, which compares equal only to another `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seat {
    pub actor: String,
    pub device: Option<String>,
    pub account_key: Option<[u8; 32]>,
    pub device_key: Option<[u8; 32]>,
    /// The leaf is a bot's (its credential is a `pdc3`).
    pub bot: bool,
}

impl Seat {
    /// A seat known only by its actor.
    pub fn of_actor(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            ..Self::default()
        }
    }
}

/// One leaf a commit removes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemovedLeaf {
    /// The actor the leaf's credential names, or `None` when the credential
    /// does not check out (past the grace, malformed): an unidentified leaf.
    pub actor: Option<String>,
    /// The device, account identity key and device key the leaf carries,
    /// when known.
    pub device: Option<String>,
    pub account_key: Option<[u8; 32]>,
    pub device_key: Option<[u8; 32]>,
    /// The leaf is a bot's (its credential is a `pdc3`).
    pub bot: bool,
    /// The leaf is a person's and does not advertise `peachy_bot_aware`
    /// (0xF1AB): a device whose build predates bots, which a raised minimum
    /// expired ([`AWAITED_KEY`]). False when not known, which never lets
    /// anything through.
    pub lagging: bool,
}

impl RemovedLeaf {
    /// A removed leaf known only by its actor, or an unidentified one.
    pub fn of_actor(actor: Option<String>) -> Self {
        Self {
            actor,
            ..Self::default()
        }
    }

    /// Whether `seat` takes back this very seat: same actor, same device,
    /// same account key. The device key is not compared here (the module
    /// header): a reseat under another device key is refused by the adder,
    /// and by the receiver on its own, outside this policy.
    fn is_reseated_by(&self, seat: &Seat) -> bool {
        self.actor.as_deref() == Some(seat.actor.as_str())
            && self.device == seat.device
            && self.account_key == seat.account_key
            && self.bot == seat.bot
    }
}

/// The inputs of one judgement.
#[derive(Debug, Clone)]
pub struct CommitFacts<'a> {
    /// The group's meta before the commit, or `None` when it has none.
    pub prior_meta: Option<&'a [u8]>,
    /// The sender's actor id, or `""` for a sender the caller cannot
    /// identify (a lapsed leaf among them), which this judges as nobody.
    pub sender: &'a str,
    /// Every leaf the commit adds.
    pub added: Vec<Seat>,
    /// Every leaf the commit removes.
    pub removed: Vec<RemovedLeaf>,
    /// The meta the commit sets, when it carries a GroupContextExtensions
    /// proposal.
    pub new_meta: Option<&'a [u8]>,
    /// The sender's leaf is a bot's.
    pub sender_is_bot: bool,
    /// The actors of the bot leaves in the tree before the commit, those it
    /// removes included: with [`Self::added`] and [`Self::removed`], the bot
    /// leaves of the tree the commit leaves.
    pub seated_bots: Vec<String>,
    /// The actors of the person leaves in the tree before the commit, those
    /// it removes included, `""` for a leaf whose credential names nobody:
    /// with [`Self::added`] and [`Self::removed`], the people of the tree the
    /// commit leaves. Read only in a person-to-bot chat that seats a bot.
    pub seated_people: Vec<String>,
    /// The group's context requires `0xF1B9` (`peachy_events`) after the
    /// commit.
    pub events_required: bool,
}

/// The inputs of a joiner's judgement of the group a Welcome seats it in
/// ([`judge_welcome`]).
#[derive(Debug, Clone)]
pub struct WelcomeFacts<'a> {
    /// The group's state the Welcome carries, or `None` when it has none.
    pub meta: Option<&'a [u8]>,
    /// The Welcome's committer (its GroupInfo's signer) is a bot leaf.
    pub sender_is_bot: bool,
    /// The actors of the tree's bot leaves.
    pub bots: Vec<String>,
    /// The actors of the tree's person leaves, `""` for a leaf whose
    /// credential names nobody.
    pub people: Vec<String>,
    /// The group's context requires `0xF1B9` (`peachy_events`).
    pub events_required: bool,
    /// The Welcome's signer (its GroupInfo's), `""` when it does not
    /// identify. Read only where the state is an event's.
    pub signer: &'a str,
    /// The joining device's own person, lowercase, `""` when not known.
    /// Read only where the state is an event's.
    pub joiner: &'a str,
    /// The stamp keys the person leaves of the Welcome's tree carry, every
    /// leaf's. Read only where the state is an event's.
    pub leaf_keys: Vec<crate::stamps::LeafKey>,
}

struct Policy {
    admins: Vec<String>,
    add_any: bool,
    meta_any: bool,
    acp_any: bool,
    rm_any: bool,
    /// The link is on and seats a joiner with no admin's approval.
    link_admits: bool,
    banned: Vec<String>,
}

/// A 16-byte key as the meta writes it: 22 unpadded base64url characters.
fn is_key(v: Option<&Value>) -> Option<&str> {
    match v {
        Some(Value::String(k))
            if k.len() == 22
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            Some(k)
        }
        _ => None,
    }
}

/// An actor id: a lowercase hyphenated UUID.
fn is_actor(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

/// Whether `lk` seats a joiner with nobody's approval: `None` for a
/// malformed value, `Some(true)` only for a link whose access is `any`.
/// `k` is the link's join key and `r` the members' reader key for its inbox
/// (docs/sealed-messages.md §The group's own state); both are required and differ.
fn link_admits(map: &Map<String, Value>) -> Option<bool> {
    match map.get("lk") {
        None => Some(false),
        Some(Value::Object(link)) => {
            let k = is_key(link.get("k"))?;
            let r = is_key(link.get("r"))?;
            if k == r {
                return None;
            }
            match link.get("a") {
                Some(Value::String(a)) if a == "any" => Some(true),
                Some(Value::String(a)) if a == "adm" || a == "off" => Some(false),
                _ => None,
            }
        }
        Some(_) => None,
    }
}

/// `ban`: `None` for a malformed value, a duplicate, an entry that is not an
/// actor id, or a list past [`MAX_BANNED`]. An empty list reads as no list:
/// the two are the same state, so writing one for the other changes nothing.
fn banned_of(map: &Map<String, Value>) -> Option<Vec<String>> {
    match map.get("ban") {
        None => Some(Vec::new()),
        Some(Value::Array(items)) if items.len() <= MAX_BANNED => {
            let mut out: Vec<String> = Vec::with_capacity(items.len());
            for v in items {
                let s = v.as_str().filter(|s| is_actor(s))?;
                if out.iter().any(|o| o == s) {
                    return None;
                }
                out.push(s.to_owned());
            }
            Some(out)
        }
        Some(_) => None,
    }
}

/// THE PEOPLE A GROUP AWAITS (`aw`, docs/bots.md §An expired
/// device): each a person whose every leaf this group took out because it
/// lagged (did not advertise `peachy_bot_aware`, a build below the served
/// minimum), who is still a member and comes back by their own seat ask once
/// they run a current build. The key of the group's state is the marker that
/// tells such a removal from a decision about the person, so a person
/// removed on purpose is never let back by it.
pub const AWAITED_KEY: &str = "aw";

/// The most people `aw` names: the roster cap a member's write may not pass.
pub const MAX_AWAITED: usize = 64;

/// `aw`: `None` for a malformed value, a duplicate, an entry that is not an
/// actor id, or a list past [`MAX_AWAITED`]. Absent reads as nobody.
fn awaited_of(map: &Map<String, Value>) -> Option<Vec<String>> {
    match map.get(AWAITED_KEY) {
        None => Some(Vec::new()),
        Some(Value::Array(items)) if items.len() <= MAX_AWAITED => {
            let mut out: Vec<String> = Vec::with_capacity(items.len());
            for v in items {
                let s = v.as_str().filter(|s| is_actor(s))?;
                if out.iter().any(|o| o == s) {
                    return None;
                }
                out.push(s.to_owned());
            }
            Some(out)
        }
        Some(_) => None,
    }
}

/// Whether the group state `meta` awaits `actor` (`aw` names them) and does
/// not ban them: the one membership a seat ask is admitted on with no leaf
/// of theirs in the tree (`Client::verify_join_request`). An `aw` or a `ban`
/// that does not read admits nobody.
pub fn awaits(meta: Option<&[u8]>, actor: &str) -> bool {
    let Some(map) = meta.and_then(parse) else {
        return false;
    };
    let Some(banned) = banned_of(&map) else {
        return false;
    };
    awaited_of(&map).is_some_and(|aw| aw.iter().any(|a| a == actor))
        && !banned.iter().any(|b| b == actor)
}

/// The value `meta` takes once `actors` are added to its `aw`, after the
/// people it already names, each once. `None` when `meta` is not an object,
/// its `aw` does not read, or the list would pass [`MAX_AWAITED`].
pub fn with_awaited(meta: &[u8], actors: &[String]) -> Option<Vec<u8>> {
    let mut map = parse(meta)?;
    let mut aw = awaited_of(&map)?;
    for actor in actors {
        if !is_actor(actor) {
            return None;
        }
        if !aw.contains(actor) {
            aw.push(actor.clone());
        }
    }
    if aw.len() > MAX_AWAITED {
        return None;
    }
    map.insert(
        AWAITED_KEY.to_owned(),
        Value::Array(aw.into_iter().map(Value::String).collect()),
    );
    serde_json::to_vec(&Value::Object(map)).ok()
}

/// A change to `aw` ([`AWAITED_KEY`]), judged for any committer, whatever
/// `pol.meta` says. A person is added only by the commit that takes out a
/// lagging leaf of theirs (the marker belongs to that removal and to nothing
/// else). A person is dropped by anyone once they hold a person leaf again
/// (they are back), else only by whoever may remove somebody (`may_remove`:
/// an admin, or anybody under `pol.rm: "any"`), since dropping them is
/// deciding they are not coming back.
fn judge_awaited_change(
    facts: &CommitFacts<'_>,
    prior_map: &Map<String, Value>,
    next_map: &Map<String, Value>,
    added: &[Seat],
    may_remove: bool,
) -> PolicyDecision {
    use PolicyDecision::{Allow, Deny};
    let Some(next) = awaited_of(next_map) else {
        return Deny(DenyReason::MetaUnreadable);
    };
    let Some(prior) = awaited_of(prior_map) else {
        return if may_remove {
            Allow
        } else {
            Deny(DenyReason::MetaNeedsAdmin)
        };
    };
    for actor in next.iter().filter(|a| !prior.contains(a)) {
        let taken_out = facts
            .removed
            .iter()
            .any(|leaf| !leaf.bot && leaf.lagging && leaf.actor.as_deref() == Some(actor));
        if !taken_out {
            return Deny(DenyReason::MetaNeedsAdmin);
        }
    }
    // The people of the tree the commit leaves.
    let mut people: Vec<String> = facts.seated_people.clone();
    for leaf in facts.removed.iter().filter(|leaf| !leaf.bot) {
        if let Some(actor) = &leaf.actor {
            if let Some(i) = people.iter().position(|p| p == actor) {
                people.remove(i);
            }
        }
    }
    people.extend(added.iter().filter(|s| !s.bot).map(|s| s.actor.clone()));
    for actor in prior.iter().filter(|a| !next.contains(a)) {
        if !may_remove && !people.contains(actor) {
            return Deny(DenyReason::RemoveNeedsAdmin);
        }
    }
    Allow
}

fn parse(meta: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(meta) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

/// A NEW meta, read as the normative reader reads it
/// (`mls/fixtures/formats/group-meta.json`): strict JSON, no duplicate key
/// at any depth (compared after unescaping), and `v` exactly 1. Anything else
/// is a value every client treats as unreadable, so a commit writing it would
/// freeze what every member shows; it is refused as unreadable instead.
///
/// The PRIOR meta is read with [`parse`]: a group whose stored state is
/// unreadable to the normative reader keeps the policy it names rather than
/// falling open.
fn parse_new(meta: &[u8]) -> Option<Map<String, Value>> {
    serde_json::from_slice::<NoDuplicateKeys>(meta).ok()?;
    let map = parse(meta)?;
    (map.get("v").and_then(Value::as_u64) == Some(1)).then_some(map)
}

/// A JSON value walked only to refuse a duplicate key in any object.
pub(crate) struct NoDuplicateKeys;

impl<'de> Deserialize<'de> for NoDuplicateKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoDuplicateKeysVisitor)
    }
}

struct NoDuplicateKeysVisitor;

impl<'de> Visitor<'de> for NoDuplicateKeysVisitor {
    type Value = NoDuplicateKeys;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value with no duplicate key")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<NoDuplicateKeys>()?.is_some() {}
        Ok(NoDuplicateKeys)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = std::collections::BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(A::Error::custom("a duplicate key"));
            }
            map.next_value::<NoDuplicateKeys>()?;
        }
        Ok(NoDuplicateKeys)
    }
}

/// The meta keys a plain member may change in a group whose `pol.meta` is
/// `"adm"`: those judged by a rule of their own (`adm`, `pol`, `dm`, `lk`,
/// `ban` by admins, `acp` by `pol.acp`, `dir` and `xdir` by
/// [`member_directory_change`]), and `inv` (an invitation's answer), which a
/// plain member's device writes on its own. Every other key, `v`,
/// an unknown key and the name, topic, photo and timer among them, is the
/// admins' under `pol.meta: "adm"`.
///
/// With bots (docs/bots.md §The chat's bot keys): `bot`, judged as
/// `acp` is, and `bots`, judged by its own rule. `bat`, the seating
/// high-water mark, moves only with `bots`, by its own rule.
///
/// And `aw` (the people a group awaits), judged by its own rule
/// ([`judge_awaited_change`]) whatever `pol.meta` says.
const MEMBER_KEYS_UNDER_ADMIN_META: [&str; 13] = [
    "adm", "pol", "dm", "lk", "ban", "acp", "inv", "dir", "xdir", "bot", "bots", "bat", "aw",
];

/// The keys of a directory entry (`dir` or `xdir`) that the listed group's
/// own admins move, as the entry's `ra` names them: its listing key `k` (a
/// reset), its name and topic copies, and `ra`
/// itself, which follows the group's `adm`. The group it names, `g`, only a
/// community admin moves.
const ENTRY_KEYS_ITS_ADMINS_MOVE: [&str; 4] = ["k", "n", "t", "ra"];

/// THE DIRECTORY'S TOMBSTONES: `dto`, the ids of groups a
/// community admin took out of its directory, newest last, at most
/// [`MAX_DIR_TOMBSTONES`]. An admin key: only an admin writes it. A plain
/// member's change never lists a group it names, so a holder's device never
/// puts back what an admin removed ([`crate::orders::may_relist`]).
pub const DIR_TOMBSTONES_KEY: &str = "dto";
/// The most tombstones `dto` keeps; the oldest go first.
pub const MAX_DIR_TOMBSTONES: usize = 64;

/// The group ids `dto` names in a parsed state, lowercase. An unreadable
/// value names none.
pub(crate) fn dir_tombstones(map: &Map<String, Value>) -> Vec<String> {
    map.get(DIR_TOMBSTONES_KEY)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_ascii_lowercase)
                .collect()
        })
        .unwrap_or_default()
}

/// A directory entry's `ra`: the listed group's admins, 1 to [`MAX_ADMINS`]
/// distinct actor ids. `None` for an entry with none or one that does not
/// read.
pub(crate) fn entry_admins(entry: &Value) -> Option<Vec<String>> {
    let items = entry.get("ra")?.as_array()?;
    if items.is_empty() || items.len() > MAX_ADMINS {
        return None;
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for v in items {
        let s = v.as_str().filter(|s| is_actor(s))?;
        if out.iter().any(|o| o == s) {
            return None;
        }
        out.push(s.to_owned());
    }
    Some(out)
}

/// Whether `next` is `prior` (one directory entry) with only the keys its
/// group's admins move changed ([`ENTRY_KEYS_ITS_ADMINS_MOVE`]) and `g`
/// kept, by `sender`, whom `prior`'s `ra` names, leaving an `ra` that reads.
///
/// THE ENTRY FOLLOWS THE ROOM'S ADMINS: `ra` is the
/// room's `adm` as its admins' devices last wrote it, and a room admin's
/// move writes it again, so it may grow by the room's new admins and SHRINK
/// by the ones it removed, with `k`, `n` and `t` moving in the same change
/// (a Reset after a removal). Only someone the CURRENT `ra` names moves the
/// entry: once a removed admin is out of `ra`, nothing they ask moves it,
/// so they can't point it at an inbox of their own. One rule, held by the
/// commit judge and by an admin's device judging a directory ask
/// (`crate::orders::judge_directory_ask`) alike. Only a community admin
/// moves `g`, and a community admin's device fixes an `ra` gone stale
/// (`crate::orders::may_override_listing`).
fn entry_moved_by_its_admin(prior: &Value, next: &Value, sender: &str) -> bool {
    let (Some(p), Some(n)) = (prior.as_object(), next.as_object()) else {
        return false;
    };
    if sender.is_empty()
        || !entry_admins(prior).is_some_and(|ra| ra.iter().any(|a| a == sender))
        || entry_admins(next).is_none()
    {
        return false;
    }
    p.keys()
        .chain(n.keys())
        .filter(|key| !ENTRY_KEYS_ITS_ADMINS_MOVE.contains(&key.as_str()))
        .all(|key| p.get(key) == n.get(key))
}

/// `adm`: `None` for an unreadable value, `Some(None)` for none at all.
fn admins_of(map: &Map<String, Value>) -> Option<Option<Vec<String>>> {
    match map.get("adm") {
        None => Some(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<Vec<String>>>()
            .map(Some),
        Some(_) => None,
    }
}

/// `pol`, as `[add, meta, acp, rm]`, each true for "any": `None` for an
/// unreadable value. Absent keys take their defaults.
fn rules_of(map: &Map<String, Value>) -> Option<[bool; 4]> {
    let dm = matches!(map.get("dm"), Some(Value::Bool(true)));
    let pol = match map.get("pol") {
        None => Map::new(),
        Some(Value::Object(p)) => p.clone(),
        Some(_) => return None,
    };
    let rule = |key: &str, default_any: bool| -> Option<bool> {
        match pol.get(key) {
            None => Some(default_any),
            Some(Value::String(s)) if s == "any" => Some(true),
            Some(Value::String(s)) if s == "adm" => Some(false),
            Some(_) => None,
        }
    };
    Some([
        rule("add", true)?,
        rule("meta", true)?,
        rule("acp", dm)?,
        rule("rm", false)?,
    ])
}

/// The policy a parsed meta carries with `admins` as its admins, or `None`
/// when its `pol`, `lk` or `ban` does not read.
fn policy_with_admins(map: &Map<String, Value>, admins: Vec<String>) -> Option<Policy> {
    let [add_any, meta_any, acp_any, rm_any] = rules_of(map)?;
    Some(Policy {
        admins,
        add_any,
        meta_any,
        acp_any,
        rm_any,
        link_admits: link_admits(map)?,
        banned: banned_of(map)?,
    })
}

/// The policy a parsed meta carries, or `None` when it carries no `adm` or
/// an unreadable `adm`, `pol`, `lk` or `ban`: a meta that names no readable
/// policy.
fn policy_of(map: &Map<String, Value>) -> Option<Policy> {
    let admins = admins_of(map)??;
    policy_with_admins(map, admins)
}

/// The policy a prior meta is judged by, which never falls open (the module
/// header, "A group whose state names no policy"): `map` is `None` for a
/// meta that is not a JSON object. A readable policy is itself; otherwise
/// no admin unless `adm` reads, and each other part as written when it
/// reads, or closed when it does not.
fn closed_policy_of(map: Option<&Map<String, Value>>) -> Policy {
    let locked = |admins: Vec<String>| Policy {
        admins,
        add_any: false,
        meta_any: false,
        acp_any: false,
        rm_any: false,
        link_admits: false,
        banned: Vec::new(),
    };
    let Some(map) = map else {
        return locked(Vec::new());
    };
    if let Some(policy) = policy_of(map) {
        return policy;
    }
    let admins = admins_of(map).flatten().unwrap_or_default();
    let [add_any, meta_any, acp_any, rm_any] = rules_of(map).unwrap_or([false; 4]);
    let banned = banned_of(map);
    // A ban list nobody can read cannot be checked, so nobody but an admin
    // adds somebody else, by the link or otherwise.
    let bans_read = banned.is_some();
    Policy {
        add_any: add_any && bans_read,
        meta_any,
        acp_any,
        rm_any,
        link_admits: bans_read && link_admits(map).unwrap_or(false),
        banned: banned.unwrap_or_default(),
        ..locked(admins)
    }
}

/// The most entries a community group's `dir` may hold after a plain
/// member's addition (`dir`'s "at most 40"). An admin is not held
/// to it here: the state's own caps hold an admin
/// ([`crate::group_meta::max_group_meta_bytes`] and, on the writer,
/// [`crate::group_meta::check_directory_form`]: 40 entries in 16 KiB, or 200
/// in 64 KiB in the long form).
pub const MAX_MEMBER_DIR_ENTRIES: usize = 40;

/// The most bytes a community group's `dir` may take, as compact JSON,
/// after a plain member's addition: half the state's
/// 16 KiB, so members' additions can never fill the state and freeze every
/// growing admin change (a ban, an admin, `og`).
pub const MAX_MEMBER_DIR_BYTES: usize = 8 * 1024;

/// The most bytes, as compact JSON, a plain member's `inv` may take under
/// `pol.meta: "adm"`. An invitation's answer is a few
/// short fields (docs/sealed-messages.md §Invites).
pub const MAX_MEMBER_INV_BYTES: usize = 512;

/// The compact JSON length of `v`, or `usize::MAX` when it does not encode.
fn json_len(v: &Value) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

/// Whether a plain member's `inv` change, under `pol.meta: "adm"`, stays
/// within [`MAX_MEMBER_INV_BYTES`]. Removing it always does.
fn member_inv_within_cap(next: Option<&Value>) -> bool {
    next.is_none_or(|v| json_len(v) <= MAX_MEMBER_INV_BYTES)
}

/// Whether a parsed state is GOVERNED ([`crate::group_meta::governed_map`]:
/// only admins edit group info, and admin devices' stamp keys are named).
fn governed(map: &Map<String, Value>) -> bool {
    crate::group_meta::governed_map(map)
}

/// THE COMMITTER RULE: in a GOVERNED group only an admin's device
/// commits, a person's, never a bot's; a member changes things by proposal
/// (a leave, a key update, an add where the policy allows it), which an
/// admin's device commits ([`crate::group::Client::commit_proposals`]). The
/// server already refuses a commit no admin device stamped
/// ([`crate::stamps`]); every device refuses one from a non-admin too, so a
/// server that let it through gains nobody anything. Judged on the
/// committer, beside [`judge_commit`]'s judgement of each proposer's share.
/// A group that is not governed, or carries no state, takes a commit from
/// anybody, as before.
pub fn judge_committer(
    prior_meta: Option<&[u8]>,
    committer: &str,
    committer_is_bot: bool,
) -> PolicyDecision {
    let Some(parsed) = prior_meta.and_then(parse) else {
        return PolicyDecision::Allow;
    };
    if !governed(&parsed) {
        return PolicyDecision::Allow;
    }
    let admins = closed_policy_of(Some(&parsed)).admins;
    let person = !committer.is_empty() && !committer_is_bot;
    if person && admins.iter().any(|a| a == committer) {
        PolicyDecision::Allow
    } else {
        PolicyDecision::Deny(DenyReason::CommitNeedsAdmin)
    }
}

/// How many of `admins` hold a person leaf among `people`.
fn seated_admins(admins: &[String], people: &[String]) -> usize {
    admins
        .iter()
        .filter(|a| !a.is_empty() && people.iter().any(|p| p == *a))
        .count()
}

/// Whether a plain member (`sender`) may change a community group's
/// directory (`dir` when `grows`, `xdir` otherwise) from `prior` to `next`
/// under `pol.meta: "adm"`. Every entry of `prior` stays, in its order,
/// either byte for byte or moved by one of the listed group's own admins
/// ([`entry_moved_by_its_admin`]: its current `ra` names the sender, and
/// only `k`, `n`, `t` and `ra` change, `ra` growing or shrinking, so a
/// group admin's reset moves its listing at once). In `dir` alone, entries for
/// groups `prior` did not list
/// may follow: what a plain member's device writes when it lists a room it
/// founded. An unchanged directory passes; an absent `dir` may become any
/// list; anything that does not read as a list changes only by an admin.
/// No entry a member appends or moves names a group a tombstone (`dto`)
/// names: what a community admin removed stays out.
///
/// A member's appended entry never carries `au` ("Groups everyone joins"),
/// an admin's mark, carries an `ra` that reads when it
/// has one, and a member's change that grows the directory leaves it at
/// most [`MAX_MEMBER_DIR_ENTRIES`] entries and [`MAX_MEMBER_DIR_BYTES`]
/// bytes.
pub(crate) fn member_directory_change(
    prior: Option<&Value>,
    next: Option<&Value>,
    sender: &str,
    grows: bool,
    tombstones: &[String],
) -> bool {
    if prior == next {
        return true;
    }
    let listed = |e: &Value| {
        e.get("g")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
    };
    let prior_items: &[Value] = match prior {
        None => &[],
        Some(Value::Array(items)) => items,
        Some(_) => return false,
    };
    let Some(Value::Array(next_items)) = next else {
        return false;
    };
    if next_items.len() < prior_items.len() || (!grows && next_items.len() != prior_items.len()) {
        return false;
    }
    let kept = prior_items
        .iter()
        .zip(next_items.iter())
        .all(|(p, n)| p == n || entry_moved_by_its_admin(p, n, sender));
    if !kept {
        return false;
    }
    let larger = next.map_or(0, json_len) > prior.map_or(0, json_len);
    if larger
        && (next_items.len() > MAX_MEMBER_DIR_ENTRIES
            || next.is_some_and(|n| json_len(n) > MAX_MEMBER_DIR_BYTES))
    {
        return false;
    }
    let mut ids: Vec<String> = prior_items.iter().filter_map(listed).collect();
    for e in &next_items[prior_items.len()..] {
        let Some(g) = listed(e) else {
            return false;
        };
        let bad_ra = e.get("ra").is_some() && entry_admins(e).is_none();
        if ids.contains(&g) || tombstones.contains(&g) || e.get("au").is_some() || bad_ra {
            return false;
        }
        ids.push(g);
    }
    true
}

fn same_set(a: &[String], b: &[String]) -> bool {
    a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
}

fn key_changed(before: &Map<String, Value>, after: &Map<String, Value>, key: &str) -> bool {
    before.get(key) != after.get(key)
}

/// The most member leaves a tree a receiver ACCEPTS may hold, sized for
/// communities of about 2,500 people (docs/delivery.md §SubmitCommit): a
/// build that reads trees this wide takes a commit leaving up to this many,
/// and no more. A device grows a tree past [`LEGACY_MAX_GROUP_LEAVES`] only
/// when every member's leaf lists `peachy_large_trees`, so a build that does
/// not read wide trees is never handed a commit it would refuse.
pub const MAX_GROUP_LEAVES: usize = 10_240;
/// The most accounts a tree a receiver accepts may name.
pub const MAX_GROUP_ACCOUNTS: usize = 5_120;
/// The caps every build before the wide trees refuses past: the most devices
/// and accounts one send or commit could name at the delivery service until
/// then (docs/delivery.md §SubmitCommit). A device stays under them
/// unless every leaf lists `peachy_large_trees`.
pub const LEGACY_MAX_GROUP_LEAVES: usize = 1024;
/// The legacy account cap; see [`LEGACY_MAX_GROUP_LEAVES`].
pub const LEGACY_MAX_GROUP_ACCOUNTS: usize = 256;
/// The remote flag (docs/mls-core.md §Remote flags) that lets a device
/// grow a tree past the legacy caps, where every leaf reads wide trees.
pub const LARGE_TREES_FLAG: &str = "groups.large_trees";
/// The remote flag (docs/mls-core.md §Remote flags) for bots in
/// calls (docs/bots.md §Calls). Only while the app has handed it in
/// on does a device bind a bot leaf in a call: it refuses a bot's signed
/// `Joined`, unbinds a bot already bound and grants a bot leaf nothing, no
/// media secret and no session. A value the app has not handed in yet counts
/// as off.
pub const BOTS_CALLS_FLAG: &str = "bots.calls";
/// The remote flag (docs/mls-core.md §Remote flags) that turns on the
/// in-band key transparency writer (docs/transparency.md §The in-band writer): a
/// device writes proofs into a Welcome's proofs block and a transcript
/// frame's `kt` key while it is on, or while the floor of
/// [`crate::capabilities::PEACHY_KT_PROOFS`] is held.
pub const IN_BAND_FLAG: &str = "kt.proofs_in_band";
/// The largest leaf node, encoded, a commit may bring into a tree: the
/// largest credential the core reads
/// ([`crate::credential::MAX_TOKEN_BYTES`]) and 4 KiB for the rest (keys,
/// capabilities, extensions, signature). A current build's leaf is 1.9 to
/// 2.0 KB, so this is about six times that. Every member's commit is padded
/// to a bound that counts the tree's largest leaf (`crate::commit_padding`),
/// so one oversized leaf would set every other member's commit size.
pub const MAX_LEAF_NODE_BYTES: usize = crate::credential::MAX_TOKEN_BYTES + 4 * 1024;

/// What is over the caps in the tree a commit leaves: `leaves` its member
/// leaves, `accounts` the accounts they name, and `largest_leaf` the largest
/// leaf node the commit brings in, encoded. `None` when nothing is. The
/// receiver's verdict, against [`MAX_GROUP_LEAVES`] and
/// [`MAX_GROUP_ACCOUNTS`].
pub fn commit_size_refusal(leaves: usize, accounts: usize, largest_leaf: usize) -> Option<String> {
    commit_size_refusal_within(
        leaves,
        accounts,
        largest_leaf,
        MAX_GROUP_LEAVES,
        MAX_GROUP_ACCOUNTS,
    )
}

/// [`commit_size_refusal`] against caps of the caller's choosing: the
/// committer's own, which are the legacy caps unless every leaf lists
/// `peachy_large_trees`.
pub fn commit_size_refusal_within(
    leaves: usize,
    accounts: usize,
    largest_leaf: usize,
    max_leaves: usize,
    max_accounts: usize,
) -> Option<String> {
    if leaves > max_leaves {
        return Some(format!(
            "the commit leaves {leaves} devices in the group, over {max_leaves}"
        ));
    }
    if accounts > max_accounts {
        return Some(format!(
            "the commit leaves {accounts} accounts in the group, over {max_accounts}"
        ));
    }
    if largest_leaf > MAX_LEAF_NODE_BYTES {
        return Some(format!(
            "the commit carries a leaf of {largest_leaf} bytes, over {MAX_LEAF_NODE_BYTES}"
        ));
    }
    None
}

/// The most bot leaves a group's tree may hold, and the most entries `bots`
/// may name (docs/bots.md §The chat's bot keys).
pub const MAX_BOT_LEAVES: usize = 8;

/// The largest `at` or `bat` the state may hold: 2^53 - 1, the largest
/// integer every client reads exactly (JavaScript's `Number.MAX_SAFE_INTEGER`).
/// A larger one would come back from a web member's rewrite of the state as
/// another number, a `bat` change that refuses that member's every later
/// removal, ACP and rename.
pub const MAX_BOT_TIME: u64 = (1 << 53) - 1;

/// The grants a `bots` entry's `gr` may hold, in their sorted order.
const BOT_GRANTS: [&str; 3] = ["call", "post", "react"];

/// The top-level keys of the state that only bots read. A group whose state
/// before and after a commit holds none of them, and whose tree holds no bot
/// leaf, is judged exactly as 0.2.0 judged it.
const BOT_KEYS: [&str; 4] = ["bot", "bots", "bat", "bap"];

/// Whether a meta carries any key only bots read: one of [`BOT_KEYS`], or
/// `pol.bot`.
fn has_bot_keys(map: &Map<String, Value>) -> bool {
    BOT_KEYS.iter().any(|key| map.contains_key(*key))
        || matches!(map.get("pol"), Some(Value::Object(pol)) if pol.contains_key("bot"))
}

/// `pol.bot` is `"any"`: any member may seat a bot. Anything else, an
/// unreadable `pol` included, is `"adm"`.
fn pol_bot_any(map: &Map<String, Value>) -> bool {
    matches!(map.get("pol"), Some(Value::Object(pol)) if pol.get("bot") == Some(&Value::String("any".into())))
}

/// `dm` is `true`.
fn is_direct(map: &Map<String, Value>) -> bool {
    matches!(map.get("dm"), Some(Value::Bool(true)))
}

/// `bot` is `"dm"` in a direct chat: a person-to-bot chat, whose tree may
/// hold one person and one bot leaf and nothing else.
fn is_bot_dm(map: &Map<String, Value>) -> bool {
    is_direct(map) && map.get("bot") == Some(&Value::String("dm".into()))
}

/// `bat`, the largest `at` any seating in the group was written with: `0`
/// when absent, `None` when it is not a non-negative integer.
fn bat_of(map: &Map<String, Value>) -> Option<u64> {
    match map.get("bat") {
        None => Some(0),
        Some(value) => value.as_u64().filter(|bat| *bat <= MAX_BOT_TIME),
    }
}

/// Whether the people of a tree are exactly one person: at least one leaf,
/// every one naming the same actor, none naming nobody.
fn one_person(people: &[String]) -> bool {
    people
        .first()
        .is_some_and(|first| !first.is_empty() && people.iter().all(|actor| actor == first))
}

/// Whether the state lets a bot leaf sit in the tree, and `acp` is off (an
/// `acp` that is not `false` reads as on: its closed value). Outside a direct
/// chat, `bot` absent, `"invoke"` (read exactly as absent) or `"member"`
/// seats bots; in a direct chat only `"dm"` does (a person-to-bot chat), and
/// an absent `bot` there seats nothing: no bot reads a direct chat between
/// people. Anything else (`"off"`, `"member"` or `"invoke"` with `dm: true`,
/// `"dm"` outside a direct chat, a value this build does not know) seats
/// nothing.
fn seats_bots(map: &Map<String, Value>) -> bool {
    let acp_on = !matches!(map.get("acp"), None | Some(Value::Bool(false)));
    let mode_allows = match map.get("bot") {
        None => !is_direct(map),
        Some(Value::String(mode)) if mode == "member" || mode == "invoke" => !is_direct(map),
        Some(Value::String(mode)) if mode == "dm" => is_direct(map),
        _ => false,
    };
    mode_allows && !acp_on
}

/// One `bots` entry `{a, by, at, o, gr}`: `a`, `by` and `o` ids, `at` a
/// non-negative integer no larger than [`MAX_BOT_TIME`] (a negative one once read), `gr` a sorted,
/// repeat-free subset of [`BOT_GRANTS`]; any other key (an earlier writer's
/// `sh` among them) is ignored. Its bot's actor, or
/// `None` when it does not read.
fn bot_entry_actor(entry: &Value) -> Option<&str> {
    let Value::Object(entry) = entry else {
        return None;
    };
    let id = |key: &str| {
        entry
            .get(key)
            .and_then(Value::as_str)
            .filter(|id| crate::credential::is_valid_id(id))
    };
    let (Some(actor), Some(_), Some(_)) = (id("a"), id("by"), id("o")) else {
        return None;
    };
    if !entry
        .get("at")
        .and_then(Value::as_u64)
        .is_some_and(|at| at <= MAX_BOT_TIME)
    {
        return None;
    }
    let Some(Value::Array(grants)) = entry.get("gr") else {
        return None;
    };
    let mut last: Option<usize> = None;
    for grant in grants {
        let position = BOT_GRANTS.iter().position(|g| Some(*g) == grant.as_str())?;
        if last.is_some_and(|before| before >= position) {
            return None;
        }
        last = Some(position);
    }
    Some(actor)
}

/// `bots`: its entries, `Some(vec![])` when absent, `None` when it does not
/// read (not an array, a bad entry, a repeated `a`, or with `capped`, more
/// than [`MAX_BOT_LEAVES`] entries).
fn bot_entries(map: &Map<String, Value>, capped: bool) -> Option<Vec<(String, Value)>> {
    match map.get("bots") {
        None => Some(Vec::new()),
        Some(Value::Array(items)) if !capped || items.len() <= MAX_BOT_LEAVES => {
            let mut out: Vec<(String, Value)> = Vec::with_capacity(items.len());
            for item in items {
                let actor = bot_entry_actor(item)?;
                if out.iter().any(|(seen, _)| seen == actor) {
                    return None;
                }
                out.push((actor.to_owned(), item.clone()));
            }
            Some(out)
        }
        Some(_) => None,
    }
}

/// Whether two entry lists differ in nothing but some entries' `gr` and `o`.
fn only_grants_or_owners_differ(before: &[(String, Value)], after: &[(String, Value)]) -> bool {
    let strip = |entry: &Value| -> Value {
        let mut entry = entry.clone();
        if let Value::Object(map) = &mut entry {
            map.remove("gr");
            map.remove("o");
        }
        entry
    };
    before.len() == after.len()
        && before
            .iter()
            .zip(after)
            .all(|((a, x), (b, y))| a == b && strip(x) == strip(y))
}

/// The bot rules' own facts about one commit, read once.
struct BotCommit<'a> {
    added: Vec<&'a Seat>,
    removed: Vec<&'a RemovedLeaf>,
    /// The bot leaves of the tree the commit leaves.
    result: Vec<String>,
    /// The person leaves of the tree the commit leaves, by actor (`""` for
    /// one whose credential names nobody).
    people: Vec<String>,
}

impl<'a> BotCommit<'a> {
    fn of(facts: &'a CommitFacts<'_>, added: &'a [Seat], removed: &[&'a RemovedLeaf]) -> Self {
        let (added_all, removed_all) = (added, removed);
        let added: Vec<&Seat> = added.iter().filter(|seat| seat.bot).collect();
        let removed: Vec<&RemovedLeaf> = removed.iter().copied().filter(|leaf| leaf.bot).collect();
        let mut result = facts.seated_bots.clone();
        for leaf in &removed {
            if let Some(actor) = &leaf.actor {
                if let Some(i) = result.iter().position(|seated| seated == actor) {
                    result.remove(i);
                }
            }
        }
        result.extend(added.iter().map(|seat| seat.actor.clone()));
        let mut people = facts.seated_people.clone();
        for leaf in removed_all.iter().filter(|leaf| !leaf.bot) {
            let actor = leaf.actor.as_deref().unwrap_or("");
            if let Some(i) = people.iter().position(|seated| seated == actor) {
                people.remove(i);
            }
        }
        people.extend(
            added_all
                .iter()
                .filter(|seat| !seat.bot)
                .map(|seat| seat.actor.clone()),
        );
        Self {
            added,
            removed,
            result,
            people,
        }
    }
}

/// Deny 28 on the state a commit leaves: `meta` is the state after it
/// (`None` for a group with no state, or one that does not read).
///
/// Whether the group's context requires `0xF1AB` (`peachy_bot_aware`) of
/// every leaf is NOT judged (2026-11-30, docs/bots.md §A leaf that
/// doesn't read bots): a bot is seated beside a leaf whose device has not
/// updated yet. That device's build is below the served minimum, so it
/// fetches nothing until it updates, and then drains with a core that reads
/// bots. Cores before then refused such a seat (code 28) and forked.
fn refuse_bot_seats(bots: &BotCommit<'_>, meta: Option<&Map<String, Value>>) -> PolicyDecision {
    use PolicyDecision::{Allow, Deny};
    if bots.result.is_empty() {
        return Allow;
    }
    let refused = Deny(DenyReason::BotSeatedWhenDisallowed);
    let Some(meta) = meta else {
        return refused;
    };
    if bots.result.len() > MAX_BOT_LEAVES || !seats_bots(meta) {
        return refused;
    }
    // One leaf per bot: a second leaf would read under the first's entry.
    let mut distinct = bots.result.clone();
    distinct.sort();
    distinct.dedup();
    if distinct.len() != bots.result.len() {
        return refused;
    }
    // A person-to-bot chat holds one person and one bot, so a device that
    // reads it as one (it always sends there) is never sending to anybody
    // else's bot, or into anybody else's chat.
    if is_bot_dm(meta) && (bots.result.len() != 1 || !one_person(&bots.people)) {
        return refused;
    }
    let Some(entries) = bot_entries(meta, true) else {
        return refused;
    };
    if bots
        .result
        .iter()
        .all(|actor| entries.iter().any(|(named, _)| named == actor))
    {
        Allow
    } else {
        refused
    }
}

/// Judge a change of the group's state from `prior_map` (read by `policy`)
/// to `next_map` (already read as the normative reader reads it) by a
/// committer who is an admin or not: the meta half of [`judge_commit`],
/// shared with [`judge_rejoin_welcome`]. Answers the next state's admins, or
/// why the change is refused.
fn judge_state_change(
    policy: &Policy,
    prior_map: &Map<String, Value>,
    next_map: &Map<String, Value>,
    admin: bool,
    sender: &str,
) -> Result<Vec<String>, DenyReason> {
    // A group with no `adm` may keep none (its name and timer still
    // change by `pol.meta`); every other new meta names 1 to
    // [`MAX_ADMINS`] admins. Either way `pol`, `lk` and `ban` must read.
    let next_policy = match admins_of(next_map) {
        Some(Some(admins)) if !admins.is_empty() && admins.len() <= MAX_ADMINS => {
            policy_with_admins(next_map, admins)
        }
        Some(None) if !prior_map.contains_key("adm") => policy_with_admins(next_map, Vec::new()),
        _ => None,
    };
    let Some(next_policy) = next_policy else {
        return Err(DenyReason::MetaUnreadable);
    };
    let governance = !same_set(&policy.admins, &next_policy.admins)
        || key_changed(prior_map, next_map, "pol")
        || key_changed(prior_map, next_map, "dm")
        || key_changed(prior_map, next_map, "lk")
        || policy.banned != next_policy.banned
        // A ban list that did not read was judged as none; dropping or
        // rewriting it is still a change to the bans.
        || (banned_of(prior_map).is_none() && key_changed(prior_map, next_map, "ban"))
        // Bot approval, in a community's own group: an admin's.
        || key_changed(prior_map, next_map, "bap")
        // The admin devices' stamp keys: an admin's.
        || key_changed(prior_map, next_map, crate::stamps::STAMP_KEYS_KEY);
    if governance && !admin {
        return Err(DenyReason::PolicyNeedsAdmin);
    }
    // `bot` changes as `acp` does.
    let acp_like =
        key_changed(prior_map, next_map, "acp") || key_changed(prior_map, next_map, "bot");
    if acp_like && !admin && !policy.acp_any {
        return Err(DenyReason::AcpNeedsAdmin);
    }
    // `dis`, the disappearing-message timer, sits with the name, topic
    // and photo under `pol.meta`: the group "attributes" access governs
    // the timer too (docs/mls-core.md §The group's policy).
    let described = ["n", "t", "a", "dis"]
        .iter()
        .any(|key| key_changed(prior_map, next_map, key));
    if described && !admin && !policy.meta_any {
        return Err(DenyReason::MetaNeedsAdmin);
    }
    // Under `pol.meta: "adm"` the group's state is the admins' beyond the
    // keys a plain member writes: a member who could change `v`, or a key
    // this build does not know, could make the value unreadable for every
    // client, or change what a newer one reads, where only admins may.
    if !admin && !policy.meta_any {
        let unlisted = prior_map
            .keys()
            .chain(next_map.keys())
            .filter(|key| !MEMBER_KEYS_UNDER_ADMIN_META.contains(&key.as_str()))
            .any(|key| key_changed(prior_map, next_map, key));
        // ONLY ADMINS EDIT GROUP INFO: under `pol.meta: "adm"`
        // a plain member's directory change may only list groups the
        // directory did not list, after every entry it kept as it was, with
        // no `au` and within the members' caps, or move
        // the entry of a group whose admins its `ra` names them among. Taking
        // an entry away, or any other change,
        // is an admin's.
        let tombstones = dir_tombstones(prior_map);
        let dir_ok = member_directory_change(
            prior_map.get("dir"),
            next_map.get("dir"),
            sender,
            true,
            &tombstones,
        ) && member_directory_change(
            prior_map.get("xdir"),
            next_map.get("xdir"),
            sender,
            false,
            &tombstones,
        );
        if unlisted || !dir_ok {
            return Err(DenyReason::MetaNeedsAdmin);
        }
        // MEMBERS CAN'T FILL THE STATE: a member's `inv` stays
        // small.
        if key_changed(prior_map, next_map, "inv") && !member_inv_within_cap(next_map.get("inv")) {
            return Err(DenyReason::MetaNeedsAdmin);
        }
    }
    Ok(next_policy.admins)
}

/// The inputs of [`judge_rejoin_welcome`]: a Welcome into a group this
/// device knew.
#[derive(Debug, Clone)]
pub struct RejoinFacts<'a> {
    /// The state this device last judged valid in the group: when its policy
    /// refused a member's commit there, the state it held then; else the
    /// copy it holds, or kept when it forgot one a head vouched for.
    pub kept: &'a [u8],
    /// The Welcome's signer (its GroupInfo's), `""` when it does not
    /// identify.
    pub signer: &'a str,
    /// The signer's leaf is a bot's.
    pub signer_is_bot: bool,
    /// The state the Welcome carries, `None` when it carries none. Read where
    /// the kept state is an event's, and, where it is not, for `ee` alone (a
    /// chat never becomes an event).
    pub welcome: Option<&'a [u8]>,
}

/// THE REJOIN RULE: whether a device takes a Welcome back into the SAME
/// group it knew, judged against the state it last judged valid there.
///
/// In a group whose kept state is governed and names admins (after lost
/// envelopes, a fork the server's head shows, or a commit its policy
/// refused), a Welcome is taken only from one of them, a person, never a bot
/// ([`DenyReason::RejoinNeedsAdmin`]): the branch a refused commit makes
/// holds its committer, and a rejoin from them would seat an honest device
/// there. Any other Welcome is taken, and what changed while the device was
/// away is told, not refused (`RejoinReport`).
///
/// AN EVENT STAYS THE EVENT IT WAS (docs/events.md §The rules):
/// where the kept state carries a readable `ee`, the Welcome's state must be
/// one an event keeps, with `x` still set if it was, and its signer one of
/// the kept state's admins, whether or not the kept state reads as governed
/// ([`DenyReason::EventStateInvalid`], [`DenyReason::RejoinNeedsAdmin`]). So
/// nobody hands a device back a chat, or another event, under the id of an
/// event it knew.
pub fn judge_rejoin_welcome(f: &RejoinFacts<'_>) -> PolicyDecision {
    let parsed = parse(f.kept);
    let policy = closed_policy_of(parsed.as_ref());
    if let Some(before) = parsed.as_ref().and_then(crate::event::event_of) {
        let after = f
            .welcome
            .filter(|bytes| crate::event::event_bytes_fit(bytes))
            .and_then(parse_new)
            .filter(crate::event::state_keeps_event)
            .and_then(|state| crate::event::event_of(&state));
        let Some(after) = after else {
            return PolicyDecision::Deny(DenyReason::EventStateInvalid);
        };
        if before.contains_key("x") && !after.contains_key("x") {
            return PolicyDecision::Deny(DenyReason::EventStateInvalid);
        }
        let admin =
            !f.signer.is_empty() && !f.signer_is_bot && policy.admins.iter().any(|a| a == f.signer);
        return if admin {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny(DenyReason::RejoinNeedsAdmin)
        };
    }
    // A CHAT NEVER BECOMES AN EVENT, through a Welcome as through a commit
    // (docs/events.md §The rules, rule 1): a device that kept a
    // state with no `ee` refuses a Welcome back into the same group whose
    // state carries one.
    if parsed.is_some() && f.welcome.is_some_and(crate::event::carries_event_key) {
        return PolicyDecision::Deny(DenyReason::EventStateInvalid);
    }
    if !parsed.as_ref().is_some_and(governed) || policy.admins.is_empty() {
        return PolicyDecision::Allow;
    }
    let admin =
        !f.signer.is_empty() && !f.signer_is_bot && policy.admins.iter().any(|a| a == f.signer);
    if admin {
        PolicyDecision::Allow
    } else {
        PolicyDecision::Deny(DenyReason::RejoinNeedsAdmin)
    }
}

/// Judge one commit: what the committer checks before it sends, and what
/// every receiver refuses. See the module header for the rule. A group with
/// no meta at all is not judged, unless the tree it leaves holds a bot leaf.
pub fn judge_commit(facts: &CommitFacts<'_>) -> PolicyDecision {
    use PolicyDecision::{Allow, Deny};
    let Some(prior_meta) = facts.prior_meta else {
        // THE FOUNDING OF AN EVENT (docs/events.md §The rules): the
        // one commit that may write `ee`, judged for the state an event
        // keeps and the capability its group requires. A founding that
        // writes no `ee` is judged exactly as before.
        if let Some(new_meta) = facts.new_meta {
            if crate::event::carries_event_key(new_meta) {
                let Some(next) = parse_new(new_meta) else {
                    return Deny(DenyReason::MetaUnreadable);
                };
                if !crate::event::event_bytes_fit(new_meta)
                    || !crate::event::state_keeps_event(&next)
                    || !facts.events_required
                {
                    return Deny(DenyReason::EventStateInvalid);
                }
                // AN EVENT IS FOUNDED ALONE: the tree before the founding
                // holds only the committer's own account, so nobody who
                // joined a chat finds it an event a commit later. A group
                // with no state is not judged otherwise, at any epoch, so
                // this is what makes "the founding" the group's beginning.
                let alone = !facts.sender.is_empty()
                    && !facts.sender_is_bot
                    && facts.seated_bots.is_empty()
                    && !facts.seated_people.is_empty()
                    && facts.seated_people.iter().all(|p| p == facts.sender);
                if !alone {
                    return Deny(DenyReason::EventStateInvalid);
                }
                // AND NAMES ITS FOUNDER ITS ONE HOST: every host holds a
                // leaf that carries their stamp key, and at the founding
                // only the founder holds a leaf at all. Anybody else
                // becomes a host later, once seated, by a commit that is
                // refused until their leaf carries a key
                // ([`DenyReason::AdminNeedsStampKey`]).
                let admins = crate::orders::admins(&Value::Object(next.clone()));
                if admins.len() != 1 || admins[0] != facts.sender {
                    return Deny(DenyReason::EventStateInvalid);
                }
            }
        }
        return judge_bots_without_state(facts);
    };
    // Never falls open: a meta that names no readable policy is judged as
    // a group with no admin, every unreadable part closed.
    let parsed = parse(prior_meta);
    let policy = closed_policy_of(parsed.as_ref());
    let prior_map = parsed.unwrap_or_default();
    let prior_is_event = crate::event::event_of(&prior_map).is_some();
    // An unidentified sender is nobody: never an admin, and nothing it adds
    // or removes is its own. Fails closed, so a lapsed leaf can pass no rule
    // an identified non-admin could not.
    let identified = !facts.sender.is_empty();
    // A bot is never an admin, whatever `adm` names.
    let admin =
        identified && !facts.sender_is_bot && policy.admins.iter().any(|a| a == facts.sender);
    let own = |actor: &str| identified && actor == facts.sender;

    // A BOT LEAF ADDS PEOPLE AS ANY MEMBER DOES (2026-11-16: bots and
    // people write first under the same rules): where `pol.add` or the link
    // lets any member add, judged below like anybody's add. It never seats a
    // bot, removes anyone else or changes the state, whatever the policy
    // says: a bot is never an admin.
    if facts.sender_is_bot {
        if facts.added.iter().any(|seat| seat.bot) {
            return Deny(DenyReason::AddNeedsAdmin);
        }
        if facts
            .removed
            .iter()
            .any(|leaf| !leaf.actor.as_deref().is_some_and(own))
        {
            return Deny(DenyReason::RemoveNeedsAdmin);
        }
        if facts.new_meta.is_some() {
            return Deny(DenyReason::MetaNeedsAdmin);
        }
    }

    // A banned actor is never added, not even as a reseat of a leaf they
    // still hold: checked on every Add before reseats cancel out.
    if facts
        .added
        .iter()
        .any(|seat| policy.banned.contains(&seat.actor))
    {
        return Deny(DenyReason::AddBanned);
    }

    // Reseats cancel out, one removed leaf against one added leaf of the
    // same seat: actor, device and account key. The device key is not
    // compared here: a reseat under another one is refused by the adder,
    // and by the receiver outside this policy (`RemovedLeaf::is_reseated_by`).
    let mut added = facts.added.clone();
    // `aw` of the state the commit leaves (the prior one when it sets
    // none): who a lagging leaf's removal may take out. A new state that
    // does not read awaits nobody here, and is refused below.
    let next_awaited: Vec<String> = match facts.new_meta {
        Some(new_meta) => parse_new(new_meta)
            .and_then(|m| awaited_of(&m))
            .unwrap_or_default(),
        None => awaited_of(&prior_map).unwrap_or_default(),
    };
    let mut removed: Vec<&RemovedLeaf> = Vec::new();
    for leaf in &facts.removed {
        if let Some(i) = added.iter().position(|seat| leaf.is_reseated_by(seat)) {
            added.remove(i);
            continue;
        }
        removed.push(leaf);
    }

    for Seat { actor, bot, .. } in &added {
        // A bot leaf is seated by a committer `pol.bot` allows, never by
        // `pol.add` or the link.
        if *bot {
            let may_reseat = removed.iter().any(|leaf| leaf.bot);
            if !admin && !pol_bot_any(&prior_map) && !may_reseat {
                return Deny(DenyReason::BotMetaNeedsAdder);
            }
            continue;
        }
        // ONLY A HOST SEATS ANYONE IN AN EVENT (docs/events.md
        // §Admitting people): there a link that needs no approval means a
        // host's device seats an asker without a tap, never that a guest's
        // device may.
        let link_admits = policy.link_admits && !prior_is_event;
        if !own(actor) && !admin && !policy.add_any && !link_admits {
            return Deny(DenyReason::AddNeedsAdmin);
        }
    }
    let bots = BotCommit::of(facts, &added, &removed);
    let prior_governed = governed(&prior_map);
    let mut removed_people: Vec<&str> = Vec::new();
    for leaf in removed {
        // Removing a bot leaf is open to any member, whatever `pol.rm` says.
        if leaf.bot {
            continue;
        }
        if let Some(actor) = &leaf.actor {
            removed_people.push(actor);
        }
        match &leaf.actor {
            None => {}
            Some(actor) if own(actor) => {}
            Some(_) if admin => {}
            // ONLY ADMINS REMOVE AN ADMIN: in a governed
            // group, removing a leaf of somebody `adm` names takes an admin
            // whatever `pol.rm` says. `rm: "any"` still lets a member carry
            // an order against a plain member.
            Some(actor) if prior_governed && policy.admins.iter().any(|a| a == actor) => {
                return Deny(DenyReason::RemoveNeedsAdmin)
            }
            // AN EXPIRED LEAF (docs/bots.md §An expired device): a
            // person's leaf that lacks `peachy_bot_aware` is any member's to
            // take out, where the state the commit leaves awaits its person
            // (`aw`), so the person stays a member and asks back in.
            Some(actor)
                if identified && leaf.lagging && next_awaited.iter().any(|a| a == actor) => {}
            Some(_) if policy.rm_any => {}
            Some(_) => return Deny(DenyReason::RemoveNeedsAdmin),
        }
    }

    let mut next_state: Option<Map<String, Value>> = None;
    let mut next_admins: Option<Vec<String>> = None;
    if let Some(new_meta) = facts.new_meta {
        let Some(next_map) = parse_new(new_meta) else {
            return Deny(DenyReason::MetaUnreadable);
        };
        let sender = if identified { facts.sender } else { "" };
        match judge_state_change(&policy, &prior_map, &next_map, admin, sender) {
            Ok(admins) => next_admins = Some(admins),
            Err(reason) => return Deny(reason),
        }
        if next_map.contains_key(crate::event::EVENT_STATE_KEY)
            && !crate::event::event_bytes_fit(new_meta)
        {
            return Deny(DenyReason::EventStateInvalid);
        }
        if let PolicyDecision::Deny(reason) = judge_event_change(&prior_map, &next_map, admin) {
            return Deny(reason);
        }
        if key_changed(&prior_map, &next_map, AWAITED_KEY) {
            let may_remove = admin || policy.rm_any;
            if let Deny(reason) =
                judge_awaited_change(facts, &prior_map, &next_map, &added, may_remove)
            {
                return Deny(reason);
            }
        }
        next_state = Some(next_map);
    }
    // AN EVENT'S GROUP REQUIRES `peachy_events`, after every commit.
    if !facts.events_required
        && crate::event::event_of(next_state.as_ref().unwrap_or(&prior_map)).is_some()
    {
        return Deny(DenyReason::EventStateInvalid);
    }

    // A GOVERNED GROUP KEEPS AN ADMIN: a commit
    // that takes the last admin who holds a leaf out of a governed group,
    // by removing their leaves or by changing `adm`, is refused, whoever
    // commits it. Judged only where some admin held a leaf before, so a
    // group that already had none (a state from before this rule) is not
    // frozen by it; its next admin change mends it.
    let next_governed = next_state.as_ref().map_or(prior_governed, governed);
    if prior_governed || next_governed {
        let before = seated_admins(&policy.admins, &facts.seated_people);
        let mut result_people: Vec<String> = facts.seated_people.clone();
        for actor in &removed_people {
            if let Some(i) = result_people.iter().position(|p| p == actor) {
                result_people.remove(i);
            }
        }
        result_people.extend(added.iter().filter(|s| !s.bot).map(|s| s.actor.clone()));
        let after_admins = next_admins.as_deref().unwrap_or(&policy.admins);
        if before > 0 && seated_admins(after_admins, &result_people) == 0 {
            return Deny(DenyReason::NoAdminLeft);
        }
    }

    // THE BOT RULES (the module header). Nothing below fires unless the
    // state before or after the commit carries a bot key or the tree a bot
    // leaf, so a group with neither is judged exactly as above.
    let bot_involved = has_bot_keys(&prior_map)
        || next_state.as_ref().is_some_and(has_bot_keys)
        || facts.sender_is_bot
        || !facts.seated_bots.is_empty()
        || !bots.added.is_empty()
        || !bots.removed.is_empty();
    if !bot_involved {
        return Allow;
    }
    let next_map = next_state.as_ref().unwrap_or(&prior_map);

    // A person-to-bot chat is one from its founding, and only then: `bot`
    // moves to or from `"dm"` in no commit on a group that has a state, so a
    // chat of people never becomes one their devices would always send in.
    let dm_mode = |map: &Map<String, Value>| map.get("bot") == Some(&Value::String("dm".into()));
    if next_state.is_some()
        && key_changed(&prior_map, next_map, "bot")
        && (dm_mode(&prior_map) || dm_mode(next_map))
    {
        return Deny(DenyReason::BotSeatedWhenDisallowed);
    }

    if let PolicyDecision::Deny(reason) = judge_bot_entries(
        facts,
        &bots,
        &prior_map,
        next_map,
        admin,
        identified,
        admin || pol_bot_any(&prior_map),
    ) {
        return Deny(reason);
    }
    refuse_bot_seats(&bots, Some(next_map))
}

/// WHO SEATED A JOINER INTO AN EVENT, AND UNDER WHOSE KEYS (docs/protocol/
/// events.md §The rules), judged twice on every event Welcome: over the
/// tree the Welcome brings, before it is staged ([`judge_welcome`]), and
/// over the verified tree of the group it makes, before that group is kept
/// (`Client::take_seat`). `state` is the event's parsed state and `meta`
/// its bytes; `leaf_keys` every person leaf's stamp key.
///
/// - The signer is a host: a person the state's `adm` names
///   ([`DenyReason::AddNeedsAdmin`]). A guest cannot seat an asker into a
///   copy of the event it made up. OR the signer is the joiner's own
///   person (`joiner`, never a bot): a guest's device seating its own
///   person's new device, the own-scope Add every governed group allows
///   (docs/delivery.md §Own-scope commits). That copy could fool
///   nobody but the person who made it.
/// - Every host holds their key in the tree: each `adm` entry has a leaf
///   that carries a stamp key, and `stk` is exactly those keys, as a
///   founding's is judged ([`crate::stamps::judge_leaf_keys`];
///   [`DenyReason::StampKeysInvalid`]). Nobody is drawn as a host on a
///   claim alone, whoever signed.
pub fn judge_event_hosts(
    state: &Map<String, Value>,
    meta: &[u8],
    signer: &str,
    signer_is_bot: bool,
    joiner: &str,
    leaf_keys: &[crate::stamps::LeafKey],
) -> PolicyDecision {
    let admins = crate::orders::admins(&Value::Object(state.clone()));
    let person = !signer.is_empty() && !signer_is_bot;
    let host = person && admins.iter().any(|a| a == signer);
    let own = person && signer == joiner;
    if !host && !own {
        return PolicyDecision::Deny(DenyReason::AddNeedsAdmin);
    }
    // Each host's own key, and no two hosts with the same one. A leaf's
    // stamp key carries no proof that its device holds the private half, so
    // a guest's leaf can copy a host's public key; `keys_from_leaves` would
    // then name that host's key once and pass over the copier, and a copy
    // naming the guest a host would still match the handle's live set.
    let mut seen: Vec<String> = Vec::with_capacity(admins.len());
    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(admins.len());
    for admin in &admins {
        let actor = admin.to_ascii_lowercase();
        if seen.contains(&actor) {
            continue;
        }
        let Some(key) = crate::stamps::person_key(&actor, leaf_keys) else {
            return PolicyDecision::Deny(DenyReason::StampKeysInvalid);
        };
        if keys.contains(&key) {
            return PolicyDecision::Deny(DenyReason::StampKeysInvalid);
        }
        seen.push(actor);
        keys.push(key);
    }
    crate::stamps::judge_leaf_keys(None, meta, leaf_keys)
}

/// THE EVENT RULES on a commit that sets a state where one stood
/// (docs/events.md §The rules). Nothing here fires unless the state
/// before or after carries `ee`, so a group with neither is judged exactly
/// as before.
///
/// 1. `ee` is written only by the founding: a state that had no readable
///    `ee` gains none.
/// 2. Never removed: where a readable `ee` stood, the new state carries one
///    that reads.
/// 3. The new state is one an event keeps ([`crate::event::state_keeps_event`]).
/// 4. Only an admin changes `ee` ([`DenyReason::MetaNeedsAdmin`]).
/// 5. `x` is never removed.
fn judge_event_change(
    prior: &Map<String, Value>,
    next: &Map<String, Value>,
    admin: bool,
) -> PolicyDecision {
    use PolicyDecision::{Allow, Deny};
    let Some(before) = crate::event::event_of(prior) else {
        return if next.contains_key(crate::event::EVENT_STATE_KEY) {
            Deny(DenyReason::EventStateInvalid)
        } else {
            Allow
        };
    };
    let Some(after) = crate::event::event_of(next) else {
        return Deny(DenyReason::EventStateInvalid);
    };
    if !crate::event::state_keeps_event(next) {
        return Deny(DenyReason::EventStateInvalid);
    }
    if before.contains_key("x") && !after.contains_key("x") {
        return Deny(DenyReason::EventStateInvalid);
    }
    if key_changed(prior, next, crate::event::EVENT_STATE_KEY) && !admin {
        return Deny(DenyReason::MetaNeedsAdmin);
    }
    Allow
}

/// `bots` against the bot leaves a commit adds and removes (the module
/// header): deny 25 or 26, or allow.
fn judge_bot_entries(
    facts: &CommitFacts<'_>,
    bots: &BotCommit<'_>,
    prior_map: &Map<String, Value>,
    next_map: &Map<String, Value>,
    admin: bool,
    identified: bool,
    may_add_bot: bool,
) -> PolicyDecision {
    use PolicyDecision::{Allow, Deny};
    let before = bot_entries(prior_map, false);
    let removed_actors: Vec<&str> = bots
        .removed
        .iter()
        .filter_map(|leaf| leaf.actor.as_deref())
        .collect();
    // `bat`, the seating high-water mark, moves only in an add (i), to the
    // appended entry's `at`.
    let bat_changed = facts.new_meta.is_some() && key_changed(prior_map, next_map, "bat");
    if facts.new_meta.is_none() || !key_changed(prior_map, next_map, "bots") {
        if bat_changed {
            return Deny(DenyReason::BotMetaNeedsAdder);
        }
        // Unchanged. A bot added here is named only if `bots` already names
        // it (deny 28 judges that); a bot removed here must take its entry
        // with it, unless the same commit seats the same bot again (iv).
        // A bot added beside a removal that is not its own re-seat is a
        // mismatch, whoever commits it.
        // A re-seat is the same bot on the same device under the same
        // account key: a bot whose keys were reset
        // names a new device, a leaf under another account key for that
        // device id is a new seat, and either comes back only by an add. (A
        // leaf under another device key alone is refused by every receiver,
        // outside this policy: `RemovedLeaf::is_reseated_by`.)
        let same_seat = |leaf: &RemovedLeaf, seat: &Seat| {
            leaf.actor.as_deref() == Some(seat.actor.as_str())
                && leaf.device == seat.device
                && leaf.account_key == seat.account_key
        };
        let reseats = |actor: &str| {
            bots.removed.iter().any(|leaf| {
                leaf.actor.as_deref() == Some(actor)
                    && bots.added.iter().any(|seat| same_seat(leaf, seat))
            })
        };
        let kept_entry = before.as_ref().is_some_and(|entries| {
            entries
                .iter()
                .any(|(actor, _)| removed_actors.contains(&actor.as_str()) && !reseats(actor))
        });
        // A bot leaf added under an entry `bots` already names, other than
        // that same device's re-seat, is a mismatch whoever commits it: a
        // bot's new device inherits no seating, and comes back only by an
        // add under a new `at`.
        let named_before = |actor: &str| {
            before
                .as_ref()
                .is_some_and(|entries| entries.iter().any(|(named, _)| named == actor))
        };
        let stray_add = bots.added.iter().any(|seat| {
            !bots.removed.iter().any(|leaf| same_seat(leaf, seat))
                && (!may_add_bot || named_before(&seat.actor))
        });
        return if kept_entry || stray_add {
            Deny(DenyReason::BotEntryMismatch)
        } else {
            Allow
        };
    }
    // A list that does not read, before or after, fits none of the three
    // changes.
    let (Some(before), Some(after)) = (before, bot_entries(next_map, false)) else {
        return Deny(DenyReason::BotMetaNeedsAdder);
    };
    // (iii) An admin changes grants or owners, and nothing else, with no bot
    // leaf added or removed.
    if bots.added.is_empty()
        && bots.removed.is_empty()
        && only_grants_or_owners_differ(&before, &after)
    {
        return if admin && !bat_changed {
            Allow
        } else {
            Deny(DenyReason::BotMetaNeedsAdder)
        };
    }
    // (i) and (ii): the entries before, less the removed bots' (each of
    // which must have one), and the added bot's appended.
    let mut expected: Vec<&(String, Value)> = Vec::with_capacity(before.len());
    for entry in &before {
        if !removed_actors.contains(&entry.0.as_str()) {
            expected.push(entry);
        }
    }
    if before.len() - expected.len() != removed_actors.len() {
        return Deny(DenyReason::BotEntryMismatch);
    }
    match bots.added.as_slice() {
        [] => {
            let same =
                after.len() == expected.len() && after.iter().zip(&expected).all(|(a, e)| a == *e);
            if same && bat_changed {
                Deny(DenyReason::BotMetaNeedsAdder)
            } else if same {
                Allow
            } else if bots.removed.is_empty() {
                Deny(DenyReason::BotMetaNeedsAdder)
            } else {
                Deny(DenyReason::BotEntryMismatch)
            }
        }
        // Seating a bot by changing `bots` is the adder's (i); a re-seat
        // leaves `bots` as it was (iv), so it never reaches here.
        [_] if !may_add_bot => Deny(DenyReason::BotMetaNeedsAdder),
        [seat] => {
            let kept = after.len() == expected.len() + 1
                && after.iter().zip(&expected).all(|(a, e)| a == *e);
            let appended = after.last().is_some_and(|(actor, entry)| {
                *actor == seat.actor
                    && identified
                    && entry.get("by").and_then(Value::as_str) == Some(facts.sender)
            });
            // A NEW `at` FOR EVERY SEATING: above every `at` the group's
            // seatings had (`bat`), and `bat` raised to it, so a re-add can
            // never reuse a seating's `at`. At the ceiling `bat` saturates: a
            // seating at MAX_BOT_TIME once left
            // no `at` above it that reads, and no bot could be seated again.
            let at = after
                .last()
                .and_then(|(_, entry)| entry.get("at"))
                .and_then(Value::as_u64);
            let fresh = match (at, bat_of(prior_map)) {
                (Some(at), Some(floor)) => {
                    (at > floor || (at == MAX_BOT_TIME && floor == MAX_BOT_TIME))
                        && bat_of(next_map) == Some(at)
                }
                _ => false,
            };
            if kept && appended && fresh {
                Allow
            } else {
                Deny(DenyReason::BotEntryMismatch)
            }
        }
        // One commit seats one bot.
        _ => Deny(DenyReason::BotEntryMismatch),
    }
}

/// A group with no state: not judged, unless the tree the commit leaves
/// holds a bot leaf, which no state seats (deny 28) unless the commit sets
/// one that does; and a bot leaf commits nothing but its own path there
/// either.
fn judge_bots_without_state(facts: &CommitFacts<'_>) -> PolicyDecision {
    use PolicyDecision::{Allow, Deny};
    let removed: Vec<&RemovedLeaf> = facts.removed.iter().collect();
    let bots = BotCommit::of(facts, &facts.added, &removed);
    if !facts.sender_is_bot && bots.result.is_empty() {
        return Allow;
    }
    if facts.sender_is_bot {
        let own = |actor: &str| !facts.sender.is_empty() && actor == facts.sender;
        if facts
            .removed
            .iter()
            .any(|leaf| !leaf.actor.as_deref().is_some_and(own))
        {
            return Deny(DenyReason::RemoveNeedsAdmin);
        }
        // A BOT FOUNDS ITS OWN PERSON-TO-BOT CHAT, AND NOTHING ELSE: in its
        // group of one, one commit sets that chat's state and seats one
        // person's devices ([`founds_own_bot_dm`]). Any other add or state
        // there is refused as before.
        if (!facts.added.is_empty() || facts.new_meta.is_some()) && !founds_own_bot_dm(facts) {
            return Deny(if facts.added.is_empty() {
                DenyReason::MetaNeedsAdmin
            } else {
                DenyReason::AddNeedsAdmin
            });
        }
    }
    let next = facts.new_meta.and_then(parse_new);
    // THE COMMIT THAT FIRST SETS THE STATE AND SEATS A BOT WRITES ITS OWN
    // SEATING: every entry it writes names the
    // committer as `by`, and `bat` is the latest `at` among them, as rule
    // (i) asks of a seating in a group with state. Otherwise any member of a
    // call link's group could seat a bot under somebody else's name. A bot
    // founding its own chat names itself.
    if !bots.result.is_empty() {
        if let Some(next) = next.as_ref() {
            if !seated_by_sender(next, facts.sender) {
                return Deny(DenyReason::BotEntryMismatch);
            }
        }
    }
    refuse_bot_seats(&bots, next.as_ref())
}

/// A BOT'S FOUNDING OF ITS OWN PERSON-TO-BOT CHAT (2026-11-16; docs/
/// protocol/bots.md §Bot accounts, "Writing first"): the committer is a bot
/// leaf alone in a group with no state, and its commit sets a person-to-bot
/// chat's state (`dm: true`, `bot: "dm"`) naming exactly one admin, a person
/// who is not the bot, and adds only that person's leaves (at least one).
/// What the state's `bots` entry and `bat` must say is judged after
/// this as for any founding that seats a bot (`seated_by_sender`,
/// `refuse_bot_seats`).
fn founds_own_bot_dm(facts: &CommitFacts<'_>) -> bool {
    if facts.sender.is_empty()
        || facts.prior_meta.is_some()
        || !facts.removed.is_empty()
        || facts.added.is_empty()
        || !facts.seated_people.is_empty()
        || facts.seated_bots.as_slice() != [facts.sender.to_owned()]
    {
        return false;
    }
    let Some(next) = facts.new_meta.and_then(parse_new) else {
        return false;
    };
    if !is_bot_dm(&next) {
        return false;
    }
    let Some(Some(admins)) = admins_of(&next) else {
        return false;
    };
    let [person] = admins.as_slice() else {
        return false;
    };
    !person.is_empty()
        && person != facts.sender
        && facts
            .added
            .iter()
            .all(|seat| !seat.bot && seat.actor == *person)
}

/// Whether every `bots` entry names `sender` as its `by`, with `bat` the
/// latest of their `at`s: the state a seating by `sender` writes. False
/// when `bots` does not read or names nothing, or `sender` is nobody.
fn seated_by_sender(map: &Map<String, Value>, sender: &str) -> bool {
    let Some(entries) = bot_entries(map, false) else {
        return false;
    };
    if sender.is_empty() || entries.is_empty() {
        return false;
    }
    let by_sender = entries
        .iter()
        .all(|(_, entry)| entry.get("by").and_then(Value::as_str) == Some(sender));
    let latest = entries
        .iter()
        .filter_map(|(_, entry)| entry.get("at").and_then(Value::as_u64))
        .max();
    by_sender && latest.is_some() && bat_of(map) == latest
}

/// Whether a state's `bots` entries are ones commits could have left: no `at`
/// above `bat` (a seating raises `bat` to
/// its `at`, and nothing lowers it), and no `by` naming one of `bots`, the
/// tree's bot leaves (an adder is the person who committed the seating),
/// except a person-to-bot chat's own bot named as its own `by`: the bot
/// founded that chat ([`founds_own_bot_dm`]).
fn entries_could_be_left(map: &Map<String, Value>, bots: &[String]) -> bool {
    let (Some(entries), Some(bat)) = (bot_entries(map, false), bat_of(map)) else {
        return false;
    };
    let bot_dm = is_bot_dm(map);
    entries.iter().all(|(actor, entry)| {
        let at_ok = entry
            .get("at")
            .and_then(Value::as_u64)
            .is_some_and(|at| at <= bat);
        let by_person = entry
            .get("by")
            .and_then(Value::as_str)
            .is_some_and(|by| !bots.iter().any(|bot| bot == by) || (bot_dm && by == actor));
        at_ok && by_person
    })
}

/// A JOINER'S JUDGEMENT OF ITS WELCOME (the module header): the bot rules,
/// on the group it is joining rather than on a commit. The tree and state
/// the Welcome carries must be one a commit could have left (deny 28). A
/// bot's Welcome (its own person-to-bot chat, or a person it added where any
/// member may add) is a request on the joiner's device, as a stranger's is.
/// The one thing judged of who committed it: a bot leaf's Welcome into a
/// person-to-bot chat is its own founding, so its entry must name the bot
/// itself as `by`, as the founding commit must ([`seated_by_sender`]). One
/// naming the person would make the bot's chat look as if the person had
/// opened it. A tree with no bot leaf is
/// allowed.
pub fn judge_welcome(facts: &WelcomeFacts<'_>) -> PolicyDecision {
    // AN EVENT'S WELCOME (docs/events.md §The rules): a joiner
    // refuses a group whose state carries `ee` unless it is a state an event
    // keeps and the group requires `peachy_events`.
    if let Some(meta) = facts.meta {
        if crate::event::carries_event_key(meta) {
            let state = parse_new(meta)
                .filter(|_| crate::event::event_bytes_fit(meta))
                .filter(crate::event::state_keeps_event);
            let Some(state) = state else {
                return PolicyDecision::Deny(DenyReason::EventStateInvalid);
            };
            if !facts.events_required {
                return PolicyDecision::Deny(DenyReason::EventStateInvalid);
            }
            let hosts = judge_event_hosts(
                &state,
                meta,
                facts.signer,
                facts.sender_is_bot,
                facts.joiner,
                &facts.leaf_keys,
            );
            if hosts != PolicyDecision::Allow {
                return hosts;
            }
        }
    }
    if facts.bots.is_empty() {
        return PolicyDecision::Allow;
    }
    let bots = BotCommit {
        added: Vec::new(),
        removed: Vec::new(),
        result: facts.bots.clone(),
        people: facts.people.clone(),
    };
    let meta = facts.meta.and_then(parse_new);
    let decision = refuse_bot_seats(&bots, meta.as_ref());
    if decision != PolicyDecision::Allow {
        return decision;
    }
    match meta.as_ref() {
        Some(meta) if !entries_could_be_left(meta, &facts.bots) => {
            PolicyDecision::Deny(DenyReason::BotSeatedWhenDisallowed)
        }
        Some(meta) if facts.sender_is_bot && is_bot_dm(meta) && !names_itself(meta) => {
            PolicyDecision::Deny(DenyReason::BotSeatedWhenDisallowed)
        }
        _ => PolicyDecision::Allow,
    }
}

/// Whether every `bots` entry names its own bot as `by`: what a bot's
/// founding of its own person-to-bot chat writes. False when `bots` does not
/// read or names nothing.
fn names_itself(map: &Map<String, Value>) -> bool {
    let Some(entries) = bot_entries(map, false) else {
        return false;
    };
    !entries.is_empty()
        && entries
            .iter()
            .all(|(actor, entry)| entry.get("by").and_then(Value::as_str) == Some(actor.as_str()))
}

/// AN OWN-SCOPE COMMIT (the module header): one whose only
/// changes are `removed` and `added` (`changes_else` false: it sets no
/// state and carries no proposal of anybody else's), each a leaf of
/// `committer`'s actor, of the committer's kind (a person's for a person, a
/// bot's for a bot), under `committer`'s account identity key. A committer
/// that names nobody or carries no account key makes none; neither does a
/// removed leaf nobody can identify, nor a bot's add (a bot holds one
/// leaf). A commit with no change at all (a renewal: the committer's own
/// update path) is one, a bot's included.
pub fn is_own_scope(
    committer: &Seat,
    removed: &[RemovedLeaf],
    added: &[Seat],
    changes_else: bool,
) -> bool {
    let Some(key) = committer.account_key else {
        return false;
    };
    let mine = |actor: &str, account_key: Option<[u8; 32]>, bot: bool| {
        bot == committer.bot && actor == committer.actor && account_key == Some(key)
    };
    !changes_else
        && !committer.actor.is_empty()
        && (!committer.bot || added.is_empty())
        && removed.iter().all(|leaf| {
            leaf.actor
                .as_deref()
                .is_some_and(|actor| mine(actor, leaf.account_key, leaf.bot))
        })
        && added
            .iter()
            .all(|seat| mine(&seat.actor, seat.account_key, seat.bot))
}

/// A RESYNC (the module header): an external commit by `joiner`,
/// the new leaf, into a group whose state before it is `prior_meta` and
/// whose tree before it is `tree`, removing `removed`. Allowed only in a
/// governed group, as an own-scope commit ([`is_own_scope`]) of a person
/// (or a bot) `tree` holds a leaf of, of the joiner's kind, under the
/// joiner's account key, who is not
/// banned, from a device no leaf the commit keeps already seats. A bot's
/// resync must remove exactly its own leaf: the same device id under the
/// same account key (rule (iv)'s re-seat). Anything
/// else is [`DenyReason::ExternalJoin`], as every other external commit is
/// ([`crate::rules`]); a banned person is [`DenyReason::AddBanned`].
pub fn judge_resync(
    prior_meta: Option<&[u8]>,
    joiner: &Seat,
    tree: &[Seat],
    removed: &[RemovedLeaf],
) -> PolicyDecision {
    judge_resync_restored(prior_meta, joiner, tree, removed, false)
}

/// [`judge_resync`], for a device that may be RESTORED from the PIN:
/// `restored` says its restore proof held
/// ([`crate::stamps::restore_proven`]: signed by the stamp key a leaf of its
/// person carries, over its own leaf's key). Such a device belongs under its
/// new account key as well as under the one its person's leaves carry, so
/// the person keeps their seat and role; every other rule stands.
pub fn judge_resync_restored(
    prior_meta: Option<&[u8]>,
    joiner: &Seat,
    tree: &[Seat],
    removed: &[RemovedLeaf],
    restored: bool,
) -> PolicyDecision {
    use PolicyDecision::{Allow, Deny};
    let Some(parsed) = prior_meta.and_then(parse) else {
        return Deny(DenyReason::ExternalJoin);
    };
    if !governed(&parsed) || !is_own_scope(joiner, removed, &[], false) {
        return Deny(DenyReason::ExternalJoin);
    }
    if closed_policy_of(Some(&parsed))
        .banned
        .contains(&joiner.actor)
    {
        return Deny(DenyReason::AddBanned);
    }
    // A bot holds no PIN, so it is never restored.
    let restored = restored && !joiner.bot;
    let belongs = tree.iter().any(|leaf| {
        leaf.bot == joiner.bot
            && leaf.actor == joiner.actor
            && (restored || leaf.account_key == joiner.account_key)
    });
    // One device, one leaf: the joining device holds no leaf the commit
    // keeps.
    let seated = joiner.device.is_some()
        && tree.iter().any(|leaf| {
            leaf.actor == joiner.actor
                && leaf.device == joiner.device
                && !removed.iter().any(|gone| {
                    gone.actor.as_deref() == Some(leaf.actor.as_str()) && gone.device == leaf.device
                })
        });
    if !belongs || seated {
        return Deny(DenyReason::ExternalJoin);
    }
    // A bot's resync is only rule (iv)'s re-seat: the same device takes back
    // its own leaf, and nothing else. A bot on another device comes back
    // only by an add.
    if joiner.bot && !matches!(removed, [gone] if gone.is_reseated_by(joiner)) {
        return Deny(DenyReason::ExternalJoin);
    }
    Allow
}

/// One person, one account key (the module header). `kept` is every leaf of
/// the tree the commit leaves in place, `added` every leaf it adds, and
/// `reader` the reader's own actor and account key when it has one.
///
/// Refused as [`DenyReason::AccountKeyConflict`] when an added leaf's actor
/// is the reader's and its key is not the reader's, or when an added leaf
/// and any other leaf of its actor, kept or added, both carry a key and the
/// keys differ. Leaves the commit does not add are not judged against each
/// other: a tree that already holds two keys for one person was let in by a
/// build without this rule, and refusing every commit on it would freeze the
/// group rather than mend it. Removing the old leaves mends it.
pub fn judge_account_keys(
    reader: Option<(&str, &[u8; 32])>,
    kept: &[Seat],
    added: &[Seat],
) -> PolicyDecision {
    for seat in added {
        if let Some((actor, key)) = reader {
            if seat.actor == actor && seat.account_key.as_ref() != Some(key) {
                return PolicyDecision::Deny(DenyReason::AccountKeyConflict);
            }
        }
        let Some(key) = seat.account_key else {
            continue;
        };
        let conflicts = kept
            .iter()
            .chain(added)
            .any(|other| other.actor == seat.actor && other.account_key.is_some_and(|k| k != key));
        if conflicts {
            return PolicyDecision::Deny(DenyReason::AccountKeyConflict);
        }
    }
    PolicyDecision::Allow
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
    const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
    const CY: &str = "cccccccc-0000-4000-8000-000000000000";

    fn meta(extra: &str) -> Vec<u8> {
        format!("{{\"v\":1,\"n\":\"x\",\"adm\":[\"{ADA}\"]{extra}}}").into_bytes()
    }

    fn facts<'a>(prior: &'a [u8], sender: &'a str) -> CommitFacts<'a> {
        CommitFacts {
            prior_meta: Some(prior),
            sender,
            added: vec![],
            removed: vec![],
            new_meta: None,
            sender_is_bot: false,
            seated_bots: vec![],
            seated_people: vec![],
            events_required: false,
        }
    }

    #[test]
    fn no_meta_is_not_judged() {
        let mut f = facts(b"", BO);
        f.prior_meta = None;
        f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    /// A meta with no `adm` names no admin: it never lets everybody do
    /// everything, as it once did.
    #[test]
    fn no_admins_names_no_admin() {
        let prior = b"{\"v\":1,\"n\":\"x\"}".to_vec();
        let mut f = facts(&prior, BO);
        f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::RemoveNeedsAdmin)
        );
        // What anybody may do in any group, they still may.
        f.removed = vec![
            RemovedLeaf::of_actor(Some(BO.into())),
            RemovedLeaf::of_actor(None),
        ];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        f.removed = vec![];
        f.added = vec![Seat::of_actor(CY)];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        f.added = vec![];
        // A rename that keeps `adm` out: `pol.meta`, anybody by default.
        let renamed = b"{\"v\":1,\"n\":\"y\"}".to_vec();
        f.new_meta = Some(&renamed);
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        // Nobody names the first admin, not even themselves.
        let crowned = format!("{{\"v\":1,\"n\":\"x\",\"adm\":[\"{BO}\"]}}").into_bytes();
        f.new_meta = Some(&crowned);
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::PolicyNeedsAdmin)
        );
        for next in [
            b"{\"v\":1,\"n\":\"x\",\"pol\":{\"rm\":\"any\"}}".to_vec(),
            b"{\"v\":1,\"n\":\"x\",\"dm\":true}".to_vec(),
            format!("{{\"v\":1,\"n\":\"x\",\"ban\":[\"{CY}\"]}}").into_bytes(),
        ] {
            let mut g = facts(&prior, BO);
            g.new_meta = Some(&next);
            assert_eq!(
                judge_commit(&g),
                PolicyDecision::Deny(DenyReason::PolicyNeedsAdmin),
                "{}",
                String::from_utf8_lossy(&next)
            );
        }
        // A `pol` the group carries still reads as written.
        let open = b"{\"v\":1,\"n\":\"x\",\"pol\":{\"rm\":\"any\",\"add\":\"adm\"}}".to_vec();
        let mut f = facts(&open, BO);
        f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        f.removed = vec![];
        f.added = vec![Seat::of_actor(CY)];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::AddNeedsAdmin)
        );
    }

    /// Each part of a prior meta that does not read fails closed.
    #[test]
    fn an_unreadable_policy_fails_closed() {
        let remove_cy = |prior: &[u8], sender: &str| {
            let mut f = facts(prior, sender);
            f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
            judge_commit(&f)
        };
        let add_cy = |prior: &[u8], sender: &str| {
            let mut f = facts(prior, sender);
            f.added = vec![Seat::of_actor(CY)];
            judge_commit(&f)
        };
        let rename = |prior: &[u8], sender: &str| {
            let next = format!("{{\"v\":1,\"n\":\"y\",\"adm\":[\"{ADA}\"]}}").into_bytes();
            let mut f = facts(prior, sender);
            f.new_meta = Some(&next);
            judge_commit(&f)
        };
        let remove_needs = PolicyDecision::Deny(DenyReason::RemoveNeedsAdmin);
        let add_needs = PolicyDecision::Deny(DenyReason::AddNeedsAdmin);

        // Not a JSON object: no admin, nothing but what anybody may.
        for prior in [&b"not json"[..], b"[1]"] {
            let shown = String::from_utf8_lossy(prior);
            assert_eq!(remove_cy(prior, ADA), remove_needs, "{shown}");
            assert_eq!(add_cy(prior, ADA), add_needs, "{shown}");
            assert_ne!(rename(prior, ADA), PolicyDecision::Allow, "{shown}");
        }
        // An unreadable `adm` names no admin; the rest reads as written.
        let bad_adm = b"{\"v\":1,\"n\":\"x\",\"adm\":5}".to_vec();
        assert_eq!(remove_cy(&bad_adm, ADA), remove_needs);
        assert_eq!(add_cy(&bad_adm, ADA), PolicyDecision::Allow);
        assert_eq!(
            rename(&bad_adm, ADA),
            PolicyDecision::Deny(DenyReason::PolicyNeedsAdmin)
        );
        // An unreadable `pol`: every rule the admins', who still hold them,
        // and mending it is theirs too.
        let policy_needs = PolicyDecision::Deny(DenyReason::PolicyNeedsAdmin);
        let bad_pol = meta(",\"pol\":\"open\"");
        assert_eq!(remove_cy(&bad_pol, BO), remove_needs);
        assert_eq!(add_cy(&bad_pol, BO), add_needs);
        assert_eq!(rename(&bad_pol, BO), policy_needs);
        assert_eq!(remove_cy(&bad_pol, ADA), PolicyDecision::Allow);
        assert_eq!(add_cy(&bad_pol, ADA), PolicyDecision::Allow);
        assert_eq!(rename(&bad_pol, ADA), PolicyDecision::Allow);
        // An unreadable `ban` cannot be checked: adds are the admins', and
        // dropping it is a change to the bans, not a rename.
        let bad_ban = meta(",\"ban\":[\"not an actor\"]");
        assert_eq!(add_cy(&bad_ban, BO), add_needs);
        assert_eq!(add_cy(&bad_ban, ADA), PolicyDecision::Allow);
        assert_eq!(rename(&bad_ban, BO), policy_needs);
        assert_eq!(rename(&bad_ban, ADA), PolicyDecision::Allow);
        // An unreadable link seats nobody.
        let bad_link = meta(",\"pol\":{\"add\":\"adm\"},\"lk\":{\"a\":\"any\"}");
        assert_eq!(add_cy(&bad_link, BO), add_needs);
    }

    /// A group whose state names no readable policy is a group with no
    /// admin: removing somebody else is refused there.
    #[test]
    fn a_group_with_no_readable_policy_has_no_admin() {
        for prior in [
            b"{\"v\":1,\"n\":\"x\"}".to_vec(),
            b"not json".to_vec(),
            meta(",\"pol\":\"open\""),
        ] {
            let mut f = facts(&prior, BO);
            f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
            assert_eq!(
                judge_commit(&f),
                PolicyDecision::Deny(DenyReason::RemoveNeedsAdmin)
            );
        }
    }

    #[test]
    fn only_an_admin_removes_somebody_else() {
        let prior = meta("");
        let mut f = facts(&prior, BO);
        f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::RemoveNeedsAdmin)
        );
        f.sender = ADA;
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    #[test]
    fn a_reseat_and_an_own_removal_are_anybodys() {
        let prior = meta(",\"pol\":{\"add\":\"adm\"}");
        let mut f = facts(&prior, BO);
        f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
        f.added = vec![Seat::of_actor(CY)];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        f.removed = vec![
            RemovedLeaf::of_actor(Some(BO.into())),
            RemovedLeaf::of_actor(None),
        ];
        f.added = vec![Seat::of_actor(BO)];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    fn seat(actor: &str, device: &str, key: u8) -> Seat {
        Seat {
            actor: actor.into(),
            device: Some(device.into()),
            account_key: Some([key; 32]),
            device_key: Some([0x40; 32]),
            bot: false,
        }
    }

    fn removed(seat: &Seat) -> RemovedLeaf {
        RemovedLeaf {
            actor: Some(seat.actor.clone()),
            device: seat.device.clone(),
            account_key: seat.account_key,
            device_key: seat.device_key,
            bot: seat.bot,
            lagging: false,
        }
    }

    #[test]
    fn only_the_same_seat_is_a_reseat() {
        let prior = meta(",\"pol\":{\"add\":\"adm\"}");
        let phone = seat(CY, "cy-phone", 1);
        let mut f = facts(&prior, BO);
        f.removed = vec![removed(&phone)];
        f.added = vec![phone.clone()];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        // Another device of the same person: not a reseat.
        f.added = vec![seat(CY, "cy-laptop", 1)];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::AddNeedsAdmin)
        );
        // The same device id under another account key: not a reseat.
        f.added = vec![seat(CY, "cy-phone", 2)];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::AddNeedsAdmin)
        );
        // With adds open to anybody, the removal half is still judged.
        let open = meta("");
        let mut f = facts(&open, BO);
        f.removed = vec![removed(&phone)];
        f.added = vec![seat(CY, "cy-phone", 2)];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::RemoveNeedsAdmin)
        );
        f.sender = ADA;
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        // The same device id and account key under another DEVICE key:
        // still a reseat to this policy; the adder refuses to build one, and
        // the receiver refuses it on its own (tests/own_device_ids.rs).
        let mut swapped = phone.clone();
        swapped.device_key = Some([0x41; 32]);
        let mut f = facts(&open, BO);
        f.removed = vec![removed(&phone)];
        f.added = vec![swapped];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    #[test]
    fn one_person_one_account_key() {
        let ada_phone = seat(ADA, "ada-phone", 1);
        let bo_phone = seat(BO, "bo-phone", 2);
        let kept = [ada_phone.clone(), bo_phone.clone()];
        let reader = Some((BO, &[2u8; 32]));
        // Another device of Ada under her key: fine.
        assert_eq!(
            judge_account_keys(reader, &kept, &[seat(ADA, "ada-laptop", 1)]),
            PolicyDecision::Allow
        );
        // A device of Ada under another key, beside her phone: refused.
        assert_eq!(
            judge_account_keys(reader, &kept, &[seat(ADA, "ghost", 9)]),
            PolicyDecision::Deny(DenyReason::AccountKeyConflict)
        );
        // A device of the reader's own actor under another key, even with
        // none of the reader's leaves left beside it: refused.
        assert_eq!(
            judge_account_keys(
                reader,
                std::slice::from_ref(&ada_phone),
                &[seat(BO, "ghost", 9)]
            ),
            PolicyDecision::Deny(DenyReason::AccountKeyConflict)
        );
        // Two added leaves of one actor that disagree: refused.
        assert_eq!(
            judge_account_keys(None, &[], &[seat(CY, "a", 3), seat(CY, "b", 4)]),
            PolicyDecision::Deny(DenyReason::AccountKeyConflict)
        );
        // A newcomer the tree has never seen: the server's word, as ever.
        assert_eq!(
            judge_account_keys(reader, &kept, &[seat(CY, "cy-phone", 3)]),
            PolicyDecision::Allow
        );
        // Two keys already in the tree, nothing added: not judged.
        assert_eq!(
            judge_account_keys(reader, &[ada_phone, seat(ADA, "old", 7)], &[]),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn an_unidentified_sender_is_nobody() {
        // Even a group whose state names "" as an admin, and a leaf that
        // names "" as its actor: an unidentified sender is never the admin
        // and never the leaf's owner.
        let prior =
            format!("{{\"v\":1,\"n\":\"x\",\"adm\":[\"{ADA}\",\"\"],\"pol\":{{\"add\":\"adm\"}}}}")
                .into_bytes();
        let mut f = facts(&prior, "");
        f.removed = vec![RemovedLeaf::of_actor(Some(CY.into()))];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::RemoveNeedsAdmin)
        );
        f.removed = vec![RemovedLeaf::of_actor(Some(String::new()))];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::RemoveNeedsAdmin)
        );
        f.removed = vec![];
        f.added = vec![Seat::of_actor("")];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::AddNeedsAdmin)
        );
        f.added = vec![];
        let next = format!("{{\"v\":1,\"n\":\"x\",\"adm\":[\"{BO}\"]}}").into_bytes();
        f.new_meta = Some(&next);
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::PolicyNeedsAdmin)
        );
        // What anybody may do, it still may: evict a leaf nobody can identify.
        f.new_meta = None;
        f.removed = vec![RemovedLeaf::of_actor(None)];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    #[test]
    fn adds_follow_the_policy() {
        let open = meta("");
        let mut f = facts(&open, BO);
        f.added = vec![Seat::of_actor(CY)];
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        let closed = meta(",\"pol\":{\"add\":\"adm\"}");
        let mut f = facts(&closed, BO);
        f.added = vec![Seat::of_actor(CY)];
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::AddNeedsAdmin)
        );
    }

    #[test]
    fn governance_is_the_admins() {
        let prior = meta("");
        let next = format!("{{\"v\":1,\"n\":\"x\",\"adm\":[\"{ADA}\",\"{BO}\"]}}").into_bytes();
        let mut f = facts(&prior, BO);
        f.new_meta = Some(&next);
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::PolicyNeedsAdmin)
        );
        f.sender = ADA;
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        let none = b"{\"v\":1,\"n\":\"x\",\"adm\":[]}".to_vec();
        f.new_meta = Some(&none);
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::MetaUnreadable)
        );
    }

    #[test]
    fn acp_is_the_admins_in_a_group_and_anybodys_in_a_dm() {
        let group = meta("");
        let group_on = meta(",\"acp\":true");
        let mut f = facts(&group, BO);
        f.new_meta = Some(&group_on);
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::AcpNeedsAdmin)
        );
        let dm = meta(",\"dm\":true");
        let dm_on = meta(",\"dm\":true,\"acp\":true");
        let mut f = facts(&dm, BO);
        f.new_meta = Some(&dm_on);
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    #[test]
    fn the_timer_follows_the_meta_rule() {
        let open = meta("");
        let open_on = meta(",\"dis\":604800");
        let mut f = facts(&open, BO);
        f.new_meta = Some(&open_on);
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        let closed = meta(",\"pol\":{\"meta\":\"adm\"}");
        let closed_on = meta(",\"pol\":{\"meta\":\"adm\"},\"dis\":604800");
        let mut f = facts(&closed, BO);
        f.new_meta = Some(&closed_on);
        assert_eq!(
            judge_commit(&f),
            PolicyDecision::Deny(DenyReason::MetaNeedsAdmin)
        );
        f.sender = ADA;
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    /// Under `pol.meta: "adm"` a plain member cannot change `v`, a key of a
    /// feature this repository does not specify, or a key nobody knows: any of them can
    /// freeze or change what every client reads. The admin still can, and a
    /// plain member still answers an invitation and relists a directory.
    #[test]
    fn under_admin_meta_only_admins_change_unlisted_keys() {
        let closed = meta(",\"pol\":{\"meta\":\"adm\"}");
        let deny = PolicyDecision::Deny(DenyReason::MetaNeedsAdmin);
        for extra in [
            ",\"zz\":1",
            ",\"cg\":\"x\"",
            ",\"cm\":\"x\"",
            ",\"jk\":\"x\"",
            ",\"ev\":{}",
        ] {
            let next = meta(&format!(",\"pol\":{{\"meta\":\"adm\"}}{extra}"));
            let mut f = facts(&closed, BO);
            f.new_meta = Some(&next);
            assert_eq!(judge_commit(&f), deny, "{extra}");
            f.sender = ADA;
            assert_eq!(judge_commit(&f), PolicyDecision::Allow, "{extra}");
        }
        // Dropping a key is a change too.
        let with_cg = meta(",\"pol\":{\"meta\":\"adm\"},\"cg\":\"x\"");
        let mut f = facts(&with_cg, BO);
        f.new_meta = Some(&closed);
        assert_eq!(judge_commit(&f), deny);
        // `inv` stays a plain member's, and so does listing a first group.
        for extra in [
            ",\"inv\":{\"t\":\"x\",\"r\":\"join\"}",
            ",\"dir\":[]",
            ",\"dir\":[{\"g\":\"aa\",\"n\":\"A\",\"k\":\"x\"}]",
        ] {
            let next = meta(&format!(",\"pol\":{{\"meta\":\"adm\"}}{extra}"));
            let mut f = facts(&closed, BO);
            f.new_meta = Some(&next);
            assert_eq!(judge_commit(&f), PolicyDecision::Allow, "{extra}");
        }
    }

    /// ONLY ADMINS EDIT GROUP INFO: under `pol.meta: "adm"` a plain
    /// member lists a group the directory lacks, after every entry kept as
    /// it was, and nothing else. An admin changes the directory freely.
    #[test]
    fn under_admin_meta_a_member_only_lists_new_groups() {
        let e = |g: &str, n: &str| format!("{{\"g\":\"{g}\",\"n\":\"{n}\",\"k\":\"x\"}}");
        let with = |entries: &[String]| {
            meta(&format!(
                ",\"pol\":{{\"meta\":\"adm\"}},\"dir\":[{}]",
                entries.join(",")
            ))
        };
        let a = e("aa", "Ann");
        let b = e("bb", "Bea");
        let prior = with(&[a.clone(), b.clone()]);
        let cases: [(Vec<String>, bool); 7] = [
            (vec![a.clone(), b.clone(), e("cc", "Cy")], true),
            (
                vec![a.clone(), b.clone(), e("cc", "Cy"), e("dd", "Di")],
                true,
            ),
            (vec![a.clone(), b.clone(), e("AA", "Twin")], false),
            (
                vec![a.clone(), b.clone(), e("cc", "Cy"), e("cc", "Cy")],
                false,
            ),
            (vec![a.clone()], false),
            (vec![b.clone(), a.clone()], false),
            (vec![a.clone(), e("bb", "Renamed")], false),
        ];
        for (entries, member_may) in cases {
            let next = with(&entries);
            let mut f = facts(&prior, BO);
            f.new_meta = Some(&next);
            let want = if member_may {
                PolicyDecision::Allow
            } else {
                PolicyDecision::Deny(DenyReason::MetaNeedsAdmin)
            };
            assert_eq!(judge_commit(&f), want, "{entries:?}");
            f.sender = ADA;
            assert_eq!(judge_commit(&f), PolicyDecision::Allow, "{entries:?}");
        }
        // Taking the directory out, or writing one that is not a list.
        for next in [
            meta(",\"pol\":{\"meta\":\"adm\"}"),
            meta(",\"pol\":{\"meta\":\"adm\"},\"dir\":{}"),
        ] {
            let mut f = facts(&prior, BO);
            f.new_meta = Some(&next);
            assert_eq!(
                judge_commit(&f),
                PolicyDecision::Deny(DenyReason::MetaNeedsAdmin)
            );
        }
        // Under the default `pol.meta` the directory stays anybody's.
        let open_prior = meta(&format!(",\"dir\":[{a}]"));
        let open_next = meta(",\"dir\":[]");
        let mut f = facts(&open_prior, BO);
        f.new_meta = Some(&open_next);
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
        // Under the default `pol.meta`, unlisted keys stay anybody's.
        let open = meta("");
        let next = meta(",\"zz\":1");
        let mut f = facts(&open, BO);
        f.new_meta = Some(&next);
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    /// A new meta must read as every client reads it: `v` exactly 1 and no
    /// duplicate key at any depth. Nobody may write one that does not, an
    /// admin included, since it freezes what every member shows.
    #[test]
    fn a_new_meta_must_read_as_the_clients_read_it() {
        let open = meta("");
        let unreadable = PolicyDecision::Deny(DenyReason::MetaUnreadable);
        let cases: [&[u8]; 6] = [
            b"{\"v\":2,\"n\":\"x\",\"adm\":[\"aaaaaaaa-0000-4000-8000-000000000000\"]}",
            b"{\"v\":\"1\",\"n\":\"x\",\"adm\":[\"aaaaaaaa-0000-4000-8000-000000000000\"]}",
            b"{\"n\":\"x\",\"adm\":[\"aaaaaaaa-0000-4000-8000-000000000000\"]}",
            b"{\"v\":1,\"n\":\"x\",\"n\":\"y\",\"adm\":[\"aaaaaaaa-0000-4000-8000-000000000000\"]}",
            b"{\"v\":1,\"n\":\"x\",\"\\u006e\":\"y\",\"adm\":[\"aaaaaaaa-0000-4000-8000-000000000000\"]}",
            b"{\"v\":1,\"n\":\"x\",\"a\":{\"k\":1,\"k\":2},\"adm\":[\"aaaaaaaa-0000-4000-8000-000000000000\"]}",
        ];
        for next in cases {
            for sender in [BO, ADA] {
                let mut f = facts(&open, sender);
                f.new_meta = Some(next);
                assert_eq!(
                    judge_commit(&f),
                    unreadable,
                    "{}",
                    String::from_utf8_lossy(next)
                );
            }
        }
        // The same value with each key once reads.
        let next = meta(",\"a\":{\"k\":1}");
        let mut f = facts(&open, BO);
        f.new_meta = Some(&next);
        assert_eq!(judge_commit(&f), PolicyDecision::Allow);
    }

    fn key_seat(actor: &str, device: &str, key: u8) -> Seat {
        Seat {
            actor: actor.into(),
            device: Some(device.into()),
            account_key: Some([key; 32]),
            device_key: None,
            bot: false,
        }
    }

    fn key_leaf(actor: &str, device: &str, key: u8) -> RemovedLeaf {
        RemovedLeaf {
            actor: Some(actor.into()),
            device: Some(device.into()),
            account_key: Some([key; 32]),
            device_key: None,
            bot: false,
            lagging: false,
        }
    }

    #[test]
    fn an_own_scope_commit_touches_only_its_committers_account() {
        let me = key_seat("a", "a-phone", 1);
        assert!(is_own_scope(&me, &[], &[], false), "a renewal");
        assert!(is_own_scope(
            &me,
            &[key_leaf("a", "a-old", 1)],
            &[key_seat("a", "a-new", 1)],
            false
        ));
        assert!(!is_own_scope(&me, &[], &[], true), "a state change");
        assert!(!is_own_scope(
            &me,
            &[key_leaf("b", "b-phone", 2)],
            &[],
            false
        ));
        assert!(!is_own_scope(
            &me,
            &[],
            &[key_seat("b", "b-phone", 2)],
            false
        ));
        assert!(
            !is_own_scope(&me, &[], &[key_seat("a", "a-new", 9)], false),
            "another key"
        );
        assert!(
            !is_own_scope(&me, &[key_leaf("a", "a-old", 9)], &[], false),
            "another key"
        );
        assert!(!is_own_scope(
            &me,
            &[RemovedLeaf::of_actor(None)],
            &[],
            false
        ));
        let mut bot = key_seat("a", "a-new", 1);
        bot.bot = true;
        assert!(!is_own_scope(&me, &[], &[bot.clone()], false));
        // A bot keeps itself in like a person: its renewal, and the removal
        // of its own bot leaf, are own-scope; an add, or a person's leaf,
        // is not.
        assert!(is_own_scope(&bot, &[], &[], false), "a bot's renewal");
        let mut old_bot = key_leaf("a", "a-old", 1);
        old_bot.bot = true;
        assert!(is_own_scope(&bot, &[old_bot.clone()], &[], false));
        assert!(
            !is_own_scope(&bot, &[], &[bot.clone()], false),
            "a bot adds nobody"
        );
        assert!(!is_own_scope(
            &bot,
            &[key_leaf("a", "a-old", 1)],
            &[],
            false
        ));
        assert!(!is_own_scope(&me, &[old_bot], &[], false));
        assert!(
            !is_own_scope(&Seat::of_actor("a"), &[], &[], false),
            "no account key"
        );
    }

    #[test]
    fn a_resync_is_a_known_persons_new_device_in_a_governed_group() {
        const A: &str = "aaaaaaaa-0000-4000-8000-000000000000";
        const B: &str = "bbbbbbbb-0000-4000-8000-000000000000";
        const C: &str = "cccccccc-0000-4000-8000-000000000000";
        let governed = br#"{"v":1,"n":"x","adm":["aaaaaaaa-0000-4000-8000-000000000000"],"stk":[{"a":"aaaaaaaa-0000-4000-8000-000000000000","k":"hVuQWsM4pUxAd8IqT_hVP37hUHw932wDVTi6PDtVoCQ"}],"pol":{"meta":"adm","rm":"adm"}}"#;
        let tree = [key_seat(A, "a-old", 1), key_seat(B, "b-phone", 2)];
        let joiner = key_seat(A, "a-new", 1);
        assert_eq!(
            judge_resync(Some(governed), &joiner, &tree, &[]),
            PolicyDecision::Allow
        );
        assert_eq!(
            judge_resync(Some(governed), &joiner, &tree, &[key_leaf(A, "a-old", 1)]),
            PolicyDecision::Allow
        );
        let deny = PolicyDecision::Deny(DenyReason::ExternalJoin);
        assert_eq!(
            judge_resync(Some(governed), &key_seat(A, "a-new", 9), &tree, &[]),
            deny
        );
        assert_eq!(
            judge_resync(Some(governed), &key_seat(C, "c-new", 3), &tree, &[]),
            deny
        );
        assert_eq!(
            judge_resync(Some(governed), &key_seat(A, "a-old", 1), &tree, &[]),
            deny
        );
        assert_eq!(
            judge_resync(Some(governed), &joiner, &tree, &[key_leaf(B, "b-phone", 2)]),
            deny
        );
        assert_eq!(
            judge_resync(Some(br#"{"v":1,"n":"x"}"#), &joiner, &tree, &[]),
            deny
        );
        assert_eq!(judge_resync(None, &joiner, &tree, &[]), deny);
        // Restored from the PIN: a new account key, proven by the stamp key.
        let restored = key_seat(A, "a-new", 9);
        assert_eq!(
            judge_resync_restored(Some(governed), &restored, &tree, &[], true),
            PolicyDecision::Allow
        );
        assert_eq!(
            judge_resync_restored(Some(governed), &key_seat(C, "c-new", 3), &tree, &[], true),
            deny
        );
        assert_eq!(
            judge_resync_restored(Some(br#"{"v":1,"n":"x"}"#), &restored, &tree, &[], true),
            deny
        );
    }

    #[test]
    fn a_bots_resync_is_only_its_own_devices_reseat() {
        const A: &str = "aaaaaaaa-0000-4000-8000-000000000000";
        const E: &str = "eeeeeeee-0000-4000-8000-000000000000";
        let governed = br#"{"v":1,"n":"x","adm":["aaaaaaaa-0000-4000-8000-000000000000"],"stk":[{"a":"aaaaaaaa-0000-4000-8000-000000000000","k":"hVuQWsM4pUxAd8IqT_hVP37hUHw932wDVTi6PDtVoCQ"}],"pol":{"meta":"adm","rm":"adm"}}"#;
        let bot_seat = |device: &str, key: u8| Seat {
            bot: true,
            ..key_seat(E, device, key)
        };
        let bot_leaf = |device: &str, key: u8| RemovedLeaf {
            bot: true,
            ..key_leaf(E, device, key)
        };
        let tree = [key_seat(A, "a-phone", 1), bot_seat("e-old", 5)];
        let deny = PolicyDecision::Deny(DenyReason::ExternalJoin);
        // The same device takes back its own leaf: rule (iv)'s re-seat.
        assert_eq!(
            judge_resync(
                Some(governed),
                &bot_seat("e-old", 5),
                &tree,
                &[bot_leaf("e-old", 5)]
            ),
            PolicyDecision::Allow
        );
        // Another device of the bot, beside the old leaf or in its place.
        let fresh = bot_seat("e-new", 5);
        assert_eq!(judge_resync(Some(governed), &fresh, &tree, &[]), deny);
        assert_eq!(
            judge_resync(Some(governed), &fresh, &tree, &[bot_leaf("e-old", 5)]),
            deny
        );
        // The same device id, nothing removed: never a second leaf.
        assert_eq!(
            judge_resync(Some(governed), &bot_seat("e-old", 5), &tree, &[]),
            deny
        );
    }
}

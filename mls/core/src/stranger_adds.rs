// SPDX-License-Identifier: MIT
//! WHO ADDED THIS PERSON, when being seated makes a group a request from the
//! moment it lands: being added is a request, and a claim the founder wrote is
//! not a reason. One reading for every client (roots door `seatAdder`), held
//! to the stranger-add golden cases every client replays.
//!
//! A group's sealed state is written by whoever founded it, so its marks
//! (`cm`, `cg`, `ev`, `lk`) are the founder's claims and none of them lets a
//! seat skip the request on its own word. A seat skips it only when this
//! account can vouch for it from what it holds itself:
//!
//! - a community's group, three ways: it IS the community's own group, the
//!   one whose handle the server names (`ownGroup`); it is in that own group's
//!   directory (`listed`), the sender is in that own group as this device
//!   holds it (`communityMembers`), AND this device asked into this very
//!   group (`askedToJoin`: a member may list a room she
//!   founded and seat co-members a key package at a time, so a listing alone
//!   vouches for nothing); or the sender is an admin of the community, by
//!   the sealed `adm` of its own group as this device holds it
//!   (`communityAdmins`), never the server's roster;
//! - a group with a link: this device asked to join it by its link;
//! - a re-founding this device honors (`honoredPredecessor`: the
//!   roots door's `honorRefounding` accepted this group as the successor of a
//!   group this device holds and drew): exactly as that old group's seat was
//!   drawn here (`predecessorAdder`). Its members were never asked again, so
//!   the admin who re-founded it is nobody's adder for it, and a request the
//!   old group still was stays that same person's request;
//! - an event's chat: never.

use serde_json::Value;

fn flag(f: &Value, key: &str) -> bool {
    f.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn holds(f: &Value, key: &str, id: &str) -> bool {
    f.get(key).and_then(Value::as_array).is_some_and(|ids| {
        ids.iter()
            .filter_map(Value::as_str)
            .any(|m| m.to_ascii_lowercase() == id)
    })
}

/// The adder (lowercased), or `None` when this seat is no add.
///
/// Actor ids are folded ASCII-only, as the credential defines them
/// ([`crate::is_canonical_credential_id`]): an id read off a verified tree
/// is `[a-z0-9._-]` already, and no Unicode rule may make two ids equal.
///
/// `facts` holds `dm`, `noMeta`, `invite`, `community` (the `cm`, else `cg`,
/// else `lst.c` the state names, or null), `event`, `link`, `welcomeSender`
/// (read off the verified tree; null for none), `me`, `communityMembers`
/// (the actors in the community's own group as this device holds it, or
/// null), `ownGroup`, `listed`, `communityAdmins` (the `adm` of the
/// community's own group as this device holds it, or null while that group
/// is not held), `askedToJoin` (this device asked into
/// this group: by its link, or by its listing), `honoredPredecessor` (the
/// roots door's `honorRefounding` accepted this group as the successor of a
/// group this device holds and drew) and `predecessorAdder` (that old group's
/// adder as this device drew it, or null when it drew it as no add). An
/// absent field is false or null.
pub fn seat_adder(facts: &Value) -> Option<String> {
    if flag(facts, "dm") {
        return None;
    }
    let text = |key: &str| facts.get(key).and_then(Value::as_str).unwrap_or("");
    let sender = text("welcomeSender").to_ascii_lowercase();
    if sender.is_empty() || sender == text("me").to_ascii_lowercase() {
        return None;
    }
    if flag(facts, "invite") {
        return Some(sender);
    }
    if flag(facts, "honoredPredecessor") {
        let me = text("me").to_ascii_lowercase();
        let before = text("predecessorAdder").to_ascii_lowercase();
        return (!before.is_empty() && before != me).then_some(before);
    }
    let asked = flag(facts, "askedToJoin");
    if !text("community").is_empty() {
        if flag(facts, "ownGroup") {
            return None;
        }
        if flag(facts, "listed") && asked && holds(facts, "communityMembers", &sender) {
            return None;
        }
        if holds(facts, "communityAdmins", &sender) {
            return None;
        }
    }
    if flag(facts, "link") && asked {
        return None;
    }
    Some(sender)
}

// SPDX-License-Identifier: MIT
//! THE TRUST ANCHORS: which group a device acts on as each community's and
//! each organization's own (docs/sealed-messages.md §Admin orders).
//! A device takes orders, copies `adm`, seats organization admins, reads bot
//! approval, vouches an add and reads the owner's and guests' trees only
//! through the group it PINNED for that community or organization. Every
//! client asks this one function (roots door call `pins`), so no two clients
//! pin differently.
//!
//! - A community's group is pinned when this device founded it, or when it
//!   holds a group whose `cg` is the community and whose handle is the
//!   server's `group_handle` for it (the first group a member's decision
//!   seated it in).
//! - An organization's group is pinned when this device founded it; when it
//!   holds a group whose `org` is the organization and whose id is the
//!   `og.g` of a pinned community group whose `og.o` is that organization and
//!   whose state is governed ([`crate::group_meta::authority`]: before that a
//!   plain member could have written `og`); or, on the founder's other
//!   devices, when it holds a governed group whose `org` is the organization,
//!   whose owner is this device's person, and whose Welcome came from this
//!   person's own device (the server cannot forge that Welcome, and no other
//!   account's group qualifies).
//! - A pin never moves, but to the pinned group's own re-founding ("Update
//!   this group"): a group this device holds whose `prev` is the
//!   pinned group, whose `cg` (or `org`) is the same, and which this device
//!   honors ([`crate::orders::honor_refounding`]: governed, its founder an
//!   admin of it and of the pinned group in this device's own judged state,
//!   by account, still seated in the pinned group under the account key the
//!   successor carries for them, and the successor's handle holding its
//!   sealed stamp set (`held` items' `founderKeys`, `oldFounderKeys`,
//!   `stampSet`); the founder is this device's person when it
//!   founded it, read from the two states alone, else the actor whose
//!   Welcome seated it). Of two honored
//!   re-foundings (two admins who both pressed it), the pin moves only to
//!   the one whose handle the server names for the community, and otherwise
//!   stays: there is no race to settle. Another group claiming the same
//!   `cg` or `org` changes nothing, and is never left or forgotten for it.
//! - A re-founded organization group's copy targets still count a pinned
//!   community group whose `og.g` names the group it replaced, until an
//!   admin re-points it.
//! - AN UNCONFIRMED COPY SPEAKS ONLY FOR ITSELF
//!   (`crate::group::Client::settled`): a `held` item that is not
//!   `settled` (a missing value reads as false, so a client that forgets
//!   fails closed) is never pinned, never moves a pin (neither as the
//!   successor nor as the pinned group judged against), never yields an
//!   organization pin through its `og.g`, and never yields `orgCommunities`
//!   copy targets (as a community group, or as the organization group whose
//!   `adm` would be copied). A pin already kept for it stays kept: a client
//!   reads no pin through a copy that is not settled.

use serde_json::{json, Map, Value};

use crate::error::{Error, Result};
use crate::group_meta::authority;

/// One group this device holds, as [`pins`] reads it.
#[derive(Debug, Clone)]
pub struct PinHeld {
    /// The group id, lowercase.
    pub g: String,
    /// SHA-256("peachy handle v1" ‖ id), hex, lowercase.
    pub handle: String,
    /// The group's state as the tree holds it.
    pub meta: Value,
    /// The actor whose device's Welcome seated this device in it; `None`
    /// when this device founded it or does not know.
    pub welcome_from: Option<String>,
    /// That Welcome's signer leaf is a bot's: a bot founds no
    /// successor anybody follows.
    pub welcome_from_bot: bool,
    /// The account identity keys this group's tree carries for
    /// `welcome_from`, and the ones the group it names as `prev` carries for
    /// them (`crate::group::Client::refounding_facts`).
    pub founder_keys: Vec<[u8; 32]>,
    pub old_founder_keys: Vec<[u8; 32]>,
    /// The digest of the stamp set the server answers for this group's
    /// handle (`None`: none), and whether it was read.
    pub stamp_set: Option<Vec<u8>>,
    pub stamp_set_read: bool,
    /// This device's copy is settled (`crate::group::Client::settled`); the
    /// door's `settled`, false when absent.
    pub settled: bool,
}

/// The pins: community id → its group, organization id → its group, and per
/// pinned organization group the pinned GOVERNED community groups whose `og`
/// names it, in `communities` order (the only groups its `adm` is copied
/// into).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins {
    pub communities: Map<String, Value>,
    pub orgs: Map<String, Value>,
    pub org_communities: Map<String, Value>,
}

impl Pins {
    pub fn to_json(&self) -> Value {
        json!({
            "communities": self.communities,
            "orgs": self.orgs,
            "orgCommunities": self.org_communities,
        })
    }
}

/// The inputs of [`pins`].
#[derive(Debug, Clone, Default)]
pub struct PinFacts {
    /// The groups this device founded (a community's group: and claimed at
    /// the server), lowercase.
    pub founded: Vec<String>,
    /// The pins kept from before: community id → group, organization id →
    /// group.
    pub pinned_communities: Map<String, Value>,
    pub pinned_orgs: Map<String, Value>,
    /// The server's `group_handle` per community (hex; empty when none), in
    /// the order the device lists its communities.
    pub communities: Vec<(String, String)>,
    /// Every group this device is an active leaf of.
    pub held: Vec<PinHeld>,
    /// This device's person.
    pub me: Option<String>,
}

/// `og` of a community's own group: the organization and its group.
fn org_group_named(meta: &Value) -> Option<(String, String)> {
    let og = meta.get("og")?.as_object()?;
    let o = og.get("o")?.as_str().filter(|s| !s.is_empty())?;
    let g = og.get("g")?.as_str().filter(|s| !s.is_empty())?;
    Some((o.to_owned(), g.to_ascii_lowercase()))
}

/// The group this device holds that re-founds `pinned` and keeps its
/// `key` (`cg` or `org`) as `value`, honored by this device (the module
/// header), or `None`. Of several (two admins who both pressed "Update this
/// group"), the one whose handle the server names (`server_handle`, a
/// community's), else none: the pin stays until one is.
fn honored_successor<'a>(
    f: &'a PinFacts,
    pinned: &str,
    key: &str,
    value: &str,
    me: Option<&str>,
    server_handle: Option<&str>,
) -> Option<&'a PinHeld> {
    let founded = |g: &str| f.founded.iter().any(|x| x.eq_ignore_ascii_case(g));
    // The pinned group is judged against only from a settled copy.
    let old = f
        .held
        .iter()
        .find(|h| h.g.eq_ignore_ascii_case(pinned))
        .filter(|h| h.settled)?;
    let honored: Vec<&PinHeld> = f
        .held
        .iter()
        .filter(|h| h.settled)
        .filter(|h| {
            let names_prev = h
                .meta
                .get("prev")
                .and_then(Value::as_str)
                .is_some_and(|p| p.eq_ignore_ascii_case(pinned));
            let same = h.meta.get(key).and_then(Value::as_str) == Some(value);
            // A successor this device founded is read from the two states;
            // one it was seated in is honored as every device honors it
            // (the founder's account key and the server's set).
            let honored = if founded(&h.g) {
                me.is_some_and(|me| {
                    crate::orders::refounding_reads(pinned, &old.meta, &h.meta, me, false)
                })
            } else {
                h.welcome_from.as_deref().is_some_and(|founder| {
                    crate::orders::honor_refounding(
                        pinned,
                        Some(&old.meta),
                        Some(&h.meta),
                        &crate::orders::RefoundingFacts {
                            founder,
                            founder_is_bot: h.welcome_from_bot,
                            founder_keys: h.founder_keys.clone(),
                            old_founder_keys: h.old_founder_keys.clone(),
                            new_set_digest: h.stamp_set.as_deref(),
                            new_set_unknown: !h.stamp_set_read,
                        },
                    )
                })
            };
            names_prev && same && !h.g.eq_ignore_ascii_case(pinned) && honored
        })
        .collect();
    match honored.as_slice() {
        [one] => Some(one),
        _ => honored.into_iter().find(|h| {
            server_handle.is_some_and(|s| !s.is_empty() && h.handle.eq_ignore_ascii_case(s))
        }),
    }
}

/// Every pin in `pinned` moved to its honored re-founding, if any.
fn follow_refoundings(
    f: &PinFacts,
    pinned: &Map<String, Value>,
    key: &str,
    me: Option<&str>,
) -> Map<String, Value> {
    let mut out = Map::new();
    for (id, g) in pinned {
        let server_handle = f
            .communities
            .iter()
            .find(|(c, _)| key == "cg" && c == id)
            .map(|(_, h)| h.as_str());
        let next = g
            .as_str()
            .and_then(|g| honored_successor(f, g, key, id, me, server_handle))
            .map(|h| json!(h.g.to_ascii_lowercase()));
        out.insert(id.clone(), next.unwrap_or_else(|| g.clone()));
    }
    out
}

/// The pins after this pass (the module header).
pub fn pins(f: &PinFacts) -> Pins {
    let founded = |g: &str| f.founded.iter().any(|x| x.eq_ignore_ascii_case(g));
    let by_id = |g: &str| f.held.iter().find(|h| h.g.eq_ignore_ascii_case(g));
    // Only a settled copy decides anything outside itself.
    let settled_by_id = |g: &str| by_id(g).filter(|h| h.settled);
    let me = f.me.as_deref().map(str::to_ascii_lowercase);
    let mut communities = follow_refoundings(f, &f.pinned_communities, "cg", me.as_deref());
    for (c, handle) in &f.communities {
        if communities.contains_key(c) {
            continue;
        }
        let mine = f.held.iter().filter(|h| h.settled).find(|h| {
            h.meta.get("cg").and_then(Value::as_str) == Some(c.as_str())
                && (founded(&h.g) || (!handle.is_empty() && h.handle.eq_ignore_ascii_case(handle)))
        });
        if let Some(h) = mine {
            communities.insert(c.clone(), json!(h.g.to_ascii_lowercase()));
        }
    }
    let pinned_community_metas: Vec<&PinHeld> = communities
        .values()
        .filter_map(Value::as_str)
        .filter_map(settled_by_id)
        .collect();
    let mut orgs = follow_refoundings(f, &f.pinned_orgs, "org", me.as_deref());
    for h in f.held.iter().filter(|h| h.settled) {
        let Some(org) = h
            .meta
            .get("org")
            .and_then(Value::as_str)
            .filter(|o| !o.is_empty())
        else {
            continue;
        };
        if orgs.contains_key(org) {
            continue;
        }
        let g = h.g.to_ascii_lowercase();
        let named = pinned_community_metas.iter().any(|cg| {
            authority(&cg.meta).governed
                && org_group_named(&cg.meta).is_some_and(|(o, og)| o == org && og == g)
        });
        let sibling = me.as_deref().is_some_and(|me| {
            authority(&h.meta).owner.as_deref() == Some(me)
                && h.welcome_from
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                    == Some(me)
        });
        if founded(&g) || named || sibling {
            orgs.insert(org.to_owned(), json!(g));
        }
    }
    let mut org_communities = Map::new();
    for (org, org_group) in &orgs {
        let Some(org_group) = org_group.as_str() else {
            continue;
        };
        // No copy targets while the organization group's copy, whose `adm`
        // would be copied, is not settled.
        if settled_by_id(org_group).is_none() {
            org_communities.insert(org.clone(), Value::Array(Vec::new()));
            continue;
        }
        // The group a re-founded organization group replaced, which a
        // community group's `og` may still name.
        let replaced = by_id(org_group)
            .and_then(|h| h.meta.get("prev"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let list: Vec<Value> = f
            .communities
            .iter()
            .filter_map(|(c, _)| communities.get(c).and_then(Value::as_str))
            .filter_map(settled_by_id)
            // Only a GOVERNED community group's `og` names a copy target:
            // before that a plain member could have
            // written it.
            .filter(|cg| {
                authority(&cg.meta).governed
                    && org_group_named(&cg.meta).is_some_and(|(o, og)| {
                        o == *org && (og == org_group || replaced.as_deref() == Some(og.as_str()))
                    })
            })
            .map(|cg| json!(cg.g.to_ascii_lowercase()))
            .collect();
        org_communities.insert(org.clone(), Value::Array(list));
    }
    Pins {
        communities,
        orgs,
        org_communities,
    }
}

/// [`PinFacts`] from the door's request (the fixture's case shape).
pub fn pin_facts_from_json(req: &Value) -> Result<PinFacts> {
    let bad = |what: &str| Error::invalid(format!("`pins`: {what}"));
    let strs = |v: Option<&Value>, what: &str| -> Result<Vec<String>> {
        match v {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|s| s.as_str().map(str::to_owned).ok_or_else(|| bad(what)))
                .collect(),
            Some(_) => Err(bad(what)),
        }
    };
    let map = |v: Option<&Value>, what: &str| -> Result<Map<String, Value>> {
        match v {
            None | Some(Value::Null) => Ok(Map::new()),
            Some(Value::Object(m)) => Ok(m.clone()),
            Some(_) => Err(bad(what)),
        }
    };
    let pinned = req.get("pinned");
    let communities = match req.get("communities") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|c| {
                let id = c
                    .get("c")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad("communities"))?;
                let handle = c.get("handle").and_then(Value::as_str).unwrap_or("");
                Ok((id.to_owned(), handle.to_owned()))
            })
            .collect::<Result<Vec<_>>>()?,
        Some(_) => return Err(bad("communities")),
    };
    let held = match req.get("held") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|h| {
                Ok(PinHeld {
                    g: h.get("g")
                        .and_then(Value::as_str)
                        .ok_or_else(|| bad("held"))?
                        .to_owned(),
                    handle: h
                        .get("handle")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    meta: h.get("meta").cloned().unwrap_or(Value::Null),
                    welcome_from: h
                        .get("welcomeFrom")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    welcome_from_bot: h
                        .get("welcomeFromBot")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    founder_keys: crate::roots::keys_field(h, "founderKeys")?,
                    old_founder_keys: crate::roots::keys_field(h, "oldFounderKeys")?,
                    stamp_set: crate::roots::stamp_set_field(h)?,
                    stamp_set_read: h.get("stampSet").is_some()
                        && !h
                            .get("stampSetUnknown")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    settled: h.get("settled").and_then(Value::as_bool).unwrap_or(false),
                })
            })
            .collect::<Result<Vec<_>>>()?,
        Some(_) => return Err(bad("held")),
    };
    Ok(PinFacts {
        founded: strs(req.get("founded"), "founded")?,
        pinned_communities: map(pinned.and_then(|p| p.get("communities")), "pinned")?,
        pinned_orgs: map(pinned.and_then(|p| p.get("orgs")), "pinned")?,
        communities,
        held,
        me: req.get("me").and_then(Value::as_str).map(str::to_owned),
    })
}

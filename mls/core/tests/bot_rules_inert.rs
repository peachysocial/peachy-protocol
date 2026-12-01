// SPDX-License-Identifier: MIT
//! THE BOT RULES ARE INERT IN A BOT-FREE GROUP.
//!
//! Every new rule fires only when the state before or after a commit holds a
//! `pdc3` leaf or one of the new keys (`bot`, `ctx`, `bots`, `ab`, `nv`,
//! `bap`, `pol.bot`). That is what keeps iOS 2308,
//! Android 1742 and Mac 1293 judging exactly as before. This judges every
//! bot-free commit twice, by the live policy and by the 0.2.0 core's,
//! vendored verbatim in `support/policy_0_2_0.rs`, and requires the same
//! answer, over:
//!
//! 1. every bot-free `judge` case of `mls/fixtures/rosters.json`;
//! 2. a combinatorial corpus of states, senders, adds, removes and new
//!    states, the cross product of the shapes those cases are made of.
//!
//! It also holds the one other rule a meta change meets, the required
//! capabilities: without `0xF1AB` on either side, a change is allowed
//! exactly when 0.2.0 allowed it.

mod support;
#[allow(unused_imports)]
use support::RemoveLeaf;

#[path = "support/policy_0_2_0.rs"]
#[allow(unused_imports)]
mod policy_0_2_0;

use peachy_mls_core::group_meta::required_capabilities_change_allowed;
use peachy_mls_core::policy as live;
use serde_json::Value;

const NEW_KEYS: [&str; 3] = ["bot", "bots", "bap"];

/// Whether a state names any key the bot rules read.
fn has_new_keys(meta: Option<&[u8]>) -> bool {
    let Some(bytes) = meta else { return false };
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    NEW_KEYS.iter().any(|key| map.contains_key(*key))
        || matches!(map.get("pol"), Some(Value::Object(pol)) if pol.contains_key("bot") || pol.contains_key("bap"))
}

/// One leaf, in both policies' shapes.
#[derive(Clone, Debug)]
struct Leaf {
    actor: Option<String>,
    device: Option<String>,
    account_key: Option<[u8; 32]>,
    device_key: Option<[u8; 32]>,
}

impl Leaf {
    fn actor(actor: &str) -> Self {
        Self {
            actor: Some(actor.into()),
            device: None,
            account_key: None,
            device_key: None,
        }
    }
    fn live_seat(&self) -> live::Seat {
        live::Seat {
            actor: self.actor.clone().unwrap_or_default(),
            device: self.device.clone(),
            account_key: self.account_key,
            device_key: self.device_key,
            bot: false,
        }
    }
    fn old_seat(&self) -> policy_0_2_0::Seat {
        policy_0_2_0::Seat {
            actor: self.actor.clone().unwrap_or_default(),
            device: self.device.clone(),
            account_key: self.account_key,
            device_key: self.device_key,
        }
    }
    fn live_removed(&self) -> live::RemovedLeaf {
        live::RemovedLeaf {
            actor: self.actor.clone(),
            device: self.device.clone(),
            account_key: self.account_key,
            device_key: self.device_key,
            bot: false,
            // Every leaf of the 0.2.0 corpus lacks 0xF1AB: an expired leaf
            // changes no verdict where no state names `aw`.
            lagging: true,
        }
    }
    fn old_removed(&self) -> policy_0_2_0::RemovedLeaf {
        policy_0_2_0::RemovedLeaf {
            actor: self.actor.clone(),
            device: self.device.clone(),
            account_key: self.account_key,
            device_key: self.device_key,
        }
    }
}

/// Judge one bot-free commit by both policies; `Some(description)` when they
/// disagree.
fn disagreement(
    prior: Option<&[u8]>,
    sender: &str,
    added: &[Leaf],
    removed: &[Leaf],
    new_meta: Option<&[u8]>,
) -> Option<String> {
    let now = live::judge_commit(&live::CommitFacts {
        prior_meta: prior,
        sender,
        added: added.iter().map(Leaf::live_seat).collect(),
        removed: removed.iter().map(Leaf::live_removed).collect(),
        new_meta,
        sender_is_bot: false,
        seated_bots: Vec::new(),
        seated_people: Vec::new(),
        events_required: false,
    });
    let then = policy_0_2_0::judge_commit(&policy_0_2_0::CommitFacts {
        prior_meta: prior,
        sender,
        added: added.iter().map(Leaf::old_seat).collect(),
        removed: removed.iter().map(Leaf::old_removed).collect(),
        new_meta,
    });
    (now != then).then(|| {
        format!(
            "prior {:?}, sender {sender:?}, added {added:?}, removed {removed:?}, new {:?}: 0.2.0 {then:?}, now {now:?}",
            prior.map(String::from_utf8_lossy),
            new_meta.map(String::from_utf8_lossy),
        )
    })
}

fn hex32(text: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("32 bytes")
}

fn leaf_of(value: &Value) -> Leaf {
    match value {
        Value::Null => Leaf {
            actor: None,
            device: None,
            account_key: None,
            device_key: None,
        },
        Value::String(actor) => Leaf::actor(actor),
        Value::Object(seat) => Leaf {
            actor: seat["actor"].as_str().map(String::from),
            device: seat.get("device").and_then(Value::as_str).map(String::from),
            account_key: seat.get("accountKey").and_then(Value::as_str).map(hex32),
            device_key: seat.get("deviceKey").and_then(Value::as_str).map(hex32),
        },
        other => panic!("a leaf is an actor, a seat or null, not {other}"),
    }
}

fn is_bot_leaf(value: &Value) -> bool {
    value.get("kind").and_then(Value::as_str) == Some("bot")
}

#[test]
fn every_bot_free_fixture_case_is_judged_as_by_0_2_0() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/rosters.json");
    let root: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut judged = 0;
    let mut failures = Vec::new();
    for case in root["cases"].as_array().unwrap() {
        if case["call"] != "judge" {
            continue;
        }
        let prior = case
            .get("priorMeta")
            .and_then(Value::as_str)
            .map(str::as_bytes);
        let new_meta = case
            .get("newMeta")
            .and_then(Value::as_str)
            .map(str::as_bytes);
        let list = |key: &str| {
            case.get(key)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let (added, removed, seated) = (list("added"), list("removed"), list("seatedBots"));
        let sender = case.get("sender").cloned().unwrap_or(Value::Null);
        let bot_free = !has_new_keys(prior)
            && !has_new_keys(new_meta)
            && !is_bot_leaf(&sender)
            && seated.is_empty()
            && !added.iter().chain(removed.iter()).any(is_bot_leaf);
        // The one deliberate change since 0.2.0 that is not a bot rule
        // (only admins edit group info): under `pol.meta: "adm"` a
        // plain member's `dir` only grows. The builds 0.2.0 shipped in
        // write `dir` under `pol.meta: "adm"` as a non-admin only by
        // appending (their relist pass keeps to `pol.meta`, and a group is
        // set to it only once every admin the server names is in `adm`), so
        // none of them forks on it; the fixture's own cases judge it.
        //
        // And the governed-group rules, which ship
        // in the same release as the bots: in a governed group only admins
        // remove an admin and some admin keeps a leaf, a member's `dir`
        // addition carries no `au` and stays under the caps, a member's
        // `inv` stays small, and a listed group's own admin moves its `dir`
        // or `xdir` entry. Honest builds before it carry an order against
        // an admin only from an admin's device and write none of the rest
        // as a plain member; the fixture's own cases judge them.
        let read = |m: Option<&[u8]>| m.and_then(|m| serde_json::from_slice::<Value>(m).ok());
        let touches_dir = |m: Option<&[u8]>| {
            read(m).is_some_and(|v| ["dir", "xdir", "inv"].iter().any(|k| v.get(*k).is_some()))
        };
        // And the stamp keys, which ship with them: the committer
        // rule and `stk`; the fixture's own `stamps/` cases judge them.
        let governed_rule = read(prior).is_some_and(|v| v["pol"]["meta"] == "adm")
            && case["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("governed/") || id.starts_with("stamps/"));
        // And the event rules (docs/events.md §The rules), which
        // fire only on a state that carries `ee`. A group whose state does
        // requires `peachy_events`, which no 0.2.0 leaf lists, so a 0.2.0
        // core is never seated in one to judge it; the fixture's own
        // `judge-event-*` cases judge them.
        let is_event = |m: Option<&[u8]>| read(m).is_some_and(|v| v.get("ee").is_some());
        if !bot_free
            || touches_dir(prior)
            || touches_dir(new_meta)
            || governed_rule
            || is_event(prior)
            || is_event(new_meta)
        {
            continue;
        }
        let sender = leaf_of(&sender).actor.unwrap_or_default();
        let added: Vec<Leaf> = added.iter().map(leaf_of).collect();
        let removed: Vec<Leaf> = removed.iter().map(leaf_of).collect();
        judged += 1;
        if let Some(why) = disagreement(prior, &sender, &added, &removed, new_meta) {
            failures.push(format!("{}: {why}", case["id"]));
        }
    }
    assert!(judged >= 90, "only {judged} bot-free judge cases");
    assert!(
        failures.is_empty(),
        "{} disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";

/// Bot-free states, each the bytes a group's meta could hold, `None` for no
/// meta at all.
fn states() -> Vec<Option<Vec<u8>>> {
    let k = "AAAAAAAAAAAAAAAAAAAAAA";
    let mut out: Vec<Option<Vec<u8>>> =
        vec![None, Some(b"not json".to_vec()), Some(b"{}".to_vec())];
    let bodies = [
        r#""v":1,"n":"Walk""#.to_string(),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"]"#),
        format!(r#""v":1,"n":"Run","adm":["{ADA}"]"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}","{BO}"]"#),
        r#""v":1,"n":"Walk","adm":[]"#.to_string(),
        format!(r#""v":1,"n":"Walk","adm":"{ADA}""#),
        format!(
            r#""v":1,"n":"Walk","adm":["{ADA}"],"pol":{{"add":"any","meta":"any","acp":"any","rm":"any"}}"#
        ),
        format!(
            r#""v":1,"n":"Walk","adm":["{ADA}"],"pol":{{"add":"adm","meta":"adm","acp":"adm","rm":"adm"}}"#
        ),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"pol":{{"add":"any"}}"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"pol":{{"rm":"any"}}"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"pol":{{"add":"bogus"}}"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"pol":"any""#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"acp":true"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"acp":false"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"ban":["{CY}"]"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"ban":["{BO}","{CY}"]"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"lnk":{{"k":"{k}","a":"any"}}"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"lnk":{{"k":"{k}","a":"adm"}}"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"dm":true"#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"p":"photo","d":"about""#),
        format!(r#""v":1,"n":"Walk","adm":["{ADA}"],"zz":1"#),
    ];
    out.extend(
        bodies
            .iter()
            .map(|body| Some(format!("{{{body}}}").into_bytes())),
    );
    out
}

fn leaves() -> Vec<Vec<Leaf>> {
    let device = |actor: &str, device: &str| Leaf {
        actor: Some(actor.into()),
        device: Some(device.into()),
        account_key: Some([actor.as_bytes()[0]; 32]),
        device_key: None,
    };
    vec![
        vec![],
        vec![Leaf::actor(CY)],
        vec![Leaf::actor(BO)],
        vec![Leaf::actor(ADA)],
        vec![device(CY, "cy-phone")],
        vec![device(BO, "bo-phone")],
        vec![Leaf {
            actor: None,
            device: None,
            account_key: None,
            device_key: None,
        }],
        vec![Leaf::actor(BO), Leaf::actor(CY)],
    ]
}

#[test]
fn a_combinatorial_bot_free_corpus_is_judged_as_by_0_2_0() {
    let states = states();
    let leaves = leaves();
    let senders = [ADA, BO, CY, ""];
    let mut judged = 0usize;
    let mut failures = Vec::new();
    for prior in &states {
        for new_meta in &states {
            for sender in senders {
                for added in &leaves {
                    for removed in &leaves {
                        judged += 1;
                        if let Some(why) = disagreement(
                            prior.as_deref(),
                            sender,
                            added,
                            removed,
                            new_meta.as_deref(),
                        ) {
                            failures.push(why);
                        }
                    }
                }
            }
        }
    }
    assert!(judged > 100_000, "only {judged} commits judged");
    assert!(
        failures.is_empty(),
        "{} of {judged} disagree; the first:\n{}",
        failures.len(),
        failures
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn a_required_capabilities_change_without_f1ab_is_judged_as_by_0_2_0() {
    // 0.2.0 allowed a meta change exactly when the result was the prior set
    // with 0xF1A9 added if it was missing.
    let old = |prior: &[u16], next: &[u16]| {
        let mut expected = prior.to_vec();
        if !expected.contains(&0xF1A9) {
            expected.push(0xF1A9);
        }
        expected.len() == next.len()
            && expected.iter().all(|t| next.contains(t))
            && next.iter().all(|t| expected.contains(t))
    };
    let pool: [u16; 4] = [0xF1A9, 0xF1AA, 0x000A, 0x0002];
    let sets: Vec<Vec<u16>> = (0u8..16)
        .map(|mask| {
            pool.iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, t)| *t)
                .collect()
        })
        .collect();
    for prior in &sets {
        for next in &sets {
            assert_eq!(
                required_capabilities_change_allowed(prior, next),
                old(prior, next),
                "{prior:04x?} -> {next:04x?}"
            );
        }
    }
}

// SPDX-License-Identifier: MIT
//! GETTING BACK INTO A GOVERNED GROUP FROM NOTHING, and who answers
//! (docs/delivery.md §A device back in by itself).
//!
//! A device asks for a seat only in a group it knows. A device that holds a
//! group knows its id and its people; a brand-new device knows neither, so
//! a person whose every device is gone (a sole admin's lost phone among
//! them) could never start the rejoin. So each governed group's `chat`
//! record in the encrypted account store names a few of its people
//! (`rejoin`, docs/account-store.md §`chat`): a device that holds
//! the store key (approved by another device, or restored from the PIN)
//! reads the records and asks those people's devices for a seat in each
//! group it does not hold ([`rejoin_asks`]). Every device of the account
//! that holds the group keeps the list current ([`rejoin_record`]),
//! writing only when someone it names is gone or it could name more, so the
//! record does not churn with every join.
//!
//! Then WHO ANSWERS a seat ask ([`resync_answer_rank`]): every member's
//! device may, and each answer spends one of the asker's key packages and
//! carries the whole tree. So the devices rank themselves the same way on
//! every member's device, person first, by a hash that takes the ask
//! itself: the first two answer at once and are two different people
//! whenever two exist, the next wait their turn and answer only if the
//! asker has not landed by then, and the rest never answer. A second ask
//! draws others. WHAT a device does with an ask ([`seat_ask_step`]), and
//! WHEN a device that is not settled asks again ([`resync_ask_due`]).
//!
//! Pure functions, JSON-shaped, behind the roots door (`rejoinRecord`,
//! `rejoinAsks`, `resyncAnswerRank`, `seatAskStep`, `resyncAskDue`).

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The most people a `chat` record's `rejoin` names.
pub const MAX_REJOIN_PEOPLE: usize = 16;

/// The devices that answer a seat ask at once ([`resync_answer_rank`]).
pub const RESYNC_ANSWER_AT_ONCE: usize = 2;

/// The most devices that ever answer one seat ask.
pub const MAX_RESYNC_ANSWERERS: usize = 8;

/// How long each rank past the first [`RESYNC_ANSWER_AT_ONCE`] waits after
/// the one before it, in milliseconds.
pub const RESYNC_ANSWER_STEP_MS: u64 = 20_000;

const RANK_LABEL: &[u8] = b"peachy resync rank v2";

fn lower_actors(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for a in items {
        let a = a.to_ascii_lowercase();
        if crate::orders::is_actor(&a) && !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// WHAT A GOVERNED GROUP'S `chat` RECORD NAMES in `rejoin`: up to
/// [`MAX_REJOIN_PEOPLE`] of the people `members` (everyone seated, as this
/// device holds the group; bots left out by the caller), never `me`, the
/// group's admins first, then the rest in order. `held` is what the record
/// names now (`None`: no record, or none named).
///
/// Answers the list to write, or `None` when nothing needs writing: the
/// group is not governed and the record names nobody, nobody else is
/// seated, or `held` still names only people who are seated and as many as
/// there are to name. A join alone writes nothing once the list is full.
///
/// A group that is NO LONGER GOVERNED while `held` names people answers
/// `[]`: remove the field, so no later device of the account asks back in
/// by it and is held unconfirmed against a governance the group lost.
/// Only a SETTLED copy reaches this writer
/// (`crate::group::Client::settled`, docs/account-store.md
/// §Getting back in), so a forged branch can't use it to drop the field.
pub fn rejoin_record(
    meta: &Value,
    members: &[String],
    me: &str,
    held: Option<&[String]>,
) -> Option<Vec<String>> {
    if !crate::group_meta::authority(meta).governed {
        let names_people = held.is_some_and(|h| !lower_actors(h).is_empty());
        return names_people.then(Vec::new);
    }
    let me = me.to_ascii_lowercase();
    let mut seated = lower_actors(members);
    seated.retain(|a| *a != me);
    seated.sort();
    let admins = crate::orders::admins(meta);
    let mut want: Vec<String> = seated
        .iter()
        .filter(|a| admins.contains(a))
        .cloned()
        .collect();
    want.extend(seated.iter().filter(|a| !admins.contains(a)).cloned());
    want.truncate(MAX_REJOIN_PEOPLE);
    if want.is_empty() {
        return None;
    }
    let Some(held) = held else {
        return Some(want);
    };
    let held = lower_actors(held);
    let gone = held.iter().any(|a| !seated.contains(a));
    let short = held.len() < want.len();
    (gone || short).then_some(want)
}

/// WHICH GROUPS A DEVICE ASKS BACK INTO, from the account's `chat`
/// records: `records` (`[{g, rejoin, leftAt?, successor?}]`), `held` the
/// group ids this device holds. Each record that names people, was not left
/// and was not followed into a successor, for a group this device does not
/// hold: `[{g, people}]`, by group id. The device sends each of those
/// people's devices (`ListDevices`) a seat ask for `g`, as it does for a
/// group it forgot.
pub fn rejoin_asks(records: &[Value], held: &[String]) -> Vec<Value> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for record in records {
        let Some(g) = record.get("g").and_then(Value::as_str) else {
            continue;
        };
        let g = g.to_ascii_lowercase();
        if held.iter().any(|h| h.eq_ignore_ascii_case(&g))
            || record.get("leftAt").is_some_and(|v| !v.is_null())
            || record.get("successor").is_some_and(|v| !v.is_null())
            || out.iter().any(|(x, _)| *x == g)
        {
            continue;
        }
        let people: Vec<String> = match record.get("rejoin") {
            Some(Value::Array(items)) => lower_actors(
                &items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            ),
            _ => continue,
        };
        if people.is_empty() {
            continue;
        }
        out.push((g, people.into_iter().take(MAX_REJOIN_PEOPLE).collect()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.into_iter()
        .map(|(g, people)| json!({ "g": g, "people": people }))
        .collect()
}

fn rank_digest(group: &str, asker: &str, ask: &str, item: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RANK_LABEL);
    for part in [group, asker] {
        h.update([0u8]);
        h.update(part.to_ascii_lowercase().as_bytes());
    }
    // The ask's proof is base64 and read as received: its case matters.
    h.update([0u8]);
    h.update(ask.as_bytes());
    h.update([0u8]);
    h.update(item.to_ascii_lowercase().as_bytes());
    h.finalize().into()
}

/// WHEN THIS DEVICE ANSWERS A SEAT ASK in `group` from the device `asker`
/// by resync. `owners` are the devices that answer seat asks by resync as
/// this device holds the group (seated, not the asker's person's, not a
/// bot's, not one that commits here: those seat by a Welcome), each as
/// (person, device). With `to` (the ask's `t`: the people it was sent to),
/// only those people's devices rank. `ask` is the ask's proof (`p`, base64,
/// as received), so a second ask draws other devices than the first.
///
/// PEOPLE rank first, by SHA-256 of "peachy resync rank v2", the group, the
/// asker, the ask and the person; each person's devices by the same hash
/// over the device; then round-robin: every person's first device, then
/// every person's second, and so on, so the first two slots are two
/// different people whenever two exist. The first
/// [`RESYNC_ANSWER_AT_ONCE`] answer at once, rank `r` after that waits
/// `(r - 1) ×` [`RESYNC_ANSWER_STEP_MS`] and answers only if no commit
/// seating the asker has arrived by then, and past [`MAX_RESYNC_ANSWERERS`]
/// a device never answers.
///
/// `{rank, delayMs}`, or `None` when `me` (this device) is not among the
/// owners left or ranks past the last answerer.
pub fn resync_answer_rank(
    group: &str,
    asker: &str,
    ask: &str,
    owners: &[(String, String)],
    to: Option<&[String]>,
    me: &str,
) -> Option<Value> {
    let to: Option<Vec<String>> = to.map(lower_actors);
    // Each person: their order hash, their actor id, and their devices with
    // theirs.
    type Ranked = Vec<([u8; 32], String)>;
    let mut people: Vec<([u8; 32], String, Ranked)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (actor, device) in owners {
        let actor = actor.to_ascii_lowercase();
        let device = device.to_ascii_lowercase();
        if actor.is_empty() || device.is_empty() || seen.contains(&device) {
            continue;
        }
        if to.as_ref().is_some_and(|to| !to.contains(&actor)) {
            continue;
        }
        seen.push(device.clone());
        let digest = rank_digest(group, asker, ask, &device);
        match people.iter_mut().find(|(_, a, _)| *a == actor) {
            Some((_, _, devices)) => devices.push((digest, device)),
            None => people.push((
                rank_digest(group, asker, ask, &actor),
                actor,
                vec![(digest, device)],
            )),
        }
    }
    people.sort();
    for (_, _, devices) in people.iter_mut() {
        devices.sort();
    }
    let mut ranked: Vec<&str> = Vec::new();
    let mut round = 0;
    loop {
        let mut any = false;
        for (_, _, devices) in &people {
            if let Some((_, d)) = devices.get(round) {
                ranked.push(d);
                any = true;
            }
        }
        if !any {
            break;
        }
        round += 1;
    }
    let me = me.to_ascii_lowercase();
    let rank = ranked.iter().position(|d| *d == me)?;
    if rank >= MAX_RESYNC_ANSWERERS {
        return None;
    }
    let delay = if rank < RESYNC_ANSWER_AT_ONCE {
        0
    } else {
        (rank as u64 - 1) * RESYNC_ANSWER_STEP_MS
    };
    Some(json!({ "rank": rank, "delayMs": delay }))
}

/// What a device does with a SEAT ASK in a group it holds
/// (docs/delivery.md §A device back in by itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatAskStep {
    /// Seat the asker by a Welcome: it holds no leaf.
    WelcomeAdd,
    /// Seat the asker by a Welcome that replaces the leaf it holds.
    WelcomeReplace,
    /// Answer by resync, at this device's rank ([`resync_answer_rank`]).
    Answer,
    /// Send the asker a confirm frame ([`crate::group::RESYNC_CONFIRM_WIRE`]).
    Confirm,
    /// Nothing.
    Drop,
}

impl SeatAskStep {
    pub fn name(self) -> &'static str {
        match self {
            Self::WelcomeAdd => "welcome-add",
            Self::WelcomeReplace => "welcome-replace",
            Self::Answer => "answer",
            Self::Confirm => "confirm",
            Self::Drop => "drop",
        }
    }
}

/// The facts [`seat_ask_step`] reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct SeatAskFacts {
    /// The group is governed ([`crate::group_meta::authority`]).
    pub governed: bool,
    /// This device commits here ([`crate::group::Client::commits_here`]).
    pub commits_here: bool,
    /// The ask carries `"c": 1`: the asker holds the group and wants
    /// confirming.
    pub confirm: bool,
    /// The asking device holds a leaf in this device's tree.
    pub has_leaf: bool,
    /// The epoch this device held when it took the ask.
    pub ask_epoch: u64,
    /// The epoch this device holds now.
    pub current_epoch: u64,
    /// This device's copy is settled (`resync_status` is not `unconfirmed`).
    pub settled: bool,
    /// This device waits at its epoch at a commit it refused or that did
    /// not open.
    pub waits: bool,
}

/// WHAT A DEVICE DOES WITH A SEAT ASK. In a group that is not governed, as
/// before: a device holding no leaf is added by a Welcome, one holding a
/// leaf while this device's epoch has not moved since it took the ask is
/// replaced by one, and otherwise nothing (it landed). In a governed group:
///
/// | Ask | Asker's leaf | Step |
/// |---|---|---|
/// | plain | none | a committing device adds it by a Welcome; any other answers by resync |
/// | plain | held, epoch not moved | a committing device replaces it by a Welcome; any other answers |
/// | plain | held, epoch moved (it landed) | settled: confirm; unconfirmed: nothing |
/// | `c` | held | settled: confirm; unconfirmed: nothing |
/// | `c` | none | waiting at this epoch: answer (the asker sits on a branch this device's tree never took); otherwise nothing |
pub fn seat_ask_step(f: &SeatAskFacts) -> SeatAskStep {
    let moved = f.current_epoch != f.ask_epoch;
    if !f.governed {
        return match (f.has_leaf, moved) {
            (false, _) => SeatAskStep::WelcomeAdd,
            (true, false) => SeatAskStep::WelcomeReplace,
            (true, true) => SeatAskStep::Drop,
        };
    }
    if f.confirm {
        return match (f.has_leaf, f.settled, f.waits) {
            (true, true, _) => SeatAskStep::Confirm,
            (true, false, _) => SeatAskStep::Drop,
            (false, _, true) => SeatAskStep::Answer,
            (false, _, false) => SeatAskStep::Drop,
        };
    }
    match (f.has_leaf, moved) {
        (false, _) if f.commits_here => SeatAskStep::WelcomeAdd,
        (false, _) => SeatAskStep::Answer,
        (true, false) if f.commits_here => SeatAskStep::WelcomeReplace,
        (true, false) => SeatAskStep::Answer,
        (true, true) if f.settled => SeatAskStep::Confirm,
        (true, true) => SeatAskStep::Drop,
    }
}

/// How often a device that is not settled in a group asks again: every
/// 20 hours, so an ask (good for a day, kept in a mailbox for 30 days) is
/// always live.
pub const RESYNC_ASK_EVERY_MS: u64 = 72_000_000;

/// The retry ladder after a failed attempt (the server refused the join,
/// or the only answers were below the head): at once, then 30 seconds,
/// 5 minutes and an hour after the previous ask; after that
/// [`RESYNC_ASK_EVERY_MS`].
pub const RESYNC_RETRY_MS: [u64; 4] = [0, 30_000, 300_000, 3_600_000];

/// How long an unconfirmed copy asks every [`RESYNC_ASK_EVERY_MS`] before it
/// asks weekly (30 days).
pub const RESYNC_WEEKLY_AFTER_MS: u64 = 30 * 24 * 3_600_000;

/// The weekly cadence an unconfirmed copy keeps without end.
pub const RESYNC_WEEKLY_MS: u64 = 7 * 24 * 3_600_000;

/// The facts [`resync_ask_due`] reads, all from a group's resync record.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResyncDueFacts {
    /// When the last ask went (unix ms); 0: never.
    pub last_ask_ms: u64,
    /// Failed attempts since the last landing.
    pub retries: u8,
    /// A failure came after the last ask: the ladder's next step is due.
    pub failed: bool,
    /// When the copy held unconfirmed joined, when one is.
    pub seat_joined_at_ms: Option<u64>,
    /// This device holds a settled copy it cannot follow.
    pub holds: bool,
    /// Now (unix ms).
    pub now_ms: u64,
}

/// Whether an ask is due now, and when the next one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResyncDue {
    pub due: bool,
    pub next_ms: u64,
}

/// WHEN A DEVICE ASKS AGAIN (docs/delivery.md §A device back in by
/// itself):
///
/// | Situation | Due |
/// |---|---|
/// | never asked | now |
/// | an unconfirmed copy (a `c` ask) | 20 h after the last ask; weekly once it joined 30 days ago |
/// | a settled copy held behind | 20 h after the last ask |
/// | no copy, a failure since the last ask | the ladder: at once, 30 s, 5 min, 1 h after the previous ask by retries so far, then 20 h |
/// | no copy otherwise | 20 h after the last ask |
pub fn resync_ask_due(f: &ResyncDueFacts) -> ResyncDue {
    let after = if f.last_ask_ms == 0 {
        0
    } else if let Some(joined) = f.seat_joined_at_ms {
        if f.now_ms.saturating_sub(joined) >= RESYNC_WEEKLY_AFTER_MS {
            RESYNC_WEEKLY_MS
        } else {
            RESYNC_ASK_EVERY_MS
        }
    } else if f.holds || !f.failed {
        RESYNC_ASK_EVERY_MS
    } else {
        usize::from(f.retries)
            .checked_sub(1)
            .and_then(|step| RESYNC_RETRY_MS.get(step).copied())
            .unwrap_or(if f.retries == 0 {
                0
            } else {
                RESYNC_ASK_EVERY_MS
            })
    };
    let next_ms = if f.last_ask_ms == 0 {
        f.now_ms
    } else {
        f.last_ask_ms.saturating_add(after)
    };
    ResyncDue {
        due: f.now_ms >= next_ms,
        next_ms,
    }
}

/// Whether `plaintext` is a CONFIRM FRAME: a JSON object whose `peachy` is
/// "resync-confirm" and whose `v` is 1. Other keys (a salt) are ignored.
pub fn is_resync_confirm(plaintext: &[u8]) -> bool {
    let Ok(Value::Object(frame)) = serde_json::from_slice::<Value>(plaintext) else {
        return false;
    };
    frame.get("peachy").and_then(Value::as_str) == Some("resync-confirm")
        && frame.get("v").and_then(Value::as_u64) == Some(1)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaa-0000-4000-8000-000000000000";
    const B: &str = "bbbbbbbb-0000-4000-8000-000000000000";
    const C: &str = "cccccccc-0000-4000-8000-000000000000";

    fn governed() -> Value {
        json!({"v": 1, "adm": [B], "pol": {"meta": "adm"}, "stk": [{"a": B, "k": "hVuQWsM4pUxAd8IqT_hVP37hUHw932wDVTi6PDtVoCQ"}]})
    }

    #[test]
    fn admins_come_first_and_a_full_list_does_not_churn() {
        let seated = vec![A.to_owned(), B.to_owned(), C.to_owned()];
        let want = rejoin_record(&governed(), &seated, A, None).unwrap();
        assert_eq!(want, vec![B.to_owned(), C.to_owned()]);
        assert_eq!(rejoin_record(&governed(), &seated, A, Some(&want)), None);
        // Someone named left: rewrite.
        let fewer = vec![A.to_owned(), B.to_owned()];
        assert_eq!(
            rejoin_record(&governed(), &fewer, A, Some(&want)),
            Some(vec![B.to_owned()])
        );
        // Not governed: nothing.
        assert_eq!(rejoin_record(&json!({"v": 1}), &seated, A, None), None);
    }

    /// A group that lost its governance while the record names
    /// people answers `[]` (remove the field); one whose record names
    /// nobody writes nothing.
    #[test]
    fn rejoin_record_drops_when_not_governed() {
        let seated = vec![A.to_owned(), B.to_owned(), C.to_owned()];
        let named = vec![B.to_owned(), C.to_owned()];
        let plain = json!({"v": 1, "adm": [B], "pol": {"meta": "adm"}});
        assert_eq!(
            rejoin_record(&plain, &seated, A, Some(&named)),
            Some(Vec::new())
        );
        assert_eq!(rejoin_record(&plain, &seated, A, None), None);
        assert_eq!(rejoin_record(&plain, &seated, A, Some(&[])), None);
        // Still governed: the list, as before.
        assert_eq!(rejoin_record(&governed(), &seated, A, Some(&named)), None);
    }

    /// The `p`th person, as the server issues actors.
    fn person(p: usize) -> String {
        format!("{p:08x}-0000-4000-8000-000000000000")
    }

    fn owners(people: usize, each: usize) -> Vec<(String, String)> {
        (0..people)
            .flat_map(|p| (0..each).map(move |d| (person(p), format!("device-{p}-{d}"))))
            .collect()
    }

    #[test]
    fn ranks_agree_and_cap_the_answers() {
        let owners = owners(6, 2);
        let mut ranks: Vec<u64> = owners
            .iter()
            .filter_map(|(_, d)| resync_answer_rank("g", "asker", "p", &owners, None, d))
            .map(|v| v["rank"].as_u64().unwrap())
            .collect();
        ranks.sort_unstable();
        assert_eq!(ranks, (0..MAX_RESYNC_ANSWERERS as u64).collect::<Vec<_>>());
        assert!(resync_answer_rank("g", "asker", "p", &owners, None, "nobody").is_none());
    }

    #[test]
    fn the_two_at_once_are_two_people() {
        for ask in ["p1", "p2", "p3", "p4"] {
            let owners = owners(2, 3);
            let firsts: Vec<&str> = owners
                .iter()
                .filter(|(_, d)| {
                    resync_answer_rank("g", "asker", ask, &owners, None, d)
                        .is_some_and(|v| v["rank"].as_u64().unwrap() < 2)
                })
                .map(|(a, _)| a.as_str())
                .collect();
            assert_eq!(firsts.len(), 2);
            assert_ne!(firsts[0], firsts[1]);
        }
    }

    #[test]
    fn only_the_asked_rank_and_another_ask_draws_others() {
        let owners = owners(12, 1);
        let to = vec![person(3)];
        assert!(resync_answer_rank("g", "a", "p", &owners, Some(&to), "device-4-0").is_none());
        assert_eq!(
            resync_answer_rank("g", "a", "p", &owners, Some(&to), "device-3-0").unwrap()["rank"],
            0
        );
        let first = |ask: &str| -> Vec<String> {
            owners
                .iter()
                .filter(|(_, d)| resync_answer_rank("g", "a", ask, &owners, None, d).is_some())
                .map(|(_, d)| d.clone())
                .collect()
        };
        assert_ne!(first("p"), first("q"));
    }

    #[test]
    fn the_ladder_then_every_twenty_hours_then_weekly() {
        let at = |last, retries, failed, seat, holds, now| {
            resync_ask_due(&ResyncDueFacts {
                last_ask_ms: last,
                retries,
                failed,
                seat_joined_at_ms: seat,
                holds,
                now_ms: now,
            })
        };
        assert!(at(0, 0, false, None, false, 5).due);
        assert_eq!(at(1000, 1, true, None, false, 1000).next_ms, 1000);
        assert_eq!(at(1000, 2, true, None, false, 1000).next_ms, 31_000);
        assert_eq!(at(1000, 4, true, None, false, 1000).next_ms, 3_601_000);
        assert_eq!(
            at(1000, 5, true, None, false, 1000).next_ms,
            1000 + RESYNC_ASK_EVERY_MS
        );
        assert_eq!(
            at(1000, 1, false, None, false, 1000).next_ms,
            1000 + RESYNC_ASK_EVERY_MS
        );
        let day31 = 31 * 24 * 3_600_000;
        assert_eq!(
            at(day31, 0, false, Some(1), false, day31).next_ms,
            day31 + RESYNC_WEEKLY_MS
        );
    }

    #[test]
    fn a_confirm_frame_reads_with_a_salt_and_nothing_else_does() {
        assert!(is_resync_confirm(br#"{"peachy":"resync-confirm","v":1}"#));
        assert!(is_resync_confirm(
            br#"{"peachy":"resync-confirm","v":1,"z":"AAECAwQFBgcICQoLDA0ODw=="}"#
        ));
        assert!(!is_resync_confirm(br#"{"peachy":"resync-confirm","v":2}"#));
        assert!(!is_resync_confirm(br#"{"peachy":"order","v":1}"#));
        assert!(!is_resync_confirm(b"resync-confirm"));
    }
}

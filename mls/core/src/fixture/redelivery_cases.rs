// SPDX-License-Identifier: MIT
//! `mls/fixtures/formats/redelivery.json`, the `"redelivery"` kind
//! ([`crate::sent`]; docs/mls-core.md §The sent record).
//!
//! A case is a script: `steps` run in order against an empty in-memory
//! store, then `read` says what to answer. Every step is an object with one
//! key, and every one names its `group` (a string whose UTF-8 bytes are the
//! group id):
//!
//! | step | needs | does |
//! | --- | --- | --- |
//! | `seal` | `frame`, `epoch`, `atMs` | a transcript frame sealed at `epoch`; a second seal of the frame changes nothing |
//! | `sealMany` | `prefix`, `count`, `epoch`, `fromMs`, `stepMs` | `count` seals, frame `i` (from 0) named `<prefix>-0000-4000-8000-<i as 12 hex digits>` and sealed at `fromMs + i * stepMs` |
//! | `answer` | `frame`, `serverAtMs`, `untilMs` | the delivery service's answer to the send (0: not given) |
//! | `commit` | `epochAfter`, `receivedAtMs` | a commit's receive time (kept only when a record of the group sits below `epochAfter`) |
//! | `commits` | `fromEpochAfter`, `count`, `fromMs`, `stepMs` | `count` commits to consecutive epochs |
//! | `confirmed` | `epoch` | the recovery driver read the head and found this copy's verifier at `epoch` |
//! | `inStep` | `epoch`, `readBeganAtMs`, `currentEpoch` | when that reading began; kept only at the confirmed epoch, and then the records are judged at `currentEpoch` |
//! | `judge` | `currentEpoch` (null: the group is not held), `nowMs` | judge the group's records |
//! | `rejoin` | `how` (`behind` or `forked`), `abandonedEpoch`, `nowMs`, and for `forked` optionally `headEpoch` and `headIsCopys` | the recovery driver answered a rejoin step for the copy at `abandonedEpoch`; `headEpoch` is the epoch of the head it was judged against, `headIsCopys` (absent: false) whether that head names the verifier the copy had at that epoch |
//! | `forgotten` | `epoch` | the copy was forgotten at `epoch` |
//! | `forget` | `frame` | the message was deleted or expired here |
//! | `resent` | `frame` | the frame was sealed again |
//! | `leave` | | the person left the group for good |
//!
//! `read` is `{"records": [{"group","frame"}], "due": {"group","nowMs","show"}}`.
//! The verdict is `{"records","due","dueCount","held"}`: each record asked
//! for, in order, as [`crate::sent::SentRecord::to_json`] gives it, or null;
//! the first `show` due frame ids of the group (all of them when `show` is
//! absent) and how many there are; and how many records the device holds.
//! A `read` with `"facts": "<group>"` adds `"facts"`: the group's
//! `{"confirmed","commitTimes"}`, its confirmed epoch (null for none) and
//! how many commit times it keeps.

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::sent::{RejoinKind, SentBook};
use crate::storage::PeachyStorage;

fn text<'a>(step: &'a Value, field: &str) -> Result<&'a str> {
    step.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid(format!("a redelivery step needs a string `{field}`")))
}

fn whole(step: &Value, field: &str) -> Result<u64> {
    step.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::invalid(format!("a redelivery step needs a whole `{field}`")))
}

fn millis(step: &Value, field: &str) -> Result<i64> {
    step.get(field)
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::invalid(format!("a redelivery step needs a time `{field}`")))
}

/// `field` as an epoch, or `None` when it is null.
fn epoch_or_none(step: &Value, field: &str) -> Result<Option<u64>> {
    match step.get(field) {
        Some(Value::Null) => Ok(None),
        _ => whole(step, field).map(Some),
    }
}

fn run(book: &SentBook<'_>, name: &str, step: &Value) -> Result<()> {
    let group = text(step, "group")?.as_bytes();
    match name {
        "seal" => book.sealed(
            group,
            text(step, "frame")?,
            whole(step, "epoch")?,
            millis(step, "atMs")?,
        )?,
        "sealMany" => {
            let prefix = text(step, "prefix")?;
            let epoch = whole(step, "epoch")?;
            let from = millis(step, "fromMs")?;
            let every = millis(step, "stepMs")?;
            for i in 0..whole(step, "count")? {
                let at = from.saturating_add(every.saturating_mul(i64::try_from(i).unwrap_or(0)));
                book.sealed(
                    group,
                    &format!("{prefix}-0000-4000-8000-{i:012x}"),
                    epoch,
                    at,
                )?;
            }
        }
        "answer" => book.note_answer(
            group,
            text(step, "frame")?,
            millis(step, "serverAtMs")?,
            millis(step, "untilMs")?,
        )?,
        "commit" => book.note_commit(
            group,
            whole(step, "epochAfter")?,
            millis(step, "receivedAtMs")?,
        )?,
        "commits" => {
            let first = whole(step, "fromEpochAfter")?;
            let from = millis(step, "fromMs")?;
            let every = millis(step, "stepMs")?;
            for i in 0..whole(step, "count")? {
                let at = from.saturating_add(every.saturating_mul(i64::try_from(i).unwrap_or(0)));
                book.note_commit(group, first.saturating_add(i), at)?;
            }
        }
        "confirmed" => book.note_confirmed(group, whole(step, "epoch")?)?,
        "inStep" => {
            if book.note_in_step(group, whole(step, "epoch")?, millis(step, "readBeganAtMs")?)? {
                book.judge(group, epoch_or_none(step, "currentEpoch")?, None, 0)?;
            }
        }
        "judge" => book.judge(
            group,
            epoch_or_none(step, "currentEpoch")?,
            None,
            millis(step, "nowMs")?,
        )?,
        "rejoin" => {
            let kind = match text(step, "how")? {
                "behind" => RejoinKind::Behind,
                "forked" => RejoinKind::Forked,
                other => {
                    return Err(Error::invalid(format!(
                        "unknown rejoin {other:?}; known: behind, forked"
                    )))
                }
            };
            let abandoned = whole(step, "abandonedEpoch")?;
            book.note_forgotten(group, abandoned)?;
            if let (RejoinKind::Forked, Some(head)) = (kind, step.get("headEpoch")) {
                let head = head.as_u64().ok_or_else(|| {
                    Error::invalid("a redelivery step's `headEpoch` is a whole number")
                })?;
                let own = step.get("headIsCopys").and_then(Value::as_bool) == Some(true);
                let shared = if own { Some(head) } else { head.checked_sub(1) };
                book.lower_confirmed(group, shared)?;
            }
            book.judge(
                group,
                Some(abandoned),
                Some((kind, abandoned)),
                millis(step, "nowMs")?,
            )?;
        }
        "forgotten" => book.note_forgotten(group, whole(step, "epoch")?)?,
        "forget" => book.forget(group, text(step, "frame")?)?,
        "resent" => book.note_resent(group, text(step, "frame")?)?,
        "leave" => book.forget_group(group)?,
        other => {
            return Err(Error::invalid(format!(
                "unknown redelivery step {other:?}; known: seal, sealMany, answer, commit, \
                 commits, confirmed, inStep, judge, rejoin, forgotten, forget, resent, leave"
            )))
        }
    }
    Ok(())
}

pub(super) fn evaluate_redelivery_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the redelivery case: {err}")))?;
    let storage = PeachyStorage::in_memory();
    let book = SentBook(&storage);
    let steps = case
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invalid("a redelivery case needs `steps`"))?;
    for step in steps {
        let (name, body) = step
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|object| object.iter().next())
            .ok_or_else(|| Error::invalid("a redelivery step is an object with one key"))?;
        run(&book, name, body)?;
    }
    let read = case
        .get("read")
        .ok_or_else(|| Error::invalid("a redelivery case needs a `read`"))?;
    let mut records = Vec::new();
    for asked in read
        .get("records")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let record = book.record(text(asked, "group")?.as_bytes(), text(asked, "frame")?)?;
        records.push(match record {
            Some(record) => serde_json::from_str::<Value>(&record.to_json())
                .map_err(|err| Error::invalid(format!("a record did not encode: {err}")))?,
            None => Value::Null,
        });
    }
    let (due, due_count) = match read.get("due") {
        Some(asked) => {
            let mut due = book.due(text(asked, "group")?.as_bytes(), millis(asked, "nowMs")?)?;
            let count = due.len();
            if let Some(show) = asked.get("show").and_then(Value::as_u64) {
                due.truncate(usize::try_from(show).unwrap_or(usize::MAX));
            }
            (due, count)
        }
        None => (Vec::new(), 0),
    };
    let mut verdict = json!({
        "records": records,
        "due": due,
        "dueCount": due_count,
        "held": book.held()?,
    });
    if let Some(group) = read.get("facts") {
        let group = group
            .as_str()
            .ok_or_else(|| Error::invalid("a redelivery read's `facts` names a group"))?;
        let facts = book.facts(group.as_bytes())?;
        verdict["facts"] = json!({
            "confirmed": facts.confirmed,
            "commitTimes": facts.commits.len(),
        });
    }
    Ok(verdict.to_string())
}

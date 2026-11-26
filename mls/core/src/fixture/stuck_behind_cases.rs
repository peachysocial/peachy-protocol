// SPDX-License-Identifier: MIT
//! `mls/fixtures/formats/commit-refusal.json`, the `"stuck_behind"` kind:
//! its `stuckBehindOnEvidence` and `sealedAhead` tables
//! ([`crate::recovery::StuckBehind`], [`crate::recovery::behind_strands`];
//! docs/delivery.md §A commit the server refuses).
//!
//! A case is one group's events in order, replayed under one stuck rule:
//! `onEvidence` true is the rule of the remote flag
//! `sealed.strand_on_evidence`, false the rule without it. An event is one
//! of:
//!
//! | event | does | answers |
//! | --- | --- | --- |
//! | `{"atMs","localEpoch","lastDrainStartedAtMs"?,"kind"?}` | a `behind` reading; `kind` is `check` (the default) or `sealed_ahead` | `{"stuck","strands"}`: what the run says, and whether the reading strands the copy |
//! | `{"drainCompleteStartedAtMs"}` | a drain that began then ran to the end | `{"recheck"}`: whether the group is owed its second reading now |
//! | `{"clear": true}` | any other verdict, or a rejoin | `{"cleared": true}` |
//!
//! The verdict is `{"events": [...]}`, one answer per event.

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::recovery::{behind_strands, HeadReadKind, StuckBehind};

const GROUP: &[u8] = b"g";

pub(super) fn evaluate_stuck_behind_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the stuck behind case: {err}")))?;
    let on_evidence = case
        .get("onEvidence")
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::invalid("a stuck behind case needs a boolean `onEvidence`"))?;
    let events = case
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invalid("a stuck behind case needs its list of events"))?;
    let mut run = StuckBehind::default();
    let mut answers = Vec::with_capacity(events.len());
    for event in events {
        if event.get("clear").and_then(Value::as_bool) == Some(true) {
            run.clear(GROUP);
            answers.push(json!({ "cleared": true }));
        } else if let Some(started) = event.get("drainCompleteStartedAtMs") {
            let started = started
                .as_i64()
                .ok_or_else(|| Error::invalid("`drainCompleteStartedAtMs` is a time"))?;
            answers.push(json!({ "recheck": !run.recheck_after_drain(started).is_empty() }));
        } else {
            let kind = match event.get("kind").and_then(Value::as_str) {
                None | Some("check") => HeadReadKind::Check,
                Some("sealed_ahead") => HeadReadKind::SealedAhead,
                Some(other) => {
                    return Err(Error::invalid(format!(
                        "unknown read kind {other:?}; known: check, sealed_ahead"
                    )))
                }
            };
            let epoch = event
                .get("localEpoch")
                .and_then(Value::as_u64)
                .ok_or_else(|| Error::invalid("a behind reading needs a whole `localEpoch`"))?;
            let at = event
                .get("atMs")
                .and_then(Value::as_i64)
                .ok_or_else(|| Error::invalid("a behind reading needs a time `atMs`"))?;
            let drain = event.get("lastDrainStartedAtMs").and_then(Value::as_i64);
            let stuck = run.note_behind_ruled(GROUP, epoch, at, drain, on_evidence);
            answers.push(json!({ "stuck": stuck, "strands": behind_strands(stuck, kind) }));
        }
    }
    Ok(json!({ "events": answers }).to_string())
}

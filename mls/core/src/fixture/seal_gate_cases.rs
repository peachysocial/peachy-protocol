// SPDX-License-Identifier: MIT
//! `mls/fixtures/formats/seal-gate.json`, the `"seal_gate"` kind
//! ([`crate::seal_gate`]; docs/mls-core.md §The seal gate).
//!
//! A case is one decision:
//!
//! | field | what |
//! | --- | --- |
//! | `copy` | `{"epoch","verifier"}`: the copy as it is now; a verifier is 64 hex digits |
//! | `reading` | null, or the last judged reading kept for the group: `{"epoch","verifier","said","asOfMs","drainSeenMs"}`, `said` `in_step` or `behind`, either time null for none |
//! | `lastDrainStartedAtMs` | when the last complete mailbox drain began; null for none |
//! | `unmovedAsOfMs` | absent, or the time of a head read that listed no move of this group's head, noted before the decision |
//! | `nowMs`, `mailboxQuiet` | the decision's inputs |
//!
//! The reading and the drain go through the store (written, then read back)
//! before the decision, so the stored layout is replayed too. The verdict
//! is `{"gate"}`, one of `go`, `go_unverified`, `hold`, `read_wanted`, and
//! with `unmovedAsOfMs` also `{"unmovedKept"}`: whether the note found an
//! in-step reading to carry forward.

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::seal_gate::{seal_gate, GateBook, HeadSaid, JudgedReading};
use crate::storage::PeachyStorage;

const GROUP: &[u8] = b"g";

fn verifier(of: &Value, field: &str) -> Result<[u8; 32]> {
    let text = of
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid(format!("a seal gate case needs a hex `{field}`")))?;
    <[u8; 32]>::try_from(crate::call::from_hex(text, field)?)
        .map_err(|_| Error::invalid(format!("`{field}` is 64 hex digits")))
}

fn whole(of: &Value, field: &str) -> Result<u64> {
    of.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::invalid(format!("a seal gate case needs a whole `{field}`")))
}

/// `field` as a time, `None` when it is null or absent.
fn time(of: &Value, field: &str) -> Result<Option<i64>> {
    match of.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| Error::invalid(format!("`{field}` is a time or null"))),
    }
}

pub(super) fn evaluate_seal_gate_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the seal gate case: {err}")))?;
    let copy = case
        .get("copy")
        .ok_or_else(|| Error::invalid("a seal gate case needs a `copy`"))?;
    let copy_epoch = whole(copy, "epoch")?;
    let copy_verifier = verifier(copy, "verifier")?;
    let now_ms = case
        .get("nowMs")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::invalid("a seal gate case needs a time `nowMs`"))?;
    let quiet = case
        .get("mailboxQuiet")
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::invalid("a seal gate case needs a boolean `mailboxQuiet`"))?;

    let storage = PeachyStorage::in_memory();
    let book = GateBook(&storage);
    match case.get("reading") {
        None | Some(Value::Null) => {}
        Some(reading) => {
            let said = reading
                .get("said")
                .and_then(Value::as_str)
                .and_then(HeadSaid::from_name)
                .ok_or_else(|| Error::invalid("a reading's `said` is in_step or behind"))?;
            book.set_reading(
                GROUP,
                &JudgedReading {
                    epoch: whole(reading, "epoch")?,
                    verifier: verifier(reading, "verifier")?,
                    said,
                    as_of_ms: time(reading, "asOfMs")?,
                    drain_seen_ms: time(reading, "drainSeenMs")?,
                },
            )?;
        }
    }
    if let Some(started) = time(&case, "lastDrainStartedAtMs")? {
        book.note_drain(started)?;
    }
    let unmoved = match time(&case, "unmovedAsOfMs")? {
        Some(as_of) => Some(book.note_unmoved(GROUP, copy_epoch, &copy_verifier, as_of)?),
        None => None,
    };
    let gate = seal_gate(
        copy_epoch,
        &copy_verifier,
        book.reading(GROUP)?.as_ref(),
        book.drain_started()?,
        now_ms,
        quiet,
    );
    let mut verdict = json!({ "gate": gate.name() });
    if let Some(kept) = unmoved {
        verdict["unmovedKept"] = json!(kept);
    }
    Ok(verdict.to_string())
}

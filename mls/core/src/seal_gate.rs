// SPDX-License-Identifier: MIT
//! THE SEAL GATE: whether this device knows its copy of a group is level
//! with the group's head, asked before a person's send is sealed
//! (docs/mls-core.md §The seal gate).
//!
//! A device seals at the epoch its copy holds. If the group's head has moved
//! on, nobody else can open what it seals. This module keeps the last thing
//! the recovery driver learned about each copy and answers, from that alone,
//! what a client should do with a send: seal it, seal it and leave its sent
//! record unverified, hold it while the copy catches up, or wait a moment
//! for a head read. **It reads no head and holds nothing itself**: the read
//! is the client's, made when a person is about to write and never at the
//! send, and the hold is the client's too.
//!
//! ## What is kept
//!
//! - **Per group, the last judged reading**: the epoch and verifier of the
//!   copy the recovery driver judged, what the head said of it (`in step`:
//!   the head named this copy's own verifier at its epoch; `behind`: the
//!   head was ahead), the delivery service's time of that head read when the
//!   client gave one ([`crate::Client::recovery_note_as_of`]), and when the
//!   last complete mailbox drain known at the start of that read began.
//!   Written by [`crate::Client::recovery_judge`]; an in-step reading can be
//!   carried forward by a later read that did not list the head as moved
//!   ([`crate::Client::seal_gate_note_unmoved`]).
//! - **Per device, when the last complete mailbox drain began**, as
//!   [`crate::Client::recovery_drain_complete`] hears of it. In the store,
//!   so that a process that never drains (a browser tab that follows
//!   another) reads it.
//!
//! A reading speaks only for the copy it was judged for: one at another
//! epoch, or under another verifier, is no reading.
//!
//! ## The decision
//!
//! [`seal_gate`], with `now` the caller's estimate of the delivery
//! service's time:
//!
//! | What is kept for the copy as it is now | Answer |
//! |---|---|
//! | in step, read under [`GATE_FRESH_MS`] ago | [`SealGate::Go`] |
//! | in step, read longer ago or at no known time | [`SealGate::ReadWanted`] |
//! | behind, and the mailbox is known quiet | [`SealGate::Hold`] |
//! | behind, a complete drain was known when that read began, and none has begun since | [`SealGate::Hold`] |
//! | behind, and a complete drain has begun since the one that read knew of | [`SealGate::ReadWanted`] |
//! | behind, and no complete drain is known at all | [`SealGate::GoUnverified`] |
//! | nothing, or a reading for another epoch or verifier | [`SealGate::ReadWanted`] |
//!
//! Which drain a reading followed is settled by what the driver knew when
//! the read began, never by comparing the delivery service's clock with the
//! device's: a drain and a head read usually start in the same second.
//!
//! `ReadWanted` is not a refusal. A client waits a short, bounded time for a
//! read already in flight and then seals as for `GoUnverified`. It never
//! starts a signed-in head read at the send.
//!
//! ## At rest, and at open
//!
//! Two kinds of row in the sent record's namespace (`crate::sent` §At
//! rest): `v` and the group id, 59 bytes of value; and one `d` row of 9
//! bytes. Like the rest of that namespace they are read only by their own
//! doors, never when a client opens. A group's reading goes when its copy is
//! forgotten and when the person leaves the group for good.

use crate::storage::{KvError, PeachyStorage};

/// How long an in-step reading lets a send go as verified.
pub const GATE_FRESH_MS: i64 = 2 * 60_000;
/// An in-step reading that differs from the one kept only by a time less
/// than this much later is not written again.
pub const GATE_REWRITE_MS: i64 = 30_000;

const STORED_LAYOUT: u8 = 1;
/// A stored time that is not known.
const UNKNOWN_MS: i64 = i64::MIN;
const DRAIN_KEY: &[u8] = b"d";

/// What the gate answers. Stable numbers: the C ABI's
/// `PEACHY_MLS_SEAL_GATE_*`, the bindings' and the docs'.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SealGate {
    /// Seal: the copy was level with the head a moment ago.
    Go = 0,
    /// Seal, and leave the send's record unverified: nothing shows the copy
    /// is behind in a way a drain has not had the chance to mend. Start or
    /// nudge a mailbox drain.
    GoUnverified = 1,
    /// Do not seal yet: the copy is behind the head. Drain the mailbox and
    /// read the group's head again (apart from the send), let the recovery
    /// driver catch the copy up or strand it, then ask again.
    Hold = 2,
    /// No fresh reading, or one a later drain makes stale: wait a short,
    /// bounded time for a head read already in flight and ask again; then seal as for `GoUnverified`.
    ReadWanted = 3,
}

impl SealGate {
    /// Every answer, in number order.
    pub const ALL: [SealGate; 4] = [Self::Go, Self::GoUnverified, Self::Hold, Self::ReadWanted];

    /// The stable number.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// A short, stable name, for logs, the bindings and the fixture.
    pub fn name(self) -> &'static str {
        match self {
            Self::Go => "go",
            Self::GoUnverified => "go_unverified",
            Self::Hold => "hold",
            Self::ReadWanted => "read_wanted",
        }
    }
}

/// What a head said of a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadSaid {
    /// The head named the copy's own verifier at its epoch.
    InStep,
    /// The head was ahead of the copy.
    Behind,
}

impl HeadSaid {
    /// A short, stable name, for the fixture.
    pub fn name(self) -> &'static str {
        match self {
            Self::InStep => "in_step",
            Self::Behind => "behind",
        }
    }

    /// The reading named `name`, if it is one.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "in_step" => Some(Self::InStep),
            "behind" => Some(Self::Behind),
            _ => None,
        }
    }
}

/// The last judged reading of one group's head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedReading {
    /// The epoch of the copy that was judged.
    pub epoch: u64,
    /// That copy's verifier: `SHA-256` of its send key at `epoch`.
    pub verifier: [u8; 32],
    pub said: HeadSaid,
    /// The delivery service's time of the head read (its `as_of`), when the
    /// client gave one.
    pub as_of_ms: Option<i64>,
    /// When the last complete mailbox drain known at the start of that read
    /// began; `None` when none was known.
    pub drain_seen_ms: Option<i64>,
}

impl JudgedReading {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(59);
        out.push(STORED_LAYOUT);
        out.push(match self.said {
            HeadSaid::InStep => 1,
            HeadSaid::Behind => 2,
        });
        out.push(u8::from(self.as_of_ms.is_some()) | u8::from(self.drain_seen_ms.is_some()) << 1);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.verifier);
        out.extend_from_slice(&self.as_of_ms.unwrap_or(UNKNOWN_MS).to_be_bytes());
        out.extend_from_slice(&self.drain_seen_ms.unwrap_or(UNKNOWN_MS).to_be_bytes());
        out
    }

    /// `None` for a row this build did not write.
    fn decode(raw: &[u8]) -> Option<Self> {
        let [STORED_LAYOUT, said, flags, rest @ ..] = raw else {
            return None;
        };
        let said = match said {
            1 => HeadSaid::InStep,
            2 => HeadSaid::Behind,
            _ => return None,
        };
        let (epoch, rest) = rest.split_first_chunk::<8>()?;
        let (verifier, rest) = rest.split_first_chunk::<32>()?;
        let (as_of, rest) = rest.split_first_chunk::<8>()?;
        let drain_seen = <[u8; 8]>::try_from(rest).ok()?;
        Some(Self {
            epoch: u64::from_be_bytes(*epoch),
            verifier: *verifier,
            said,
            as_of_ms: (flags & 1 != 0).then(|| i64::from_be_bytes(*as_of)),
            drain_seen_ms: (flags & 2 != 0).then(|| i64::from_be_bytes(drain_seen)),
        })
    }

    /// Whether `new` says what this reading says, at a time less than
    /// [`GATE_REWRITE_MS`] after its own (or at none, as it has none).
    fn repeated_by(&self, new: &Self) -> bool {
        self.is_of(new.epoch, &new.verifier)
            && self.said == new.said
            && self.drain_seen_ms == new.drain_seen_ms
            && match (self.as_of_ms, new.as_of_ms) {
                (Some(kept), Some(new)) => new < kept.saturating_add(GATE_REWRITE_MS),
                (kept, new) => kept == new,
            }
    }

    /// Whether the reading speaks for a copy at `epoch` under `verifier`.
    fn is_of(&self, epoch: u64, verifier: &[u8; 32]) -> bool {
        self.epoch == epoch && self.verifier == *verifier
    }
}

/// THE DECISION (module docs, §The decision). `copy_epoch` and
/// `copy_verifier` are the copy as it is now, `reading` the last judged
/// reading kept for its group, `last_drain_started_ms` when the last
/// complete mailbox drain began, `now_ms` the caller's estimate of the
/// delivery service's time (zero or less: no time, and no reading is
/// fresh), and `mailbox_quiet` whether the client knows the mailbox holds
/// nothing for this device. Pure.
pub fn seal_gate(
    copy_epoch: u64,
    copy_verifier: &[u8; 32],
    reading: Option<&JudgedReading>,
    last_drain_started_ms: Option<i64>,
    now_ms: i64,
    mailbox_quiet: bool,
) -> SealGate {
    let Some(reading) = reading.filter(|reading| reading.is_of(copy_epoch, copy_verifier)) else {
        return SealGate::ReadWanted;
    };
    match reading.said {
        HeadSaid::InStep => match reading.as_of_ms {
            Some(as_of) if now_ms > 0 && now_ms.saturating_sub(as_of) < GATE_FRESH_MS => {
                SealGate::Go
            }
            _ => SealGate::ReadWanted,
        },
        // A head does not move back: behind stays behind while the copy
        // stays where it was, however old the reading.
        HeadSaid::Behind => {
            if mailbox_quiet {
                return SealGate::Hold;
            }
            match (reading.drain_seen_ms, last_drain_started_ms) {
                // A complete drain since the one the read knew of: the
                // driver owes the group a second reading, which strands the
                // copy or finds it level.
                (seen, Some(last)) if seen.is_none_or(|seen| last > seen) => SealGate::ReadWanted,
                (Some(_), _) => SealGate::Hold,
                (None, _) => SealGate::GoUnverified,
            }
        }
    }
}

fn reading_key(group_id: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + group_id.len());
    key.push(b'v');
    key.extend_from_slice(group_id);
    key
}

/// The gate's rows of one store, in the sent record's namespace. A caller
/// that writes runs under the store's write lock and flushes
/// ([`crate::Client::synced`]).
pub(crate) struct GateBook<'a>(pub(crate) &'a PeachyStorage);

impl GateBook<'_> {
    pub(crate) fn reading(&self, group_id: &[u8]) -> Result<Option<JudgedReading>, KvError> {
        Ok(self
            .0
            .sent_get(&reading_key(group_id))?
            .and_then(|raw| JudgedReading::decode(&raw)))
    }

    /// Keep `reading` for the group.
    pub(crate) fn set_reading(
        &self,
        group_id: &[u8],
        reading: &JudgedReading,
    ) -> Result<(), KvError> {
        self.0.sent_put(&reading_key(group_id), &reading.encode())
    }

    /// Drop the group's reading, when one is kept.
    pub(crate) fn forget_reading(&self, group_id: &[u8]) -> Result<(), KvError> {
        let key = reading_key(group_id);
        if self.0.sent_get(&key)?.is_some() {
            self.0.sent_delete(&key)?;
        }
        Ok(())
    }

    /// Drop a `behind` reading of the group: a later head said otherwise.
    pub(crate) fn forget_behind(&self, group_id: &[u8]) -> Result<(), KvError> {
        if self
            .reading(group_id)?
            .is_some_and(|reading| reading.said == HeadSaid::Behind)
        {
            self.0.sent_delete(&reading_key(group_id))?;
        }
        Ok(())
    }

    /// [`crate::Client::seal_gate_note_unmoved`], for the copy at `epoch`
    /// under `verifier`.
    pub(crate) fn note_unmoved(
        &self,
        group_id: &[u8],
        epoch: u64,
        verifier: &[u8; 32],
        as_of_ms: i64,
    ) -> Result<bool, KvError> {
        let Some(mut reading) = self.reading(group_id)? else {
            return Ok(false);
        };
        let Some(kept) = reading.as_of_ms else {
            return Ok(false);
        };
        if reading.said != HeadSaid::InStep || !reading.is_of(epoch, verifier) || as_of_ms <= 0 {
            return Ok(false);
        }
        if as_of_ms > kept {
            reading.as_of_ms = Some(as_of_ms);
            self.set_reading(group_id, &reading)?;
        }
        Ok(true)
    }

    /// When the last complete mailbox drain began, if one is known.
    pub(crate) fn drain_started(&self) -> Result<Option<i64>, KvError> {
        Ok(self.0.sent_get(DRAIN_KEY)?.and_then(|raw| {
            let [STORED_LAYOUT, at @ ..] = raw.as_slice() else {
                return None;
            };
            Some(i64::from_be_bytes(<[u8; 8]>::try_from(at).ok()?))
        }))
    }

    /// A complete mailbox drain began at `started_at_ms`: kept when it is
    /// later than the one kept. Answers whether it wrote.
    pub(crate) fn note_drain(&self, started_at_ms: i64) -> Result<bool, KvError> {
        if self
            .drain_started()?
            .is_some_and(|kept| kept >= started_at_ms)
        {
            return Ok(false);
        }
        let mut raw = Vec::with_capacity(9);
        raw.push(STORED_LAYOUT);
        raw.extend_from_slice(&started_at_ms.to_be_bytes());
        self.0.sent_put(DRAIN_KEY, &raw)?;
        Ok(true)
    }
}

impl crate::Client {
    fn gate_book(&self) -> GateBook<'_> {
        GateBook(self.provider.peachy_storage())
    }

    /// When the last complete mailbox drain known to this store began. A
    /// read that fails is no drain.
    pub(crate) fn gate_drain_started(&self) -> Option<i64> {
        self.gate_book().drain_started().unwrap_or_else(|err| {
            log::warn!("peachy-mls: could not read when the last drain began: {err}");
            None
        })
    }

    /// A complete mailbox drain began at `started_at_ms`
    /// ([`Self::recovery_drain_complete`]): kept for the gate. Best effort.
    pub(crate) fn gate_note_drain(&mut self, started_at_ms: i64) {
        // Read first: a drain that is not the latest takes no write lock.
        if self
            .gate_drain_started()
            .is_some_and(|kept| kept >= started_at_ms)
        {
            return;
        }
        let kept = self.synced(|client| Ok(client.gate_book().note_drain(started_at_ms)?));
        if let Err(err) = kept {
            log::warn!("peachy-mls: could not keep when a drain began: {err}");
        }
    }

    /// The recovery driver judged a head for the copy at `epoch` under
    /// `verifier`: keep what it said, or with `said` `None` (a head that
    /// proved nothing) drop a `behind` reading it no longer bears out.
    pub(crate) fn gate_note_judged(
        &mut self,
        group_id: &[u8],
        judged: Option<JudgedReading>,
    ) -> crate::Result<()> {
        let book = self.gate_book();
        match &judged {
            // Read first: most readings repeat the one kept, and those are
            // not written again (a time under [`GATE_REWRITE_MS`] later is
            // a repeat), so a sweep of many heads costs no write a group.
            Some(reading) => {
                if book
                    .reading(group_id)?
                    .is_some_and(|kept| kept.repeated_by(reading))
                {
                    return Ok(());
                }
            }
            None => {
                if !book
                    .reading(group_id)?
                    .is_some_and(|kept| kept.said == HeadSaid::Behind)
                {
                    return Ok(());
                }
            }
        }
        self.synced(|client| {
            let book = client.gate_book();
            match &judged {
                Some(reading) => book.set_reading(group_id, reading)?,
                None => book.forget_behind(group_id)?,
            }
            Ok(())
        })
    }

    /// THE SEAL GATE for a person's send into `group_id` (`crate::seal_gate`
    /// §The decision): what the last judged reading of the group's head,
    /// and the last complete mailbox drain, say of the copy held now.
    /// `now_ms` is the caller's estimate of the delivery service's time in
    /// unix milliseconds (its clock plus the skew it keeps), since a
    /// reading's time is the delivery service's. `mailbox_quiet`: the
    /// client knows the mailbox holds nothing for this device.
    ///
    /// A group with no active copy here answers
    /// [`SealGate::GoUnverified`]: there is nothing to judge, and the seal
    /// itself says what it always said. Reads only: it reads no head, holds
    /// nothing and changes nothing. Marks, receipts and the other frames a
    /// device sends on its own do not ask.
    pub fn seal_gate(
        &self,
        group_id: &[u8],
        now_ms: i64,
        mailbox_quiet: bool,
    ) -> crate::Result<SealGate> {
        if !self.is_active(group_id).unwrap_or(false) {
            return Ok(SealGate::GoUnverified);
        }
        let epoch = self.epoch(group_id)?;
        let Some(verifier) = self.verifier_of_held(group_id)? else {
            return Ok(SealGate::GoUnverified);
        };
        let book = self.gate_book();
        let reading = book.reading(group_id)?;
        // Only a `behind` reading asks about drains.
        let drain = match &reading {
            Some(reading) if reading.said == HeadSaid::Behind => book.drain_started()?,
            _ => None,
        };
        Ok(seal_gate(
            epoch,
            &verifier,
            reading.as_ref(),
            drain,
            now_ms,
            mailbox_quiet,
        ))
    }

    /// A HEAD READ THAT RAN TO ITS END AT `as_of_ms` DID NOT LIST THIS
    /// GROUP'S HEAD AS MOVED: carry the group's in-step reading forward to
    /// that time. For a read that asked only for the heads moved since an
    /// earlier read (`moved_since`): call it only when that read reached
    /// its last page, asked from a time at or before the kept reading's
    /// own, and named no head for this group.
    ///
    /// Answers whether an in-step reading for the copy as it is now, with a
    /// time of its own, is kept (and so carried forward). `false`: nothing
    /// vouches for this copy, and the group's head must be read whole.
    /// Under the store's write lock when it writes; flush after it (wasm).
    pub fn seal_gate_note_unmoved(
        &mut self,
        group_id: &[u8],
        as_of_ms: i64,
    ) -> crate::Result<bool> {
        if !self.is_active(group_id).unwrap_or(false) {
            return Ok(false);
        }
        let epoch = self.epoch(group_id)?;
        let Some(verifier) = self.verifier_of_held(group_id)? else {
            return Ok(false);
        };
        // Read first: a reading that cannot be carried takes no write lock.
        let carried = self.gate_book().reading(group_id)?.is_some_and(|reading| {
            reading.said == HeadSaid::InStep
                && reading.is_of(epoch, &verifier)
                && reading.as_of_ms.is_some()
        });
        if !carried || as_of_ms <= 0 {
            return Ok(false);
        }
        self.synced(|client| {
            Ok(client
                .gate_book()
                .note_unmoved(group_id, epoch, &verifier, as_of_ms)?)
        })
    }

    /// The last judged reading kept for `group_id`, if any. Reads only.
    pub fn seal_gate_reading(&self, group_id: &[u8]) -> crate::Result<Option<JudgedReading>> {
        Ok(self.gate_book().reading(group_id)?)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn reading(said: HeadSaid, as_of: Option<i64>, seen: Option<i64>) -> JudgedReading {
        JudgedReading {
            epoch: 7,
            verifier: [3; 32],
            said,
            as_of_ms: as_of,
            drain_seen_ms: seen,
        }
    }

    #[test]
    fn a_reading_reads_back_as_written() {
        for kept in [
            reading(HeadSaid::InStep, Some(1_000), None),
            reading(HeadSaid::Behind, None, Some(-5)),
            reading(HeadSaid::Behind, Some(i64::MAX), Some(2_000)),
        ] {
            let raw = kept.encode();
            assert_eq!(raw.len(), 59);
            assert_eq!(JudgedReading::decode(&raw), Some(kept));
            assert_eq!(JudgedReading::decode(&raw[..58]), None);
        }
        assert_eq!(JudgedReading::decode(&[2; 59]), None, "another version");
    }

    #[test]
    fn answers_keep_their_numbers_and_names() {
        let codes: Vec<u32> = SealGate::ALL.iter().map(|gate| gate.code()).collect();
        assert_eq!(codes, vec![0, 1, 2, 3]);
        let names: std::collections::BTreeSet<_> =
            SealGate::ALL.iter().map(|gate| gate.name()).collect();
        assert_eq!(names.len(), SealGate::ALL.len());
    }

    #[test]
    fn a_reading_is_a_repeat_only_when_it_says_nothing_new() {
        let first = reading(HeadSaid::InStep, Some(100_000), None);
        let soon = reading(HeadSaid::InStep, Some(100_000 + GATE_REWRITE_MS - 1), None);
        let later = reading(HeadSaid::InStep, Some(100_000 + GATE_REWRITE_MS), None);
        assert!(first.repeated_by(&first));
        assert!(first.repeated_by(&soon));
        assert!(!first.repeated_by(&later));
        assert!(!first.repeated_by(&reading(HeadSaid::InStep, None, None)));
        assert!(!first.repeated_by(&reading(HeadSaid::Behind, Some(100_000), None)));
        assert!(!first.repeated_by(&reading(HeadSaid::InStep, Some(100_000), Some(1))));
        let unknown = reading(HeadSaid::Behind, None, None);
        assert!(unknown.repeated_by(&unknown));
        assert!(!unknown.repeated_by(&reading(HeadSaid::Behind, Some(1), None)));

        let storage = PeachyStorage::in_memory();
        let book = GateBook(&storage);
        book.set_reading(b"g", &unknown).expect("write");
        book.forget_behind(b"g").expect("forget");
        assert_eq!(book.reading(b"g").expect("read"), None);
        book.set_reading(b"g", &later).expect("write");
        book.forget_behind(b"g").expect("forget");
        assert_eq!(
            book.reading(b"g").expect("read"),
            Some(later),
            "in step stays"
        );
    }

    #[test]
    fn the_latest_drain_is_kept() {
        let storage = PeachyStorage::in_memory();
        let book = GateBook(&storage);
        assert_eq!(book.drain_started().expect("read"), None);
        assert!(book.note_drain(5_000).expect("write"));
        assert!(!book.note_drain(5_000).expect("write"));
        assert!(!book.note_drain(4_000).expect("write"));
        assert!(book.note_drain(6_000).expect("write"));
        assert_eq!(book.drain_started().expect("read"), Some(6_000));
    }
}

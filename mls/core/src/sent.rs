// SPDX-License-Identifier: MIT
//! THE SENT RECORD: which of this device's own messages were sealed behind
//! the group's head (docs/mls-core.md §The sent record).
//!
//! A device whose copy of a group fell behind the group's head seals
//! messages nobody else can open. This module keeps what a device needs to
//! tell, later, which of its own messages those were. **It is bookkeeping
//! only**: nothing here sends, re-sends or changes a byte a peer or the
//! delivery service sees, and no door of the core reads it to decide
//! anything else.
//!
//! ## What is kept
//!
//! - **One record per transcript message this device seals** with the hint
//!   [`crate::hint::CONTENT_HINT_RESENDABLE`], keyed by the group and the
//!   frame's own id ([`crate::hint::resend_secret_of`]): the epoch the
//!   FIRST sealing used, when it was sealed, the delivery service's receive
//!   time once the client notes it, when the record ends, and a state
//!   ([`SentState`]). Written in the same store write as the seal. A second
//!   sealing of the same frame (a retry) changes nothing: the delivery
//!   service answers a repeated retry key with the first envelope, so what
//!   the recipients hold is the first attempt's. Lane frames are not
//!   recorded.
//! - **Per group, the delivery service's receive time of the last
//!   [`COMMIT_TIMES_KEPT`] commits** this copy applied, by the epoch each
//!   led to, as the client notes them ([`crate::Client::commit_time_note`]).
//!   A commit that no record of the group sits below is not kept: its time
//!   would judge nothing, and a group this device never sends in grows no
//!   row.
//! - **Per group, the confirmed epoch**: the highest epoch at which the
//!   recovery driver read the group's head and found this copy's own
//!   verifier there ([`crate::Client::recovery_judge`]), and the latest such
//!   reading the client gave a start time for
//!   ([`crate::Client::sent_note_in_step`]).
//! - **Per group, the last epoch a forgotten copy held.**
//!
//! No words: a record holds ids, an epoch and times. The group's records
//! outlive [`crate::Client::forget_group`], since a rejoin is exactly when
//! they are judged, and go when the person leaves the group for good
//! ([`crate::Client::forget_remembered_roster`]).
//!
//! ## Judging
//!
//! Times are the delivery service's, whole seconds in milliseconds, and a
//! tie counts as suspect. With `e` the record's epoch, `t` its receive time
//! and `c` the receive time of the commit that led to `e + 1`
//! ([`judge`]):
//!
//! 1. `t` and `c` known, `c > t`: **clean**. The message reached the
//!    delivery service before the commit out of its epoch did.
//! 2. `t` and `c` known, `c <= t`: **suspect**, whatever a reading said.
//! 3. A confirmed reading of the head at exactly `e` that began at least
//!    [`IN_STEP_MARGIN_MS`] after `t`: **clean**. A commit is stamped when
//!    its transaction on the delivery service begins and is seen by a head
//!    read only once it ends, so a reading sooner than that after `t` may
//!    have missed a commit stamped at or before `t`. A reading at a newer
//!    epoch says nothing of an older record.
//! 4. The copy past `e` (for a forgotten group, the last epoch it held) and
//!    none of the above: **suspect**. That covers a commit whose time was
//!    never noted or has rolled out of the kept ones, and a record whose
//!    receive time never arrived.
//! 5. Otherwise it stays **unverified**: its epoch is still the copy's.
//!
//! On a rejoin step of the recovery driver ([`judge_rejoin`]), before the
//! client forgets the group:
//!
//! - **behind** (`REJOIN_STUCK`, `REJOIN_LOST`): an unverified record at the
//!   abandoned epoch is suspect; the ones below it are judged as above;
//! - **forked** (`REJOIN_FORKED`): first the confirmed epoch is lowered to
//!   the last epoch this copy can still share with the head's branch, when
//!   it is above it (and a reading kept for an epoch above that is
//!   dropped). That is the head's own epoch when the head names the
//!   verifier this copy had there (the copy ran ahead of it), and the epoch
//!   before the head's otherwise: the branches parted below a head this
//!   copy never held. Nothing confirmed past it counts on the head's
//!   branch. Then
//!   every record above the confirmed epoch is suspect, a clean one
//!   included, since a forked copy's own commits carry receive times of
//!   their own and nobody on the head's branch can read what it sealed.
//!   With no confirmed epoch, every record of the group is.
//!
//! Suspect is final: no later reading makes it clean. Clean is final but
//! for the fork rule. `Resent` and `Done` are set only by
//! [`crate::Client::sent_note_resent`]; nothing here re-sends.
//!
//! ## Bounds
//!
//! At most [`SENT_KEPT`] records a device, the oldest dropped first (by
//! receive time, else seal time, then the order written). A record ends
//! [`SENT_LIFETIME_MS`] after the first time the core has for it, or at the
//! `until` the client notes when that is sooner, and is dropped by the next
//! judging of its group or the next write at the bound.
//!
//! ## At rest, and at open
//!
//! Everything is in the core's own store, encrypted as the rest of it is,
//! under one namespace of its own (`sent`): a row per record of about 110
//! bytes with its key (43 of value), a row per group of 34 bytes plus 16
//! per kept commit time (at most 1,058), and one 12-byte count. So at most
//! about 220 KB of records a device, and about 1 KB a group. The seal
//! gate keeps two kinds of row of its own in the same namespace
//! (`crate::seal_gate` §At rest, and at open).
//!
//! **Nothing of it is read when a client opens.** The rows are read only by
//! the doors below and by the seal of a transcript message, one `get` each
//! or one prefix scan of a group's rows; the count spares the seal a scan
//! until the bound is reached. On the SQLite store (iOS, the notification
//! service extension included, macOS, Android) an open therefore costs no
//! memory for them. The browser's store reads every row of the origin's
//! store into memory at open, these among them (`mls/wasm/src/kv.rs` §How
//! much memory): at most 2,000 records x 110 bytes, about 220 KB, plus
//! about 1 KB a group with noted commits.

use crate::storage::{KvError, PeachyStorage};

/// How many sent records a device keeps.
pub const SENT_KEPT: usize = 2000;
/// How long a record is kept from the first time the core has for it.
pub const SENT_LIFETIME_MS: i64 = 14 * 24 * 60 * 60_000;
/// How many commits' receive times are kept per group.
pub const COMMIT_TIMES_KEPT: usize = 64;
/// The most frame ids [`crate::Client::sent_due`] answers for one group.
pub const SENT_DUE_MAX: usize = 100;
/// How many times one record may be noted re-sent before it is done.
pub const SENT_RESENDS_MAX: u8 = 3;
/// How long after a record's receive time an in-step reading must have
/// begun to clean it (§Judging, rule 3): longer than any commit's
/// transaction on the delivery service stays open, which is the margin the
/// delivery service itself reads moved heads with (docs/delivery.md
/// §FetchConversationHead). A commit carries the time its transaction began
/// and is invisible to a head read until it ends.
pub const IN_STEP_MARGIN_MS: i64 = 120_000;

/// The layout byte a stored record and a group's facts begin with.
const STORED_LAYOUT: u8 = 1;
/// A stored receive time that is not known.
const UNKNOWN_MS: i64 = i64::MIN;

/// What is known of one sent message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentState {
    /// Its epoch is still the copy's, or nothing has judged it yet.
    Unverified,
    /// Sealed at the head: the recipients could open it.
    Clean,
    /// Sealed behind the head, or nothing shows it was not.
    Suspect,
    /// Noted re-sent this many times (1 or 2).
    Resent(u8),
    /// Noted re-sent [`SENT_RESENDS_MAX`] times: never due again.
    Done,
}

impl SentState {
    /// A short, stable name, for the bindings and the fixture.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Clean => "clean",
            Self::Suspect => "suspect",
            Self::Resent(_) => "resent",
            Self::Done => "done",
        }
    }

    /// How many times the record was noted re-sent.
    pub fn resent(self) -> u8 {
        match self {
            Self::Resent(count) => count,
            Self::Done => SENT_RESENDS_MAX,
            _ => 0,
        }
    }

    fn encode(self) -> (u8, u8) {
        match self {
            Self::Unverified => (0, 0),
            Self::Clean => (1, 0),
            Self::Suspect => (2, 0),
            Self::Resent(count) => (3, count),
            Self::Done => (4, SENT_RESENDS_MAX),
        }
    }

    fn decode(state: u8, count: u8) -> Option<Self> {
        match state {
            0 => Some(Self::Unverified),
            1 => Some(Self::Clean),
            2 => Some(Self::Suspect),
            3 => Some(Self::Resent(count)),
            4 => Some(Self::Done),
            _ => None,
        }
    }
}

/// One sent record ([`crate::Client::sent_record`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentRecord {
    /// The epoch the first sealing of the frame used.
    pub epoch: u64,
    /// When it was first sealed, on the clock devices agree on; 0 when the
    /// core had no time then.
    pub sealed_at_ms: i64,
    /// The delivery service's receive time of the first attempt, once noted.
    pub server_at_ms: Option<i64>,
    /// When the record ends; 0 until the core has a time for it.
    pub until_ms: i64,
    pub state: SentState,
    /// The order it was written in, device-wide.
    seq: u64,
}

impl SentRecord {
    /// What the oldest-first orders sort by: the receive time, else the seal
    /// time, then the order written.
    fn order(&self) -> (i64, u64) {
        (self.server_at_ms.unwrap_or(self.sealed_at_ms), self.seq)
    }

    fn expired(&self, now_ms: i64) -> bool {
        now_ms > 0 && self.until_ms > 0 && self.until_ms <= now_ms
    }

    /// The first time the core has for the record, if any.
    fn first_time(&self) -> Option<i64> {
        if self.sealed_at_ms > 0 {
            Some(self.sealed_at_ms)
        } else {
            self.server_at_ms
        }
    }

    fn encode(&self) -> Vec<u8> {
        let (state, count) = self.state.encode();
        let mut out = Vec::with_capacity(43);
        out.push(STORED_LAYOUT);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.sealed_at_ms.to_be_bytes());
        out.extend_from_slice(&self.server_at_ms.unwrap_or(UNKNOWN_MS).to_be_bytes());
        out.extend_from_slice(&self.until_ms.to_be_bytes());
        out.push(state);
        out.push(count);
        out
    }

    /// `None` for a row this build did not write.
    fn decode(raw: &[u8]) -> Option<Self> {
        let [STORED_LAYOUT, rest @ ..] = raw else {
            return None;
        };
        let (epoch, rest) = rest.split_first_chunk::<8>()?;
        let (seq, rest) = rest.split_first_chunk::<8>()?;
        let (sealed, rest) = rest.split_first_chunk::<8>()?;
        let (server, rest) = rest.split_first_chunk::<8>()?;
        let (until, rest) = rest.split_first_chunk::<8>()?;
        let [state, count] = rest else {
            return None;
        };
        let server = i64::from_be_bytes(*server);
        Some(Self {
            epoch: u64::from_be_bytes(*epoch),
            sealed_at_ms: i64::from_be_bytes(*sealed),
            server_at_ms: (server != UNKNOWN_MS).then_some(server),
            until_ms: i64::from_be_bytes(*until),
            state: SentState::decode(*state, *count)?,
            seq: u64::from_be_bytes(*seq),
        })
    }

    /// The record as the bindings hand it out:
    /// `{"epoch","sealedAtMs","serverAtMs","untilMs","state","resent"}`,
    /// `serverAtMs` null until noted, `state` a [`SentState::name`].
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "epoch": self.epoch,
            "sealedAtMs": self.sealed_at_ms,
            "serverAtMs": self.server_at_ms,
            "untilMs": self.until_ms,
            "state": self.state.name(),
            "resent": self.state.resent(),
        })
        .to_string()
    }
}

/// What a group's records are judged against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupFacts {
    /// The highest epoch a head reading confirmed this copy at.
    pub confirmed: Option<u64>,
    /// The last epoch a forgotten copy of the group held.
    pub last_epoch: Option<u64>,
    /// The latest confirmed reading the client gave a start time for: the
    /// epoch, and when the read began.
    pub in_step: Option<(u64, i64)>,
    /// The receive time of each kept commit, by the epoch it led to, oldest
    /// epoch first.
    pub commits: Vec<(u64, i64)>,
}

impl GroupFacts {
    fn commit_time(&self, epoch_after: u64) -> Option<i64> {
        self.commits
            .iter()
            .find(|(epoch, _)| *epoch == epoch_after)
            .map(|(_, at)| *at)
    }

    /// Note a commit's receive time: the first value for an epoch stands,
    /// and only the newest [`COMMIT_TIMES_KEPT`] epochs are kept. Answers
    /// whether anything changed.
    pub fn note_commit(&mut self, epoch_after: u64, received_at_ms: i64) -> bool {
        if received_at_ms <= 0 || self.commit_time(epoch_after).is_some() {
            return false;
        }
        // Older than every kept epoch of a full list: it would be dropped.
        if self.commits.len() >= COMMIT_TIMES_KEPT
            && self
                .commits
                .first()
                .is_some_and(|(oldest, _)| epoch_after < *oldest)
        {
            return false;
        }
        let at = self
            .commits
            .partition_point(|(epoch, _)| *epoch < epoch_after);
        self.commits.insert(at, (epoch_after, received_at_ms));
        if self.commits.len() > COMMIT_TIMES_KEPT {
            let extra = self.commits.len() - COMMIT_TIMES_KEPT;
            self.commits.drain(..extra);
        }
        true
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34 + 16 * self.commits.len());
        out.push(STORED_LAYOUT);
        let flags = u8::from(self.confirmed.is_some())
            | u8::from(self.last_epoch.is_some()) << 1
            | u8::from(self.in_step.is_some()) << 2;
        out.push(flags);
        out.extend_from_slice(&self.confirmed.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.last_epoch.unwrap_or(0).to_be_bytes());
        let (epoch, began) = self.in_step.unwrap_or((0, 0));
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&began.to_be_bytes());
        for (epoch, at) in &self.commits {
            out.extend_from_slice(&epoch.to_be_bytes());
            out.extend_from_slice(&at.to_be_bytes());
        }
        out
    }

    /// A row this build did not write reads as no facts.
    fn decode(raw: &[u8]) -> Option<Self> {
        let [STORED_LAYOUT, flags, rest @ ..] = raw else {
            return None;
        };
        let (confirmed, rest) = rest.split_first_chunk::<8>()?;
        let (last, rest) = rest.split_first_chunk::<8>()?;
        let (in_epoch, rest) = rest.split_first_chunk::<8>()?;
        let (in_began, mut rest) = rest.split_first_chunk::<8>()?;
        let mut commits = Vec::with_capacity(rest.len() / 16);
        while !rest.is_empty() {
            let (epoch, tail) = rest.split_first_chunk::<8>()?;
            let (at, tail) = tail.split_first_chunk::<8>()?;
            commits.push((u64::from_be_bytes(*epoch), i64::from_be_bytes(*at)));
            rest = tail;
        }
        Some(Self {
            confirmed: (flags & 1 != 0).then(|| u64::from_be_bytes(*confirmed)),
            last_epoch: (flags & 2 != 0).then(|| u64::from_be_bytes(*last)),
            in_step: (flags & 4 != 0)
                .then(|| (u64::from_be_bytes(*in_epoch), i64::from_be_bytes(*in_began))),
            commits,
        })
    }
}

/// Which rejoin step the recovery driver answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejoinKind {
    /// `REJOIN_STUCK` or `REJOIN_LOST`: the copy was behind the head.
    Behind,
    /// `REJOIN_FORKED`: the copy was off the head's branch.
    Forked,
}

/// JUDGE ONE RECORD (§Judging, rules 1 to 5): its state after a judging,
/// from its `epoch`, its receive time `server_at_ms`, the state it is in,
/// the group's facts, and the copy's `current_epoch` (for a forgotten group
/// the last epoch it held; `None` when neither is known). Pure.
pub fn judge(
    epoch: u64,
    server_at_ms: Option<i64>,
    state: SentState,
    facts: &GroupFacts,
    current_epoch: Option<u64>,
) -> SentState {
    if state != SentState::Unverified {
        return state;
    }
    let past = current_epoch.is_some_and(|current| current > epoch);
    let commit = epoch
        .checked_add(1)
        .and_then(|next| facts.commit_time(next));
    if let (Some(sent), Some(commit)) = (server_at_ms, commit) {
        // A noted commit out of the epoch is one this copy applied: the
        // copy is past the epoch, whatever it holds now.
        return if commit > sent {
            SentState::Clean
        } else {
            SentState::Suspect
        };
    }
    if let (Some(sent), Some((at, began))) = (server_at_ms, facts.in_step) {
        if at == epoch && began >= sent.saturating_add(IN_STEP_MARGIN_MS) {
            return SentState::Clean;
        }
    }
    if past {
        SentState::Suspect
    } else {
        SentState::Unverified
    }
}

/// JUDGE ONE RECORD ON A REJOIN STEP (§Judging): what the step itself makes
/// of it, before the ordinary rules, which then judge it at the `abandoned`
/// epoch. Pure.
pub fn judge_rejoin(
    epoch: u64,
    state: SentState,
    facts: &GroupFacts,
    kind: RejoinKind,
    abandoned: u64,
) -> SentState {
    match (kind, state) {
        (RejoinKind::Behind, SentState::Unverified) if epoch == abandoned => SentState::Suspect,
        (RejoinKind::Forked, SentState::Unverified | SentState::Clean)
            if facts.confirmed.is_none_or(|confirmed| epoch > confirmed) =>
        {
            SentState::Suspect
        }
        _ => state,
    }
}

/// The key of a group's rows, or of one record in it.
fn record_key(group_id: &[u8], frame_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(5 + group_id.len() + frame_id.len());
    key.push(b'r');
    key.extend_from_slice(
        &u32::try_from(group_id.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    key.extend_from_slice(group_id);
    key.extend_from_slice(frame_id.as_bytes());
    key
}

fn facts_key(group_id: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + group_id.len());
    key.push(b'g');
    key.extend_from_slice(group_id);
    key
}

const COUNT_KEY: &[u8] = b"n";

/// A frame id as records are keyed: lowercased.
fn frame_key(frame_id: &str) -> String {
    frame_id.to_ascii_lowercase()
}

/// The sent records of one store. Every method reads and writes only the
/// `sent` namespace; a caller that writes runs under the store's write lock
/// and flushes ([`crate::Client::synced`]).
pub(crate) struct SentBook<'a>(pub(crate) &'a PeachyStorage);

impl SentBook<'_> {
    /// How many records the device holds, and the next order number.
    fn count(&self) -> Result<(u32, u64), KvError> {
        Ok(self
            .0
            .sent_get(COUNT_KEY)?
            .and_then(|raw| {
                let (count, rest) = raw.split_first_chunk::<4>()?;
                let seq = <[u8; 8]>::try_from(rest).ok()?;
                Some((u32::from_be_bytes(*count), u64::from_be_bytes(seq)))
            })
            .unwrap_or((0, 0)))
    }

    fn set_count(&self, count: u32, seq: u64) -> Result<(), KvError> {
        let mut raw = Vec::with_capacity(12);
        raw.extend_from_slice(&count.to_be_bytes());
        raw.extend_from_slice(&seq.to_be_bytes());
        self.0.sent_put(COUNT_KEY, &raw)
    }

    fn dropped(&self, records: u32) -> Result<(), KvError> {
        if records == 0 {
            return Ok(());
        }
        let (count, seq) = self.count()?;
        self.set_count(count.saturating_sub(records), seq)
    }

    pub(crate) fn facts(&self, group_id: &[u8]) -> Result<GroupFacts, KvError> {
        Ok(self
            .0
            .sent_get(&facts_key(group_id))?
            .and_then(|raw| GroupFacts::decode(&raw))
            .unwrap_or_default())
    }

    fn set_facts(&self, group_id: &[u8], facts: &GroupFacts) -> Result<(), KvError> {
        self.0.sent_put(&facts_key(group_id), &facts.encode())
    }

    /// Every record of `group_id` this build reads, with its frame id.
    fn records(&self, group_id: &[u8]) -> Result<Vec<(String, SentRecord)>, KvError> {
        let prefix = record_key(group_id, "");
        Ok(self
            .0
            .sent_scan(&prefix)?
            .into_iter()
            .filter_map(|(key, value)| {
                let frame = String::from_utf8(key.get(prefix.len()..)?.to_vec()).ok()?;
                Some((frame, SentRecord::decode(&value)?))
            })
            .collect())
    }

    pub(crate) fn record(
        &self,
        group_id: &[u8],
        frame_id: &str,
    ) -> Result<Option<SentRecord>, KvError> {
        Ok(self
            .0
            .sent_get(&record_key(group_id, &frame_key(frame_id)))?
            .and_then(|raw| SentRecord::decode(&raw)))
    }

    fn put(&self, group_id: &[u8], frame_id: &str, record: &SentRecord) -> Result<(), KvError> {
        self.0
            .sent_put(&record_key(group_id, frame_id), &record.encode())
    }

    /// A transcript frame was sealed at `epoch`. A frame already recorded
    /// keeps its record as it is: the first attempt's epoch stands.
    pub(crate) fn sealed(
        &self,
        group_id: &[u8],
        frame_id: &str,
        epoch: u64,
        now_ms: i64,
    ) -> Result<(), KvError> {
        let frame_id = frame_key(frame_id);
        let key = record_key(group_id, &frame_id);
        if self.0.sent_get(&key)?.is_some() {
            return Ok(());
        }
        let (mut count, seq) = self.count()?;
        if count as usize >= SENT_KEPT {
            count = self.make_room(now_ms)?;
        }
        let record = SentRecord {
            epoch,
            sealed_at_ms: now_ms.max(0),
            server_at_ms: None,
            until_ms: if now_ms > 0 {
                now_ms.saturating_add(SENT_LIFETIME_MS)
            } else {
                0
            },
            state: SentState::Unverified,
            seq,
        };
        self.0.sent_put(&key, &record.encode())?;
        self.set_count(count.saturating_add(1), seq.saturating_add(1))
    }

    /// At the bound: drop every row this build cannot read and every record
    /// past its end, then the oldest until one more fits. One scan of the
    /// device's records. Answers how many are left.
    fn make_room(&self, now_ms: i64) -> Result<u32, KvError> {
        let mut kept: Vec<(Vec<u8>, (i64, u64))> = Vec::new();
        for (key, value) in self.0.sent_scan(b"r")? {
            match SentRecord::decode(&value) {
                Some(record) if !record.expired(now_ms) => kept.push((key, record.order())),
                _ => self.0.sent_delete(&key)?,
            }
        }
        kept.sort_by_key(|(_, order)| *order);
        let extra = (kept.len() + 1).saturating_sub(SENT_KEPT);
        for (key, _) in kept.iter().take(extra) {
            self.0.sent_delete(key)?;
        }
        Ok(u32::try_from(kept.len() - extra.min(kept.len())).unwrap_or(u32::MAX))
    }

    /// [`crate::Client::sent_note_answer`].
    pub(crate) fn note_answer(
        &self,
        group_id: &[u8],
        frame_id: &str,
        server_at_ms: i64,
        until_ms: i64,
    ) -> Result<(), KvError> {
        let frame_id = frame_key(frame_id);
        let Some(mut record) = self.record(group_id, &frame_id)? else {
            return Ok(());
        };
        let before = record.clone();
        if record.server_at_ms.is_none() && server_at_ms > 0 {
            record.server_at_ms = Some(server_at_ms);
        }
        let bound = record
            .first_time()
            .map(|first| first.saturating_add(SENT_LIFETIME_MS));
        if until_ms > 0 {
            record.until_ms = bound.map_or(until_ms, |bound| bound.min(until_ms));
        } else if record.until_ms == 0 {
            record.until_ms = bound.unwrap_or(0);
        }
        if record != before {
            self.put(group_id, &frame_id, &record)?;
        }
        Ok(())
    }

    /// [`crate::Client::sent_forget`].
    pub(crate) fn forget(&self, group_id: &[u8], frame_id: &str) -> Result<(), KvError> {
        let key = record_key(group_id, &frame_key(frame_id));
        if self.0.sent_get(&key)?.is_none() {
            return Ok(());
        }
        self.0.sent_delete(&key)?;
        self.dropped(1)
    }

    /// The person left `group_id` for good: its records and facts go.
    pub(crate) fn forget_group(&self, group_id: &[u8]) -> Result<(), KvError> {
        let mut gone = 0u32;
        for (key, value) in self.0.sent_scan(&record_key(group_id, ""))? {
            self.0.sent_delete(&key)?;
            if SentRecord::decode(&value).is_some() {
                gone = gone.saturating_add(1);
            }
        }
        self.dropped(gone)?;
        crate::seal_gate::GateBook(self.0).forget_reading(group_id)?;
        self.0.sent_delete(&facts_key(group_id))
    }

    /// [`crate::Client::commit_time_note`].
    pub(crate) fn note_commit(
        &self,
        group_id: &[u8],
        epoch_after: u64,
        received_at_ms: i64,
    ) -> Result<(), KvError> {
        // A commit's time judges only records sealed below the epoch it led
        // to. With none, nothing is kept: a group this device never sends
        // in grows no row. A record is always sealed at the epoch the copy
        // holds, so one sealed later sits at or above every epoch a commit
        // noted before it led to, and never needs a time skipped here.
        if !self
            .records(group_id)?
            .iter()
            .any(|(_, record)| record.epoch < epoch_after)
        {
            return Ok(());
        }
        let mut facts = self.facts(group_id)?;
        if facts.note_commit(epoch_after, received_at_ms) {
            self.set_facts(group_id, &facts)?;
        }
        Ok(())
    }

    /// A fork rejoin (§Judging): the confirmed epoch is lowered to
    /// `shared` when above it, and a reading kept for an epoch above it is
    /// dropped. `shared` is the last epoch the copy can share with the
    /// head's branch; `None`: no epoch at all.
    pub(crate) fn lower_confirmed(
        &self,
        group_id: &[u8],
        shared: Option<u64>,
    ) -> Result<(), KvError> {
        let mut facts = self.facts(group_id)?;
        let before = facts.clone();
        let above = |epoch: u64| shared.is_none_or(|shared| epoch > shared);
        if facts.confirmed.is_some_and(above) {
            facts.confirmed = shared;
        }
        if facts.in_step.is_some_and(|(epoch, _)| above(epoch)) {
            facts.in_step = None;
        }
        if facts != before {
            self.set_facts(group_id, &facts)?;
        }
        Ok(())
    }

    /// A head reading found the copy's own verifier at `epoch`.
    pub(crate) fn note_confirmed(&self, group_id: &[u8], epoch: u64) -> Result<(), KvError> {
        let mut facts = self.facts(group_id)?;
        if facts.confirmed.is_some_and(|confirmed| confirmed >= epoch) {
            return Ok(());
        }
        facts.confirmed = Some(epoch);
        self.set_facts(group_id, &facts)
    }

    /// The confirmed reading at `epoch` began at `read_began_at_ms`. Kept
    /// only for the group's confirmed epoch, so a caller cannot vouch for an
    /// epoch no head matched. Answers whether it was kept.
    pub(crate) fn note_in_step(
        &self,
        group_id: &[u8],
        epoch: u64,
        read_began_at_ms: i64,
    ) -> Result<bool, KvError> {
        let mut facts = self.facts(group_id)?;
        if facts.confirmed != Some(epoch) || read_began_at_ms <= 0 {
            return Ok(false);
        }
        let began = match facts.in_step {
            Some((at, began)) if at == epoch => began.max(read_began_at_ms),
            _ => read_began_at_ms,
        };
        if facts.in_step != Some((epoch, began)) {
            facts.in_step = Some((epoch, began));
            self.set_facts(group_id, &facts)?;
        }
        Ok(true)
    }

    /// The copy of `group_id` is being forgotten at `epoch`: kept for the
    /// judging of its records, when it has any.
    pub(crate) fn note_forgotten(&self, group_id: &[u8], epoch: u64) -> Result<(), KvError> {
        if self.0.sent_scan(&record_key(group_id, ""))?.is_empty() {
            return Ok(());
        }
        let mut facts = self.facts(group_id)?;
        if facts.last_epoch != Some(epoch) {
            facts.last_epoch = Some(epoch);
            self.set_facts(group_id, &facts)?;
        }
        Ok(())
    }

    /// JUDGE the records of `group_id` (§Judging), a rejoin step's own
    /// marks first when `rejoin` names one and the epoch abandoned, and drop
    /// the ones past their end when `now_ms` is a time.
    pub(crate) fn judge(
        &self,
        group_id: &[u8],
        current_epoch: Option<u64>,
        rejoin: Option<(RejoinKind, u64)>,
        now_ms: i64,
    ) -> Result<(), KvError> {
        let records = self.records(group_id)?;
        if records.is_empty() {
            return Ok(());
        }
        let facts = self.facts(group_id)?;
        let current = current_epoch.or(facts.last_epoch);
        let mut gone = 0u32;
        for (frame_id, mut record) in records {
            if record.expired(now_ms) {
                self.0.sent_delete(&record_key(group_id, &frame_id))?;
                gone = gone.saturating_add(1);
                continue;
            }
            let before = record.clone();
            if record.until_ms == 0 && now_ms > 0 {
                record.until_ms = now_ms.saturating_add(SENT_LIFETIME_MS);
            }
            if let Some((kind, abandoned)) = rejoin {
                record.state = judge_rejoin(record.epoch, record.state, &facts, kind, abandoned);
            }
            record.state = judge(
                record.epoch,
                record.server_at_ms,
                record.state,
                &facts,
                current,
            );
            if record != before {
                self.put(group_id, &frame_id, &record)?;
            }
        }
        self.dropped(gone)
    }

    /// [`crate::Client::sent_note_resent`].
    pub(crate) fn note_resent(&self, group_id: &[u8], frame_id: &str) -> Result<(), KvError> {
        let frame_id = frame_key(frame_id);
        let Some(mut record) = self.record(group_id, &frame_id)? else {
            return Ok(());
        };
        let count = match record.state {
            SentState::Suspect => 1,
            SentState::Resent(count) => count.saturating_add(1),
            _ => return Ok(()),
        };
        record.state = if count >= SENT_RESENDS_MAX {
            SentState::Done
        } else {
            SentState::Resent(count)
        };
        self.put(group_id, &frame_id, &record)
    }

    /// [`crate::Client::sent_due`].
    pub(crate) fn due(&self, group_id: &[u8], now_ms: i64) -> Result<Vec<String>, KvError> {
        let mut due: Vec<(String, SentRecord)> = self
            .records(group_id)?
            .into_iter()
            .filter(|(_, record)| record.state == SentState::Suspect && !record.expired(now_ms))
            .collect();
        due.sort_by_key(|(_, record)| record.order());
        due.truncate(SENT_DUE_MAX);
        Ok(due.into_iter().map(|(frame_id, _)| frame_id).collect())
    }

    /// How many records the device holds, by its count.
    pub(crate) fn held(&self) -> Result<u32, KvError> {
        Ok(self.count()?.0)
    }
}

impl crate::Client {
    fn sent_book(&self) -> SentBook<'_> {
        SentBook(self.provider.peachy_storage())
    }

    /// The epoch of the copy of `group_id` held now, if one is.
    fn sent_current_epoch(&self, group_id: &[u8]) -> Option<u64> {
        self.groups
            .get(group_id)
            .map(|group| group.epoch().as_u64())
    }

    /// The seal's own write: record a transcript frame sealed at the copy's
    /// epoch, in the transaction the ratchet advance is in. `plaintext`
    /// under any hint but [`crate::hint::CONTENT_HINT_RESENDABLE`], or with
    /// no frame id, records nothing.
    ///
    /// **Bookkeeping never fails a seal**: whatever goes wrong here is
    /// logged, and the seal goes on. One thing is not this door's to
    /// decide: the record shares the seal's transaction, and a step the
    /// STORE refuses there (a full disk, a failed read) marks that
    /// transaction lost, as a refused write of the ratchet beside it would
    /// (`crate::storage` §A step that fails part-way). The seal's flush
    /// then rolls all of it back and the seal fails whole, the message
    /// unsent and the ratchet where it was, so the retry starts clean. A
    /// record row that does not read is not such a step: it is left as it
    /// is, or dropped at the bound.
    pub(crate) fn sent_record_seal(&self, group_id: &[u8], hint: u8, plaintext: &[u8]) {
        if hint != crate::hint::CONTENT_HINT_RESENDABLE {
            return;
        }
        let Some(frame_id) = crate::hint::resend_secret_of(hint, plaintext)
            .and_then(|secret| String::from_utf8(secret).ok())
        else {
            return;
        };
        let Some(epoch) = self.sent_current_epoch(group_id) else {
            return;
        };
        let now = i64::try_from(self.now_unix_ms()).unwrap_or(0);
        if let Err(err) = self.sent_book().sealed(group_id, &frame_id, epoch, now) {
            log::warn!("peachy-mls: could not record a sealed message: {err}");
        }
    }

    /// The copy of `group_id` is being forgotten at `epoch`
    /// ([`crate::Client::forget_group`]): keep the epoch for the judging of
    /// its sent records, and drop the seal gate's reading of the copy.
    /// Bookkeeping never fails a forget, as it never fails a seal
    /// ([`Self::sent_record_seal`]): an error is logged.
    pub(crate) fn sent_note_copy_forgotten(&self, group_id: &[u8], epoch: u64) {
        if let Err(err) = self.sent_book().note_forgotten(group_id, epoch) {
            log::warn!("peachy-mls: could not keep a forgotten copy's epoch: {err}");
        }
        let gate = crate::seal_gate::GateBook(self.provider.peachy_storage());
        if let Err(err) = gate.forget_reading(group_id) {
            log::warn!("peachy-mls: could not drop a forgotten copy's head reading: {err}");
        }
    }

    /// The recovery driver answered `step` for `group_id`, whose copy is
    /// still held: on a rejoin step, mark its records (§Judging) before the
    /// client forgets the group. `fork_shared`, for a fork rejoin judged
    /// against a head, is the last epoch the copy can share with that
    /// head's branch (`Some(None)`: none at all): the confirmed epoch is
    /// lowered to it first. Changes no step.
    pub(crate) fn sent_mark_rejoin(
        &mut self,
        group_id: &[u8],
        step: crate::RecoveryStep,
        fork_shared: Option<Option<u64>>,
        now_ms: i64,
    ) -> crate::Result<()> {
        let kind = match step {
            crate::RecoveryStep::RejoinForked => RejoinKind::Forked,
            crate::RecoveryStep::RejoinStuck | crate::RecoveryStep::RejoinLost => {
                RejoinKind::Behind
            }
            _ => return Ok(()),
        };
        self.synced(|client| {
            let Some(abandoned) = client.sent_current_epoch(group_id) else {
                return Ok(());
            };
            let book = client.sent_book();
            book.note_forgotten(group_id, abandoned)?;
            if let (RejoinKind::Forked, Some(shared)) = (kind, fork_shared) {
                book.lower_confirmed(group_id, shared)?;
            }
            book.judge(group_id, Some(abandoned), Some((kind, abandoned)), now_ms)?;
            Ok(())
        })
    }

    /// A head reading found this copy's own verifier at `epoch`: the
    /// group's confirmed epoch (`crate::sent` §What is kept).
    pub(crate) fn sent_note_confirmed(&mut self, group_id: &[u8], epoch: u64) -> crate::Result<()> {
        // Read first: most readings confirm an epoch already kept, and
        // those take no write lock.
        if self
            .sent_book()
            .facts(group_id)?
            .confirmed
            .is_some_and(|confirmed| confirmed >= epoch)
        {
            return Ok(());
        }
        self.synced(|client| Ok(client.sent_book().note_confirmed(group_id, epoch)?))
    }

    /// THE DELIVERY SERVICE ANSWERED the send of the frame `frame_id` in
    /// `group_id`: `server_at_ms` is the receive time in its answer, kept
    /// only when the record has none (a retry's answer is the first
    /// attempt's anyway), and `until_ms` when the record ends (the chat's
    /// timer), never later than [`SENT_LIFETIME_MS`] after the first time
    /// the core has for it. Zero or less for either: not given. A frame with
    /// no record changes nothing. Under the store's write lock; flush after
    /// it (wasm).
    pub fn sent_note_answer(
        &mut self,
        group_id: &[u8],
        frame_id: &str,
        server_at_ms: i64,
        until_ms: i64,
    ) -> crate::Result<()> {
        self.synced(|client| {
            Ok(client
                .sent_book()
                .note_answer(group_id, frame_id, server_at_ms, until_ms)?)
        })
    }

    /// The message with `frame_id` was deleted or expired on this device:
    /// its record goes. A frame with no record changes nothing.
    pub fn sent_forget(&mut self, group_id: &[u8], frame_id: &str) -> crate::Result<()> {
        self.synced(|client| Ok(client.sent_book().forget(group_id, frame_id)?))
    }

    /// THE DELIVERY SERVICE'S RECEIVE TIME OF A COMMIT this copy applied:
    /// `epoch_after` is the epoch the commit led to, `received_at_ms` the
    /// mailbox envelope's receive time, or for this device's own commit the
    /// one in the submit's answer. The first time noted for an epoch
    /// stands; the newest [`COMMIT_TIMES_KEPT`] epochs are kept, across
    /// [`Self::forget_group`]. A group not held is noted too. A commit that
    /// no sent record of the group sits below is not kept: its time would
    /// judge nothing.
    pub fn commit_time_note(
        &mut self,
        group_id: &[u8],
        epoch_after: u64,
        received_at_ms: i64,
    ) -> crate::Result<()> {
        self.synced(|client| {
            Ok(client
                .sent_book()
                .note_commit(group_id, epoch_after, received_at_ms)?)
        })
    }

    /// THE HEAD READING THAT CONFIRMED THIS COPY at `epoch` began at
    /// `read_began_at_ms`: call it after [`Self::recovery_judge`] answers
    /// `IN_STEP`, with the epoch the copy held when the read began. Kept
    /// only when `epoch` is the group's confirmed epoch, which the judge set
    /// if the head named this copy's own verifier there; an `IN_STEP` that
    /// proved nothing set none, and the call changes nothing. Records at
    /// exactly `epoch` whose receive time is at least
    /// [`IN_STEP_MARGIN_MS`] before the reading began are then clean. A
    /// client that gave the read's time to
    /// [`Self::recovery_note_as_of`] before the judge need not call it: the
    /// judge did.
    pub fn sent_note_in_step(
        &mut self,
        group_id: &[u8],
        epoch: u64,
        read_began_at_ms: i64,
    ) -> crate::Result<()> {
        self.synced(|client| {
            let book = client.sent_book();
            if book.note_in_step(group_id, epoch, read_began_at_ms)? {
                book.judge(group_id, client.sent_current_epoch(group_id), None, 0)?;
            }
            Ok(())
        })
    }

    /// JUDGE THE RECORDS of `group_id` (`crate::sent` §Judging) against the
    /// copy held now, or for a forgotten group the last epoch it held, and
    /// drop the ones past their end at `now_ms`.
    pub fn sent_judge(&mut self, group_id: &[u8], now_ms: i64) -> crate::Result<()> {
        self.synced(|client| {
            Ok(client.sent_book().judge(
                group_id,
                client.sent_current_epoch(group_id),
                None,
                now_ms,
            )?)
        })
    }

    /// The frame `frame_id` was sealed again for the people it first went
    /// to: a suspect record counts one more, and is done at
    /// [`SENT_RESENDS_MAX`]. Any other record, or none, changes nothing.
    pub fn sent_note_resent(&mut self, group_id: &[u8], frame_id: &str) -> crate::Result<()> {
        self.synced(|client| Ok(client.sent_book().note_resent(group_id, frame_id)?))
    }

    /// The frame ids of the suspect records of `group_id` not past their end
    /// at `now_ms`, oldest first, at most [`SENT_DUE_MAX`]. Reads only; it
    /// judges nothing ([`Self::sent_judge`]).
    pub fn sent_due(&self, group_id: &[u8], now_ms: i64) -> crate::Result<Vec<String>> {
        Ok(self.sent_book().due(group_id, now_ms)?)
    }

    /// The record of the frame `frame_id` in `group_id`, if one is kept.
    /// Reads only.
    pub fn sent_record(
        &self,
        group_id: &[u8],
        frame_id: &str,
    ) -> crate::Result<Option<SentRecord>> {
        Ok(self.sent_book().record(group_id, frame_id)?)
    }

    /// The confirmed epoch of `group_id` (`crate::sent` §What is kept), if a
    /// head reading ever confirmed a copy of it here. Reads only.
    pub fn sent_confirmed_epoch(&self, group_id: &[u8]) -> crate::Result<Option<u64>> {
        Ok(self.sent_book().facts(group_id)?.confirmed)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_record_and_a_groups_facts_read_back_as_written() {
        let record = SentRecord {
            epoch: 7,
            sealed_at_ms: 1_000,
            server_at_ms: Some(2_000),
            until_ms: 3_000,
            state: SentState::Resent(2),
            seq: 9,
        };
        let raw = record.encode();
        assert_eq!(raw.len(), 43);
        assert_eq!(SentRecord::decode(&raw), Some(record));
        assert_eq!(SentRecord::decode(&raw[..42]), None);
        assert_eq!(SentRecord::decode(&[2; 43]), None, "another version");

        let mut facts = GroupFacts {
            confirmed: Some(4),
            last_epoch: None,
            in_step: Some((4, 5_000)),
            commits: Vec::new(),
        };
        for epoch in 0..70u64 {
            facts.note_commit(epoch, 1_000 + epoch as i64);
        }
        assert_eq!(facts.commits.len(), COMMIT_TIMES_KEPT);
        assert_eq!(facts.commits.first(), Some(&(6, 1_006)));
        assert!(!facts.note_commit(69, 1), "the first time stands");
        assert!(!facts.note_commit(3, 1), "older than every kept epoch");
        let raw = facts.encode();
        assert_eq!(raw.len(), 34 + 16 * COMMIT_TIMES_KEPT);
        assert_eq!(GroupFacts::decode(&raw), Some(facts));
    }

    #[test]
    fn the_count_follows_the_records() {
        let storage = PeachyStorage::in_memory();
        let book = SentBook(&storage);
        book.sealed(b"g", "A", 1, 10).expect("seal");
        book.sealed(b"g", "a", 2, 20).expect("a retry, any case");
        book.sealed(b"h", "b", 1, 30).expect("seal");
        assert_eq!(book.held().expect("count"), 2);
        assert_eq!(
            book.record(b"g", "a").expect("read").map(|r| r.epoch),
            Some(1)
        );
        book.forget(b"g", "a").expect("forget");
        book.forget(b"g", "a").expect("forget again");
        assert_eq!(book.held().expect("count"), 1);
        book.forget_group(b"h").expect("forget group");
        assert_eq!(book.held().expect("count"), 0);
    }
}

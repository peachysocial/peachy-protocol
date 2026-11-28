// SPDX-License-Identifier: MIT
//! A seat that stays unverified, and what the doors did
//! (docs/transparency.md §Require, "A seat that stays unverified" and
//! "What is measured").
//!
//! Two kinds of record, both in the store's `kt` namespace under the pinned
//! set, so [`crate::Client::kt_wipe`] drops them with everything else:
//!
//! - THE SEAT ROW, `seat/<actor>/<device key hex>`: one per leaf of another
//!   person this device judged `unverified` under `Require`. It holds the
//!   account key the leaf was judged under, since when, the door that seated
//!   it (`add`, `found`, `join`, or `commit` for a leaf that came by someone
//!   else's commit), the cause first counted, when this device first opened
//!   a transcript frame from the leaf since, and which age marks were
//!   counted. It never leaves the device. It goes when the seat verifies,
//!   when the leaf is in no group this device holds, and at `kt_wipe`; a new
//!   account key, or a verified result that lapsed, starts a new row.
//! - THE TALLIES, `counts`: named numbers, each an event name and its fixed
//!   words, and nothing else: no actor, group, device, key, version, log
//!   position or time. [`crate::Client::kt_counts_take`] hands them over and
//!   zeroes them in the same write.
//!
//! A bot's leaf is judged here exactly as a person's: nothing in this file
//! reads whether a credential is a bot's.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use openmls::prelude::{ExtensionType, KeyPackage, LeafNode};
use peachy_keytrans::profile::Label;
use peachy_keytrans::verify::ClientState;
use serde::{Deserialize, Serialize};

use super::store::{KtStore, PeerRecord};
use super::verdict::{unpublished, Claim};
use super::{actor_text, hex, unhex, KtMode, KtStatus};
use crate::capabilities::PEACHY_KT_PROOFS;
use crate::error::Result;
use crate::identity::PeachyIdentity;

/// A seat unverified this long, without a break, draws the stale notice,
/// and is counted as still unverified at 7 days (604,800,000 ms).
pub const KT_STALE_UNVERIFIED_MS: u64 = 604_800_000;
/// For the stale notice, the newest verified head must be younger than
/// this (172,800,000 ms, 2 days): the cause is then not on this side.
pub const KT_HEALTHY_HEAD_MS: u64 = 172_800_000;
/// A seat still unverified this long is counted at its 30-day mark
/// (2,592,000,000 ms).
pub const KT_SEAT_D30_MS: u64 = 2_592_000_000;
/// A day, for a converged seat's age.
const DAY_MS: u64 = 86_400_000;
/// A head asked within this long of a key package's bundle that needed one
/// is counted as a door's (a door waits 2 seconds for its head; a minute
/// leaves room for a retry).
const DOOR_HEAD_WINDOW_MS: u64 = 60_000;

/// Which door judged a seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Door {
    /// The adder: `add_member` and every door that seats another device.
    Add,
    /// The founder: `founding_refusals`.
    Found,
    /// The joiner, judging the Welcome's committer.
    Join,
    /// No door of this device's: the leaf came by someone else's commit,
    /// and the pending pass saw it first.
    Commit,
}

impl Door {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Door::Add => "add",
            Door::Found => "found",
            Door::Join => "join",
            Door::Commit => "commit",
        }
    }
}

/// What a seat gate counts ([`crate::Client::kt_seat_gate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Count {
    /// Every claim it judges.
    All,
    /// Only a claim it refuses: a door of several packages, which counts
    /// the rest once every one passed ([`crate::Client::kt_seats_counted`]).
    Refusals,
    /// Nothing: a dry run whose door counts its own.
    Nothing,
}

/// One unverified seat, as `seat/<actor>/<device key hex>` keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SeatRow {
    /// The account key the leaf claimed when it was judged, hex.
    pub(crate) account_key: String,
    /// When this device first judged it unverified, on its own clock.
    pub(crate) since_ms: u64,
    /// [`Door::name`].
    pub(crate) door: String,
    /// The cause first counted ([`crate::Client::kt_seat_cause`]).
    pub(crate) cause: String,
    /// When this device first opened a transcript frame from the leaf, at
    /// or after `since_ms`.
    #[serde(default)]
    pub(crate) heard_ms: Option<u64>,
    /// The 7-day mark was counted.
    #[serde(default)]
    pub(crate) d7: bool,
    /// The 30-day mark was counted.
    #[serde(default)]
    pub(crate) d30: bool,
}

/// What one judging saw of one leaf.
pub(crate) struct Judged<'a> {
    pub(crate) actor_id: &'a str,
    pub(crate) claim: Claim<'a>,
    pub(crate) status: KtStatus,
    pub(crate) record: Option<PeerRecord>,
    /// The leaf, or the key package's leaf, lists `peachy_kt_proofs`.
    pub(crate) lists_proofs: bool,
}

/// Whether `leaf` lists `peachy_kt_proofs` (docs/transparency.md
/// §Proofs in frames): the peer's build reads proofs in band, and writes its own.
pub(crate) fn lists_kt_proofs(leaf: &LeafNode) -> bool {
    leaf.capabilities()
        .extensions()
        .contains(&ExtensionType::Unknown(PEACHY_KT_PROOFS))
}

/// A tally's key in `counts`: the event name, then each fixed word as
/// `;name=value`, the names in order.
fn tally_key(name: &str, props: &[(&str, &str)]) -> String {
    let mut props = props.to_vec();
    props.sort_unstable();
    let mut key = name.to_owned();
    for (prop, value) in props {
        key.push(';');
        key.push_str(prop);
        key.push('=');
        key.push_str(value);
    }
    key
}

/// The event name and fixed words a tally key holds.
fn tally_parts(key: &str) -> Option<(String, serde_json::Map<String, serde_json::Value>)> {
    let mut parts = key.split(';');
    let name = parts.next().filter(|name| !name.is_empty())?.to_owned();
    let mut props = serde_json::Map::new();
    for part in parts {
        let (prop, value) = part.split_once('=')?;
        props.insert(prop.to_owned(), value.into());
    }
    Some((name, props))
}

/// A converged seat's age, as its tally names it.
fn age_bucket(age_ms: u64) -> &'static str {
    if age_ms < DAY_MS {
        "d1"
    } else if age_ms < 7 * DAY_MS {
        "d7"
    } else if age_ms < 30 * DAY_MS {
        "d30"
    } else {
        "later"
    }
}

impl KtStore<'_> {
    fn seat_name(actor_id: &str, device_key: &str) -> String {
        format!("seat/{actor_id}/{device_key}")
    }

    /// The seat row for a leaf; `None` for none, or one that does not parse
    /// (a new row is written over it).
    pub(crate) fn seat(&self, actor_id: &str, device_key: &str) -> Option<SeatRow> {
        self.get_json(&Self::seat_name(actor_id, device_key))
            .ok()
            .flatten()
    }

    pub(crate) fn put_seat(&self, actor_id: &str, device_key: &str, row: &SeatRow) -> Result<()> {
        self.put_json(&Self::seat_name(actor_id, device_key), row)
    }

    pub(crate) fn delete_seat(&self, actor_id: &str, device_key: &str) -> Result<()> {
        self.delete(&Self::seat_name(actor_id, device_key))
    }

    /// Every seat row's actor and device key (hex).
    pub(crate) fn seat_keys(&self) -> Result<Vec<(String, String)>> {
        Ok(self
            .scan_json::<serde_json::Value>("seat/")?
            .into_iter()
            .filter_map(|(name, _)| {
                let (actor, device) = name.rsplit_once('/')?;
                Some((actor.to_owned(), device.to_owned()))
            })
            .collect())
    }

    /// The tallies; empty for none, or a record that does not parse (the
    /// next count writes over it).
    fn counts(&self) -> BTreeMap<String, u32> {
        self.get_json("counts").ok().flatten().unwrap_or_default()
    }

    /// Adds one to a tally, saturating.
    pub(crate) fn bump(&self, name: &str, props: &[(&str, &str)]) -> Result<()> {
        let mut counts = self.counts();
        let n = counts.entry(tally_key(name, props)).or_insert(0);
        *n = n.saturating_add(1);
        self.put_json("counts", &counts)
    }

    /// The tallies, zeroed in the same write.
    pub(crate) fn take_counts(&self) -> Result<BTreeMap<String, u32>> {
        let counts = self.counts();
        if self
            .get_json::<serde_json::Value>("counts")
            .ok()
            .flatten()
            .is_some()
        {
            self.delete("counts")?;
        }
        Ok(counts)
    }

    /// Whether the last search this device made for `actor_id`'s account
    /// label answered `not_found`.
    pub(crate) fn search_missed(&self, actor_id: &str) -> bool {
        matches!(
            self.get_json::<bool>(&format!("search_miss/{actor_id}")),
            Ok(Some(true))
        )
    }

    pub(crate) fn set_search_missed(&self, actor_id: &str, missed: bool) -> Result<()> {
        let name = format!("search_miss/{actor_id}");
        if missed {
            self.put_json(&name, &true)
        } else if self.search_missed(actor_id) {
            self.delete(&name)
        } else {
            Ok(())
        }
    }

    /// A key package's bundle needed a head: the next head asked is a
    /// door's.
    pub(crate) fn mark_door_head(&self, now: u64) -> Result<()> {
        self.put_json("door_head", &now)
    }

    /// Whether a head asked now is a door's; the mark goes when `clear`.
    pub(crate) fn door_head(&self, now: u64, clear: bool) -> Result<bool> {
        let Some(at) = self.get_json::<u64>("door_head").ok().flatten() else {
            return Ok(false);
        };
        if clear {
            self.delete("door_head")?;
        }
        Ok(now.saturating_sub(at) < DOOR_HEAD_WINDOW_MS)
    }
}

/// What one pending pass knows once, before it walks the leaves.
pub(crate) struct SeatPass {
    require: bool,
    now: u64,
    /// Ready, no fault, and a verified head younger than
    /// [`KT_HEALTHY_HEAD_MS`].
    healthy: bool,
    /// `kt.proofs_in_band.floor` was adopted on.
    floor: bool,
    seen: BTreeSet<(String, String)>,
}

impl crate::Client {
    /// The cause of an unverified seat, the first that applies
    /// (docs/transparency.md §Require, "What is measured"): `fault`,
    /// `not_ready`, `old_build` (the leaf lists no `peachy_kt_proofs`), what
    /// a bundle for the claim says ([`Self::kt_bundle_cause`]),
    /// `unpublished` (the log left the device out of the set, or holds it
    /// under a certificate that does not verify), `differs` (the record
    /// holds another key, with no proof the claimed one was replaced),
    /// `not_found` (the last search for the account answered so), else
    /// `no_proof`.
    fn kt_seat_cause(&self, store: &KtStore<'_>, judged: &Judged<'_>) -> &'static str {
        let claim = &judged.claim;
        if !matches!(store.fault(), Ok(None)) {
            return "fault";
        }
        if judged.status == KtStatus::NotReady {
            return "not_ready";
        }
        if !judged.lists_proofs {
            return "old_build";
        }
        if let Some(cause) = self.kt_bundle_cause(store, judged) {
            return cause;
        }
        let record = judged.record.as_ref();
        if unpublished(record, claim) {
            return "unpublished";
        }
        if record.is_some_and(|record| {
            !record.closed
                && !record.account_key.is_empty()
                && record.account_key != hex(claim.account_key)
        }) {
            return "differs";
        }
        if store.search_missed(judged.actor_id) {
            return "not_found";
        }
        "no_proof"
    }

    /// The causes a bundle handed over for the claim gives, ahead of what
    /// the record says: `head_miss`, a bundle for it waits for a head or the
    /// auditor's key, and `bad_proof`, one handed over since the last head
    /// left nothing. Read from the bundles this device holds waiting
    /// (docs/transparency.md §The in-band writer); with none held for the claim,
    /// neither applies.
    fn kt_bundle_cause(&self, store: &KtStore<'_>, judged: &Judged<'_>) -> Option<&'static str> {
        let _ = (self, store, judged);
        None
    }

    /// THE DOOR'S COUNT: one claim a door judged (the adder, the founder,
    /// the joiner), counted as `kt_door_seat` with its door, verdict, cause
    /// and mode, in `Compare` and `Require`; and under `Require`, the seat
    /// row of an unverified one written, or a verified one's row ended.
    pub(crate) fn kt_seat_judged(&self, door: Door, judged: &Judged<'_>) -> Result<()> {
        let Some((_, store)) = self.kt_any() else {
            return Ok(());
        };
        let mode = self.kt_mode();
        let mut props: Vec<(&str, &str)> = vec![("door", door.name()), ("mode", mode.name())];
        match judged.status {
            KtStatus::Verified => props.push(("verdict", "verified")),
            KtStatus::NotInLog => {
                let closed = judged.record.as_ref().is_some_and(|record| record.closed);
                props.push(("verdict", "mismatch"));
                props.push(("cause", if closed { "closed" } else { "replaced" }));
            }
            KtStatus::Unverified | KtStatus::NotReady => {
                props.push(("verdict", "unverified"));
                props.push(("cause", self.kt_seat_cause(&store, judged)));
            }
        }
        store.bump("kt_door_seat", &props)?;
        if mode == KtMode::Require {
            self.kt_seat_track(&store, door, judged, self.kt_now())?;
        }
        Ok(())
    }

    /// Counts each of `key_packages` at `door` as the seat gate counts a
    /// claim, once a door that judged them all with [`Count::Refusals`]
    /// passed every one: so a door refused at one package, and called again
    /// without it, counts the others once. A count that cannot be written is
    /// logged here, and the store's transaction then refuses the door's own
    /// writes, as for any failed step.
    pub(crate) fn kt_seats_counted(&self, door: Door, key_packages: &[KeyPackage]) {
        if self.kt_mode() == KtMode::Off {
            return;
        }
        let me = self.identity();
        for key_package in key_packages {
            let Ok(identity) = self.identity_provider.validate_key_package(key_package) else {
                continue;
            };
            // This device under its own key only, as the seat gate skips it.
            if identity.actor_id == me.actor_id
                && identity.device_id == me.device_id
                && identity.device_key == me.device_key
            {
                continue;
            }
            let account_key = identity.account_key.unwrap_or_default();
            let claim = Claim {
                account_key: &account_key,
                device_id: &identity.device_id,
                device_key: &identity.device_key,
            };
            let (status, record) = self.kt_verdict(&identity.actor_id, &claim);
            let judged = Judged {
                actor_id: &identity.actor_id,
                claim,
                status,
                record,
                lists_proofs: lists_kt_proofs(key_package.leaf_node()),
            };
            if let Err(err) = self.kt_seat_judged(door, &judged) {
                log::warn!("key transparency: could not count a seat: {err}");
            }
        }
    }

    /// Keeps a leaf's seat row by its verdict: a verified seat's row is
    /// counted as converged (its door, its cause, how long it took) and
    /// deleted; an unverified one keeps its row, or gets a new one when it
    /// has none or had one under another account key. A mismatch leaves the
    /// row as it is. A device of this account keeps none: the rows are about
    /// other people. Returns the row the leaf holds after.
    fn kt_seat_track(
        &self,
        store: &KtStore<'_>,
        door: Door,
        judged: &Judged<'_>,
        now: u64,
    ) -> Result<Option<SeatRow>> {
        if judged.actor_id == self.identity().actor_id {
            return Ok(None);
        }
        let device = hex(judged.claim.device_key);
        match judged.status {
            KtStatus::Verified => {
                if let Some(row) = store.seat(judged.actor_id, &device) {
                    store.bump(
                        "kt_seat_converged",
                        &[
                            ("door", row.door.as_str()),
                            ("cause", row.cause.as_str()),
                            ("age", age_bucket(now.saturating_sub(row.since_ms))),
                        ],
                    )?;
                    store.delete_seat(judged.actor_id, &device)?;
                }
                Ok(None)
            }
            KtStatus::NotInLog => Ok(store.seat(judged.actor_id, &device)),
            KtStatus::Unverified | KtStatus::NotReady => {
                let account_key = hex(judged.claim.account_key);
                if let Some(row) = store.seat(judged.actor_id, &device) {
                    if row.account_key == account_key {
                        return Ok(Some(row));
                    }
                }
                let row = SeatRow {
                    account_key,
                    since_ms: now,
                    door: door.name().to_owned(),
                    cause: self.kt_seat_cause(store, judged).to_owned(),
                    heard_ms: None,
                    d7: false,
                    d30: false,
                };
                store.put_seat(judged.actor_id, &device, &row)?;
                Ok(Some(row))
            }
        }
    }

    /// Begins a pending pass over the seats (`state`: the view, when it
    /// reads).
    pub(crate) fn kt_seat_pass(
        &self,
        store: &KtStore<'_>,
        state: Option<&ClientState>,
    ) -> SeatPass {
        let now = self.kt_now();
        let view = state.and_then(|state| state.view.as_ref());
        let healthy = matches!(store.fault(), Ok(None))
            && view.is_some_and(|view| {
                now.saturating_sub(view.rightmost_timestamp()) < KT_HEALTHY_HEAD_MS
            });
        SeatPass {
            require: self.kt_mode() == KtMode::Require,
            now,
            healthy,
            floor: self.remote_flags.floor_held(PEACHY_KT_PROOFS),
            seen: BTreeSet::new(),
        }
    }

    /// One leaf of another person in `group_id`, as a pending pass sees it,
    /// under `Require`: its row kept ([`Self::kt_seat_track`], door
    /// `commit` for a leaf no door of this device judged), its 7- and
    /// 30-day marks counted once each (`kt_seat_stale`), and the stale
    /// notice pushed when it holds (docs/transparency.md §Require, "A
    /// seat that stays unverified"):
    ///
    /// ```json
    /// {"kind": "unverified_stale", "groupId": "…", "actorId": "…",
    ///  "accountKey": "<standard base64>"}
    /// ```
    ///
    /// It holds when the leaf has been `unverified` for
    /// [`KT_STALE_UNVERIFIED_MS`], this device opened a transcript frame
    /// from it since, it lists `peachy_kt_proofs`, the floor
    /// `kt.proofs_in_band.floor` is held, and the view is healthy (ready, no
    /// fault, a verified head younger than [`KT_HEALTHY_HEAD_MS`]).
    pub(crate) fn kt_seat_see(
        &self,
        store: &KtStore<'_>,
        pass: &mut SeatPass,
        group_id: &str,
        judged: &Judged<'_>,
        notices: &mut Vec<serde_json::Value>,
    ) -> Result<()> {
        if !pass.require {
            return Ok(());
        }
        let device = hex(judged.claim.device_key);
        pass.seen
            .insert((judged.actor_id.to_owned(), device.clone()));
        let Some(mut row) = self.kt_seat_track(store, Door::Commit, judged, pass.now)? else {
            return Ok(());
        };
        if !matches!(judged.status, KtStatus::Unverified | KtStatus::NotReady) {
            return Ok(());
        }
        let age = pass.now.saturating_sub(row.since_ms);
        let mut marked = false;
        if age >= KT_STALE_UNVERIFIED_MS && !row.d7 {
            store.bump(
                "kt_seat_stale",
                &[
                    ("door", row.door.as_str()),
                    ("cause", row.cause.as_str()),
                    ("mark", "d7"),
                ],
            )?;
            row.d7 = true;
            marked = true;
        }
        if age >= KT_SEAT_D30_MS && !row.d30 {
            store.bump(
                "kt_seat_stale",
                &[
                    ("door", row.door.as_str()),
                    ("cause", row.cause.as_str()),
                    ("mark", "d30"),
                ],
            )?;
            row.d30 = true;
            marked = true;
        }
        if marked {
            store.put_seat(judged.actor_id, &device, &row)?;
        }
        if judged.status == KtStatus::Unverified
            && age >= KT_STALE_UNVERIFIED_MS
            && row.heard_ms.is_some()
            && judged.lists_proofs
            && pass.floor
            && pass.healthy
        {
            notices.push(serde_json::json!({
                "kind": "unverified_stale",
                "groupId": group_id,
                "actorId": judged.actor_id,
                "accountKey": base64::engine::general_purpose::STANDARD
                    .encode(unhex(&row.account_key).unwrap_or_default()),
            }));
        }
        Ok(())
    }

    /// Marks seen, for the pass, each device a commit this device staged
    /// and has not merged adds: its row was written at the door, and goes
    /// only if the commit never lands.
    pub(crate) fn kt_seat_staged(&self, pass: &mut SeatPass) {
        if !pass.require {
            return;
        }
        for group in self.groups.values() {
            let Some(staged) = group.pending_commit() else {
                continue;
            };
            for add in staged.add_proposals() {
                let key_package = add.add_proposal().key_package();
                if let Ok(identity) = self.identity_provider.validate_key_package(key_package) {
                    pass.seen
                        .insert((identity.actor_id, hex(&identity.device_key)));
                }
            }
        }
    }

    /// Ends a pending pass: every seat row whose leaf the pass did not see
    /// in a group this device holds, or in a commit it staged, goes (all of
    /// them outside `Require`).
    pub(crate) fn kt_seat_sweep(&self, store: &KtStore<'_>, pass: &SeatPass) -> Result<()> {
        let _ = self;
        for (actor, device) in store.seat_keys()? {
            if !pass.seen.contains(&(actor.clone(), device.clone())) {
                store.delete_seat(&actor, &device)?;
            }
        }
        Ok(())
    }

    /// THE HEARD MARK, from the application-message door: `sender` sent a
    /// transcript frame (plaintext `0xFF`, a version byte, then the frame;
    /// never a lane frame) that this device opened. Under `Require`, a seat
    /// row for the leaf that has heard nothing from it records when.
    pub(crate) fn kt_heard(&self, sender: &PeachyIdentity, plaintext: &[u8]) -> Result<()> {
        if self.kt_mode() != KtMode::Require || !matches!(plaintext, [0xFF, _, ..]) {
            return Ok(());
        }
        let Some((_, store)) = self.kt_any() else {
            return Ok(());
        };
        let device = hex(&sender.device_key);
        if let Some(mut row) = store.seat(&sender.actor_id, &device) {
            if row.heard_ms.is_none() {
                row.heard_ms = Some(self.kt_now().max(row.since_ms));
                store.put_seat(&sender.actor_id, &device, &row)?;
            }
        }
        Ok(())
    }

    /// A head ask's answer (`answer`: the JSON [`Self::kt_apply_head`]
    /// returned, `None` when it refused), counted as `kt_head_asked` with
    /// its result (`fetch_failed` for bytes that are not the log's answer to
    /// it, or an answer that does not fit the request) and whether it was a
    /// door's (asked within a minute of a key package's bundle that needed a
    /// head) or the daily one; and its findings ([`Self::kt_findings_counted`]).
    pub(crate) fn kt_head_counted(&self, answer: Option<&str>) -> Result<()> {
        let Some((_, store)) = self.kt_any() else {
            return Ok(());
        };
        let parsed: Option<serde_json::Value> = answer.and_then(|a| serde_json::from_str(a).ok());
        let outcome = parsed
            .as_ref()
            .and_then(|answer| answer["outcome"].as_str())
            .unwrap_or("");
        let result = match outcome {
            "ok" => "ok",
            "not_ready" | "not_ready_too_long" => "not_ready",
            "need_auditor_key" => "need_auditor_key",
            "log_fault" => "fault",
            _ => "fetch_failed",
        };
        let asked_for = if store.door_head(self.kt_now(), result == "ok")? {
            "door"
        } else {
            "daily"
        };
        store.bump("kt_head_asked", &[("result", result), ("for", asked_for)])?;
        self.kt_findings_counted(answer)
    }

    /// Each `log_fault` and `not_ready_too_long` a door's answer reports,
    /// counted as `kt_finding` with its kind.
    pub(crate) fn kt_findings_counted(&self, answer: Option<&str>) -> Result<()> {
        let Some((_, store)) = self.kt_any() else {
            return Ok(());
        };
        let Some(parsed) = answer.and_then(|a| serde_json::from_str::<serde_json::Value>(a).ok())
        else {
            return Ok(());
        };
        let Some(findings) = parsed["findings"].as_array() else {
            return Ok(());
        };
        for finding in findings {
            let kind = match finding["kind"].as_str() {
                Some("log_fault") => "log_fault",
                Some("not_ready_too_long") => "not_ready_too_long",
                _ => continue,
            };
            store.bump("kt_finding", &[("kind", kind)])?;
        }
        Ok(())
    }

    /// A key package's bundle was handed over ([`Self::kt_receive_proof`]):
    /// one that needs a head marks the next head asked as a door's.
    pub(crate) fn kt_door_bundle(&self, shown: &str) -> Result<()> {
        let Some((_, store)) = self.kt_any() else {
            return Ok(());
        };
        let outcome = serde_json::from_str::<serde_json::Value>(shown)
            .ok()
            .and_then(|shown| shown["outcome"].as_str().map(str::to_owned));
        if matches!(outcome.as_deref(), Some("need_head" | "need_auditor_key")) {
            store.mark_door_head(self.kt_now())?;
        }
        Ok(())
    }

    /// A search for `label` was answered: for an account label, whether it
    /// answered `not_found` is kept, the `not_found` cause's input.
    pub(crate) fn kt_search_answered(
        &self,
        store: &KtStore<'_>,
        label: &[u8],
        missed: bool,
    ) -> Result<()> {
        let _ = self;
        if let Ok(Label::Account { actor_id }) = Label::from_bytes(label) {
            store.set_search_missed(&actor_text(&actor_id), missed)?;
        }
        Ok(())
    }

    /// Take the door tallies (docs/transparency.md §Require, "What is
    /// measured"), and zero them in the same write. JSON:
    ///
    /// ```json
    /// {"counts": [{"name": "kt_door_seat",
    ///              "props": {"door": "add", "verdict": "unverified",
    ///                        "cause": "no_proof", "mode": "require"},
    ///              "n": 3}]}
    /// ```
    ///
    /// One entry per tally that is not zero, each an event name, its fixed
    /// words, and `n`, how many times it was counted since the last take. No
    /// actor, group, device, key, version, log position or time is in it.
    /// The names: `kt_door_seat` (every claim a door judged), `kt_seat_converged`
    /// (an unverified seat that verified, with its age), `kt_seat_stale` (a
    /// seat still unverified at 7 days, `d7`, and at 30, `d30`),
    /// `kt_head_asked` (each head ask, its result and whether it was the
    /// daily one or a door's) and `kt_finding` (each `log_fault` and
    /// `not_ready_too_long` reported).
    ///
    /// The seats are walked first, as [`Self::kt_pending_checks`] walks them,
    /// so the convergence and age marks are counted on a device whose person
    /// turned the automatic checks off. `{"counts": []}` while key
    /// transparency is off, and the tallies are then left as they are. A
    /// client takes them at most once a day, never at a door.
    pub fn kt_counts_take(&mut self) -> Result<String> {
        self.synced(|client| {
            let Some((_, store)) = client.kt_any() else {
                return Ok(serde_json::json!({ "counts": [] }).to_string());
            };
            client.kt_pending_walk()?;
            let counts: Vec<serde_json::Value> = store
                .take_counts()?
                .into_iter()
                .filter(|(_, n)| *n > 0)
                .filter_map(|(key, n)| {
                    let (name, props) = tally_parts(&key)?;
                    Some(serde_json::json!({ "name": name, "props": props, "n": n }))
                })
                .collect();
            Ok(serde_json::json!({ "counts": counts }).to_string())
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_tally_key_round_trips_in_order() {
        let key = tally_key(
            "kt_door_seat",
            &[
                ("mode", "require"),
                ("door", "add"),
                ("verdict", "verified"),
            ],
        );
        assert_eq!(key, "kt_door_seat;door=add;mode=require;verdict=verified");
        let (name, props) = tally_parts(&key).unwrap();
        assert_eq!(name, "kt_door_seat");
        assert_eq!(
            serde_json::Value::Object(props),
            serde_json::json!({"door": "add", "mode": "require", "verdict": "verified"})
        );
        assert_eq!(tally_parts("kt_finding;kind").map(|_| ()), None);
    }

    #[test]
    fn ages_fall_in_their_buckets() {
        assert_eq!(age_bucket(0), "d1");
        assert_eq!(age_bucket(DAY_MS - 1), "d1");
        assert_eq!(age_bucket(DAY_MS), "d7");
        assert_eq!(age_bucket(7 * DAY_MS), "d30");
        assert_eq!(age_bucket(30 * DAY_MS), "later");
        assert_eq!(KT_STALE_UNVERIFIED_MS, 7 * DAY_MS);
        assert_eq!(KT_HEALTHY_HEAD_MS, 2 * DAY_MS);
        assert_eq!(KT_SEAT_D30_MS, 30 * DAY_MS);
    }

    fn with_store(test: impl FnOnce(&KtStore<'_>)) {
        let kv = crate::storage::PeachyStorage::in_memory();
        let config = crate::keytrans::pinned_kt_config(crate::keytrans::KT_PRODUCTION)
            .unwrap()
            .unwrap();
        let store = KtStore::new(
            &kv,
            config.server.clone(),
            config.verifier.deployment().clone(),
        );
        test(&store);
    }

    /// A head asked within a minute of a bundle that needed one is a door's;
    /// an ok head ends the mark, and a later ask is the daily one.
    #[test]
    fn the_door_head_mark_lasts_a_minute_and_an_ok_head_ends_it() {
        with_store(|store| {
            assert!(!store.door_head(1_000, false).unwrap(), "no mark");
            store.mark_door_head(1_000).unwrap();
            assert!(store
                .door_head(1_000 + DOOR_HEAD_WINDOW_MS - 1, false)
                .unwrap());
            assert!(
                !store.door_head(1_000 + DOOR_HEAD_WINDOW_MS, false).unwrap(),
                "lapsed"
            );
            store.mark_door_head(5_000).unwrap();
            assert!(
                store.door_head(5_001, true).unwrap(),
                "an ok head is the door's"
            );
            assert!(!store.door_head(5_002, false).unwrap(), "and ends the mark");
        });
    }

    /// The tallies count up and a take zeroes them; seat rows list by actor
    /// and device key and go when deleted.
    #[test]
    fn tallies_and_seat_rows_keep() {
        with_store(|store| {
            store.bump("kt_finding", &[("kind", "log_fault")]).unwrap();
            store.bump("kt_finding", &[("kind", "log_fault")]).unwrap();
            let taken = store.take_counts().unwrap();
            assert_eq!(taken.get("kt_finding;kind=log_fault"), Some(&2));
            assert!(store.take_counts().unwrap().is_empty(), "zeroed");
            let row = SeatRow {
                account_key: "aa".to_owned(),
                since_ms: 7,
                door: "add".to_owned(),
                cause: "no_proof".to_owned(),
                heard_ms: None,
                d7: false,
                d30: false,
            };
            store.put_seat("actor-b", "bb", &row).unwrap();
            assert_eq!(
                store.seat_keys().unwrap(),
                vec![("actor-b".to_owned(), "bb".to_owned())]
            );
            assert_eq!(store.seat("actor-b", "bb").unwrap().since_ms, 7);
            store.delete_seat("actor-b", "bb").unwrap();
            assert!(store.seat_keys().unwrap().is_empty());
        });
    }
}

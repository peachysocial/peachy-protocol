// SPDX-License-Identifier: MIT
//! The loop: read the feed, check every entry, keep the state, publish, sign
//! and submit, and compare with the other auditors.
//!
//! # One step
//!
//! For each key (two while rotating), [`Runner::step`] asks the feed for up
//! to 256 entries from the auditor's size, holding the request up to 30 s
//! when there are none. A feed whose size is below what the auditor has
//! verified (or below its own head's size) is a log that shrank: a failed
//! check. Each entry, in order:
//!
//! - timestamped more than 7 days past this machine's clock: a failed check;
//! - more than `max_ahead` (24 hours) past it: not applied yet. The batch
//!   stops before it, the entries before it are signed, and the auditor waits
//!   for its clock;
//! - carrying a log signature before the key's first signed position: a
//!   failed check (the log says it signed nothing there);
//! - else `apply_signed` (every check of the library, the log's signature
//!   included), and a refusal is a failed check.
//!
//! At the end of a batch, when the last entry carried a log signature that
//! verified and 10 s have passed since the last head, the auditor signs, then
//! writes its state, then its signed marker (the first time), then publishes
//! the head, then submits it: nothing leaves the machine that is not already
//! in all three. Every 5 minutes it fetches each peer's published head and
//! compares it with its own root at that size.
//!
//! # Starting
//!
//! `run` refuses to start while an evidence file is in the state directory:
//! a failed check is final. Otherwise it takes the newest head of this key
//! it holds itself (from `publishDir`, or an off-machine copy given with
//! `--last-head`, each checked under the key), never the log's word for it.
//! The log's word (`lastHead` in `/config`) is only ever a reason to stop: a
//! head the log keeps for this key past every one held here means the state
//! and head came from an older copy, and the key is retired (a failed
//! check). Then:
//!
//! - **State present**: resume from it (`Auditor::restore`), publish its head
//!   if the publish directory does not hold it yet, and submit it again (the
//!   log answers `204`; `stale`, a newer head of this key kept, is a failed
//!   check). A crash between any two steps is
//!   recovered this way. A head of this key past the state (the state came
//!   from an older copy) is confirmed, when the replay reaches its size,
//!   before anything is signed.
//! - **State absent, a head of this key held**: replay from entry 0 to
//!   exactly that head's size, check it over the root recomputed there
//!   (`confirm_own_head`), then go on.
//! - **State absent, no head of its own**: stop for good ("cannot confirm my
//!   last head; this key must be retired") if the key's signed marker is
//!   there (it has signed before), or the log keeps a head for it (`lastHead`
//!   in `/config`), or the first entry signed for it is more than
//!   [`FRESH_REGISTRATION_MS`] older than this process's start. Only a key
//!   that has never signed, with its first signed position set in the
//!   configuration (never the log's word for it), starts from nothing.
//!
//! # Rotating
//!
//! The second key's state is `stateDir/second/` and its head
//! `publishDir/second/`. To finish a rotation, stop the auditor, move those
//! two directories' files up over the first key's (and the second key's
//! `.signed` marker stays beside its key file), set `keyFile` to the second
//! key and `firstSignedPosition` to the second key's, and drop
//! `secondKeyFile` and `secondFirstSignedPosition`. A state or head of
//! another key is refused, never overwritten.
//!
//! # Stopping
//!
//! A failed check ([`Stop::Failed`]) writes `stateDir/evidence-<position>.bin`
//! and stops the process with exit code 2. It is never to be restarted past,
//! and `run` will not start again beside the evidence. Anything else that
//! stops it ([`Stop::Fatal`]: a wrong configuration, a refused token, a disk
//! that will not write) is exit code 1.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

use peachy_keytrans::auditor::{AuditError, Auditor};
use peachy_keytrans::codec::encode;
use peachy_keytrans::head::verify_tree_head;
use peachy_keytrans::profile::audit::{AuditEntry, AuditFeed, AuditHead, AUDIT_FEED_MAX_ENTRIES};
use peachy_keytrans::profile::params::{
    Auditor as ProfileAuditor, Profile, CONFIG_VERSION, DAY_MS, MAX_AHEAD_MS, MAX_AUDITOR_LAG_MS,
};
use peachy_keytrans::suite::PUBLIC_KEY_LEN;
use peachy_keytrans::wire::{
    AuditorTreeHead, Configuration, KeyedAuditorTreeHead, TreeHead, TreeHeadSignature,
};

use crate::api::{ApiError, LogApi, Submitted};
use crate::clock::Clock;
use crate::config::{Config, ConfigAnswer, Peer};
use crate::keys;
use crate::store::{self, AuditorState, Evidence, Published};

/// At most one head per this long.
pub const SIGN_EVERY_MS: u64 = 10_000;
/// Peers' heads are compared this often.
pub const PEER_EVERY_MS: u64 = 5 * 60_000;
/// An entry this far past the clock is a failed check, not a wait: the
/// longest an auditor head may lag (`max_auditor_lag`).
pub const AHEAD_FAILS_MS: u64 = MAX_AUDITOR_LAG_MS;
/// How long after the log first signs for a key the key may still start with
/// no state, no head of its own and no signed marker. Past it, the key may
/// have signed heads this auditor no longer holds, and it must be retired.
pub const FRESH_REGISTRATION_MS: u64 = DAY_MS;
/// How long a feed request is held when there is nothing new.
pub const LONG_POLL_S: u64 = 30;
/// The longest a single wait for the clock or after an error lasts.
const MAX_SLEEP_MS: u64 = 60_000;
/// The shortest wait while an entry is held for the clock.
const MIN_HOLD_SLEEP_MS: u64 = 1_000;

/// What the loop does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Check, keep state, sign, publish and submit.
    Run,
    /// Check only, with a throwaway key: no file is written and nothing is
    /// signed or submitted. Prints the size and root after each batch.
    Verify,
}

/// A point at which a test stops the process, as a crash would.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Crash {
    /// The state's temporary file is written; it is not renamed.
    BeforeStateRename,
    /// The state is renamed into place; the head is not published.
    AfterStateRename,
    /// The head is published; it is not submitted.
    AfterPublish,
}

/// Why the loop stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// A failed check: the auditor signs nothing more. Exit code 2.
    Failed(String),
    /// Anything else. Exit code 1.
    Fatal(String),
    /// A test's crash point.
    #[doc(hidden)]
    Crashed(Crash),
}

impl Stop {
    /// The process's exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            Stop::Failed(_) => 2,
            Stop::Fatal(_) | Stop::Crashed(_) => 1,
        }
    }
}

impl core::fmt::Display for Stop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Stop::Failed(m) => write!(f, "FAILED CHECK: {m}"),
            Stop::Fatal(m) => write!(f, "error: {m}"),
            Stop::Crashed(c) => write!(f, "crashed at {c:?}"),
        }
    }
}

fn fatal(m: impl Into<String>) -> Stop {
    Stop::Fatal(m.into())
}

/// The words every "start from nothing" refusal opens with.
const RETIRE: &str = "cannot confirm my last head; this key must be retired";

/// How the loop is run.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// [`Mode::Verify`] when set.
    pub verify: bool,
    /// An off-machine copy of this key's last `head.bin`.
    pub last_head: Option<PathBuf>,
    /// A test's crash point.
    #[doc(hidden)]
    pub crash: Option<Crash>,
}

/// One key's auditor and everything kept for it.
struct Lane {
    /// For the log lines.
    name: String,
    auditor: Auditor,
    public_key: [u8; PUBLIC_KEY_LEN],
    /// The key named on the feed (`key=`).
    key_param: Option<[u8; PUBLIC_KEY_LEN]>,
    /// The first position the log signs for this key, if known.
    first_signed: Option<u64>,
    /// In verify mode: the registered key whose log signatures the feed
    /// carries, and its configuration.
    watch: Option<Configuration>,
    /// `state.bin` (run mode).
    state_path: Option<PathBuf>,
    /// Where `head.bin` goes (run mode).
    publish_dir: Option<PathBuf>,
    /// The key's signed marker, and whether it is written (run mode).
    marker: Option<(PathBuf, bool)>,
    /// A head of this key to confirm when the replay reaches its size; no
    /// head is signed before.
    pending_own: Option<AuditorTreeHead>,
    /// Started with no state and no head of its own, and the first entry
    /// signed for this key not yet seen: nothing can be signed before it.
    fresh: bool,
    /// When the last head was signed.
    last_sign_at: Option<u64>,
    /// A published head the log has not answered yet.
    unsubmitted: Option<Vec<u8>>,
    /// The time the next entry may be applied, while it is held back.
    hold_until: Option<u64>,
    /// The log's signatures for this key by tree size, for the sizes whose
    /// roots are kept: peer-fork evidence.
    log_signatures: BTreeMap<u64, Vec<u8>>,
}

impl Lane {
    fn new(name: String, auditor: Auditor, public_key: [u8; PUBLIC_KEY_LEN]) -> Lane {
        Lane {
            name,
            auditor,
            public_key,
            key_param: None,
            first_signed: None,
            watch: None,
            state_path: None,
            publish_dir: None,
            marker: None,
            pending_own: None,
            fresh: false,
            last_sign_at: None,
            unsubmitted: None,
            hold_until: None,
            log_signatures: BTreeMap::new(),
        }
    }

    fn signed_size(&self) -> u64 {
        self.auditor.last_signed().map_or(0, |h| h.tree_size)
    }
}

/// The running auditor.
pub struct Runner<'a> {
    api: &'a mut dyn LogApi,
    clock: &'a mut dyn Clock,
    mode: Mode,
    crash: Option<Crash>,
    state_dir: PathBuf,
    lanes: Vec<Lane>,
    peers: Vec<Peer>,
    next_peer_check: u64,
    errors: u32,
    /// When this process started: a fresh registration is judged against it,
    /// so a long replay does not age it.
    started_at: u64,
    _locks: Vec<File>,
}

/// The configuration a key signs under: the profile's parameters and the
/// log's keys as the apps carry them.
pub fn configuration(config: &Config, key: &[u8; PUBLIC_KEY_LEN]) -> Result<Configuration, Stop> {
    let a = ProfileAuditor {
        public_key: *key,
        start_pos: 0,
    };
    let profile = Profile::new(config.log_signature_key, config.log_vrf_key, vec![a])
        .map_err(|e| fatal(format!("unusable keys: {e}")))?;
    Ok(profile.configuration(&a))
}

/// The `/config` answer, checked against the configuration.
pub fn fetch_config(api: &mut dyn LogApi, config: &Config) -> Result<ConfigAnswer, Stop> {
    let text = api
        .config()
        .map_err(|e| fatal(format!("the log's /config: {e}")))?;
    let answer = ConfigAnswer::parse(&text).map_err(fatal)?;
    answer.check(config).map_err(fatal)?;
    Ok(answer)
}

/// The newest head of `key` among the published heads given, with its file.
fn own_head(
    key: &[u8; PUBLIC_KEY_LEN],
    candidates: Vec<(Published, Vec<u8>)>,
) -> Option<(AuditorTreeHead, Vec<u8>)> {
    candidates
        .into_iter()
        .filter(|(p, _)| p.head.head.auditor_public_key == key)
        .map(|(p, b)| (p.head.head.auditor_tree_head, b))
        .max_by_key(|(h, _)| h.tree_size)
}

/// What one key resumes from.
struct KeyFiles<'p> {
    name: String,
    seed: [u8; 32],
    public_key: [u8; PUBLIC_KEY_LEN],
    first_signed: Option<u64>,
    state_path: PathBuf,
    publish_dir: PathBuf,
    key_path: &'p Path,
    last_head: Option<&'p PathBuf>,
    /// The size of the head the log keeps for this key (`lastHead`): used
    /// only to stop, never to resume from.
    log_head_size: Option<u64>,
    /// The configuration field that would pin the first signed position,
    /// when it is not set.
    pinned_field: Option<&'static str>,
}

impl<'a> Runner<'a> {
    /// Starts the auditor: checks `/config`, takes the locks, and resumes
    /// each key as the module docs say.
    pub fn start(
        config: &Config,
        opts: &Options,
        api: &'a mut dyn LogApi,
        clock: &'a mut dyn Clock,
    ) -> Result<Runner<'a>, Stop> {
        let answer = fetch_config(api, config)?;
        let mode = if opts.verify { Mode::Verify } else { Mode::Run };
        let mut runner = Runner {
            api,
            clock,
            mode,
            crash: opts.crash,
            state_dir: config.state_dir.clone(),
            lanes: Vec::new(),
            peers: config.peers.clone(),
            next_peer_check: 0,
            errors: 0,
            started_at: 0,
            _locks: Vec::new(),
        };
        runner.started_at = runner.clock.now_ms();
        match mode {
            Mode::Verify => runner.start_verify(config, &answer)?,
            Mode::Run => runner.start_run(config, &answer, opts)?,
        }
        Ok(runner)
    }

    fn start_verify(&mut self, config: &Config, answer: &ConfigAnswer) -> Result<(), Stop> {
        let records = answer.records();
        let record = records
            .first()
            .ok_or_else(|| fatal("the log's /config names no key for this token"))?;
        let watched =
            crate::config::parse_key(&record.public_key, "the token's key").map_err(fatal)?;
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| fatal(format!("no randomness from the OS: {e}")))?;
        let throwaway = keys::public_key(&seed);
        let auditor = Auditor::new(&seed, configuration(config, &throwaway)?)
            .map_err(|e| fatal(e.to_string()))?;
        let mut lane = Lane::new("verify".into(), auditor, throwaway);
        lane.key_param = Some(watched);
        lane.first_signed = if records.len() > 1 {
            record.first_signed_position
        } else {
            config
                .first_signed_position
                .or(record.first_signed_position)
        };
        lane.watch = Some(configuration(config, &watched)?);
        self.lanes.push(lane);
        Ok(())
    }

    fn start_run(
        &mut self,
        config: &Config,
        answer: &ConfigAnswer,
        opts: &Options,
    ) -> Result<(), Stop> {
        let key_file = config
            .key_file
            .as_ref()
            .ok_or_else(|| fatal("`run` needs keyFile in the configuration"))?;
        let publish = config
            .publish_dir
            .as_ref()
            .ok_or_else(|| fatal("`run` needs publishDir in the configuration"))?;
        self._locks
            .push(store::lock_dir(&config.state_dir).map_err(fatal)?);
        if let Some(ev) = store::evidence_files(&config.state_dir).first() {
            return Err(Stop::Failed(format!(
                "a failed check is recorded in {}; this auditor signs nothing more with this \
                 state",
                ev.display()
            )));
        }
        let mut files = vec![(key_file.clone(), config.state_dir.clone(), publish.clone())];
        if let Some(second) = &config.second_key_file {
            files.push((
                second.clone(),
                config.state_dir.join("second"),
                publish.join("second"),
            ));
        }
        for (i, (key_path, state_dir, publish_dir)) in files.into_iter().enumerate() {
            let seed = keys::read_seed(&key_path).map_err(fatal)?;
            self._locks
                .push(store::lock_file(&key_path).map_err(fatal)?);
            let public_key = keys::public_key(&seed);
            let record = answer.record_for(&public_key).ok_or_else(|| {
                fatal(format!(
                    "the log's /config has no record of the key in {}",
                    key_path.display()
                ))
            })?;
            if record.start_pos != 0 {
                return Err(fatal("the log records a start position other than 0"));
            }
            let (pinned, field) = if i == 0 {
                (config.first_signed_position, "firstSignedPosition")
            } else {
                (
                    config.second_first_signed_position,
                    "secondFirstSignedPosition",
                )
            };
            let first_signed = match (pinned, record.first_signed_position) {
                (Some(a), Some(b)) if a != b => {
                    return Err(fatal(format!(
                        "{field} is {a} here and {b} in the log's /config"
                    )))
                }
                (a, b) => a.or(b),
            };
            store::create_dir_durably(&state_dir).map_err(fatal)?;
            let mut lane = self.resume(
                config,
                KeyFiles {
                    name: format!("key {}", &hex::encode(public_key)[..16]),
                    seed,
                    public_key,
                    first_signed,
                    state_path: state_dir.join("state.bin"),
                    publish_dir,
                    key_path: &key_path,
                    last_head: if i == 0 {
                        opts.last_head.as_ref()
                    } else {
                        None
                    },
                    log_head_size: record.last_head.as_ref().map(|h| h.tree_size),
                    pinned_field: pinned.is_none().then_some(field),
                },
            )?;
            // Named even with one key, so a second key registered for the
            // token does not turn the bare request into a `400`.
            lane.key_param = Some(public_key);
            self.lanes.push(lane);
        }
        for i in 0..self.lanes.len() {
            self.resubmit_on_start(i)?;
        }
        Ok(())
    }

    fn resume(&mut self, config: &Config, k: KeyFiles<'_>) -> Result<Lane, Stop> {
        let cfg = configuration(config, &k.public_key)?;
        // A crash before the rename leaves this behind; it was never used.
        let _ = std::fs::remove_file(store::tmp_path(&k.state_path));
        let state_bytes = store::read_optional(&k.state_path).map_err(fatal)?;
        let mut candidates = Vec::new();
        match Published::read(&k.publish_dir) {
            Ok(Some((p, _))) if p.head.head.auditor_public_key != k.public_key => {
                return Err(fatal(format!(
                    "{}/head.bin is another key's head; it is never overwritten (finishing a \
                     rotation moves the second key's files with it)",
                    k.publish_dir.display()
                )))
            }
            Ok(p) => candidates.extend(p),
            // With a state or an off-machine copy, it is not the only record.
            Err(e) if state_bytes.is_some() || k.last_head.is_some() => {
                eprintln!(
                    "{}: ignoring {}/head.bin: {e}",
                    k.name,
                    k.publish_dir.display()
                );
            }
            Err(e) => {
                return Err(fatal(format!(
                    "{}/head.bin: {e}; with no state it is needed to resume",
                    k.publish_dir.display()
                )))
            }
        }
        if let Some(path) = k.last_head {
            let bytes = std::fs::read(path)
                .map_err(|e| fatal(format!("cannot read {}: {e}", path.display())))?;
            let p = Published::from_bytes(&bytes)
                .map_err(|e| fatal(format!("{}: {e}", path.display())))?;
            if p.head.head.auditor_public_key != k.public_key {
                return Err(fatal(format!("{} is another key's head", path.display())));
            }
            candidates.push((p, bytes));
        }
        // A head of this key held here is this key's signature over the root
        // beside it, or it is not a head of this key at all.
        for (p, _) in &candidates {
            let h = &p.head.head.auditor_tree_head;
            peachy_keytrans::head::verify_auditor_tree_head(h, &cfg, &p.root).map_err(|_| {
                fatal(format!(
                    "{}: the head held at size {} does not verify under this key",
                    k.name, h.tree_size
                ))
            })?;
        }
        let own = own_head(&k.public_key, candidates);
        let marker = store::signed_marker(k.key_path);
        let marker_exists = store::read_optional(&marker).map_err(fatal)?.is_some();
        if !marker_exists {
            // The marker is written before the first head leaves the machine:
            // find out now, not then, that the key's directory is read-only.
            let probe = store::write_tmp(&marker, b"").map_err(|e| {
                fatal(format!(
                    "{e}: the key's directory must be writable, so the key can record \
                     that it has signed"
                ))
            })?;
            let _ = std::fs::remove_file(probe);
        }
        let held = state_bytes
            .as_deref()
            .map(AuditorState::from_bytes)
            .transpose()
            .map_err(|e| fatal(format!("{}: {e}", k.state_path.display())))?
            .map(|s| s.last_signed.tree_size)
            .into_iter()
            .chain(own.as_ref().map(|(h, _)| h.tree_size))
            .max();
        if let Some(n) = k.log_head_size.filter(|n| held.is_none_or(|h| *n > h)) {
            // A head of this key past every one held here: the state and the
            // published head came from an older copy, and this key has
            // signed heads this auditor can no longer extend.
            return Err(self.fail_at_start(
                n,
                format!(
                    "{}: {RETIRE} (the log keeps a head for it at size {n}, past {})",
                    k.name,
                    held.map_or("any head held here".to_string(), |h| format!(
                        "the newest held here, at size {h}"
                    ))
                ),
                state_bytes.clone().unwrap_or_default(),
                own.as_ref().map(|(_, b)| b.clone()).unwrap_or_default(),
            ));
        }
        let mut lane = Lane::new(
            k.name.clone(),
            Auditor::new(&k.seed, cfg.clone()).map_err(|e| fatal(e.to_string()))?,
            k.public_key,
        );
        lane.first_signed = k.first_signed;
        lane.state_path = Some(k.state_path.clone());
        lane.publish_dir = Some(k.publish_dir.clone());
        lane.marker = Some((marker.clone(), marker_exists));
        let own_bytes = own.as_ref().map(|(_, b)| b.clone()).unwrap_or_default();
        match state_bytes {
            Some(bytes) => {
                let state = AuditorState::from_bytes(&bytes)
                    .map_err(|e| fatal(format!("{}: {e}", k.state_path.display())))?;
                if state.public_key != k.public_key {
                    return Err(fatal(format!(
                        "{} belongs to another key (finishing a rotation moves the second \
                         key's files with it)",
                        k.state_path.display()
                    )));
                }
                let mut auditor = Auditor::restore(
                    &k.seed,
                    cfg,
                    &state.checkpoint,
                    &state.last_signed,
                    &state.roots,
                )
                .map_err(|e| {
                    fatal(format!(
                        "cannot resume from {}: {e}",
                        k.state_path.display()
                    ))
                })?;
                if let Some(f) = k.first_signed {
                    auditor = auditor.with_first_signed(f);
                }
                lane.auditor = auditor;
                if let Some((h, _)) = own {
                    let ours = &state.last_signed;
                    if h.tree_size > ours.tree_size {
                        // The state is older than a head this key signed:
                        // confirm that head before signing again.
                        eprintln!(
                            "{}: my head at size {} is past the state (size {}); confirming \
                             it before signing",
                            lane.name, h.tree_size, ours.tree_size
                        );
                        lane.pending_own = Some(h);
                    } else if h.tree_size == ours.tree_size && h != *ours {
                        return Err(self.fail_at_start(
                            h.tree_size,
                            format!(
                                "{}: the head held at size {} is not the state's: this key \
                                 signed two heads at one size",
                                k.name, h.tree_size
                            ),
                            bytes,
                            own_bytes,
                        ));
                    }
                }
            }
            None => {
                if let Some(f) = k.first_signed {
                    lane.auditor = lane.auditor.with_first_signed(f);
                }
                match own {
                    Some((h, _)) => {
                        eprintln!(
                            "{}: no state; replaying from entry 0 to confirm my head at size {}",
                            lane.name, h.tree_size
                        );
                        lane.pending_own = Some(h);
                    }
                    None if marker_exists => {
                        return Err(self.fail_at_start(
                            0,
                            format!(
                                "{}: {RETIRE} (no state and no head of its own, and {} says it \
                                 has signed before)",
                                k.name,
                                marker.display()
                            ),
                            Vec::new(),
                            Vec::new(),
                        ))
                    }
                    None => {
                        if let Some(field) = k.pinned_field {
                            // A log that leaves out its signatures before a
                            // recent position, and says so here, would pass
                            // the fresh-registration rule.
                            return Err(fatal(format!(
                                "{}: no state, no head of its own and no signed marker: this \
                                 key starts from nothing only with {field} set in the \
                                 configuration (the position the log first signed for it, \
                                 from its registration)",
                                k.name
                            )));
                        }
                        lane.fresh = true;
                    }
                }
            }
        }
        Ok(lane)
    }

    /// Publishes the state's head if the publish directory does not hold it,
    /// then submits it: what a crash before the submit left undone.
    fn resubmit_on_start(&mut self, i: usize) -> Result<(), Stop> {
        let lane = &self.lanes[i];
        if lane.pending_own.is_some() {
            return Ok(());
        }
        let Some(last) = lane.auditor.last_signed().cloned() else {
            return Ok(());
        };
        let published = self.published(i, last)?;
        let bytes = published.to_bytes().map_err(fatal)?;
        self.write_marker(i)?;
        if let Some(dir) = self.lanes[i].publish_dir.clone() {
            let on_disk = store::read_optional(&dir.join("head.bin")).map_err(fatal)?;
            if on_disk.as_deref() != Some(bytes.as_slice()) {
                published.write(&dir).map_err(fatal)?;
            }
        }
        let head = published
            .head
            .to_bytes()
            .map_err(|e| fatal(e.to_string()))?;
        self.submit(i, head)
    }

    /// The published form of `head`, signed by lane `i` at its current size.
    fn published(&self, i: usize, head: AuditorTreeHead) -> Result<Published, Stop> {
        let lane = &self.lanes[i];
        Ok(Published {
            head: AuditHead {
                config_version: CONFIG_VERSION,
                head: KeyedAuditorTreeHead {
                    auditor_public_key: lane.public_key.to_vec(),
                    auditor_tree_head: head,
                },
            },
            root: lane.auditor.root().map_err(|e| fatal(e.to_string()))?,
        })
    }

    /// Writes lane `i`'s signed marker, durably, if it is not written yet.
    fn write_marker(&mut self, i: usize) -> Result<(), Stop> {
        let lane = &mut self.lanes[i];
        if let Some((path, written)) = lane.marker.as_mut() {
            if !*written {
                let text = format!("{}\n", hex::encode(lane.public_key));
                store::write_atomic(path, text.as_bytes()).map_err(|e| {
                    fatal(format!(
                        "{e}: the key's directory must be writable, so the key can record \
                         that it has signed"
                    ))
                })?;
                *written = true;
            }
        }
        Ok(())
    }

    /// Runs until a stop.
    pub fn run(&mut self) -> Stop {
        loop {
            if let Err(stop) = self.step() {
                return stop;
            }
        }
    }

    /// One feed request per key, then the peers when due.
    pub fn step(&mut self) -> Result<(), Stop> {
        for i in 0..self.lanes.len() {
            self.step_lane(i)?;
        }
        self.check_peers()
    }

    /// The size each key has verified.
    pub fn tree_sizes(&self) -> Vec<u64> {
        self.lanes.iter().map(|l| l.auditor.tree_size()).collect()
    }

    /// The size of each key's last signed head.
    pub fn signed_sizes(&self) -> Vec<u64> {
        self.lanes.iter().map(Lane::signed_size).collect()
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.clock
            .sleep(Duration::from_millis(ms.min(MAX_SLEEP_MS)));
    }

    /// Waits after a failed request: `Retry-After`, or a backoff doubling to
    /// a minute. A refusal stops the auditor.
    fn trouble(&mut self, what: &str, err: ApiError) -> Result<(), Stop> {
        match err {
            ApiError::Refused { .. } => Err(fatal(format!("{what}: {err}"))),
            ApiError::RateLimited(s) => {
                eprintln!("{what}: {err}");
                self.sleep_ms(s.saturating_mul(1000));
                Ok(())
            }
            ApiError::Transient(_) => {
                self.errors = self.errors.saturating_add(1);
                let ms = 1000u64 << self.errors.min(6);
                eprintln!("{what}: {err}; retrying in {} s", ms / 1000);
                self.sleep_ms(ms);
                Ok(())
            }
        }
    }

    fn step_lane(&mut self, i: usize) -> Result<(), Stop> {
        let now = self.clock.now_ms();
        let from = self.lanes[i].auditor.tree_size();
        let wait = self.wait_for(i, now);
        let key = self.lanes[i].key_param;
        let bytes = match self
            .api
            .entries(from, AUDIT_FEED_MAX_ENTRIES, wait, key.as_ref())
        {
            Ok(b) => b,
            Err(e) => return self.trouble("the feed", e),
        };
        let feed = match AuditFeed::from_bytes(&bytes) {
            Ok(f) => f,
            Err(e) => {
                return self.trouble(
                    "the feed",
                    ApiError::Transient(format!("an unreadable feed: {e}")),
                )
            }
        };
        self.errors = 0;
        let floor = self.lanes[i]
            .pending_own
            .as_ref()
            .map_or(from, |h| h.tree_size.max(from));
        if feed.tree_size < floor {
            return Err(self.fail(
                i,
                None,
                format!(
                    "the log answered with size {}, below the {floor} entries it served before: \
                     a log that shrank",
                    feed.tree_size
                ),
            ));
        }
        if feed.entries.is_empty() && feed.tree_size > from {
            return self.trouble(
                "the feed",
                ApiError::Transient(format!("size {} but no entry from {from}", feed.tree_size)),
            );
        }
        if let Some(h) = &self.lanes[i].pending_own {
            if feed.entries.is_empty() {
                eprintln!(
                    "{}: waiting for entry {} to confirm my head at size {}",
                    self.lanes[i].name, from, h.tree_size
                );
            }
        }
        // Held again below if the held entry is still the next one.
        self.lanes[i].hold_until = None;
        let mut applied = false;
        for e in &feed.entries {
            let now = self.clock.now_ms();
            let ts = e.update.timestamp;
            if ts > now.saturating_add(AHEAD_FAILS_MS) {
                return Err(self.fail(
                    i,
                    Some(e),
                    format!(
                        "entry {} is timestamped {} ms past this machine's clock, more than 7 days",
                        e.position,
                        ts - now
                    ),
                ));
            }
            if ts > now.saturating_add(MAX_AHEAD_MS) {
                eprintln!(
                    "{}: entry {} is more than 24 hours past this machine's clock; holding it \
                     until the clock reaches it",
                    self.lanes[i].name, e.position
                );
                self.lanes[i].hold_until = Some(ts - MAX_AHEAD_MS);
                break;
            }
            self.apply(i, e)?;
            applied = true;
        }
        if applied && self.mode == Mode::Verify {
            let lane = &self.lanes[i];
            let root = lane.auditor.root().map_err(|e| fatal(e.to_string()))?;
            println!(
                "size {} root {}",
                lane.auditor.tree_size(),
                hex::encode(root)
            );
        }
        if self.mode == Mode::Run {
            self.end_of_batch(i)?;
        }
        if let Some(t) = self.lanes[i].hold_until {
            let now = self.clock.now_ms();
            self.sleep_ms(t.saturating_sub(now).max(MIN_HOLD_SLEEP_MS));
        }
        Ok(())
    }

    /// How long the next feed request may be held.
    fn wait_for(&self, i: usize, now: u64) -> u64 {
        let lane = &self.lanes[i];
        if lane.hold_until.is_some() {
            return 0;
        }
        if self.mode == Mode::Run
            && lane.pending_own.is_none()
            && lane.auditor.tree_size() > lane.signed_size()
            && lane.auditor.last_log_signature().is_some()
        {
            // A head is due once the 10 s pass.
            let due = lane
                .last_sign_at
                .map_or(0, |t| t.saturating_add(SIGN_EVERY_MS));
            return due.saturating_sub(now).div_ceil(1000).min(LONG_POLL_S);
        }
        LONG_POLL_S
    }

    /// Checks and applies one entry.
    fn apply(&mut self, i: usize, e: &AuditEntry) -> Result<(), Stop> {
        let lane = &mut self.lanes[i];
        let early =
            !e.log_signature.is_empty() && lane.first_signed.is_some_and(|f| e.position < f);
        let result = if early {
            Err(format!(
                "a log signature at entry {}, before the first position the log signs for this \
                 key ({})",
                e.position,
                lane.first_signed.unwrap_or_default()
            ))
        } else {
            match &lane.watch {
                None => lane
                    .auditor
                    .apply_signed(e.position, &e.update, &e.entry, &e.log_signature)
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                Some(watched) => verify_entry(&mut lane.auditor, watched, lane.first_signed, e),
            }
        };
        if let Err(err) = result {
            return Err(self.fail(i, Some(e), format!("entry {}: {err}", e.position)));
        }
        let started = self.started_at;
        let lane = &mut self.lanes[i];
        if !e.log_signature.is_empty() {
            let size = lane.auditor.tree_size();
            lane.log_signatures.insert(size, e.log_signature.clone());
            if let Some(oldest) = lane.auditor.recent_roots().first().map(|r| r.tree_size) {
                lane.log_signatures = lane.log_signatures.split_off(&oldest);
            }
            if lane.fresh {
                // The first entry signed for a key that starts from nothing:
                // it must be recent, or the key may have signed before.
                if started.saturating_sub(e.update.timestamp) > FRESH_REGISTRATION_MS {
                    return Err(self.fail(
                        i,
                        Some(e),
                        format!(
                            "{RETIRE} (no state and no head of its own, and the log has signed \
                             for this key since entry {}, more than a day ago)",
                            e.position
                        ),
                    ));
                }
                lane.fresh = false;
            }
        }
        if let Some(h) = lane.pending_own.clone() {
            if h.tree_size == lane.auditor.tree_size() {
                let confirmed = if lane.auditor.last_signed().is_none() {
                    lane.auditor.confirm_own_head(&h).map_err(|e| e.to_string())
                } else {
                    confirm_against_root(&lane.auditor, &h)
                };
                if let Err(why) = confirmed {
                    return Err(self.fail(
                        i,
                        Some(e),
                        format!("my own head at size {} does not verify: {why}", h.tree_size),
                    ));
                }
                eprintln!("{}: confirmed my head at size {}", lane.name, h.tree_size);
                lane.pending_own = None;
            }
        }
        Ok(())
    }

    /// Signs, persists, publishes and submits, when due.
    fn end_of_batch(&mut self, i: usize) -> Result<(), Stop> {
        if let Some(bytes) = self.lanes[i].unsubmitted.take() {
            self.submit(i, bytes)?;
        }
        let now = self.clock.now_ms();
        let lane = &mut self.lanes[i];
        if lane.pending_own.is_some()
            || lane.fresh
            || lane.auditor.tree_size() <= lane.signed_size()
            || lane.auditor.last_log_signature().is_none()
            || lane
                .last_sign_at
                .is_some_and(|t| now < t.saturating_add(SIGN_EVERY_MS))
        {
            return Ok(());
        }
        let keyed = match lane.auditor.sign_head_attested() {
            Ok(k) => k,
            Err(AuditError::NoLogSignature) => return Ok(()),
            Err(e) => return Err(fatal(format!("cannot sign: {e}"))),
        };
        lane.last_sign_at = Some(now);
        self.persist_publish_submit(i, keyed.auditor_tree_head)
    }

    /// The order every head goes out in: state, the signed marker, the
    /// published head, then the log.
    fn persist_publish_submit(&mut self, i: usize, head: AuditorTreeHead) -> Result<(), Stop> {
        let lane = &self.lanes[i];
        let state = AuditorState {
            format: store::STATE_FORMAT,
            public_key: lane.public_key,
            checkpoint: lane
                .auditor
                .checkpoint()
                .map_err(|e| fatal(e.to_string()))?,
            last_signed: head.clone(),
            log_signature: lane
                .auditor
                .last_log_signature()
                .unwrap_or_default()
                .to_vec(),
            roots: lane.auditor.recent_roots().to_vec(),
        };
        let state_path = lane
            .state_path
            .clone()
            .ok_or_else(|| fatal("no state path"))?;
        let publish_dir = lane
            .publish_dir
            .clone()
            .ok_or_else(|| fatal("no publish directory"))?;
        let tmp =
            store::write_tmp(&state_path, &state.to_bytes().map_err(fatal)?).map_err(fatal)?;
        if self.crash == Some(Crash::BeforeStateRename) {
            return Err(Stop::Crashed(Crash::BeforeStateRename));
        }
        store::commit_tmp(&tmp, &state_path).map_err(fatal)?;
        if self.crash == Some(Crash::AfterStateRename) {
            return Err(Stop::Crashed(Crash::AfterStateRename));
        }
        self.write_marker(i)?;
        let published = self.published(i, head)?;
        published.write(&publish_dir).map_err(fatal)?;
        if self.crash == Some(Crash::AfterPublish) {
            return Err(Stop::Crashed(Crash::AfterPublish));
        }
        eprintln!(
            "{}: signed size {}",
            self.lanes[i].name, published.head.head.auditor_tree_head.tree_size
        );
        let bytes = published
            .head
            .to_bytes()
            .map_err(|e| fatal(e.to_string()))?;
        self.submit(i, bytes)
    }

    /// Submits a head already persisted and published.
    fn submit(&mut self, i: usize, bytes: Vec<u8>) -> Result<(), Stop> {
        match self.api.submit(&bytes) {
            Ok(Submitted::Kept) => {
                self.lanes[i].unsubmitted = None;
                Ok(())
            }
            Ok(Submitted::Refused(code)) => match code.as_str() {
                // This auditor only ever sends its newest head, and the same
                // head again is kept (`204`): a log that keeps a newer one has
                // a head of this key this auditor did not extend.
                "bad_signature" | "outside_log" | "wrong_timestamp" | "stale" => {
                    let size = self.lanes[i].signed_size();
                    Err(self.fail(
                        i,
                        None,
                        format!(
                            "the log refused my head at size {size} as {code}: its log is not \
                             the one I verified"
                        ),
                    ))
                }
                _ => Err(fatal(format!("the log refused my head: {code}"))),
            },
            Err(err @ ApiError::Refused { .. }) => {
                Err(fatal(format!("the log refused my head: {err}")))
            }
            Err(err) => {
                eprintln!(
                    "{}: submitting: {err}; it goes again after the next batch",
                    self.lanes[i].name
                );
                self.lanes[i].unsubmitted = Some(bytes);
                Ok(())
            }
        }
    }

    /// Fetches each peer's published head and compares it with this
    /// auditor's root at that size.
    fn check_peers(&mut self) -> Result<(), Stop> {
        let now = self.clock.now_ms();
        if self.peers.is_empty() || now < self.next_peer_check {
            return Ok(());
        }
        self.next_peer_check = now.saturating_add(PEER_EVERY_MS);
        if self
            .lanes
            .first()
            .is_none_or(|l| l.auditor.tree_size() == 0)
        {
            return Ok(());
        }
        for peer in self.peers.clone() {
            let bytes = match self.api.fetch_peer(&peer.url) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("peer {}: {e}", peer.id);
                    continue;
                }
            };
            let published = match Published::from_bytes(&bytes) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("peer {}: {e}; no verdict", peer.id);
                    continue;
                }
            };
            if published.head.head.auditor_public_key != peer.public_key {
                eprintln!("peer {}: the file names another key; no verdict", peer.id);
                continue;
            }
            let head = &published.head.head.auditor_tree_head;
            match self.lanes[0].auditor.check_peer_head(
                &peer.public_key,
                peer.start_pos,
                head,
                &published.root,
            ) {
                Ok(Some(())) => {
                    eprintln!("peer {}: agrees at size {}", peer.id, head.tree_size)
                }
                Ok(None) => eprintln!(
                    "peer {}: no verdict at size {} (not a size I hold, or a file that does \
                     not verify)",
                    peer.id, head.tree_size
                ),
                Err(AuditError::PeerFork) => {
                    let lane = &self.lanes[0];
                    let ours = lane
                        .auditor
                        .root_at(head.tree_size)
                        .map(hex::encode)
                        .unwrap_or_default();
                    let mut ev = self.evidence(
                        0,
                        None,
                        format!(
                            "peer {} signed root {} at size {}; mine there is {ours}: the log \
                             showed us two histories",
                            peer.id,
                            hex::encode(published.root),
                            head.tree_size
                        ),
                    );
                    ev.position = head.tree_size;
                    ev.peer_head = bytes;
                    ev.log_signature_at = lane
                        .log_signatures
                        .get(&head.tree_size)
                        .cloned()
                        .unwrap_or_default();
                    return Err(self.write_failure(ev));
                }
                Err(e) => eprintln!("peer {}: {e}; no verdict", peer.id),
            }
        }
        Ok(())
    }

    /// The evidence of a failed check on lane `i`.
    fn evidence(&self, i: usize, entry: Option<&AuditEntry>, reason: String) -> Evidence {
        let lane = &self.lanes[i];
        let read = |p: Option<PathBuf>| {
            p.and_then(|p| store::read_optional(&p).ok().flatten())
                .unwrap_or_default()
        };
        Evidence {
            reason: reason.into_bytes(),
            position: entry.map_or(lane.auditor.tree_size(), |e| e.position),
            entry: entry.and_then(|e| encode(e).ok()).unwrap_or_default(),
            state: read(lane.state_path.clone()),
            log_signature: lane
                .auditor
                .last_log_signature()
                .unwrap_or_default()
                .to_vec(),
            own_head: read(lane.publish_dir.as_ref().map(|d| d.join("head.bin"))),
            peer_head: Vec::new(),
            log_signature_at: Vec::new(),
        }
    }

    /// A failed check on lane `i`: the evidence written (run mode), and the
    /// stop.
    fn fail(&self, i: usize, entry: Option<&AuditEntry>, reason: String) -> Stop {
        let ev = self.evidence(i, entry, format!("{}: {reason}", self.lanes[i].name));
        self.write_failure(ev)
    }

    /// A failed check found while starting, before the key's lane exists.
    fn fail_at_start(
        &self,
        position: u64,
        reason: String,
        state: Vec<u8>,
        own_head: Vec<u8>,
    ) -> Stop {
        self.write_failure(Evidence {
            reason: reason.into_bytes(),
            position,
            state,
            own_head,
            ..Evidence::default()
        })
    }

    fn write_failure(&self, ev: Evidence) -> Stop {
        let reason = String::from_utf8_lossy(&ev.reason).into_owned();
        if self.mode == Mode::Verify {
            return Stop::Failed(reason);
        }
        match store::write_evidence(&self.state_dir, &ev) {
            Ok(path) => Stop::Failed(format!(
                "{reason}. Evidence: {}. This auditor signs nothing more with this state; \
                 keep the evidence, report it, and do not restart it past this.",
                path.display()
            )),
            Err(e) => {
                // At least a small record, so `run` does not start past it.
                let short = store::write_evidence(
                    &self.state_dir,
                    &Evidence {
                        reason: ev.reason.clone(),
                        position: ev.position,
                        ..Evidence::default()
                    },
                );
                Stop::Failed(format!(
                    "{reason}. The evidence could not be written: {e}{}",
                    match short {
                        Ok(p) => format!(" (the reason alone is in {})", p.display()),
                        Err(_) => "; nothing records this failure: do not restart it".into(),
                    }
                ))
            }
        }
    }
}

/// Verify mode's check of one entry: the library's checks, then the log's
/// signature under the watched key's configuration.
fn verify_entry(
    auditor: &mut Auditor,
    watched: &Configuration,
    first_signed: Option<u64>,
    e: &AuditEntry,
) -> Result<(), String> {
    if e.log_signature.is_empty() && first_signed.is_some_and(|f| e.position >= f) {
        return Err(AuditError::NoLogSignature.to_string());
    }
    auditor
        .apply(e.position, &e.update, Some(&e.entry))
        .map_err(|e| e.to_string())?;
    if !e.log_signature.is_empty() {
        let key = peachy_keytrans::head::auditor_key(watched)
            .map_err(|e| e.to_string())?
            .to_vec();
        let head = TreeHead {
            tree_size: auditor.tree_size(),
            signatures: vec![TreeHeadSignature {
                auditor_public_key: key,
                signature: e.log_signature.clone(),
            }],
        };
        let root = auditor.root().map_err(|e| e.to_string())?;
        verify_tree_head(&head, watched, &root)
            .map_err(|_| AuditError::LogSignature.to_string())?;
    }
    Ok(())
}

/// A head of this key past its restored state, checked once the replay is at
/// its size: the rightmost entry's timestamp, and its signature over the
/// root recomputed here.
fn confirm_against_root(auditor: &Auditor, head: &AuditorTreeHead) -> Result<(), String> {
    let last = auditor.last_entry().ok_or("no entry verified")?;
    if head.timestamp != last.timestamp {
        return Err("not the rightmost entry's timestamp".into());
    }
    let root = auditor.root().map_err(|e| e.to_string())?;
    peachy_keytrans::head::verify_auditor_tree_head(head, auditor.config(), &root)
        .map_err(|_| "bad signature".to_string())
}

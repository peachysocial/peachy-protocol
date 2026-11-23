// SPDX-License-Identifier: MIT
//! What the auditor keeps on disk: its state, the head it publishes, and the
//! evidence of a failed check.
//!
//! # The state (`stateDir/state.bin`)
//!
//! ```text
//! struct {
//!   uint32 format;                       // 1
//!   opaque public_key[32];
//!   Checkpoint checkpoint;               // at the last signed head
//!   AuditorTreeHead last_signed;
//!   opaque log_signature<0..2^16-1>;     // the log's, at that size
//!   RecentRoot roots<0..2^16-1>;         // the last 7 days, by size
//! } AuditorState;
//! ```
//!
//! Written whole at each signed head: to `state.bin.tmp`, synced, renamed over
//! `state.bin`, and the directory synced. `stateDir/lock` is held with an
//! exclusive lock while a process runs, so two processes never share a key.
//!
//! # The published head (`publishDir/head.bin`, `head.json`)
//!
//! `head.bin` is the `AuditHead` the auditor submits, followed by the 32-byte
//! log tree root it covers: what other auditors fetch and compare.
//! `head.json` says the same for a person, with the source commit the binary
//! was built from. Both are written the same way as the state, after it and
//! before the head is submitted.
//!
//! # Evidence (`stateDir/evidence-<position>.bin`)
//!
//! ```text
//! struct {
//!   opaque reason<0..2^16-1>;            // UTF-8: the check that failed
//!   uint64 position;                     // the entry, or the peer head's size
//!   opaque entry<0..2^32-1>;             // the AuditEntry, if one failed
//!   opaque state<0..2^32-1>;             // state.bin as it was
//!   opaque log_signature<0..2^16-1>;     // the last log signature that verified
//!   opaque own_head<0..2^16-1>;          // this auditor's head.bin
//!   opaque peer_head<0..2^16-1>;         // the other auditor's head.bin
//!   opaque log_signature_at<0..2^16-1>;  // the log's, at the peer head's size
//! } Evidence;
//! ```
//!
//! While any evidence file is in the state directory, `run` refuses to start.
//!
//! # The signed marker (`<keyFile>.signed`)
//!
//! Written beside the key file, durably, before the key's first head leaves
//! the machine, and never removed. A key whose state and published head are
//! both gone, and whose marker is there, has signed before: it is retired,
//! whatever the log says. The marker is the one fact about the key that the
//! log cannot state for it, so keep it with the key.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

use peachy_keytrans::auditor::{Checkpoint, RecentRoot};
use peachy_keytrans::codec::{b16, b32, decode, encode, v16};
use peachy_keytrans::profile::audit::AuditHead;
use peachy_keytrans::suite::{Hash, HASH_LEN, PUBLIC_KEY_LEN};
use peachy_keytrans::wire::AuditorTreeHead;
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};

/// The state format this build writes and reads.
pub const STATE_FORMAT: u32 = 1;

/// The source commit the binary was built from (`SOURCE_COMMIT` at build
/// time), for `head.json`.
pub const SOURCE_COMMIT: &str = match option_env!("SOURCE_COMMIT") {
    Some(c) => c,
    None => "unknown",
};

/// The auditor's persisted state.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct AuditorState {
    /// [`STATE_FORMAT`].
    pub format: u32,
    /// The key the state belongs to.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// The log as verified, at the last signed head.
    pub checkpoint: Checkpoint,
    /// The last signed head.
    pub last_signed: AuditorTreeHead,
    /// The log's signature at that size.
    #[tls_codec(with = "b16")]
    pub log_signature: Vec<u8>,
    /// The roots kept for comparing other auditors' heads.
    #[tls_codec(with = "v16")]
    pub roots: Vec<RecentRoot>,
}

impl AuditorState {
    /// The state's bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        encode(self).map_err(|e| format!("cannot encode the state: {e}"))
    }

    /// Parses a state, refusing trailing bytes and another format.
    pub fn from_bytes(bytes: &[u8]) -> Result<AuditorState, String> {
        let s: AuditorState = decode(bytes).map_err(|e| format!("unreadable state: {e}"))?;
        if s.format != STATE_FORMAT {
            return Err(format!("state format {} is not {STATE_FORMAT}", s.format));
        }
        Ok(s)
    }
}

/// Evidence of a failed check (the module docs give the layout).
#[derive(Debug, Clone, Default, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct Evidence {
    /// The check that failed.
    #[tls_codec(with = "b16")]
    pub reason: Vec<u8>,
    /// The entry's position, or the peer head's size.
    pub position: u64,
    /// The `AuditEntry` that failed, if one did.
    #[tls_codec(with = "b32")]
    pub entry: Vec<u8>,
    /// `state.bin` as it was.
    #[tls_codec(with = "b32")]
    pub state: Vec<u8>,
    /// The last log signature that verified.
    #[tls_codec(with = "b16")]
    pub log_signature: Vec<u8>,
    /// This auditor's `head.bin`.
    #[tls_codec(with = "b16")]
    pub own_head: Vec<u8>,
    /// The other auditor's `head.bin`.
    #[tls_codec(with = "b16")]
    pub peer_head: Vec<u8>,
    /// The log's signature for this auditor at the peer head's size, when
    /// it is held: with the peer's head over another root at that size, it
    /// shows the log signed two roots at one size.
    #[tls_codec(with = "b16")]
    pub log_signature_at: Vec<u8>,
}

impl Evidence {
    /// The evidence's bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        encode(self).map_err(|e| format!("cannot encode the evidence: {e}"))
    }

    /// Parses evidence.
    pub fn from_bytes(bytes: &[u8]) -> Result<Evidence, String> {
        decode(bytes).map_err(|e| format!("unreadable evidence: {e}"))
    }
}

/// Syncs a directory, so a rename in it is durable.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

/// `path` with `suffix` added to its name.
pub fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// `path` with `.tmp` added to its name.
pub fn tmp_path(path: &Path) -> PathBuf {
    with_suffix(path, ".tmp")
}

/// The signed marker of the key file at `key_file` (the module docs).
pub fn signed_marker(key_file: &Path) -> PathBuf {
    with_suffix(key_file, ".signed")
}

/// Creates `dir` and any missing parents, each made durable in its own
/// parent, so a power loss cannot take back a directory a head was written
/// into.
pub fn create_dir_durably(dir: &Path) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut d = Some(dir);
    while let Some(p) = d.filter(|p| !p.as_os_str().is_empty() && !p.exists()) {
        missing.push(p.to_path_buf());
        d = p.parent();
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    for p in missing.iter().rev() {
        let parent = p
            .parent()
            .filter(|q| !q.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        sync_dir(parent).map_err(|e| format!("cannot sync {}: {e}", parent.display()))?;
    }
    Ok(())
}

/// Takes an exclusive lock on the file at `path` (opened to read), for as
/// long as the returned file is open: two processes never run one key, even
/// from two state directories.
pub fn lock_file(path: &Path) -> Result<File, String> {
    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(TryLockError::WouldBlock) => Err(format!(
            "another process holds {}: two auditors must never share a key",
            path.display()
        )),
        Err(TryLockError::Error(e)) => Err(format!("cannot lock {}: {e}", path.display())),
    }
}

/// The evidence files in `dir`, if any.
pub fn evidence_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("evidence-") && n.ends_with(".bin"))
        })
        .collect();
    out.sort();
    out
}

/// The first half of an atomic write: `bytes` to `path`'s temporary file,
/// synced. Returns the temporary file's path.
pub fn write_tmp(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    let tmp = tmp_path(path);
    let mut f = File::create(&tmp).map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    Ok(tmp)
}

/// The second half: the temporary file renamed over `path`, and the
/// directory synced.
pub fn commit_tmp(tmp: &Path, path: &Path) -> Result<(), String> {
    std::fs::rename(tmp, path)
        .map_err(|e| format!("cannot rename onto {}: {e}", path.display()))?;
    let dir = path.parent().unwrap_or(Path::new("."));
    sync_dir(dir).map_err(|e| format!("cannot sync {}: {e}", dir.display()))
}

/// Writes `bytes` to `path` atomically and durably.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = write_tmp(path, bytes)?;
    commit_tmp(&tmp, path)
}

/// Reads `path`, or `None` when there is no such file.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Creates `dir` if needed and takes `dir/lock` exclusively. The lock lasts
/// as long as the returned file is open.
pub fn lock_dir(dir: &Path) -> Result<File, String> {
    create_dir_durably(dir)?;
    let path = dir.join("lock");
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(TryLockError::WouldBlock) => Err(format!(
            "another process holds {}: two auditors must never share a key",
            path.display()
        )),
        Err(TryLockError::Error(e)) => Err(format!("cannot lock {}: {e}", path.display())),
    }
}

/// A published head: the `AuditHead` and the root it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The head, as submitted.
    pub head: AuditHead,
    /// The log tree root at its size.
    pub root: Hash,
}

impl Published {
    /// `head.bin`'s bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = self
            .head
            .to_bytes()
            .map_err(|e| format!("cannot encode the head: {e}"))?;
        out.extend_from_slice(&self.root);
        Ok(out)
    }

    /// Parses `head.bin`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Published, String> {
        let split = bytes
            .len()
            .checked_sub(HASH_LEN)
            .ok_or("too short for a published head")?;
        let (head, root) = bytes.split_at(split);
        let head = AuditHead::from_bytes(head).map_err(|e| format!("not a published head: {e}"))?;
        let root: Hash = root.try_into().map_err(|_| "no root")?;
        Ok(Published { head, root })
    }

    /// `head.json`'s text.
    pub fn json(&self) -> String {
        let h = &self.head.head;
        let v = serde_json::json!({
            "publicKey": hex::encode(&h.auditor_public_key),
            "treeSize": h.auditor_tree_head.tree_size,
            "timestampMs": h.auditor_tree_head.timestamp,
            "root": hex::encode(self.root),
            "signature": hex::encode(&h.auditor_tree_head.signature),
            "sourceCommit": SOURCE_COMMIT,
        });
        let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
        s.push('\n');
        s
    }

    /// Writes `head.bin`, then `head.json`, into `dir`, each atomically.
    pub fn write(&self, dir: &Path) -> Result<(), String> {
        create_dir_durably(dir)?;
        write_atomic(&dir.join("head.bin"), &self.to_bytes()?)?;
        write_atomic(&dir.join("head.json"), self.json().as_bytes())
    }

    /// The head in `dir/head.bin`, if there is a readable one.
    pub fn read(dir: &Path) -> Result<Option<(Published, Vec<u8>)>, String> {
        match read_optional(&dir.join("head.bin"))? {
            None => Ok(None),
            Some(b) => Ok(Some((Published::from_bytes(&b)?, b))),
        }
    }
}

/// Writes `evidence` to `dir/evidence-<position>.bin`, never over an earlier
/// file (`-1`, `-2`, ... are added). Returns the path.
pub fn write_evidence(dir: &Path, evidence: &Evidence) -> Result<PathBuf, String> {
    let bytes = evidence.to_bytes()?;
    create_dir_durably(dir)?;
    for n in 0u32.. {
        let name = if n == 0 {
            format!("evidence-{}.bin", evidence.position)
        } else {
            format!("evidence-{}-{n}.bin", evidence.position)
        };
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(&bytes)
                    .and_then(|()| f.sync_all())
                    .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                sync_dir(dir).map_err(|e| format!("cannot sync {}: {e}", dir.display()))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create {}: {e}", path.display())),
        }
    }
    Err("no free evidence file name".into())
}

// SPDX-License-Identifier: MIT
//! The external auditor API's two binary bodies
//! (docs/transparency.md §Outside auditors): the feed of log entries an auditor
//! reads, and the signed head it submits. Both open with the profile's
//! `config_version`, and vector lengths count elements, as everywhere in the
//! crate.
//!
//! ```text
//! struct {
//!   uint64 position;
//!   LogEntry entry;                     // draft §11.8: the log's own claim
//!   AuditorUpdate update;               // draft §15.2, byte for byte
//!   opaque log_signature<0..2^16-1>;    // empty when the log made none
//! } AuditEntry;
//!
//! struct {
//!   uint32 config_version;              // always the first four bytes
//!   uint64 tree_size;                   // the log's size when it answered
//!   AuditEntry entries<0..2^16-1>;      // consecutive positions
//! } AuditFeed;
//!
//! struct {
//!   uint32 config_version;
//!   KeyedAuditorTreeHead head;          // the key, then draft §11.3's head
//! } AuditHead;
//! ```
//!
//! `log_signature` is the log's signature over the draft's `TreeHeadTBS` at
//! `tree_size = position + 1`, under the requesting auditor key's
//! `Configuration`. Not behind a feature: the log (feature `prover`) writes
//! these and the auditor (feature `auditor`) reads them.

use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};

use crate::codec::{b16, decode, encode, v16};
use crate::error::{Error, Result};
use crate::profile::params::CONFIG_VERSION;
use crate::suite::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::wire::{AuditorUpdate, KeyedAuditorTreeHead, LogEntry};

/// The most entries one feed carries.
pub const AUDIT_FEED_MAX_ENTRIES: usize = 256;

/// The most bytes a feed of more than one entry takes. A single entry is
/// always served whole.
pub const AUDIT_FEED_MAX_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes a submitted head takes.
pub const AUDIT_HEAD_MAX_BYTES: usize = 512;

/// One log entry as an auditor reads it.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct AuditEntry {
    /// The entry's position.
    pub position: u64,
    /// The entry the log claims to have written there.
    pub entry: LogEntry,
    /// The update that made it (draft §15.2).
    pub update: AuditorUpdate,
    /// The log's signature at `position + 1` entries under the auditor's
    /// configuration: empty, or 64 bytes.
    #[tls_codec(with = "b16")]
    pub log_signature: Vec<u8>,
}

/// The entries from one position on, as the feed door answers.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct AuditFeed {
    /// The profile revision ([`CONFIG_VERSION`]).
    pub config_version: u32,
    /// The log's size when it answered.
    pub tree_size: u64,
    /// Consecutive entries, ascending, all below `tree_size`; at most
    /// [`AUDIT_FEED_MAX_ENTRIES`].
    #[tls_codec(with = "v16")]
    pub entries: Vec<AuditEntry>,
}

impl AuditFeed {
    fn check(&self) -> Result<()> {
        if self.config_version != CONFIG_VERSION {
            return Err(Error::Decode(
                "an audit feed of another config version".into(),
            ));
        }
        if self.entries.len() > AUDIT_FEED_MAX_ENTRIES {
            return Err(Error::Decode(
                "an audit feed of more than 256 entries".into(),
            ));
        }
        for (i, e) in self.entries.iter().enumerate() {
            if i > 0 && Some(e.position) != self.entries[i - 1].position.checked_add(1) {
                return Err(Error::Decode(
                    "audit feed positions are not consecutive".into(),
                ));
            }
            if e.position >= self.tree_size {
                return Err(Error::Decode("an audit entry past the log's size".into()));
            }
            if !e.log_signature.is_empty() && e.log_signature.len() != SIGNATURE_LEN {
                return Err(Error::Decode(
                    "a log signature neither empty nor 64 bytes".into(),
                ));
            }
        }
        Ok(())
    }

    /// The feed's bytes. Refuses a feed [`AuditFeed::from_bytes`] would
    /// refuse, and one of more than one entry over [`AUDIT_FEED_MAX_BYTES`].
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.check()?;
        let bytes = encode(self)?;
        if self.entries.len() > 1 && bytes.len() > AUDIT_FEED_MAX_BYTES {
            return Err(Error::Encode("an audit feed over 4 MiB"));
        }
        Ok(bytes)
    }

    /// Parses a feed. Refuses trailing bytes, another `config_version`,
    /// positions that are not consecutive and ascending or not below
    /// `tree_size`, a log signature neither empty nor 64 bytes, and more
    /// than 256 entries.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let feed: AuditFeed = decode(bytes)?;
        feed.check()?;
        Ok(feed)
    }
}

/// A head an auditor submits.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct AuditHead {
    /// The profile revision ([`CONFIG_VERSION`]).
    pub config_version: u32,
    /// The auditor's key and its head.
    pub head: KeyedAuditorTreeHead,
}

impl AuditHead {
    fn check(&self) -> Result<()> {
        if self.config_version != CONFIG_VERSION {
            return Err(Error::Decode(
                "an audit head of another config version".into(),
            ));
        }
        if self.head.auditor_public_key.len() != PUBLIC_KEY_LEN {
            return Err(Error::Decode("an auditor key that is not 32 bytes".into()));
        }
        if self.head.auditor_tree_head.signature.len() != SIGNATURE_LEN {
            return Err(Error::Decode(
                "an auditor head signature that is not 64 bytes".into(),
            ));
        }
        Ok(())
    }

    /// The head's bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.check()?;
        encode(self)
    }

    /// Parses a head. Refuses more than [`AUDIT_HEAD_MAX_BYTES`], trailing
    /// bytes, another `config_version`, a key that is not 32 bytes and a
    /// signature that is not 64.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > AUDIT_HEAD_MAX_BYTES {
            return Err(Error::Decode("an audit head over 512 bytes".into()));
        }
        let head: AuditHead = decode(bytes)?;
        head.check()?;
        Ok(head)
    }
}

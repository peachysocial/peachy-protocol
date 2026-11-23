// SPDX-License-Identifier: MIT
//! The reference external auditor of Peachy's key transparency log.
//!
//! An external auditor replays every log entry, refuses any that does not
//! extend the entries before it, and signs the tree heads it arrives at,
//! under a long-lived key of its own. The checks are
//! `peachy_keytrans::auditor`'s; this crate is the host around them: the
//! log's audit doors over HTTPS ([`api`]), a clock ([`clock`]), the state it
//! keeps on disk ([`store`]) and the loop that ties them together ([`run`]).
//!
//! The binary, `peachy-kt-auditor`, has five commands: `keygen`, `run`,
//! `verify`, `status` and `rotate` (`src/main.rs`).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![warn(missing_docs)]

pub mod api;
pub mod clock;
pub mod config;
pub mod keys;
pub mod run;
pub mod store;

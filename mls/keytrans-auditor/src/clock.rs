// SPDX-License-Identifier: MIT
//! The auditor's clock. The library has none: the host decides what "too far
//! ahead" means against its own time, and the tests drive a fake one.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Time, in milliseconds since the Unix epoch, and waiting.
pub trait Clock {
    /// Now.
    fn now_ms(&self) -> u64;
    /// Waits `d`.
    fn sleep(&mut self, d: Duration);
}

/// The machine's clock. The auditor needs it accurate: an entry more than
/// 24 hours ahead of it is held back, and one more than 7 days ahead is a
/// failed check.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

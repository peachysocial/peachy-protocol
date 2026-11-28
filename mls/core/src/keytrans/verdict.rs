// SPDX-License-Identifier: MIT
//! The three verdicts a door reads (docs/transparency.md §Require):
//! `verified`, the proven mismatch, and `unverified`, from what this device
//! holds and nothing else. A door sends nothing and waits for nothing.
//!
//! A proven mismatch is one of two things, each read from proofs this device
//! verified against its own view, at the newest version of the account label
//! it has verified, and only while that view is not at fault:
//!
//! 1. **Closed.** That version's value is a closed account.
//! 2. **Replaced.** That version holds another account identity key, and this
//!    device verified the claimed key as the label's value at an earlier
//!    version ([`PeerRecord::earlier`]).
//!
//! Everything else is `unverified`: no record, a key that differs with no
//! proof it was ever the account's (whether a bundle or a search showed the
//! differing key), a device the log left out of the set or holds under a
//! certificate that does not verify, a device that is not ready, a
//! `verified` answer whose proof is [`PROOF_MAX_AGE_MS`] or more older than
//! this device's clock, and any record read while the view is at fault.

use super::store::PeerRecord;
use super::{hex, KtMode, KtStatus};
use peachy_keytrans::profile::params::PROOF_MAX_AGE_MS;

/// What a leaf or a key package claims: its account identity key, device id
/// and device key (docs/transparency.md §The proof bundle).
pub(crate) struct Claim<'a> {
    pub(crate) account_key: &'a [u8],
    pub(crate) device_id: &'a str,
    pub(crate) device_key: &'a [u8],
}

/// The status a kept record gives a claim, for a device with a verified view:
/// `Verified`, `NotInLog` (the proven mismatch) or `Unverified`. `faulted`:
/// this device's view of the log is at fault (`store.fault()` holds a
/// record), and no record proves a mismatch. `now`: this device's clock; a
/// verified device lapses to `Unverified` [`PROOF_MAX_AGE_MS`] after the
/// record's `asOfMs` (a mismatch does not lapse: what the log proved stays
/// proven).
pub(crate) fn verdict(
    record: Option<&PeerRecord>,
    faulted: bool,
    claim: &Claim<'_>,
    now: u64,
) -> KtStatus {
    let Some(record) = record else {
        return KtStatus::Unverified;
    };
    let current = !record.closed && record.account_key == hex(claim.account_key);
    if !current {
        let proven = record.closed || record.replaced(claim.account_key);
        return if proven && !faulted {
            KtStatus::NotInLog
        } else {
            KtStatus::Unverified
        };
    }
    let key = hex(claim.device_key);
    if record
        .devices
        .iter()
        .any(|d| d.key == key && d.id == claim.device_id)
    {
        if now.saturating_sub(record.as_of()) >= PROOF_MAX_AGE_MS {
            return KtStatus::Unverified;
        }
        return KtStatus::Verified;
    }
    KtStatus::Unverified
}

/// Whether the claim's device is one the log left out of a set that holds
/// the claimed account key, or holds under a certificate that does not
/// verify: the unpublished-device notice's input, never a refusal.
pub(crate) fn unpublished(record: Option<&PeerRecord>, claim: &Claim<'_>) -> bool {
    record.is_some_and(|record| {
        !record.closed
            && record.account_key == hex(claim.account_key)
            && record.unpublished(claim.device_key)
    })
}

/// Whether a door in `mode` refuses a claim with `status`: only `Require`,
/// only the proven mismatch.
pub(crate) fn refuses(mode: KtMode, status: KtStatus) -> bool {
    mode == KtMode::Require && status == KtStatus::NotInLog
}

/// The fixture door's `door_verdict` call (`mls/fixtures/keytrans.json`): a
/// contact's record built from `input.history` the way proofs build it, then
/// the verdict a door gives `input.claim`, in `input.mode`, with or without a
/// fault, ready or not, at `input.now` (default 1; a take's `asOfMs` defaults
/// to it, and `fromSearch` marks a value a search showed). Answers `{"state", "door": "seat" | "refuse",
/// "unpublished"?: true}`.
#[cfg(feature = "fixture")]
pub(crate) fn door_verdict_case(
    input: &serde_json::Value,
) -> crate::error::Result<serde_json::Value> {
    use super::unhex;
    use crate::error::{Error, Result};
    use serde_json::Value;
    let bad = |what: &str| Error::invalid(format!("door_verdict: {what}"));
    let bytes = |value: &Value, what: &str| -> Result<Vec<u8>> {
        value
            .as_str()
            .and_then(unhex)
            .ok_or_else(|| bad(&format!("{what} is not hex")))
    };
    let number = |value: &Value, what: &str| -> Result<u32> {
        value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| bad(&format!("{what} is not a version")))
    };
    let mode = match input["mode"].as_str() {
        Some("require") => KtMode::Require,
        Some("compare") => KtMode::Compare,
        _ => return Err(bad("mode is require or compare")),
    };
    let ready = input["ready"].as_bool().unwrap_or(true);
    let faulted = input["fault"].as_bool().unwrap_or(false);
    let now = input["now"].as_u64().unwrap_or(1);
    let history = input["history"]
        .as_array()
        .ok_or_else(|| bad("history is a list"))?;
    let mut record: Option<PeerRecord> = None;
    for step in history {
        let held = record.get_or_insert_with(PeerRecord::default);
        if let Some(take) = step.get("take") {
            let closed = take["closed"].as_bool().unwrap_or(false);
            let key = if closed {
                Vec::new()
            } else {
                bytes(&take["accountKey"], "take.accountKey")?
            };
            let taken = super::store::Taken {
                now,
                as_of_ms: take["asOfMs"].as_u64().unwrap_or(now),
                from_search: take["fromSearch"].as_bool().unwrap_or(false),
            };
            held.take(
                number(&take["version"], "take.version")?,
                closed,
                &key,
                taken,
            );
        } else if let Some(device) = step.get("device") {
            let id = device["id"]
                .as_str()
                .ok_or_else(|| bad("device.id is text"))?;
            held.add_device(id, &bytes(&device["key"], "device.key")?);
        } else if let Some(key) = step.get("absent") {
            held.add_absent(&bytes(key, "absent")?);
        } else if let Some(key) = step.get("badCert") {
            held.add_bad_cert(&bytes(key, "badCert")?);
        } else if let Some(earlier) = step.get("earlier") {
            held.add_earlier(
                &bytes(&earlier["accountKey"], "earlier.accountKey")?,
                number(&earlier["version"], "earlier.version")?,
            );
        } else {
            return Err(bad(
                "a history step is take, device, absent, badCert or earlier",
            ));
        }
    }
    let claim = &input["claim"];
    let account_key = bytes(&claim["accountKey"], "claim.accountKey")?;
    let device_key = bytes(&claim["deviceKey"], "claim.deviceKey")?;
    let claim = Claim {
        account_key: &account_key,
        device_id: claim["deviceId"]
            .as_str()
            .ok_or_else(|| bad("claim.deviceId is text"))?,
        device_key: &device_key,
    };
    let status = if ready {
        verdict(record.as_ref(), faulted, &claim, now)
    } else {
        KtStatus::NotReady
    };
    let mut out = serde_json::json!({
        "state": status.name(),
        "door": if refuses(mode, status) { "refuse" } else { "seat" },
    });
    if status == KtStatus::Unverified && unpublished(record.as_ref(), &claim) {
        out["unpublished"] = true.into();
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::store::Taken;
    use super::*;

    const K1: [u8; 32] = [1; 32];
    const K2: [u8; 32] = [2; 32];
    const D: [u8; 32] = [9; 32];

    fn claim(key: &[u8; 32]) -> Claim<'_> {
        Claim {
            account_key: key,
            device_id: "phone",
            device_key: &D,
        }
    }

    const NOW: u64 = 1;

    fn at(from_search: bool) -> Taken {
        Taken {
            now: NOW,
            as_of_ms: NOW,
            from_search,
        }
    }

    fn record(steps: &[(u32, Option<&[u8; 32]>)]) -> PeerRecord {
        let mut record = PeerRecord::default();
        for (version, key) in steps {
            match key {
                Some(key) => record.take(*version, false, *key, at(false)),
                None => record.take(*version, true, &[], at(false)),
            };
        }
        record
    }

    fn verdict(record: Option<&PeerRecord>, faulted: bool, claim: &Claim<'_>) -> KtStatus {
        super::verdict(record, faulted, claim, NOW)
    }

    #[test]
    fn a_replaced_key_is_kept_newest_first_and_bounded() {
        let mut steps: Vec<(u32, Option<&[u8; 32]>)> = Vec::new();
        let keys: Vec<[u8; 32]> = (0..12u8).map(|i| [i + 10; 32]).collect();
        for (i, key) in keys.iter().enumerate() {
            steps.push((u32::try_from(i).unwrap() + 1, Some(key)));
        }
        let record = record(&steps);
        assert_eq!(record.earlier.len(), super::super::store::MAX_EARLIER);
        assert_eq!(record.earlier[0].key, hex(&keys[10]));
        assert_eq!(record.earlier[0].version, 11);
        assert!(record
            .earlier
            .windows(2)
            .all(|w| w[0].version > w[1].version));
        assert!(
            !record.replaced(&keys[11]),
            "the current key is not replaced"
        );
    }

    #[test]
    fn the_verdicts() {
        // Replaced after this device verified K1: a mismatch, unless faulted.
        let replaced = record(&[(1, Some(&K1)), (2, Some(&K2))]);
        assert_eq!(
            verdict(Some(&replaced), false, &claim(&K1)),
            KtStatus::NotInLog
        );
        assert_eq!(
            verdict(Some(&replaced), true, &claim(&K1)),
            KtStatus::Unverified
        );
        // A key this device never verified: unverified.
        let newer = record(&[(2, Some(&K2))]);
        assert_eq!(
            verdict(Some(&newer), false, &claim(&K1)),
            KtStatus::Unverified
        );
        // K1 back at a newer version: current again, no longer replaced.
        let mut back = record(&[(1, Some(&K1)), (2, Some(&K2)), (3, Some(&K1))]);
        assert!(back.earlier.iter().all(|e| e.key != hex(&K1)));
        assert_eq!(
            verdict(Some(&back), false, &claim(&K1)),
            KtStatus::Unverified
        );
        back.add_device("phone", &D);
        assert_eq!(verdict(Some(&back), false, &claim(&K1)), KtStatus::Verified);
        // Closed: a mismatch for any key, unless faulted.
        let closed = record(&[(1, Some(&K1)), (2, None)]);
        assert_eq!(
            verdict(Some(&closed), false, &claim(&K2)),
            KtStatus::NotInLog
        );
        assert_eq!(
            verdict(Some(&closed), true, &claim(&K1)),
            KtStatus::Unverified
        );
        // No record.
        assert_eq!(verdict(None, false, &claim(&K1)), KtStatus::Unverified);
        // A fixed-version search proves K1 at version 1 below a record at 2.
        let mut proven = record(&[(2, Some(&K2))]);
        assert!(proven.add_earlier(&K1, 1));
        assert!(!proven.add_earlier(&K2, 1), "the current key");
        assert!(!proven.add_earlier(&K1, 2), "not below the record");
        assert_eq!(
            verdict(Some(&proven), false, &claim(&K1)),
            KtStatus::NotInLog
        );
        // Absent and bad certificates: unverified, and unpublished.
        let mut left_out = record(&[(1, Some(&K1))]);
        left_out.add_absent(&D);
        assert_eq!(
            verdict(Some(&left_out), false, &claim(&K1)),
            KtStatus::Unverified
        );
        assert!(unpublished(Some(&left_out), &claim(&K1)));
        assert!(!unpublished(Some(&left_out), &claim(&K2)));
        let mut bad = record(&[(1, Some(&K1))]);
        bad.add_bad_cert(&D);
        assert!(bad.absent.is_empty());
        assert!(unpublished(Some(&bad), &claim(&K1)));
        // A search that shows another key proves nothing about K1.
        let mut searched = PeerRecord::default();
        searched.take(1, false, &K2, at(true));
        assert_eq!(
            verdict(Some(&searched), false, &claim(&K1)),
            KtStatus::Unverified
        );
        // A verified device lapses PROOF_MAX_AGE_MS after the proof's time;
        // a mismatch does not.
        let mut fresh = record(&[(1, Some(&K1))]);
        fresh.add_device("phone", &D);
        assert_eq!(
            super::verdict(Some(&fresh), false, &claim(&K1), NOW + PROOF_MAX_AGE_MS - 1),
            KtStatus::Verified
        );
        assert_eq!(
            super::verdict(Some(&fresh), false, &claim(&K1), NOW + PROOF_MAX_AGE_MS),
            KtStatus::Unverified
        );
        assert_eq!(
            super::verdict(Some(&replaced), false, &claim(&K1), NOW + PROOF_MAX_AGE_MS),
            KtStatus::NotInLog
        );
        assert!(refuses(KtMode::Require, KtStatus::NotInLog));
        assert!(!refuses(KtMode::Compare, KtStatus::NotInLog));
        assert!(!refuses(KtMode::Require, KtStatus::Unverified));
        assert!(!refuses(KtMode::Require, KtStatus::NotReady));
    }
}

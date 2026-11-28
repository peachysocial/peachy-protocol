// SPDX-License-Identifier: MIT
//! The quorum rule (docs/transparency.md §Tree heads): a set of `n` slots,
//! `o` of them not independent, may require `quorum` fresh slots only when
//! `quorum == n` or any two quorums share an independent slot. Checked
//! against every subset pair for every set of up to six slots, and through
//! `Deployment::validate` with the rest of the set format's refusals.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peachy_keytrans::suite::SecretKey;
use peachy_keytrans::verify::{
    quorum_allowed, rotation_message, AuditorKey, AuditorSlot, Deployment, PinnedKey, Recency,
};
use peachy_keytrans::vrf::VrfSecretKey;

/// Every pair of subsets of `n` slots with at least `q` members each: does
/// one share no independent slot with the other? Slots `0..o` are not
/// independent.
fn split_view_possible(n: usize, o: usize, q: usize) -> bool {
    let subsets: Vec<u32> = (0u32..(1 << n))
        .filter(|s| s.count_ones() as usize >= q)
        .collect();
    let independent: u32 = ((1u32 << n) - 1) & !((1u32 << o) - 1);
    subsets
        .iter()
        .any(|a| subsets.iter().any(|b| a & b & independent == 0))
}

#[test]
fn the_rule_admits_exactly_the_sets_no_split_view_passes() {
    for n in 1..=6usize {
        for o in 0..=n {
            for q in 0..=n + 1 {
                let allowed = quorum_allowed(n, o, q as u8);
                if q == 0 || q > n {
                    assert!(!allowed, "n={n} o={o} q={q}");
                    continue;
                }
                if q == n {
                    // Every slot signs both views: the rule's other door.
                    assert!(allowed, "n={n} o={o} q={q}");
                    continue;
                }
                assert_eq!(allowed, !split_view_possible(n, o, q), "n={n} o={o} q={q}");
            }
        }
    }
}

#[test]
fn the_spec_table_is_allowed() {
    // Enclave only; with one, two, three and four externals.
    for (n, o, q) in [(1, 1, 1), (2, 1, 2), (3, 1, 3), (4, 1, 3), (5, 1, 4)] {
        assert!(quorum_allowed(n, o, q), "n={n} o={o} q={q}");
    }
    // One less in each row that is not already its minimum.
    for (n, o, q) in [(2, 1, 1), (3, 1, 2), (4, 1, 2), (5, 1, 3)] {
        assert!(!quorum_allowed(n, o, q), "n={n} o={o} q={q}");
    }
}

fn key(seed: u8) -> [u8; 32] {
    SecretKey::from_seed(&[seed; 32]).public_key().to_bytes()
}

fn pinned(id: &str, independent: bool, seed: u8) -> AuditorSlot {
    AuditorSlot {
        id: id.to_string(),
        independent,
        max_auditor_lag: 7 * 86_400_000,
        key: AuditorKey::Pinned {
            keys: vec![PinnedKey {
                public_key: key(seed),
                start_position: 0,
                rotation_sig: None,
            }],
        },
    }
}

fn live() -> AuditorSlot {
    AuditorSlot {
        id: "enclave".to_string(),
        independent: false,
        max_auditor_lag: 7 * 86_400_000,
        key: AuditorKey::Live,
    }
}

fn set(auditors: Vec<AuditorSlot>, quorum: u8) -> Deployment {
    Deployment {
        signature_public_key: key(1),
        vrf_public_key: VrfSecretKey::from_seed(&[2; 32])
            .unwrap()
            .public_key()
            .to_bytes(),
        max_ahead: 86_400_000,
        max_behind: 86_400_000,
        reasonable_monitoring_window: 86_400_000,
        maximum_lifetime: None,
        recency: Recency::Window(7 * 86_400_000),
        auditors,
        quorum,
    }
}

#[test]
fn validate_applies_the_rule() {
    for n in 1..=6u8 {
        for o in 0..=n {
            for q in 0..=n {
                let slots = (0..n)
                    .map(|i| pinned(&format!("a{i}"), i >= o, 10 + i))
                    .collect();
                assert_eq!(
                    set(slots, q).validate().is_ok(),
                    quorum_allowed(usize::from(n), usize::from(o), q),
                    "n={n} o={o} q={q}"
                );
            }
        }
    }
}

#[test]
fn validate_refuses_what_the_set_format_refuses() {
    let ok = |s: Deployment| assert!(s.validate().is_ok(), "{s:?}");
    let refused = |s: Deployment| assert!(s.validate().is_err(), "{s:?}");
    ok(set(vec![live()], 1));
    ok(set(vec![live(), pinned("example", true, 3)], 2));
    refused(set(vec![], 0));
    // Ids: empty, too long, outside [a-z0-9-], twice.
    refused(set(vec![pinned("", false, 3)], 1));
    refused(set(vec![pinned(&"a".repeat(33), false, 3)], 1));
    ok(set(vec![pinned(&"a".repeat(32), false, 3)], 1));
    refused(set(vec![pinned("Example", false, 3)], 1));
    refused(set(vec![pinned("ex_ample", false, 3)], 1));
    refused(set(vec![pinned("a", false, 3), pinned("a", false, 4)], 2));
    // A live slot independent, or two live slots.
    let mut independent_live = live();
    independent_live.independent = true;
    refused(set(vec![independent_live], 1));
    let mut second = live();
    second.id = "enclave-2".into();
    refused(set(vec![live(), second], 2));
    // One key twice, the log's own key.
    refused(set(vec![pinned("a", false, 3), pinned("b", false, 3)], 2));
    refused(set(vec![pinned("a", false, 1)], 1));
    // Keys per pinned slot: none, three.
    let mut none = pinned("a", false, 3);
    none.key = AuditorKey::Pinned { keys: vec![] };
    refused(set(vec![none], 1));
}

/// A slot `id` holding `seed`'s key and then `next`'s, with `statement` on
/// the second.
fn rotating(id: &str, seed: u8, next: u8, statement: Option<[u8; 64]>) -> AuditorSlot {
    let mut slot = pinned(id, true, seed);
    if let AuditorKey::Pinned { keys } = &mut slot.key {
        keys.push(PinnedKey {
            public_key: key(next),
            start_position: 0,
            rotation_sig: statement,
        });
    }
    slot
}

fn statement(seed: u8, id: &str, next: u8) -> [u8; 64] {
    SecretKey::from_seed(&[seed; 32]).sign(&rotation_message(id, &key(next)))
}

#[test]
fn a_second_key_needs_the_firsts_statement() {
    let with = |slot: AuditorSlot| set(vec![live(), slot], 2);
    assert!(with(rotating("ex", 3, 4, Some(statement(3, "ex", 4))))
        .validate()
        .is_ok());
    // Missing, by another key, for another id, for another new key.
    assert!(with(rotating("ex", 3, 4, None)).validate().is_err());
    assert!(with(rotating("ex", 3, 4, Some(statement(5, "ex", 4))))
        .validate()
        .is_err());
    assert!(with(rotating("ex", 3, 4, Some(statement(3, "other", 4))))
        .validate()
        .is_err());
    assert!(with(rotating("ex", 3, 4, Some(statement(3, "ex", 6))))
        .validate()
        .is_err());
    // The first key carries none.
    let mut first = rotating("ex", 3, 4, Some(statement(3, "ex", 4)));
    if let AuditorKey::Pinned { keys } = &mut first.key {
        keys[0].rotation_sig = Some(statement(3, "ex", 3));
    }
    assert!(with(first).validate().is_err());
    // Three keys.
    let mut three = rotating("ex", 3, 4, Some(statement(3, "ex", 4)));
    if let AuditorKey::Pinned { keys } = &mut three.key {
        keys.push(PinnedKey {
            public_key: key(6),
            start_position: 0,
            rotation_sig: Some(statement(3, "ex", 6)),
        });
    }
    assert!(with(three).validate().is_err());
}

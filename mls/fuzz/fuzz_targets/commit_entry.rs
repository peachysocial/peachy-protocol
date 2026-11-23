// SPDX-License-Identifier: MIT
//! A commit entry's framing, as the commit door reads it before the MLS
//! parser: `split_carried`, which strips a carried commit's proposals. The
//! server and any member choose these bytes. docs/mls-core.md
//! §Fuzzing.
//!
//! The first input byte's bit 0 picks the layout:
//! - clear: the rest is a commit entry (`mls/fixtures/carried-commit.json`'s
//!   `split` cases are laid out this way);
//! - set: `count (1) ‖ count × (len (1) ‖ proposal) ‖ commit`. The target
//!   carries the proposals with the commit.
//!
//! Asserted:
//! - No input panics.
//! - The split is canonical: carrying the proposals it found with its
//!   commit rebuilds the entry byte for byte.
//! - An entry the target built splits back into exactly its proposals and
//!   commit, or (for no proposals, an empty one, too many, or no commit) was
//!   refused when built.

#![no_main]

use libfuzzer_sys::fuzz_target;
use peachy_mls_core::carried_commit::{carry_proposals, split_carried, MAX_CARRIED_PROPOSALS};

fn check_split(bytes: &[u8]) {
    let Ok(split) = split_carried(bytes) else {
        return;
    };
    let rebuilt = if split.proposals.is_empty() {
        split.commit.to_vec()
    } else {
        assert!(split.proposals.len() <= MAX_CARRIED_PROPOSALS);
        assert!(
            !split.commit.is_empty(),
            "a carried frame split to no commit"
        );
        let proposals: Vec<Vec<u8>> = split.proposals.iter().map(|p| p.to_vec()).collect();
        carry_proposals(&proposals, split.commit).expect("what split carries again")
    };
    assert_eq!(rebuilt, bytes, "a carried frame did not rebuild");
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        check_split(rest);
        return;
    }

    let [count, tail @ ..] = rest else {
        return;
    };
    let mut rest: &[u8] = tail;
    let mut proposals = Vec::new();
    for _ in 0..*count {
        let Some((&len, tail)) = rest.split_first() else {
            return;
        };
        let Some((proposal, tail)) = tail.split_at_checked(usize::from(len)) else {
            return;
        };
        proposals.push(proposal.to_vec());
        rest = tail;
    }
    let commit = rest;
    let Ok(carried) = carry_proposals(&proposals, commit) else {
        assert!(
            commit.is_empty()
                || proposals.len() > MAX_CARRIED_PROPOSALS
                || proposals.iter().any(Vec::is_empty),
            "a carried commit was refused"
        );
        return;
    };
    check_split(&carried);
    // A raw commit (no proposals) that itself starts like a frame (`ff`) is
    // the one entry a split reads otherwise than it was built: the reader
    // tells the forms apart by that byte, and no MLS message starts with it.
    if proposals.is_empty() && commit.first() == Some(&0xff) {
        return;
    }
    let split = split_carried(&carried).expect("an entry the target built splits");
    assert_eq!(split.proposals, proposals);
    assert_eq!(split.commit, commit);
});

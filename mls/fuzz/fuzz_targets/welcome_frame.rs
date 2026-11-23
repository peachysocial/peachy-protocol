// SPDX-License-Identifier: MIT
//! The padded Welcome frame: what every join reads before OpenMLS sees a
//! byte (`crate::welcome_frame`). docs/mls-core.md §Fuzzing.
//!
//! Input layout: `mode (1) ‖ rest`.
//!
//! - Mode 0: `rest` is read by `unframe_welcome` and
//!   `unframe_welcome_parts`, as a join and a reseat read it.
//! - Any other mode: `rest` is a Welcome the fuzzer chooses, framed to a
//!   length taken from the mode byte, then read back.
//!
//! - No input panics.
//! - Bytes that start with none of the four magics (version 1; 2 with a gap
//!   block; 3 with a proofs block; 4 with both) are refused: a Welcome
//!   arrives in a frame.
//! - A frame is read exactly when its length is non-zero, fits, a version 2
//!   or 4 frame's gap block fits after the Welcome, a version 3 or 4 frame's
//!   proofs block (a 4-byte length, at least a nonce and a tag) fits after
//!   that, and every byte after them is zero; what it reads is the slice the
//!   length names and each block's bytes.
//! - A Welcome framed and read back is the same Welcome; the frame is at
//!   least the padded length asked for and no longer than it needs to be,
//!   and any one bit flipped in its fill is refused.

#![no_main]

use libfuzzer_sys::fuzz_target;
use peachy_mls_core::welcome_frame::{
    frame_welcome, unframe_welcome, unframe_welcome_parts, UnframedWelcome, WELCOME_FRAME_BLOCK,
    WELCOME_FRAME_GAP_KT_MAGIC, WELCOME_FRAME_GAP_MAGIC, WELCOME_FRAME_HEADER_BYTES,
    WELCOME_FRAME_KT_MAGIC, WELCOME_FRAME_MAGIC, WELCOME_GAP_BLOCK_BYTES,
};

/// The smallest proofs block: an AES-256-GCM nonce and tag around nothing.
const PROOFS_SEAL_BYTES: usize = 12 + 16;

/// What `unframe_welcome_parts` should read from `bytes`, written from the
/// layout in the module docs rather than from the reader.
fn expected(bytes: &[u8]) -> Option<UnframedWelcome<'_>> {
    let (rest, with_gap, with_proofs) = [
        (WELCOME_FRAME_MAGIC, false, false),
        (WELCOME_FRAME_GAP_MAGIC, true, false),
        (WELCOME_FRAME_KT_MAGIC, false, true),
        (WELCOME_FRAME_GAP_KT_MAGIC, true, true),
    ]
    .into_iter()
    .find_map(|(magic, gap, proofs)| bytes.strip_prefix(&magic[..]).map(|r| (r, gap, proofs)))?;
    if rest.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    let body = &rest[4..];
    if len == 0 || len > body.len() {
        return None;
    }
    let mut after = &body[len..];
    let gap_block = if with_gap {
        if after.len() < WELCOME_GAP_BLOCK_BYTES {
            return None;
        }
        let block = &after[..WELCOME_GAP_BLOCK_BYTES];
        after = &after[WELCOME_GAP_BLOCK_BYTES..];
        Some(block)
    } else {
        None
    };
    let proofs_block = if with_proofs {
        if after.len() < 4 {
            return None;
        }
        let n = u32::from_be_bytes([after[0], after[1], after[2], after[3]]) as usize;
        after = &after[4..];
        if n < PROOFS_SEAL_BYTES || n > after.len() {
            return None;
        }
        let block = &after[..n];
        after = &after[n..];
        Some(block)
    } else {
        None
    };
    if after.iter().any(|&b| b != 0) {
        return None;
    }
    Some(UnframedWelcome {
        welcome: &body[..len],
        gap_block,
        proofs_block,
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode == 0 {
        let want = expected(rest);
        assert_eq!(unframe_welcome_parts(rest).ok(), want);
        assert_eq!(unframe_welcome(rest).ok(), want.map(|parts| parts.welcome));
        return;
    }
    let padded_len = usize::from(mode) * WELCOME_FRAME_BLOCK / 16;
    let Ok(framed) = frame_welcome(rest, padded_len) else {
        assert!(rest.is_empty(), "a non-empty Welcome was refused a frame");
        return;
    };
    assert!(framed.len() >= padded_len);
    assert_eq!(
        framed.len(),
        padded_len.max(WELCOME_FRAME_HEADER_BYTES + rest.len())
    );
    assert_eq!(unframe_welcome(&framed).ok(), Some(rest));
    let fill_start = WELCOME_FRAME_HEADER_BYTES + rest.len();
    if fill_start < framed.len() {
        let mut flipped = framed.clone();
        let at = fill_start + usize::from(mode) % (framed.len() - fill_start);
        flipped[at] ^= 1 << (mode % 8);
        assert!(unframe_welcome(&flipped).is_err(), "a dirty fill was read");
    }
});

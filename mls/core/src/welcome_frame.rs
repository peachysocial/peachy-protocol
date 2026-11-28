// SPDX-License-Identifier: MIT
//! The padded Welcome frame: a Welcome whose length does not say who made it
//! (docs/delivery.md §The padded Welcome frame).
//!
//! ## What the padding hides, and from whom
//!
//! A Welcome carries the ratchet tree AFTER the commit that made it. The
//! adder's filtered direct path is filled with fresh parent nodes, each with
//! an X-Wing public key of over a kilobyte, while parents elsewhere keep what
//! they had (blank, or longer unmerged-leaf lists). So an unpadded Welcome's
//! length says which part of the tree its adder sits in, and names the adder
//! outright where that part is one leaf: the third device of a DM, the last
//! leaf of an odd-sized group, either side of a reseat. It also says which
//! leaves have committed since they were seated. And the GroupInfo carries
//! the group's own state (`peachy_group_meta`) at its exact size, so the
//! length gives that size to the byte: in a DM, whether a disappearing timer
//! is set and its value, and whether Advanced Chat Privacy is or was on; in a
//! group, the name's length and the number of admins.
//!
//! The server parses the Welcome to check its cleartext KeyPackageRefs, so it
//! reads its length too: the frame's `len` is the raw Welcome's length in the
//! clear, and the encrypted GroupInfo inside carries its own. So the padding that counts is INSIDE the encryption: the
//! GroupInfo carries [`PEACHY_WELCOME_PAD`], zeros sized so the GroupInfo
//! is one length with its tree at a bound read from the tree's shape alone
//! (its width, member count and leaf sizes, every parent counted filled) and
//! the group's state rounded up to 256 bytes ([`crate::commit_padding`]'s
//! `WELCOME_STATE_BLOCK`). The raw Welcome is then one length whichever member
//! makes it and whatever the state holds within its block. A state past a
//! block still shows, by whole blocks
//! (docs/delivery.md §Security considerations). A Welcome from a
//! build before the pad carries none, and shows all of this to the server.
//!
//! The frame's fill rounds that up to the frame's block, for the network.
//!
//! ## The frame
//!
//! ```text
//! raw    = MLSMessage(Welcome)                 starts 00 01 00 03
//! framed = ff 50 57 01 ‖ BE32(len) ‖ welcome ‖ 00…
//! ```
//!
//! A raw RFC 9420 message starts with its protocol version, `00 01`; the
//! frame's magic starts `ff`, which no MLS version byte is, so neither can be
//! read as the other. The zeros fill the frame to the Welcome, its GroupInfo
//! padded (above), plus this header, rounded up to 256 bytes. The server
//! parses the Welcome to check that each of its cleartext KeyPackageRefs
//! names a package the directory handed out, and so also reads its length
//! (above); it carries the frame as it carried the raw bytes.
//!
//! Every Welcome is framed, and a raw Welcome is refused on join
//! ([`unframe_welcome`], called by `Client::join_from_welcome`), after it has
//! spent the key package it is sealed to, as every refused Welcome does.

//! ## The gap block
//!
//! A reseat (`Client::replace_member`) hands a seat back to the device that
//! held it, after its copy fell behind or forked. Envelopes sealed to that
//! device while it could not follow are keyed by epochs it never reached
//! (`crate::envelope` §Keyed by the epoch), so its Welcome carries those
//! epochs' envelope secrets, sealed to the epoch the Welcome opens:
//!
//! ```text
//! framed    = ff 50 57 02 ‖ BE32(len) ‖ welcome ‖ gap block ‖ 00…
//! gap block = nonce(12) ‖ AES-256-GCM(key, count ‖ (BE64(epoch) ‖ secret(32)) × count ‖ 00…) ‖ tag(16)
//! key       = MLS-Exporter("peachy welcome gap v1", group id, 32) of the new epoch
//! ```
//!
//! The block is always [`WELCOME_GAP_BLOCK_BYTES`] long, room for
//! [`WELCOME_GAP_EPOCHS`] epochs, so its length says nothing about how long
//! the device was away. Only the reseated device and the members of the new
//! epoch can open it, and only the epochs that device's seat was held through
//! go in: none from before it was (re)added, so a removed member gets nothing
//! sealed after its removal.
//!
//! `mls/fixtures/welcome-frame.json` pins the bytes, replayed through the
//! fixture door (`kind: "welcome_frame"`) in every binding.
//!
//! ## The proofs block
//!
//! Versions 3 and 4 are versions 1 and 2 with a proofs block before the
//! fill: the key transparency proofs of the tree's leaves, sealed to the new
//! epoch because a proof names its account and the server reads the frame
//! (docs/transparency.md §Proofs in frames):
//!
//! ```text
//! version 3    = ff 50 57 03 ‖ BE32(len) ‖ welcome ‖ proofs block ‖ 00…
//! version 4    = ff 50 57 04 ‖ BE32(len) ‖ welcome ‖ gap block ‖ proofs block ‖ 00…
//! proofs block = BE32(n) ‖ nonce(12) ‖ AES-256-GCM(key, BE32(m) ‖ ProofSet ‖ 00…) ‖ tag(16)
//! key          = MLS-Exporter("peachy welcome kt v1", group id, 32) of the new epoch
//! aad          = "peachy welcome kt v1"
//! ```
//!
//! `n` counts the nonce, ciphertext and tag; `m` the proof set's bytes. The
//! plaintext is zero-filled to a multiple of [`WELCOME_PROOFS_BLOCK`] bytes,
//! at most [`WELCOME_PROOFS_MAX`] (1 MiB, the largest block a writer fills),
//! checked before the block is opened. A longer block, a block that does not
//! open, or a set that does not decode, refuses the frame as malformed; a
//! set that decodes is only evidence, read with bounded work (at most
//! [`WELCOME_PROOFS_MAX_ACCOUNTS`] accounts, and only the pairs that match a
//! leaf of the tree being joined) and checked leaf by leaf
//! (`crate::keytrans`).
//!
//! A writer writes version 3 or 4 only while the in-band gates hold
//! (`crate::keytrans`'s in-band writer: key transparency runs, the
//! `kt.proofs_in_band` flag or the floor is on, and the floor is held or
//! every joiner lists `peachy_kt_proofs`); otherwise version 1 or 2, byte
//! for byte as before. Its block's plaintext is always
//! [`welcome_proofs_blocks`] blocks for the tree the Welcome opens, whatever
//! the set holds (an empty set included), so the frame's length is a
//! function of the member count alone: 16 KiB plus 1 KiB a member, at most
//! 1 MiB. The set is cut by whole accounts to fit, at most
//! [`WELCOME_PROOFS_MAX_ACCOUNTS`] of them.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::error::{Error, Result};

/// Epochs and their envelope secrets, wiped when dropped: what a reseat's
/// gap block carries ([`seal_gap_block`], [`open_gap_block`]).
pub type GapSecrets = crate::secret::Secret<Vec<(u64, [u8; 32])>>;

/// The four bytes a framed Welcome starts with. The first is `0xff`, which a
/// raw MLS message (version `00 01`) never starts with.
pub const WELCOME_FRAME_MAGIC: [u8; 4] = [0xff, 0x50, 0x57, 0x01];

/// The four bytes a framed Welcome that carries a gap block starts with
/// (§The gap block).
pub const WELCOME_FRAME_GAP_MAGIC: [u8; 4] = [0xff, 0x50, 0x57, 0x02];

/// A framed Welcome with a proofs block (§The proofs block): version 1's
/// layout plus the block.
pub const WELCOME_FRAME_KT_MAGIC: [u8; 4] = [0xff, 0x50, 0x57, 0x03];

/// A framed Welcome with a gap block and a proofs block: version 2's layout
/// plus the block.
pub const WELCOME_FRAME_GAP_KT_MAGIC: [u8; 4] = [0xff, 0x50, 0x57, 0x04];

/// The MLS exporter label of a proofs block's key, also its AEAD's
/// associated data. Context: the group id; length: 32.
pub const WELCOME_KT_EXPORTER_LABEL: &str = "peachy welcome kt v1";

/// The block a proofs block's plaintext is zero-filled to a multiple of.
pub const WELCOME_PROOFS_BLOCK: usize = 4096;

/// The longest a proofs block's plaintext may be: what a writer fills the
/// largest group's block to ([`WELCOME_PROOFS_MAX_BLOCKS`] blocks, 1 MiB). A
/// reader refuses a longer block as malformed before it opens it.
pub const WELCOME_PROOFS_MAX: usize = WELCOME_PROOFS_MAX_BLOCKS * WELCOME_PROOFS_BLOCK;

const PROOFS_NONCE_BYTES: usize = 12;
const PROOFS_TAG_BYTES: usize = 16;

/// The blocks every written proofs block has, whatever the group's size.
pub const WELCOME_PROOFS_BASE_BLOCKS: usize = 4;

/// Members a written proofs block has one more block for.
pub const WELCOME_PROOFS_MEMBERS_PER_BLOCK: usize = 4;

/// The most blocks a written proofs block has: 1 MiB of plaintext.
pub const WELCOME_PROOFS_MAX_BLOCKS: usize = 256;

/// The most accounts a written proofs block's set holds: what a joiner
/// verifies at join is bounded by it.
pub const WELCOME_PROOFS_MAX_ACCOUNTS: usize = 128;

/// The blocks a written proofs block's plaintext fills for a tree of
/// `members` occupied leaves (joiners included, blanks not counted).
pub fn welcome_proofs_blocks(members: usize) -> usize {
    WELCOME_PROOFS_MAX_BLOCKS
        .min(WELCOME_PROOFS_BASE_BLOCKS + members / WELCOME_PROOFS_MEMBERS_PER_BLOCK)
}

/// A written proofs block's whole length, its own length prefix included,
/// for a plaintext of `blocks` blocks.
pub fn welcome_proofs_block_len(blocks: usize) -> usize {
    4 + PROOFS_NONCE_BYTES + blocks * WELCOME_PROOFS_BLOCK + PROOFS_TAG_BYTES
}

/// The most epochs a gap block hands back.
pub const WELCOME_GAP_EPOCHS: usize = 32;

/// One epoch in a gap block: the epoch, big-endian, and its secret.
const GAP_ENTRY_BYTES: usize = 8 + 32;

const GAP_NONCE_BYTES: usize = 12;
const GAP_TAG_BYTES: usize = 16;
const GAP_PLAINTEXT_BYTES: usize = 1 + WELCOME_GAP_EPOCHS * GAP_ENTRY_BYTES;

/// A gap block's length, whatever it holds.
pub const WELCOME_GAP_BLOCK_BYTES: usize = GAP_NONCE_BYTES + GAP_PLAINTEXT_BYTES + GAP_TAG_BYTES;

/// The MLS exporter label of a gap block's key. Context: the group id;
/// length: 32.
pub const WELCOME_GAP_EXPORTER_LABEL: &str = "peachy welcome gap v1";

/// The magic and the big-endian length of the Welcome inside.
pub const WELCOME_FRAME_HEADER_BYTES: usize = WELCOME_FRAME_MAGIC.len() + 4;

/// The block a framed Welcome is rounded up to.
pub const WELCOME_FRAME_BLOCK: usize = 256;

/// `welcome` in a frame of `padded_len` bytes, or of the smallest frame that
/// holds it when `padded_len` is less.
pub fn frame_welcome(welcome: &[u8], padded_len: usize) -> Result<Vec<u8>> {
    if welcome.is_empty() {
        return Err(Error::invalid("a Welcome to frame is not empty"));
    }
    let len =
        u32::try_from(welcome.len()).map_err(|_| Error::invalid("a Welcome is under 4 GiB"))?;
    let total = padded_len.max(WELCOME_FRAME_HEADER_BYTES + welcome.len());
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&WELCOME_FRAME_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(welcome);
    out.resize(total, 0);
    Ok(out)
}

/// `welcome` and a sealed `gap_block` ([`seal_gap_block`]) in a version 2
/// frame of `padded_len` bytes, or of the smallest that holds both.
pub fn frame_welcome_with_gap(
    welcome: &[u8],
    gap_block: &[u8],
    padded_len: usize,
) -> Result<Vec<u8>> {
    if gap_block.len() != WELCOME_GAP_BLOCK_BYTES {
        return Err(Error::invalid(
            "a gap block is WELCOME_GAP_BLOCK_BYTES long",
        ));
    }
    let mut out = frame_welcome(welcome, 0)?;
    out[..4].copy_from_slice(&WELCOME_FRAME_GAP_MAGIC);
    out.extend_from_slice(gap_block);
    let total = padded_len.max(out.len());
    out.resize(total, 0);
    Ok(out)
}

/// `welcome`, the sealed `gap_block` if any, and a sealed `proofs_block`
/// ([`seal_proofs_block`], its length prefix included) in a version 3 frame,
/// or 4 with the gap block, of `padded_len` bytes, or of the smallest that
/// holds them.
pub fn frame_welcome_with_proofs(
    welcome: &[u8],
    gap_block: Option<&[u8]>,
    proofs_block: &[u8],
    padded_len: usize,
) -> Result<Vec<u8>> {
    let n = proofs_block
        .first_chunk::<4>()
        .and_then(|n| usize::try_from(u32::from_be_bytes(*n)).ok());
    if n != Some(proofs_block.len().saturating_sub(4))
        || proofs_block.len() < 4 + PROOFS_NONCE_BYTES + PROOFS_TAG_BYTES
    {
        return Err(Error::invalid(
            "a proofs block is its sealed length and its seal",
        ));
    }
    let mut out = frame_welcome(welcome, 0)?;
    match gap_block {
        Some(gap_block) => {
            if gap_block.len() != WELCOME_GAP_BLOCK_BYTES {
                return Err(Error::invalid(
                    "a gap block is WELCOME_GAP_BLOCK_BYTES long",
                ));
            }
            out[..4].copy_from_slice(&WELCOME_FRAME_GAP_KT_MAGIC);
            out.extend_from_slice(gap_block);
        }
        None => out[..4].copy_from_slice(&WELCOME_FRAME_KT_MAGIC),
    }
    out.extend_from_slice(proofs_block);
    let total = padded_len.max(out.len());
    out.resize(total, 0);
    Ok(out)
}

/// What a frame holds: the Welcome, the sealed gap block of a version 2 or 4
/// frame, and the sealed proofs block of a version 3 or 4 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnframedWelcome<'a> {
    /// The MLS Welcome.
    pub welcome: &'a [u8],
    /// The sealed gap block, in a version 2 or 4 frame (§The gap block).
    pub gap_block: Option<&'a [u8]>,
    /// The sealed proofs block (nonce, ciphertext and tag, without its
    /// length), in a version 3 or 4 frame (§The proofs block).
    pub proofs_block: Option<&'a [u8]>,
}

/// The Welcome in `bytes`, the inside of a frame. Anything that is not a
/// frame (a raw Welcome among it), a frame whose length runs past its end,
/// and one whose fill is not all zeros are refused.
pub fn unframe_welcome(bytes: &[u8]) -> Result<&[u8]> {
    unframe_welcome_parts(bytes).map(|parts| parts.welcome)
}

/// The frame's version from its magic: (carries a gap block, carries a
/// proofs block), or `None` for anything that is not a frame.
fn frame_kind(bytes: &[u8]) -> Option<(&[u8], bool, bool)> {
    [
        (WELCOME_FRAME_MAGIC, false, false),
        (WELCOME_FRAME_GAP_MAGIC, true, false),
        (WELCOME_FRAME_KT_MAGIC, false, true),
        (WELCOME_FRAME_GAP_KT_MAGIC, true, true),
    ]
    .into_iter()
    .find_map(|(magic, gap, proofs)| {
        bytes
            .strip_prefix(&magic[..])
            .map(|rest| (rest, gap, proofs))
    })
}

/// [`unframe_welcome`], with the gap block a version 2 or 4 frame carries
/// and the proofs block of a version 3 or 4 frame. A frame too short to hold
/// a whole block, or whose proofs block's length runs past its end, is
/// refused.
pub fn unframe_welcome_parts(bytes: &[u8]) -> Result<UnframedWelcome<'_>> {
    let Some((rest, with_gap, with_proofs)) = frame_kind(bytes) else {
        return Err(Error::invalid("a Welcome arrives in a frame"));
    };
    let (len, rest) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| Error::invalid("a Welcome frame ends before its length"))?;
    let len = usize::try_from(u32::from_be_bytes(*len))
        .map_err(|_| Error::invalid("a Welcome frame's length does not fit"))?;
    if len == 0 {
        return Err(Error::invalid("a Welcome frame holds no Welcome"));
    }
    if len > rest.len() {
        return Err(Error::invalid("a Welcome frame's length runs past its end"));
    }
    let (welcome, rest) = rest.split_at(len);
    let (gap_block, rest) = if with_gap {
        let (block, rest) = rest
            .split_at_checked(WELCOME_GAP_BLOCK_BYTES)
            .ok_or_else(|| Error::invalid("a Welcome frame's gap block runs past its end"))?;
        (Some(block), rest)
    } else {
        (None, rest)
    };
    let (proofs_block, fill) = if with_proofs {
        let (n, rest) = rest
            .split_first_chunk::<4>()
            .ok_or_else(|| Error::invalid("a Welcome frame ends before its proofs block"))?;
        let n = usize::try_from(u32::from_be_bytes(*n))
            .map_err(|_| Error::invalid("a proofs block's length does not fit"))?;
        if n < PROOFS_NONCE_BYTES + PROOFS_TAG_BYTES {
            return Err(Error::invalid("a proofs block is shorter than its seal"));
        }
        if n > PROOFS_NONCE_BYTES + WELCOME_PROOFS_MAX + PROOFS_TAG_BYTES {
            return Err(Error::invalid("a proofs block is longer than its bound"));
        }
        let (block, fill) = rest
            .split_at_checked(n)
            .ok_or_else(|| Error::invalid("a Welcome frame's proofs block runs past its end"))?;
        (Some(block), fill)
    } else {
        (None, rest)
    };
    if fill.iter().any(|&b| b != 0) {
        return Err(Error::invalid("a Welcome frame's fill is not zeros"));
    }
    Ok(UnframedWelcome {
        welcome,
        gap_block,
        proofs_block,
    })
}

/// The proof set bytes a proofs block sealed under `key` holds (the new
/// epoch's [`WELCOME_KT_EXPORTER_LABEL`] export). Refused when it does not
/// open, or its length, set length or fill is not what a sealer writes; the
/// set itself is not decoded here.
pub fn open_proofs_block(key: &[u8], block: &[u8]) -> Result<Vec<u8>> {
    let (nonce, sealed) = block
        .split_at_checked(PROOFS_NONCE_BYTES)
        .ok_or_else(|| Error::invalid("a proofs block is shorter than its nonce"))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::invalid("a proofs block's key is 32 bytes"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: WELCOME_KT_EXPORTER_LABEL.as_bytes(),
            },
        )
        .map_err(|_| Error::invalid("a proofs block does not open under this epoch"))?;
    if plaintext.is_empty()
        || !plaintext.len().is_multiple_of(WELCOME_PROOFS_BLOCK)
        || plaintext.len() > WELCOME_PROOFS_MAX
    {
        return Err(Error::invalid("a proofs block is not whole blocks"));
    }
    let (m, rest) = plaintext
        .split_first_chunk::<4>()
        .ok_or_else(|| Error::invalid("a proofs block is empty"))?;
    let m = usize::try_from(u32::from_be_bytes(*m))
        .map_err(|_| Error::invalid("a proof set's length does not fit"))?;
    let (set, fill) = rest
        .split_at_checked(m)
        .ok_or_else(|| Error::invalid("a proof set runs past its block"))?;
    if fill.iter().any(|&b| b != 0) {
        return Err(Error::invalid("a proofs block's fill is not zeros"));
    }
    Ok(set.to_vec())
}

/// A proofs block holding `set`, sealed under `key` with `nonce`, length
/// prefix included, its plaintext filled to the next whole block: what a
/// version 3 or 4 frame carries after the Welcome (and gap block). For
/// fixtures and tests; a writer fills to a length the member count sets
/// ([`seal_proofs_block`]).
pub fn seal_proofs_block_with_nonce(key: &[u8], set: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
    let padded = (4 + set.len()).div_ceil(WELCOME_PROOFS_BLOCK) * WELCOME_PROOFS_BLOCK;
    seal_proofs_block_to_with_nonce(key, set, padded, nonce)
}

/// What a writer seals: `set` under `key` with a fresh random nonce, its
/// plaintext filled to `plaintext_len` bytes (whole blocks, room for the
/// set), whatever the set holds.
pub fn seal_proofs_block(key: &[u8], set: &[u8], plaintext_len: usize) -> Result<Vec<u8>> {
    let mut nonce = [0u8; PROOFS_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|err| {
        Error::invalid(format!("no randomness for a proofs block's nonce: {err}"))
    })?;
    seal_proofs_block_to_with_nonce(key, set, plaintext_len, &nonce)
}

/// [`seal_proofs_block`] under a given nonce: for fixtures, never for a send.
pub fn seal_proofs_block_to_with_nonce(
    key: &[u8],
    set: &[u8],
    plaintext_len: usize,
    nonce: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != PROOFS_NONCE_BYTES {
        return Err(Error::invalid("a proofs block's nonce is 12 bytes"));
    }
    if plaintext_len == 0
        || !plaintext_len.is_multiple_of(WELCOME_PROOFS_BLOCK)
        || plaintext_len > WELCOME_PROOFS_MAX
    {
        return Err(Error::invalid(
            "a proofs block is whole blocks, within its bound",
        ));
    }
    if 4 + set.len() > plaintext_len {
        return Err(Error::invalid("a proof set past its proofs block"));
    }
    let m = u32::try_from(set.len()).map_err(|_| Error::invalid("a proof set too long"))?;
    let mut plaintext = Vec::with_capacity(plaintext_len);
    plaintext.extend_from_slice(&m.to_be_bytes());
    plaintext.extend_from_slice(set);
    plaintext.resize(plaintext_len, 0);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::invalid("a proofs block's key is 32 bytes"))?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &plaintext[..],
                aad: WELCOME_KT_EXPORTER_LABEL.as_bytes(),
            },
        )
        .map_err(|_| Error::invalid("a proofs block did not seal"))?;
    let n = u32::try_from(PROOFS_NONCE_BYTES + sealed.len())
        .map_err(|_| Error::invalid("a proofs block too long"))?;
    let mut block = Vec::with_capacity(4 + PROOFS_NONCE_BYTES + sealed.len());
    block.extend_from_slice(&n.to_be_bytes());
    block.extend_from_slice(nonce);
    block.extend_from_slice(&sealed);
    Ok(block)
}

/// The bytes a refused frame would hand a join as its Welcome: the region its
/// length names when the header is whole and the length fits, and otherwise
/// all of `bytes` (a raw Welcome sent without a frame). Not a Welcome until
/// it parses as one. A join refuses whatever [`unframe_welcome_parts`]
/// refuses, and spends the key package these bytes are sealed to first
/// (`Client::join_from_welcome`).
pub(crate) fn welcome_in_refused_frame(bytes: &[u8]) -> &[u8] {
    let Some((rest, _, _)) = frame_kind(bytes) else {
        return bytes;
    };
    rest.split_first_chunk::<4>()
        .and_then(|(len, rest)| {
            let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
            rest.get(..len)
        })
        .unwrap_or(bytes)
}

/// Seal `gap` (epochs and their envelope secrets, at most
/// [`WELCOME_GAP_EPOCHS`]) under `key`, the new epoch's
/// [`WELCOME_GAP_EXPORTER_LABEL`] export: a block of
/// [`WELCOME_GAP_BLOCK_BYTES`] whatever it holds.
pub fn seal_gap_block(key: &[u8], gap: &[(u64, [u8; 32])]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; GAP_NONCE_BYTES];
    getrandom::fill(&mut nonce)
        .map_err(|err| Error::invalid(format!("no randomness for a gap block's nonce: {err}")))?;
    seal_gap_block_with_nonce(key, gap, &nonce)
}

/// [`seal_gap_block`] under a given nonce: for fixtures, never for a send.
pub fn seal_gap_block_with_nonce(
    key: &[u8],
    gap: &[(u64, [u8; 32])],
    nonce: &[u8],
) -> Result<Vec<u8>> {
    let count = u8::try_from(gap.len())
        .ok()
        .filter(|count| usize::from(*count) <= WELCOME_GAP_EPOCHS)
        .ok_or_else(|| Error::invalid("a gap block holds at most WELCOME_GAP_EPOCHS epochs"))?;
    if nonce.len() != GAP_NONCE_BYTES {
        return Err(Error::invalid("a gap block's nonce is 12 bytes"));
    }
    // Sized once and wiped when dropped: it holds every secret in the gap.
    let mut plaintext = zeroize::Zeroizing::new(Vec::with_capacity(GAP_PLAINTEXT_BYTES));
    plaintext.push(count);
    for (epoch, secret) in gap {
        plaintext.extend_from_slice(&epoch.to_be_bytes());
        plaintext.extend_from_slice(secret);
    }
    plaintext.resize(GAP_PLAINTEXT_BYTES, 0);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::invalid("a gap block's key is 32 bytes"))?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &plaintext[..],
                aad: WELCOME_GAP_EXPORTER_LABEL.as_bytes(),
            },
        )
        .map_err(|_| Error::invalid("a gap block did not seal"))?;
    let mut block = Vec::with_capacity(WELCOME_GAP_BLOCK_BYTES);
    block.extend_from_slice(nonce);
    block.extend_from_slice(&sealed);
    Ok(block)
}

/// The epochs and secrets in a gap block sealed under `key`. Refused when it
/// does not open, or its count or fill is not what a sealer writes.
pub fn open_gap_block(key: &[u8], block: &[u8]) -> Result<GapSecrets> {
    if block.len() != WELCOME_GAP_BLOCK_BYTES {
        return Err(Error::invalid(
            "a gap block is WELCOME_GAP_BLOCK_BYTES long",
        ));
    }
    let (nonce, sealed) = block.split_at(GAP_NONCE_BYTES);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::invalid("a gap block's key is 32 bytes"))?;
    let plaintext = zeroize::Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: WELCOME_GAP_EXPORTER_LABEL.as_bytes(),
                },
            )
            .map_err(|_| Error::invalid("a gap block does not open under this epoch"))?,
    );
    let (&count, entries) = plaintext
        .split_first()
        .ok_or_else(|| Error::invalid("a gap block is empty"))?;
    let count = usize::from(count);
    if count > WELCOME_GAP_EPOCHS {
        return Err(Error::invalid("a gap block names too many epochs"));
    }
    let (listed, fill) = entries.split_at(count * GAP_ENTRY_BYTES);
    if fill.iter().any(|&b| b != 0) {
        return Err(Error::invalid("a gap block's fill is not zeros"));
    }
    // Sized before the first push, so no reallocation leaves a copy behind.
    let mut gap = GapSecrets::new(Vec::with_capacity(count));
    for entry in listed.as_chunks::<GAP_ENTRY_BYTES>().0 {
        let (epoch, secret) = entry.split_at(8);
        if let (Ok(epoch), Ok(secret)) = (<[u8; 8]>::try_from(epoch), <[u8; 32]>::try_from(secret))
        {
            gap.push((u64::from_be_bytes(epoch), secret));
        }
    }
    Ok(gap)
}

/// A frame's whole length for a Welcome whose largest candidate is
/// `largest_welcome` bytes: the header added, then up to the block.
pub(crate) fn framed_len(largest_welcome: usize) -> usize {
    (WELCOME_FRAME_HEADER_BYTES + largest_welcome).div_ceil(WELCOME_FRAME_BLOCK)
        * WELCOME_FRAME_BLOCK
}

/// [`framed_len`] for a version 2 frame: its gap block counted too.
pub(crate) fn framed_len_with_gap(largest_welcome: usize) -> usize {
    framed_len(largest_welcome + WELCOME_GAP_BLOCK_BYTES)
}

// ---- The GroupInfo's pad -----------------------------------------------------

/// `peachy_welcome_pad`: the GroupInfo extension every Welcome this core
/// writes carries, its body all zeros, sized so the GroupInfo is one length
/// whichever member adds and whatever the group's state holds within its
/// 256-byte block (`crate::commit_padding`'s `WELCOME_STATE_BLOCK`,
/// docs/delivery.md §The padded Welcome frame). In RFC 9420's
/// private-use range, in the GroupInfo only, never in the GroupContext; a
/// build that does not know it reads it as an unknown GroupInfo extension
/// and ignores it, as OpenMLS does on every build that can still connect.
/// No leaf lists it.
pub const PEACHY_WELCOME_PAD: u16 = 0xF1B4;

/// `peachy_welcome_pad_split`: the second part of a [`PEACHY_WELCOME_PAD`]
/// due at 16,388 or 16,389 bytes, lengths no single extension has (its
/// body's length prefix steps from two bytes to four at 16,384). Its body is
/// 64 zeros, beside a pad 68 bytes shorter. In the GroupInfo only, like the
/// pad, and read by a build without it as an unknown GroupInfo extension. No
/// leaf lists it.
pub const PEACHY_WELCOME_PAD_SPLIT: u16 = 0xF1B8;

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    const RAW: &[u8] = &[0x00, 0x01, 0x00, 0x03, 0xaa, 0xbb];

    #[test]
    fn the_magic_cannot_start_a_raw_welcome() {
        assert_ne!(WELCOME_FRAME_MAGIC[0], RAW[0]);
        assert!(unframe_welcome(RAW).is_err(), "a raw Welcome is refused");
    }

    #[test]
    fn a_frame_round_trips_at_its_target() {
        let framed = frame_welcome(RAW, 256).unwrap();
        assert_eq!(framed.len(), 256);
        assert_eq!(&framed[..4], &WELCOME_FRAME_MAGIC);
        assert_eq!(&framed[4..8], &[0, 0, 0, 6]);
        assert_eq!(unframe_welcome(&framed).unwrap(), RAW);
        // A target below what the Welcome needs gives the smallest frame.
        let tight = frame_welcome(RAW, 0).unwrap();
        assert_eq!(tight.len(), WELCOME_FRAME_HEADER_BYTES + RAW.len());
        assert_eq!(unframe_welcome(&tight).unwrap(), RAW);
    }

    #[test]
    fn a_bad_frame_is_refused() {
        let mut framed = frame_welcome(RAW, 64).unwrap();
        framed[40] = 1;
        assert!(unframe_welcome(&framed).is_err());
        let mut long = frame_welcome(RAW, 64).unwrap();
        long[7] = 0xff;
        assert!(unframe_welcome(&long).is_err());
        assert!(unframe_welcome(&WELCOME_FRAME_MAGIC).is_err());
        assert!(unframe_welcome(&[0xff, 0x50, 0x57, 0x01, 0, 0, 0, 0]).is_err());
        assert!(frame_welcome(&[], 256).is_err());
    }

    #[test]
    fn a_gap_frame_round_trips_and_its_block_opens_only_under_its_key() {
        let key = [7u8; 32];
        let gap = vec![(4u64, [1u8; 32]), (5u64, [2u8; 32])];
        let block = seal_gap_block(&key, &gap).unwrap();
        assert_eq!(block.len(), WELCOME_GAP_BLOCK_BYTES);
        assert_eq!(
            seal_gap_block(&key, &[]).unwrap().len(),
            WELCOME_GAP_BLOCK_BYTES
        );
        let framed = frame_welcome_with_gap(RAW, &block, 2048).unwrap();
        assert_eq!(framed.len(), 2048);
        assert_eq!(&framed[..4], &WELCOME_FRAME_GAP_MAGIC);
        let parts = unframe_welcome_parts(&framed).unwrap();
        assert_eq!(parts.welcome, RAW);
        assert_eq!(parts.gap_block, Some(block.as_slice()));
        assert_eq!(unframe_welcome(&framed).unwrap(), RAW);
        assert_eq!(*open_gap_block(&key, &block).unwrap(), gap);
        assert!(open_gap_block(&[8u8; 32], &block).is_err());
        // Cut short of a whole block: refused.
        let short = &framed[..WELCOME_FRAME_HEADER_BYTES + RAW.len() + 10];
        assert!(unframe_welcome_parts(short).is_err());
        // A version 1 frame carries none.
        let v1 = frame_welcome(RAW, 256).unwrap();
        assert_eq!(unframe_welcome_parts(&v1).unwrap().gap_block, None);
        let too_many = vec![(1u64, [0u8; 32]); WELCOME_GAP_EPOCHS + 1];
        assert!(seal_gap_block(&key, &too_many).is_err());
    }

    /// Versions 3 and 4: the proofs block is found after the Welcome (and
    /// the gap block), opens only under its key, and a frame whose block is
    /// cut short or followed by anything but zeros is refused.
    #[test]
    fn proofs_frames_carry_a_sealed_set() {
        let key = [9u8; 32];
        let set = vec![0, 0, 0, 1, 1, 0, 0];
        let block = seal_proofs_block_with_nonce(&key, &set, &[3; 12]).unwrap();
        assert_eq!(block.len(), 4 + 12 + WELCOME_PROOFS_BLOCK + 16);
        let mut v3 = WELCOME_FRAME_KT_MAGIC.to_vec();
        v3.extend_from_slice(&(RAW.len() as u32).to_be_bytes());
        v3.extend_from_slice(RAW);
        v3.extend_from_slice(&block);
        v3.resize(
            v3.len().div_ceil(WELCOME_FRAME_BLOCK) * WELCOME_FRAME_BLOCK,
            0,
        );
        let parts = unframe_welcome_parts(&v3).unwrap();
        assert_eq!(parts.welcome, RAW);
        assert_eq!(parts.gap_block, None);
        let sealed = parts.proofs_block.unwrap();
        assert_eq!(sealed, &block[4..]);
        assert_eq!(open_proofs_block(&key, sealed).unwrap(), set);
        assert!(open_proofs_block(&[8u8; 32], sealed).is_err());
        assert_eq!(welcome_in_refused_frame(&v3), RAW);

        let gap = seal_gap_block(&key, &[(1, [1; 32])]).unwrap();
        let mut v4 = WELCOME_FRAME_GAP_KT_MAGIC.to_vec();
        v4.extend_from_slice(&(RAW.len() as u32).to_be_bytes());
        v4.extend_from_slice(RAW);
        v4.extend_from_slice(&gap);
        v4.extend_from_slice(&block);
        v4.extend_from_slice(&[0; 7]);
        let parts = unframe_welcome_parts(&v4).unwrap();
        assert_eq!(parts.gap_block, Some(gap.as_slice()));
        assert_eq!(parts.proofs_block, Some(&block[4..]));

        // Cut inside the block, and a block length running past the end.
        assert!(unframe_welcome_parts(&v4[..v4.len() - 20]).is_err());
        let mut long = v3.clone();
        let at = 8 + RAW.len();
        long[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(unframe_welcome_parts(&long).is_err());
        // A non-zero byte after the block.
        let mut dirty = v3.clone();
        let last = dirty.len() - 1;
        dirty[last] = 1;
        assert!(unframe_welcome_parts(&dirty).is_err());
        // Old frames read exactly as before.
        let v1 = frame_welcome(RAW, 256).unwrap();
        assert_eq!(unframe_welcome_parts(&v1).unwrap().proofs_block, None);
    }

    #[test]
    fn framed_lengths_are_whole_blocks() {
        assert_eq!(framed_len(1), 256);
        assert_eq!(framed_len(248), 256);
        assert_eq!(framed_len(249), 512);
    }
}

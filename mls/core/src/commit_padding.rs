// SPDX-License-Identifier: MIT
//! Every commit a member could make is ONE length on the wire, whoever makes
//! it (docs/sealed-messages.md §Size-hiding padding).
//!
//! ## The leak this closes
//!
//! A commit's UpdatePath (RFC 9420 §7.6) holds one HPKE public key per node of
//! the committer's filtered direct path and one HPKE ciphertext per node in the
//! resolution of each copath child. With X-Wing each of those is over a
//! kilobyte, so the path's size depends on WHERE in the tree its committer
//! sits: in a 3-leaf tree leaf 2's sibling is blank and its path is a node
//! shorter than leaf 0's or leaf 1's. The server knows every leaf's position
//! (it saw each Welcome go to a device, in order, and every departure as a
//! shorter recipient list), so a length class it can tell apart is a device it
//! can name. Neither the 256-byte message block nor the envelope's bucket
//! (at most 12%) hides a step of a kilobyte.
//!
//! ## What a commit is padded to
//!
//! The target is computed from what every member holds alike: the public tree
//! as the commit's proposals leave it, and the proposals themselves. It is an
//! UpdatePath no surviving member's could exceed, set by the tree's width and
//! how many members it holds: the largest of their leaf nodes as a commit
//! would re-sign it, one public key per level of the tree, and one ciphertext
//! per member but one, this commit's joiners left out. No member's path is
//! longer: it has at most one node per level, and seals at most one
//! ciphertext per other member, since every other member sits under exactly
//! one of its copath children and a non-blank parent in that child's
//! resolution stands for at least one member below it. That, plus the
//! proposals and the fixed authentication bytes, rounded up to the 256-byte
//! message block, is the target.
//!
//! It is not the largest path any member could send from this tree, though
//! that would cost less. That figure depends on where the tree's blanks and
//! filled parents lie, so after a removal it says where the removed device
//! sat; and the founder's device sits at leaf 0
//! (docs/delivery.md §Founding a conversation), so it would say
//! whether that device was the founder's. The width and the member count say
//! nothing of where anybody sits.
//!
//! The commit's own ciphertext is padded to exactly the target, through
//! RFC 9420 §6.3.1's `padding` field (OpenMLS's `padding_size`, which pads up
//! to a multiple: a modulus equal to the target pads every candidate
//! committer's commit to the target itself).
//!
//! The proposals are counted as at least a change of the group's own state:
//! the state as every member holds it now, plus [`STATE_CHANGE_ROOM`]. So a
//! rotation, a renewal (one that grows the leaf aside, below) and a small
//! state change (the disappearing timer, Advanced Chat Privacy) are one
//! length; in a direct chat, whose name and
//! admins never change, a state commit the server could tell apart would say
//! that the timer had just been switched. The cost is the state's size on
//! every commit, about one block in a direct chat.
//!
//! So a commit's length depends on the tree's width, its member count, its
//! largest leaf and what the commit carries, never on which member made it or
//! where any member sits. Past 1,024 members it is read off the tree's
//! shape instead ([`Tree::largest_real_path`], [`wide_ladder_step`]), and
//! earlier commits set that shape, so there a commit's length can say,
//! coarsely, where earlier committers sat. Receivers need nothing: the padding is the zeros
//! every MLS receiver already checks and strips (see
//! [`crate::group::APPLICATION_PADDING_BLOCK`]), so a build without this
//! opens a padded commit unchanged.
//!
//! **The cost** is the founder's commit in a tree just founded, paid by every
//! member for as long as the group lasts: her path crosses every level and
//! seals to every other member, so its path is the target's, plus the
//! state-change room below. `mls/core/tests/commit_sizes.rs` prints a
//! rotation's size in a group-id envelope: 4,736 bytes in a 2-leaf group,
//! 7,296 in 3, 8,320 in 4, 10,880 in 5, 13,184 in 7 and 16,770 in 9.
//! Unpadded, a better-placed member would send less (leaf 2 of a 3-leaf
//! group 4,736, leaf 6 of a 7-leaf group 8,320), and less again once commits fill parents: a filled
//! parent takes one ciphertext (1,172 bytes) in place of one for each member
//! below it. Commits are rare next to messages: adds, removals, renames and
//! a leaf rotation every 250 frames or 7 days, or in a two-person group on
//! the round trip, at most every ten minutes per device.
//!
//! **The bound, not the exact figure.** The target sits above the
//! worst-placed member's real commit by whatever filled parents spare that
//! member; it is never below it, which is the only property the padding
//! needs. Each leaf is counted as a commit would re-sign it: its size in the
//! tree less its leaf-node source, plus a commit source's, and with the
//! stamp-key leaf extension whether or not it carries one yet, so
//! the first renewal of a leaf seated from a key package, which adds it, is
//! the length of any other. The one input
//! that is not the tree's is a renewal that brings this device a larger
//! credential or capability list than its leaf now carries
//! ([`CommitPlan::own_leaf_growth`]). That growth is a fact about what the
//! commit carries, like a rename's new name, so it is added to the
//! target whoever renews: were it added only where the renewer's own leaf is
//! the largest, the length would say whose leaf that is. Counted for all, it
//! costs at most one extra block, on renewals only.

use openmls::messages::group_info::GroupInfo;
use openmls::prelude::{Extension, LeafNodeIndex, MlsGroup, RatchetTreeIn, UnknownExtension};
use tls_codec::{Serialize as _, Size as _};

use crate::error::{Error, Result};
use crate::group::APPLICATION_PADDING_BLOCK;

/// X-Wing's encapsulation (`kem_output`) for [`crate::group::PEACHY_CIPHERSUITE`]:
/// an ML-KEM-768 ciphertext (1088) and an X25519 share (32).
const KEM_OUTPUT_BYTES: usize = 1120;
/// The secret an UpdatePath node carries: `PathSecret` (`opaque<V>` of the
/// suite's hash length, 32), under the AEAD's 16-byte tag.
const SEALED_PATH_NODE_BYTES: usize = 1 + 32 + 16;
/// `FramedContentAuthData` for a commit: an Ed25519 signature (`<V>`, 64)
/// and the confirmation tag (`<V>`, the suite's 32-byte MAC).
const COMMIT_AUTH_BYTES: usize = (1 + 64) + (1 + 32);
/// The AEAD tag OpenMLS counts in before it pads (`mac_length`).
const AEAD_TAG_BYTES: usize = 16;
/// How much a change of the group's own state may grow it and still be the
/// length of a rotation: room for a disappearing timer (`,"dis":2419200`,
/// 14 bytes) or Advanced Chat Privacy (`,"acp":true`, 11), with margin. A
/// change that grows the state by more (a long new name, more admins) shows
/// its growth to the block. Growth is of the extensions' encodings, their
/// own length prefixes included; the vector's prefix is counted on top.
const STATE_CHANGE_ROOM: usize = 64;

/// The stamp-key leaf extension: its type, and the 32-byte key
/// under a one-byte length. Counted on every leaf that lacks it.
const STAMP_KEY_EXTENSION_BYTES: usize = 2 + 1 + 32;

/// What a commit about to be built changes, as far as its size goes.
#[derive(Debug, Default, Clone)]
pub(crate) struct CommitPlan {
    /// The leaves it removes.
    pub removes: Vec<u32>,
    /// How many it adds (each takes the leftmost blank leaf).
    pub adds: usize,
    /// The serialized length of its inline proposals, each counted as a
    /// `ProposalOrRef` (type byte, proposal type, body).
    pub proposals_len: usize,
    /// How much larger this device's own new leaf is than the one it holds:
    /// a renewal's credential and capabilities. Zero for every other commit.
    /// Added to the largest leaf's figure whoever renews, so the target does
    /// not depend on which leaf renews.
    pub own_leaf_growth: usize,
}

impl CommitPlan {
    /// One inline `ProposalOrRef` whose proposal body is `body_len` bytes.
    pub(crate) fn inline_proposal(body_len: usize) -> usize {
        1 + 2 + body_len
    }

    /// One `ProposalOrRef` naming a proposal by its reference: the type byte
    /// and the `ProposalRef` (`opaque<V>` of the suite's 32-byte hash).
    pub(crate) fn proposal_by_reference() -> usize {
        1 + 1 + 32
    }
}

/// The MLS variable-length integer's size for `n` (RFC 9420 §2.1.2).
fn varint_len(n: usize) -> usize {
    if n < 1 << 6 {
        1
    } else if n < 1 << 14 {
        2
    } else {
        4
    }
}

/// An `opaque<V>` / vector of `n` bytes, with its length prefix.
fn vl(n: usize) -> usize {
    varint_len(n) + n
}

#[derive(Debug, Clone)]
enum Shape {
    /// `len` is the `LeafNode`'s encoding; `source` the part of it that is
    /// its `leaf_node_source`, which a commit's path re-signs as `commit`.
    Leaf {
        len: usize,
        source: usize,
        joiner: bool,
    },
    /// `fixed` is the `ParentNode`'s encoding without its unmerged-leaf list
    /// (`encryption_key<V>`, `parent_hash<V>`).
    Parent { fixed: usize, unmerged: Vec<u32> },
}

impl Shape {
    /// The node's length in a `ratchet_tree`: `optional<Node>`'s presence
    /// byte, the node type, the node.
    fn encoded_len(&self) -> usize {
        match self {
            Self::Leaf { len, .. } => 2 + len,
            Self::Parent { fixed, unmerged } => 2 + fixed + vl(4 * unmerged.len()),
        }
    }
}

/// The public tree, by node index (RFC 9420 Appendix C's array layout), with
/// only what a path's size, and the tree's own size, depend on.
#[derive(Clone)]
struct Tree {
    nodes: Vec<Option<Shape>>,
    leaves: u32,
}

/// RFC 9420 Appendix C.
fn level(x: u32) -> u32 {
    x.trailing_ones()
}

fn root(leaves: u32) -> u32 {
    leaves - 1
}

fn parent(x: u32) -> u32 {
    let k = level(x);
    let b = (x >> (k + 1)) & 1;
    (x | (1 << k)) ^ (b << (k + 1))
}

#[cfg(test)]
fn left(x: u32) -> u32 {
    let k = level(x);
    x ^ (1 << (k - 1))
}

#[cfg(test)]
fn right(x: u32) -> u32 {
    let k = level(x);
    x ^ (3 << (k - 1))
}

#[cfg(test)]
fn sibling(x: u32) -> u32 {
    let p = parent(x);
    if x < p {
        right(p)
    } else {
        left(p)
    }
}

fn direct_path(mut x: u32, leaves: u32) -> Vec<u32> {
    let r = root(leaves);
    let mut out = Vec::new();
    while x != r {
        x = parent(x);
        out.push(x);
    }
    out
}

#[cfg(test)]
fn copath(x: u32, leaves: u32) -> Vec<u32> {
    let r = root(leaves);
    if x == r {
        return Vec::new();
    }
    let mut chain = vec![x];
    chain.extend(direct_path(x, leaves));
    chain.pop();
    chain.into_iter().map(sibling).collect()
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| Error::Mls("the ratchet tree ended early".into()))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn varint(&mut self) -> Result<usize> {
        let first = self.u8()?;
        let rest = match first >> 6 {
            0 => 0,
            1 => 1,
            2 => 3,
            _ => return Err(Error::Mls("a ratchet tree length is malformed".into())),
        };
        let mut n = usize::from(first & 0x3f);
        for byte in self.take(rest)? {
            n = (n << 8) | usize::from(*byte);
        }
        Ok(n)
    }

    fn opaque(&mut self) -> Result<&'a [u8]> {
        let n = self.varint()?;
        self.take(n)
    }
}

impl Tree {
    /// Read the group's current public tree. Leaves are measured through
    /// OpenMLS's own `LeafNode` encoding; a parent's unmerged leaves are read
    /// off its encoding (`encryption_key<V>`, `parent_hash<V>`,
    /// `uint32 unmerged_leaves<V>`).
    fn of(group: &MlsGroup) -> Result<Self> {
        let leaf_at = |node_index: usize| {
            u32::try_from(node_index / 2)
                .ok()
                .and_then(|leaf| group.public_group().leaf(LeafNodeIndex::new(leaf)))
        };
        let source_of = |node_index: usize| -> usize {
            leaf_at(node_index).map_or(0, |leaf| leaf.leaf_node_source().tls_serialized_len())
        };
        // The room a leaf that does not carry the stamp key yet takes once
        // it does.
        let stamp_key_room = |node_index: usize| -> usize {
            let carries = leaf_at(node_index).is_some_and(|leaf| {
                leaf.extensions().iter().any(|extension| {
                    matches!(extension, Extension::Unknown(code, _)
                        if *code == crate::stamps::PEACHY_STAMP_KEY)
                })
            });
            if carries {
                0
            } else {
                STAMP_KEY_EXTENSION_BYTES
            }
        };
        let exported = group.export_ratchet_tree();
        let bytes = exported
            .tls_serialize_detached()
            .map_err(|err| Error::Mls(format!("could not encode the ratchet tree: {err}")))?;
        let leaf_lens: Vec<usize> = RatchetTreeIn::from(exported)
            .leaves()
            .map(|leaf| leaf.tls_serialized_len())
            .collect();
        let mut leaf_lens = leaf_lens.into_iter();
        let mut reader = Reader {
            bytes: &bytes,
            at: 0,
        };
        let total = reader.varint()?;
        let end = reader.at + total;
        let mut nodes = Vec::new();
        while reader.at < end {
            match reader.u8()? {
                0 => nodes.push(None),
                1 => match reader.u8()? {
                    1 => {
                        let len = leaf_lens
                            .next()
                            .ok_or_else(|| Error::Mls("a leaf the tree did not list".into()))?;
                        reader.take(len)?;
                        let source = source_of(nodes.len());
                        nodes.push(Some(Shape::Leaf {
                            len: len + stamp_key_room(nodes.len()),
                            source,
                            joiner: false,
                        }));
                    }
                    2 => {
                        let start = reader.at;
                        reader.opaque()?;
                        reader.opaque()?;
                        let fixed = reader.at - start;
                        let list = reader.opaque()?;
                        let unmerged = list
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|c| u32::from_be_bytes(*c))
                            .collect();
                        nodes.push(Some(Shape::Parent { fixed, unmerged }));
                    }
                    _ => return Err(Error::Mls("a ratchet tree node type is unknown".into())),
                },
                _ => return Err(Error::Mls("a ratchet tree option is malformed".into())),
            }
        }
        let mut leaves = 1u32;
        while ((2 * leaves - 1) as usize) < nodes.len() {
            leaves *= 2;
        }
        nodes.resize((2 * leaves - 1) as usize, None);
        Ok(Self { nodes, leaves })
    }

    fn leaf(&self, i: u32) -> Option<&Shape> {
        self.nodes.get((2 * i) as usize).and_then(Option::as_ref)
    }

    fn resize(&mut self, leaves: u32) {
        self.leaves = leaves;
        self.nodes.resize((2 * leaves - 1) as usize, None);
    }

    /// Apply a commit's removes and adds the way RFC 9420 §12.3 orders them
    /// (and OpenMLS's `apply_proposals` does): blank each removed leaf and its
    /// direct path; put each joiner in the leftmost blank leaf, growing the
    /// tree when there is none, and list it as unmerged on every non-blank
    /// parent above it; then truncate.
    fn apply(&mut self, plan: &CommitPlan) {
        for &removed in &plan.removes {
            if removed >= self.leaves {
                continue;
            }
            self.nodes[(2 * removed) as usize] = None;
            for p in direct_path(2 * removed, self.leaves) {
                self.nodes[p as usize] = None;
            }
        }
        for _ in 0..plan.adds {
            let free = (0..self.leaves)
                .find(|&i| self.leaf(i).is_none())
                .unwrap_or(self.leaves);
            while free >= self.leaves {
                self.resize(self.leaves * 2);
            }
            self.nodes[(2 * free) as usize] = Some(Shape::Leaf {
                // A joiner's leaf is the same whoever adds it: the Welcome
                // bound adds the joiners' leaves as they are.
                len: 0,
                source: 0,
                joiner: true,
            });
            for p in direct_path(2 * free, self.leaves) {
                if let Some(Shape::Parent { unmerged, .. }) = &mut self.nodes[p as usize] {
                    unmerged.push(free);
                }
            }
        }
        while self.leaves > 1 {
            let rightmost = (0..self.leaves).rev().find(|&i| self.leaf(i).is_some());
            match rightmost {
                Some(r) if r < self.leaves / 2 => self.resize(self.leaves / 2),
                _ => break,
            }
        }
    }

    /// The largest UpdatePath, as its new leaf plus its `nodes<V>`, that any
    /// member could send in this tree, from the tree's width and its members
    /// alone. `public_key` is one node's encoded HPKE public key (`<V>`,
    /// prefix included).
    ///
    /// A path has a node per non-blank copath child, at most one per level
    /// of the tree, and seals one ciphertext per member of each child's
    /// resolution that is not a joiner. Every other member sits under exactly
    /// one copath child, and a non-blank parent in a resolution stands for at
    /// least one member under it that is not unmerged, so a path seals at
    /// most one ciphertext per member less the committer and the joiners.
    /// The bound counts all of those levels and ciphertexts, whatever blanks
    /// and filled parents the tree holds, and the largest leaf as it would be
    /// re-signed as a commit's: so it tells nothing of where a member sits,
    /// nor of who committed before.
    fn largest_path(&self, public_key: usize) -> usize {
        let ciphertext = vl(KEM_OUTPUT_BYTES) + vl(SEALED_PATH_NODE_BYTES);
        let mut leaf = 0;
        let mut members = 0usize;
        for i in 0..self.leaves {
            if let Some(Shape::Leaf {
                len,
                source,
                joiner: false,
            }) = self.leaf(i)
            {
                members += 1;
                leaf = leaf.max(len.saturating_sub(*source) + COMMIT_LEAF_SOURCE_BYTES);
            }
        }
        let sealed_to = members.saturating_sub(1);
        let levels = self.leaves.trailing_zeros() as usize;
        let node = public_key + varint_len(sealed_to * ciphertext);
        leaf + vl(levels * node + sealed_to * ciphertext)
    }

    /// How many members (joiners left out) this tree holds.
    fn members(&self) -> usize {
        (0..self.leaves)
            .filter(|&i| matches!(self.leaf(i), Some(Shape::Leaf { joiner: false, .. })))
            .count()
    }

    /// THE WIDE TREE'S BOUND: the largest UpdatePath any member of THIS tree
    /// would send, read off where its blanks, filled parents and unmerged
    /// leaves lie (`largest_path` reads only the width and the members).
    ///
    /// For each member, its filtered direct path: a public key per copath
    /// child whose resolution is not empty, and a ciphertext per node of
    /// that resolution, joiners left out. The largest of those, with the
    /// largest leaf as a commit re-signs it, is the target. Every member's
    /// commit is still that one length, so a commit names nobody; but the
    /// tree's shape follows from who committed before, so the figure is
    /// padded up to a coarse ladder ([`wide_ladder_step`]) that one commit's
    /// path rarely moves. It is used only past the legacy caps
    /// (docs/delivery.md §SubmitCommit), where the members-wide bound made
    /// every commit carry a ciphertext per member: 2.9 MB at 2,500 leaves,
    /// 5.8 MB at 5,000, delivered to every device.
    fn largest_real_path(&self, public_key: usize) -> usize {
        let ciphertext = vl(KEM_OUTPUT_BYTES) + vl(SEALED_PATH_NODE_BYTES);
        let width = self.leaves;
        let joiner = |leaf: u32| matches!(self.leaf(leaf), Some(Shape::Leaf { joiner: true, .. }));
        // The resolution's size at every node, bottom up (RFC 9420 §4.1.2),
        // joiners left out (§12.4.1's exclusion of the leaves this commit adds).
        let mut res = vec![0usize; (2 * width - 1) as usize];
        for lvl in 0..=width.trailing_zeros() {
            let step = 1u32 << (lvl + 1);
            let mut x = (1u32 << lvl) - 1;
            while x < 2 * width - 1 {
                res[x as usize] = match &self.nodes[x as usize] {
                    Some(Shape::Leaf { joiner: false, .. }) => 1,
                    Some(Shape::Leaf { joiner: true, .. }) => 0,
                    Some(Shape::Parent { unmerged, .. }) => {
                        1 + unmerged.iter().filter(|&&u| !joiner(u)).count()
                    }
                    None if lvl == 0 => 0,
                    None => {
                        let half = 1u32 << (lvl - 1);
                        res[(x - half) as usize] + res[(x + half) as usize]
                    }
                };
                x += step;
            }
        }
        let mut leaf = 0;
        let mut worst = 0usize;
        for i in 0..width {
            let Some(Shape::Leaf {
                len,
                source,
                joiner: false,
            }) = self.leaf(i)
            else {
                continue;
            };
            leaf = leaf.max(len.saturating_sub(*source) + COMMIT_LEAF_SOURCE_BYTES);
            let mut nodes = 0usize;
            let mut x = 2 * i;
            while x != root(width) {
                let p = parent(x);
                let lvl = level(p);
                let half = 1u32 << (lvl - 1);
                let sib = if x < p { p + half } else { p - half };
                let r = res[sib as usize];
                if r > 0 {
                    nodes += public_key + vl(r * ciphertext);
                }
                x = p;
            }
            worst = worst.max(nodes);
        }
        leaf + vl(worst)
    }
}

/// The member count past which a commit is padded to the wide tree's bound
/// ([`Tree::largest_real_path`]) and not the members-wide one: the legacy
/// leaf cap, so every group a build before the wide trees could hold pads as
/// it always did.
pub(crate) const WIDE_TREE_MEMBERS: usize = crate::policy::LEGACY_MAX_GROUP_LEAVES;

/// The wide tree's ladder's first step: below it, every wide commit is this
/// long. A wide tree's real path is never shorter (a public key and a
/// ciphertext per level, eleven levels and more).
const WIDE_LADDER_FLOOR: usize = 16 * 1024;

/// THE WIDE TREE'S LADDER. [`Tree::largest_real_path`] reads the tree's
/// shape, which earlier commits set, so a wide commit is padded to the next
/// step of a geometric ladder, each step 5/4 of the last, in whole blocks:
/// the padding costs at most a quarter over the real bound. The ladder
/// coarsens what a wide commit's length says of that shape and does not
/// remove it. Receivers strip padding of
/// any length, as they always have, so a build without the ladder opens a
/// laddered commit unchanged.
fn wide_ladder_step(content: usize) -> usize {
    let mut step = WIDE_LADDER_FLOOR;
    while step < content {
        step = (step * 5 / 4).div_ceil(APPLICATION_PADDING_BLOCK) * APPLICATION_PADDING_BLOCK;
    }
    step
}

/// The length the commit's encrypted content (`PrivateMessageContent` and
/// the AEAD tag) is padded to: the same for whichever member builds it.
pub(crate) fn commit_padding_target(group: &MlsGroup, plan: &CommitPlan) -> Result<usize> {
    let mut tree = Tree::of(group)?;
    let public_key = group
        .own_leaf_node()
        .map(|leaf| leaf.encryption_key().tls_serialized_len())
        .ok_or(Error::NotAMember)?;
    tree.apply(plan);
    // A renewal's growth is counted whoever renews: it is a fact about what
    // the commit carries, so the target must not depend on whose leaf in the
    // tree is the largest.
    let wide = tree.members() > WIDE_TREE_MEMBERS;
    let path = if wide {
        tree.largest_real_path(public_key)
    } else {
        tree.largest_path(public_key)
    };
    let largest_path = path + plan.own_leaf_growth;
    // Every commit is counted as if it carried a change of the group's own
    // state (the state as it is now, plus [`STATE_CHANGE_ROOM`]), so a small
    // change (the disappearing timer, Advanced Chat Privacy) is the length
    // of a rotation or a renewal. Every member holds the same group context,
    // so this stays one figure whoever builds the commit. The room grows the
    // extensions vector's contents, so its length prefix is counted at the
    // grown size: at the state's cap it is two bytes longer.
    let extensions: usize = group
        .extensions()
        .iter()
        .map(|extension| extension.tls_serialized_len())
        .sum();
    let state_change = CommitPlan::inline_proposal(vl(extensions + STATE_CHANGE_ROOM));
    // Commit { proposals<V>, optional<UpdatePath> }, its authentication, the
    // tag; then up to the message block, so what a commit carries beyond that
    // (a joiner's key package, a rename that grows the state by more than the
    // room) shows in whole blocks and no finer.
    let proposals = plan.proposals_len.max(state_change);
    let content = vl(proposals) + 1 + largest_path + COMMIT_AUTH_BYTES + AEAD_TAG_BYTES;
    let blocks = content.div_ceil(APPLICATION_PADDING_BLOCK) * APPLICATION_PADDING_BLOCK;
    // Past the legacy caps, the next step of the ladder ([`wide_ladder_step`]).
    Ok(if wide {
        wide_ladder_step(blocks)
    } else {
        blocks
    })
}

/// How much larger a leaf carrying `credential_len` and `capabilities_len`
/// would be than this device's own leaf now.
pub(crate) fn own_leaf_growth(
    group: &MlsGroup,
    credential_len: usize,
    capabilities_len: usize,
) -> usize {
    let Some(leaf) = group.own_leaf_node() else {
        return 0;
    };
    credential_len.saturating_sub(leaf.credential().tls_serialized_len())
        + capabilities_len.saturating_sub(leaf.capabilities().tls_serialized_len())
}

/// A commit-sourced leaf's `leaf_node_source`: the `commit` tag and its
/// 32-byte parent hash `<V>`.
const COMMIT_LEAF_SOURCE_BYTES: usize = 1 + 1 + 32;
/// A parent hash `<V>` under the suite's 32-byte hash.
const PARENT_HASH_BYTES: usize = 1 + 32;

impl Tree {
    /// The `nodes<V>` content of a ratchet tree no member's Welcome for this
    /// commit exceeds, read from the tree's width, its members and their
    /// leaves alone (joiners' leaves left out, as [`Tree::apply`] counts
    /// them): every node of the width, each leaf as a commit would re-sign
    /// it, each blank leaf one byte, and each parent filled, with a parent
    /// hash and an unmerged list as long as the leaves it covers or the
    /// members, whichever is fewer. It reads nothing of which parents earlier
    /// commits filled or which leaves they re-signed, so a Welcome whose
    /// GroupInfo is padded to it ([`group_info_pad`]) says nothing of who
    /// committed before, nor of where its maker sits, by its raw length or
    /// its frame's.
    fn welcome_bound_nodes_len(&self, public_key: usize) -> usize {
        let members = (0..self.leaves).filter(|&i| self.leaf(i).is_some()).count();
        (0..2 * self.leaves - 1)
            .map(|x| match &self.nodes[x as usize] {
                _ if level(x) > 0 => {
                    let covered = (1usize << level(x)).min(members);
                    2 + public_key + PARENT_HASH_BYTES + vl(4 * covered)
                }
                Some(Shape::Leaf {
                    len,
                    source,
                    joiner: false,
                }) => 2 + (*len).max(len.saturating_sub(*source) + COMMIT_LEAF_SOURCE_BYTES),
                Some(shape) => shape.encoded_len(),
                None => 1,
            })
            .sum()
    }
}

/// The ratchet tree a Welcome for this commit is padded to: the length of
/// its `nodes<V>` content, which no member's add exceeds
/// ([`Tree::welcome_bound_nodes_len`] plus the joiners' leaves). Read off the
/// tree BEFORE the commit, which every member holds alike.
#[derive(Debug, Clone)]
pub(crate) struct WelcomeTrees {
    bound: usize,
}

/// [`WelcomeTrees`] for a commit `plan` about to be built in `group`, whose
/// joiners' leaf nodes are `joiner_leaves` bytes in all.
pub(crate) fn welcome_trees(
    group: &MlsGroup,
    plan: &CommitPlan,
    joiner_leaves: usize,
) -> Result<WelcomeTrees> {
    let mut tree = Tree::of(group)?;
    let public_key = group
        .own_leaf_node()
        .map(|leaf| leaf.encryption_key().tls_serialized_len())
        .ok_or(Error::NotAMember)?;
    tree.apply(plan);
    Ok(WelcomeTrees {
        bound: tree.welcome_bound_nodes_len(public_key) + joiner_leaves,
    })
}

/// THE GROUPINFO'S PAD (docs/delivery.md §The padded Welcome
/// frame). The server parses every Welcome to check its KeyPackageRefs, so
/// it reads the raw Welcome's own length: the frame's `len`, and the
/// encrypted GroupInfo's. Unpadded,
/// that length carries the tree after the commit, whose filled path placed
/// its maker, and the group's state (`peachy_group_meta`, in the
/// GroupContext) to the byte: a DM's disappearing timer or Advanced Chat
/// Privacy, a group's name length and admin count. So the GroupInfo carries
/// one more extension, `peachy_welcome_pad`
/// ([`crate::welcome_frame::PEACHY_WELCOME_PAD`]), of zeros, sized so the
/// GroupInfo is ONE length for this tree and this state's block: its tree
/// counted at [`WelcomeTrees`]' bound, and its GroupContext's extensions
/// (the group's state, `required_capabilities` beside it) rounded up to
/// [`WELCOME_STATE_BLOCK`]. It sits inside the signed, encrypted GroupInfo
/// and never in the GroupContext, whose types every leaf must list; a joiner
/// ignores an extension it does not know there, as OpenMLS does on every
/// build that can still connect.
///
/// Commits size the state by [`STATE_CHANGE_ROOM`] on top of the state as it
/// is: the change a commit carries is what shows there. A Welcome carries
/// the state itself, so it is counted by the block, the granularity
/// docs/metadata.md G1 already gives the state's size at.
///
/// The extension's own type and length prefix are counted in the target
/// (a body of at least [`WELCOME_PAD_FLOOR`], so its prefix is always two
/// bytes), and so is every length prefix the slack sits under (the
/// GroupInfo's `extensions<V>`, and past 16 KiB its steps). A pad due at
/// 16,388 or 16,389 bytes, which no single extension can take, is split
/// across `peachy_welcome_pad` and
/// [`crate::welcome_frame::PEACHY_WELCOME_PAD_SPLIT`].
pub(crate) const WELCOME_STATE_BLOCK: usize = 256;

/// The smallest pad body. Under 64 its length prefix is one byte and a pad
/// of 64 bytes would be two longer than one of 63: a gap the target could
/// fall in.
pub(crate) const WELCOME_PAD_FLOOR: usize = 64;

/// The first `<V>` encoding past a two-byte prefix's reach: 16,383 bytes of
/// contents under two bytes of prefix is 16,385, and 16,384 under four is
/// 16,388, so 16,386 and 16,387 are lengths no vector has.
const LIST_STEP: usize = (1 << 14) + 2;

/// What a GroupInfo built WITHOUT the pad measures, as [`group_info_pad`]
/// sizes the pad from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInfoSizes {
    /// The GroupInfo's whole encoding (the encrypted GroupInfo less its tag).
    pub info: usize,
    /// Its GroupContext's `extensions<V>` contents: the group's state and its
    /// required capabilities.
    pub context_extensions: usize,
    /// Its own `extensions<V>` contents, as the Welcome carries them: no
    /// external public key, and no pad.
    pub info_extensions: usize,
    /// Its ratchet tree's `nodes<V>` contents, carried in `info_extensions`.
    pub tree: usize,
    /// The `nodes<V>` contents no member's tree for this commit exceeds.
    pub tree_bound: usize,
}

/// The pad [`group_info_pad`] sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInfoPad {
    /// The `peachy_welcome_pad` extension's body: this many zeros.
    pub body: usize,
    /// The body of a second pad, on
    /// [`crate::welcome_frame::PEACHY_WELCOME_PAD_SPLIT`], when the pad is due
    /// at one of the two lengths no single extension has (16,388 and 16,389
    /// bytes): [`WELCOME_PAD_FLOOR`] zeros. `None` otherwise.
    pub split_body: Option<usize>,
    /// The GroupInfo's encoding once it carries the pad: the target, for
    /// every member and every state in the block.
    pub info: usize,
}

impl GroupInfoPad {
    /// The extensions the commit's GroupInfo carries: the pad, and its
    /// second part when it is split.
    pub(crate) fn extensions(&self) -> Vec<Extension> {
        let pad = |code, body| Extension::Unknown(code, UnknownExtension(vec![0; body]));
        let mut extensions = vec![pad(crate::welcome_frame::PEACHY_WELCOME_PAD, self.body)];
        if let Some(body) = self.split_body {
            extensions.push(pad(crate::welcome_frame::PEACHY_WELCOME_PAD_SPLIT, body));
        }
        extensions
    }
}

/// The contents of a `<V>` vector whose encoding is `encoded` bytes long, if
/// one is.
fn contents_of(encoded: usize) -> Option<usize> {
    [1usize, 2, 4].into_iter().find_map(|prefix| {
        encoded
            .checked_sub(prefix)
            .filter(|&contents| varint_len(contents) == prefix)
    })
}

/// The body of a pad extension `encoded` bytes long (its type, and its
/// body as `<V>`), if one is, at or above the floor.
fn pad_body(encoded: usize) -> Option<usize> {
    encoded
        .checked_sub(2)
        .and_then(contents_of)
        .filter(|&body| body >= WELCOME_PAD_FLOOR)
}

/// The pad that takes `encoded` bytes: one extension's body, or, at the two
/// lengths no one extension has (a body's prefix steps from two bytes to
/// four, so 16,388 and 16,389), a body and a second pad of
/// [`WELCOME_PAD_FLOOR`] beside it.
fn pad_bodies(encoded: usize) -> Option<(usize, Option<usize>)> {
    if let Some(body) = pad_body(encoded) {
        return Some((body, None));
    }
    let second = 2 + vl(WELCOME_PAD_FLOOR);
    let body = encoded.checked_sub(second).and_then(pad_body)?;
    Some((body, Some(WELCOME_PAD_FLOOR)))
}

/// Size the GroupInfo's pad (see [`WELCOME_STATE_BLOCK`]): the GroupInfo
/// with its tree at the bound, its state rounded up to the block and the
/// smallest pad is the target, and the pad takes up whatever the real tree
/// and state leave of it. The target reads only what every member of the
/// group holds alike (the GroupInfo's fixed fields, the state's block, the
/// GroupInfo's other extensions, the bound), so it is the same whoever adds
/// and whatever the state holds within its block.
pub fn group_info_pad(sizes: &GroupInfoSizes) -> Result<GroupInfoPad> {
    let short = || Error::Mls("a GroupInfo is shorter than its own parts".into());
    let tree_bound = sizes.tree_bound.max(sizes.tree);
    // The group id, the epoch, the hashes, the confirmation tag, the signer
    // and the signature: the same in every member's GroupInfo.
    let fixed = sizes
        .info
        .checked_sub(vl(sizes.context_extensions) + vl(sizes.info_extensions))
        .ok_or_else(short)?;
    // The GroupInfo's own extensions but the ratchet tree's data `<V>`.
    let others = sizes
        .info_extensions
        .checked_sub(vl(vl(sizes.tree)))
        .ok_or_else(short)?;
    let state = sizes.context_extensions.div_ceil(WELCOME_STATE_BLOCK) * WELCOME_STATE_BLOCK;
    let smallest_pad = 2 + vl(WELCOME_PAD_FLOOR);
    // The GroupInfo's `extensions<V>`, prefix included, with the state at
    // its block. A smaller state leaves this list up to a block (and a prefix
    // step) more to take; where that range would reach the two encodings no
    // list has (16,386 and 16,387: a prefix steps from two bytes to four),
    // the whole range starts past them, so no state in the block lands there.
    let mut list_at_block = vl(others + vl(vl(tree_bound)) + smallest_pad);
    if list_at_block <= LIST_STEP + 1 && list_at_block + WELCOME_STATE_BLOCK + 2 >= LIST_STEP {
        list_at_block = LIST_STEP + 2;
    }
    let target = fixed + vl(state) + list_at_block;
    // What the GroupInfo's `extensions<V>` must take, prefix included, beside
    // the real state; the pad is that less the real extensions.
    let list = target
        .checked_sub(fixed + vl(sizes.context_extensions))
        .ok_or_else(short)?;
    (list..list + 4)
        .find_map(|list| {
            let (body, split_body) = contents_of(list)
                .and_then(|contents| contents.checked_sub(sizes.info_extensions))
                .and_then(pad_bodies)?;
            Some(GroupInfoPad {
                body,
                split_body,
                info: fixed + vl(sizes.context_extensions) + list,
            })
        })
        .ok_or_else(|| Error::Mls("no pad makes this GroupInfo's length".into()))
}

/// The pad for the commit `group_info` and `welcome` (raw) were built by,
/// WITHOUT a pad: [`group_info_pad`] over what they measure, the tree at
/// `trees`' bound. `group_info` is the GroupInfo the commit exported: the
/// Welcome's, with the external public key added.
pub(crate) fn welcome_pad(
    trees: &WelcomeTrees,
    group_info: &GroupInfo,
    welcome: &[u8],
) -> Result<GroupInfoPad> {
    group_info_pad(&welcome_pad_sizes(trees, group_info, welcome)?)
}

/// The bytes a pad takes in the GroupInfo's extensions: its one or two
/// extensions, type and length prefix included.
#[cfg(feature = "test-forgery")]
fn pad_taken(pad: &GroupInfoPad) -> usize {
    2 + vl(pad.body) + pad.split_body.map_or(0, |body| 2 + vl(body))
}

/// TEST ONLY (`test-forgery`): [`welcome_pad`] with the pad made to take
/// `due` bytes, by raising the tree's bound until [`group_info_pad`] sizes a
/// pad of that length. A small group's own bound never leaves 16 KiB of
/// slack, so this is how a test hands an installed core a Welcome whose pad
/// is split ([`pad_bodies`]) without a tree of thousands of members.
#[cfg(feature = "test-forgery")]
pub(crate) fn welcome_pad_due(
    trees: &WelcomeTrees,
    group_info: &GroupInfo,
    welcome: &[u8],
    due: usize,
) -> Result<GroupInfoPad> {
    let sizes = welcome_pad_sizes(trees, group_info, welcome)?;
    (sizes.tree_bound..sizes.tree_bound + 4 * LIST_STEP)
        .filter_map(|tree_bound| {
            group_info_pad(&GroupInfoSizes {
                tree_bound,
                ..sizes
            })
            .ok()
        })
        .find(|pad| pad_taken(pad) == due)
        .ok_or_else(|| Error::Mls(format!("no bound gives a pad of {due} bytes")))
}

/// What [`welcome_pad`] sizes the pad from.
fn welcome_pad_sizes(
    trees: &WelcomeTrees,
    group_info: &GroupInfo,
    welcome: &[u8],
) -> Result<GroupInfoSizes> {
    let tree_bytes = group_info
        .extensions()
        .ratchet_tree()
        .ok_or_else(|| Error::Mls("the commit's GroupInfo carries no ratchet tree".into()))?
        .ratchet_tree()
        .tls_serialize_detached()
        .map_err(|err| Error::Mls(format!("could not encode the ratchet tree: {err}")))?;
    let tree = Reader {
        bytes: &tree_bytes,
        at: 0,
    }
    .varint()?;
    // The Welcome's GroupInfo extensions: the exported ones but the external
    // public key, which OpenMLS adds after it sealed the Welcome.
    let mut info_extensions = 0;
    for extension in group_info.extensions().iter() {
        match extension {
            Extension::ExternalPub(_) => {}
            Extension::Unknown(code, _)
                if *code == crate::welcome_frame::PEACHY_WELCOME_PAD
                    || *code == crate::welcome_frame::PEACHY_WELCOME_PAD_SPLIT =>
            {
                return Err(Error::Mls("a GroupInfo is padded twice".into()));
            }
            _ => info_extensions += extension.tls_serialized_len(),
        }
    }
    let context_extensions = group_info
        .group_context()
        .extensions()
        .iter()
        .map(|extension| extension.tls_serialized_len())
        .sum();
    debug_assert!(
        tree <= trees.bound,
        "a Welcome's tree ({tree}) is past its bound ({})",
        trees.bound
    );
    Ok(GroupInfoSizes {
        info: encrypted_group_info_len(welcome)?
            .checked_sub(AEAD_TAG_BYTES)
            .ok_or_else(|| Error::Mls("a Welcome is shorter than its own parts".into()))?,
        context_extensions,
        info_extensions,
        tree,
        tree_bound: trees.bound,
    })
}

/// The raw Welcome's `encrypted_group_info` length: MLSMessage { version,
/// wire_format, Welcome { cipher_suite, secrets<V>, encrypted_group_info<V> } }.
fn encrypted_group_info_len(welcome: &[u8]) -> Result<usize> {
    let mut reader = Reader {
        bytes: welcome,
        at: 0,
    };
    reader.take(2 + 2 + 2)?;
    reader.opaque()?;
    Ok(reader.opaque()?.len())
}

/// The raw Welcome length this commit's is padded to: the one this device
/// built with `pad`, whose GroupInfo is the length the pad was sized to.
pub(crate) fn welcome_bound_len(pad: &GroupInfoPad, welcome: &[u8]) -> Result<usize> {
    let own = encrypted_group_info_len(welcome)?;
    debug_assert_eq!(
        own,
        pad.info + AEAD_TAG_BYTES,
        "a padded GroupInfo is not the length its pad was sized to"
    );
    Ok(welcome.len())
}

/// The length a framed Welcome is padded to: the raw Welcome, its GroupInfo
/// padded ([`welcome_bound_len`]), plus the frame's header, rounded up to the
/// frame's block ([`crate::welcome_frame`]). `with_gap`: a version 2 or 4
/// frame, whose gap block (the same length in every one) is counted too.
/// `proofs_block`: the length of a version 3 or 4 frame's proofs block,
/// length prefix included (a function of the member count alone), added
/// and rounded up to the frame's block again; 0 for a frame without one,
/// whose target is as before.
pub(crate) fn welcome_padding_target(
    bound: usize,
    welcome: &[u8],
    with_gap: bool,
    proofs_block: usize,
) -> usize {
    debug_assert!(welcome.len() <= bound, "a Welcome is past its bound");
    let largest = bound.max(welcome.len());
    let target = if with_gap {
        crate::welcome_frame::framed_len_with_gap(largest)
    } else {
        crate::welcome_frame::framed_len(largest)
    };
    if proofs_block == 0 {
        return target;
    }
    (target + proofs_block).div_ceil(crate::welcome_frame::WELCOME_FRAME_BLOCK)
        * crate::welcome_frame::WELCOME_FRAME_BLOCK
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn tree_math_matches_rfc_9420_appendix_c() {
        // 4 leaves: nodes 0..7, root 3.
        assert_eq!(root(4), 3);
        assert_eq!(direct_path(0, 4), vec![1, 3]);
        assert_eq!(copath(0, 4), vec![2, 5]);
        assert_eq!(direct_path(4, 4), vec![5, 3]);
        assert_eq!(copath(6, 4), vec![4, 1]);
        // 8 leaves: root 7.
        assert_eq!(direct_path(8, 8), vec![9, 11, 7]);
        assert_eq!(copath(8, 8), vec![10, 13, 3]);
        assert_eq!(copath(0, 1), Vec::<u32>::new());
    }

    /// The largest group padded to the members-wide bound (1,024 member
    /// leaves, [`WIDE_TREE_MEMBERS`]), every leaf at the cap and the group's
    /// state at a community group's cap: the padded commit stays well under the 4 MiB the
    /// delivery service took before the wide trees.
    #[test]
    fn the_largest_commit_fits_the_delivery_cap() {
        let leaves = WIDE_TREE_MEMBERS as u32;
        let mut tree = Tree {
            nodes: vec![None; (2 * leaves - 1) as usize],
            leaves,
        };
        for i in 0..leaves {
            tree.nodes[(2 * i) as usize] = Some(Shape::Leaf {
                len: crate::policy::MAX_LEAF_NODE_BYTES,
                source: 0,
                joiner: false,
            });
        }
        // An X-Wing public key (1,216 bytes) as `<V>`.
        let path = tree.largest_path(vl(1216));
        let state = CommitPlan::inline_proposal(vl(
            crate::group_meta::MAX_COMMUNITY_META_BYTES + STATE_CHANGE_ROOM
        ));
        let content = vl(state) + 1 + path + COMMIT_AUTH_BYTES + AEAD_TAG_BYTES;
        assert!(content < 1_300_000, "{content}");
        assert!(content < 4 * 1024 * 1024);
    }

    /// A community's tree as it lives: people join in batches, every
    /// member renews its leaf now and then (a commit that fills its direct
    /// path), and some leave. Deterministic (a fixed LCG).
    struct Life {
        tree: Tree,
        rng: u64,
    }

    const PARENT_FIXED: usize = 3 + 1216 + 1 + 32;

    impl Life {
        fn new() -> Self {
            let mut tree = Tree {
                nodes: vec![None],
                leaves: 1,
            };
            tree.nodes[0] = Some(Shape::Leaf {
                len: 2_000,
                source: 0,
                joiner: false,
            });
            Self { tree, rng: 0x5CA1E }
        }
        fn next(&mut self, n: u32) -> u32 {
            self.rng = self
                .rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            ((self.rng >> 33) % u64::from(n)) as u32
        }
        fn members(&self) -> Vec<u32> {
            (0..self.tree.leaves)
                .filter(|&i| self.tree.leaf(i).is_some())
                .collect()
        }
        /// `who` commits: its direct path is filled, unmerged lists empty.
        fn commit_by(&mut self, who: u32) {
            for p in direct_path(2 * who, self.tree.leaves) {
                self.tree.nodes[p as usize] = Some(Shape::Parent {
                    fixed: PARENT_FIXED,
                    unmerged: Vec::new(),
                });
            }
        }
        fn random_member(&mut self) -> u32 {
            let m = self.members();
            m[self.next(m.len() as u32) as usize]
        }
        fn add_batch(&mut self, k: usize) {
            let by = self.random_member();
            self.tree.apply(&CommitPlan {
                adds: k,
                ..CommitPlan::default()
            });
            for i in 0..self.tree.leaves {
                if let Some(Shape::Leaf { joiner, .. }) = &mut self.tree.nodes[(2 * i) as usize] {
                    *joiner = false;
                }
            }
            for i in 0..self.tree.leaves {
                if let Some(Shape::Leaf { len, .. }) = &mut self.tree.nodes[(2 * i) as usize] {
                    if *len == 0 {
                        *len = 2_000;
                    }
                }
            }
            self.commit_by(by);
        }
        fn remove_one(&mut self) {
            let gone = self.random_member();
            let by = self.random_member();
            if gone == by {
                return;
            }
            self.tree.apply(&CommitPlan {
                removes: vec![gone],
                ..CommitPlan::default()
            });
            self.commit_by(by);
        }
        fn bound(&self) -> (usize, usize) {
            (
                self.tree.largest_real_path(3 + 1216),
                self.tree.largest_path(3 + 1216),
            )
        }
    }

    /// The wide tree's bound is never past the members-wide one, and in a
    /// tree that lives it is a small part of it.
    #[test]
    fn a_living_trees_real_bound_is_a_fraction_of_the_members_wide_one() {
        let mut life = Life::new();
        while life.members().len() < 600 {
            life.add_batch(10);
            for _ in 0..8 {
                let who = life.random_member();
                life.commit_by(who);
            }
            if life.next(4) == 0 {
                life.remove_one();
            }
        }
        let (real, wide) = life.bound();
        assert!(real <= wide, "{real} > {wide}");
        assert!(real * 4 < wide, "{real} vs {wide}");
    }

    /// The ladder's steps grow by a quarter, in whole blocks, and every
    /// figure pads to a step no smaller and at most a quarter (and a block)
    /// over it.
    #[test]
    fn the_wide_ladder_is_coarse_and_bounded() {
        assert_eq!(wide_ladder_step(1), WIDE_LADDER_FLOOR);
        assert_eq!(wide_ladder_step(WIDE_LADDER_FLOOR), WIDE_LADDER_FLOOR);
        for content in [20_000usize, 61_440, 100_000, 146_000, 2_900_000] {
            let step = wide_ladder_step(content);
            assert!(step >= content);
            assert_eq!(step % APPLICATION_PADDING_BLOCK, 0);
            assert!(
                step <= content * 5 / 4 + APPLICATION_PADDING_BLOCK,
                "{content} -> {step}"
            );
        }
        // The report's 60-146 KB range is a handful of steps, not ~340 blocks.
        let steps: std::collections::BTreeSet<usize> = (60_000..=146_000)
            .step_by(APPLICATION_PADDING_BLOCK)
            .map(wide_ladder_step)
            .collect();
        assert!(steps.len() <= 5, "{steps:?}");
    }

    /// In a wide tree as it lives (eight renewals to a batch of
    /// ten joiners), the next commit's step does not say which half of the
    /// tree the last committer sat in, though its block count does: a commit
    /// by a member of the left half and one by a member of the right half
    /// leave the next commit on the same step. In a sparse tree (a launch
    /// day's joins with few renewals) one commit can still move it
    /// (docs/sealed-messages.md).
    #[test]
    fn one_commits_path_does_not_move_the_wide_ladder() {
        let mut life = Life::new();
        while life.members().len() <= WIDE_TREE_MEMBERS + 64 {
            life.add_batch(10);
            for _ in 0..8 {
                let who = life.random_member();
                life.commit_by(who);
            }
            if life.next(4) == 0 {
                life.remove_one();
            }
        }
        let members = life.members();
        let half = life.tree.leaves / 2;
        let left: Vec<u32> = members.iter().copied().filter(|&m| m < half).collect();
        let right: Vec<u32> = members.iter().copied().filter(|&m| m >= half).collect();
        let pk = 3 + 1216;
        let step_after = |who: u32| {
            let mut tree = life.tree.clone();
            for p in direct_path(2 * who, tree.leaves) {
                tree.nodes[p as usize] = Some(Shape::Parent {
                    fixed: PARENT_FIXED,
                    unmerged: Vec::new(),
                });
            }
            let real = tree.largest_real_path(pk);
            (wide_ladder_step(real), real)
        };
        let mut moved_blocks = false;
        for k in 0..8 {
            let (a, b) = (left[k * left.len() / 8], right[k * right.len() / 8]);
            let ((step_a, real_a), (step_b, real_b)) = (step_after(a), step_after(b));
            assert_eq!(
                step_a, step_b,
                "leaf {a} ({real_a} B) vs leaf {b} ({real_b} B)"
            );
            moved_blocks |= real_a.div_ceil(APPLICATION_PADDING_BLOCK)
                != real_b.div_ceil(APPLICATION_PADDING_BLOCK);
        }
        assert!(
            moved_blocks,
            "the unladdered figures were the same: the tree tests nothing"
        );
    }

    /// The figures behind the wide-tree bound: a community grown by
    /// batches of 10 joiners, with `PEACHY_SCALE_RENEWALS` renewals between
    /// batches (default 16: ~160 renewals a day against ~10 join batches)
    /// and one departure in four batches, measured at each size; then a
    /// month of renewals and churn at the largest. Run by hand:
    /// `cargo test -p peachy-mls-core --release --lib living_tree_figures -- --ignored --nocapture`.
    #[test]
    #[ignore = "prints the report's figures"]
    fn living_tree_figures() {
        let renewals: usize = std::env::var("PEACHY_SCALE_RENEWALS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(16);
        let mut life = Life::new();
        for target in [500usize, 1000, 2500, 5000] {
            while life.members().len() < target {
                life.add_batch(10);
                for _ in 0..renewals {
                    let who = life.random_member();
                    life.commit_by(who);
                }
                if life.next(4) == 0 {
                    life.remove_one();
                }
            }
            let (real, wide) = life.bound();
            eprintln!("LIVING {target} members: real-path bound {real} B, members-wide {wide} B");
        }
        let mut worst = 0;
        let mut sum = 0;
        let days = 30;
        for _ in 0..days {
            for _ in 0..160 {
                let who = life.random_member();
                life.commit_by(who);
            }
            for _ in 0..5 {
                life.remove_one();
            }
            life.add_batch(5);
            let (real, _) = life.bound();
            worst = worst.max(real);
            sum += real;
        }
        eprintln!(
            "LIVING month at 5000: mean {} B, worst {worst} B",
            sum / days
        );
    }

    #[test]
    fn varints() {
        assert_eq!(vl(0), 1);
        assert_eq!(vl(63), 64);
        assert_eq!(vl(64), 66);
        assert_eq!(vl(16_383), 16_385);
        assert_eq!(vl(16_384), 16_388);
    }

    /// A GroupInfo the way the Welcome carries it, measured with REAL
    /// extension encodings: a stand-in for the ratchet tree (an extension
    /// whose data is the `nodes<V>` of `tree` bytes, as the ratchet tree's
    /// is), one other extension, fixed fields of 400 bytes and 300 bytes of
    /// group state. Returns its sizes and its own extensions.
    fn measured(tree: usize, tree_bound: usize) -> (GroupInfoSizes, Vec<Extension>) {
        let extensions = vec![
            Extension::Unknown(0xF100, UnknownExtension(vec![0; vl(tree)])),
            Extension::Unknown(0xF101, UnknownExtension(vec![0; 45])),
        ];
        let info_extensions = extensions.iter().map(|e| e.tls_serialized_len()).sum();
        let context_extensions = 300;
        let info = 400 + vl(context_extensions) + vl(info_extensions);
        let sizes = GroupInfoSizes {
            info,
            context_extensions,
            info_extensions,
            tree,
            tree_bound,
        };
        (sizes, extensions)
    }

    /// Every maker of one add, its real tree anywhere from 43,000 to 44,500
    /// bytes under a bound of 60,000, writes a GroupInfo of ONE length, and
    /// so a raw Welcome of one length (its other fields are the same in
    /// every maker's, and the encrypted GroupInfo is the GroupInfo and a
    /// fixed tag under a prefix that does not step in this range). The trees
    /// of 43,891 and 43,892 bytes leave a pad due at 16,389 and 16,388 bytes,
    /// lengths no single extension has: their pads are split across
    /// `peachy_welcome_pad` and `peachy_welcome_pad_split`, and land on the
    /// same length. Each padded list is encoded and read back by OpenMLS as
    /// a GroupInfo's extensions, as a joiner reads it, so the two pads'
    /// codes are taken side by side and the length is the encoding's own.
    #[test]
    fn every_maker_of_an_add_writes_one_welcome_length_across_the_body_step() {
        use openmls::prelude::Extensions;
        use tls_codec::Deserialize as _;
        let mut lengths = std::collections::BTreeSet::new();
        let mut split = Vec::new();
        for tree in 43_000..=44_500 {
            let (sizes, mut extensions) = measured(tree, 60_000);
            let pad = group_info_pad(&sizes).unwrap();
            if pad.split_body.is_some() {
                assert_eq!(pad.split_body, Some(WELCOME_PAD_FLOOR));
                split.push(tree);
            }
            extensions.extend(pad.extensions());
            let list = Extensions::<GroupInfo>::from_vec(extensions)
                .unwrap()
                .tls_serialize_detached()
                .unwrap();
            let read = Extensions::<GroupInfo>::tls_deserialize_exact(&list).unwrap();
            assert_eq!(
                read.iter().count(),
                2 + 1 + usize::from(pad.split_body.is_some())
            );
            let encoded = 400 + vl(sizes.context_extensions) + list.len();
            assert_eq!(
                encoded, pad.info,
                "tree {tree}: the pad's arithmetic is not the encoding's"
            );
            lengths.insert(encoded);
        }
        assert_eq!(
            split,
            vec![43_891, 43_892],
            "the split lands where the body steps"
        );
        assert_eq!(lengths.len(), 1, "makers' GroupInfos differ: {lengths:?}");
        assert_eq!(lengths.first(), Some(&61_044));
    }

    /// A pad due at 16,388 or 16,389 bytes is split, and every other due
    /// length from the smallest pad to past the step is one extension.
    #[test]
    fn only_the_two_lengths_no_extension_has_are_split() {
        assert_eq!(pad_body(16_388), None);
        assert_eq!(pad_body(16_389), None);
        assert_eq!(pad_bodies(16_388), Some((16_316, Some(WELCOME_PAD_FLOOR))));
        assert_eq!(pad_bodies(16_389), Some((16_317, Some(WELCOME_PAD_FLOOR))));
        for due in 2 + vl(WELCOME_PAD_FLOOR)..20_000 {
            let (body, second) = pad_bodies(due).unwrap();
            let taken = 2 + vl(body) + second.map_or(0, |b| 2 + vl(b));
            assert_eq!(taken, due, "a pad due at {due}");
            assert_eq!(second.is_some(), due == 16_388 || due == 16_389, "{due}");
        }
    }
}

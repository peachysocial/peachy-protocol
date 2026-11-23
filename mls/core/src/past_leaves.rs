// SPDX-License-Identifier: MIT
//! THE PAST EPOCHS' LEAVES, STORED ONCE.
//!
//! OpenMLS keeps, for each of the [`crate::group::RETAINED_PAST_EPOCHS`] past
//! epochs, the epoch's message secrets AND a copy of every member leaf of
//! that epoch's tree (`MessageSecretsStore.past_epoch_trees[].leaves`), so a
//! late message from a past epoch can still be attributed. It writes that
//! store whole on every message sealed or opened, since the current epoch's
//! ratchets live in it. In a group of N leaves that was 4 x N leaves
//! serialized and written per message: at 2,500 leaves about 80 MB of JSON
//! per message, 420 ms to seal one and 180 ms to open one on a desktop, and
//! it grew without bound with the group.
//!
//! A past epoch's leaves never change once the epoch is past. So the glue
//! (`PeachyStorage::write_message_secrets`) writes each past epoch's leaves
//! ONCE, in a record of their own keyed by group and epoch, and the message
//! secrets record carries in their place a marker naming the epoch. The
//! main record's every other byte is what OpenMLS serialized, field for
//! field and in its order; reading it back splices each epoch's leaves in
//! where its marker stands, so OpenMLS reads the same JSON it always wrote.
//! A record without markers (one written before this) reads as it always
//! did.
//!
//! ONLY WHERE IT IS NEEDED, AND ONLY WHILE `groups.large_trees` IS ON. No
//! released core reads a marker: one that meets it fails to reopen the group,
//! and with it the whole client. So the split form is written only for a
//! group some past epoch of which holds more than the legacy
//! [`crate::policy::LEGACY_MAX_GROUP_LEAVES`] leaves (a tree only the wide
//! trees grow), and only while the remote flag
//! [`crate::policy::LARGE_TREES_FLAG`] is on for this device
//! (`PeachyStorage::write_message_secrets`). Every other write stores the
//! record whole, as OpenMLS serialized it, and deletes the group's leaves
//! records: a store this core writes with the flag off is the store a
//! released core reads, and a group stored split (the flag on, or a core
//! that split every group) goes back to the whole form at its next write.
//! Reading takes both forms whatever the flag says. The flag goes on only
//! where every core that may open the store reads the split form.
//!
//! The splitter knows exactly two shapes, `MessageSecretsStore` and
//! `EpochTree` as OpenMLS 0.9.0 (pinned exactly, `mls/Cargo.toml`) derives
//! them. Anything else is refused, and the caller then writes the value
//! whole, as before: a later OpenMLS that changed the shape costs the
//! saving, never a record.
//!
//! The leaves are public (every member holds them in the tree), so their
//! record is not a secret's. The message secrets around them still are: the
//! main record is written into a buffer sized before the first byte, as
//! every secret this glue stores is (`json_unspilled`).

use std::collections::BTreeSet;
use std::io::Write;

use serde::ser::{self, Impossible, Serialize, SerializeSeq, SerializeStruct, Serializer};

type Error = serde_json::Error;

/// What stands in a `leaves` field whose epoch's leaves are in their own
/// record: a JSON string no OpenMLS message secret ever holds (they are all
/// byte arrays and numbers). The epoch follows, then the closing quote.
pub(crate) const MARKER_PREFIX: &[u8] = b"\"\\u0000peachy-leaves:";

fn marker(epoch: u64) -> Vec<u8> {
    let mut out = MARKER_PREFIX.to_vec();
    out.extend_from_slice(epoch.to_string().as_bytes());
    out.push(b'"');
    out
}

/// One write of a message secrets store, split.
pub(crate) struct Split {
    /// The main record, markers in place of each past epoch's leaves.
    pub main: zeroize::Zeroizing<Vec<u8>>,
    /// The leaves of each past epoch not in `known`, serialized, by epoch.
    pub fresh: Vec<(u64, Vec<u8>)>,
    /// Every past epoch the main record names.
    pub referenced: BTreeSet<u64>,
}

/// Split `value`, a `MessageSecretsStore`, when some past epoch of it holds
/// more than `past` leaves: each past epoch's leaves leave the record, and
/// those whose epoch is not in `known` (already stored) come back serialized
/// in `fresh`. `None` when no past epoch holds more than `past` (the caller
/// stores it whole). An error means the value is not the shape this knows;
/// the caller stores it whole.
pub(crate) fn split<V: Serialize + ?Sized>(
    value: &V,
    known: &BTreeSet<u64>,
    past: usize,
) -> Result<Option<Split>, Error> {
    // First pass: count, so the main record's buffer is sized before the
    // first byte of a secret lands in it, and so the widest past epoch is
    // known before anything is written. It serializes no leaf.
    let mut counting = Counting(0);
    let mut sink = Sink::default();
    value.serialize(Top {
        out: &mut counting,
        sink: &mut sink,
        known,
        real: false,
    })?;
    if sink.most_leaves <= past {
        return Ok(None);
    }
    let mut main = zeroize::Zeroizing::new(Vec::with_capacity(counting.0));
    let mut sink = Sink::default();
    value.serialize(Top {
        out: &mut *main,
        sink: &mut sink,
        known,
        real: true,
    })?;
    if main.len() != counting.0 {
        return Err(ser::Error::custom("the two passes disagree"));
    }
    Ok(Some(Split {
        main,
        fresh: sink.fresh,
        referenced: sink.referenced,
    }))
}

/// The main record with each marker replaced by its epoch's leaves, which
/// `leaves` hands back; `None` from it is a record that cannot be
/// assembled. A record without markers comes back as it is.
pub(crate) fn assemble(
    main: &[u8],
    mut leaves: impl FnMut(u64) -> Option<Vec<u8>>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    let mut parts: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut at = 0;
    while let Some(found) = find(&main[at..], MARKER_PREFIX) {
        let start = at + found;
        let digits_at = start + MARKER_PREFIX.len();
        let close = main[digits_at..]
            .iter()
            .position(|b| *b == b'"')
            .ok_or_else(|| ser::Error::custom("a leaves marker is not closed"))?;
        let epoch: u64 = std::str::from_utf8(&main[digits_at..digits_at + close])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ser::Error::custom("a leaves marker names no epoch"))?;
        let end = digits_at + close + 1;
        let bytes = leaves(epoch).ok_or_else(|| {
            ser::Error::custom(format!("the leaves of epoch {epoch} are missing"))
        })?;
        parts.push((start, end, bytes));
        at = end;
    }
    let total = main.len()
        + parts
            .iter()
            .map(|(s, e, b)| b.len() - (e - s))
            .sum::<usize>();
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(total));
    let mut from = 0;
    for (start, end, bytes) in &parts {
        out.extend_from_slice(&main[from..*start]);
        out.extend_from_slice(bytes);
        from = *end;
    }
    out.extend_from_slice(&main[from..]);
    Ok(out)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

struct Counting(usize);

impl Write for Counting {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Sink {
    fresh: Vec<(u64, Vec<u8>)>,
    referenced: BTreeSet<u64>,
    /// The most leaves one past epoch holds.
    most_leaves: usize,
}

fn io(err: std::io::Error) -> Error {
    serde_json::Error::io(err)
}

fn unexpected<T>() -> Result<T, Error> {
    Err(ser::Error::custom(
        "not the message secrets shape this splits",
    ))
}

macro_rules! refuse_all_but_struct_and_seq {
    () => {
        type SerializeTuple = Impossible<(), Error>;
        type SerializeTupleStruct = Impossible<(), Error>;
        type SerializeTupleVariant = Impossible<(), Error>;
        type SerializeMap = Impossible<(), Error>;
        type SerializeStructVariant = Impossible<(), Error>;
        fn serialize_bool(self, _: bool) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_i8(self, _: i8) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_i16(self, _: i16) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_i32(self, _: i32) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_i64(self, _: i64) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_u8(self, _: u8) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_u16(self, _: u16) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_u32(self, _: u32) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_u64(self, _: u64) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_f32(self, _: f32) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_f64(self, _: f64) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_char(self, _: char) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_str(self, _: &str) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_none(self) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_unit(self) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
        ) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_newtype_struct<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: &T,
        ) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_newtype_variant<T: Serialize + ?Sized>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<(), Error> {
            unexpected()
        }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> {
            unexpected()
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleStruct, Error> {
            unexpected()
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, Error> {
            unexpected()
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
            unexpected()
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, Error> {
            unexpected()
        }
    };
}

/// One epoch's `leaves`, a `Vec<Member>`, counted: each element is
/// tallied and never serialized.
struct LeafCount<'a>(&'a mut usize);

impl<'a> Serializer for LeafCount<'a> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = LeafTally<'a>;
    type SerializeStruct = Impossible<(), Error>;
    refuse_all_but_struct_and_seq!();

    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        *self.0 = 0;
        Ok(LeafTally(self.0))
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Error> {
        unexpected()
    }
}

struct LeafTally<'a>(&'a mut usize);

impl SerializeSeq for LeafTally<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, _: &T) -> Result<(), Error> {
        *self.0 += 1;
        Ok(())
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

/// The `MessageSecretsStore` itself.
struct Top<'a, W: Write> {
    out: &'a mut W,
    sink: &'a mut Sink,
    known: &'a BTreeSet<u64>,
    real: bool,
}

impl<'a, W: Write> Serializer for Top<'a, W> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Impossible<(), Error>;
    type SerializeStruct = TopStruct<'a, W>;
    refuse_all_but_struct_and_seq!();

    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        unexpected()
    }

    fn serialize_struct(
        self,
        name: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Error> {
        if name != "MessageSecretsStore" {
            return unexpected();
        }
        self.out.write_all(b"{").map_err(io)?;
        Ok(TopStruct {
            top: self,
            first: true,
            seen: 0,
        })
    }
}

struct TopStruct<'a, W: Write> {
    top: Top<'a, W>,
    first: bool,
    seen: u8,
}

fn key<W: Write>(out: &mut W, first: &mut bool, name: &str) -> Result<(), Error> {
    if !*first {
        out.write_all(b",").map_err(io)?;
    }
    *first = false;
    serde_json::to_writer(&mut *out, name)?;
    out.write_all(b":").map_err(io)
}

impl<W: Write> SerializeStruct for TopStruct<'_, W> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        key(self.top.out, &mut self.first, name)?;
        match name {
            "max_epochs" | "message_secrets" => {
                self.seen += 1;
                serde_json::to_writer(&mut *self.top.out, value)
            }
            "past_epoch_trees" => {
                self.seen += 1;
                value.serialize(Trees {
                    out: &mut *self.top.out,
                    sink: &mut *self.top.sink,
                    known: self.top.known,
                    real: self.top.real,
                })
            }
            _ => unexpected(),
        }
    }

    fn end(self) -> Result<(), Error> {
        if self.seen != 3 {
            return unexpected();
        }
        self.top.out.write_all(b"}").map_err(io)
    }
}

/// `past_epoch_trees`, a `VecDeque<EpochTree>`.
struct Trees<'a, W: Write> {
    out: &'a mut W,
    sink: &'a mut Sink,
    known: &'a BTreeSet<u64>,
    real: bool,
}

impl<'a, W: Write> Serializer for Trees<'a, W> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = TreesSeq<'a, W>;
    type SerializeStruct = Impossible<(), Error>;
    refuse_all_but_struct_and_seq!();

    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        self.out.write_all(b"[").map_err(io)?;
        Ok(TreesSeq {
            trees: self,
            first: true,
        })
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Error> {
        unexpected()
    }
}

struct TreesSeq<'a, W: Write> {
    trees: Trees<'a, W>,
    first: bool,
}

impl<W: Write> SerializeSeq for TreesSeq<'_, W> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        if !self.first {
            self.trees.out.write_all(b",").map_err(io)?;
        }
        self.first = false;
        value.serialize(Tree {
            out: &mut *self.trees.out,
            sink: &mut *self.trees.sink,
            known: self.trees.known,
            real: self.trees.real,
        })
    }

    fn end(self) -> Result<(), Error> {
        self.trees.out.write_all(b"]").map_err(io)
    }
}

/// One `EpochTree`: `epoch`, `message_secrets`, `leaves`, in that order.
struct Tree<'a, W: Write> {
    out: &'a mut W,
    sink: &'a mut Sink,
    known: &'a BTreeSet<u64>,
    real: bool,
}

impl<'a, W: Write> Serializer for Tree<'a, W> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Impossible<(), Error>;
    type SerializeStruct = TreeStruct<'a, W>;
    refuse_all_but_struct_and_seq!();

    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        unexpected()
    }

    fn serialize_struct(
        self,
        name: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Error> {
        if name != "EpochTree" {
            return unexpected();
        }
        self.out.write_all(b"{").map_err(io)?;
        Ok(TreeStruct {
            tree: self,
            first: true,
            epoch: None,
            leaves: false,
        })
    }
}

struct TreeStruct<'a, W: Write> {
    tree: Tree<'a, W>,
    first: bool,
    epoch: Option<u64>,
    leaves: bool,
}

impl<W: Write> SerializeStruct for TreeStruct<'_, W> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        key(self.tree.out, &mut self.first, name)?;
        match name {
            "epoch" => {
                let text = serde_json::to_vec(value)?;
                let epoch = std::str::from_utf8(&text)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| ser::Error::custom("an epoch that is not a number"))?;
                self.epoch = Some(epoch);
                self.tree.out.write_all(&text).map_err(io)
            }
            "message_secrets" => serde_json::to_writer(&mut *self.tree.out, value),
            "leaves" => {
                // The epoch comes first in OpenMLS's field order; a leaves
                // field without one is not the shape this knows.
                let epoch = self
                    .epoch
                    .ok_or_else(|| ser::Error::custom("leaves before the epoch"))?;
                self.leaves = true;
                if !self.tree.real {
                    let mut count = 0;
                    value.serialize(LeafCount(&mut count))?;
                    let most = &mut self.tree.sink.most_leaves;
                    *most = (*most).max(count);
                } else {
                    if self.tree.sink.referenced.contains(&epoch) {
                        return Err(ser::Error::custom("one epoch twice"));
                    }
                    self.tree.sink.referenced.insert(epoch);
                    if !self.tree.known.contains(&epoch) {
                        self.tree
                            .sink
                            .fresh
                            .push((epoch, serde_json::to_vec(value)?));
                    }
                }
                self.tree.out.write_all(&marker(epoch)).map_err(io)
            }
            _ => unexpected(),
        }
    }

    fn end(self) -> Result<(), Error> {
        if self.epoch.is_none() || !self.leaves {
            return unexpected();
        }
        self.tree.out.write_all(b"}").map_err(io)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    // Stand-ins with OpenMLS's names, fields and field order.
    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug, Clone)]
    struct Member {
        index: u32,
        credential: Vec<u8>,
    }
    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug, Clone)]
    #[serde(rename = "EpochTree")]
    struct EpochTree {
        epoch: u64,
        message_secrets: Vec<u8>,
        leaves: Vec<Member>,
    }
    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug, Clone)]
    #[serde(rename = "MessageSecretsStore")]
    struct MessageSecretsStore {
        max_epochs: usize,
        past_epoch_trees: VecDeque<EpochTree>,
        message_secrets: Vec<u8>,
    }

    fn store(epochs: &[u64]) -> MessageSecretsStore {
        MessageSecretsStore {
            max_epochs: 4,
            past_epoch_trees: epochs
                .iter()
                .map(|&epoch| EpochTree {
                    epoch,
                    message_secrets: vec![epoch as u8, 1, 2],
                    leaves: (0..3)
                        .map(|i| Member {
                            index: i,
                            credential: vec![i as u8; 5],
                        })
                        .collect(),
                })
                .collect(),
            message_secrets: vec![9, 9, 9],
        }
    }

    #[test]
    fn a_split_record_reassembles_to_the_bytes_serde_json_writes() {
        let value = store(&[7, 8, 9]);
        let whole = serde_json::to_vec(&value).unwrap();
        let split = split(&value, &BTreeSet::from([7]), 0).unwrap().unwrap();
        assert_eq!(split.referenced, BTreeSet::from([7, 8, 9]));
        assert_eq!(
            split.fresh.iter().map(|(e, _)| *e).collect::<Vec<_>>(),
            vec![8, 9]
        );
        let mut records: std::collections::BTreeMap<u64, Vec<u8>> =
            split.fresh.into_iter().collect();
        records.insert(
            7,
            serde_json::to_vec(&value.past_epoch_trees[0].leaves).unwrap(),
        );
        let back = assemble(&split.main, |e| records.get(&e).cloned()).unwrap();
        assert_eq!(&back[..], &whole[..]);
        let read: MessageSecretsStore = serde_json::from_slice(&back).unwrap();
        assert_eq!(read, value);
        assert!(split.main.len() < whole.len());
    }

    #[test]
    fn a_record_without_markers_reads_as_it_is() {
        let whole = serde_json::to_vec(&store(&[1, 2])).unwrap();
        let back = assemble(&whole, |_| None).unwrap();
        assert_eq!(&back[..], &whole[..]);
    }

    #[test]
    fn a_missing_epoch_is_an_error_and_another_shape_is_refused() {
        let split = split(&store(&[3]), &BTreeSet::new(), 0).unwrap().unwrap();
        assert!(assemble(&split.main, |_| None).is_err());
        assert!(super::split(&vec![1u8, 2, 3], &BTreeSet::new(), 0).is_err());
        #[derive(serde::Serialize)]
        #[serde(rename = "MessageSecretsStore")]
        struct Other {
            max_epochs: usize,
        }
        assert!(super::split(&Other { max_epochs: 1 }, &BTreeSet::new(), 0).is_err());
    }

    #[test]
    fn no_past_epochs_is_nothing_to_split() {
        assert!(split(&store(&[]), &BTreeSet::new(), 0).unwrap().is_none());
    }

    #[test]
    fn only_a_past_epoch_wider_than_the_bound_splits() {
        // Each stand-in epoch holds three leaves.
        let value = store(&[4, 5]);
        assert!(split(&value, &BTreeSet::new(), 3).unwrap().is_none());
        let split = split(&value, &BTreeSet::new(), 2).unwrap().unwrap();
        assert_eq!(split.referenced, BTreeSet::from([4, 5]));
        // One wide epoch is enough, and then every epoch is split.
        let mut uneven = store(&[6, 7]);
        uneven.past_epoch_trees[0].leaves.truncate(1);
        let split = super::split(&uneven, &BTreeSet::new(), 2).unwrap().unwrap();
        assert_eq!(split.referenced, BTreeSet::from([6, 7]));
    }
}

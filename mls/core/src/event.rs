// SPDX-License-Identifier: MIT
//! ENCRYPTED EVENTS: the codec (docs/events.md).
//!
//! An encrypted event is a private group. What an event adds to one is small
//! and all of it is read here, once, for every binding:
//!
//! - `ee`, the event's key of the group's own state ([`read_event_value`],
//!   [`event_state_problem`]);
//! - `rs`, a person's answer, carried by their hello ([`read_answer`],
//!   [`write_answer`]);
//! - the `ei` block of a link preview, the invitation a link holder reads
//!   ([`read_preview`], [`write_preview`]).
//!
//! An event's link is a governed inbox's ([`crate::listing_inbox`]: the
//! version-2 link, the admins' ask keys `lk.ak`, the inbox statement), a
//! group feature, not an event's.
//!
//! The rules a commit is judged by are in [`crate::policy`], which reads
//! `ee` through this module so the judge and the apps cannot disagree about
//! what an event is.
//!
//! ## What is strict, and what is not
//!
//! A commit is refused only for what makes a group an event or keeps it
//! one: `ee` an object, `v` exactly 1, `x` the literal `true` when present,
//! and at most 2,048 bytes serialized.
//! Every other key is a DISPLAY FIELD: a value that does not read is treated
//! as absent by a reader and carried through unchanged by a writer, and
//! never refuses a commit. So a later build can widen a display field
//! without forking the group, and `v` is never bumped for one.
//!
//! ## One door
//!
//! [`event_codec_json`] takes a request object as text and returns a
//! response object as text, like the fixture door, and for the same reason:
//! a string in and a string out crosses the C ABI, JNI and wasm unchanged,
//! so Swift, Kotlin and JavaScript each wrap one function and none of them
//! parses an event on its own. Unlike the fixture door it is always
//! compiled: apps call it in production. `mls/fixtures/events.json` replays
//! it in every binding.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::error::{Error, Result};

/// The state key that makes a group an event.
pub const EVENT_STATE_KEY: &str = "ee";

/// The longest `ee`, serialized compactly, in bytes.
pub const MAX_EVENT_STATE_BYTES: usize = 2_048;
/// The largest integer every binding's JSON number carries exactly.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// The longest sealed preview the server takes, in bytes.
pub const MAX_SEALED_PREVIEW_BYTES: usize = 2_048;
/// The inner bytes of every event's preview: space-padded to this, so the
/// sealed preview is exactly [`MAX_SEALED_PREVIEW_BYTES`] whatever the
/// invitation says (1,998 bytes: the cap less the envelope's overhead).
pub const PREVIEW_INNER_BYTES: usize = MAX_SEALED_PREVIEW_BYTES - crate::envelope::OVERHEAD_BYTES;

const MAX_PLACE_NAME_SCALARS: usize = 200;
const MAX_PLACE_ADDRESS_SCALARS: usize = 300;
const MAX_ZONE_CHARS: usize = 64;
const MAX_THEME_CHARS: usize = 64;
const MAX_CAPACITY: u64 = 100_000;
const MAX_PLUS_ONES: u64 = 20;
const MAX_NOTE_SCALARS: usize = 500;
const MAX_HOST_NAME_SCALARS: usize = 100;
const MAX_EXCERPT_SCALARS: usize = 140;

/// The state keys an event's state never carries (rule 3). `d`, a group's
/// description, is among them: an event's description is its topic `t`,
/// which its invitation excerpts, and one event never holds two. So is
/// `inv`: an invitation is a two-person group of its own, so an event's own
/// state can never claim to be one (or one answered Join).
pub const CHAT_ONLY_KEYS: [&str; 13] = [
    "dm", "cm", "cg", "ev", "lst", "sh", "org", "bot", "bots", "bat", "bap", "d", "inv",
];

fn scalars(s: &str) -> usize {
    s.chars().count()
}

/// An integer from 1 to 2^53 − 1, written as a JSON integer.
fn instant(v: &Value) -> Option<u64> {
    v.as_u64()
        .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n) && v.is_u64())
}

fn bounded(v: &Value, max: u64) -> Option<u64> {
    v.as_u64().filter(|n| v.is_u64() && (1..=max).contains(n))
}

fn is_zone(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ZONE_CHARS
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'-'))
}

fn is_theme(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_THEME_CHARS
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The literal `true`, when the key is present at all.
fn flag(map: &Map<String, Value>, key: &str) -> Option<bool> {
    match map.get(key) {
        None => Some(false),
        Some(Value::Bool(true)) => Some(true),
        Some(_) => None,
    }
}

/// `s`, `e` and `z` as `ee` and a preview's `ei` both carry them, into
/// `out`. Display fields: one that does not read is left out, and with it
/// what depends on it (an `e` or a `z` without a readable `s`).
fn read_time(map: &Map<String, Value>, out: &mut Map<String, Value>) {
    let Some(start) = map.get("s").and_then(instant) else {
        return;
    };
    out.insert("s".into(), start.into());
    if let Some(end) = map.get("e").and_then(instant).filter(|end| *end > start) {
        out.insert("e".into(), end.into());
    }
    if let Some(zone) = map.get("z").and_then(Value::as_str).filter(|z| is_zone(z)) {
        out.insert("z".into(), zone.into());
    }
}

fn read_place(v: &Value) -> Option<Value> {
    let place = v.as_object()?;
    let name = place.get("n")?.as_str()?.trim();
    if name.is_empty() || scalars(name) > MAX_PLACE_NAME_SCALARS {
        return None;
    }
    let address = match place.get("c") {
        None => "",
        Some(c) => c.as_str()?,
    };
    if scalars(address) > MAX_PLACE_ADDRESS_SCALARS {
        return None;
    }
    let mut out = Map::new();
    out.insert("n".into(), name.into());
    out.insert("c".into(), address.into());
    match (place.get("la"), place.get("lo")) {
        (None, None) => {}
        (Some(la), Some(lo)) => {
            let (la_f, lo_f) = (la.as_f64()?, lo.as_f64()?);
            if !la_f.is_finite() || !lo_f.is_finite() || la_f.abs() > 90.0 || lo_f.abs() > 180.0 {
                return None;
            }
            out.insert("la".into(), la.clone());
            out.insert("lo".into(), lo.clone());
        }
        _ => return None,
    }
    Some(Value::Object(out))
}

/// A 32-byte key as the state writes it: 43 canonical unpadded base64url
/// characters.
fn key32(v: &Value) -> Option<[u8; 32]> {
    let text = v.as_str().filter(|t| t.len() == 43)?;
    let bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()?;
    (URL_SAFE_NO_PAD.encode(bytes) == text).then_some(bytes)
}

/// An `ee` value as every reader reads it, or `None` when it does not make
/// the group an event: not an object, a `v` other than 1 or an `x` that is
/// not `true` (docs/events.md §The event state). Its length is bounded on the bytes its
/// writer wrote, by [`event_bytes_fit`], wherever a state's bytes are
/// judged; a parsed value has no length of its own. The answer
/// holds the keys this build knows; a display field that does not read is
/// left out (the module header), and `pa` is written out with its default.
pub fn read_event_value(value: &Value) -> Option<Map<String, Value>> {
    let ee = value.as_object()?;
    let v = ee.get("v")?;
    if !(v.is_u64() && v.as_u64() == Some(1)) {
        return None;
    }
    let canceled = flag(ee, "x")?;
    let mut out = Map::new();
    out.insert("v".into(), 1.into());
    read_time(ee, &mut out);
    if let Some(place) = ee.get("p").and_then(read_place) {
        out.insert("p".into(), place);
    }
    let shown = ee
        .get("pa")
        .and_then(Value::as_str)
        .filter(|pa| matches!(*pa, "rsvp" | "day" | "2h"))
        .unwrap_or("rsvp");
    out.insert("pa".into(), shown.into());
    if let Some(theme) = ee.get("th").and_then(Value::as_str).filter(|t| is_theme(t)) {
        out.insert("th".into(), theme.into());
    }
    if let Some(cap) = ee.get("cap").and_then(|v| bounded(v, MAX_CAPACITY)) {
        out.insert("cap".into(), cap.into());
    }
    if let Some(most) = ee.get("mg").and_then(|v| bounded(v, MAX_PLUS_ONES)) {
        out.insert("mg".into(), most.into());
    }
    for key in ["cal", "hd", "hg"] {
        if ee.get(key) == Some(&Value::Bool(true)) {
            out.insert(key.into(), true.into());
        }
    }
    if canceled {
        out.insert("x".into(), true.into());
    }
    Some(out)
}

/// Whether the `ee` a state's BYTES carry is within
/// [`MAX_EVENT_STATE_BYTES`]: the length of the value exactly as its writer
/// wrote it, from its opening brace to its closing one. Measured on the
/// raw bytes and never on a re-serialization, so every implementation
/// counts the same bytes whatever its JSON writer does with numbers,
/// escapes or key order. True for a state with no `ee`; false for bytes
/// that are not a JSON object, or that write `ee` twice.
pub fn event_bytes_fit(meta: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct OnlyEvent<'a> {
        #[serde(borrow, default)]
        ee: Option<&'a serde_json::value::RawValue>,
    }
    match serde_json::from_slice::<OnlyEvent<'_>>(meta) {
        Ok(state) => state
            .ee
            .is_none_or(|raw| raw.get().len() <= MAX_EVENT_STATE_BYTES),
        Err(_) => false,
    }
}

/// The readable `ee` of a parsed state, or `None` when the state carries
/// none or one that does not read.
pub fn event_of(state: &Map<String, Value>) -> Option<Map<String, Value>> {
    state.get(EVENT_STATE_KEY).and_then(read_event_value)
}

/// Whether a state value (the group meta's bytes) carries a top-level `ee`
/// key at all, readable or not: what makes a commit require
/// `peachy_events` ([`crate::group_meta::group_context_extensions_with_meta`]).
pub fn carries_event_key(meta: &[u8]) -> bool {
    matches!(
        serde_json::from_slice::<Value>(meta),
        Ok(Value::Object(map)) if map.contains_key(EVENT_STATE_KEY)
    )
}

/// What is wrong with a state as an event's (rule 3 of docs/protocol/
/// events.md §The rules), or `None` when it is a state an event keeps: a
/// readable `ee`, `acp` of `true`, a non-empty `adm`, `pol.add` and
/// `pol.meta` both `"adm"`, a readable `stk`, and no chat-only key. Whether
/// `stk` names the keys the hosts' leaves carry is
/// [`crate::stamps::judge_leaf_keys`]'s, on every commit.
pub fn event_state_problem(state: &Map<String, Value>) -> Option<&'static str> {
    if event_of(state).is_none() {
        return Some("ee does not read");
    }
    if state.get("acp") != Some(&Value::Bool(true)) {
        return Some("acp is not true");
    }
    if crate::orders::admins(&Value::Object(state.clone())).is_empty() {
        return Some("adm names no admin");
    }
    let rule = |key: &str| {
        state
            .get("pol")
            .and_then(|p| p.get(key))
            .and_then(Value::as_str)
    };
    if rule("add") != Some("adm") {
        return Some("pol.add is not adm");
    }
    if rule("meta") != Some("adm") {
        return Some("pol.meta is not adm");
    }
    // AN EVENT IS GOVERNED: its state names its hosts' stamp keys, so the
    // delivery service takes only a commit a host's device stamped.
    if !state.contains_key(crate::stamps::STAMP_KEYS_KEY) || crate::stamps::entries(state).is_none()
    {
        return Some("stk does not read");
    }
    if CHAT_ONLY_KEYS.iter().any(|key| state.contains_key(*key)) {
        return Some("a chat-only key");
    }
    None
}

/// Whether `state` is one an event keeps ([`event_state_problem`]).
pub fn state_keeps_event(state: &Map<String, Value>) -> bool {
    event_state_problem(state).is_none()
}

/// A whole state value read strictly, as a new state is: JSON with no
/// duplicate key at any depth, an object, `v` exactly 1, and an `ee` (if
/// any) within its length.
fn strict_state(meta: &str) -> Option<Map<String, Value>> {
    serde_json::from_str::<crate::policy::NoDuplicateKeys>(meta).ok()?;
    if !event_bytes_fit(meta.as_bytes()) {
        return None;
    }
    match serde_json::from_str::<Value>(meta).ok()? {
        Value::Object(map) if map.get("v").and_then(Value::as_u64) == Some(1) => Some(map),
        _ => None,
    }
}

// ---- Answers --------------------------------------------------------------

/// An answer, as read: `s`, `g` (0 for a `no`), `q` and its sequence `n`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: String,
    pub plus_ones: u64,
    pub note: String,
    pub sequence: u64,
}

impl Answer {
    fn json(&self) -> Value {
        json!({"s": self.status, "g": self.plus_ones, "q": self.note, "n": self.sequence})
    }
}

/// THE TIE-BREAK between two answers of one person with the same `n`
/// (two of their devices answering in the same millisecond): the SHA-256 of
/// the hello's plaintext, in lowercase hex. The answer whose hello hashes
/// LOWER wins, so every device keeps the same one whatever order its
/// mailbox delivered them in.
pub fn answer_tie(text: &str) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The `n` of a new answer: one more than the greatest `n` the device holds
/// for its own account in the event (`prior`, 0 for none), or the wall
/// clock in milliseconds when that is later. So a device that lost what it
/// held (a restore, a second device that never saw the first's answer)
/// still numbers its answer above the old one, and one whose clock is wrong
/// still never numbers below what it has seen.
pub fn next_answer_number(prior: u64, now_ms: u64) -> Result<u64> {
    let next = prior.saturating_add(1).max(now_ms);
    if (1..=MAX_SAFE_INTEGER).contains(&next) {
        Ok(next)
    } else {
        Err(Error::invalid("an answer's number is out of range"))
    }
}

/// An access key as a hello and a transcript frame carry it: standard
/// padded base64 of exactly 16 bytes.
fn is_access_key(s: &str) -> bool {
    s.len() == 24
        && base64::engine::general_purpose::STANDARD
            .decode(s)
            .is_ok_and(|bytes| bytes.len() == 16)
}

fn read_rs(v: &Value, max_plus_ones: Option<u64>) -> Option<Answer> {
    let rs = v.as_object()?;
    let status = rs
        .get("s")?
        .as_str()
        .filter(|s| matches!(*s, "going" | "maybe" | "no"))?;
    let mut plus_ones = match rs.get("g") {
        None => 0,
        Some(g) => g.as_u64().filter(|n| g.is_u64() && *n <= MAX_PLUS_ONES)?,
    };
    if status == "no" {
        plus_ones = 0;
    }
    if let Some(max) = max_plus_ones {
        plus_ones = plus_ones.min(max);
    }
    let note = match rs.get("q") {
        None => "",
        Some(q) => q.as_str().filter(|q| scalars(q) <= MAX_NOTE_SCALARS)?,
    };
    let sequence = instant(rs.get("n")?)?;
    Some(Answer {
        status: status.into(),
        plus_ones,
        note: note.into(),
        sequence,
    })
}

/// THE ANSWER A HELLO CARRIES (docs/events.md §Answers): read a
/// hello's plaintext and give its `rs`, or `None` when the payload is not a
/// hello (docs/sealed-messages.md §Hellos: strict JSON, `v` the
/// number 1, a valid `ak`), carries no `rs`, or carries one that does not
/// read. A hello whose `rs` does not read is still a hello: its key is kept
/// by the caller's own hello reader, and its answer changes nothing.
/// `max_plus_ones` is the event's `ee.mg` (0 when it names none), which
/// caps `g`.
///
/// Per person the valid answer with the greatest `n` wins, and between
/// equal `n` the one whose hello hashes lower ([`answer_tie`]): the
/// caller's to keep.
pub fn read_answer(text: &str, max_plus_ones: Option<u64>) -> Option<Answer> {
    serde_json::from_str::<crate::policy::NoDuplicateKeys>(text).ok()?;
    let Value::Object(hello) = serde_json::from_str::<Value>(text).ok()? else {
        return None;
    };
    if hello.get("peachy").and_then(Value::as_str) != Some("hello") {
        return None;
    }
    let v = hello.get("v")?;
    if !(v.is_u64() && v.as_u64() == Some(1)) {
        return None;
    }
    hello.get("ak")?.as_str().filter(|ak| is_access_key(ak))?;
    read_rs(hello.get("rs")?, max_plus_ones)
}

/// A hello carrying its sender's answer, as a device sends it:
/// `{"peachy":"hello","v":1,"ak":…,"rs":{"s":…,"g":…,"q":…,"n":…}}`, `g`
/// left out when 0 and `q` when empty. `sequence` is the answer's `n`: a
/// new answer's from [`next_answer_number`], and the same `n` again when
/// the device only repeats its answer in a later hello.
pub fn write_answer(
    access_key: &str,
    status: &str,
    plus_ones: u64,
    note: &str,
    sequence: u64,
) -> Result<String> {
    if !is_access_key(access_key) {
        return Err(Error::invalid("an access key is base64 of 16 bytes"));
    }
    if !matches!(status, "going" | "maybe" | "no") {
        return Err(Error::invalid("an answer is going, maybe or no"));
    }
    if plus_ones > MAX_PLUS_ONES {
        return Err(Error::invalid("an answer brings at most 20 plus-ones"));
    }
    if scalars(note) > MAX_NOTE_SCALARS {
        return Err(Error::invalid("an answer's note is at most 500 characters"));
    }
    if !(1..=MAX_SAFE_INTEGER).contains(&sequence) {
        return Err(Error::invalid("an answer's sequence is out of range"));
    }
    let text = |v: &str| serde_json::to_string(v).map_err(|e| Error::invalid(e.to_string()));
    let mut out = format!(
        "{{\"peachy\":\"hello\",\"v\":1,\"ak\":{},\"rs\":{{\"s\":{}",
        text(access_key)?,
        text(status)?
    );
    if plus_ones > 0 && status != "no" {
        out.push_str(&format!(",\"g\":{plus_ones}"));
    }
    if !note.is_empty() {
        out.push_str(&format!(",\"q\":{}", text(note)?));
    }
    out.push_str(&format!(",\"n\":{sequence}}}}}"));
    Ok(out)
}

// ---- The invitation -------------------------------------------------------

fn read_preview_event(v: &Value) -> Option<Map<String, Value>> {
    let ei = v.as_object()?;
    if !(ei.get("v")?.is_u64() && ei.get("v")?.as_u64() == Some(1)) {
        return None;
    }
    let mut out = Map::new();
    out.insert("v".into(), 1.into());
    read_time(ei, &mut out);
    let host = ei
        .get("h")?
        .as_str()
        .filter(|h| scalars(h) <= MAX_HOST_NAME_SCALARS)?;
    out.insert("h".into(), host.into());
    if let Some(excerpt) = ei
        .get("d")
        .and_then(Value::as_str)
        .filter(|d| scalars(d) <= MAX_EXCERPT_SCALARS)
    {
        out.insert("d".into(), excerpt.into());
    }
    if flag(ei, "x")? {
        out.insert("x".into(), true.into());
    }
    Some(out)
}

/// A preview's `ak`, the admins' ask keys of a governed inbox
/// (docs/sealed-messages.md §A governed inbox): an asker seals its
/// ask to every one listed. A display field: a key that does not read is
/// left out, and a value that is not a list reads as absent.
fn read_ask_keys(v: &Value) -> Option<Value> {
    let keys = v
        .as_array()?
        .iter()
        .filter(|key| key32(key).is_some())
        .take(crate::listing_inbox::MAX_ASK_KEYS)
        .cloned()
        .collect();
    Some(Value::Array(keys))
}

/// Read an event's invitation: a link preview's inner bytes with a readable
/// `ei` block. `None` for a preview that is not an event's (no `ei`, or one
/// whose `v`, `h` or `x` does not read), or that breaks the preview's own
/// rules. `a`, the cover's pointer, is passed through when it is an object
/// and dropped otherwise; `ak`, the admins' ask keys, when it is a list; the
/// time and the excerpt are display fields, left out when they do not read.
pub fn read_preview(text: &str) -> Option<Map<String, Value>> {
    serde_json::from_str::<crate::policy::NoDuplicateKeys>(text).ok()?;
    let Value::Object(preview) = serde_json::from_str::<Value>(text).ok()? else {
        return None;
    };
    if preview.get("v").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let name = preview.get("n")?.as_str()?;
    // The count of guests never leaves the group.
    if preview.get("c")?.as_u64() != Some(0) {
        return None;
    }
    let approval = preview.get("ap")?.as_bool()?;
    let ei = read_preview_event(preview.get("ei")?)?;
    let mut out = Map::new();
    out.insert("n".into(), name.into());
    out.insert("ap".into(), approval.into());
    if let Some(Value::Object(a)) = preview.get("a") {
        out.insert("a".into(), Value::Object(a.clone()));
    }
    if let Some(keys) = preview.get("ak").and_then(read_ask_keys) {
        out.insert("ak".into(), keys);
    }
    out.insert("ei".into(), Value::Object(ei));
    Some(out)
}

fn first_scalars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// The inner bytes of an event's link preview:
/// `{"v":1,"n":…,"c":0,"ap":…,"a":{…},"ak":[…],"ei":{…}}` in that key order, padded
/// with spaces to exactly [`PREVIEW_INNER_BYTES`], so every event's sealed
/// preview is the server's cap whatever it says. `event` is the `ei`
/// block's source: `s`, `e`, `z` as the state's `ee` carries them, `h` the
/// first admin's own public name, `d` the topic and `x` for a canceled
/// event. `ask_keys` is the preview's `ak`: the admins' ask keys of the
/// link's governed inbox (unpadded base64url, 32 bytes each), written as
/// given, ahead of the excerpt and the cover, since an invitation without
/// them takes no ask an admin can open; only past what fits with neither do
/// the last ones give way. The writer cuts `h` to 100 scalars and
/// `d` to the topic's first 140, strips the cover pointer's delete token
/// `x`, and under `hide` (the state's `ee.hd`) writes an empty name, no
/// cover and no excerpt. When the invitation would pass the length it drops
/// the excerpt, then the cover, then the last ask keys.
pub fn write_preview(
    name: &str,
    approval: bool,
    cover: Option<&Map<String, Value>>,
    hide: bool,
    ask_keys: &[&str],
    event: &Map<String, Value>,
) -> Result<String> {
    let mut time = Map::new();
    read_time(event, &mut time);
    let host = match event.get("h") {
        None => "",
        Some(h) => h
            .as_str()
            .ok_or_else(|| Error::invalid("the host's name is not a string"))?,
    };
    let excerpt = match event.get("d") {
        None => "",
        Some(d) => d
            .as_str()
            .ok_or_else(|| Error::invalid("the description is not a string"))?,
    };
    let canceled =
        flag(event, "x").ok_or_else(|| Error::invalid("x is the literal true or absent"))?;
    if ask_keys.len() > crate::listing_inbox::MAX_ASK_KEYS
        || ask_keys
            .iter()
            .any(|key| key32(&Value::from(*key)).is_none())
    {
        return Err(Error::invalid("an ask key is 32 bytes as base64url"));
    }
    let cover = cover.filter(|_| !hide).map(|pointer| {
        let mut pointer = pointer.clone();
        pointer.remove("x");
        pointer
    });
    let excerpt = if hide {
        String::new()
    } else {
        first_scalars(excerpt, MAX_EXCERPT_SCALARS)
    };
    let text = |v: &str| serde_json::to_string(v).map_err(|e| Error::invalid(e.to_string()));
    let build = |ask_keys: &[&str], with_excerpt: bool, with_cover: bool| -> Result<String> {
        let mut out = format!(
            "{{\"v\":1,\"n\":{},\"c\":0,\"ap\":{approval}",
            text(if hide { "" } else { name })?
        );
        if let Some(pointer) = cover.as_ref().filter(|_| with_cover) {
            out.push_str(&format!(
                ",\"a\":{}",
                serde_json::to_string(pointer).map_err(|e| Error::invalid(e.to_string()))?
            ));
        }
        if !ask_keys.is_empty() {
            out.push_str(&format!(
                ",\"ak\":{}",
                serde_json::to_string(ask_keys).map_err(|e| Error::invalid(e.to_string()))?
            ));
        }
        out.push_str(",\"ei\":{\"v\":1");
        for key in ["s", "e"] {
            if let Some(n) = time.get(key).and_then(Value::as_u64) {
                out.push_str(&format!(",\"{key}\":{n}"));
            }
        }
        if let Some(zone) = time.get("z").and_then(Value::as_str) {
            out.push_str(&format!(",\"z\":{}", text(zone)?));
        }
        out.push_str(&format!(
            ",\"h\":{}",
            text(&first_scalars(host, MAX_HOST_NAME_SCALARS))?
        ));
        if with_excerpt && !excerpt.is_empty() {
            out.push_str(&format!(",\"d\":{}", text(&excerpt)?));
        }
        if canceled {
            out.push_str(",\"x\":true");
        }
        out.push_str("}}");
        Ok(out)
    };
    let pad = |mut out: String| {
        out.push_str(&" ".repeat(PREVIEW_INNER_BYTES - out.len()));
        out
    };
    for (with_excerpt, with_cover) in [(true, true), (false, true), (false, false)] {
        let out = build(ask_keys, with_excerpt, with_cover)?;
        if out.len() <= PREVIEW_INNER_BYTES {
            return Ok(pad(out));
        }
    }
    // PAST ITS HOSTS' CEILING (an event may name 64 hosts; the longest
    // title and host name leave room for about 22 ask keys, ASCII ones for
    // about 35): the last hosts' keys give way, so the invitation still
    // publishes, carrying the first hosts' in `adm` order. Those hosts'
    // devices open every ask; the others open none until a host steps down.
    // Failing instead left every invitation of a large event unpublished.
    let mut kept = ask_keys.len();
    while kept > 1 {
        kept -= 1;
        let out = build(&ask_keys[..kept], false, false)?;
        if out.len() <= PREVIEW_INNER_BYTES {
            return Ok(pad(out));
        }
    }
    Err(Error::invalid("the invitation does not fit a preview"))
}

// ---- The door -------------------------------------------------------------

fn field<'a>(request: &'a Map<String, Value>, key: &str) -> Result<&'a Value> {
    request
        .get(key)
        .ok_or_else(|| Error::invalid(format!("the request names no `{key}`")))
}

fn text_field<'a>(request: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    field(request, key)?
        .as_str()
        .ok_or_else(|| Error::invalid(format!("`{key}` is not a string")))
}

fn optional_u64(request: &Map<String, Value>, key: &str) -> Result<Option<u64>> {
    match request.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| Error::invalid(format!("`{key}` is not a non-negative integer"))),
    }
}

/// THE DOOR: one request object in, one response object out, both JSON
/// text. `op` names the call:
///
/// | `op` | Request | Response |
/// |---|---|---|
/// | `readState` | `meta`: the group's state, as text | `present`: the state writes an `ee` key at all, readable or not; `event`: the `ee` as read (known keys, display fields that do not read left out, `pa` defaulted) or null |
/// | `checkFoundingState` | `meta` | `ok`, and `problem` when not: what rule 3 or the strict reader refuses |
/// | `readAnswer` | `text`: a hello's plaintext; optional `mg` (the event's `ee.mg`, 0 for none) | `rs`: `{s, g, q, n}` or null; with an answer, `tie`: the hello's SHA-256 in hex (equal `n`: the lower `tie` wins) |
/// | `writeAnswer` | `ak`, `s`; a new answer: `now` (unix ms) and `prior` (the greatest `n` held for the account, 0 or absent for none), numbered `max(prior + 1, now)`; a repeat: `n`; optional `g`, `q` | `text`: the hello, `n`, `tie` |
/// | `readPreview` | `text`: the preview's inner bytes | `preview`: `{n, ap, a?, ak?, ei}` or null |
/// | `writePreview` | `n`, `ap`, `ei`; optional `a`, `hd`, `ak` (the admins' ask keys of the link's inbox) | `text`, space-padded to 1,998 bytes |
///
/// The link and its asks are a governed inbox's, asked through
/// [`crate::listing_inbox::governed_inbox_json`].
///
/// A request that is not an object, names no known `op`, or lacks an
/// argument is an error ([`Error::InvalidArgument`]); a value that merely
/// does not read is a null in the response.
pub fn event_codec_json(request_json: &str) -> Result<String> {
    let Ok(Value::Object(request)) = serde_json::from_str::<Value>(request_json) else {
        return Err(Error::invalid("an event codec request is a JSON object"));
    };
    let response = match text_field(&request, "op")? {
        "readState" => {
            let meta = text_field(&request, "meta")?;
            let state = strict_state(meta);
            json!({
                "present": carries_event_key(meta.as_bytes()),
                "event": state.as_ref().and_then(event_of).map(Value::Object),
            })
        }
        "checkFoundingState" => {
            let meta = text_field(&request, "meta")?;
            let problem = if meta.len() > crate::group_meta::MAX_GROUP_META_BYTES {
                Some("the state is too long")
            } else {
                match strict_state(meta) {
                    None => Some("the state does not read"),
                    Some(state) => event_state_problem(&state),
                }
            };
            match problem {
                None => json!({"ok": true}),
                Some(problem) => json!({"ok": false, "problem": problem}),
            }
        }
        "readAnswer" => {
            let text = text_field(&request, "text")?;
            match read_answer(text, optional_u64(&request, "mg")?) {
                Some(answer) => json!({"rs": answer.json(), "tie": answer_tie(text)}),
                None => json!({"rs": null}),
            }
        }
        "writeAnswer" => {
            // A new answer is numbered here (`prior`, `now`); a repeat of
            // the answer the device holds names its `n`.
            let sequence = match optional_u64(&request, "n")? {
                Some(n) => n,
                None => next_answer_number(
                    optional_u64(&request, "prior")?.unwrap_or(0),
                    optional_u64(&request, "now")?
                        .ok_or_else(|| Error::invalid("the request names no `n` and no `now`"))?,
                )?,
            };
            let text = write_answer(
                text_field(&request, "ak")?,
                text_field(&request, "s")?,
                optional_u64(&request, "g")?.unwrap_or(0),
                match request.get("q") {
                    None | Some(Value::Null) => "",
                    Some(_) => text_field(&request, "q")?,
                },
                sequence,
            )?;
            json!({"tie": answer_tie(&text), "text": text, "n": sequence})
        }
        "readPreview" => {
            let preview = read_preview(text_field(&request, "text")?);
            json!({"preview": preview.map(Value::Object)})
        }
        "writePreview" => {
            let approval = field(&request, "ap")?
                .as_bool()
                .ok_or_else(|| Error::invalid("`ap` is not a boolean"))?;
            let cover = match request.get("a") {
                None | Some(Value::Null) => None,
                Some(Value::Object(pointer)) => Some(pointer),
                Some(_) => return Err(Error::invalid("`a` is not an object")),
            };
            let hide = match request.get("hd") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(hide)) => *hide,
                Some(_) => return Err(Error::invalid("`hd` is not a boolean")),
            };
            let ask_keys: Vec<&str> = match request.get("ak") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(keys)) => keys
                    .iter()
                    .map(|key| {
                        key.as_str()
                            .ok_or_else(|| Error::invalid("an ask key is text"))
                    })
                    .collect::<Result<_>>()?,
                Some(_) => return Err(Error::invalid("`ak` is not a list")),
            };
            let event = field(&request, "ei")?
                .as_object()
                .ok_or_else(|| Error::invalid("`ei` is not an object"))?;
            let text = write_preview(
                text_field(&request, "n")?,
                approval,
                cover,
                hide,
                &ask_keys,
                event,
            )?;
            json!({ "text": text })
        }
        other => return Err(Error::invalid(format!("unknown event codec op {other:?}"))),
    };
    serde_json::to_string(&response).map_err(|err| Error::invalid(err.to_string()))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    const AK: &str = "AAECAwQFBgcICQoLDA0ODw==";

    fn call(request: Value) -> Value {
        serde_json::from_str(&event_codec_json(&request.to_string()).expect("the door answers"))
            .expect("a response is JSON")
    }

    #[test]
    fn an_answer_rides_a_hello_and_a_no_brings_nobody() {
        let text = write_answer(AK, "going", 2, "late", 5).unwrap();
        assert_eq!(
            text,
            r#"{"peachy":"hello","v":1,"ak":"AAECAwQFBgcICQoLDA0ODw==","rs":{"s":"going","g":2,"q":"late","n":5}}"#
        );
        let read = read_answer(&text, Some(1)).unwrap();
        assert_eq!(
            (read.plus_ones, read.note.as_str(), read.sequence),
            (1, "late", 5)
        );
        let no = write_answer(AK, "no", 3, "", 6).unwrap();
        assert_eq!(read_answer(&no, None).unwrap().plus_ones, 0);
        // A plain hello carries no answer.
        assert!(read_answer(
            r#"{"peachy":"hello","v":1,"ak":"AAECAwQFBgcICQoLDA0ODw=="}"#,
            None
        )
        .is_none());
    }

    #[test]
    fn every_sealed_preview_is_the_cap() {
        assert_eq!(
            crate::envelope::padded_envelope_len(PREVIEW_INNER_BYTES),
            MAX_SEALED_PREVIEW_BYTES
        );
        let ei = json!({"s": 10, "z": "UTC", "h": "Nadia", "d": "x".repeat(300)});
        let text =
            write_preview("Rooftop", true, None, false, &[], ei.as_object().unwrap()).unwrap();
        assert_eq!(text.len(), PREVIEW_INNER_BYTES);
        let read = read_preview(&text).unwrap();
        assert_eq!(read["ei"]["d"].as_str().unwrap().len(), 140);
        let hidden =
            write_preview("Rooftop", true, None, true, &[], ei.as_object().unwrap()).unwrap();
        assert_eq!(hidden.len(), PREVIEW_INNER_BYTES);
        let read = read_preview(&hidden).unwrap();
        assert_eq!(read["n"], "");
        assert!(read["ei"].get("d").is_none());
    }

    #[test]
    fn the_length_is_the_bytes_as_written() {
        let fits = format!(
            r#"{{"v":1,"ee":{{"v":1,"zz":"{}"}}}}"#,
            "y".repeat(2_048 - 15)
        );
        assert!(event_bytes_fit(fits.as_bytes()));
        let spaced = format!(r#"{{"v":1,"ee":{{"v":1{}}}}}"#, " ".repeat(2_048));
        assert!(!event_bytes_fit(spaced.as_bytes()));
        assert!(event_bytes_fit(br#"{"v":1,"n":"a chat"}"#));
        assert!(!event_bytes_fit(br#"{"ee":{"v":1},"ee":{"v":1}}"#));
    }

    #[test]
    fn a_new_answer_is_numbered_past_what_is_held_and_by_the_clock() {
        assert_eq!(
            next_answer_number(0, 1_795_000_000_000).unwrap(),
            1_795_000_000_000
        );
        assert_eq!(
            next_answer_number(1_795_000_000_000, 5).unwrap(),
            1_795_000_000_001
        );
        assert!(next_answer_number(MAX_SAFE_INTEGER, 5).is_err());
        assert_ne!(answer_tie("a"), answer_tie("b"));
        assert_eq!(answer_tie("a").len(), 64);
    }

    #[test]
    fn an_events_own_state_never_carries_an_invitation() {
        let meta = r#"{"v":1,"n":"R","adm":["aaaaaaaa-0000-4000-8000-000000000000"],"stk":[],"pol":{"add":"adm","meta":"adm"},"acp":true,"ee":{"v":1,"s":5}}"#;
        assert_eq!(
            call(json!({"op": "checkFoundingState", "meta": meta}))["ok"],
            true
        );
        // A founding that carries `inv`, answered Join or not, is refused: a
        // stranger's event can never pass itself off as an invitation.
        for inv in [
            r#""inv":{"t":"dGFn","r":"join"},"#,
            r#""inv":{"t":"dGFn"},"#,
            r#""inv":{"t":"dGFn","ee":true},"#,
        ] {
            let carrying = meta.replace(r#""acp":true,"#, &format!(r#""acp":true,{inv}"#));
            let answer = call(json!({"op": "checkFoundingState", "meta": carrying}));
            assert_eq!(answer["ok"], false, "{inv}");
            assert_eq!(answer["problem"], "a chat-only key", "{inv}");
        }
        // An invitation's own state, with no `ee` of its own, is no event,
        // and the rule touches nothing outside events.
        assert!(!carries_event_key(
            br#"{"v":1,"n":"R","inv":{"t":"dGFn","r":"join","ee":true}}"#
        ));
    }

    #[test]
    fn the_door_reads_a_state_and_a_display_field_never_refuses() {
        let meta = r#"{"v":1,"n":"R","adm":["aaaaaaaa-0000-4000-8000-000000000000"],"stk":[],"pol":{"add":"adm","meta":"adm"},"acp":true,"ee":{"v":1,"s":5,"pa":"now","cap":0}}"#;
        let read = call(json!({"op": "readState", "meta": meta}));
        assert_eq!(read["event"], json!({"v": 1, "s": 5, "pa": "rsvp"}));
        assert_eq!(
            call(json!({"op": "checkFoundingState", "meta": meta}))["ok"],
            true
        );
        let chat = meta.replace(r#""acp":true,"#, "");
        assert_eq!(
            call(json!({"op": "checkFoundingState", "meta": chat}))["ok"],
            false
        );
        let ungoverned = meta.replace(r#""stk":[],"#, "");
        assert_eq!(
            call(json!({"op": "checkFoundingState", "meta": ungoverned}))["problem"],
            "stk does not read"
        );
    }
}

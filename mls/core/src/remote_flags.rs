// SPDX-License-Identifier: MIT
//! REMOTE FLAGS: the one evaluator every client runs on the document the
//! delivery service serves (`GetRemoteConfig`), and what a core keeps of the
//! answer (docs/mls-core.md §Remote flags).
//!
//! The document is the same for every caller and says nothing about who asks.
//! Each device evaluates it here, against ITS OWN compiled registry:
//!
//! - A name the registry does not carry is ignored, and so is a rule whose
//!   kind differs from the registry's: the compiled default stands (a kill on,
//!   a `rollout` and a `one_way` flag off). So a flag can only turn on code
//!   compiled into the build that reads it.
//! - A held one-way flag is on whatever the document says. A one-way flag
//!   that evaluates on joins the held set, which never shrinks; the app keeps
//!   it across launches and hands it back in.
//! - Otherwise a rule is on when it is served on, the platform is one the
//!   registry lists, the build is at or above that platform's `min_builds`
//!   entry (integers on native, the stamp's string order on the web) and not
//!   one of `except_builds`, the channel is listed (when any are), the server
//!   time is at or past `not_before`, and the share selects.
//! - The share: `d = SHA-256(prefix ‖ name ‖ 0x00 ‖ user id)`, `word` the
//!   big-endian u32 of `d[0..4]`, `bucket = (word × 1 000 000) >> 32`;
//!   selected when the share is everyone, or when signed in and
//!   `bucket < parts_per_million`. The prefix is `"peachy flag\0"`, or the
//!   client-refusal ratchet's `"peachy client refusal\0"` for a name carried
//!   over from it, so an account it selected stays selected. Raising a share
//!   only adds accounts; every device of one account lands in one bucket.
//!
//! `mls/fixtures/remote-flags.json` pins all of it, replayed through every
//! binding and by the server's own TypeScript twin of it.
//!
//! ## The document's bytes
//!
//! A client hands the core `RemoteConfig` exactly as it received it,
//! serialized as protobuf ([`decode_config`]): no binding re-shapes it, so
//! no binding can drop a field. Fields this build does not know are skipped,
//! so a later field changes nothing here. Empty bytes are the empty
//! document: a device that never fetched one evaluates every flag to its
//! compiled default.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};

/// A share of everyone, in parts per million.
pub const PPM_ALL: u32 = 1_000_000;
const BUCKET_PREFIX: &[u8] = b"peachy flag\0";
const LEGACY_BUCKET_PREFIX: &[u8] = b"peachy client refusal\0";

/// A flag's kind, as the registry and the document name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagKind {
    /// Compiled default off; the server turns it on.
    Gradual,
    /// Compiled default on; the server turns it off.
    Kill,
    /// Default off; once on for a device, on for good.
    OneWay,
}

impl FlagKind {
    /// The compiled default: a kill is on until the server turns it off.
    pub fn compiled_default(self) -> bool {
        self == Self::Kill
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "rollout" => Some(Self::Gradual),
            "kill" => Some(Self::Kill),
            "one_way" => Some(Self::OneWay),
            _ => None,
        }
    }

    fn from_wire(value: i32) -> Option<Self> {
        match value {
            1 => Some(Self::Gradual),
            2 => Some(Self::Kill),
            3 => Some(Self::OneWay),
            _ => None,
        }
    }

    #[cfg(feature = "fixture")]
    fn name(self) -> &'static str {
        match self {
            Self::Gradual => "rollout",
            Self::Kill => "kill",
            Self::OneWay => "one_way",
        }
    }
}

/// A release channel. The wire's numbers are the proto enum's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Debug,
    Testflight,
    AppStore,
    Play,
    Web,
}

impl Channel {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "debug" => Some(Self::Debug),
            "testflight" => Some(Self::Testflight),
            "app_store" => Some(Self::AppStore),
            "play" => Some(Self::Play),
            "web" => Some(Self::Web),
            _ => None,
        }
    }

    fn wire(self) -> i32 {
        match self {
            Self::Debug => 1,
            Self::Testflight => 2,
            Self::AppStore => 3,
            Self::Play => 4,
            Self::Web => 5,
        }
    }

    #[cfg(feature = "fixture")]
    fn name_of_wire(value: i32) -> &'static str {
        match value {
            1 => "debug",
            2 => "testflight",
            3 => "app_store",
            4 => "play",
            5 => "web",
            0 => "unspecified",
            _ => "unknown",
        }
    }
}

/// What the evaluating build knows of one flag: its compiled registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryFlag {
    pub name: String,
    #[serde(deserialize_with = "kind_from_name")]
    pub kind: FlagKind,
    pub platforms: Vec<String>,
    /// Buckets with the client-refusal ratchet's hash.
    #[serde(default)]
    pub legacy_ratchet: bool,
}

fn kind_from_name<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<FlagKind, D::Error> {
    let name = String::deserialize(de)?;
    FlagKind::from_name(&name)
        .ok_or_else(|| serde::de::Error::custom(format!("unknown flag kind {name:?}")))
}

/// One platform's build, as a rule names it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct PlatformBuild {
    pub platform: String,
    pub build: String,
}

/// One served rule (`RemoteFlag`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleFlag {
    pub name: String,
    /// The proto enum value: 0 unspecified, 1 `rollout`, 2 `kill`, 3 `one_way`,
    /// anything else a kind this build does not know.
    pub kind: i32,
    pub on: bool,
    pub parts_per_million: u32,
    pub min_builds: Vec<PlatformBuild>,
    pub except_builds: Vec<PlatformBuild>,
    /// Proto enum values; one this build does not know matches no device.
    pub channels: Vec<i32>,
    /// Milliseconds since the Unix epoch; `None` when unset.
    pub not_before_ms: Option<i64>,
}

/// The served document (`RemoteConfig`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemoteConfig {
    pub digest: Vec<u8>,
    pub flags: Vec<RuleFlag>,
    pub refresh_seconds: u32,
}

/// Who is evaluating: the device's platform, build and channel, the account
/// it holds (absent signed out) and the server's time as it reckons it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalContext {
    pub platform: String,
    pub build: String,
    pub channel: Channel,
    pub user_id: Option<String>,
    pub server_now_ms: i64,
}

/// Every registry flag's value, and the held one-way names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Evaluation {
    pub values: BTreeMap<String, bool>,
    /// Sorted, without duplicates. A held name never leaves it.
    pub held: Vec<String>,
}

impl Evaluation {
    /// `{"values":{name:bool},"held":[name]}`, the doors' answer.
    pub fn to_json(&self) -> String {
        serde_json::json!({ "values": self.values, "held": self.held }).to_string()
    }
}

/// The first four bytes, big-endian, of `SHA-256(prefix ‖ name ‖ 0 ‖ user_id)`.
pub fn bucket_word(name: &str, user_id: &str, legacy_ratchet: bool) -> u32 {
    let mut hash = Sha256::new();
    hash.update(if legacy_ratchet {
        LEGACY_BUCKET_PREFIX
    } else {
        BUCKET_PREFIX
    });
    hash.update(name.as_bytes());
    hash.update([0u8]);
    hash.update(user_id.as_bytes());
    let digest = hash.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Where an account falls for `name`, in parts per million `[0, 1 000 000)`.
pub fn bucket_ppm(name: &str, user_id: &str, legacy_ratchet: bool) -> u32 {
    ((u64::from(bucket_word(name, user_id, legacy_ratchet)) * u64::from(PPM_ALL)) >> 32) as u32
}

fn is_native(platform: &str) -> bool {
    matches!(platform, "ios" | "mac" | "android")
}

/// A native build number as the twin reads one: 1 to 9 ASCII digits.
fn native_number(build: &str) -> Option<u64> {
    if build.is_empty() || build.len() > 9 || !build.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    build.parse().ok()
}

/// The order of two strings by UTF-16 code unit, as a web stamp compares on
/// the server's twin.
fn utf16_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Whether `build` is at or above `min` on `platform`: integers on native
/// (a build that is not a number is at or above nothing), the stamp's string
/// order on the web.
pub fn build_at_least(platform: &str, build: &str, min: &str) -> bool {
    if is_native(platform) {
        return match (native_number(build), native_number(min)) {
            (Some(build), Some(min)) => build >= min,
            _ => false,
        };
    }
    utf16_order(build, min) != std::cmp::Ordering::Less
}

fn same_build(platform: &str, a: &str, b: &str) -> bool {
    if is_native(platform) {
        if let (Some(a), Some(b)) = (native_number(a), native_number(b)) {
            return a == b;
        }
    }
    a == b
}

/// Whether one rule puts this device in: its population and its share.
pub fn rule_selects(rule: &RuleFlag, entry: &RegistryFlag, ctx: &EvalContext) -> bool {
    if !rule.on || !entry.platforms.contains(&ctx.platform) {
        return false;
    }
    if let Some(min) = rule.min_builds.iter().find(|m| m.platform == ctx.platform) {
        if !build_at_least(&ctx.platform, &ctx.build, &min.build) {
            return false;
        }
    }
    if rule
        .except_builds
        .iter()
        .any(|e| e.platform == ctx.platform && same_build(&ctx.platform, &ctx.build, &e.build))
    {
        return false;
    }
    if !rule.channels.is_empty() && !rule.channels.contains(&ctx.channel.wire()) {
        return false;
    }
    if rule.not_before_ms.is_some_and(|at| ctx.server_now_ms < at) {
        return false;
    }
    if rule.parts_per_million >= PPM_ALL {
        return true;
    }
    match ctx.user_id.as_deref() {
        Some(user) if !user.is_empty() && rule.parts_per_million > 0 => {
            bucket_ppm(&entry.name, user, entry.legacy_ratchet) < rule.parts_per_million
        }
        _ => false,
    }
}

/// Evaluate `rules` against `registry` (module docs). Pure.
pub fn evaluate<H: AsRef<str>>(
    registry: &[RegistryFlag],
    rules: &[RuleFlag],
    ctx: &EvalContext,
    held: &[H],
) -> Evaluation {
    let mut by_name: BTreeMap<&str, &RuleFlag> = BTreeMap::new();
    // A name served twice is a malformed document; the first rule stands.
    for rule in rules {
        by_name.entry(rule.name.as_str()).or_insert(rule);
    }
    let mut now_held: BTreeSet<String> = held.iter().map(|h| h.as_ref().to_owned()).collect();
    let mut values = BTreeMap::new();
    for entry in registry {
        if entry.kind == FlagKind::OneWay && now_held.contains(&entry.name) {
            values.insert(entry.name.clone(), true);
            continue;
        }
        let on = match by_name.get(entry.name.as_str()) {
            Some(rule) if FlagKind::from_wire(rule.kind) == Some(entry.kind) => {
                rule_selects(rule, entry, ctx)
            }
            _ => entry.kind.compiled_default(),
        };
        values.insert(entry.name.clone(), on);
        if on && entry.kind == FlagKind::OneWay {
            now_held.insert(entry.name.clone());
        }
    }
    Evaluation {
        values,
        held: now_held.into_iter().collect(),
    }
}

// ---- The doors' JSON -------------------------------------------------------

/// A registry as a binding hands it in: a JSON array of
/// `{"name","kind","platforms","legacyRatchet"?}`; other keys are ignored.
pub fn parse_registry(json: &str) -> Result<Vec<RegistryFlag>> {
    serde_json::from_str(json)
        .map_err(|err| Error::invalid(format!("could not read the flag registry: {err}")))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContextJson {
    platform: String,
    build: String,
    channel: String,
    #[serde(default)]
    user_id: Option<String>,
    server_now: String,
}

/// A context as a binding hands it in:
/// `{"platform","build","channel","userId"?,"serverNow"}`, the channel one of
/// `debug`, `testflight`, `app_store`, `play`, `web`, and `serverNow` an
/// RFC 3339 time (the device's clock plus the skew it kept from the last
/// fetch's `server_time`).
pub fn parse_context(json: &str) -> Result<EvalContext> {
    let raw: ContextJson = serde_json::from_str(json)
        .map_err(|err| Error::invalid(format!("could not read the flag context: {err}")))?;
    let channel = Channel::from_name(&raw.channel)
        .ok_or_else(|| Error::invalid(format!("unknown release channel {:?}", raw.channel)))?;
    let server_now_ms = parse_rfc3339_ms(&raw.server_now).ok_or_else(|| {
        Error::invalid(format!(
            "serverNow {:?} is not an RFC 3339 time",
            raw.server_now
        ))
    })?;
    Ok(EvalContext {
        platform: raw.platform,
        build: raw.build,
        channel,
        user_id: raw.user_id,
        server_now_ms,
    })
}

/// A held set as a binding hands it in: a JSON array of names.
pub fn parse_held(json: &str) -> Result<Vec<String>> {
    serde_json::from_str(json)
        .map_err(|err| Error::invalid(format!("could not read the held flags: {err}")))
}

/// THE PRODUCT DOOR every binding exposes: evaluate the served `config`
/// (protobuf `RemoteConfig` bytes; empty for none) against `registry_json`,
/// for `context_json`, with `held_json` held. Returns
/// `{"values":{name:bool},"held":[name]}`. A document that does not decode is
/// refused, and the app keeps evaluating the last one that did.
pub fn evaluate_remote_flags(
    registry_json: &str,
    config: &[u8],
    context_json: &str,
    held_json: &str,
) -> Result<String> {
    let registry = parse_registry(registry_json)?;
    let document = decode_config(config)?;
    let ctx = parse_context(context_json)?;
    let held = parse_held(held_json)?;
    Ok(evaluate(&registry, &document.flags, &ctx, &held).to_json())
}

/// Adopted values as a binding hands them in: a JSON object of name to bool
/// (the `values` of an evaluation).
pub fn parse_values(json: &str) -> Result<BTreeMap<String, bool>> {
    serde_json::from_str(json)
        .map_err(|err| Error::invalid(format!("could not read the flag values: {err}")))
}

/// Milliseconds since the Unix epoch of an RFC 3339 date-time
/// (`YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`), the fraction cut to the
/// millisecond as the server's twin reads it. `None` for anything else.
pub fn parse_rfc3339_ms(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = text.get(range)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut at = 19;
    let mut millis = 0i64;
    if b[at] == b'.' {
        at += 1;
        let start = at;
        while at < b.len() && b[at].is_ascii_digit() {
            at += 1;
        }
        if at == start {
            return None;
        }
        let digits = &text[start..at];
        let first3: String = digits
            .chars()
            .chain(std::iter::repeat('0'))
            .take(3)
            .collect();
        millis = first3.parse().ok()?;
    }
    let offset_minutes = match b.get(at)? {
        b'Z' | b'z' if at + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if at + 6 == b.len() && b[at + 3] == b':' => {
            let hours = num(at + 1..at + 3)?;
            let minutes = num(at + 4..at + 6)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let total = hours * 60 + minutes;
            if *sign == b'+' {
                total
            } else {
                -total
            }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_minutes * 60;
    Some(seconds * 1_000 + millis)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---- The protobuf reader ---------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

fn malformed(what: &str) -> Error {
    Error::invalid(format!("the remote config does not decode: {what}"))
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = *self
                .bytes
                .get(self.at)
                .ok_or_else(|| malformed("a varint runs off the end"))?;
            self.at += 1;
            if shift == 63 && byte > 1 {
                return Err(malformed("a varint is longer than 64 bits"));
            }
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(malformed("a varint is longer than ten bytes"))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(len)
            .ok_or_else(|| malformed("a length overflows"))?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or_else(|| malformed("a field runs off the end"))?;
        self.at = end;
        Ok(slice)
    }

    fn len_delimited(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.varint()?).map_err(|_| malformed("a length overflows"))?;
        self.take(len)
    }

    /// The next field's number and wire type.
    fn key(&mut self) -> Result<(u64, u8)> {
        let key = self.varint()?;
        let field = key >> 3;
        if field == 0 || field > 0x1FFF_FFFF {
            return Err(malformed("a field number is out of range"));
        }
        Ok((field, (key & 7) as u8))
    }

    fn skip(&mut self, wire: u8) -> Result<()> {
        match wire {
            0 => self.varint().map(|_| ()),
            1 => self.take(8).map(|_| ()),
            2 => self.len_delimited().map(|_| ()),
            5 => self.take(4).map(|_| ()),
            _ => Err(malformed("a group or unknown wire type")),
        }
    }
}

fn expect_wire(wire: u8, want: u8) -> Result<()> {
    if wire == want {
        Ok(())
    } else {
        Err(malformed("a field has the wrong wire type"))
    }
}

fn utf8(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| malformed("a string is not UTF-8"))
}

/// Decode a protobuf `RemoteConfig` (proto/peachy/v1/chat.proto): `digest`
/// 1, `flags` 2, `refresh_seconds` 3. Unknown fields are skipped; a later
/// occurrence of a scalar wins and a repeated message field appends, as
/// protobuf reads them.
pub fn decode_config(bytes: &[u8]) -> Result<RemoteConfig> {
    let mut out = RemoteConfig::default();
    let mut r = Reader::new(bytes);
    while !r.done() {
        match r.key()? {
            (1, wire) => {
                expect_wire(wire, 2)?;
                out.digest = r.len_delimited()?.to_vec();
            }
            (2, wire) => {
                expect_wire(wire, 2)?;
                out.flags.push(decode_flag(r.len_delimited()?)?);
            }
            (3, wire) => {
                expect_wire(wire, 0)?;
                out.refresh_seconds = r.varint()? as u32;
            }
            (_, wire) => r.skip(wire)?,
        }
    }
    Ok(out)
}

/// `RemoteFlag`: `name` 1, `kind` 2, `on` 3, `parts_per_million` 4,
/// `min_builds` 5, `except_builds` 6, `channels` 7 (packed or not),
/// `not_before` 8.
fn decode_flag(bytes: &[u8]) -> Result<RuleFlag> {
    let mut out = RuleFlag::default();
    let mut not_before: Option<(i64, i32)> = None;
    let mut r = Reader::new(bytes);
    while !r.done() {
        match r.key()? {
            (1, wire) => {
                expect_wire(wire, 2)?;
                out.name = utf8(r.len_delimited()?)?;
            }
            (2, wire) => {
                expect_wire(wire, 0)?;
                out.kind = r.varint()? as i32;
            }
            (3, wire) => {
                expect_wire(wire, 0)?;
                out.on = r.varint()? != 0;
            }
            (4, wire) => {
                expect_wire(wire, 0)?;
                out.parts_per_million = r.varint()? as u32;
            }
            (5, wire) => {
                expect_wire(wire, 2)?;
                out.min_builds
                    .push(decode_platform_build(r.len_delimited()?)?);
            }
            (6, wire) => {
                expect_wire(wire, 2)?;
                out.except_builds
                    .push(decode_platform_build(r.len_delimited()?)?);
            }
            (7, 0) => out.channels.push(r.varint()? as i32),
            (7, 2) => {
                let mut packed = Reader::new(r.len_delimited()?);
                while !packed.done() {
                    out.channels.push(packed.varint()? as i32);
                }
            }
            (7, _) => return Err(malformed("channels have the wrong wire type")),
            (8, wire) => {
                expect_wire(wire, 2)?;
                let (seconds, nanos) = not_before.unwrap_or((0, 0));
                not_before = Some(decode_timestamp(r.len_delimited()?, seconds, nanos)?);
            }
            (_, wire) => r.skip(wire)?,
        }
    }
    out.not_before_ms = match not_before {
        None => None,
        Some((seconds, nanos)) => {
            if !(0..1_000_000_000).contains(&nanos) {
                return Err(malformed("not_before's nanos are out of range"));
            }
            Some(
                seconds
                    .checked_mul(1_000)
                    .and_then(|ms| ms.checked_add(i64::from(nanos / 1_000_000)))
                    .ok_or_else(|| malformed("not_before is out of range"))?,
            )
        }
    };
    Ok(out)
}

fn decode_platform_build(bytes: &[u8]) -> Result<PlatformBuild> {
    let mut out = PlatformBuild::default();
    let mut r = Reader::new(bytes);
    while !r.done() {
        match r.key()? {
            (1, wire) => {
                expect_wire(wire, 2)?;
                out.platform = utf8(r.len_delimited()?)?;
            }
            (2, wire) => {
                expect_wire(wire, 2)?;
                out.build = utf8(r.len_delimited()?)?;
            }
            (_, wire) => r.skip(wire)?,
        }
    }
    Ok(out)
}

/// `google.protobuf.Timestamp`, merged onto what an earlier occurrence set.
fn decode_timestamp(bytes: &[u8], mut seconds: i64, mut nanos: i32) -> Result<(i64, i32)> {
    let mut r = Reader::new(bytes);
    while !r.done() {
        match r.key()? {
            (1, wire) => {
                expect_wire(wire, 0)?;
                seconds = r.varint()? as i64;
            }
            (2, wire) => {
                expect_wire(wire, 0)?;
                nanos = r.varint()? as i32;
            }
            (_, wire) => r.skip(wire)?,
        }
    }
    Ok((seconds, nanos))
}

/// A rule as the fixture writes it: `RemoteFlag`'s JSON shape with the
/// enums lowercased and unprefixed.
#[cfg(feature = "fixture")]
pub(crate) mod json_rules {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub(crate) struct RuleJson {
        name: String,
        kind: String,
        on: bool,
        parts_per_million: u32,
        #[serde(default)]
        min_builds: Vec<PlatformBuild>,
        #[serde(default)]
        except_builds: Vec<PlatformBuild>,
        #[serde(default)]
        channels: Vec<String>,
        #[serde(default)]
        not_before: Option<String>,
    }

    impl RuleJson {
        pub(crate) fn into_rule(self) -> Result<RuleFlag> {
            let kind = match self.kind.as_str() {
                "unspecified" => 0,
                other => match FlagKind::from_name(other) {
                    Some(FlagKind::Gradual) => 1,
                    Some(FlagKind::Kill) => 2,
                    Some(FlagKind::OneWay) => 3,
                    None => return Err(Error::invalid(format!("unknown rule kind {other:?}"))),
                },
            };
            let channels = self
                .channels
                .iter()
                .map(|c| {
                    Channel::from_name(c)
                        .map(Channel::wire)
                        .ok_or_else(|| Error::invalid(format!("unknown channel {c:?}")))
                })
                .collect::<Result<Vec<_>>>()?;
            let not_before_ms = match self.not_before {
                None => None,
                Some(text) => Some(parse_rfc3339_ms(&text).ok_or_else(|| {
                    Error::invalid(format!("notBefore {text:?} is not RFC 3339"))
                })?),
            };
            Ok(RuleFlag {
                name: self.name,
                kind,
                on: self.on,
                parts_per_million: self.parts_per_million,
                min_builds: self.min_builds,
                except_builds: self.except_builds,
                channels,
                not_before_ms,
            })
        }
    }

    /// A decoded rule in the fixture's JSON shape, `notBefore` as
    /// milliseconds so a fraction is not re-spelled.
    pub(crate) fn rule_to_json(rule: &RuleFlag) -> serde_json::Value {
        let kind = match rule.kind {
            0 => "unspecified".to_owned(),
            k => FlagKind::from_wire(k)
                .map_or_else(|| format!("unknown:{k}"), |f| f.name().to_owned()),
        };
        let builds = |list: &[PlatformBuild]| -> Vec<serde_json::Value> {
            list.iter()
                .map(|b| serde_json::json!({ "platform": b.platform, "build": b.build }))
                .collect()
        };
        serde_json::json!({
            "name": rule.name,
            "kind": kind,
            "on": rule.on,
            "partsPerMillion": rule.parts_per_million,
            "minBuilds": builds(&rule.min_builds),
            "exceptBuilds": builds(&rule.except_builds),
            "channels": rule.channels.iter().map(|&c| Channel::name_of_wire(c)).collect::<Vec<_>>(),
            "notBeforeMs": rule.not_before_ms,
        })
    }
}

/// The remote flag values one core holds: what its app last handed it
/// ([`crate::Client::adopt_remote_flags`]), and the capability floors those
/// values have switched on, which only grow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdoptedRemoteFlags {
    values: BTreeMap<String, bool>,
    floors: BTreeSet<u16>,
}

impl AdoptedRemoteFlags {
    /// Take `values` as the current answer; every capability whose
    /// `floorFlag` is on joins the floors, for good.
    pub fn adopt(&mut self, values: BTreeMap<String, bool>) -> Result<()> {
        let table = crate::capabilities::table()?;
        for capability in &table.capabilities {
            if let Some(flag) = &capability.floor_flag {
                if values.get(flag).copied() == Some(true) {
                    self.floors.insert(capability.code);
                }
            }
        }
        self.values = values;
        Ok(())
    }

    /// The value the app last handed in for `name`, if it handed one.
    pub fn value(&self, name: &str) -> Option<bool> {
        self.values.get(name).copied()
    }

    /// Whether `code`'s floor flag has been adopted on.
    pub fn floor_held(&self, code: u16) -> bool {
        self.floors.contains(&code)
    }

    /// Every floor held, ascending.
    pub fn floors(&self) -> Vec<u16> {
        self.floors.iter().copied().collect()
    }
}

impl crate::Client {
    /// Hand this core the app's evaluated remote flags: the `values` of
    /// [`evaluate_remote_flags`], after every open and after every refresh.
    /// Two-way flags take the new value; a capability floor switched on stays
    /// on for the life of this client, whatever a later list says (the app's
    /// own held set keeps it across launches). In memory. Separate from
    /// [`crate::Client::adopt_client_refusals`], which keeps working.
    ///
    /// `groups.large_trees` also reaches the store: only while it is on does
    /// the store write a wide group's past leaves in the split form, which
    /// no released core reads (crate::past_leaves).
    pub fn adopt_remote_flags(&mut self, values: BTreeMap<String, bool>) -> Result<()> {
        self.remote_flags.adopt(values)?;
        self.peachy_storage().set_large_trees(
            self.remote_flags.value(crate::policy::LARGE_TREES_FLAG) == Some(true),
        );
        Ok(())
    }

    /// The value of the remote flag `name` as last adopted, or `None` when
    /// the app has handed in none (the caller's compiled default stands).
    pub fn remote_flag(&self, name: &str) -> Option<bool> {
        self.remote_flags.value(name)
    }

    /// Whether this device's meta changes stop requiring `peachy_bot_aware`
    /// of every leaf, so a bot is added beside a device that hasn't updated
    /// ([`crate::group_meta::BOTS_BESIDE_OLD_DEVICES_FLAG`]). Off until the
    /// app hands it in on.
    pub(crate) fn bots_beside_old_devices(&self) -> bool {
        self.remote_flags
            .value(crate::group_meta::BOTS_BESIDE_OLD_DEVICES_FLAG)
            == Some(true)
    }

    /// The capability floors this core holds, ascending.
    pub fn capability_floors(&self) -> Vec<u16> {
        self.remote_flags.floors()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ms("2026-11-20T12:00:00Z"),
            Some(1_795_176_000_000)
        );
        assert_eq!(
            parse_rfc3339_ms("2026-11-20T12:00:00.1239Z"),
            Some(1_795_176_000_123)
        );
        assert_eq!(
            parse_rfc3339_ms("2026-11-20T13:00:00+01:00"),
            Some(1_795_176_000_000)
        );
        assert!(parse_rfc3339_ms("2024-02-29T00:00:00Z").is_some());
        assert_eq!(parse_rfc3339_ms("2026-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_ms("2026-11-20 12:00:00Z"), None);
        assert_eq!(parse_rfc3339_ms("2026-11-20T12:00:00"), None);
    }

    #[test]
    fn the_reader_skips_what_it_does_not_know_and_refuses_a_truncation() {
        // flags { name: "a" kind: 2 on: true field 99: varint 5 } refresh 600
        let flag = [0x0A, 0x01, b'a', 0x10, 0x02, 0x18, 0x01, 0x98, 0x06, 0x05];
        let mut doc = vec![0x12, flag.len() as u8];
        doc.extend_from_slice(&flag);
        doc.extend_from_slice(&[0x18, 0xD8, 0x04]);
        let decoded = decode_config(&doc).expect("decodes");
        assert_eq!(decoded.refresh_seconds, 600);
        assert_eq!(decoded.flags.len(), 1);
        assert_eq!(decoded.flags[0].name, "a");
        assert_eq!(decoded.flags[0].kind, 2);
        assert!(decoded.flags[0].on);
        assert!(decode_config(&doc[..doc.len() - 1]).is_err());
        assert_eq!(decode_config(&[]).expect("empty"), RemoteConfig::default());
    }

    #[test]
    fn a_floor_once_adopted_stays() {
        let mut adopted = AdoptedRemoteFlags::default();
        adopted
            .adopt(BTreeMap::from([("x".to_owned(), true)]))
            .expect("adopts");
        assert_eq!(adopted.value("x"), Some(true));
        adopted.adopt(BTreeMap::new()).expect("adopts");
        assert_eq!(adopted.value("x"), None);
    }
}

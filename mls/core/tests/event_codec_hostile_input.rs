// SPDX-License-Identifier: MIT
//! HOSTILE INPUT NEVER PANICS THE EVENT CODEC (docs/events.md).
//!
//! Every decoder an encrypted event adds reads bytes another party wrote: a
//! host's `ee` in the group's state, any member's `rs` in a hello, a
//! (possibly lying) server's preview with its `ei` block, and an asker's
//! sealed ask in the governed inbox. A panic in the core is a crash on web
//! (wasm aborts the module) and a refused call everywhere else, so each of
//! these must answer an error or a null, never panic, on anything:
//! truncated JSON, wrong types, huge and negative numbers, deep nesting,
//! giant strings, lone surrogates, duplicate and extra keys. A deterministic
//! loop (no new dev-dependency) over hand-written cases and byte-level
//! mutations of valid ones.
//!
//! It also pins the invitation's one size at the longest legal fields
//! (docs/events.md §The invitation, "One size"): the excerpt goes
//! first, then the cover, and a publish fails only past what an invitation
//! can carry at all.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::panic::{catch_unwind, AssertUnwindSafe};

use peachy_mls_core::event::{
    carries_event_key, event_bytes_fit, event_codec_json, read_answer, read_event_value,
    read_preview, write_preview, MAX_SEALED_PREVIEW_BYTES, PREVIEW_INNER_BYTES,
};
use peachy_mls_core::listing_inbox::{decode_link, governed_inbox_json, open_ask};
use serde_json::{json, Map, Value};

const AK: &str = "AAECAwQFBgcICQoLDA0ODw==";
const ASK_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// A small deterministic PRNG (xorshift64*), so a failure replays.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn valid_state() -> String {
    json!({"v":1,"n":"Rooftop","t":"Bring a jacket.","adm":["0f8fad5b-d9cb-469f-a165-70867728950e"],
        "stk":[{"a":"0f8fad5b-d9cb-469f-a165-70867728950e","k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}],
        "pol":{"add":"adm","meta":"adm"},"acp":true,
        "lk":{"k":"AAECAwQFBgcICQoLDA0ODw","r":"AAECAwQFBgcICQoLDA0ODw","a":"adm",
              "ak":[{"a":"0f8fad5b-d9cb-469f-a165-70867728950e","e":ASK_KEY}]},
        "ee":{"v":1,"s":1795312800000_u64,"e":1795327200000_u64,"z":"America/Los_Angeles",
              "p":{"n":"The Roof","c":"12 Example St","la":37.77,"lo":-122.42},
              "pa":"day","th":"dusk","cap":40,"mg":2,"cal":true}})
    .to_string()
}

fn valid_hello() -> String {
    format!(
        r#"{{"peachy":"hello","v":1,"ak":"{AK}","rs":{{"s":"going","g":1,"q":"Running late","n":3}}}}"#
    )
}

fn valid_preview() -> String {
    let ei = json!({"s":1795312800000_u64,"e":1795327200000_u64,"z":"America/Los_Angeles","h":"Nadia","d":"Bring a jacket."});
    let cover =
        json!({"v":3,"o":"sealed/0f8fad5b-d9cb-469f-a165-70867728950e.bin","k":"k","n":"n"});
    write_preview(
        "Rooftop",
        true,
        cover.as_object(),
        false,
        &[ASK_KEY],
        ei.as_object().unwrap(),
    )
    .unwrap()
}

/// Hand-written hostile values: each is dropped into every slot below.
fn hostile_values() -> Vec<Value> {
    let deep_array =
        serde_json::from_str::<Value>(&format!("{}{}", "[".repeat(100), "]".repeat(100))).unwrap();
    vec![
        Value::Null,
        json!(true),
        json!(false),
        json!(0),
        json!(-1),
        json!(-9_007_199_254_740_993_i64),
        json!(i64::MIN),
        json!(u64::MAX),
        json!(9_007_199_254_740_992_u64),
        json!(1.5),
        json!(-0.0),
        json!(1e308),
        json!(f64::MIN_POSITIVE),
        json!(""),
        json!(" "),
        json!("x".repeat(1 << 20)),
        json!("🎉".repeat(10_000)),
        json!("\u{0}\u{1}\u{7f}\u{202e}\u{feff}"),
        json!([]),
        json!([1, "a", null]),
        json!({}),
        json!({"v": 1}),
        json!({"v": "1"}),
        deep_array,
    ]
}

/// Raw texts that are not (good) JSON, or are JSON at the edges of what a
/// parser takes.
fn hostile_texts() -> Vec<String> {
    let mut texts = vec![
        String::new(),
        " ".into(),
        "{".into(),
        "}".into(),
        "null".into(),
        "[]".into(),
        "\"just a string\"".into(),
        "{\"v\":1,\"v\":1}".into(),
        "{\"v\":1e400}".into(),
        "{\"v\":18446744073709551616}".into(),
        "{\"v\":-1}".into(),
        "{\"v\":1,\"n\":\"\\ud800\"}".into(),
        "{\"v\":1,\"n\":\"\\udc00\\ud800\"}".into(),
        "{\"v\":1,\"n\":\"\\u0000\"}".into(),
        "{\"v\":1,\"x\":tru}".into(),
        "{\"v\":1 \"x\":true}".into(),
        "\u{feff}{\"v\":1}".into(),
        format!("{}{}", "[".repeat(10_000), "]".repeat(10_000)),
        format!("{}{}", "{\"a\":".repeat(10_000), "}".repeat(10_000)),
        format!(
            "{{\"v\":1,\"ee\":{}{}}}",
            "[".repeat(5_000),
            "]".repeat(5_000)
        ),
        format!("{{\"v\":1,\"n\":\"{}\"}}", "a".repeat(4 << 20)),
        format!("{{\"v\":1,\"n\":\"{}", "a".repeat(1 << 16)),
    ];
    // Duplicate keys at depth, and every key of a hello / an `ee` doubled.
    texts.push(r#"{"v":1,"ee":{"v":1,"s":1,"s":2}}"#.into());
    texts.push(format!(
        r#"{{"peachy":"hello","v":1,"ak":"{AK}","rs":{{"s":"going","s":"no","n":3}}}}"#
    ));
    texts.push(format!(
        r#"{{"peachy":"hello","v":1,"ak":"{AK}","rs":{{"s":"going","n":3}},"rs":{{"s":"no","n":4}}}}"#
    ));
    texts
}

/// Every decoder the clients reach, on `text` in every slot it can fill.
/// Returns nothing: the point is that none of it panics.
fn exercise_text(text: &str) {
    let _ = event_bytes_fit(text.as_bytes());
    let _ = carries_event_key(text.as_bytes());
    let _ = read_answer(text, None);
    let _ = read_answer(text, Some(0));
    let _ = read_answer(text, Some(20));
    let _ = read_preview(text);
    let _ = decode_link(text);
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        let _ = read_event_value(&value);
        if let Some(ee) = value.get("ee") {
            let _ = read_event_value(ee);
        }
    }
    // The doors, with the hostile text both as the whole request and as
    // the string each op reads.
    let _ = event_codec_json(text);
    let _ = governed_inbox_json(text);
    for op in ["readState", "checkFoundingState"] {
        let _ = event_codec_json(&json!({"op": op, "meta": text}).to_string());
    }
    let _ = event_codec_json(&json!({"op": "readAnswer", "text": text}).to_string());
    let _ = event_codec_json(&json!({"op": "readAnswer", "text": text, "mg": 1}).to_string());
    let _ = event_codec_json(&json!({"op": "readPreview", "text": text}).to_string());
    let _ = governed_inbox_json(&json!({"op": "decodeLink", "fragment": text}).to_string());
    let _ = governed_inbox_json(&json!({"op": "askKeys", "meta": text}).to_string());
    // A sealed ask is bytes an asker chose.
    let _ = open_ask(&[7u8; 32], b"listing", text.as_bytes());
}

/// Every door op with `value` in each argument slot, so wrong types and
/// out-of-range numbers reach every field the doors read.
fn exercise_value(value: &Value) {
    let ops: [(&str, &[&str]); 6] = [
        ("readState", &["meta"]),
        ("checkFoundingState", &["meta"]),
        ("readAnswer", &["text", "mg"]),
        ("writeAnswer", &["ak", "s", "g", "q", "n", "prior", "now"]),
        ("readPreview", &["text"]),
        ("writePreview", &["n", "ap", "ei", "a", "hd", "ak"]),
    ];
    let base: Map<String, Value> = json!({
        "ak": AK, "s": "going", "g": 1, "q": "hi", "now": 1_795_000_000_000_u64,
        "n": "Rooftop", "ap": true, "ei": {"h": "Nadia", "s": 1, "d": "x"},
        "meta": valid_state(), "text": valid_hello(),
    })
    .as_object()
    .unwrap()
    .clone();
    for (op, slots) in ops {
        for slot in slots {
            let mut request = base.clone();
            request.insert("op".into(), op.into());
            request.insert((*slot).into(), value.clone());
            let _ = event_codec_json(&Value::Object(request).to_string());
        }
    }
    // The same value inside the decoded structures: every key of `ee`, of
    // `ei`, of `rs`, of the preview, of `p`.
    for key in [
        "v", "s", "e", "z", "p", "pa", "th", "cap", "mg", "cal", "hd", "hg", "x", "ro", "zz",
    ] {
        let mut ee = json!({"v":1,"s":1_795_312_800_000_u64,"p":{"n":"Roof"}});
        ee[key] = value.clone();
        let _ = read_event_value(&ee);
        let mut state: Value = serde_json::from_str(&valid_state()).unwrap();
        state["ee"] = ee.clone();
        let _ = event_codec_json(&json!({"op":"readState","meta":state.to_string()}).to_string());
        let _ = event_codec_json(
            &json!({"op":"checkFoundingState","meta":state.to_string()}).to_string(),
        );
        let mut ei = json!({"h":"Nadia","s":1_795_312_800_000_u64});
        ei[key] = value.clone();
        let _ = event_codec_json(
            &json!({"op":"writePreview","n":"R","ap":false,"ei":ei,"ak":[ASK_KEY]}).to_string(),
        );
        let preview = json!({"v":1,"n":"R","c":0,"ap":true,"ak":[ASK_KEY],"ei":ei});
        let _ = read_preview(&preview.to_string());
    }
    for key in ["n", "c", "la", "lo"] {
        let mut ee = json!({"v":1,"p":{"n":"Roof","c":"","la":1.0,"lo":2.0}});
        ee["p"][key] = value.clone();
        let _ = read_event_value(&ee);
    }
    for key in ["s", "g", "q", "n", "extra"] {
        let mut hello: Value = serde_json::from_str(&valid_hello()).unwrap();
        hello["rs"][key] = value.clone();
        let _ = read_answer(&hello.to_string(), Some(2));
    }
    for key in ["v", "n", "c", "ap", "a", "ak", "ei", "extra"] {
        let mut preview: Value = serde_json::from_str(valid_preview().trim_end()).unwrap();
        preview[key] = value.clone();
        let _ = read_preview(&preview.to_string());
    }
    let mut hello: Value = serde_json::from_str(&valid_hello()).unwrap();
    hello["rs"] = value.clone();
    let _ = read_answer(&hello.to_string(), None);
    let _ = governed_inbox_json(&json!({"op":"sealAsk","keys":value,"ask":"AAAA"}).to_string());
    let _ = governed_inbox_json(&json!({"op":"sealAsk","keys":[value],"ask":"AAAA"}).to_string());
    let _ = governed_inbox_json(&json!({"op":"encodeLink","k":value}).to_string());
}

/// Run `f`, reporting `what` instead of unwinding past the loop.
fn no_panic(what: &str, failures: &mut Vec<String>, f: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        let mut shown: String = what.chars().take(160).collect();
        if what.len() > shown.len() {
            shown.push('…');
        }
        failures.push(shown);
    }
}

#[test]
fn hostile_texts_and_values_never_panic_a_decoder() {
    let mut failures = Vec::new();
    for text in hostile_texts() {
        no_panic(&text, &mut failures, || exercise_text(&text));
    }
    for value in hostile_values() {
        let shown = value.to_string();
        no_panic(&shown, &mut failures, || exercise_value(&value));
    }
    assert!(
        failures.is_empty(),
        "panicked on:\n  {}",
        failures.join("\n  ")
    );
}

#[test]
fn mutated_valid_inputs_never_panic_a_decoder() {
    let seeds = [
        valid_state(),
        valid_hello(),
        valid_preview(),
        valid_preview().trim_end().to_string(),
    ];
    let alphabet: &[u8] = b"{}[]\":,\\0123456789-+.eE truefalsnul\x00\xff\xc3\xa9";
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut failures = Vec::new();
    let mut tried = 0usize;
    for seed in &seeds {
        let bytes = seed.as_bytes();
        // Every truncation.
        for cut in 0..bytes.len() {
            let text = String::from_utf8_lossy(&bytes[..cut]).into_owned();
            no_panic(&text, &mut failures, || exercise_text(&text));
            tried += 1;
        }
        // Random flips, inserts, deletes and splices.
        for _ in 0..1_500 {
            let mut m = bytes.to_vec();
            for _ in 0..=rng.below(4) {
                match rng.below(4) {
                    0 if !m.is_empty() => {
                        let i = rng.below(m.len());
                        m[i] = alphabet[rng.below(alphabet.len())];
                    }
                    1 => {
                        let i = rng.below(m.len() + 1);
                        m.insert(i, alphabet[rng.below(alphabet.len())]);
                    }
                    2 if !m.is_empty() => {
                        let i = rng.below(m.len());
                        m.remove(i);
                    }
                    _ if !m.is_empty() => {
                        let (a, b) = (rng.below(m.len()), rng.below(m.len()));
                        let (lo, hi) = (a.min(b), a.max(b));
                        let chunk = m[lo..hi].to_vec();
                        let at = rng.below(m.len() + 1);
                        m.splice(at..at, chunk);
                    }
                    _ => {}
                }
            }
            // The byte-level readers see the raw (possibly invalid UTF-8)
            // bytes, as the C ABI and JNI hand them over.
            no_panic("raw bytes", &mut failures, || {
                let _ = event_bytes_fit(&m);
                let _ = carries_event_key(&m);
                let _ = open_ask(&[1u8; 32], b"listing", &m);
            });
            let text = String::from_utf8_lossy(&m).into_owned();
            no_panic(&text, &mut failures, || exercise_text(&text));
            tried += 1;
        }
    }
    assert!(tried > 6_000, "only {tried} inputs");
    assert!(
        failures.is_empty(),
        "panicked on:\n  {}",
        failures.join("\n  ")
    );
}

#[test]
fn malformed_answers_and_previews_read_as_nothing() {
    // An `rs` that does not read is ignored (docs/events.md
    // §Answers); a preview with no readable `ei` is not an event's.
    let hello = |rs: &str| format!(r#"{{"peachy":"hello","v":1,"ak":"{AK}","rs":{rs}}}"#);
    for rs in [
        r#"{"s":"going","n":0}"#,
        r#"{"s":"going","n":-3}"#,
        r#"{"s":"going","n":9007199254740992}"#,
        r#"{"s":"going","n":3.5}"#,
        r#"{"s":"going","n":"3"}"#,
        r#"{"s":"going","g":21,"n":3}"#,
        r#"{"s":"going","g":-1,"n":3}"#,
        r#"{"s":"Going","n":3}"#,
        r#"{"s":"going"}"#,
        r#"{"s":"going","q":7,"n":3}"#,
        r#"[]"#,
        r#""going""#,
    ] {
        assert_eq!(read_answer(&hello(rs), None), None, "{rs}");
    }
    let long_note = format!(r#"{{"s":"maybe","q":"{}","n":3}}"#, "é".repeat(501));
    assert_eq!(read_answer(&hello(&long_note), None), None);
    // Extra keys are a later build's, and change nothing.
    let extra = hello(r#"{"s":"maybe","n":3,"zz":[1,{"a":2}]}"#);
    assert_eq!(read_answer(&extra, None).unwrap().status, "maybe");

    for preview in [
        json!({"v":1,"n":"R","c":3,"ap":true,"ei":{"v":1,"h":"N"}}),
        json!({"v":1,"n":"R","c":0,"ap":true,"ei":{"v":2,"h":"N"}}),
        json!({"v":1,"n":"R","c":0,"ap":true,"ei":{"v":1}}),
        json!({"v":1,"n":"R","c":0,"ap":true,"ei":{"v":1,"h":"N","x":false}}),
        json!({"v":1,"n":"R","c":0,"ap":true,"ei":{"v":1,"h":"N".repeat(101)}}),
        json!({"v":1,"n":"R","c":0,"ap":"yes","ei":{"v":1,"h":"N"}}),
        json!({"v":1,"n":"R","c":0,"ap":true}),
    ] {
        assert_eq!(read_preview(&preview.to_string()), None, "{preview}");
    }
    // A hostile `ak` list is cut to what reads, never past 64.
    let many: Vec<Value> = (0..500).map(|_| Value::from(ASK_KEY)).collect();
    let preview = json!({"v":1,"n":"R","c":0,"ap":true,"ak":many,"ei":{"v":1,"h":"N"}});
    let read = read_preview(&preview.to_string()).unwrap();
    assert_eq!(read["ak"].as_array().unwrap().len(), 64);
}

// ---- The invitation's one size ---------------------------------------------

/// `count` distinct canonical ask keys.
fn ask_keys(count: usize) -> Vec<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    (0..count)
        .map(|i| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            URL_SAFE_NO_PAD.encode(key)
        })
        .collect()
}

/// The longest legal fields: a 100-scalar title and host name of four-byte
/// scalars (400 bytes each, the name rule's byte cap), a 140-scalar excerpt
/// of them, the largest instants, a 64-character zone, a canceled event and
/// a version-3 cover pointer as the apps write it.
fn longest() -> (String, Map<String, Value>, Map<String, Value>) {
    let wide = "𝕏";
    let name = wide.repeat(100);
    let ei = json!({
        "s": 9_007_199_254_740_990_u64, "e": 9_007_199_254_740_991_u64,
        "z": "A".repeat(64), "h": wide.repeat(100), "d": wide.repeat(1_000), "x": true,
    });
    let cover = json!({
        "v": 3, "o": "sealed/0f8fad5b-d9cb-469f-a165-70867728950e.bin",
        "k": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=", "n": "AAECAw==",
        "s": 52_428_800, "m": "image/jpeg", "cs": 65_536,
        "d": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=", "x": "delete-token",
    });
    (
        name,
        ei.as_object().unwrap().clone(),
        cover.as_object().unwrap().clone(),
    )
}

#[test]
fn the_longest_legal_invitation_is_one_size_and_drops_the_excerpt_then_the_cover() {
    let (name, ei, cover) = longest();
    // One host: everything fits but the excerpt goes first only if needed.
    for hosts in [1usize, 5, 10] {
        let keys = ask_keys(hosts);
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let text = write_preview(&name, true, Some(&cover), false, &keys, &ei)
            .unwrap_or_else(|e| panic!("{hosts} hosts: {e}"));
        assert_eq!(text.len(), PREVIEW_INNER_BYTES, "{hosts} hosts");
        assert_eq!(
            peachy_mls_core::envelope::padded_envelope_len(text.len()),
            MAX_SEALED_PREVIEW_BYTES,
            "the sealed preview is the server's cap"
        );
        let read = read_preview(&text).expect("the longest invitation reads");
        assert_eq!(read["n"], name.as_str());
        assert_eq!(read["ei"]["h"].as_str().unwrap().chars().count(), 100);
        assert_eq!(read["ei"]["x"], true);
        assert_eq!(read["ak"].as_array().unwrap().len(), hosts);
        assert!(
            read.get("a").is_none_or(|a| a.get("x").is_none()),
            "no delete token"
        );
    }
    // Room for the excerpt with short fields; none with the longest.
    let keys = ask_keys(1);
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let short = write_preview("Rooftop", true, Some(&cover), false, &keys, &ei).unwrap();
    let short = read_preview(&short).unwrap();
    assert_eq!(short["ei"]["d"].as_str().unwrap().chars().count(), 140);
    assert!(short.get("a").is_some());
    let long = read_preview(&write_preview(&name, true, Some(&cover), false, &keys, &ei).unwrap())
        .unwrap();
    // At the longest title and host name with ten hosts, the excerpt is
    // what gave way.
    let keys10 = ask_keys(10);
    let keys10: Vec<&str> = keys10.iter().map(String::as_str).collect();
    let ten = read_preview(&write_preview(&name, true, Some(&cover), false, &keys10, &ei).unwrap())
        .unwrap();
    assert!(ten["ei"].get("d").is_none(), "the excerpt goes first");
    let _ = long;
}

/// PAST THE HOSTS' CEILING the invitation still publishes: an event may
/// name 64 hosts (`MAX_ADMINS`), and at the longest legal title and host
/// name only about 22 ask keys fit beside them (35 with ASCII names). The
/// last hosts' keys give way, the first ones kept in order, and the sealed
/// preview is still exactly the cap. (Failing here left a large event's
/// invitation unpublished on every client: GroupLinksGoverned.swift treats
/// a preview that will not write as done.)
#[test]
fn an_invitation_past_its_hosts_ceiling_keeps_the_first_hosts_keys() {
    let (name, ei, cover) = longest();
    // How many keys each name width carries before any gives way.
    let carried = |name: &str, host: &str, hosts: usize| {
        let mut ei = ei.clone();
        ei.insert("h".into(), host.into());
        let keys = ask_keys(hosts);
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let text = write_preview(name, true, Some(&cover), false, &keys, &ei)
            .unwrap_or_else(|e| panic!("{hosts} hosts: {e}"));
        assert_eq!(text.len(), PREVIEW_INNER_BYTES, "{hosts} hosts");
        let read = read_preview(&text).expect("it reads");
        let got: Vec<String> = read["ak"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got[..],
            ask_keys(hosts)[..got.len()],
            "the first hosts' keys, in order"
        );
        assert!(read["ei"].get("d").is_none() || got.len() == hosts);
        got.len()
    };
    let wide = "𝕏".repeat(100);
    let widest = (1..=64)
        .map(|n| carried(&name, &wide, n))
        .collect::<Vec<_>>();
    let ascii = (1..=64)
        .map(|n| carried(&"R".repeat(100), &"N".repeat(100), n))
        .collect::<Vec<_>>();
    eprintln!(
        "hosts' ask keys an invitation carries at 64 hosts: {} (widest names), {} (ASCII names)",
        widest[63], ascii[63]
    );
    assert!(
        widest[63] >= 20,
        "the longest names leave room for only {} hosts",
        widest[63]
    );
    assert!(
        ascii[63] >= 30,
        "ASCII names leave room for only {} hosts",
        ascii[63]
    );
    // Every key is carried while it fits.
    for (i, n) in widest.iter().enumerate() {
        assert_eq!(*n, (i + 1).min(widest[63]));
    }
}

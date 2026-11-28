// SPDX-License-Identifier: MIT
//! Writes `mls/fixtures/link-ban.json`'s inputs and answers from the core's
//! own math, through the fixture door: the account keys, group id, secrets
//! and seeds are the table's, every point, beacon, entry, block and preview
//! is computed.
//!
//! Run by hand after a change to the refusal list's math, then review the diff:
//! `cd mls && cargo test -p peachy-mls-core --all-features --test link_ban_fixture_gen -- --ignored`

#![allow(clippy::expect_used, clippy::unwrap_used)]

use peachy_mls_core::fixture::evaluate_case_json;
use serde_json::{json, Value};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/link-ban.json");

/// Held account keys: Bo's and Cy's in the one-key form, Di's in the two-key form.
const BO_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const CY_KEY: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
const DI_KEY: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f";
const EVE_KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

const AD: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";
const DI: &str = "dddddddd-0000-4000-8000-000000000000";

const GROUP: &str = "0f0e0d0c-0b0a-4908-8706-050403020100";
const OTHER_GROUP: &str = "1f1e1d1c-1b1a-4918-9716-151413121110";
const SECRET: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const FRESH: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const SEED: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf";
const SEED_TWO: &str = "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// The identity point (order 1) and a y past p: neither gives a beacon.
const IDENTITY_POINT: &str = "0100000000000000000000000000000000000000000000000000000000000000";
const NOT_CANONICAL: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";

fn door(case: &Value) -> Value {
    serde_json::from_str(&evaluate_case_json(&case.to_string()).unwrap()).unwrap()
}

fn beacon(account: &str) -> String {
    door(&json!({"kind": "link_ban", "call": "beacon", "secretHex": SECRET, "accountKeyHex": account, "groupId": GROUP}))
        ["beaconHex"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn entry(actor: &str, account: &str) -> String {
    door(
        &json!({"kind": "link_ban", "call": "entry", "actor": actor, "beaconHex": beacon(account)}),
    )["entryHex"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn b64(hex: &str) -> String {
    use base64::Engine as _;
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The group's state with `ban` and an `lb` holding the given entries.
fn meta(ban: &[&str], entries: &[(&str, &str)]) -> String {
    let joined: String = entries.iter().map(|(a, k)| entry(a, k)).collect();
    json!({
        "v": 1,
        "n": "Book club",
        "adm": [AD],
        "lk": {"k": "AAECAwQFBgcICQoLDA0ODw", "r": "EBESExQVFhcYGRobHB0eHw", "a": "any"},
        "ban": ban,
        "lb": {"s": b64(SECRET), "b": b64(&joined)},
    })
    .to_string()
}

fn plain_meta(ban: &[&str]) -> String {
    json!({
        "v": 1,
        "n": "Book club",
        "adm": [AD],
        "lk": {"k": "AAECAwQFBgcICQoLDA0ODw", "r": "EBESExQVFhcYGRobHB0eHw", "a": "any"},
        "ban": ban,
    })
    .to_string()
}

/// A preview as a client writes it: its JSON, padded to 256 with spaces.
fn preview() -> String {
    let json = r#"{"v":1,"n":"Book club","c":3,"ap":false}"#;
    format!("{json}{}", " ".repeat(256 - json.len()))
}

fn with_expect(mut case: Value) -> Value {
    let expect = door(&case);
    case["expect"] = expect;
    case
}

#[test]
#[ignore = "writes mls/fixtures/link-ban.json; run by hand and review the diff"]
fn write_the_link_ban_fixture() {
    let two_banned = meta(&[BO, DI], &[(BO, BO_KEY), (DI, DI_KEY)]);
    let cy_lifted = meta(&[BO], &[(BO, BO_KEY), (CY, CY_KEY)]);
    let swapped = meta(&[CY], &[(BO, BO_KEY)]);
    let refused = door(&json!({"kind": "link_ban", "call": "previewWithBlock", "inner": preview(), "meta": two_banned, "seedHex": SEED}))
        ["inner"]
        .as_str()
        .unwrap()
        .to_owned();
    let lifted = door(&json!({"kind": "link_ban", "call": "previewWithBlock", "inner": preview(), "meta": cy_lifted, "seedHex": SEED_TWO}))
        ["inner"]
        .as_str()
        .unwrap()
        .to_owned();
    let zero_block = format!(
        r#"{{"v":1,"n":"x","c":1,"ap":false,"b":{{"s":"{}","n":"{}","t":"{}"}}}}"#,
        b64(&"00".repeat(32)),
        b64(&"00".repeat(16)),
        b64(&"00".repeat(600))
    );
    let after_first = door(
        &json!({"kind": "link_ban", "call": "afterBan", "meta": plain_meta(&[BO]), "actor": BO,
        "accountKeyHex": BO_KEY, "groupId": GROUP, "freshSecretHex": FRESH}),
    )["lb"]
        .clone();
    let second_state = {
        let mut m: Value = serde_json::from_str(&plain_meta(&[BO, CY])).unwrap();
        m["lb"] = serde_json::from_str(after_first.as_str().unwrap()).unwrap();
        m.to_string()
    };

    let k = |call: &str| json!({"kind": "link_ban", "call": call});
    let mut cases: Vec<(&str, &str, Value)> = vec![
        ("public/secret", "S = X25519(s, 9), the block's s.", json!({"secretHex": SECRET})),
        ("beacon/one-key-form", "A beacon from an account key in the one-key form: its identity key's public half.",
            json!({"secretHex": SECRET, "accountKeyHex": BO_KEY, "groupId": GROUP})),
        ("beacon/two-key-form", "The two-key form's identity key comes from its second half (the identity root).",
            json!({"secretHex": SECRET, "accountKeyHex": DI_KEY, "groupId": GROUP})),
        ("beacon/another-group", "The same person and secret give another beacon in another group: the group id is the HKDF salt.",
            json!({"secretHex": SECRET, "accountKeyHex": BO_KEY, "groupId": OTHER_GROUP})),
        ("beacon/identity-point", "A key of small order gives no beacon: the device bans without an entry.",
            json!({"secretHex": SECRET, "identityKeyHex": IDENTITY_POINT, "groupId": GROUP})),
        ("beacon/not-canonical", "A key spelled with a y past p gives no beacon.",
            json!({"secretHex": SECRET, "identityKeyHex": NOT_CANONICAL, "groupId": GROUP})),
        ("entry/bo", "An entry is the beacon, then SHA-256(\"peachy link ban entry v1\" || actor id || beacon)[..3].",
            json!({"actor": BO, "beaconHex": beacon(BO_KEY)})),
        ("live/both-banned", "Both entries' checks match an actor ban names: both live.",
            json!({"meta": two_banned})),
        ("live/one-lifted", "Cy's ban was lifted (by any build, which carries lb untouched): Cy's entry is dead.",
            json!({"meta": cy_lifted})),
        ("live/moved-to-another-actor", "An entry whose check matches no banned actor is dead, whoever ban names now.",
            json!({"meta": swapped})),
        ("live/no-list", "A state without lb has no live entries.", json!({"meta": plain_meta(&[BO])})),
        ("live/unreadable-list", "An lb whose s is not 43 characters is no list, never an unreadable state.",
            json!({"meta": r#"{"v":1,"ban":["bbbbbbbb-0000-4000-8000-000000000000"],"lb":{"s":"short","b":""}}"#})),
        ("live/partial-entry", "An lb whose b is not whole entries is no list.",
            json!({"meta": format!(r#"{{"v":1,"ban":["{BO}"],"lb":{{"s":"{}","b":"AAAA"}}}}"#, b64(SECRET))})),
        ("block/empty", "With nothing live the block is all decoys, the same 887 bytes.",
            json!({"secretHex": SECRET, "beaconsHex": [], "seedHex": SEED})),
        ("block/two", "Two tags among 98 decoys, shuffled; the nonce, decoys and order come from the seed.",
            json!({"secretHex": SECRET, "beaconsHex": [beacon(BO_KEY), beacon(DI_KEY)], "seedHex": SEED})),
        ("preview/no-list", "A state without lb leaves the preview byte for byte.",
            json!({"inner": preview(), "meta": plain_meta(&[BO]), "seedHex": SEED})),
        ("preview/with-list", "The block goes in as the last key, and the preview is padded to exactly 1,792 bytes.",
            json!({"inner": preview(), "meta": two_banned, "seedHex": SEED})),
        ("preview/not-an-object", "A preview that is not a JSON object is left as it is.",
            json!({"inner": "[1,2,3]", "meta": two_banned, "seedHex": SEED})),
        ("test/banned-one-key-form", "Bo's own account key finds Bo's tag.",
            json!({"accountKeyHex": BO_KEY, "groupId": GROUP, "inner": refused})),
        ("test/banned-two-key-form", "Di's account key in the two-key form finds Di's tag.",
            json!({"accountKeyHex": DI_KEY, "groupId": GROUP, "inner": refused})),
        ("test/a-stranger", "Somebody nobody banned finds no tag.",
            json!({"accountKeyHex": EVE_KEY, "groupId": GROUP, "inner": refused})),
        ("test/another-group", "The same preview read as another group's names nobody.",
            json!({"accountKeyHex": BO_KEY, "groupId": OTHER_GROUP, "inner": refused})),
        ("test/lifted", "A lifted ban's entry is dead, so its person sees the join page again.",
            json!({"accountKeyHex": CY_KEY, "groupId": GROUP, "inner": lifted})),
        ("test/still-banned-beside-a-lift", "Bo, still banned, is still refused beside Cy's lifted ban.",
            json!({"accountKeyHex": BO_KEY, "groupId": GROUP, "inner": lifted})),
        ("test/no-block", "A preview without a block refuses nobody: the preview opens as before.",
            json!({"accountKeyHex": BO_KEY, "groupId": GROUP, "inner": preview()})),
        ("test/all-zero-point", "An S that agrees to all zeros refuses nobody.",
            json!({"accountKeyHex": BO_KEY, "groupId": GROUP, "inner": zero_block})),
        ("test/malformed-block", "A block that does not read refuses nobody.",
            json!({"accountKeyHex": BO_KEY, "groupId": GROUP, "inner": r#"{"v":1,"n":"x","c":1,"ap":false,"b":{"s":"x","n":"y","t":"z"}}"#})),
        ("after-ban/mints", "The first ban with an entry mints the secret (here the given one) and writes one entry.",
            json!({"meta": plain_meta(&[BO]), "actor": BO, "accountKeyHex": BO_KEY, "groupId": GROUP, "freshSecretHex": FRESH})),
        ("after-ban/keeps-and-adds", "A second ban keeps the secret and the live entry, and adds its own.",
            json!({"meta": second_state, "actor": CY, "accountKeyHex": CY_KEY, "groupId": GROUP, "freshSecretHex": SECRET})),
        ("after-ban/drops-dead", "Cy's lifted entry is dropped when Di is banned.",
            json!({"meta": meta(&[BO, DI], &[(BO, BO_KEY), (CY, CY_KEY)]), "actor": DI, "accountKeyHex": DI_KEY, "groupId": GROUP, "freshSecretHex": FRESH})),
        ("after-ban/not-twice", "Banning with the entry already there leaves lb as it was.",
            json!({"meta": two_banned, "actor": BO, "accountKeyHex": BO_KEY, "groupId": GROUP, "freshSecretHex": FRESH})),
        ("after-ban/no-beacon", "A key that gives no beacon: lb is null, and the device bans without an entry.",
            json!({"meta": plain_meta(&[BO]), "actor": BO, "identityKeyHex": IDENTITY_POINT, "groupId": GROUP, "freshSecretHex": FRESH})),
    ];
    let mut out = Vec::new();
    for (id, why, inputs) in cases.drain(..) {
        let call = match id.split('/').next().unwrap() {
            "public" => "public",
            "beacon" => "beacon",
            "entry" => "entry",
            "live" => "live",
            "block" => "block",
            "preview" => "previewWithBlock",
            "test" => "test",
            "after-ban" => "afterBan",
            other => panic!("{other}"),
        };
        let mut case = k(call);
        case["id"] = json!(id);
        case["why"] = json!(why);
        for (key, value) in inputs.as_object().unwrap() {
            case[key] = value.clone();
        }
        out.push(with_expect(case));
    }
    let root = json!({
        "about": "The link's refusal list (docs/sealed-messages.md §The refusal list; mls/core/src/link_ban.rs). The group's state carries lb = {\"s\": 32-byte secret, \"b\": 9-byte entries}, each entry beacon (6) || check (3): beacon = HKDF-SHA256(ikm = X25519(s, P), salt = group id, info = \"peachy link ban v1\" || S, L = 6) with S = X25519(s, 9) and P the banned person's account identity key as X25519; check = SHA-256(\"peachy link ban entry v1\" || actor id || beacon)[..3]. An entry is live while its check matches an actor ban names. A preview carries b = {\"s\": S, \"n\": 16 fresh bytes, \"t\": 100 slots of 6 bytes}, each live entry's slot HMAC-SHA256(beacon, \"peachy link ban tag v1\" || n)[..6], the rest random, shuffled, and is then padded to exactly 1,792 bytes. A reader tests its own tag from its held account key (either form): X25519(clamp(SHA-512(identity seed)[..32]), S). groupId is a string whose UTF-8 bytes are the group id; meta and inner are text; s, entries, blocks are base64url without padding inside the JSON, other bytes hex. The writer's fresh randomness comes in as seedHex (expanded with HKDF info \"peachy link ban block v1\" into the nonce, the decoys and a Fisher-Yates order) and freshSecretHex. The account keys, group ids, secrets and seeds are test values: no account or group holds them.",
        "version": 1,
        "cases": out,
    });
    std::fs::write(PATH, serde_json::to_string_pretty(&root).unwrap() + "\n").unwrap();
}

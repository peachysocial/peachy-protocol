// SPDX-License-Identifier: MIT
//! `mls/fixtures/remote-flags.json`, the `"remote_flags"` kind
//! ([`crate::remote_flags`]).
//!
//! | `call` | needs | returns |
//! | --- | --- | --- |
//! | `bucket` | `name`, `userId`, `legacyRatchet` | `{"word","ppm"}` |
//! | `evaluate` | `registry`, `context`, `held`, and `rules` or `documentHex` (or both, which must agree) | `{"values","held"}` |
//! | `decode` | `documentHex` | `{"rules","refreshSeconds","digestHex"}`, or `{"refused":true}` |
//!
//! The fixture keeps one `registry` at its top level; a replay hands it into
//! each `evaluate` case, as an app hands its compiled registry to the product
//! door ([`crate::remote_flags::evaluate_remote_flags`]).

use serde_json::{json, Value};

use super::hex_bytes;
use crate::error::{Error, Result};
use crate::remote_flags::{self, json_rules::RuleJson, RuleFlag};

pub(super) fn evaluate_remote_flags_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the remote-flags case: {err}")))?;
    let call = case
        .get("call")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("a remote-flags case needs a `call`"))?;
    let field = |key: &str| -> Result<&Value> {
        case.get(key)
            .ok_or_else(|| Error::invalid(format!("a `{call}` case needs `{key}`")))
    };
    let text = |key: &str| -> Result<&str> {
        field(key)?
            .as_str()
            .ok_or_else(|| Error::invalid(format!("`{key}` is a string")))
    };
    let verdict = match call {
        "bucket" => {
            let name = text("name")?;
            let user = text("userId")?;
            let legacy = field("legacyRatchet")?.as_bool().unwrap_or(false);
            json!({
                "word": remote_flags::bucket_word(name, user, legacy),
                "ppm": remote_flags::bucket_ppm(name, user, legacy),
            })
        }
        "evaluate" => {
            let registry = remote_flags::parse_registry(&field("registry")?.to_string())?;
            let ctx = remote_flags::parse_context(&field("context")?.to_string())?;
            let held = remote_flags::parse_held(&field("held")?.to_string())?;
            let written = match case.get("rules") {
                Some(rules) => Some(parse_rules(rules)?),
                None => None,
            };
            let decoded = match case.get("documentHex").and_then(Value::as_str) {
                Some(hex) => {
                    Some(remote_flags::decode_config(&hex_bytes(hex, "`documentHex`")?)?.flags)
                }
                None => None,
            };
            let rules = match (written, decoded) {
                (Some(written), Some(decoded)) => {
                    if written != decoded {
                        return Err(Error::invalid(
                            "the case's `rules` and its `documentHex` say different things",
                        ));
                    }
                    decoded
                }
                (Some(rules), None) | (None, Some(rules)) => rules,
                (None, None) => {
                    return Err(Error::invalid(
                        "an `evaluate` case needs `rules` or `documentHex`",
                    ))
                }
            };
            let evaluation = remote_flags::evaluate(&registry, &rules, &ctx, &held);
            serde_json::from_str(&evaluation.to_json())
                .map_err(|err| Error::invalid(format!("could not write the verdict: {err}")))?
        }
        "decode" => {
            let bytes = hex_bytes(text("documentHex")?, "`documentHex`")?;
            match remote_flags::decode_config(&bytes) {
                Ok(document) => json!({
                    "rules": document.flags.iter().map(remote_flags::json_rules::rule_to_json).collect::<Vec<_>>(),
                    "refreshSeconds": document.refresh_seconds,
                    "digestHex": document.digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                }),
                Err(_) => json!({ "refused": true }),
            }
        }
        other => {
            return Err(Error::invalid(format!(
                "unknown remote-flags call {other:?}; known: bucket, evaluate, decode"
            )))
        }
    };
    Ok(verdict.to_string())
}

fn parse_rules(rules: &Value) -> Result<Vec<RuleFlag>> {
    let list: Vec<RuleJson> = serde_json::from_value(rules.clone())
        .map_err(|err| Error::invalid(format!("could not read the case's rules: {err}")))?;
    list.into_iter().map(RuleJson::into_rule).collect()
}

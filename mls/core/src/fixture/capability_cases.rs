// SPDX-License-Identifier: MIT
//! `mls/fixtures/capabilities.json`, the `"capabilities"` kind
//! ([`crate::capabilities`]).
//!
//! | `call` | needs | returns |
//! | --- | --- | --- |
//! | `table` | — | `{"nextFree","capabilities":[{"code","name","layer","status"}],"coreListed","required"}` |
//! | `declare` | `codes` | `{"accepted","advertised"}` |
//! | `group` | `members`, `cap`, `renewed`?, `floorFlags`? | `{"supports":[one per member]}` |
//! | `key_packages` | `packages`, `cap` | `{"supports"}` |
//! | `drift` | `joinedAs`, `nowAs` | `{"missing","unknown","requiredMissing","renewalAtOnce","renewalScheduled"}` |
//! | `judge` | `listed`, `advertised`, `groupRequired`, `anchor`, `jitter`, `now` | `{"missing","unknown","requiredMissing","renewalDueAt","renewalDue"}` |
//! | `last_resort` | `mintedAs`, `nowAs` | `{"dueBefore","dueAfter"}` |
//!
//! Code points are written as the table writes them (`"0xF1AC"`). A member,
//! or a build in `joinedAs` / `nowAs` / `mintedAs`, is
//! `{"declare"?:[…],"without"?:[…],"with"?:[…]}`: the app capabilities it
//! declares, and the code points it leaves off or adds, standing in for an
//! older or a newer build. The group's founder is member 0; the rest join in
//! order. `renewed` names members that then act as this build and commit a
//! leaf update every other member processes. `floorFlags` are remote flag
//! values every member adopts.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::capabilities::{self, format_code, parse_code, Layer, Status};
use crate::error::{Error, Result};
use crate::group::{Client, ClientConfig};
use crate::issuer::{device_key_pair, TestIssuer};

pub(super) fn evaluate_capabilities_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the capabilities case: {err}")))?;
    let call = case
        .get("call")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("a capabilities case needs a `call`"))?;
    let field = |key: &str| -> Result<&Value> {
        case.get(key)
            .ok_or_else(|| Error::invalid(format!("a `{call}` case needs `{key}`")))
    };
    let verdict = match call {
        "table" => {
            let table = capabilities::table()?;
            json!({
                "nextFree": format_code(table.next_free),
                "capabilities": table.capabilities.iter().map(|c| json!({
                    "code": format_code(c.code),
                    "name": c.name,
                    "layer": match c.layer { Layer::Core => "core", Layer::App => "app" },
                    "status": match c.status {
                        Status::Advertised => "advertised",
                        Status::Required => "required",
                        Status::Floor => "floor",
                        Status::Reserved => "reserved",
                        Status::Retired => "retired",
                    },
                })).collect::<Vec<_>>(),
                "coreListed": hexes(&table.core_listed()),
                "required": hexes(&table.required()),
            })
        }
        "declare" => {
            let codes = codes(field("codes")?)?;
            let mut client = Device::new(0)?.client;
            match client.declare_app_capabilities(&codes) {
                Ok(()) => {
                    json!({ "accepted": true, "advertised": hexes(&client.advertised_capabilities()?) })
                }
                Err(_) => {
                    json!({ "accepted": false, "advertised": hexes(&client.advertised_capabilities()?) })
                }
            }
        }
        "group" => {
            let cap = code(field("cap")?)?;
            let members = field("members")?
                .as_array()
                .ok_or_else(|| Error::invalid("`members` is an array"))?;
            if members.is_empty() {
                return Err(Error::invalid("a group needs a member"));
            }
            let mut clients = Vec::with_capacity(members.len());
            for (index, member) in members.iter().enumerate() {
                let mut client = Device::new(index as u8)?.client;
                act_as(&mut client, member)?;
                clients.push(client);
            }
            let group = b"capabilities-fixture-group".as_slice();
            seat(&mut clients, group)?;
            if let Some(renewed) = case.get("renewed").and_then(Value::as_array) {
                for index in renewed {
                    let index = index
                        .as_u64()
                        .and_then(|i| usize::try_from(i).ok())
                        .filter(|i| *i < clients.len())
                        .ok_or_else(|| Error::invalid("`renewed` names members by index"))?;
                    clients[index].act_as_this_build();
                    let bundle = clients[index].self_update(group)?;
                    clients[index].merge_pending_commit(group)?;
                    for (other, client) in clients.iter_mut().enumerate() {
                        if other != index {
                            client.process_commit(group, &bundle.commit)?;
                        }
                    }
                }
            }
            if let Some(flags) = case.get("floorFlags") {
                let values: BTreeMap<String, bool> = serde_json::from_value(flags.clone())
                    .map_err(|err| Error::invalid(format!("`floorFlags`: {err}")))?;
                for client in &mut clients {
                    client.adopt_remote_flags(values.clone())?;
                }
            }
            let supports = clients
                .iter()
                .map(|client| client.group_supports(group, cap))
                .collect::<Result<Vec<_>>>()?;
            json!({ "supports": supports })
        }
        "key_packages" => {
            let cap = code(field("cap")?)?;
            let specs = field("packages")?
                .as_array()
                .ok_or_else(|| Error::invalid("`packages` is an array"))?;
            let mut packages = Vec::with_capacity(specs.len());
            for (index, spec) in specs.iter().enumerate() {
                let mut client = Device::new(index as u8)?.client;
                act_as(&mut client, spec)?;
                let package = if spec.get("lastResort").and_then(Value::as_bool) == Some(true) {
                    client.generate_last_resort_key_package_with_ref()?.0
                } else {
                    client.generate_key_package()?
                };
                packages.push(package);
            }
            json!({ "supports": capabilities::key_packages_support(&packages, cap)? })
        }
        "drift" => {
            let founder = Device::new(0)?.client;
            let mut member = Device::new(1)?.client;
            act_as(&mut member, field("joinedAs")?)?;
            let group = b"capabilities-fixture-drift".as_slice();
            let mut clients = vec![founder, member];
            seat(&mut clients, group)?;
            let member = &mut clients[1];
            member.act_as_this_build();
            act_as(member, field("nowAs")?)?;
            // A write door records the build's set, the anchor a spread
            // renewal is timed from.
            member.create_group(b"capabilities-fixture-scratch")?;
            let drift = member.own_leaf_capability_drift(group)?;
            json!({
                "missing": hexes(&drift.missing),
                "unknown": hexes(&drift.unknown),
                "requiredMissing": hexes(&drift.required_missing),
                "renewalAtOnce": drift.renewal_due_at == Some(0),
                "renewalScheduled": drift.renewal_due_at.is_some(),
            })
        }
        "judge" => {
            let int = |key: &str| -> Result<Option<i64>> {
                match field(key)? {
                    Value::Null => Ok(None),
                    value => value
                        .as_i64()
                        .map(Some)
                        .ok_or_else(|| Error::invalid(format!("`{key}` is an integer or null"))),
                }
            };
            let drift = capabilities::judge_drift(
                &codes(field("listed")?)?,
                &codes(field("advertised")?)?,
                &codes(field("groupRequired")?)?,
                int("anchor")?,
                int("jitter")?.unwrap_or(0),
                int("now")?.unwrap_or(0),
            )?;
            json!({
                "missing": hexes(&drift.missing),
                "unknown": hexes(&drift.unknown),
                "requiredMissing": hexes(&drift.required_missing),
                "renewalDueAt": drift.renewal_due_at,
                "renewalDue": drift.renewal_due,
            })
        }
        "last_resort" => {
            let mut client = Device::new(0)?.client;
            act_as(&mut client, field("mintedAs")?)?;
            client.generate_last_resort_key_package_with_ref()?;
            let due_before = client.last_resort_rotation_due()?;
            client.act_as_this_build();
            act_as(&mut client, field("nowAs")?)?;
            json!({ "dueBefore": due_before, "dueAfter": client.last_resort_rotation_due()? })
        }
        other => {
            return Err(Error::invalid(format!(
                "unknown capabilities call {other:?}; known: table, declare, group, key_packages, \
                 drift, judge, last_resort"
            )))
        }
    };
    Ok(verdict.to_string())
}

fn hexes(codes: &[u16]) -> Vec<String> {
    codes.iter().map(|&c| format_code(c)).collect()
}

fn code(value: &Value) -> Result<u16> {
    value
        .as_str()
        .and_then(parse_code)
        .ok_or_else(|| Error::invalid(format!("{value} is not a code point written 0xNNNN")))
}

fn codes(value: &Value) -> Result<Vec<u16>> {
    value
        .as_array()
        .ok_or_else(|| Error::invalid("a list of code points is an array"))?
        .iter()
        .map(code)
        .collect()
}

/// What a member or a build in a case says it is.
fn act_as(client: &mut Client, spec: &Value) -> Result<()> {
    let list = |key: &str| -> Result<Vec<u16>> {
        spec.get(key)
            .map(codes)
            .transpose()
            .map(Option::unwrap_or_default)
    };
    client.declare_app_capabilities(&list("declare")?)?;
    for cap in list("without")? {
        client.act_as_build_without(cap);
    }
    for cap in list("with")? {
        client.act_as_build_with(cap);
    }
    Ok(())
}

/// Member 0 founds `group`; every other member joins it in order, each add
/// processed by those already in.
fn seat(clients: &mut [Client], group: &[u8]) -> Result<()> {
    clients
        .first_mut()
        .ok_or_else(|| Error::invalid("a group needs a member"))?
        .create_group(group)?;
    for joiner in 1..clients.len() {
        let package = clients[joiner].generate_key_package()?;
        let bundle = clients[0].add_member(group, &package)?;
        clients[0].merge_pending_commit(group)?;
        for seated in clients.iter_mut().take(joiner).skip(1) {
            seated.process_commit(group, &bundle.commit)?;
        }
        let welcome = bundle
            .welcome
            .ok_or_else(|| Error::invalid("an add made no Welcome"))?;
        clients[joiner].join_from_welcome(&welcome)?;
    }
    Ok(())
}

/// The time every device of a case runs on (2026-11-20T12:00:00Z). The
/// replay reads no clock of the host's, which wasm cannot give it. A key
/// package's window is still OpenMLS's own, and it only ever lies ahead of
/// this.
const FIXTURE_NOW: i64 = 1_795_176_000;

/// A device of the case's own: a fixed issuer, a seed and an account per
/// index, on [`FIXTURE_NOW`].
struct Device {
    client: Client,
}

impl Device {
    fn new(index: u8) -> Result<Self> {
        let issuer = TestIssuer::from_seed(&[0x7C; 32]);
        let seed = [0x40u8.wrapping_add(index); 32];
        let (_, public) = device_key_pair(&seed);
        let actor = format!("actor-capabilities-{index}");
        let now = FIXTURE_NOW;
        let token = issuer.issue(
            &actor,
            &format!("device-{index}"),
            &public,
            now - 3_600,
            now + 30 * 86_400,
        )?;
        let held = crate::account_identity::account_identity_public_key(
            &TestIssuer::test_account_key(&actor),
        )?;
        let mut config = ClientConfig::new(token, seed, issuer.trusted_keys()?)
            .with_own_account_identity(Some(held));
        config.clock = Some(Box::new(crate::identity::FixedClock(now)));
        let client = Client::new(config)?;
        Ok(Self { client })
    }
}

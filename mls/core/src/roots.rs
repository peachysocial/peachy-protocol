// SPDX-License-Identifier: MIT
//! THE ROOTS DOOR: one JSON function every binding exposes in shipped builds
//! (`peachy_mls_roots_evaluate`, wasm `evaluateRoots`, Swift
//! `MLSClient.evaluateRoots`, Kotlin `MlsClient.evaluateRoots`) for the rules
//! that keep a community's authority in sealed state: admin orders
//! ([`crate::orders`]), bot approval ([`crate::bot_approval`]) and what a
//! group's state confers ([`crate::group_meta::authority`]). Who may change
//! that state is not asked here: every commit is judged by
//! [`crate::policy::judge_commit`] before any device merges it, so the tree
//! a device holds is the state.
//!
//! JSON in and out for the reason the fixture door is (crate::fixture): a
//! string crosses C, JNI, wasm and Swift unchanged, so a disagreement between
//! clients can only be a disagreement about the rule, and the rule is here.
//! Unlike the fixture door it is not behind a feature: clients call it on
//! their receive and send paths.
//!
//! A request is an object with `call` and that call's fields, named as in the
//! golden tables (`mls/fixtures/formats/bot-ask.json`, and the clients' tables
//! for orders, authority and shared groups), so a client test feeds a case
//! to the door as it stands.
//! The answer is the case's `expect`:
//!
//! | `call` | Fields | Answer |
//! |---|---|---|
//! | `parse` | `wire` (an order frame's text) | its read form, or null |
//! | `parseDone` | `wire` | `{o, g}`, or null |
//! | `encode` | `order` (a read form), `communityMeta` (the community group's own state as this device reads it; null: unread) | `{wire}`, or `{refused}` when the send rule says no (`orderRefusal`); refused for a read form that is not an order or a request without `communityMeta` |
//! | `orderRefusal` | `order`, `communityMeta` (as for `encode`) | null to send it, or why not: `"auto-join"`, a `join` order to `adm` for a group the community's `dir` marks `au` (docs/sealed-messages.md §Admin orders) ([`orders::order_refusal`]) |
//! | `encodeDone` | `done` (`{o, g}`) | `{wire}` |
//! | `accept` | `wire`, `sender`, `senderBot`, `communityMeta`, `now`, `seen` | `{take, why}`; a taken frame's read form is `parse`'s |
//! | `carry` | `order`, `community`, `communityMeta`, `group`, `groupMeta`, `members`, `me`, `now`, `held` (the `rm` and `unban` read forms this device took from the community, kept a year, in the order it took them; absent: none) (a `done` is ignored) | `{verdict, why, remove, meta}` |
//! | `approvedHere` | `bap`, `bot` | bool |
//! | `botsAddressed` | `bot`, `communities` (`[{c, bap}]`) | bool |
//! | `sendPath` | `frame`, `bot`, `communities` | bool |
//! | `authority` | `meta` (a group's state as the tree holds it) | `{governed, admins, owner}` |
//! | `pins` | `founded`, `pinned` (`{communities, orgs}`), `communities` (`[{c, handle}]`), `held` (`[{g, handle, meta, settled, welcomeFrom?, welcomeFromBot?, founderKeys?, oldFounderKeys?, stampSet?, stampSetUnknown?}]`: `settled` is the core's `settled(groupId)`, false when absent, and an item that is not settled pins, moves and yields nothing; a successor this device was seated in is followed only with its `refoundingFacts` and its handle's set, as `honorRefounding` reads them), `me` | `{communities, orgs, orgCommunities}` ([`crate::anchors::pins`]) |
//! | `underCommunity` | `community`, `communityMeta` (its pinned group's state, or null), `group`, `groupMeta` | bool: the group is governed, its own `cm`/`lst.c` names the community and the pinned directory lists it ([`orders::under_community`]) |
//! | `readdBlocked` | `group`, `actor`, `held` (as for `carry`), `now` | the id of a live `rm` that would remove `actor` from `group` again, or null ([`orders::readd_blocked`]) |
//! | `bannedByOrders` | `group`, `actor`, `held` (as for `carry`) | the id of an `rm` naming `actor` in `group` that no later `unban` lifted, however old, or null: the removed mark ([`orders::banned_by_orders`]) |
//! | `underOwnClaim` | `community`, `groupMeta` | bool: governed, and its own `cm`/`lst.c` names the community; for a device that holds no community group, a bot's among them ([`orders::under_own_claim`]) |
//! | `mayResetListing` | `me`, `groupMeta` | bool: governed and `me` an admin; the Reset link row, the after-removal reset and every close of a listing head follow it ([`orders::may_reset_listing`]) |
//! | `mayOverrideListing` | `me`, `communityMeta`, `group` | bool: `me` is an admin of the governed community group and its directory lists `group`, so `me` may unlist or re-point it whatever its `ra` says ([`orders::may_override_listing`]) |
//! | `cascadeTargets` | `community`, `communityMeta`, `person`, `groups` (`[{group, groupMeta, members}]`) | `{remove, skipped}`: the community's groups (under it, or a room founded in it before rooms were governed that its `dir` lists) that removing `person` takes them out of, and those skipped because they are the only admin holding a leaf there ([`orders::cascade_targets`]) |
//! | `ownerTreeSeats` | `community`, `communityMeta` (its pinned group's state, or null), `group`, `groupMeta` | bool: an asker in the community's pinned group is seated into `group` without its admins' answer: under it, or listed and not governed ([`orders::owner_tree_seats`]) |
//! | `governanceStep` | `me`, `groupMeta`, `stampSet` (the digest the server answers for the group's handle, base64url, or null for none), `stampSetUnknown`?, `epoch` (this device's), `headEpoch` (the server's, from the same answer; absent: not read), `communityAdmin` (the community's, or for an org's group the organization's, roster names `me` owner or admin), `commitsHere`, `keyOnLeaf`, `committers` and `committerDevices` (this device's `governanceFacts`; `commitsHere` absent: true, the others absent: false and none), `liveDevices`? (the device ids `ListDevices` answers for the committers: with it, a committer counts only through a device still listed), `foundedAt`? and `now`? (unix seconds: when the group was founded, or the earliest this device held it), `unconfirmed`? (`governanceFacts`: this device's copy came by a resync not enough people confirmed yet), `device`? (this device: a committer device equal to it always counts as live) | `"confirming"` (an admin of a governed group whose `unconfirmed` is true, before every other step), `"governed"`, `"update"` ("Update this group": a community admin in `adm` with their key on a leaf, at the head, not in the group's first day, on a group not governed, or governed with no committing device seated or another set at the server), `"waiting"` (an admin whose key is not in yet, with another admin's committing device seated: name the first of `committers` that is not `me`), `"mismatch"` (governed, and the server answers another set: flag it) or `"none"` ([`crate::stamps::governance_step`]) |
//! | `mustNameAdminBeforeLeaving` | `meta`, `me`, `others` (everyone else seated, by a device still listed), `committers`?, `committerDevices`?, `liveDevices`? (as for `governanceStep`) | bool: `me` must name another admin before leaving; in a governed group only admins whose key `stk` names count and, with `committers`, only those of them a live leaf carries the key of ([`crate::stamps::must_name_admin_before_leaving_live`]) |
//! | `needsUpdatingFirst` | `communityMeta`, `group`, `groupMeta` (null when this device does not hold the room), `stampSet`, `stampSetUnknown`? | bool: an order for this listed room waits on the room being brought under the rule. Held: unless governed with an honored set; not held: its directory entry names no `ra` ([`orders::needs_updating_first`]) |
//! | `rejoinRecord` | `groupMeta`, `members` (everyone seated, bots left out), `me`, `held`? (what the group's `chat` record's `rejoin` names now) | the people to write as `rejoin` (admins first, at most 16, never `me`); `[]` to REMOVE the field, when the group is no longer governed and `held` names people (only a settled copy reaches this writer); or null when nothing needs writing: not governed and naming nobody, nobody else, or `held` still names only seated people and as many as there are ([`crate::rejoin::rejoin_record`]) |
//! | `rejoinAsks` | `records` (`[{g, rejoin, leftAt?, successor?}]`, the account's `chat` records), `held` (the group ids this device holds) | `[{g, people}]`: the groups a device asks back into, each seat ask going to those people's devices ([`crate::rejoin::rejoin_asks`]) |
//! | `resyncAnswerRank` | `group`, `asker` (the asking device), `ask` (the ask's proof `p`, base64, as received), `owners` (`[{a, d}]`: the devices that answer by resync as this device holds the group, with their people: not the asker's person's, a bot's or a committing one's), `to`? (the ask's `t`), `me` (this device) | `{rank, delayMs}`: answer after `delayMs` (0 for the first two, two different people whenever two exist), and past the first two only if the asker has not landed; null: never answer ([`crate::rejoin::resync_answer_rank`]) |
//! | `seatAskStep` | `governed`, `commitsHere`, `confirm` (the ask carries `c`), `hasLeaf`, `askEpoch`, `currentEpoch`, `settled` (this device's `resyncStatus` is not `unconfirmed`), `waits`, optional `landed` (a commit since the ask added the asking device) | `"welcome-add"`, `"welcome-replace"`, `"answer"`, `"confirm"` or `"drop"` ([`crate::rejoin::seat_ask_step`]) |
//! | `resyncAskDue` | `lastAskMs`, `lastSentMs`?, `retries`, `failed`?, `seatJoinedAtMs`?, `holds`, `jitter`? (thousandths), `now` (unix ms) | `{due, nextMs}` ([`crate::rejoin::resync_ask_due`]) |
//! | `encodeResyncConfirm` | none | `{wire}`: the confirm frame ([`crate::group::RESYNC_CONFIRM_WIRE`]) |
//! | `parseResyncConfirm` | `wire` | bool: a confirm frame, a salted one included ([`crate::rejoin::is_resync_confirm`]) |
//! | `stampSetHonored` | `groupMeta`, `stampSet` | bool: the server's set is the sealed `stk` ([`crate::stamps::stamp_set_honored`]) |
//! | `directoryAsk` | `entry` (a directory entry), `xdir`?, `communityMeta` (the asker's copy of the community group's state, or null), `from`? (a re-pointing: the group whose entry it replaces), `now` | `{wire}`: the application message a member's device sends a governed community group instead of committing a directory change, naming the version of the entry it replaces ([`orders::encode_directory_ask`]) |
//! | `parseDirectoryAsk` | `wire` | `{entry, xdir, v, f, at, g}`, or null; a client keeps only the newest (`at`) per sender and `g` ([`orders::parse_directory_ask`]) |
//! | `entryVersion` | `entry` | the entry's version, 22 base64url characters ([`orders::entry_version`]) |
//! | `judgeDirectoryAsk` | `communityMeta`, `wire`, `sender`, `now`, `groupMeta`? (the room's state, when the judging device holds it), `longTopics`? (`communities.long_topics` on: a new topic may pass the shipping 500 scalars) | the community group's state with the ask applied, which an admin's device commits; null when refused: expired, superseded, a new listing or re-pointing not from a community admin, a room admin's change beyond `k`/`n`/`t`, a removed room admin's, or text the readers refuse ([`orders::judge_directory_ask`]) |
//! | `directoryAskStatus` | as `judgeDirectoryAsk`, on the asker's own copy | `"landed"`, `"waiting"`, `"expired"` or `"refused"` ([`orders::directory_ask_status`]) |
//! | `suggestionAsk` | `name`, `topic`?, `now`, `suggestion`? (its id, drawn at random when absent), `pending`? (this member's suggestions pending here; 3 refuses), `communityMeta`?, `longTopics`? (a topic may pass the shipping 500 scalars) | `{wire, id, to}`: the group suggestion a plain member sends instead of founding a listed group, addressed only to `to`, the community group's admins; an error for text the readers refuse ([`orders::encode_suggestion_ask`]) |
//! | `parseSuggestionAsk` | `wire` | `{i, n, t?, at}`, or null for a message that is not a suggestion a reader takes ([`orders::parse_suggestion_ask`]) |
//! | `takeSuggestion` | `wire`, `sender`, `seated` (the sender is seated in the community's group), `pending`? (the sender's other suggestions kept here), `now` | `{i, n, t?, at, s}` to keep and show, or null: dropped on receipt and never shown ([`orders::take_suggestion`]) |
//! | `suggestionDue` | `at` (when it was made), `lastSentAt`?, `sentTo`? (the admins it last went to), `communityMeta`, `now` | `{send, to, expired}`: re-sent when the admins change, else at most daily, for 7 days ([`orders::suggestion_due`]) |
//! | `suggestionClose` | `suggestion` (its id), `suggester`, `approved`, `group`? (approved: the group founded), `communityMeta`, `me` | `{wire, to}`: an admin's approval or dismissal, addressed to the suggester, the admins and `me` (the closer's own other devices close it too; the client sends to every device of `to` but its own) ([`orders::encode_suggestion_close`]) |
//! | `parseSuggestionClose` | `wire`, `sender`, `communityMeta` | `{i, s, d, g?, by}`, or null when not one or not from a community admin ([`orders::parse_suggestion_close`]) |
//! | `listingMoved` | `communityMeta`, `group`, `k` | bool: the directory lists `group` under join key `k`; a Reset closes the old inbox only then ([`orders::listing_moved`]) |
//! | `shipsReadable` | `meta` | bool: every reader from this build on takes the state's community keys and directory, up to 200 entries ([`orders::ships_readable`]) |
//! | `refoundingMeta` | `me`, `group`, `groupMeta`, `stamp` (this person's `stampKeyEntry` for the NEW group), `community`?, `communityMeta`?, `mirrorOwner`?, `ownerSeated`, `ogFoundedHere`, `held` (`{<group>: {owner, guests, k, admins}}`) | "Update this group": the new group's state, written from admin-held values, with `prev` and without the bots' entries; null when `me` is no admin ([`orders::refounding_meta`]) |
//! | `refoundingBatches` | `me`, `people`, `keyed` (the people whose access keys this device holds), `cap`? (at most 128) | `[[actor]]`: "Update this group" seats one batch a step, each one key-package fetch, `me` first ([`orders::refounding_batches`]) |
//! | `refoundingBotEntry` | `groupMeta` (the successor's), `oldMeta` (the old group's kept state), `bot`, `me`, `now` | the successor's state seating `bot` again as `me`'s own add, its old `o` and `gr` kept; null when the old state names no entry for it or the successor already does ([`orders::refounding_bot_entry`]) |
//! | `honorRefounding` | `oldGroup`, `oldMeta`, `newMeta`, `founder`, `founderBot`, `founderKeys` and `oldFounderKeys` (this device's `refoundingFacts`), `stampSet` and `stampSetUnknown`? (the NEW handle's set) | bool: the device continues the old group in the new one; `oldMeta` is the state it last judged valid there, whose `adm` names the founder; the old tree still seats the founder under the account key the new tree's founder carries; the new handle holds the sealed set; no old admin is dropped ([`orders::honor_refounding`]) |
//! | `foundingCommitter` | `me`, `foundedHere` (this device made the group), `welcomeFrom`? (the committer of the Welcome that seated it), `seatedEpoch`? (the epoch it seated at) | the actor who made the group's founding commit, lowercased, or null when this device can't prove it: `me` for a group founded here, the Welcome's committer for a seat at epoch 1, else null. A re-founded group's closing line names only this (`refoundingFacts` `foundedBy`) ([`orders::founding_committer`]) |
//! | `moveChatRecord` | `old`, `new` (the two groups' `chat` records, or null), `to` (the successor) | `{old, new}`: `old` names the successor (the first one named stays), and the settings moved to `new`; null for a record left empty ([`orders::move_chat_record`]) |
//! | `seatAdder` | `dm`, `noMeta`, `invite`, `community`, `event`, `link`, `welcomeSender`, `me`, `communityMembers`, `ownGroup`, `listed`, `communityAdmins`, `askedToJoin`, `honoredPredecessor`, `predecessorAdder` | the adder (lowercased), or null when the seat is no add: a listed room vouches only for a seat this device asked into, and an honored re-founding vouches exactly as its old group's seat was drawn ([`crate::stranger_adds::seat_adder`]) |
//! | `moveListing` | `communityMeta`, `from`, `to`, `admins`? | the community state with every entry for `from` pointed at `to` and, with `admins`, its `ra` set to them; or null. A community admin commits it (`mayOverrideListing`) ([`orders::move_listing`]) |
//! | `unlist` | `communityMeta`, `group` | the community state without `group`'s entries and with `group` in the tombstones `dto`, or null when nothing lists it ([`orders::unlist`]) |
//! | `guestOrder` | `wire`, `group`, `groupMeta` (or null), `members` (bots left out), `me`, `ownerTree` (the owner community's pinned tree, or null), `heldGuestTrees` (`{c: [actor]}`), `serverKeys` (the stamp-set digest the server answers for the guest group's handle, base64url, or null), `now`, `seen` (the order ids this device closed), `heldLinks`? (the `l` entries of the other copies this device holds for the same `(g, c)`, `[{f, s}]`, at most 16, as the host book's door `guestHost` `{call: "pool"}` answers them, [`crate::guest_host`]), `signerKeys`? (what `guestSign`'s `signers` answered, passed through; absent reads empty) | `{verdict, why, remove, meta, order}`: what a guest community's order does in a shared group (an order whose keys no path of links reaches yet is `wait` `unknown-keys` or `bad-link`, and one whose signer certificate this device has not proven is `wait` `signer-unproven`: held, never dropped) ([`crate::guest_orders::judge_guest_order`]) |
//! | `guestOrderParse` | `wire` | the read form `{id, o, at, g, c, gg, k, p?, a}`, or null; `id` is the order's local id, never on the wire ([`crate::guest_orders::guest_order_id`]) |
//! | `guestOrderRelay` | `wire`, `sender`, `senderBot`, `guest`, `guestMeta`, `now`, `seen` (order ids), `groups` (`[{group, groupMeta}]`) | the shared groups to forward the bytes into ([`crate::guest_orders::guest_order_relay`]) |
//! | `guestLeavers` | `groupMeta` (before the guest left `sh`), `group`, `guest`, `named`? (null: everyone), `members`, `me`, `ownerTree`, `heldGuestTrees` | the people a guest's removal or Stop sharing takes ([`crate::guest_orders::guest_leavers`]) |
//! | `guestSeatRecord` | `groupMeta`, `group`, `guest`, `people` | the state with their placement tags under `guest`, or null ([`crate::guest_orders::guest_seat_record`]) |
//! | `guestUnrecord` | `groupMeta`, `group`, `people` | the state without their tags, or null ([`crate::guest_orders::guest_unrecord`]) |
//! | `guestRecord` | `guestMeta`, `guestGroup` | `{gg, sd}`, the share record a guest's accepting device writes, or null ([`crate::guest_orders::guest_record`]) |
//! | `guestHandle` | `guestGroup` | the guest group's handle, base64url, to read its stamp-set digest |
//! | `guestSigner` | `gg`, `a`, `k` (a stamp key, base64url), `ac` (a signer certificate, base64url) | `{statement, ok}`: the 129 bytes the account identity key signs for the pair, base64url, and whether `ac` verifies for them ([`crate::account_identity::guest_signer_statement`]) |
//! | `mayRelist` | `communityMeta`, `group`, `succeeded` | bool: a holder may list `group` again: not listed, no tombstone, no honored successor ([`orders::may_relist`]) |

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::orders::{self, CarryTarget};

fn field<'a>(req: &'a Value, name: &str) -> Result<&'a Value> {
    req.get(name)
        .ok_or_else(|| Error::invalid(format!("a roots request needs `{name}`")))
}

fn text<'a>(req: &'a Value, name: &str) -> Result<&'a str> {
    field(req, name)?
        .as_str()
        .ok_or_else(|| Error::invalid(format!("`{name}` is a string")))
}

fn strings(req: &Value, name: &str) -> Result<Vec<String>> {
    match req.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::invalid(format!("`{name}` holds strings")))
            })
            .collect(),
        Some(_) => Err(Error::invalid(format!("`{name}` is an array"))),
    }
}

fn flag(req: &Value, name: &str) -> bool {
    req.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn now(req: &Value) -> Result<u64> {
    field(req, "now")?
        .as_u64()
        .ok_or_else(|| Error::invalid("`now` is unix seconds"))
}

/// `communityMeta` on the send path: required, so no send forgets the send
/// rule; null is a community group this device has not read.
fn community_meta_field(req: &Value) -> Result<Option<&Value>> {
    match field(req, "communityMeta")? {
        Value::Null => Ok(None),
        m @ Value::Object(_) => Ok(Some(m)),
        _ => Err(Error::invalid("`communityMeta` is an object or null")),
    }
}

/// `committers`, lowercase, narrowed to the people a device of whom the
/// server still lists when the request carries `liveDevices` (the device
/// ids `ListDevices` answers) beside `committerDevices` (`[{a, d}]`, from
/// `governanceFacts`): an admin whose only committing device the server no
/// longer lists is no committer. The request's `device` (this device, from
/// `governanceFacts`) always counts as live, listed or not.
fn live_committers(req: &Value) -> Result<Vec<String>> {
    let committers: Vec<String> = strings(req, "committers")?
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let Some(Value::Array(live)) = req.get("liveDevices") else {
        return Ok(committers);
    };
    let mut live: Vec<&str> = live.iter().filter_map(Value::as_str).collect();
    if let Some(device) = req.get("device").and_then(Value::as_str) {
        live.push(device);
    }
    let devices: &[Value] = match req.get("committerDevices") {
        Some(Value::Array(devices)) => devices.as_slice(),
        _ => &[],
    };
    Ok(committers
        .into_iter()
        .filter(|a| {
            devices.iter().any(|d| {
                d.get("a")
                    .and_then(Value::as_str)
                    .is_some_and(|x| x.eq_ignore_ascii_case(a))
                    && d.get("d")
                        .and_then(Value::as_str)
                        .is_some_and(|x| live.iter().any(|l| l.eq_ignore_ascii_case(x)))
            })
        })
        .collect())
}

/// `held`: the `rm` and `unban` read forms a device took, in the order it
/// took them; absent or null is none.
fn held_orders(req: &Value) -> Result<Vec<orders::Order>> {
    match req.get("held") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|h| {
                orders::order_from_json(h).ok_or_else(|| Error::invalid("`held` holds orders"))
            })
            .collect(),
        Some(_) => Err(Error::invalid("`held` is an array")),
    }
}

fn baps(req: &Value) -> Result<Vec<Option<Value>>> {
    match req.get("communities") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items.iter().map(|c| c.get("bap").cloned()).collect()),
        Some(_) => Err(Error::invalid("`communities` is an array")),
    }
}

/// `stampSet`: the server's set digest, base64url (32 bytes), or none.
pub(crate) fn stamp_set_field(req: &Value) -> Result<Option<Vec<u8>>> {
    stamp_set_digest(req)
}

fn stamp_set_digest(req: &Value) -> Result<Option<Vec<u8>>> {
    match req.get("stampSet") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|_| Error::invalid("`stampSet` is base64url"))?;
            if bytes.len() != 32 {
                return Err(Error::invalid("`stampSet` is a 32-byte digest"));
            }
            Ok(Some(bytes))
        }
        Some(_) => Err(Error::invalid("`stampSet` is a string or null")),
    }
}

/// `name`: 32-byte keys as base64url strings; absent or null is none.
pub(crate) fn keys_field(req: &Value, name: &str) -> Result<Vec<[u8; 32]>> {
    use base64::Engine as _;
    strings(req, name)?
        .iter()
        .map(|s| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| Error::invalid(format!("`{name}` holds 32-byte base64url keys")))
        })
        .collect()
}

/// Answers one roots request (the table above). Refused for a request that
/// is not an object, names no call this build knows, or lacks a field.
pub fn evaluate_roots(request_json: &str) -> Result<String> {
    let req: Value = serde_json::from_str(request_json)
        .map_err(|err| Error::invalid(format!("could not read the roots request: {err}")))?;
    let answer = match text(&req, "call")? {
        "parse" => orders::parse_order(text(&req, "wire")?.as_bytes())
            .map(|o| o.to_json())
            .unwrap_or(Value::Null),
        "parseDone" => orders::parse_order_done(text(&req, "wire")?.as_bytes())
            .map(|(o, g)| json!({"o": o, "g": g}))
            .unwrap_or(Value::Null),
        "encode" => {
            let order = orders::order_from_json(field(&req, "order")?)
                .ok_or_else(|| Error::invalid("`order` is not an order"))?;
            match orders::order_refusal(community_meta_field(&req)?, &order) {
                Some(why) => json!({"refused": why}),
                None => json!({"wire": order.encode()}),
            }
        }
        "orderRefusal" => {
            let order = orders::order_from_json(field(&req, "order")?)
                .ok_or_else(|| Error::invalid("`order` is not an order"))?;
            json!(orders::order_refusal(community_meta_field(&req)?, &order))
        }
        "encodeDone" => {
            let done = field(&req, "done")?;
            let wire = orders::encode_order_done(text(done, "o")?, text(done, "g")?);
            orders::parse_order_done(wire.as_bytes())
                .ok_or_else(|| Error::invalid("`done` is not a done"))?;
            json!({"wire": wire})
        }
        "accept" => {
            let seen = strings(&req, "seen")?;
            let got = orders::accept_order(
                text(&req, "wire")?.as_bytes(),
                text(&req, "sender")?,
                flag(&req, "senderBot"),
                field(&req, "communityMeta")?,
                now(&req)?,
                &seen,
            );
            json!({"take": got.order.is_some(), "why": got.why})
        }
        "carry" => {
            let order = orders::order_from_json(field(&req, "order")?)
                .ok_or_else(|| Error::invalid("`order` is not an order"))?;
            let members = strings(&req, "members")?;
            let meta = req.get("groupMeta").filter(|m| !m.is_null());
            let community_meta = req.get("communityMeta").filter(|m| !m.is_null());
            let held = held_orders(&req)?;
            let target = CarryTarget {
                held: &held,
                community: text(&req, "community")?,
                community_meta,
                group: text(&req, "group")?,
                meta,
                members: &members,
                me: text(&req, "me")?,
                now: now(&req)?,
            };
            orders::carry_order(&order, &target).to_json()
        }
        "approvedHere" => json!(crate::bot_approval::approved_here(
            req.get("bap"),
            text(&req, "bot")?
        )),
        "botsAddressed" => {
            let baps = baps(&req)?;
            json!(crate::bot_approval::bots_addressed(
                text(&req, "bot")?,
                baps.iter().map(Option::as_ref)
            ))
        }
        "sendPath" => {
            let baps = baps(&req)?;
            json!(crate::bot_approval::send_to_bot(
                text(&req, "frame")?,
                text(&req, "bot")?,
                baps.iter().map(Option::as_ref)
            ))
        }
        "underCommunity" => json!(orders::under_community(
            text(&req, "community")?,
            req.get("communityMeta").filter(|m| !m.is_null()),
            text(&req, "group")?,
            req.get("groupMeta").filter(|m| !m.is_null()),
        )),
        "readdBlocked" => {
            let held = held_orders(&req)?;
            json!(orders::readd_blocked(
                &held,
                text(&req, "group")?,
                text(&req, "actor")?,
                now(&req)?
            ))
        }
        "bannedByOrders" => {
            let held = held_orders(&req)?;
            json!(orders::banned_by_orders(
                &held,
                text(&req, "group")?,
                text(&req, "actor")?
            ))
        }
        "underOwnClaim" => json!(orders::under_own_claim(
            text(&req, "community")?,
            req.get("groupMeta").filter(|m| !m.is_null()),
        )),
        "mayResetListing" => json!(orders::may_reset_listing(
            text(&req, "me")?,
            req.get("groupMeta").filter(|m| !m.is_null()),
        )),
        "mayOverrideListing" => json!(orders::may_override_listing(
            text(&req, "me")?,
            req.get("communityMeta").filter(|m| !m.is_null()),
            text(&req, "group")?,
        )),
        "cascadeTargets" => {
            let items = match req.get("groups") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(items)) => items.clone(),
                Some(_) => return Err(Error::invalid("`groups` is an array")),
            };
            let mut groups = Vec::with_capacity(items.len());
            for g in &items {
                groups.push(orders::CascadeGroup {
                    group: text(g, "group")?,
                    meta: g.get("groupMeta").filter(|m| !m.is_null()),
                    members: strings(g, "members")?,
                });
            }
            let (remove, skipped) = orders::cascade_targets(
                text(&req, "community")?,
                req.get("communityMeta").filter(|m| !m.is_null()),
                text(&req, "person")?,
                &groups,
            );
            json!({ "remove": remove, "skipped": skipped })
        }
        "ownerTreeSeats" => json!(orders::owner_tree_seats(
            text(&req, "community")?,
            req.get("communityMeta").filter(|m| !m.is_null()),
            text(&req, "group")?,
            req.get("groupMeta").filter(|m| !m.is_null()),
        )),
        "needsUpdatingFirst" => {
            let digest = stamp_set_digest(&req)?;
            json!(orders::needs_updating_first(
                req.get("communityMeta").filter(|m| !m.is_null()),
                text(&req, "group")?,
                req.get("groupMeta").filter(|m| !m.is_null()),
                digest.as_deref(),
                flag(&req, "stampSetUnknown"),
            ))
        }
        "governanceStep" => {
            let digest = stamp_set_digest(&req)?;
            let local_epoch = field(&req, "epoch")?
                .as_u64()
                .ok_or_else(|| Error::invalid("`epoch` is this device's epoch"))?;
            let facts = crate::stamps::StepFacts {
                local_epoch,
                head_epoch: req.get("headEpoch").and_then(Value::as_u64),
                community_admin: flag(&req, "communityAdmin"),
                commits: req
                    .get("commitsHere")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                key_on_leaf: flag(&req, "keyOnLeaf"),
                committers: live_committers(&req)?,
                unconfirmed: flag(&req, "unconfirmed"),
                founded_at: req.get("foundedAt").and_then(Value::as_u64),
                now: req.get("now").and_then(Value::as_u64),
            };
            crate::stamps::governance_step(
                text(&req, "me")?,
                field(&req, "groupMeta")?,
                digest.as_deref(),
                flag(&req, "stampSetUnknown"),
                &facts,
            )
            .name()
            .into()
        }
        "mustNameAdminBeforeLeaving" => {
            let committers = match req.get("committers") {
                None | Some(Value::Null) => None,
                Some(_) => Some(live_committers(&req)?),
            };
            json!(crate::stamps::must_name_admin_before_leaving_live(
                field(&req, "meta")?,
                text(&req, "me")?,
                &strings(&req, "others")?,
                committers.as_deref(),
            ))
        }
        "stampSetHonored" => {
            let digest = stamp_set_digest(&req)?;
            json!(crate::stamps::stamp_set_honored(
                field(&req, "groupMeta")?,
                digest.as_deref()
            ))
        }
        "directoryAsk" => {
            let wire = orders::encode_directory_ask(
                field(&req, "entry")?,
                flag(&req, "xdir"),
                req.get("communityMeta").filter(|m| !m.is_null()),
                req.get("from").and_then(Value::as_str),
                now(&req)?,
            )
            .ok_or_else(|| Error::invalid("`entry` is a directory entry every reader takes"))?;
            json!({ "wire": wire })
        }
        "parseDirectoryAsk" => orders::parse_directory_ask(text(&req, "wire")?)
            .map(|a| a.to_json())
            .unwrap_or(Value::Null),
        "entryVersion" => json!(orders::entry_version(field(&req, "entry")?)),
        "judgeDirectoryAsk" => orders::judge_directory_ask_with(
            field(&req, "communityMeta")?,
            text(&req, "wire")?,
            text(&req, "sender")?,
            now(&req)?,
            req.get("groupMeta").filter(|m| !m.is_null()),
            req.get("longTopics")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        )
        .unwrap_or(Value::Null),
        "directoryAskStatus" => json!(orders::directory_ask_status_with(
            field(&req, "communityMeta")?,
            text(&req, "wire")?,
            text(&req, "sender")?,
            now(&req)?,
            req.get("groupMeta").filter(|m| !m.is_null()),
            req.get("longTopics")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        )),
        "suggestionAsk" => {
            let pending = req.get("pending").and_then(Value::as_u64).unwrap_or(0);
            if pending >= orders::MAX_PENDING_SUGGESTIONS as u64 {
                return Err(Error::invalid(
                    "a member has at most 3 suggestions pending in a community",
                ));
            }
            let id = match req.get("suggestion").and_then(Value::as_str) {
                Some(id) => id.to_owned(),
                None => orders::new_suggestion_id()?,
            };
            // A suggestion's topic founds a group and its directory entry, so
            // without `longTopics` (`communities.long_topics` off) it is held
            // to what every reader before long topics takes.
            let topic = req.get("topic").and_then(Value::as_str);
            if !flag(&req, "longTopics")
                && topic.is_some_and(|t| !t.is_empty() && !orders::shipping_topic_ok(t))
            {
                return Err(Error::invalid(
                    "a new topic past 500 scalars or 1,000 bytes waits for `longTopics`",
                ));
            }
            let wire = orders::encode_suggestion_ask(&id, text(&req, "name")?, topic, now(&req)?)
                .ok_or_else(|| {
                Error::invalid("`name` and `topic` are text every reader takes")
            })?;
            let to = req
                .get("communityMeta")
                .filter(|m| !m.is_null())
                .map(|m| {
                    let mut to = orders::admins(m);
                    to.sort();
                    to.dedup();
                    to
                })
                .unwrap_or_default();
            json!({ "wire": wire, "id": id, "to": to })
        }
        "parseSuggestionAsk" => {
            orders::parse_suggestion_ask(text(&req, "wire")?).unwrap_or(Value::Null)
        }
        "takeSuggestion" => orders::take_suggestion(
            text(&req, "wire")?,
            text(&req, "sender")?,
            flag(&req, "seated"),
            req.get("pending")
                .and_then(Value::as_u64)
                .map_or(0, |p| usize::try_from(p).unwrap_or(usize::MAX)),
            now(&req)?,
        )
        .unwrap_or(Value::Null),
        "suggestionDue" => orders::suggestion_due(
            field(&req, "at")?
                .as_u64()
                .ok_or_else(|| Error::invalid("`at` is unix seconds"))?,
            req.get("lastSentAt").and_then(Value::as_u64),
            &strings(&req, "sentTo")?,
            field(&req, "communityMeta")?,
            now(&req)?,
        ),
        "suggestionClose" => {
            let suggester = text(&req, "suggester")?;
            let wire = orders::encode_suggestion_close(
                text(&req, "suggestion")?,
                suggester,
                flag(&req, "approved"),
                req.get("group").and_then(Value::as_str),
            )
            .ok_or_else(|| {
                Error::invalid("a close names a suggestion, its suggester and, approved, the group")
            })?;
            let to = orders::suggestion_close_to(
                field(&req, "communityMeta")?,
                suggester,
                text(&req, "me")?,
            );
            json!({ "wire": wire, "to": to })
        }
        "parseSuggestionClose" => orders::parse_suggestion_close(
            text(&req, "wire")?,
            text(&req, "sender")?,
            field(&req, "communityMeta")?,
        )
        .unwrap_or(Value::Null),
        "listingMoved" => json!(orders::listing_moved(
            req.get("communityMeta").filter(|m| !m.is_null()),
            text(&req, "group")?,
            text(&req, "k")?,
        )),
        "shipsReadable" => json!(orders::ships_readable(field(&req, "meta")?)),
        "refoundingMeta" => {
            let mut held = std::collections::BTreeMap::new();
            if let Some(Value::Object(rooms)) = req.get("held") {
                for (g, h) in rooms {
                    let opt = |k: &str| {
                        h.get(k)
                            .and_then(Value::as_str)
                            .map(str::to_ascii_lowercase)
                    };
                    held.insert(
                        g.to_ascii_lowercase(),
                        orders::HeldRoom {
                            owner: opt("owner"),
                            guests: strings(h, "guests")?
                                .iter()
                                .map(|x| x.to_ascii_lowercase())
                                .collect(),
                            k: h.get("k").and_then(Value::as_str).map(str::to_owned),
                            admins: strings(h, "admins")?
                                .iter()
                                .map(|x| x.to_ascii_lowercase())
                                .collect(),
                        },
                    );
                }
            }
            let community = req
                .get("community")
                .and_then(Value::as_str)
                .map(|c| (c, req.get("communityMeta").filter(|m| !m.is_null())));
            let stamp = crate::stamps::StampEntry::from_json(field(&req, "stamp")?)
                .ok_or_else(|| Error::invalid("`stamp` is a stamp key entry"))?;
            let r = orders::Refounding {
                me: text(&req, "me")?,
                old_group: text(&req, "group")?,
                stamp,
                community,
                mirror_owner: req.get("mirrorOwner").and_then(Value::as_str),
                owner_seated: flag(&req, "ownerSeated"),
                og_founded_here: flag(&req, "ogFoundedHere"),
                held,
            };
            orders::refounding_meta(field(&req, "groupMeta")?, &r).unwrap_or(Value::Null)
        }
        "refoundingBatches" => {
            let cap = req
                .get("cap")
                .and_then(Value::as_u64)
                .map_or(orders::MAX_FETCH_PEOPLE, |c| {
                    usize::try_from(c).unwrap_or(orders::MAX_FETCH_PEOPLE)
                });
            json!(orders::refounding_batches(
                text(&req, "me")?,
                &strings(&req, "people")?,
                &strings(&req, "keyed")?,
                cap,
            ))
        }
        "refoundingBotEntry" => orders::refounding_bot_entry(
            field(&req, "groupMeta")?,
            field(&req, "oldMeta")?,
            text(&req, "bot")?,
            text(&req, "me")?,
            now(&req)?,
        )
        .unwrap_or(Value::Null),
        "honorRefounding" => {
            let digest = stamp_set_digest(&req)?;
            let facts = orders::RefoundingFacts {
                founder: text(&req, "founder")?,
                founder_is_bot: flag(&req, "founderBot"),
                founder_keys: keys_field(&req, "founderKeys")?,
                old_founder_keys: keys_field(&req, "oldFounderKeys")?,
                new_set_digest: digest.as_deref(),
                new_set_unknown: flag(&req, "stampSetUnknown") || req.get("stampSet").is_none(),
            };
            json!(orders::honor_refounding(
                text(&req, "oldGroup")?,
                req.get("oldMeta").filter(|m| !m.is_null()),
                req.get("newMeta").filter(|m| !m.is_null()),
                &facts,
            ))
        }
        "foundingCommitter" => {
            let welcome_from = match req.get("welcomeFrom") {
                None | Some(Value::Null) => None,
                Some(_) => Some(text(&req, "welcomeFrom")?),
            };
            let seated_epoch = match req.get("seatedEpoch") {
                None | Some(Value::Null) => None,
                Some(v) => Some(
                    v.as_u64()
                        .ok_or_else(|| Error::invalid("`seatedEpoch` is an epoch"))?,
                ),
            };
            json!(orders::founding_committer(
                text(&req, "me")?,
                flag(&req, "foundedHere"),
                welcome_from,
                seated_epoch,
            ))
        }
        "moveListing" => {
            let admins = match req.get("admins") {
                None | Some(Value::Null) => None,
                Some(_) => Some(strings(&req, "admins")?),
            };
            orders::move_listing(
                field(&req, "communityMeta")?,
                text(&req, "from")?,
                text(&req, "to")?,
                admins.as_deref(),
            )
            .unwrap_or(Value::Null)
        }
        "moveChatRecord" => {
            let (old, new) = orders::move_chat_record(
                req.get("old").filter(|v| !v.is_null()),
                req.get("new").filter(|v| !v.is_null()),
                text(&req, "to")?,
            );
            json!({ "old": old, "new": new })
        }
        "unlist" => orders::unlist(field(&req, "communityMeta")?, text(&req, "group")?)
            .unwrap_or(Value::Null),
        "mayRelist" => json!(orders::may_relist(
            req.get("communityMeta").filter(|m| !m.is_null()),
            text(&req, "group")?,
            flag(&req, "succeeded"),
        )),
        "rejoinRecord" => {
            let held = match req.get("held") {
                None | Some(Value::Null) => None,
                Some(_) => Some(strings(&req, "held")?),
            };
            crate::rejoin::rejoin_record(
                field(&req, "groupMeta")?,
                &strings(&req, "members")?,
                text(&req, "me")?,
                held.as_deref(),
            )
            .map_or(Value::Null, |people| json!(people))
        }
        "rejoinAsks" => {
            let records = match req.get("records") {
                Some(Value::Array(records)) => records.as_slice(),
                _ => return Err(Error::invalid("`records` is an array")),
            };
            json!(crate::rejoin::rejoin_asks(records, &strings(&req, "held")?))
        }
        "resyncAnswerRank" => {
            let owners: Vec<(String, String)> = match req.get("owners") {
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|o| {
                        let a = o.get("a").and_then(Value::as_str);
                        let d = o.get("d").and_then(Value::as_str);
                        match (a, d) {
                            (Some(a), Some(d)) => Ok((a.to_owned(), d.to_owned())),
                            _ => Err(Error::invalid("`owners` holds `{a, d}`")),
                        }
                    })
                    .collect::<Result<_>>()?,
                _ => return Err(Error::invalid("`owners` is an array")),
            };
            let to = match req.get("to") {
                None | Some(Value::Null) => None,
                Some(_) => Some(strings(&req, "to")?),
            };
            crate::rejoin::resync_answer_rank(
                text(&req, "group")?,
                text(&req, "asker")?,
                text(&req, "ask")?,
                &owners,
                to.as_deref(),
                text(&req, "me")?,
            )
            .unwrap_or(Value::Null)
        }
        "seatAskStep" => {
            let epoch = |name: &str| -> Result<u64> {
                field(&req, name)?
                    .as_u64()
                    .ok_or_else(|| Error::invalid(format!("`{name}` is an epoch")))
            };
            json!(crate::rejoin::seat_ask_step(&crate::rejoin::SeatAskFacts {
                governed: flag(&req, "governed"),
                commits_here: flag(&req, "commitsHere"),
                confirm: flag(&req, "confirm"),
                has_leaf: flag(&req, "hasLeaf"),
                ask_epoch: epoch("askEpoch")?,
                current_epoch: epoch("currentEpoch")?,
                settled: flag(&req, "settled"),
                waits: flag(&req, "waits"),
                landed: req.get("landed").and_then(Value::as_bool),
            })
            .name())
        }
        "resyncAskDue" => {
            let ms = |name: &str| -> Result<u64> {
                field(&req, name)?
                    .as_u64()
                    .ok_or_else(|| Error::invalid(format!("`{name}` is unix milliseconds")))
            };
            let due = crate::rejoin::resync_ask_due(&crate::rejoin::ResyncDueFacts {
                last_ask_ms: ms("lastAskMs")?,
                last_sent_ms: req.get("lastSentMs").and_then(Value::as_u64).unwrap_or(0),
                retries: req
                    .get("retries")
                    .and_then(Value::as_u64)
                    .map_or(0, |r| u8::try_from(r).unwrap_or(u8::MAX)),
                failed: flag(&req, "failed"),
                seat_joined_at_ms: req.get("seatJoinedAtMs").and_then(Value::as_u64),
                holds: flag(&req, "holds"),
                jitter_permille: req
                    .get("jitter")
                    .and_then(Value::as_u64)
                    .map_or(0, |j| u16::try_from(j).unwrap_or(u16::MAX)),
                now_ms: ms("now")?,
            });
            json!({ "due": due.due, "nextMs": due.next_ms })
        }
        "encodeResyncConfirm" => json!({ "wire": crate::group::RESYNC_CONFIRM_WIRE }),
        "parseResyncConfirm" => json!(crate::rejoin::is_resync_confirm(
            text(&req, "wire")?.as_bytes()
        )),
        "authority" => crate::group_meta::authority(field(&req, "meta")?).to_json(),
        "seatAdder" => json!(crate::stranger_adds::seat_adder(&req)),
        "pins" => crate::anchors::pins(&crate::anchors::pin_facts_from_json(&req)?).to_json(),
        other => match crate::guest_orders::evaluate(other, &req) {
            Some(answer) => answer?,
            None => return Err(Error::invalid(format!("no roots call named {other:?}"))),
        },
    };
    Ok(answer.to_string())
}

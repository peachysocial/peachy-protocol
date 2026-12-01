// SPDX-License-Identifier: MIT
//! What a group says about itself: its name, its topic and its photo.
//!
//! docs/sealed-messages.md §The name is in the group. The one
//! sentence this module is built on:
//!
//! > **Group state is carried in the group's own state, changed by a commit
//! > every member sees.**
//!
//! So a sealed group's name and photo are a **GroupContext extension**,
//! `peachy_group_meta`, changed by a `GroupContextExtensions` proposal. That is
//! where RFC 9420 puts a group's own metadata and it is the closest thing MLS
//! has to an encrypted group title and avatar: state every
//! member holds, rather than a message somebody has to remember to re-send.
//!
//! ## Why the server cannot read it
//!
//! Not because this module encrypts anything. It does not have to:
//!
//! - A commit carrying the proposal is an MLS `PrivateMessage`
//!   (`PEACHY_WIRE_FORMAT_POLICY` in `group.rs`), so the proposal's bytes —
//!   the name included — are ciphertext under the epoch's handshake keys.
//! - A member added later learns the group context from the Welcome, whose
//!   `GroupInfo` is encrypted to the joiner's init key.
//! - Nothing in Peachy publishes a `GroupInfo` anywhere; the one external join
//!   taken is a resync, from a GroupInfo a member seals to the asker.
//!
//! `mls/core/tests/group_meta.rs` holds the first two as tests over the real
//! wire bytes, which is the claim the privacy document makes.
//!
//! ## The value is opaque here
//!
//! The extension carries UTF-8 JSON — `mls/fixtures/formats/group-meta.json`
//! is its golden table, replayed by every client's codec — and this crate
//! treats it as bytes with a length cap. Deliberately: the words are a product
//! format four clients render, the crate's job is to carry them where only
//! members can read them and to let exactly this one change through the
//! policy (`crate::rules`, `sets_group_meta`). A hostile member can write any
//! bytes here, as they can write any words in a message; every READER refuses
//! a value that does not parse, and draws the roster instead.
//!
//! ## Capabilities
//!
//! RFC 9420 §12.1.6 and OpenMLS' `validate_group_context_extensions_proposal`:
//! a `GroupContextExtensions` proposal with a non-default extension type is
//! refused unless the same proposal's `required_capabilities` names that type
//! AND every existing member's leaf advertises it. So every leaf this build
//! makes advertises it, whether or not its group is ever renamed, and a leaf
//! seated without it is upgraded by the ordinary leaf renewal
//! ([`crate::group::Client::credential_refresh_due`] answers true for a leaf
//! missing a capability this build requires), which every client already runs
//! before a send and at app start or foreground. A commit refused for this
//! reason is
//! [`Error::ExtensionUnsupportedByMember`], because it is the one refusal with
//! a remedy a person can carry out: that member runs a current build, and
//! its next renewal carries the capability.
//!
//! ## The bot capability
//!
//! `0xF1AB` (`peachy_bot_aware`, [`PEACHY_BOT_AWARE`]) is a leaf-only
//! capability, modeled on `0xF1AA`: no group or package ever carries it as
//! an extension. Every leaf a 0.3.0 core makes advertises it. A commit
//! that seats a bot adds it to the group's `required_capabilities`, and once
//! required it is never dropped: OpenMLS refuses the requirement while a
//! leaf lacks it and the Add of a leaf that lacks it, so a group that
//! requires it holds no leaf without it. [`group_meta_change`] lets a meta
//! change add it, and never remove it.
//!
//! Since 2026-11-30 the add is the remote flag
//! [`BOTS_BESIDE_OLD_DEVICES_FLAG`]'s ([`written_group_context_extensions`];
//! docs/bots.md §A leaf that doesn't read bots): off, a seating
//! commit requires it, as every core before the flag wrote, and the core
//! refuses to write a commit that requires it while a leaf after the commit
//! lacks it (the bot's own included); on, a seating beside a leaf that lacks
//! it leaves the group without the requirement, and every core from
//! 2026-11-30 takes a bot seat in a group that does not require it. A seating
//! where every leaf after the commit lists it requires it with the flag on
//! too.
//!
//! A leaf lacks it when its device runs a build from before bots, or runs a
//! current one whose leaf has not renewed yet (the leaf self-update). The
//! first kind is below the served minimum once the flag is on, and the
//! server serves it nothing until it updates; it then drains every commit
//! with a core that reads bots.

//! ## Retired code points
//!
//! `0xF1A7` and `0xF1A8` belonged to a retired feature. Nothing reads,
//! writes or advertises either, and neither number is reused. A group whose
//! context still requires `0xF1A7` can seat no
//! leaf this build makes; that was accepted when the numbers went.

use openmls::prelude::{
    Extension, ExtensionType, Extensions, GroupContext, RequiredCapabilitiesExtension,
    UnknownExtension,
};

use crate::error::{Error, Result};

/// The extension type code point for `peachy_group_meta`.
///
/// `0xF1A9`, in RFC 9420's **private-use** range (0xF000–0xFFFF): Peachy's
/// format about Peachy's product, which no other MLS implementation has any
/// use for, and a number in the registered range would be a claim on a code
/// point nobody granted.
pub const PEACHY_GROUP_META_EXTENSION_TYPE: u16 = 0xF1A9;

/// `peachy_bot_aware`: the leaf capability that says a device reads bot
/// leaves and the bot keys of the state (the module header, §The bot
/// capability). In RFC 9420's private-use range beside `0xF1A9` and
/// `0xF1AA`.
pub const PEACHY_BOT_AWARE: u16 = 0xF1AB;

/// `peachy_events`: the leaf capability that says a device's app draws an
/// encrypted event as an event (docs/events.md §The capability,
/// [`crate::event`]). An APP capability: an app that renders events declares
/// it at open ([`crate::Client::declare_app_capabilities`]); the core lists
/// it on no leaf by itself, since a client that links this core without the
/// screens (a bot, a client that has not built them) would draw an event as
/// a chat. A group whose state carries `ee` requires it, which the core
/// adds itself ([`group_context_extensions_with_meta`]), so such a client
/// is never seated in one.
pub const PEACHY_EVENTS: u16 = 0xF1B9;

/// [`PEACHY_EVENTS`], as OpenMLS names it.
pub fn events_type() -> ExtensionType {
    ExtensionType::Unknown(PEACHY_EVENTS)
}

/// Whether a group context requires [`PEACHY_EVENTS`] of every leaf.
pub fn requires_events(extensions: &Extensions<GroupContext>) -> bool {
    extensions
        .required_capabilities()
        .is_some_and(|required| required.extension_types().contains(&events_type()))
}

/// [`PEACHY_BOT_AWARE`], as OpenMLS names it.
pub fn bot_aware_type() -> ExtensionType {
    ExtensionType::Unknown(PEACHY_BOT_AWARE)
}

/// The remote flag that lets this device seat a bot without requiring
/// [`PEACHY_BOT_AWARE`] where some leaf lacks it (the module header, §The
/// bot capability). Off, or never handed in, the seating commit requires
/// it. The server turns it on only once every build it serves reads the
/// form it writes: a core from before 2026-11-30 refuses a bot seat without
/// the requirement (code 28) and forks itself off the group.
pub const BOTS_BESIDE_OLD_DEVICES_FLAG: &str = "bots.beside_old_devices";

/// Whether a group context requires [`PEACHY_BOT_AWARE`] of every leaf.
pub fn requires_bot_aware(extensions: &Extensions<GroupContext>) -> bool {
    extensions
        .required_capabilities()
        .is_some_and(|required| required.extension_types().contains(&bot_aware_type()))
}

/// The longest value the group context will carry, in bytes.
///
/// The value is a name of at most 100 Unicode scalars (at most 400 bytes of
/// UTF-8), a topic of at most 1,000 scalars AND 4,000 bytes of UTF-8 (at
/// most 4,000 once JSON escapes it; docs/sealed-messages.md §The value) and one
/// sealed-attachment pointer (about 350 bytes), plus a member-rostered group's
/// policy, link and timer, its admins and its bans (`crate::policy`: up to
/// [`crate::policy::MAX_ADMINS`] and [`crate::policy::MAX_BANNED`] actor ids
/// of 39 bytes each in JSON), and the admins' stamp keys the core writes
/// itself (`stk`, up to [`crate::stamps::MAX_STAMP_KEYS`] entries of about 95
/// bytes; `glk` gives way to the cap, [`crate::guest_orders::with_state_link`]).
/// With a topic a writer may set while `communities.long_topics` is off, all
/// of that at once (no `sh`) is about 14.8 KiB, so 16 KiB holds it
/// (`mls/core/tests/group_meta.rs` builds it). A long topic does not always
/// fit beside everything else at its cap: that state leaves about 2,900
/// bytes for the topic, under the 4,000 a maximal multibyte one takes. The
/// writer's core refuses such a change (here), so nothing is sent and no
/// member splits off; the topic's caps stay, since every reader already
/// holds them. 16 KiB is still small enough that a member cannot make every
/// commit in the group carry a megabyte forever: the group context is hashed
/// into every epoch and re-sent in every Welcome.
///
/// A community's directory of rooms is not part of that worst case: a
/// community's own group in the long form (a state naming `cg` with
/// `"dl": true`) is held to [`MAX_COMMUNITY_META_BYTES`] instead.
pub const MAX_GROUP_META_BYTES: usize = 16_384;

/// The longest value a community's own group carries in the long form (a
/// state naming `cg`, with `"dl": true`), in bytes: room for a directory of
/// [`crate::orders::MAX_DIRECTORY`] rooms without topics (about 160 to 200
/// bytes an entry with one or two room admins, so 200 rooms take about
/// 40 KB) beside everything [`MAX_GROUP_META_BYTES`] holds. Still small
/// beside what a community's commits already carry: a Welcome re-sends the
/// whole tree, about 4 KB a leaf.
///
/// PHASED (docs/sealed-messages.md §A long directory). Every build
/// from this one carries and rewrites such a state; a build before it refuses
/// any change to a state past [`MAX_GROUP_META_BYTES`], and its readers
/// refuse a `dir` past [`crate::orders::SHIPPING_MAX_DIRECTORY`]. So the core
/// holds a state without `dl` to the old caps ([`long_directory`]), and an app
/// writes `dl` only while the `communities.long_directory` flag is on and
/// every leaf of the community's group lists `peachy_long_directory`
/// (0xF1B7), a core capability, so a bot's leaf counts too. That checks only
/// the leaves there when `dl` is written, not one seated later, so the flag
/// stays off until the group context can require 0xF1B7. The change that
/// would pass the cap is refused on the device making it, before anything is
/// sent.
pub const MAX_COMMUNITY_META_BYTES: usize = 65_536;

/// Whether `meta` is a community's own group in the long form: `cg` a string
/// and `dl` the literal `true`. Its directory may then list up to
/// [`crate::orders::MAX_DIRECTORY`] rooms in up to [`MAX_COMMUNITY_META_BYTES`].
pub fn long_directory(meta: &serde_json::Value) -> bool {
    meta.get("cg").is_some_and(serde_json::Value::is_string)
        && meta.get("dl") == Some(&serde_json::Value::Bool(true))
}

/// The cap `value` is held to: [`MAX_COMMUNITY_META_BYTES`] for a community
/// group in the long form ([`long_directory`]), else [`MAX_GROUP_META_BYTES`].
/// A value at or under [`MAX_GROUP_META_BYTES`] is never parsed.
pub fn max_group_meta_bytes(value: &[u8]) -> usize {
    if value.len() <= MAX_GROUP_META_BYTES {
        return MAX_GROUP_META_BYTES;
    }
    match serde_json::from_slice::<serde_json::Value>(value) {
        Ok(meta) if long_directory(&meta) => MAX_COMMUNITY_META_BYTES,
        _ => MAX_GROUP_META_BYTES,
    }
}

/// THE DIRECTORY'S FORM, A WRITER'S RULE: a state's `dir` holds at most
/// [`crate::orders::SHIPPING_MAX_DIRECTORY`] entries, or
/// [`crate::orders::MAX_DIRECTORY`] in the long form ([`long_directory`]), so
/// no honest device writes a directory past 40 that the readers before the
/// long form would refuse. Held by the device making a change (the core's
/// founding and `set_group_meta`, and a judged directory ask), never on
/// receipt: a core before this one takes any length, so refusing one a member
/// sent would split the group. The readers' own cap
/// ([`crate::orders::ships_readable`]) is what a receiver holds. A value
/// that is not a JSON object, or names no `dir`, passes: other rules judge it.
pub fn check_directory_form(value: &[u8]) -> Result<()> {
    let Ok(meta) = serde_json::from_slice::<serde_json::Value>(value) else {
        return Ok(());
    };
    let Some(items) = meta.get("dir").and_then(serde_json::Value::as_array) else {
        return Ok(());
    };
    let cap = if long_directory(&meta) {
        crate::orders::MAX_DIRECTORY
    } else {
        crate::orders::SHIPPING_MAX_DIRECTORY
    };
    if items.len() > cap {
        return Err(Error::invalid(format!(
            "a community lists at most {} groups without \"dl\": true, and {} with it",
            crate::orders::SHIPPING_MAX_DIRECTORY,
            crate::orders::MAX_DIRECTORY
        )));
    }
    Ok(())
}

/// Whether `meta`, written as compact JSON, is a value the core would write
/// ([`check_group_meta_value`], [`check_directory_form`]): within its form's
/// byte cap and directory cap. What a state the core builds for an app to commit is held to, so a
/// judged ask never becomes a commit that fails.
pub fn fits_its_form(meta: &serde_json::Value) -> bool {
    serde_json::to_vec(meta)
        .is_ok_and(|v| check_group_meta_value(&v).is_ok() && check_directory_form(&v).is_ok())
}

/// The extension type, as OpenMLS names it.
pub fn group_meta_extension_type() -> ExtensionType {
    ExtensionType::Unknown(PEACHY_GROUP_META_EXTENSION_TYPE)
}

/// The group's meta value, or `None` when nobody has ever set one.
pub fn group_meta_from_context(extensions: &Extensions<GroupContext>) -> Option<Vec<u8>> {
    extensions
        .unknown(PEACHY_GROUP_META_EXTENSION_TYPE)
        .map(|UnknownExtension(data)| data.clone())
}

/// Refuse a value the group context should not carry.
pub fn check_group_meta_value(value: &[u8]) -> Result<()> {
    if value.is_empty() {
        return Err(Error::invalid(
            "a group meta value must not be empty; an unnamed group writes its format with an empty name",
        ));
    }
    let cap = max_group_meta_bytes(value);
    if value.len() > cap {
        return Err(Error::invalid(format!(
            "a group meta value is at most {cap} bytes, not {}",
            value.len()
        )));
    }
    Ok(())
}

/// The group context extension set carrying `value`, starting from what the
/// group already has.
///
/// Merges, never composes: a `GroupContextExtensions` proposal REPLACES the
/// whole set, so everything the group already carries survives, our extension
/// is added or replaced, and `required_capabilities` grows to name our type
/// without losing whatever it already required. A proposal built any other
/// way would silently drop an extension a future Peachy added.
pub fn group_context_extensions_with_meta(
    current: &Extensions<GroupContext>,
    value: &[u8],
) -> Result<Extensions<GroupContext>> {
    check_group_meta_value(value)?;
    let mut next = current.clone();
    next.add_or_replace(Extension::Unknown(
        PEACHY_GROUP_META_EXTENSION_TYPE,
        UnknownExtension(value.to_vec()),
    ))
    .map_err(|err| Error::invalid(format!("the group meta is not a group extension: {err}")))?;

    let (mut extension_types, proposal_types, credential_types) =
        match current.required_capabilities() {
            Some(required) => (
                required.extension_types().to_vec(),
                required.proposal_types().to_vec(),
                required.credential_types().to_vec(),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
    if !extension_types.contains(&group_meta_extension_type()) {
        extension_types.push(group_meta_extension_type());
    }
    // AN EVENT REQUIRES `peachy_events` (docs/events.md §The
    // capability): a state carrying `ee` adds it, whoever builds the
    // commit, so no caller can found an event a build that draws it as a
    // chat could be seated in. Never removed: what is there is kept.
    if crate::event::carries_event_key(value) && !extension_types.contains(&events_type()) {
        extension_types.push(events_type());
    }
    next.add_or_replace(Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(&extension_types, &proposal_types, &credential_types),
    ))
    .map_err(|err| {
        Error::invalid(format!(
            "required capabilities are not a group extension: {err}"
        ))
    })?;
    Ok(next)
}

/// The set a commit that sets the state to `value` proposes, as this device
/// writes it: [`group_context_extensions_with_meta`], and also requiring
/// [`PEACHY_BOT_AWARE`] when the commit `seats_bot`, unless
/// [`BOTS_BESIDE_OLD_DEVICES_FLAG`] is on (`beside_old_devices`) and some
/// leaf after the commit lacks it (`every_leaf_reads_bots` false: the leaves
/// the commit keeps and the devices it seats). A commit that seats no bot
/// keeps the requirement as the group has it. It is never dropped (the
/// module header, §The bot capability).
///
/// The caller refuses to stage the result when it requires
/// [`PEACHY_BOT_AWARE`] while some leaf after the commit lacks it
/// ([`requirement_unmet`]): OpenMLS judges an Add's leaf against the context
/// BEFORE the commit, so a bot whose package lacks it would otherwise be
/// seated by the very commit that starts requiring it, and every later meta
/// change of the group refused.
pub fn written_group_context_extensions(
    current: &Extensions<GroupContext>,
    value: &[u8],
    seats_bot: bool,
    beside_old_devices: bool,
    every_leaf_reads_bots: bool,
) -> Result<Extensions<GroupContext>> {
    let mut next = group_context_extensions_with_meta(current, value)?;
    if seats_bot && !(beside_old_devices && !every_leaf_reads_bots) {
        with_bot_aware(&mut next)?;
    }
    Ok(next)
}

/// Whether `next` requires [`PEACHY_BOT_AWARE`] while some leaf after the
/// commit lacks it: a commit no core may write (see
/// [`written_group_context_extensions`]).
pub fn requirement_unmet(next: &Extensions<GroupContext>, every_leaf_reads_bots: bool) -> bool {
    requires_bot_aware(next) && !every_leaf_reads_bots
}

/// Add [`PEACHY_BOT_AWARE`] to `extensions`' required capabilities.
fn with_bot_aware(extensions: &mut Extensions<GroupContext>) -> Result<()> {
    let Some(required) = extensions.required_capabilities() else {
        return Err(Error::invalid(
            "a group meta change always requires capabilities",
        ));
    };
    let mut extension_types = required.extension_types().to_vec();
    if !extension_types.contains(&bot_aware_type()) {
        extension_types.push(bot_aware_type());
    }
    let next = RequiredCapabilitiesExtension::new(
        &extension_types,
        required.proposal_types(),
        required.credential_types(),
    );
    extensions
        .add_or_replace(Extension::RequiredCapabilities(next))
        .map_err(|err| {
            Error::invalid(format!(
                "required capabilities are not a group extension: {err}"
            ))
        })?;
    Ok(())
}

/// Whether a change of the group's required extension types, `prior` to
/// `next` (as sets), is one a meta change may make: `prior` with
/// `0xF1A9` added if it was missing, and optionally `0xF1AB`, and nothing
/// else (`mls/fixtures/rosters.json`, the `capabilities` cases).
pub fn required_capabilities_change_allowed(prior: &[u16], next: &[u16]) -> bool {
    let mut expected: Vec<u16> = prior.to_vec();
    if !expected.contains(&PEACHY_GROUP_META_EXTENSION_TYPE) {
        expected.push(PEACHY_GROUP_META_EXTENSION_TYPE);
    }
    let mut with_bot_aware = expected.clone();
    if !with_bot_aware.contains(&PEACHY_BOT_AWARE) {
        with_bot_aware.push(PEACHY_BOT_AWARE);
    }
    // A state that carries `ee` also adds `0xF1B9` (the founding of an
    // event); whether the state does is the caller's to hold, here it is
    // one more set the change may land on.
    let with_events = |set: &[u16]| {
        let mut set = set.to_vec();
        if !set.contains(&PEACHY_EVENTS) {
            set.push(PEACHY_EVENTS);
        }
        set
    };
    same_set(&expected, next)
        || same_set(&with_bot_aware, next)
        || same_set(&with_events(&expected), next)
        || same_set(&with_events(&with_bot_aware), next)
}

/// Whether `proposed` differs from `current` in the group meta and nothing
/// else — the question the policy asks of an incoming `GroupContextExtensions`
/// proposal before letting a member rename the group. It may also add
/// [`PEACHY_BOT_AWARE`] to the required capabilities, and never remove it.
///
/// Rebuild what an honest client would have proposed from `current` and the
/// proposal's own value, and compare. A proposal that also drops an
/// extension, or smuggles a second one beside the name, is not a rename, and
/// the rules refuse it as the unexplained edit it is.
///
/// `required_capabilities` is compared as a SET rather than as a list, because
/// nothing in RFC 9420 fixes the order of the types in it and two clients
/// building the same requirement could legitimately write them differently.
pub fn group_meta_change(
    current: &Extensions<GroupContext>,
    proposed: &Extensions<GroupContext>,
) -> bool {
    let Some(value) = group_meta_from_context(proposed) else {
        return false;
    };
    match group_context_extensions_with_meta(current, &value) {
        Ok(expected) => {
            extension_sets_agree(&expected, proposed) || {
                // The one other change: requiring `peachy_bot_aware` too.
                let mut gains = expected;
                with_bot_aware(&mut gains).is_ok() && extension_sets_agree(&gains, proposed)
            }
        }
        Err(_) => false,
    }
}

fn extension_sets_agree(left: &Extensions<GroupContext>, right: &Extensions<GroupContext>) -> bool {
    let left_types: Vec<ExtensionType> = sorted_types(left);
    let right_types: Vec<ExtensionType> = sorted_types(right);
    if left_types != right_types {
        return false;
    }
    for extension in left.iter() {
        let extension_type = extension.extension_type();
        if extension_type == ExtensionType::RequiredCapabilities {
            let (Some(a), Some(b)) = (left.required_capabilities(), right.required_capabilities())
            else {
                return false;
            };
            if !required_capabilities_agree(a, b) {
                return false;
            }
            continue;
        }
        if right.iter().all(|other| other != extension) {
            return false;
        }
    }
    true
}

fn sorted_types(extensions: &Extensions<GroupContext>) -> Vec<ExtensionType> {
    let mut types: Vec<ExtensionType> = extensions
        .iter()
        .map(|extension| extension.extension_type())
        .collect();
    types.sort_by_key(|extension_type| u16::from(*extension_type));
    types
}

fn required_capabilities_agree(
    left: &RequiredCapabilitiesExtension,
    right: &RequiredCapabilitiesExtension,
) -> bool {
    same_set(left.extension_types(), right.extension_types())
        && same_set(left.proposal_types(), right.proposal_types())
        && same_set(left.credential_types(), right.credential_types())
}

fn same_set<T: PartialEq>(left: &[T], right: &[T]) -> bool {
    // Sets: a repeat on either side is not the same set as the list
    // without it, so a list with a repeat is compared as written.
    left.len() == right.len()
        && left.iter().all(|item| right.contains(item))
        && right.iter().all(|item| left.contains(item))
}

/// The error a client shows when a member's leaf cannot carry a rename.
///
/// Built here rather than at the call site so the sentence is written once: a
/// person who sees it needs to be told what to do, and "everybody has to be on
/// a build that knows about this" is the whole of it.
pub(crate) fn unsupported_by_member(detail: &str) -> Error {
    Error::ExtensionUnsupportedByMember(detail.to_string())
}

// ---- Sealed authority: what a group's state confers -------------------------
//
// docs/sealed-messages.md §The value. ONLY ADMINS EDIT GROUP INFO:
// a group whose `pol.meta` is `"adm"` takes a change to any of its state's
// keys (`adm`, `own`, `og`, `cg`, `cm`, `lst`, `xdir`, `sh`, `lk`, `lr`,
// `pol`, the name, and every key a build does not know) only from an admin,
// and its `dir` only grows by a plain member's commit
// (`crate::policy::judge_commit`, run by the committer and by every receiver
// before it merges). So the tree is the state: nobody keeps a reading of
// their own, and nothing is restored afterwards. A Welcome's state is the
// state every honest member holds at that epoch, since none of them merged a
// change the rule refuses; one cut from a commit honest members refused is a
// group none of them is in.
//
// A community's own group, an organization's group and every room a
// community lists confer authority only once their state says so: `pol.meta`
// `"adm"`. Before that, a plain member could have written `own` or `og`, so
// a device reads no owner there and pins nothing for it. Admins are equal
// (no owner tier): `own` is the app's convention for who changes the roster.

/// What a group's state confers ([`authority`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// GOVERNED ([`governed_map`]): only admins change the state, and only
    /// admin devices commit.
    pub governed: bool,
    /// `adm`, lowercase, in order; empty when absent or unreadable.
    pub admins: Vec<String>,
    /// `own`, only in a governed state, when it is an actor id in `admins`.
    pub owner: Option<String>,
}

impl Authority {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "governed": self.governed,
            "admins": self.admins,
            "owner": self.owner,
        })
    }
}

/// The sealed authority a group's state confers, read from the tree's state
/// as it stands (`meta`: the state's JSON value; anything that is not an
/// object confers nothing).
pub fn authority(meta: &serde_json::Value) -> Authority {
    use serde_json::Value;
    let governed = meta.as_object().is_some_and(governed_map);
    let admins = crate::orders::admins(meta);
    let owner = meta
        .get("own")
        .and_then(Value::as_str)
        .filter(|o| governed && admins.iter().any(|a| a == o))
        .map(str::to_owned);
    Authority {
        governed,
        admins,
        owner,
    }
}

/// Whether a state is GOVERNED: `pol.meta` reads `"adm"`
/// (only admins edit group info), `adm` names admins, and `stk` names at
/// least one admin device's stamp key (`crate::stamps`), so the server takes
/// only a commit an admin device stamped. A state that only says `pol.meta:
/// "adm"` (the "Edit group info: Only admins" choice, a group from before
/// stamps) is not: it is judged by its policy and nothing more.
pub fn governed_map(map: &serde_json::Map<String, serde_json::Value>) -> bool {
    use serde_json::Value;
    let admins_only =
        map.get("pol").and_then(|p| p.get("meta")) == Some(&Value::String("adm".into()));
    if !admins_only {
        return false;
    }
    let admins = crate::orders::admins(&Value::Object(map.clone()));
    !admins.is_empty()
        && crate::stamps::entries(map).is_some_and(|entries| {
            !entries.is_empty() && crate::stamps::entries_fit(&entries, &admins)
        })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn absent_reads_as_none() {
        assert_eq!(group_meta_from_context(&Extensions::empty()), None);
    }

    #[test]
    fn a_value_round_trips_and_requires_its_own_type() {
        let next =
            group_context_extensions_with_meta(&Extensions::empty(), b"{\"v\":1,\"n\":\"x\"}")
                .expect("builds");
        assert_eq!(
            group_meta_from_context(&next).as_deref(),
            Some(&b"{\"v\":1,\"n\":\"x\"}"[..])
        );
        assert!(next
            .required_capabilities()
            .is_some_and(|r| r.extension_types().contains(&group_meta_extension_type())));
    }

    #[test]
    fn empty_and_oversized_values_are_refused() {
        assert!(check_group_meta_value(b"").is_err());
        assert!(check_group_meta_value(&vec![b'a'; MAX_GROUP_META_BYTES]).is_ok());
        assert!(check_group_meta_value(&vec![b'a'; MAX_GROUP_META_BYTES + 1]).is_err());
    }

    /// A community's own group in the long form (`cg` with `"dl": true`)
    /// carries up to 64 KiB; any other state stays at 16 KiB: a community
    /// group without `dl`, a `dl` that is not `true`, and a group naming its
    /// community (`cm`).
    #[test]
    fn a_long_community_group_carries_a_longer_value() {
        let padded = |keys: &str, len: usize| {
            let head = format!("{{\"v\":1,\"n\":\"c\",{keys},\"x\":\"");
            let mut v = head.into_bytes();
            v.resize(len - 2, b'a');
            v.extend_from_slice(b"\"}");
            v
        };
        let g = "\"00000000-0000-4000-8000-000000000000\"";
        let long = format!("\"cg\":{g},\"dl\":true");
        let at = padded(&long, MAX_COMMUNITY_META_BYTES);
        assert_eq!(at.len(), MAX_COMMUNITY_META_BYTES);
        assert!(check_group_meta_value(&at).is_ok());
        assert!(check_group_meta_value(&padded(&long, MAX_COMMUNITY_META_BYTES + 1)).is_err());
        for short in [
            format!("\"cg\":{g}"),
            format!("\"cg\":{g},\"dl\":1"),
            format!("\"cm\":{g},\"dl\":true"),
        ] {
            assert!(
                check_group_meta_value(&padded(&short, MAX_GROUP_META_BYTES)).is_ok(),
                "{short}"
            );
            assert!(
                check_group_meta_value(&padded(&short, MAX_GROUP_META_BYTES + 1)).is_err(),
                "{short}"
            );
        }
    }

    /// A `dir` past 40 entries is written only in the long form, and never
    /// past 200: a writer's rule.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_long_directory_needs_the_long_form() {
        let entry = |i: usize| serde_json::json!({"g": format!("00000000-0000-4000-8000-{i:012}"), "n": "r", "k": "AAAAAAAAAAAAAAAAAAAAAA"});
        let state = |n: usize, dl: bool| {
            let mut v = serde_json::json!({
                "v": 1, "n": "c", "cg": "00000000-0000-4000-8000-000000000000",
                "dir": (0..n).map(entry).collect::<Vec<_>>(),
            });
            if dl {
                v["dl"] = serde_json::Value::Bool(true);
            }
            serde_json::to_vec(&v).unwrap()
        };
        assert!(check_directory_form(&state(40, false)).is_ok());
        assert!(check_directory_form(&state(41, false)).is_err());
        assert!(check_directory_form(&state(41, true)).is_ok());
        assert!(check_directory_form(&state(200, true)).is_ok());
        assert!(check_directory_form(&state(201, true)).is_err());
        // An escaped key is still `dir`.
        let escaped =
            String::from_utf8(state(41, false))
                .unwrap()
                .replacen("\"dir\"", "\"\\u0064ir\"", 1);
        assert!(check_directory_form(escaped.as_bytes()).is_err());
        // Never on receipt: the carrying cap takes any length within its bytes.
        assert!(check_group_meta_value(&state(41, false)).is_ok());
    }

    /// A rename carries forward what the group already had, and a second
    /// rename is recognised as one from the state the first produced.
    #[test]
    fn a_rename_keeps_what_the_group_already_carried() {
        let mut current = Extensions::<GroupContext>::empty();
        current
            .add_or_replace(Extension::Unknown(0xF1FE, UnknownExtension(vec![7])))
            .expect("an unknown extension is a group extension");
        let renamed = group_context_extensions_with_meta(&current, b"a").expect("builds");
        assert_eq!(
            renamed
                .unknown(0xF1FE)
                .map(|UnknownExtension(data)| data.clone()),
            Some(vec![7])
        );
        assert!(group_meta_change(&current, &renamed));
        let again = group_context_extensions_with_meta(&renamed, b"b").expect("builds");
        assert!(group_meta_change(&renamed, &again));
    }

    #[test]
    fn a_rename_smuggling_anything_else_is_not_a_rename() {
        let current = Extensions::<GroupContext>::empty();
        let mut proposed = group_context_extensions_with_meta(&current, b"a").expect("builds");
        proposed
            .add_or_replace(Extension::Unknown(0xF1FF, UnknownExtension(vec![1])))
            .expect("an unknown extension is a group extension");
        assert!(!group_meta_change(&current, &proposed));

        // A proposal that DROPS something the group already carried is the
        // same failure wearing the other sign.
        let mut with_extra = current.clone();
        with_extra
            .add_or_replace(Extension::Unknown(0xF1FE, UnknownExtension(vec![1])))
            .expect("an unknown extension is a group extension");
        let dropping = group_context_extensions_with_meta(&current, b"a").expect("builds");
        assert!(!group_meta_change(&with_extra, &dropping));
    }
}

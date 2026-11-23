// SPDX-License-Identifier: MIT
//! Whether a community APPROVES a bot, and whether a person's device sends a
//! bot leaf anything beyond commits and Welcomes (docs/bots.md
//! §Asking for a bot).
//!
//! One rule, in the core, so no client can leave it uncalled: a
//! bot is approved in a community only when its approval is off or the bot is
//! in the community group's sealed `bap.ok`, which only admins write. Nothing
//! the server says approves a bot, not even that the community's own
//! organization owns it: an organization's own bots are put in `bap.ok` by
//! the commit of the admin who makes the bot or moves it in.
//!
//! Golden cases: `mls/fixtures/formats/bot-ask.json` (`approvedHere`, and
//! `sendPath` beside `cases`).

use serde_json::Value;

/// Whether a bot is approved in one community, by that community group's
/// `bap` as it reads (`None` or JSON null: absent). Approval off (`on` not
/// `true`) or the bot listed in `ok` approves it; a `bap` that is not an
/// object approves nothing. Ids compare without case.
pub fn approved_here(bap: Option<&Value>, bot: &str) -> bool {
    match bap {
        None | Some(Value::Null) => true,
        Some(Value::Object(map)) => {
            if map.get("on") != Some(&Value::Bool(true)) {
                return true;
            }
            map.get("ok").and_then(Value::as_array).is_some_and(|ok| {
                ok.iter()
                    .any(|b| b.as_str().is_some_and(|b| b.eq_ignore_ascii_case(bot)))
            })
        }
        Some(_) => false,
    }
}

/// Whether this person's device addresses a bot with anything beyond commits
/// and Welcomes: every community of the group that the person is in and
/// whose own group this device holds (`baps`, one per community) approves it.
/// No community: nothing to approve.
pub fn bots_addressed<'a>(bot: &str, baps: impl IntoIterator<Item = Option<&'a Value>>) -> bool {
    baps.into_iter().all(|bap| approved_here(bap, bot))
}

/// The send path's rule: a commit or a Welcome always goes to a bot leaf, so
/// its tree never forks; any other frame only where [`bots_addressed`].
pub fn send_to_bot<'a>(
    frame: &str,
    bot: &str,
    baps: impl IntoIterator<Item = Option<&'a Value>>,
) -> bool {
    matches!(frame, "commit" | "welcome") || bots_addressed(bot, baps)
}

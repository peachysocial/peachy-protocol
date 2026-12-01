// SPDX-License-Identifier: MIT
//! A bot's Welcome into its own person-to-bot chat must name the bot as the
//! founder: a bot that wrote the person as
//! `by` would make its chat look person-founded, so its first message would
//! skip the request hold and notify as if the person had opened the chat.
use peachy_mls_core::policy::{judge_welcome, WelcomeFacts};
use peachy_mls_core::rules::{DenyReason, PolicyDecision};

const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const X: &str = "dddddddd-0000-4000-8000-000000000000"; // a bot
const OWNER: &str = "eeeeeeee-0000-4000-8000-000000000000";

fn dm(by: &str) -> String {
    format!(
        r#"{{"v":1,"dm":true,"adm":["{BO}"],"bot":"dm","bots":[{{"a":"{X}","by":"{by}","at":1794400000,"o":"{OWNER}","gr":[]}}],"bat":1794400000}}"#
    )
}

fn welcome(meta: &[u8], sender_is_bot: bool) -> WelcomeFacts<'_> {
    WelcomeFacts {
        meta: Some(meta),
        sender_is_bot,
        bots: vec![X.into()],
        people: vec![BO.into()],
        events_required: false,
        signer: "",
        joiner: "",
        leaf_keys: Vec::new(),
    }
}

#[test]
fn a_bots_founding_names_itself() {
    let own = dm(X);
    assert_eq!(
        judge_welcome(&welcome(own.as_bytes(), true)),
        PolicyDecision::Allow
    );
}

#[test]
fn a_bot_naming_the_person_as_founder_is_refused() {
    let forged = dm(BO);
    assert_eq!(
        judge_welcome(&welcome(forged.as_bytes(), true)),
        PolicyDecision::Deny(DenyReason::BotSeatedWhenDisallowed)
    );
}

#[test]
fn a_persons_welcome_into_their_own_bot_chat_is_judged_as_before() {
    // The person's own device seats their other device: the person founded
    // the chat, and the committer is no bot.
    let person_founded = dm(BO);
    let mut facts = welcome(person_founded.as_bytes(), false);
    facts.people = vec![BO.into(), BO.into()];
    assert_eq!(judge_welcome(&facts), PolicyDecision::Allow);
}

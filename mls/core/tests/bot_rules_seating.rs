// SPDX-License-Identifier: MIT
//! The core's bot rules at their edges (docs/bots.md §The core's
//! bot rules): an `at`/`bat` past 2^53 - 1, a re-seat under another key, a
//! Welcome whose state no commit could have left, and a stateless group's
//! seating under somebody else's name.
use peachy_mls_core::policy::{
    judge_commit, judge_welcome, CommitFacts, RemovedLeaf, Seat, WelcomeFacts, MAX_BOT_TIME,
};
use peachy_mls_core::rules::{DenyReason, PolicyDecision};

const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";
const X: &str = "dddddddd-0000-4000-8000-000000000000"; // a bot
const OWNER: &str = "eeeeeeee-0000-4000-8000-000000000000";

fn bot_seat(device: &str, key: u8) -> Seat {
    Seat {
        actor: X.into(),
        device: Some(device.into()),
        account_key: Some([key; 32]),
        device_key: Some([key; 32]),
        bot: true,
    }
}

fn removed_of(seat: &Seat) -> RemovedLeaf {
    RemovedLeaf {
        actor: Some(seat.actor.clone()),
        device: seat.device.clone(),
        account_key: seat.account_key,
        device_key: seat.device_key,
        bot: seat.bot,
        lagging: false,
    }
}

fn base<'a>(prior: Option<&'a [u8]>, sender: &'a str) -> CommitFacts<'a> {
    CommitFacts {
        prior_meta: prior,
        sender,
        added: vec![],
        removed: vec![],
        new_meta: None,
        sender_is_bot: false,
        seated_bots: vec![],
        seated_people: vec![ADA.into(), BO.into()],
        events_required: false,
    }
}

fn group(extra: &str) -> Vec<u8> {
    format!(r#"{{"v":1,"n":"g","adm":["{ADA}"],"pol":{{"meta":"adm","bot":"adm"}},"bot":"member"{extra}}}"#)
        .into_bytes()
}

fn entry(by: &str, at: &str) -> String {
    format!(r#"{{"a":"{X}","by":"{by}","at":{at},"o":"{OWNER}","gr":[]}}"#)
}

fn welcome<'a>(meta: &'a [u8]) -> WelcomeFacts<'a> {
    WelcomeFacts {
        meta: Some(meta),
        sender_is_bot: false,
        bots: vec![X.into()],
        people: vec![ADA.into(), BO.into()],
        events_required: false,
        signer: "",
        joiner: "",
        leaf_keys: Vec::new(),
    }
}

/// An `at` or `bat` above 2^53 - 1 does not read, so no seating can
/// write one; at 2^53 - 1 the state survives a JavaScript round trip
/// exactly, and any member's removal (web's included) goes through.
#[test]
fn at_and_bat_stay_within_two_to_the_53() {
    assert_eq!(MAX_BOT_TIME, 9_007_199_254_740_991);
    let prior = group("");
    let x = bot_seat("dev1", 7);
    for big in [
        "9007199254740992".to_owned(),
        "9007199254740993".to_owned(),
        u64::MAX.to_string(),
    ] {
        let seated = group(&format!(r#","bots":[{}],"bat":{big}"#, entry(ADA, &big)));
        let mut seat = base(Some(&prior), ADA);
        seat.added = vec![x.clone()];
        seat.new_meta = Some(&seated);
        assert!(
            matches!(judge_commit(&seat), PolicyDecision::Deny(_)),
            "a seating at {big} is refused"
        );
    }
    // A `bat` past the bound beside an entry within it is refused too.
    let lopsided = group(&format!(
        r#","bots":[{}],"bat":9007199254740993"#,
        entry(ADA, "5")
    ));
    let mut seat = base(Some(&prior), ADA);
    seat.added = vec![x.clone()];
    seat.new_meta = Some(&lopsided);
    assert!(matches!(judge_commit(&seat), PolicyDecision::Deny(_)));

    let max = MAX_BOT_TIME.to_string();
    let seated = group(&format!(r#","bots":[{}],"bat":{max}"#, entry(ADA, &max)));
    let mut seat = base(Some(&prior), ADA);
    seat.added = vec![x.clone()];
    seat.new_meta = Some(&seated);
    assert_eq!(
        judge_commit(&seat),
        PolicyDecision::Allow,
        "2^53 - 1 is the largest"
    );
    let removed = group(&format!(r#","bots":[],"bat":{max}"#));
    let mut rm = base(Some(&seated), BO);
    rm.seated_bots = vec![X.into()];
    rm.removed = vec![removed_of(&x)];
    rm.new_meta = Some(&removed);
    assert_eq!(
        judge_commit(&rm),
        PolicyDecision::Allow,
        "any member removes the bot"
    );
}

/// Rule 4's re-seat is the same device under the same account key; a
/// leaf under another account key for that device id is a new seat, which a
/// member under `pol.bot: "adm"` cannot slip in under the old entry. (Another
/// device key alone is refused by every receiver outside the policy:
/// `rekeys_a_removed_seat` in group.rs.)
#[test]
fn reseat_needs_the_same_account_key() {
    let seated = group(&format!(r#","bots":[{}],"bat":100"#, entry(ADA, "100")));
    let old = bot_seat("dev1", 7);
    let mut f = base(Some(&seated), BO); // BO is no admin; pol.bot is adm
    f.seated_bots = vec![X.into()];
    f.removed = vec![removed_of(&old)];
    f.added = vec![bot_seat("dev1", 9)];
    assert_eq!(
        judge_commit(&f),
        PolicyDecision::Deny(DenyReason::BotEntryMismatch)
    );
    let mut other_account_key = bot_seat("dev1", 7);
    other_account_key.account_key = Some([9; 32]);
    f.added = vec![other_account_key];
    assert_eq!(
        judge_commit(&f),
        PolicyDecision::Deny(DenyReason::BotEntryMismatch)
    );
    f.added = vec![old.clone()];
    assert_eq!(
        judge_commit(&f),
        PolicyDecision::Allow,
        "the same device and keys re-seat"
    );
}

/// A joiner refuses a Welcome whose `bots` names a bot leaf as an adder,
/// or carries an `at` above `bat`: no commit could leave either. An adder no
/// longer in the tree is honest (`by` outlives a person who left), so it is
/// taken.
#[test]
fn welcome_refuses_state_no_commit_could_leave() {
    let honest = group(&format!(r#","bots":[{}],"bat":5"#, entry(ADA, "5")));
    assert_eq!(judge_welcome(&welcome(&honest)), PolicyDecision::Allow);
    let left = group(&format!(r#","bots":[{}],"bat":5"#, entry(CY, "5")));
    assert_eq!(judge_welcome(&welcome(&left)), PolicyDecision::Allow);
    let above = group(&format!(r#","bots":[{}],"bat":0"#, entry(BO, "999")));
    assert_eq!(
        judge_welcome(&welcome(&above)),
        PolicyDecision::Deny(DenyReason::BotSeatedWhenDisallowed)
    );
    let by_bot = group(&format!(r#","bots":[{}],"bat":5"#, entry(X, "5")));
    assert_eq!(
        judge_welcome(&welcome(&by_bot)),
        PolicyDecision::Deny(DenyReason::BotSeatedWhenDisallowed)
    );
}

/// In a group with no state (a call link's group), the commit that sets
/// the state and seats a bot writes its own seating: `by` the committer and
/// `bat` the entry's `at`.
#[test]
fn stateless_seating_names_its_committer() {
    let state = |by: &str, bat: &str| {
        format!(
            r#"{{"v":1,"n":"call","adm":["{BO}"],"bot":"member","bots":[{}]{bat}}}"#,
            entry(by, "1")
        )
        .into_bytes()
    };
    let forged = state(CY, r#","bat":1"#);
    let mut f = base(None, BO);
    f.added = vec![bot_seat("dev1", 7)];
    f.new_meta = Some(&forged);
    assert_eq!(
        judge_commit(&f),
        PolicyDecision::Deny(DenyReason::BotEntryMismatch),
        "a forged by"
    );
    let no_bat = state(BO, "");
    f.new_meta = Some(&no_bat);
    assert_eq!(
        judge_commit(&f),
        PolicyDecision::Deny(DenyReason::BotEntryMismatch),
        "no bat"
    );
    let honest = state(BO, r#","bat":1"#);
    f.new_meta = Some(&honest);
    assert_eq!(judge_commit(&f), PolicyDecision::Allow);
}

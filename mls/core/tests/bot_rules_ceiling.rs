// SPDX-License-Identifier: MIT
//! The core's bot rules at the ceiling (docs/bots.md §The core's
//! bot rules): a seating at `at = bat = 2^53 - 1` locks no later seating
//! out, and a negative `at` does not read. And a Welcome naming an adder
//! outside the tree is taken, since a departed adder or a person rejoining
//! after losing state looks the same.
use peachy_mls_core::policy::{
    judge_commit, judge_welcome, CommitFacts, Seat, WelcomeFacts, MAX_BOT_TIME,
};
use peachy_mls_core::rules::PolicyDecision;

const ADA: &str = "aaaaaaaa-0000-4000-8000-000000000000";
const BO: &str = "bbbbbbbb-0000-4000-8000-000000000000";
const CY: &str = "cccccccc-0000-4000-8000-000000000000";
const X: &str = "dddddddd-0000-4000-8000-000000000000"; // a bot
const OWNER: &str = "eeeeeeee-0000-4000-8000-000000000000"; // another bot, seated later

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

fn entry(bot: &str, by: &str, at: &str) -> String {
    format!(r#"{{"a":"{bot}","by":"{by}","at":{at},"o":"{OWNER}","gr":[]}}"#)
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

fn seat_of(bot: &str, key: u8) -> Seat {
    Seat {
        actor: bot.into(),
        device: Some(format!("dev-{key}")),
        account_key: Some([key; 32]),
        device_key: Some([key; 32]),
        bot: true,
    }
}

/// Once `bat` is MAX_BOT_TIME, a seating at MAX_BOT_TIME again is taken,
/// so the group is never closed to bots; one past it still does not read,
/// and an `at` below a `bat` still never seats.
#[test]
fn bat_saturates_at_the_ceiling() {
    let max = MAX_BOT_TIME.to_string();
    // A seating at the ceiling (an admin may write any `at` above `bat`).
    let prior = group("");
    let seated = group(&format!(r#","bots":[{}],"bat":{max}"#, entry(X, ADA, &max)));
    let mut seat = base(Some(&prior), ADA);
    seat.added = vec![seat_of(X, 7)];
    seat.new_meta = Some(&seated);
    assert_eq!(
        judge_commit(&seat),
        PolicyDecision::Allow,
        "an admin seats at 2^53 - 1"
    );

    // The bot is removed; `bat` stays at the ceiling. The next seating writes
    // `seatingAt`'s answer, the ceiling again: taken.
    let removed = group(&format!(r#","bots":[],"bat":{max}"#));
    let again = group(&format!(
        r#","bots":[{}],"bat":{max}"#,
        entry(OWNER, ADA, &max)
    ));
    let mut next = base(Some(&removed), ADA);
    next.added = vec![seat_of(OWNER, 3)];
    next.new_meta = Some(&again);
    assert_eq!(
        judge_commit(&next),
        PolicyDecision::Allow,
        "the ceiling again, once bat is there"
    );

    // 2^53 still does not read.
    let past = group(&format!(
        r#","bots":[{}],"bat":9007199254740992"#,
        entry(OWNER, ADA, "9007199254740992")
    ));
    next.new_meta = Some(&past);
    assert!(
        matches!(judge_commit(&next), PolicyDecision::Deny(_)),
        "2^53 refused"
    );
    // An `at` below `bat` never seats, at the ceiling or not.
    let below = group(&format!(
        r#","bots":[{}],"bat":1800000000"#,
        entry(OWNER, ADA, "1800000000")
    ));
    next.new_meta = Some(&below);
    assert!(
        matches!(judge_commit(&next), PolicyDecision::Deny(_)),
        "now, below bat, refused"
    );
    // Below the ceiling, an `at` equal to `bat` is still no new seating.
    let honest_removed = group(r#","bots":[],"bat":1800000000"#);
    let same = group(&format!(
        r#","bots":[{}],"bat":1800000000"#,
        entry(OWNER, ADA, "1800000000")
    ));
    let mut equal = base(Some(&honest_removed), ADA);
    equal.added = vec![seat_of(OWNER, 3)];
    equal.new_meta = Some(&same);
    assert!(
        matches!(judge_commit(&equal), PolicyDecision::Deny(_)),
        "at == bat below the ceiling"
    );
    let fresh = group(&format!(
        r#","bots":[{}],"bat":1800000001"#,
        entry(OWNER, ADA, "1800000001")
    ));
    equal.new_meta = Some(&fresh);
    assert_eq!(
        judge_commit(&equal),
        PolicyDecision::Allow,
        "control: bat + 1"
    );
}

/// An entry's `at` is a non-negative integer, in a commit and in a
/// Welcome alike.
#[test]
fn negative_at_does_not_read() {
    for at in ["-1", "-9007199254740991"] {
        let meta = group(&format!(r#","bots":[{}],"bat":0"#, entry(X, ADA, at)));
        assert!(
            matches!(judge_welcome(&welcome(&meta)), PolicyDecision::Deny(_)),
            "a Welcome holding at {at}"
        );
        let prior = group("");
        let mut seat = base(Some(&prior), ADA);
        seat.added = vec![seat_of(X, 7)];
        seat.new_meta = Some(&meta);
        assert!(
            matches!(judge_commit(&seat), PolicyDecision::Deny(_)),
            "a seating at {at}"
        );
    }
}

/// A Welcome whose entry names someone outside the tree as its adder is
/// taken. Refusing it would refuse a departed adder's honest Welcome, and
/// the cost is attribution only.
#[test]
fn welcome_by_an_adder_outside_the_tree_is_taken() {
    let meta = group(&format!(r#","bots":[{}],"bat":5"#, entry(X, CY, "5")));
    assert_eq!(judge_welcome(&welcome(&meta)), PolicyDecision::Allow);
}

// SPDX-License-Identifier: MIT
//! A bot's seat in a call (docs/bots.md §A bot's seat).
//!
//! A person's participant row names no account: they join under blind
//! tokens, and the server never learns whose row is whose. A bot's row
//! names the bot, and the server signs that: `JoinCall`'s answer to a bot
//! carries a SEAT, the server's signature over the call, the participant id
//! it issued and the bot's account. The bot's core puts it in every signed
//! `Joined` it sends (field 9), and a member's core binds a bot leaf's
//! `Joined` only when its seat verifies, under a server key this client
//! trusts, for that call, that participant id and the account the leaf's
//! credential names. So a bot is bound only to a row the server seated as
//! that bot's own: never to a row its operator joined under a person's
//! tokens, never to another bot's, and never to an id nobody issued.
//!
//! The key is the server's device-credential key, the one every client
//! already trusts for credentials ([`crate::identity::TrustedServerKeys`],
//! narrowed by the keys the build carries). The statement starts with its
//! own context, which no credential's signed bytes (a JSON payload, `{`
//! first) can, so a seat never reads as a credential nor one as a seat.
//!
//! ```text
//! seat      = kid_len (u8, 1..=64) ‖ kid (ASCII) ‖ signature (64)
//! statement = "peachy bot call seat v1" ‖ call_id (16)
//!             ‖ u16be(len) ‖ participant_id ‖ u16be(len) ‖ bot account
//! ```
//!
//! Pinned by `mls/fixtures/calls.json` (`call: "botSeat"`), replayed in four
//! languages, and signed by the server's seat signer.

use ed25519_dalek::{Signature, VerifyingKey};

use super::signal::CALL_ID_BYTES;
use crate::error::{Error, Result};
use crate::identity::TrustedServerKeys;

/// The context every seat statement starts with.
pub const BOT_CALL_SEAT_CONTEXT: &[u8] = b"peachy bot call seat v1";
/// An Ed25519 signature.
pub const BOT_CALL_SEAT_SIGNATURE_BYTES: usize = 64;
/// The longest kid a seat names.
pub const MAX_BOT_CALL_SEAT_KID_BYTES: usize = 64;
/// The longest seat: a kid of [`MAX_BOT_CALL_SEAT_KID_BYTES`] and a signature.
pub const MAX_BOT_CALL_SEAT_BYTES: usize =
    1 + MAX_BOT_CALL_SEAT_KID_BYTES + BOT_CALL_SEAT_SIGNATURE_BYTES;

/// The bytes the server signs for a bot seated as `participant_id` in call
/// `call_id`. An id or an account past 65 535 bytes has no statement.
pub fn bot_call_seat_statement(
    call_id: &[u8; CALL_ID_BYTES],
    participant_id: &str,
    bot_actor: &str,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(
        BOT_CALL_SEAT_CONTEXT.len() + CALL_ID_BYTES + 4 + participant_id.len() + bot_actor.len(),
    );
    out.extend_from_slice(BOT_CALL_SEAT_CONTEXT);
    out.extend_from_slice(call_id);
    for part in [participant_id, bot_actor] {
        let len = u16::try_from(part.len())
            .map_err(|_| Error::invalid("a seat names an id of at most 65535 bytes"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    Ok(out)
}

/// A seat split into its kid and signature, or why it is not one. Empty is
/// not a seat: a person's `Joined` carries none.
pub fn split_bot_call_seat(seat: &[u8]) -> Result<(&str, [u8; BOT_CALL_SEAT_SIGNATURE_BYTES])> {
    let Some((&kid_len, rest)) = seat.split_first() else {
        return Err(Error::invalid("a bot's seat is not empty"));
    };
    let kid_len = usize::from(kid_len);
    if kid_len == 0
        || kid_len > MAX_BOT_CALL_SEAT_KID_BYTES
        || rest.len() != kid_len + BOT_CALL_SEAT_SIGNATURE_BYTES
    {
        return Err(Error::invalid(format!(
            "a bot's seat is a 1-{MAX_BOT_CALL_SEAT_KID_BYTES} byte kid and a {BOT_CALL_SEAT_SIGNATURE_BYTES}-byte signature, after the kid's length"
        )));
    }
    let (kid, signature) = rest.split_at(kid_len);
    if !kid.iter().all(|b| b.is_ascii_graphic()) {
        return Err(Error::invalid(
            "a bot's seat names its kid in printable ASCII",
        ));
    }
    let kid = std::str::from_utf8(kid).map_err(|_| Error::invalid("a seat's kid is ASCII"))?;
    let signature: [u8; BOT_CALL_SEAT_SIGNATURE_BYTES] = signature
        .try_into()
        .map_err(|_| Error::invalid("a seat's signature is 64 bytes"))?;
    Ok((kid, signature))
}

/// The codec's check: a `Joined`'s seat is empty or shaped as one.
pub(crate) fn check_bot_call_seat_shape(seat: &[u8]) -> Result<()> {
    if seat.is_empty() {
        return Ok(());
    }
    split_bot_call_seat(seat).map(|_| ())
}

/// Whether `seat` is a server's signature, under a key in `trusted`, seating
/// `bot_actor` as `participant_id` in call `call_id`. A plain `bool`: a
/// malformed seat, a kid this client does not trust and a signature that
/// does not hold all mean "not that bot's row". `verify_strict`, as every
/// server signature here is checked.
pub fn bot_call_seat_holds(
    trusted: &TrustedServerKeys,
    seat: &[u8],
    call_id: &[u8; CALL_ID_BYTES],
    participant_id: &str,
    bot_actor: &str,
) -> bool {
    let Ok((kid, signature)) = split_bot_call_seat(seat) else {
        return false;
    };
    let Some(public_key) = trusted.public_key(kid) else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&public_key) else {
        return false;
    };
    let Ok(statement) = bot_call_seat_statement(call_id, participant_id, bot_actor) else {
        return false;
    };
    verifying
        .verify_strict(&statement, &Signature::from_bytes(&signature))
        .is_ok()
}

/// A seat signed with `seed` under `kid`: what the server's `JoinCall`
/// answers a bot with. For tests and the fixture only; the server signs
/// with its own key (the server's seat signer).
#[cfg(any(test, feature = "test-issuer", feature = "fixture"))]
pub fn sign_bot_call_seat(
    seed: &[u8; 32],
    kid: &str,
    call_id: &[u8; CALL_ID_BYTES],
    participant_id: &str,
    bot_actor: &str,
) -> Result<Vec<u8>> {
    use ed25519_dalek::{Signer as _, SigningKey};
    let kid_len = u8::try_from(kid.len())
        .ok()
        .filter(|n| (1..=MAX_BOT_CALL_SEAT_KID_BYTES).contains(&usize::from(*n)))
        .ok_or_else(|| Error::invalid("a seat's kid is 1 to 64 bytes"))?;
    let statement = bot_call_seat_statement(call_id, participant_id, bot_actor)?;
    let signature = SigningKey::from_bytes(seed).sign(&statement);
    let mut seat = Vec::with_capacity(1 + kid.len() + BOT_CALL_SEAT_SIGNATURE_BYTES);
    seat.push(kid_len);
    seat.extend_from_slice(kid.as_bytes());
    seat.extend_from_slice(&signature.to_bytes());
    Ok(seat)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const CALL: [u8; 16] = *b"0123456789abcdef";

    fn trusted(seed: &[u8; 32], kid: &str) -> TrustedServerKeys {
        let public = ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes();
        let mut keys = TrustedServerKeys::new();
        keys.insert(kid, &public).unwrap();
        keys
    }

    #[test]
    fn a_seat_holds_only_for_its_call_participant_and_bot() {
        let seed = [7u8; 32];
        let keys = trusted(&seed, "f8f6eaa4");
        let seat = sign_bot_call_seat(&seed, "f8f6eaa4", &CALL, "p-bot", "actor-bot").unwrap();
        assert!(bot_call_seat_holds(
            &keys,
            &seat,
            &CALL,
            "p-bot",
            "actor-bot"
        ));
        assert!(!bot_call_seat_holds(
            &keys,
            &seat,
            &CALL,
            "p-ada",
            "actor-bot"
        ));
        assert!(!bot_call_seat_holds(
            &keys,
            &seat,
            &CALL,
            "p-bot",
            "actor-other"
        ));
        assert!(!bot_call_seat_holds(
            &keys,
            &seat,
            b"fedcba9876543210",
            "p-bot",
            "actor-bot"
        ));
        // Ids are length-prefixed: moving bytes from one to the other is another statement.
        assert!(!bot_call_seat_holds(
            &keys,
            &seat,
            &CALL,
            "p-botactor-",
            "bot"
        ));
        // A key this client does not trust, or a kid it trusts under another key.
        assert!(!bot_call_seat_holds(
            &trusted(&[8u8; 32], "f8f6eaa4"),
            &seat,
            &CALL,
            "p-bot",
            "actor-bot"
        ));
        assert!(!bot_call_seat_holds(
            &trusted(&seed, "other"),
            &seat,
            &CALL,
            "p-bot",
            "actor-bot"
        ));
        // No seat, or a cut one.
        assert!(!bot_call_seat_holds(
            &keys,
            &[],
            &CALL,
            "p-bot",
            "actor-bot"
        ));
        assert!(!bot_call_seat_holds(
            &keys,
            &seat[..seat.len() - 1],
            &CALL,
            "p-bot",
            "actor-bot"
        ));
    }

    #[test]
    fn the_codec_takes_an_empty_seat_or_a_shaped_one() {
        assert!(check_bot_call_seat_shape(&[]).is_ok());
        let seat = sign_bot_call_seat(&[7u8; 32], "k", &CALL, "p", "a").unwrap();
        assert_eq!(seat.len(), 1 + 1 + 64);
        assert!(check_bot_call_seat_shape(&seat).is_ok());
        assert!(check_bot_call_seat_shape(&seat[..10]).is_err());
        let mut no_kid = seat.clone();
        no_kid[0] = 0;
        assert!(check_bot_call_seat_shape(&no_kid).is_err());
        let mut spaced = seat;
        spaced[1] = b' ';
        assert!(check_bot_call_seat_shape(&spaced).is_err());
    }
}

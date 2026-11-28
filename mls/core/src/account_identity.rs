// SPDX-License-Identifier: MIT
//! The account identity key: one Ed25519 key per ACCOUNT, and the signature by
//! which it vouches for each of the account's devices.
//!
//! The model is docs/identity.md §The account identity key, and it
//! closes the one hole a server-issued device credential leaves open.
//! A `pdc1` credential says "the server says this key is one of Ada's
//! devices", and a server that wanted to read Ada's conversations could say
//! that about a key of its own. So every device leaf ALSO carries a signature
//! by Ada's account identity key, and a peer refuses a leaf without one
//! ([`crate::identity`], `validate_seated_credential` and
//! `validate_key_package`).
//!
//! ## Where the key comes from
//!
//! It is DERIVED from an **identity root**: `seed = HKDF-SHA256(root, info =
//! "peachy account identity v1")`, empty salt. A device holds its account's
//! key in one of two forms ([`crate::account_store`], "The two forms of a held
//! account key"):
//!
//! - the **one-key form**, 32 bytes, where the account key of the encrypted
//!   account store (docs/account-store.md) is also the root; every account
//!   made before the two-key form is this;
//! - the **two-key form**, 64 bytes: the store key, then an identity root of
//!   its own, 32 random bytes the store key derives nothing about.
//!
//! [`account_identity_root`] picks the root out of either. The held key
//! travels whole to a newly approved device in a box sealed to that device
//! alone ([`crate::account_store::account_key_seal_hybrid`]).
//!
//! The PIN vault holds only the store key (docs/account-store.md
//! §Losing every device). A restore from it brings the store back, and a
//! device that restores mints a fresh identity root, so the identity changes:
//! a peer's pin no longer matches, and that is what a "security code changed"
//! notice is ([`crate::group::Client::observe_account_keys`]). In the
//! one-key form the store key is the root, so a restore keeps the identity
//! key; a device writing the two-key form never makes one again. A person who
//! starts over with `ClaimSoleDevice` mints a new key altogether
//! ([`crate::account_store::generate_account_key`]), and the identity changes
//! the same way.
//!
//! ## What is signed
//!
//! `"peachy-account-device-v1" || 0x00 || device_key`, where `device_key` is
//! the device's raw 32-byte Ed25519 public key, the same key its leaf signs
//! with. Only the key: the actor and device ids are the server's to assign,
//! and the key is the thing a leaf proves possession of.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::account_store::{hkdf32, ACCOUNT_KEYS_BYTES, ACCOUNT_KEY_BYTES};
use crate::credential::{ED25519_PUBLIC_KEY_BYTES, ED25519_SIGNATURE_BYTES};
use crate::error::{Error, Result};

/// The HKDF `info` that turns an account key into the identity key's seed.
pub const ACCOUNT_IDENTITY_DOMAIN: &str = "peachy account identity v1";

/// The domain of an account's signature over one of its device keys.
pub const ACCOUNT_DEVICE_DOMAIN: &str = "peachy-account-device-v1";

/// An account signature is one Ed25519 signature.
pub const ACCOUNT_SIGNATURE_BYTES: usize = ED25519_SIGNATURE_BYTES;

/// The domain of an account's signature over its stamp key in a guest
/// community's group: the signer certificate a guest order carries
/// (docs/sealed-messages.md §Guest orders).
pub const ACCOUNT_GUEST_SIGNER_DOMAIN: &str = "peachy guest signer v1";

/// The length of [`guest_signer_statement`]: the domain (22), `0x00`, two
/// length-prefixed 36-byte ids and the 32-byte stamp key.
pub const GUEST_SIGNER_STATEMENT_BYTES: usize = 22 + 1 + 37 + 37 + 32;

/// The identity root of a held account key: the key itself in the one-key
/// form (32 bytes), its second half in the two-key form (64 bytes). Any other
/// length is refused.
pub fn account_identity_root(account_key: &[u8]) -> Result<&[u8]> {
    match account_key.len() {
        ACCOUNT_KEY_BYTES => Ok(account_key),
        ACCOUNT_KEYS_BYTES => Ok(&account_key[ACCOUNT_KEY_BYTES..]),
        other => Err(Error::invalid(format!(
            "an account_key must be {ACCOUNT_KEY_BYTES} or {ACCOUNT_KEYS_BYTES} bytes, got {other}"
        ))),
    }
}

/// The account identity key's Ed25519 seed, from a held account key in
/// either form (module docs). The link's refusal list agrees with it as
/// X25519 ([`crate::link_ban`]).
pub(crate) fn identity_seed(account_key: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let root = account_identity_root(account_key)?;
    hkdf32(root, ACCOUNT_IDENTITY_DOMAIN.as_bytes())
}

/// The account's private identity key, from a held account key in either
/// form (module docs).
pub(crate) fn identity_signing_key(account_key: &[u8]) -> Result<SigningKey> {
    let seed = identity_seed(account_key)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// The bytes an account signs to vouch for one device key.
pub fn account_device_statement(device_key: &[u8]) -> Result<Vec<u8>> {
    if device_key.len() != ED25519_PUBLIC_KEY_BYTES {
        return Err(Error::invalid(format!(
            "a device_key must be exactly {ED25519_PUBLIC_KEY_BYTES} bytes, got {}",
            device_key.len()
        )));
    }
    let domain = ACCOUNT_DEVICE_DOMAIN.as_bytes();
    let mut statement = Vec::with_capacity(domain.len() + 1 + device_key.len());
    statement.extend_from_slice(domain);
    statement.push(0);
    statement.extend_from_slice(device_key);
    Ok(statement)
}

/// The account's public identity key, derived from a held account key in
/// either form (32 or 64 bytes; module docs).
/// What a peer pins, and what `RegisterDevice` publishes as
/// `account_identity_key`.
pub fn account_identity_public_key(account_key: &[u8]) -> Result<[u8; ED25519_PUBLIC_KEY_BYTES]> {
    Ok(identity_signing_key(account_key)?
        .verifying_key()
        .to_bytes())
}

/// Sign [`account_device_statement`] for `device_key` with the identity key
/// derived from `account_key` (either form). Deterministic (RFC 8032), so a golden fixture
/// pins the bytes.
pub fn sign_account_device(
    account_key: &[u8],
    device_key: &[u8],
) -> Result<[u8; ACCOUNT_SIGNATURE_BYTES]> {
    let signing = identity_signing_key(account_key)?;
    let statement = account_device_statement(device_key)?;
    Ok(signing.sign(&statement).to_bytes())
}

/// Whether `signature` is the account identity key `account_public_key`
/// vouching for `device_key`.
///
/// A plain `bool`, for the reason [`crate::device_link::verify_device_approval`]
/// is one: a wrong length, a key that is not a point and a signature that does
/// not check out all mean "this device is not the account's", and a caller
/// able to tell them apart has nothing to gain from it. `verify_strict`, so a
/// small-order key cannot make one signature verify under two accounts.
pub fn verify_account_device(
    account_public_key: &[u8],
    device_key: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(key_bytes) = <[u8; ED25519_PUBLIC_KEY_BYTES]>::try_from(account_public_key) else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(signature_bytes) = <[u8; ACCOUNT_SIGNATURE_BYTES]>::try_from(signature) else {
        return false;
    };
    let Ok(statement) = account_device_statement(device_key) else {
        return false;
    };
    verifying
        .verify_strict(&statement, &Signature::from_bytes(&signature_bytes))
        .is_ok()
}

/// THE GUEST SIGNER STATEMENT: what an account's identity key signs to say
/// "this stamp key is mine in this guest group": `"peachy guest signer v1"
/// ‖ 0x00 ‖ lp(gg) ‖ lp(actor) ‖ stamp_key` (`lp`: a u8 length, then the
/// bytes; both ids lowercase UUIDs, 36 bytes), 129 bytes. Refused for an id
/// that is not a UUID or a key that is not 32 bytes.
pub fn guest_signer_statement(gg: &str, actor: &str, stamp_key: &[u8]) -> Result<Vec<u8>> {
    let gg = gg.to_ascii_lowercase();
    let actor = actor.to_ascii_lowercase();
    if !crate::orders::is_actor(&gg) || !crate::orders::is_actor(&actor) {
        return Err(Error::invalid(
            "a guest signer statement names two lowercase UUIDs",
        ));
    }
    if stamp_key.len() != ED25519_PUBLIC_KEY_BYTES {
        return Err(Error::invalid(format!(
            "a stamp key must be exactly {ED25519_PUBLIC_KEY_BYTES} bytes, got {}",
            stamp_key.len()
        )));
    }
    let mut out = Vec::with_capacity(GUEST_SIGNER_STATEMENT_BYTES);
    out.extend_from_slice(ACCOUNT_GUEST_SIGNER_DOMAIN.as_bytes());
    out.push(0);
    for id in [&gg, &actor] {
        out.push(u8::try_from(id.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(id.as_bytes());
    }
    out.extend_from_slice(stamp_key);
    Ok(out)
}

/// Sign [`guest_signer_statement`] with the identity key derived from
/// `account_key` (either form). Deterministic, so the same account, group,
/// actor and stamp key give the same 64 bytes every time.
pub fn sign_guest_signer(
    account_key: &[u8],
    gg: &str,
    actor: &str,
    stamp_key: &[u8],
) -> Result<[u8; ACCOUNT_SIGNATURE_BYTES]> {
    sign_guest_signer_by(&identity_signing_key(account_key)?, gg, actor, stamp_key)
}

/// [`sign_guest_signer`] with an identity signing key already derived.
pub(crate) fn sign_guest_signer_by(
    signing: &SigningKey,
    gg: &str,
    actor: &str,
    stamp_key: &[u8],
) -> Result<[u8; ACCOUNT_SIGNATURE_BYTES]> {
    Ok(signing
        .sign(&guest_signer_statement(gg, actor, stamp_key)?)
        .to_bytes())
}

/// Whether `signature` is the identity key `identity_key` saying `stamp_key`
/// is `actor`'s in guest group `gg`. A plain `bool` and `verify_strict`, for
/// the reasons [`verify_account_device`] gives.
pub fn verify_guest_signer(
    identity_key: &[u8],
    gg: &str,
    actor: &str,
    stamp_key: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(key_bytes) = <[u8; ED25519_PUBLIC_KEY_BYTES]>::try_from(identity_key) else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(signature_bytes) = <[u8; ACCOUNT_SIGNATURE_BYTES]>::try_from(signature) else {
        return false;
    };
    let Ok(statement) = guest_signer_statement(gg, actor, stamp_key) else {
        return false;
    };
    verifying
        .verify_strict(&statement, &Signature::from_bytes(&signature_bytes))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_signer_statement_is_129_bytes_and_moves_with_every_part() {
        const GG: &str = "66000000-0000-4000-8000-000000000002";
        const A: &str = "a0000000-0000-4000-8000-0000000000a1";
        const B: &str = "a0000000-0000-4000-8000-0000000000a2";
        let stamp = [3u8; 32];
        let statement = guest_signer_statement(GG, A, &stamp).unwrap_or_default();
        assert_eq!(statement.len(), GUEST_SIGNER_STATEMENT_BYTES);
        assert_eq!(statement.len(), 129);
        assert_eq!(
            guest_signer_statement(&GG.to_ascii_uppercase(), A, &stamp).unwrap_or_default(),
            statement,
            "ids are lowercased"
        );
        let account = [7u8; 32];
        let ik = account_identity_public_key(&account).unwrap_or([0; 32]);
        let sig = sign_guest_signer(&account, GG, A, &stamp).unwrap_or([0; 64]);
        assert!(verify_guest_signer(&ik, GG, A, &stamp, &sig));
        assert!(!verify_guest_signer(&ik, GG, B, &stamp, &sig));
        assert!(!verify_guest_signer(&ik, B, A, &stamp, &sig));
        assert!(!verify_guest_signer(&ik, GG, A, &[4u8; 32], &sig));
        // The device statement's signature never passes for a guest signer.
        let device = sign_account_device(&account, &stamp).unwrap_or([0; 64]);
        assert!(!verify_guest_signer(&ik, GG, A, &stamp, &device));
        assert!(guest_signer_statement("nope", A, &stamp).is_err());
        assert!(guest_signer_statement(GG, A, &[1u8; 31]).is_err());
    }

    #[test]
    fn a_signature_verifies_under_the_derived_key_and_nothing_else() {
        let account = [7u8; 32];
        let device = crate::identity::signing_key_public_key(&[9u8; 32]).unwrap_or([0; 32]);
        let public = account_identity_public_key(&account).unwrap_or([0; 32]);
        let signature = sign_account_device(&account, &device).unwrap_or([0; 64]);
        assert!(verify_account_device(&public, &device, &signature));

        let other = account_identity_public_key(&[8u8; 32]).unwrap_or([0; 32]);
        assert!(!verify_account_device(&other, &device, &signature));
        let mut wrong_device = device;
        wrong_device[0] ^= 1;
        assert!(!verify_account_device(&public, &wrong_device, &signature));
        assert!(!verify_account_device(&public, &device, &signature[..63]));
    }

    #[test]
    fn the_wrong_lengths_are_refused() {
        assert!(account_identity_public_key(&[1u8; 31]).is_err());
        assert!(account_identity_public_key(&[1u8; 33]).is_err());
        assert!(account_identity_public_key(&[1u8; 63]).is_err());
        assert!(account_identity_public_key(&[1u8; 65]).is_err());
        assert!(sign_account_device(&[1u8; 32], &[2u8; 31]).is_err());
    }

    #[test]
    fn the_two_key_form_takes_its_identity_from_the_root_alone() {
        let store = [7u8; 32];
        let root = [8u8; 32];
        let mut two = [0u8; 64];
        two[..32].copy_from_slice(&store);
        two[32..].copy_from_slice(&root);
        let identity = account_identity_public_key(&two).unwrap_or([0; 32]);
        // The root's identity, as the one-key form of the root would give it.
        assert_eq!(
            identity,
            account_identity_public_key(&root).unwrap_or([1; 32])
        );
        // And never the store key's: a holder of the store key alone (the PIN
        // vault's copy) derives some other key.
        assert_ne!(
            identity,
            account_identity_public_key(&store).unwrap_or([0; 32])
        );
        let device = crate::identity::signing_key_public_key(&[9u8; 32]).unwrap_or([0; 32]);
        let signature = sign_account_device(&two, &device).unwrap_or([0; 64]);
        assert!(verify_account_device(&identity, &device, &signature));
        let by_store = sign_account_device(&store, &device).unwrap_or([0; 64]);
        assert!(!verify_account_device(&identity, &device, &by_store));
    }
}

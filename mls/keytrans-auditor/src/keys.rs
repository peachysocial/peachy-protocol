// SPDX-License-Identifier: MIT
//! The signing key's file, and the rotation statement.
//!
//! A key file holds the 32-byte Ed25519 seed as 64 hex digits and a newline,
//! readable by its owner only. The seed never leaves it: nothing here prints
//! or sends it.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use peachy_keytrans::auditor::sign_rotation;
use peachy_keytrans::suite::{SecretKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use peachy_keytrans::verify::{valid_slot_id, verify_rotation};

/// Draws a new seed from the operating system and writes it to `path`, mode
/// 0600, refusing a file that exists. Returns the public key.
pub fn keygen(path: &Path) -> Result<[u8; PUBLIC_KEY_LEN], String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("no randomness from the OS: {e}"))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    let mut text = hex::encode(seed);
    text.push('\n');
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        crate::store::sync_dir(dir).map_err(|e| format!("cannot sync {}: {e}", dir.display()))?;
    }
    Ok(public_key(&seed))
}

/// The seed in the key file at `path`. Warns when others can read the file.
pub fn read_seed(path: &Path) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "warning: {} is readable by others than its owner; it holds a signing key",
                path.display()
            );
        }
    }
    let bytes =
        hex::decode(text.trim()).map_err(|_| format!("{} is not a key file", path.display()))?;
    bytes
        .try_into()
        .map_err(|_| format!("{} is not a key file", path.display()))
}

/// The public key of `seed`.
pub fn public_key(seed: &[u8; 32]) -> [u8; PUBLIC_KEY_LEN] {
    SecretKey::from_seed(seed).public_key().to_bytes()
}

/// The rotation statement by the key `old_seed` naming `new_key` for the
/// auditor `id`: what Peachy registers the new key with.
pub fn rotation(
    old_seed: &[u8; 32],
    id: &str,
    new_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<[u8; SIGNATURE_LEN], String> {
    if !valid_slot_id(id) {
        return Err(format!(
            "`{id}` is not an auditor id: 1 to 32 of a-z, 0-9 and -"
        ));
    }
    if public_key(old_seed) == *new_key {
        return Err("the new key is the old key".into());
    }
    let sig = sign_rotation(old_seed, id, new_key);
    if !verify_rotation(&public_key(old_seed), id, new_key, &sig) {
        return Err("the rotation statement does not verify".into());
    }
    Ok(sig)
}

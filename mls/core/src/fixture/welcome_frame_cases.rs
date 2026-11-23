// SPDX-License-Identifier: MIT
//! The `"welcome_frame"` kind: `mls/fixtures/welcome-frame.json`, the padded
//! Welcome frame ([`crate::welcome_frame`], docs/delivery.md
//! §The padded Welcome frame).

use serde_json::{json, Value};

use super::{hex_bytes, to_hex};
use crate::error::{Error, Result};
use crate::welcome_frame;

/// Evaluate one case of `mls/fixtures/welcome-frame.json`.
///
/// | `call` | needs | returns |
/// | --- | --- | --- |
/// | `constants` | — | `{"magicHex","headerBytes","block","gapMagicHex","gapEpochs","gapBlockBytes","groupInfoPadType","groupInfoPadSplitType","stateBlock","padFloor","ktMagicHex","gapKtMagicHex","ktLabel","proofsBlock","proofsMax","proofsBaseBlocks","proofsMembersPerBlock","proofsMaxBlocks","proofsMaxAccounts"}` |
/// | `frame` | `welcomeHex`, `paddedLen`, optional `gapHex`, optional `proofsHex` (a written proofs block, its length first) | `{"framedHex"}`: version 2 with a gap block, 3 with a proofs block, 4 with both |
/// | `paddedLen` | `largestWelcome`, optional `withGap` | `{"paddedLen"}`: the frame for the largest candidate |
/// | `unframe` | `bytesHex` | `{"accepted":true,"welcomeHex"}` (and `"gapHex"` for versions 2 and 4, `"proofsHex"`, the sealed proofs block without its length, for versions 3 and 4) or `{"accepted":false}` |
/// | `sealGap` | `keyHex`, `nonceHex`, `gap` (`[{"epoch","secretHex"}]`) | `{"blockHex"}` |
/// | `openGap` | `keyHex`, `blockHex` | `{"opened":true,"gap"}` or `{"opened":false}` |
/// | `sealProofs` | `keyHex`, `nonceHex`, `setHex` | `{"blockHex"}`: the proofs block, its length first |
/// | `openProofs` | `keyHex`, `blockHex` (as `unframe` gives it) | `{"opened":true,"setHex"}` or `{"opened":false}` |
/// | `proofsBlocks` | `members` | `{"blocks","plaintextLen","budget","blockLen"}`: what a writer fills for a tree of that many members |
/// | `fitProofs` | `members`, `bundleHex`, `accounts` | `{"plaintextLen","kept","setLen","blockLen"}`: a set of `accounts` accounts (the bundle under versions 0 to `accounts - 1`) cut as the writer cuts it, to its first 128 accounts and then to the budget by whole accounts, and the length of the block that seals it |
/// | `sealProofsTo` | `keyHex`, `nonceHex`, `setHex`, `plaintextLen` | `{"blockHex"}`: a writer's block, its plaintext filled to `plaintextLen` |
/// | `groupInfoPad` | `info`, `contextExtensions`, `infoExtensions`, `tree`, `treeBound` (a GroupInfo measured without its pad) | `{"body","info"}`: the pad's zero body, and the GroupInfo's length with it; and `"splitBody"`, the second pad's body, when the pad is split |
///
/// `unframe` answers a refusal as `accepted: false` rather than an error, so
/// every replay compares one object.
pub(super) fn evaluate_welcome_frame_case(case_json: &str) -> Result<String> {
    let case: Value = serde_json::from_str(case_json)
        .map_err(|err| Error::invalid(format!("could not read the welcome-frame case: {err}")))?;
    let call = case
        .get("call")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::invalid("a welcome-frame case needs a `call`"))?;
    let text = |key: &str| -> Result<&str> {
        case.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invalid(format!("a `{call}` case needs a `{key}`")))
    };
    let number = |key: &str| -> Result<usize> {
        case.get(key)
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| Error::invalid(format!("a `{call}` case needs a `{key}`")))
    };
    let verdict = match call {
        "constants" => json!({
            "magicHex": to_hex(&welcome_frame::WELCOME_FRAME_MAGIC),
            "headerBytes": welcome_frame::WELCOME_FRAME_HEADER_BYTES,
            "block": welcome_frame::WELCOME_FRAME_BLOCK,
            "gapMagicHex": to_hex(&welcome_frame::WELCOME_FRAME_GAP_MAGIC),
            "gapEpochs": welcome_frame::WELCOME_GAP_EPOCHS,
            "gapBlockBytes": welcome_frame::WELCOME_GAP_BLOCK_BYTES,
            "groupInfoPadType": welcome_frame::PEACHY_WELCOME_PAD,
            "groupInfoPadSplitType": welcome_frame::PEACHY_WELCOME_PAD_SPLIT,
            "stateBlock": crate::commit_padding::WELCOME_STATE_BLOCK,
            "padFloor": crate::commit_padding::WELCOME_PAD_FLOOR,
            "ktMagicHex": to_hex(&welcome_frame::WELCOME_FRAME_KT_MAGIC),
            "gapKtMagicHex": to_hex(&welcome_frame::WELCOME_FRAME_GAP_KT_MAGIC),
            "ktLabel": welcome_frame::WELCOME_KT_EXPORTER_LABEL,
            "proofsBlock": welcome_frame::WELCOME_PROOFS_BLOCK,
            "proofsMax": welcome_frame::WELCOME_PROOFS_MAX,
            "proofsBaseBlocks": welcome_frame::WELCOME_PROOFS_BASE_BLOCKS,
            "proofsMembersPerBlock": welcome_frame::WELCOME_PROOFS_MEMBERS_PER_BLOCK,
            "proofsMaxBlocks": welcome_frame::WELCOME_PROOFS_MAX_BLOCKS,
            "proofsMaxAccounts": welcome_frame::WELCOME_PROOFS_MAX_ACCOUNTS,
        }),
        "frame" => {
            let welcome = hex_bytes(text("welcomeHex")?, "`welcomeHex`")?;
            let padded = number("paddedLen")?;
            let gap = case
                .get("gapHex")
                .and_then(Value::as_str)
                .map(|gap| hex_bytes(gap, "`gapHex`"))
                .transpose()?;
            let proofs = case
                .get("proofsHex")
                .and_then(Value::as_str)
                .map(|proofs| hex_bytes(proofs, "`proofsHex`"))
                .transpose()?;
            let framed = match (gap, proofs) {
                (gap, Some(proofs)) => welcome_frame::frame_welcome_with_proofs(
                    &welcome,
                    gap.as_deref(),
                    &proofs,
                    padded,
                )?,
                (Some(gap), None) => welcome_frame::frame_welcome_with_gap(&welcome, &gap, padded)?,
                (None, None) => welcome_frame::frame_welcome(&welcome, padded)?,
            };
            json!({ "framedHex": to_hex(&framed) })
        }
        "paddedLen" => {
            let largest = number("largestWelcome")?;
            let with_gap = case
                .get("withGap")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            json!({
                "paddedLen": if with_gap {
                    welcome_frame::framed_len_with_gap(largest)
                } else {
                    welcome_frame::framed_len(largest)
                },
            })
        }
        "unframe" => {
            let bytes = hex_bytes(text("bytesHex")?, "`bytesHex`")?;
            match welcome_frame::unframe_welcome_parts(&bytes) {
                Ok(parts) => {
                    let mut out = json!({ "accepted": true, "welcomeHex": to_hex(parts.welcome) });
                    if let Some(gap) = parts.gap_block {
                        out["gapHex"] = json!(to_hex(gap));
                    }
                    if let Some(proofs) = parts.proofs_block {
                        out["proofsHex"] = json!(to_hex(proofs));
                    }
                    out
                }
                Err(_) => json!({ "accepted": false }),
            }
        }
        "sealGap" => {
            let key = hex_bytes(text("keyHex")?, "`keyHex`")?;
            let nonce = hex_bytes(text("nonceHex")?, "`nonceHex`")?;
            let entries = case
                .get("gap")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::invalid("a `sealGap` case needs a `gap`"))?;
            let mut gap = Vec::with_capacity(entries.len());
            for entry in entries {
                let epoch = entry
                    .get("epoch")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| Error::invalid("a gap entry needs an `epoch`"))?;
                let secret = entry
                    .get("secretHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::invalid("a gap entry needs a `secretHex`"))?;
                let secret = <[u8; 32]>::try_from(hex_bytes(secret, "`secretHex`")?.as_slice())
                    .map_err(|_| Error::invalid("a gap entry's secret is 32 bytes"))?;
                gap.push((epoch, secret));
            }
            let block = welcome_frame::seal_gap_block_with_nonce(&key, &gap, &nonce)?;
            json!({ "blockHex": to_hex(&block) })
        }
        "openGap" => {
            let key = hex_bytes(text("keyHex")?, "`keyHex`")?;
            let block = hex_bytes(text("blockHex")?, "`blockHex`")?;
            match welcome_frame::open_gap_block(&key, &block) {
                Ok(gap) => json!({
                    "opened": true,
                    "gap": gap
                        .iter()
                        .map(|(epoch, secret)| json!({ "epoch": epoch, "secretHex": to_hex(secret) }))
                        .collect::<Vec<_>>(),
                }),
                Err(_) => json!({ "opened": false }),
            }
        }
        "sealProofs" => {
            let key = hex_bytes(text("keyHex")?, "`keyHex`")?;
            let nonce = hex_bytes(text("nonceHex")?, "`nonceHex`")?;
            let set = hex_bytes(text("setHex")?, "`setHex`")?;
            let block = welcome_frame::seal_proofs_block_with_nonce(&key, &set, &nonce)?;
            json!({ "blockHex": to_hex(&block) })
        }
        "openProofs" => {
            let key = hex_bytes(text("keyHex")?, "`keyHex`")?;
            let block = hex_bytes(text("blockHex")?, "`blockHex`")?;
            match welcome_frame::open_proofs_block(&key, &block) {
                Ok(set) => json!({ "opened": true, "setHex": to_hex(&set) }),
                Err(_) => json!({ "opened": false }),
            }
        }
        "proofsBlocks" => {
            let blocks = welcome_frame::welcome_proofs_blocks(number("members")?);
            let plaintext = blocks * welcome_frame::WELCOME_PROOFS_BLOCK;
            json!({
                "blocks": blocks,
                "plaintextLen": plaintext,
                "budget": plaintext - 4,
                "blockLen": welcome_frame::welcome_proofs_block_len(blocks),
            })
        }
        "fitProofs" => {
            use peachy_keytrans::profile::proof_bundle::{ProofBundle, ProofSet};
            let plaintext = welcome_frame::welcome_proofs_blocks(number("members")?)
                * welcome_frame::WELCOME_PROOFS_BLOCK;
            let bundle = ProofBundle::from_bytes(&hex_bytes(text("bundleHex")?, "`bundleHex`")?)
                .map_err(|err| Error::invalid(format!("a `fitProofs` bundle: {err}")))?;
            let accounts = u32::try_from(number("accounts")?)
                .map_err(|_| Error::invalid("a `fitProofs` count fits 32 bits"))?;
            let bundles: Vec<ProofBundle> = (0..accounts)
                .take(welcome_frame::WELCOME_PROOFS_MAX_ACCOUNTS)
                .map(|version| {
                    let mut bundle = bundle.clone();
                    bundle.credential.version = version;
                    bundle
                })
                .collect();
            let fitted = ProofSet::from_bundles(&bundles)
                .and_then(|set| set.fitting(plaintext - 4))
                .map_err(|err| Error::invalid(format!("a `fitProofs` set: {err}")))?;
            let bytes = fitted
                .to_bytes()
                .map_err(|err| Error::invalid(format!("a `fitProofs` set: {err}")))?;
            // Sealed under a fixed key and nonce: only its length is read.
            let block = welcome_frame::seal_proofs_block_to_with_nonce(
                &[0; 32], &bytes, plaintext, &[0; 12],
            )?;
            json!({
                "plaintextLen": plaintext,
                "kept": fitted.accounts.len(),
                "setLen": bytes.len(),
                "blockLen": block.len(),
            })
        }
        "sealProofsTo" => {
            let key = hex_bytes(text("keyHex")?, "`keyHex`")?;
            let nonce = hex_bytes(text("nonceHex")?, "`nonceHex`")?;
            let set = hex_bytes(text("setHex")?, "`setHex`")?;
            let block = welcome_frame::seal_proofs_block_to_with_nonce(
                &key,
                &set,
                number("plaintextLen")?,
                &nonce,
            )?;
            json!({ "blockHex": to_hex(&block) })
        }
        "groupInfoPad" => {
            let pad =
                crate::commit_padding::group_info_pad(&crate::commit_padding::GroupInfoSizes {
                    info: number("info")?,
                    context_extensions: number("contextExtensions")?,
                    info_extensions: number("infoExtensions")?,
                    tree: number("tree")?,
                    tree_bound: number("treeBound")?,
                })?;
            let mut verdict = json!({ "body": pad.body, "info": pad.info });
            if let Some(split) = pad.split_body {
                verdict["splitBody"] = json!(split);
            }
            verdict
        }
        other => {
            let known = "constants, frame, paddedLen, unframe, sealGap, openGap, sealProofs, openProofs, proofsBlocks, fitProofs, sealProofsTo, groupInfoPad";
            return Err(Error::invalid(format!(
                "unknown welcome-frame call {other:?}; known: {known}"
            )));
        }
    };
    Ok(verdict.to_string())
}

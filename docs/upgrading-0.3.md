<!-- SPDX-License-Identifier: CC0-1.0 -->
# Upgrading from 0.2.0 to 0.3.0

**Status:** a guide for a client of your own built against the
`peachy-protocol` 0.2.0 release. **Revision:** 2, 2026-11-26. **Editor:**
Peachy Social, Inc.

This guide walks a client of your own from 0.2.0 to 0.3.0 in the order the
work is best done. It adds no rule: each step points at the section that
states it, and the [Protocol changelog](CHANGELOG.md) lists every change.
The core is `peachy-mls-core` 0.3.0 and its C ABI version is 3. A 0.2.0
reader skips most of what 0.3.0 adds as an unknown field, key or extension;
the steps below are the places where it can't.

Five things change for a client of your own:

1. [Nine core functions are removed](#1-nine-core-functions-are-removed).
2. [The core is handed the account key on every start](#2-hand-the-core-the-account-key-on-every-start),
   and every commit is stamped.
3. [The account key has a two-key form](#3-read-the-two-key-account-key)
   that 0.2.0 can't read.
4. [New proto fields and rpcs](#4-take-the-new-proto-fields-and-rpcs).
5. [A leaf update in each group announces bot support](#5-announce-bot-support-with-a-leaf-update),
   and your key packages are published again under the new build.

Start by rebuilding against C ABI version 3 and regenerating your bindings
([The C ABI contract](mls-core.md#the-c-abi-contract)). Compare
`peachy_mls_abi_version()` with your header's `PEACHY_MLS_ABI_VERSION`
before any other call, and refuse to run on a mismatch.

## 1. Nine core functions are removed

0.2.0 carried an admin veto (the steward) that was never turned on. 0.3.0
removes it, and with it these doors. Re-founding a group is now the one
recovery an admin starts ([Governing a group](mls-core.md#governing-a-group)),
and recovery steps 3 (`HELD`) and 4 (`HOLD_ENTERED`) are retired
([Group recovery](mls-core.md#group-recovery)).

| Removed in 0.3.0 | What it did | What to do instead |
|---|---|---|
| `peachy_mls_group_commit_proposed_leaves` | Committed the leaves other members proposed. | Call `peachy_mls_group_commit_proposals`. It commits every queued leave of another person, every queued Update of another member's own leaf, and every queued Add its proposer may make, and answers a Welcome when the commit adds anyone: send it to the devices `peachy_mls_group_staged_joiners` names. In a governed group only an admin's device commits proposals (`peachy_mls_group_commits_here`). |
| `peachy_mls_group_note_commit_stamp` | Handed the core the sealed stamp the server attached to a commit (`MailboxEnvelope.commit_stamp`). | Nothing. The server attaches no stamp, and `MailboxEnvelope.commit_stamp` (9) is reserved. Stamps now go the other way: the committer signs one (step 2). |
| `peachy_mls_group_take_commit_check` | Read what the commit door found checking that sealed stamp. | Nothing. Every device judges every commit against the group's sealed policy. To learn who committed a commit the door refused, call `peachy_mls_group_refused_committer` ([Bot doors](mls-core.md#bot-doors)). |
| `peachy_mls_group_judge_veto` | Judged a steward's veto frame on a commit entry. | Nothing. No commit entry carries a veto. |
| `peachy_mls_group_check_repair_notice` | Judged an admin's repair notice. | Nothing. There are no repair notices; an admin's device rewinds a wedged head ([Rewinding a wedged head](delivery.md#rewinding-a-wedged-head)). |
| `peachy_mls_group_hold` | Read the steward's hold on a group. | Read the recovery door's step instead. A governed group's copy stuck behind is answered with step 13 (`HOLD`): keep the copy, answer others from it, and ask ([Holding a copy](delivery.md#holding-a-copy)). |
| `peachy_mls_group_enter_hold` | Held a group for its steward. | Nothing. The core answers step 13 itself; nothing enters it. |
| `peachy_mls_group_release_hold` | Released that hold. | Nothing. A copy moves on from step 13 when the missing commit or an admin's rewind arrives, or when enough settled answers at the head agree. |
| `peachy_mls_group_open_fetched_commit` | Opened a sealed copy of a commit fetched from the server. | Nothing. A device that can't apply a commit follows [Group recovery](mls-core.md#group-recovery). |

`steward.json` is gone from the fixtures. Delete the calls, the code that
read their answers, and any handling of recovery steps 3 and 4.

## 2. Hand the core the account key on every start

The core derives each admin's stamp key from the account key, so it needs
the key in memory:

- Call `peachy_mls_client_set_account_key` with the held account key (32 or
  64 bytes, step 3) **after every start**, before the first commit, and again
  whenever the key you hold changes: an approval, a PIN restore. The core
  keeps it in memory only. It refuses a key of another length, and a key
  your device's credential isn't certified under.
- Without it, the stamp doors refuse, so the device can't commit in a
  governed group and its new leaves carry no stamp key
  ([The stamp keys are the leaves'](delivery.md#the-stamp-keys-are-the-leaves)).

**Stamp every commit.** After staging a commit, call
`peachy_mls_group_commit_stamp` with the bytes you are about to submit. It
answers `{"stamp","set","own"}`:

- `stamp` goes in `SubmitCommitRequest.stamp` (14); null means the handle
  takes none.
- `set` goes in `SubmitCommitRequest.stamp_set` (15) when the commit changes
  the handle's stamp set.
- `own` true means an unstamped commit of your own scope on a governed
  handle: send it with `SubmitCommitRequest.scope` (18) `COMMIT_SCOPE_OWN`
  ([Own-scope commits](delivery.md#own-scope-commits)). The server meters
  these; back off and try again on `resource_exhausted`.

A refusal with `commit_needs_admin` means this device's account is not an
admin there: propose instead, and let an admin's device commit. The whole
rule is [Commit stamps](delivery.md#commit-stamps).

## 3. Read the two-key account key

A device now holds the account key in one of two forms
([The held account key](account-store.md#the-held-account-key)):

| Form | Bytes | Store key | Identity root |
|---|---|---|---|
| Two-key | 64 | bytes 0..32 | bytes 32..64 |
| One-key | 32 | the key | the same key |

A first device, and a device that starts an account over, mints the two-key
form. So a 0.2.0 client can't link to an account a current Peachy app
founded: the box it is handed doesn't open. The box sizes are:

| Held key | Version 1 box | Version 3 box (hybrid) | 0.2.0 opens |
|---|---|---|---|
| 32 bytes | 93 bytes | 1,213 bytes | both |
| 64 bytes | 125 bytes | 1,245 bytes | neither |

To upgrade:

- Accept both forms, in boxes of all four sizes, and refuse any other length
  ([Fetching and opening the account key](identity.md#fetching-and-opening-the-account-key)).
- Split a held key with the core's `account_store_key` and
  `account_identity_root`. The store key seals the account store and derives
  the stamp keys and the registration lock's token; the identity root
  derives only the account identity key.
- Keep the store's version floor per store key
  ([The manifest](account-store.md#the-manifest)). A PIN restore keeps the
  store key under a new identity root, so the store survives and the account
  identity key changes ([Losing every device](account-store.md#losing-every-device)).

`mls/fixtures/account-store.json` and `mls/fixtures/device-link.json` pin
both forms.

## 4. Take the new proto fields and rpcs

A 0.2.0 reader skips each of these as an unknown field. Read them where your
client acts on what they say.

| Message | New fields |
|---|---|
| `SubmitCommitRequest` | `stamp` (14), `stamp_set` (15), `enroll_community_id` (16), `enroll_organization_id` (17), `scope` (18, `CommitScope`), `rewind` (19) |
| `ConversationHead` | `stamp_set_digest` (4) |
| `SendSealedResponse` | `throttled_device_ids` (6), `placement` (7, [Placement](delivery.md#placement)) |
| `MailboxEnvelope` | `report_token` (11), handed back in `ReportUserRequest.report_token` (20); `commit_stamp` (9) is reserved |
| `FetchMailboxResponse`, `AckMailboxResponse` | `acked_count`: a bot device's ack cursor, 0 for a person's |
| `RegisterDeviceRequest` | `restore_lock_token` (11) ([RegisterDevice](identity.md#registerdevice)) |
| `StartPhoneVerificationRequest` | the sign-up checks, fields 3 to 7, and the response's `check` (`SignupCheck`) ([Signing in](identity.md#signing-in)) |
| `User` | `kind` (14), `bot` (15), `organization` (20) |
| `GetMeResponse` | `feature_gates` (4), `bots_paused` (5) |
| `ProtocolFloor` | fields 5 to 7 ([The protocol floor](delivery.md#the-protocol-floor)) |
| `StateDomain` | `STATE_DOMAIN_BOTS` (23), `STATE_DOMAIN_REMOTE_CONFIG` (24) |

The new rpcs:

| Rpc | What for |
|---|---|
| `ListPeopleDevices` | The devices of people your device holds a group with, for a seat ask when it holds none of the group ([What each value authorizes](delivery.md#what-each-value-authorizes)). |
| `GetRemoteConfig` | The served flag document, handed to the core with `peachy_mls_client_adopt_remote_flags` ([Remote flags](mls-core.md#remote-flags)). |
| `GetBot` | A bot's owner, listing, status and revoked devices ([Bots](bots.md#conventions)). |
| `RedeemBotConnectCode` | A bot's own session ([Bot accounts](bots.md#bot-accounts)). |
| `ReportBotCommit` | Reporting a bot's refused commit ([The core's bot rules](bots.md#the-cores-bot-rules)). |
| `ReportUser` | Reporting an account, with the envelope's `report_token`. |

Two habits go with them: carry every key of a group's state you don't
change, and fetch a mailbox page again while `more` is set.

## 5. Announce bot support with a leaf update

A chat can seat a bot only while every leaf advertises the capability
`0xF1AB` (`peachy_bot_aware`), and a plain member writes the chat's `bot`
key only then ([The chat's bot keys](bots.md#the-chats-bot-keys)). The 0.3.0
core lists `0xF1AB` on every leaf and key package it makes, whatever your
client does with bots, while a leaf made by your 0.2.0 build keeps saying
what it said until it is replaced. So:

- **Read bot leaves before you ship the 0.3.0 build.** Once your leaves list
  `0xF1AB`, a member can seat a bot beside you. A leaf whose credential is a
  `pdc3` is a bot's (`peachy_mls_group_member_kind`). Address it as
  [Addressing bot leaves](bots.md#addressing-bot-leaves) says, and strip
  `ak` and `pk` from what you send into a chat that holds one.
- **Send one leaf update in each group** whose own leaf lacks `0xF1AB`
  (`peachy_mls_own_leaf_capability_drift` lists what your leaf is missing).
  The update is an ordinary MLS self-update commit
  (`peachy_mls_group_self_update`), stamped as step 2 says; in a governed
  group it is an own-scope commit. Send it:
  - on joining a group, 0 to 60 seconds after the Welcome is taken, at
    random; and
  - once after the first launch of your new build, spread over twelve hours
    from its first sweep of the groups by a hash of the device and the group
    (`leafUpdateDue`), so one group's members don't all commit in the same
    minute.
- **Never on open.** Opening a chat triggers neither the update nor the
  re-check, since acting on open would tell the server who opened which
  chat.
- **Re-check deferred writes.** A write of `bot` that waited for every leaf
  to advertise `0xF1AB` is re-checked when the roster or a member's leaf
  changes (`peachy_mls_group_member_supports_bot` for each position).
- **Republish your key packages under the 0.3.0 build.** A KeyPackage keeps
  the capabilities of the core that minted it, so the packages your 0.2.0
  build published list no `0xF1AB`, and the server hands them out until they
  are taken or age out. An adder's core refuses each of them into a chat
  that seats a bot, and your device is left out of it. On the first launch
  of the new build, publish a full ordinary pool with `replace_pool` set and
  a new last-resort package ([Publish](delivery.md#publish)), and keep
  replenishing from then on ([Replenish](delivery.md#replenish)).

The timings and the hash are pinned by the `leafUpdate` and `tagWrite` cases
of `mls/fixtures/formats/bot-addressing.json`. No new wire format is
involved: a 0.2.0 reader takes the commit as any self-update.

## IPR

This document is dedicated to the public domain under CC0 1.0.

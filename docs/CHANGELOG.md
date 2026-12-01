<!-- SPDX-License-Identifier: CC0-1.0 -->
# Protocol changelog

**Status:** what changed on the wire and in the core's API, newest first,
for anyone building a client of their own. **Editor:** Peachy Social, Inc.

Each entry says what changed, what is refused, and what a client of your own
must do. The rules a client most often gets wrong are collected in
[Third-party client conformance](delivery.md#third-party-client-conformance).

Which envelope versions the server takes, the next it will refuse and from
when, and the client refusals switched on are in `GetMinSupportedVersion`
with the platform `protocol`
([The protocol floor](delivery.md#the-protocol-floor)). Ask it at start-up:
that answer, not this file, is the live source.

## 2026-12-01: the flag document is resolved per account when fetched signed in

Additive; nothing is refused. Specified in
[Remote flags](mls-core.md#remote-flags).

- **`GetRemoteConfig` fetched with a session** answers the document resolved
  for that account, naming it in the new `RemoteConfig.account_id`: each
  share is already decided, and a flag turned on for that account by name is
  served with a share of everyone. Fetched without one, it answers the shared
  document as before, `account_id` empty. **Do:** fetch it signed in whenever
  you hold a session, again on sign-in, sign-out and an account switch, and
  keep a signed-in document for the account it names only. A client that
  keeps fetching without a session keeps working, and sees only the shared
  document.

## 2026-12-01: encrypted events check the head's stamp set, and asks name their keys

Encrypted events only; nothing else on the wire changed. Specified in
[Governed by its hosts](events.md#governed-by-its-hosts) and
[A governed inbox](sealed-messages.md#a-governed-inbox). Encrypted events
are on for every account since 2026-12-01 (`events.sealed`).

- **An ask sealed to the admins is version 2**: `0x02 ‖ n ‖ n × (R ‖ E ‖ w)
  ‖ c`, each slot naming the ask key `R` it is for (`ASK_SEAL_VERSION`, 2).
  Version 1 is refused. A new op of the governed inbox codec, `askFate`,
  answers `mine`, `others` or `nobody` from the slots alone. **Do:** seal
  and read asks through the codec; clear a `nobody` ask, and junk in your
  own slot, at once; leave an `others` ask for 24 hours.
- **A device checks an event's state against the head's stamp set**
  (`ConversationHead.stamp_set_digest`), as data, never authority: a
  Welcome into an event at the head's epoch whose `stk` is not that set is
  refused (`stamp_keys_invalid`), and a resync answer counts only when its
  state carries `ee` and names that set. The core's join and resync join
  doors take the set. **Do:** pass the digest you read with the head to
  every join and resync join.
- **A Welcome back into a group this device kept with no `ee`, whose state
  carries `ee`,** is refused (`event_state_invalid`). **Do:** nothing, if
  you judge Welcomes with the core.
- **No two hosts of an event share a stamp key**: a Welcome into an event
  whose admins' leaves carry the same key is refused
  (`stamp_keys_invalid`), since a leaf's key comes with no proof that its
  device holds the private half. **Do:** nothing, if you judge Welcomes
  with the core.
- **`inv` in an event's own state** is refused (`event_state_invalid`), as
  the other chat-only keys are: an invitation is a two-person group of its
  own ([The rules](events.md#the-rules), rule 3). **Do:** nothing, if you
  judge with the core.
- **A resync answer from above the head never makes a group an event's**:
  only the device's own kept state, or an answer at or below the head,
  says the group carries `ee`, and answers set aside on another answer's
  word are kept for the next pass. **Do:** nothing, if you join with the
  core.

## 2026-11-30: members are not asked before their devices send to a bot

Nothing on the wire changed, and nothing is refused that was accepted
before. A member of a chat somebody else added a bot to is told as of a
person's add, by the add's event and chat info, and asked nothing: their
devices address the seated bot from its seating on, in its calls too. The
read notice, its first-mention sheet and its call card are gone, and the
one chat that still holds a bot is a person-to-bot chat the bot founded,
until Accept or the person's first message there
([The OK in a chat the bot founded](bots.md#the-ok-in-a-chat-the-bot-founded)).
`okChats` entries for groups and `okCalls`, which revision 3 wrote, are
kept and required by nothing. **Do:** address a seated bot under
[Addressing bot leaves](bots.md#addressing-bot-leaves) alone; a bot reads a
member's frames as soon as it is seated, whether or not the member has sent
it anything.

## 2026-11-30: a bot may sit beside a leaf that doesn't read bots

Nothing refused that was accepted before, except one commit no honest
client writes; the core takes one form it refused. A group that seats a bot
need not require `peachy_bot_aware` (`0xF1AB`) of every leaf: the core
takes such a seat and a Welcome into such a group
([A leaf that doesn't read bots](bots.md#a-leaf-that-doesnt-read-bots)).
Peachy's apps write the new form only behind the `bots.beside_old_devices`
remote flag, which turns on after every served minimum carries this core,
and only beside a leaf without `0xF1AB`: a group where every leaf lists it
keeps requiring it, and once required it is never dropped. The core no
longer writes a commit that starts requiring `0xF1AB` while a leaf after it
lacks it, the bot's own included; MLS judged the bot's Add against the
context before the commit, so such a commit seated the bot and then refused
every later change of the group's state. A new door,
`groupRequiresBotAware`, says whether a group requires it.
**Do:** take a bot seat whether or not `0xF1AB` is required; never remove a
leaf because it lacks `0xF1AB`; don't add a key package without `0xF1AB` to
a group that requires it, and treat its person as pending. A core that
refuses a seat without the requirement forks itself off any group whose bot
is added beside an old device, so update before the flag turns on.

## 2026-11-29: a bot's messages reach every member of its group

Nothing refused that was accepted before; the server leaves fewer devices
out. A seated bot's roster is now every account a person's commit in the
chat names or welcomes, so the bot's sends reach the members who were there
before it, not only its adder, those who said OK to its read notice and
those who joined later ([Throttling](bots.md#throttling), "The roster").
The read notice still holds back what a member's own devices send the bot
(revision 3's read notice, since removed:
[The OK in a chat the bot founded](bots.md#the-ok-in-a-chat-the-bot-founded)). **Do:** take a seated bot's
frames under its grants whether or not this person has said OK there, as
before; a bot's `throttled_device_ids` no longer names a member who hasn't.

## 2026-11-29: encrypted events

Keys, a capability, a refusal, a proto field and two core formats added;
nothing refused that was accepted before. Specified in
[Encrypted events](events.md). The server takes an event's founding and
opens its inbox only while the remote flag `events.sealed` is on
([Switching events on](events.md#switching-events-on)), which it is for
every account since 2026-12-01.

- **A leaf capability, `0xF1B9` (`peachy_events`), of the `app` layer.**
  An app that draws events declares it; the core does not list it by
  itself. A group whose state carries `ee` requires it. **Do:** declare it
  only once your client draws an event and holds the rules below.
- **A key of the group's state, `ee`**, and a refusal,
  `event_state_invalid` (35): `ee` is written only by the founding commit,
  never removed, changed only by an admin, and only beside `acp: true`, a
  `stk`, `pol.add` and `pol.meta` of `"adm"`, and none of the chat-only
  keys (the group description `d` among them: an event's is its topic);
  in such a group only an admin adds anyone else. **Do:** judge
  commits and Welcomes with the core, or implement
  [The rules](events.md#the-rules) and replay the `judge-event-*` cases.
- **`SubmitCommitRequest.enroll_founding`**, added to the published
  proto: a handle's founding commit enrolls its stamp set with no session
  and no roster ([Commit stamps](delivery.md#commit-stamps)); an encrypted
  event's founding does. Refused with `failed_precondition` while
  `events.sealed` is off. **Do:** nothing, unless you found events.
- **A key of an invitation, `inv.ee`**: `true` on the invitation into an
  encrypted event ([Invited on Peachy](events.md#invited-on-peachy)).
  **Do:** write it when you invite somebody into a group carrying `ee`;
  notify an invitation carrying it as an event invitation.
- **A key of the hello, `rs`**: a person's answer. **Do:** keep the `rs`
  with the greatest `n` per sender; put your own in every hello you send in
  an event.
- **A key of the `receipts` self-note, `rs`**: the answers a device holds in
  an event, handed to a device of its own account that is newly in the
  event's tree, which no hello reached ([Answers](events.md#answers)).
  **Do:** send it when you see such a device; keep each entry as you keep
  a hello's `rs`.
- **A governed inbox** ([A governed inbox](sealed-messages.md#a-governed-inbox)),
  a group feature an encrypted event is the first to use: a listing's
  inbox that answers to a governed group's handle
  (`CreateHandleRequest.governed_by`), takes every call under a
  `GovernorProof` (a stamp over `"peachy governed inbox v1" ‖ inbox ‖ op`
  and the group's send key), and takes asks for the admins alone, sealed
  to their ask keys in `lk.ak` and listed in the preview's `ak`. Its link
  is `/g/#` with version byte `0x02` and the link key alone. **Do:**
  refuse version 2 where you read a group link; carry `lk.ak` through
  every state you write; use the core's governed inbox codec and doors.
- **An `ei` block in an event's preview**: the invitation
  ([The invitation](events.md#the-invitation)), padded with the rest of
  the preview to exactly 2,048 bytes sealed. **Do:** read a preview with
  no readable `ei` as no event.
- **Two format versions in the core**, both new: the governed link's
  version byte (`GOVERNED_LINK_VERSION`, 2) and an ask sealed to the
  admins' ask keys (`ASK_SEAL_VERSION`, 1; 2 since 2026-12-01, above), written and read by
  `peachy_mls_governed_inbox_codec` and opened by
  `peachy_mls_client_open_ask`. **Do:** use those doors rather than
  writing either form yourself.
- **`PublishKeyPackagesRequest.reserved_refs`**, added to the published
  proto: the refs of packages a device made for one ask each and
  publishes nowhere ([A reserved package](delivery.md#a-reserved-package)).
  The Welcome binding takes one landed Welcome naming each, and the commit
  that places it spends the ref. The ask carries that package as `kp` in
  the seat ask's JSON ([The invitation](events.md#the-invitation)).
  **Do:** reserve the ref of the KeyPackage an ask into a governed inbox
  carries before you send the ask.
- **`CreateHandleRequest.governed_by` with `events.sealed` off** is taken
  for a group that already governs an inbox, so an event moves its link on
  a removal after the flag is turned off. **Do:** nothing.

## 2026-11-28: a group may carry a description

A key added to the group's state, nothing refused that was accepted before.
`d` is the group's description: the topic's character rules with line
breaks allowed, at most 480 Unicode scalars, changed under `pol.meta` as the
name is ([The group description](sealed-messages.md#the-group-description)).
**Do:** carry `d` through every state you write; to draw it, read one that
breaks the rule as no description.

## 2026-11-27: a locked account's own device may approve a new one

Three fields added, nothing refused that was accepted before.
`VerifyPhoneRequest.wait_for_approval` asks, on an account with the
registration lock on, for a waiting login beside the challenge:
`RegistrationLockChallenge.approval_session_token` and `user`. The waiting
login may call only the rpcs a new device needs to be approved by another
of the person's devices
([Waiting for approval under the lock](identity.md#waiting-for-approval-under-the-lock)).
**Do:** nothing, unless you want your client to wait: then send the flag,
register, and pair as any new device does.

## 2026-11-26: a group link may refuse its banned people

A key added to the group's state and a block to the link's preview, doors
added, nothing refused that was accepted before. `lb` lets a banned
person's own client refuse the link's preview without the server learning
who is banned; a preview from a group with `lb` carries `b` and is padded
to 1,792 bytes ([The refusal list](sealed-messages.md#the-refusal-list)).
The core's `link_preview_with_block`, `link_ban_test` and
`group_link_bans_after_ban` write and test it. **Do:** carry `lb` through
every state you write and ignore `b` if you do not test it; to honor it,
pass every preview you write through `link_preview_with_block`.

## 2026-11-26: a publish may replace the pool, and replenishing is a MUST

Two fields added, nothing refused that was accepted before.
`PublishKeyPackagesRequest.replace_pool` deletes the device's unconsumed
ordinary packages that the call does not carry, and
`PublishKeyPackagesResponse.replaced` says the server honored it
([Publish](delivery.md#publish)). A KeyPackage advertises the capabilities
of the core that minted it, and an Add of one that lacks a capability the
group requires is refused, so a pool minted under a different set keeps the
device out of such groups until it is replaced. The server now also pokes
`STATE_DOMAIN_MLS` when a device's packages age out below `low_water` or
leave it no live last-resort package, as it does after a handout. A client
that ignores the poke is unaffected. **Do:** check the pool status on
launch and on every `STATE_DOMAIN_MLS` poke and replenish, including the
last-resort rotation ([Replenish](delivery.md#replenish)), which is now a
MUST; and when your advertised capabilities change, publish a full pool with
`replace_pool` and a new last-resort package.

## 2026-11-27: an unlisted bot answers a search for its whole handle

Nothing refused that was accepted before. Signed in, `SearchBots` and
`SearchPeople`'s `bots` now also answer an unlisted bot when the query is
exactly its handle (`@` optional, any case) and its reach admits the
caller; a prefix, a signed-out search and Featured still answer only listed
bots ([Bot accounts](bots.md#bot-accounts)). **Do:** nothing, unless your
picker keeps only `listed` bots from a search: keep any bot a search
answers.

## 2026-11-26: a published bot may be unlisted

A request field added, nothing refused that was accepted before. A bot
with `development` and `BotListing.listed` both false is UNLISTED
("Anyone with the handle"): published, reached by anyone its reach admits,
answered by handle (`GetBot` with or without a session, `GetUserByHandle`),
and never in `SearchBots`, the directory, Featured or its organization's
page ([Bot accounts](bots.md#bot-accounts)). Any person may make one with
its privacy label; `UpdateBotListingRequest.leave_development` releases a
development bot as one. Listing stays with admins of verified
organizations. **Do:** draw a bot out of development with no development
mark whatever `listed` says, and never read "not listed" as "in
development".

## 2026-11-26: an expired device's leaf is any member's to take out

A rule added to the core's group policy, a door added, nothing refused that
was accepted before. A person's leaf that lacks `peachy_bot_aware` (`0xF1AB`)
belongs to a build below the served minimum. The core's
`remove_lagging_leaves` takes such leaves out in one commit that names each
one's person in the state's new key `aw`; any member may commit it, the
person stays a member, and their seat ask is admitted while `aw` names them
([An expired device](bots.md#an-expired-device)). **Do:** read `aw` as
membership when you judge a seat ask, carry it through every state you
write, and send the commit only once every leaf you keep runs a core with
this rule.

## 2026-11-26: key transparency is described

Nothing in the core or on the wire changes, and nothing new is refused. The
key transparency log the core already verifies is now specified:
[Key transparency](transparency.md) for the protocol and
[Transparency auditing](transparency-auditing.md) for auditors. The public
proto gains what the log already used: the five sessionless rpcs
`KtDistinguished`, `KtSearch`, `KtMonitor`, `KtProof` and `KtProofUpdate`,
`RegisterDeviceRequest.want_kt_position`,
`RegisterDeviceResponse.kt_position`,
`PublishKeyPackagesRequest.transparency_proof` and `kt_proof_retry`, and
`FetchedKeyPackage.transparency_proof`. The account store's `account`
record lists `autoKeyVerification`
([account](account-store.md#account)). **Do:** nothing. A client that
wants key transparency sets the core's mode from its build and runs the
checks of [What a client checks](transparency.md#what-a-client-checks).

## 2026-11-25: the seal gate, and a stuck rule on evidence alone

Doors added to the core, none changed. Nothing on the wire changes and
nothing is refused. With the remote flag below off, the recovery driver
answers every step it answered before.

- **The seal gate.** `recovery_judge` now keeps its last reading of each
  group's head in the core's store, and `recovery_drain_complete` when the
  last complete mailbox drain began. `seal_gate(group_id, now_ms,
  mailbox_quiet)` answers from those, before a person's send is sealed:
  `GO`, `GO_UNVERIFIED`, `HOLD` or `READ_WANTED`
  ([The seal gate](mls-core.md#the-seal-gate); table
  [seal-gate.json](formats.md#seal-gatejson)). `recovery_note_as_of` gives
  the judge the head read's `as_of`, and `seal_gate_note_unmoved` carries an
  in-step reading forward after a `moved_since` read that did not list the
  group. The gate reads no head, and a head read is never made at the send.
  **Do:** nothing. A client that wants the gate calls `recovery_note_as_of`
  between the begin and the judge, and asks `seal_gate` before sealing a
  person's send.
- **A stuck rule on evidence alone.** A core handed the remote flag
  `sealed.strand_on_evidence` as on strands a copy that reads `behind` only
  when a complete mailbox drain began after the reading before it. Three
  readings over five minutes no longer do. A message sealed past the copy's
  epoch still strands it on one reading
  ([Group recovery](mls-core.md#group-recovery); tables
  `stuckBehindOnEvidence` and `sealedAhead` of
  [commit-refusal.json](formats.md#commit-refusaljson)). **Do:** nothing. A
  client that never hands the flag in keeps the rule it had.
- **The sent record, three corrections.** An in-step head reading cleans a
  record only when it began at least 120 seconds after the record's receive
  time, since a commit is stamped when its transaction begins and seen by a
  head read only once it ends. A fork rejoin first lowers the group's
  confirmed epoch to the last epoch the copy can share with the head's
  branch. And a commit's receive time is kept only when a record of the
  group sits below it ([The sent record](mls-core.md#the-sent-record)).
  **Do:** nothing.

## 2026-11-25: the core keeps a record of what a device sent

Doors added to the core, none changed. Nothing on the wire changes and
nothing is refused.

- **The sent record.** When the core seals a transcript message (hint 1) it
  keeps the frame's id and the epoch it was first sealed at, and a client can
  note the delivery service's receive times of its sends and of the commits
  it applies. From those the core judges which of the device's own messages
  were sealed behind the group's head
  ([The sent record](mls-core.md#the-sent-record); table
  [redelivery.json](formats.md#redeliveryjson)). The core re-sends nothing.
  **Do:** nothing. A client that wants the records judged calls
  `commit_time_note` with each commit's `received_at` and `sent_note_answer`
  with each send's.

## 2026-11-25: a sweep of only the heads that moved, and a commit's own time

Two fields added, none removed. Nothing is refused.

- **`FetchConversationHeadRequest.moved_since` (4) and
  `FetchConversationHeadResponse.as_of` (3).** A sweep says when it read, and
  a sweep handed that time back returns only the heads that moved since, less
  a two-minute margin
  ([FetchConversationHead](delivery.md#fetchconversationhead)). **Do:**
  nothing, unless you want cheaper head checks: then follow the four rules
  there, above all that a head absent from a delta is not proof of being in
  step.
- **`SubmitCommitResponse.received_at` (6).** The time the server took the
  commit, the same one recipients read on its envelope. **Do:** nothing.

## 2026-11-25: a bot quotes earlier messages as a person does

No field added or removed; what a bot sends changed.

- **A bot may quote an earlier message.** In its own chat `r` names any
  message it holds there, with `b: true`, not only the one it answers; in a
  group `r` names the top-level parent of the quoted message's thread, with
  `b` when it is also sent to the chat, as a person's Reply in a thread does
  ([Its own person-to-bot chat](bots.md#its-own-person-to-bot-chat)).
  **Do:** nothing new: these are ordinary reply frames, and a quote whose
  parent your device doesn't hold is drawn as any reply's is.

## 2026-11-25: a bot's answer in its own chat quotes only when it must

No field added or removed; what a bot sends changed.

- **A bot answers its own chat with a plain frame.** Its answer there has
  no `r` while the message it answers is still the newest the person sent,
  and names that message in `r` (with `b: true`) once they have sent more
  since; the bot may choose either way
  ([Its own person-to-bot chat](bots.md#its-own-person-to-bot-chat)).
  **Do:** nothing new: take a bot's frame there with or without `r`, as you
  already take its posts.

## 2026-11-25: retired devices are placed for, and never named

No field added or removed; what the server answers changed.

- **A retired device is placed for.** `SendSealed` and `SubmitCommit` place
  entries for a device marked retired like any other, and list it in
  `placement`; it drains them once it updates
  ([Retired devices](delivery.md#retired-devices)).
- **`retired_device_ids` is always empty.**
  **Do:** never remove a leaf only because its build is retired; act on
  `stale_device_ids` alone.

## 2026-11-24: recovery rules, nothing on the wire

Client behavior only; no byte two builds exchange changed.

- **A lost-mailbox head read judges a fork.** `recovery_judge` with
  `HeadReadKind::Lost`, for a copy on another branch at the head's epoch
  (whose group's envelopes open for nothing), answers `REJOIN_FORKED`
  (`BACKOFF`, `SETTLE_FIRST`, `READ_AGAIN` as for a check)
  ([A message that will not open](delivery.md#a-message-that-will-not-open)).
- **`seatAskStep` takes `landed`**, optional: whether a commit since the ask
  added the asking device. Given, it replaces the epoch comparison
  ([Rejoin with a sealed seat ask](delivery.md#rejoin-with-a-sealed-seat-ask)).
- **The asker asks again** and members answer in rank order (same
  section), and an opened conversation reads its head after ten minutes
  rather than a week
  ([A commit the server refuses](delivery.md#a-commit-the-server-refuses)).
- **The resync ladder never asks at once.** `resyncAskDue` after a failure
  waits 30 s, doubling to an hour, then 20 h (was: at once, 30 s, 5 min,
  1 h), and no ask for a group goes within 30 s of the last one that went.
  The door takes `lastSentMs` and `jitter` (thousandths, up to 250),
  both optional ([The asker](delivery.md#the-asker)).
- **`vouch_own_device_key`**, a new door (C, wasm and Swift): it puts a
  sibling on this device's approval chain from its own `ListDevices` row,
  when the row's approval verifies under a key already on the chain.
  **Do:** hand the core each live row of your own device list, after
  forgetting the removed ones, repeating while a pass adds one; otherwise a
  sibling's Welcome re-seating this device is drawn as a device that isn't
  one of the person's own
  ([What the adder checks](identity.md#what-the-adder-checks)).
- **A lane frame is owed one mark.** A client that reads the same reaction,
  edit or delete again sends no second delivered mark for it
  ([Receipts](sealed-messages.md#receipts)).

## 2026-11-22: peachy-protocol 0.3.0

The core is `peachy-mls-core` 0.3.0, and its C ABI version is 3. Unless an
item says otherwise, a 0.2.0 reader skips each addition as an unknown field,
key or extension.

### Upgrading from 0.2.0

The steps below, in order and with what to call instead of each removed
function, are walked through in
[Upgrading from 0.2.0 to 0.3.0](upgrading-0.3.md).

- **Rebuild** against C ABI version 3 and regenerate the bindings
  ([The C ABI contract](mls-core.md#the-c-abi-contract)).
- **Drop the steward** (0.2.0's admin veto, never turned on). Nine doors are
  gone: `peachy_mls_group_judge_veto`, `_note_commit_stamp`,
  `_open_fetched_commit`, `_hold`, `_enter_hold`, `_release_hold`,
  `_take_commit_check`, `_check_repair_notice` and `_commit_proposed_leaves`
  (use `_commit_proposals`). Recovery steps 3
  (`HELD`) and 4 (`HOLD_ENTERED`) are retired, and step 13 (`HOLD`) is new
  ([Group recovery](mls-core.md#group-recovery)). `steward.json` is gone,
  and `MailboxEnvelope.commit_stamp` (9) is reserved.
- **Hand the core the account key** (`set_account_key`) after every start,
  and stamp every commit as `commit_stamp` answers
  ([Commit stamps](delivery.md#commit-stamps)).
- **Read the two-key account key.** A held key is 32 bytes, or 64 in the
  two-key form (store key, then identity root); its `account_key_box` is 93
  or 1,213 bytes (hybrid) for a 32-byte key, and 125 or 1,245 for a 64-byte
  key. A 0.2.0 reader opens only the first two. The store key seals the
  store and derives the stamp keys and the lock token, the identity root
  only the account identity key; a PIN restore keeps the store key under a
  new root ([The held account key](account-store.md#the-held-account-key)).
  Accept both forms, refuse any other length, and keep the store floor per
  store key.
- **Take the new proto fields:** `SubmitCommitRequest` `stamp` (14),
  `stamp_set` (15), `enroll_community_id` (16), `enroll_organization_id`
  (17), `scope` (18, `CommitScope`) and `rewind` (19);
  `ConversationHead.stamp_set_digest` (4); `SendSealedResponse.placement`
  (7, [Placement](delivery.md#placement)) and `throttled_device_ids` (6);
  `MailboxEnvelope.report_token` (11), which a report hands back in
  `ReportUserRequest.report_token` (20); `FetchMailboxResponse` and
  `AckMailboxResponse` `acked_count`, a bot device's ack cursor that reads 0
  for a person's; `RegisterDeviceRequest.restore_lock_token` (11)
  ([RegisterDevice](identity.md#registerdevice)); the sign-up checks,
  `StartPhoneVerificationRequest` fields 3 to 7 and the response's `check`
  (`SignupCheck`); and `User.kind` (14), `User.bot` (15), `User.organization`
  (20), `GetMeResponse` `feature_gates` (4) and `bots_paused` (5), the
  `ProtocolFloor` fields 5 to 7, and `STATE_DOMAIN_BOTS` (23) and
  `STATE_DOMAIN_REMOTE_CONFIG` (24) ([Bots](bots.md)).
- **Take the new rpcs:** `ListPeopleDevices`
  ([What each value authorizes](delivery.md#what-each-value-authorizes)),
  `GetRemoteConfig` ([Remote flags](mls-core.md#remote-flags)), `GetBot`,
  `RedeemBotConnectCode`, `ReportBotCommit` and `ReportUser`.
- **Read before you list:** list a code point only once you read its form
  in every path that receives it; carry every state key you don't change;
  read `pdc3` leaves (`member_kind`); the server serves bot facts only to
  bots, browsers and Peachy's own apps at or above the bots build floor (a
  `GetBot` without a session answers for a listed bot), so another client's
  sends reach a seated bot with no read notice ([Bots](bots.md#conventions));
  fetch a mailbox page while `more` is set.
- **Announce bot support with a leaf update.** The 0.3.0 core lists
  `0xF1AB` on every leaf and key package it makes, but a leaf your 0.2.0
  build made keeps what it said until it is replaced, and a chat seats a bot
  only while every leaf lists it. Send one self-update in each group whose
  own leaf lacks it (`own_leaf_capability_drift`): 0 to 60 seconds after
  taking a Welcome, and once after your new build's first launch, spread
  over twelve hours by `leafUpdateDue`; never on open
  ([Upgrading from 0.2.0 to 0.3.0](upgrading-0.3.md#5-announce-bot-support-with-a-leaf-update)).

### What's new on the wire

- **Governed groups.** The state names the admins' stamp keys (`stk`), which
  their leaves carry (`peachy_stamp_key`); only an admin's device commits,
  under a stamp the server checks against the handle's set, and a member
  proposes ([Governing a group](mls-core.md#governing-a-group)). Every device
  of an account derives the same stamp key from the store key
  ([Key derivation domains](account-store.md#key-derivation-domains);
  `stamps.json`, `stamp/two-key-form`). A
  group is governed only from its founding; an older one is founded again
  with `prev`. A member's device commits its own renewal and its own
  account's devices unstamped (`COMMIT_SCOPE_OWN`), and the server meters
  them (`resource_exhausted`; a client backs off and tries again)
  ([Own-scope commits](delivery.md#own-scope-commits)).
- **Back in by itself.** A new or forked device joins a governed group by
  external commit after a signed resync answer (envelope kind 7), the one
  `PublicMessage` the core takes (in an envelope of kind 2), and stays
  unconfirmed until one or two people confirm it
  ([A device back in by itself](delivery.md#a-device-back-in-by-itself),
  [Resync confirmations](sealed-messages.md#resync-confirmations)). A PIN
  restore carries a restore proof; an admin's device rewinds a wedged head
  ([Rewinding a wedged head](delivery.md#rewinding-a-wedged-head)).
  Version 2 now also carries a resync answer (kind 7) and a new device's
  external commit (kind 2)
  ([The wrapped envelope](delivery.md#the-wrapped-envelope)).
- **Communities.** New state keys `xdir`, `lst`, `sh`, `wj`, `pol.post`,
  `pol.join`, `lr`, `dto`, `ra`, `dl`, and `adm`, `own` and `org` in a
  community's or organization's own group ([The value](sealed-messages.md#the-value));
  lane frames `order`, `order-done` and `guest-order`
  ([Admin orders](sealed-messages.md#admin-orders),
  [Guest orders](sealed-messages.md#guest-orders)); directory asks and
  suggestions (`dra`, `sga`, `sgc`); a link key in the URL fragment
  ([The community link's key](sealed-messages.md#the-community-links-key));
  and a listed group's own inbox
  ([A listed group's inbox](sealed-messages.md#a-listed-groups-inbox)).
- **Long forms.** `"dl": true` allows 200 `dir` entries, written only when
  every leaf lists `0xF1B7` ([A long directory](sealed-messages.md#a-long-directory)).
  A topic may be 1,000 scalars and 4,000 bytes; a 0.2.0 reader refuses the
  whole state past 500 or 1,000 ([Long topics](sealed-messages.md#long-topics)).
  `inv.dn` marks an invitation served for the whole account
  ([Invites](sealed-messages.md#invites)).
- **Bots** ([Bots](bots.md)): the `pdc3` credential; the state keys `bot`,
  `pol.bot`, `bots`, `bat`, `bap` and `rb`, under a required `0xF1AB`; the
  lane frames `bot-ask` and `bot-decline`; the account store's `bot` record
  and `account.botRequests`; and a version floor for the platform `bot`.
- **Wide trees.** Up to 10,240 leaves and 5,120 accounts, grown past 1,024
  and 256 only while every leaf and joiner lists `0xF1B0`. Past 1,024
  devices a commit may be 64 KiB plus 1.5 KiB per device and is padded, a
  Welcome 5 KiB per device; every Welcome gets 32 KiB plus 1 KiB per device
  more; a mailbox page stops at 8 MiB with `more`
  ([SubmitCommit](delivery.md#submitcommit),
  [Size-hiding padding](sealed-messages.md#size-hiding-padding)).
- **Welcomes.** The GroupInfo is padded (`peachy_welcome_pad`, and
  `peachy_welcome_pad_split`, `0xF1B8`, beside it when a pad is due at
  16,388 or 16,389 bytes; `welcome-frame.json`, `group-info-pad/*`). Key
  transparency proofs travel in Welcome frames of version 3 and 4 and in a
  frame's `kt` key, written only while key transparency is on
  ([The padded Welcome frame](delivery.md#the-padded-welcome-frame)). A
  reader of your own MUST read all four Welcome versions and `kt` before its
  leaves list `0xF1B6`, and MUST NOT list it otherwise.
- **Removal and history.** `remove_person` removes a person in one commit; a
  signed `removed` group event is kept only when the group agrees
  ([Removal](sealed-messages.md#removal)). Shares carry system rows that
  decide nothing ([System rows in history](sealed-messages.md#system-rows-in-history)).
- **Calls.** A bot's `Joined` answers a call ([Calls](bots.md#calls)); a
  stale participant's rules are written down
  ([Participant media keys](calls.md#participant-media-keys)).

### Doors and capability code points

- **Code points** ([Extensions and capabilities](mls-core.md#extensions-and-capabilities)):
  the core lists `0xF1AB`, `0xF1B0`, `0xF1B2`, `0xF1B6` and `0xF1B7`; apps
  declare `0xF1AD`, `0xF1AE`, `0xF1AF`, `0xF1B1` and `0xF1B5`; `0xF1B4` and
  `0xF1B8` are GroupInfo extensions only; `0xF1B3` is retired.
- **New doors:** governing (`commit_stamp`, `link_stamp`, `stamp_key_entry`,
  `governance_facts`, `refounding_facts`, `commits_here`, `propose_add`,
  `commit_proposals`, `commit_proposals_without`, `add_members`,
  `refused_committer`, `propose_update`, `staged_joiners`, the `resync_*`
  doors and `restore_proof`); guest orders (`guest_host`, `guest_sent`,
  `guest_sign`); members (`member_credential`, `supports`, `settled`);
  removal (`remove_person`); a second process on one store
  (`process_peer_rotation`,
  [A store two processes share](mls-core.md#a-store-two-processes-share));
  capabilities and flags (`declare_app_capabilities`,
  `advertised_capabilities`, `key_packages_support`,
  `own_leaf_capability_drift`, `adopt_remote_flags`,
  `remote_flags_evaluate`); the roots door (`roots_evaluate`); the listing
  inbox (`listing_inbox`); [Bot doors](mls-core.md#bot-doors);
  and [Key transparency doors](mls-core.md#key-transparency-doors)
  (`peachy_mls_kt_*`), off by default.

### New refusals

- **Deny codes** ([The proposal rules](mls-core.md#the-proposal-rules)): 25
  `bot_meta_needs_adder`, 26 `bot_entry_mismatch`, 28
  `bot_seated_when_disallowed`, 29 `no_admin_left`, 30 `rejoin_needs_admin`,
  32 `commit_needs_admin`, 33 `stamp_keys_invalid` and 34
  `admin_needs_stamp_key`. Codes 27 and 31 are retired.
- **A bot's resync takes back only its own device's leaf**; any other bot
  resync is refused as `external_join`. A bot on a new device comes back
  only by an add (`rosters.json`, `resync/a-bots-new-device-*`).
- **Rejection codes** ([Rejection codes](mls-core.md#rejection-codes)): 14
  `not_in_log`, only in `REQUIRE` mode; 15 `log_fault` is reserved.
- **`peachy-refusal: unstamped`** (`permission_denied`) on a refused stamp,
  enrollment or link change is final. **`peachy-welcome-refused`** names the
  devices a commit's Welcomes were refused for: rebuild once without them.
- **`merge_pending_commit` answers `SETTLE_FIRST`** for another client's
  stage on the same store. A Welcome frame of version 3 or 4 with a
  malformed proofs block is refused.
- **`resource_exhausted`** answers a request over 80 MiB, and an identified
  send marked `peachy-refusal: challenge`: back off.
- **The bot refusals**, each a `peachy-refusal` mark, are in
  [Versions and refusals](bots.md#versions-and-refusals).
- **A credential naming an uppercase actor or device id is `malformed`**, a
  `pdc1` and a `pdc3` alike ([Ids](identity.md#ids)), and **a group id
  holding `A-Z` is refused** at founding, a Welcome and a resync's external
  join ([Conventions](sealed-messages.md#conventions)). Every id Peachy's
  server and clients make is lowercase, so nothing honest changes. A 0.3.0
  core erases, at open, a group an older core stored under such an id.
  Refuse both too.

## 2026-11-19: peachy-protocol 0.2.0

The first release published in the open. An earlier one, 0.1.0
(2026-11-05), was shared while the repository was private and was never
tagged; everything in this entry is a change from it, and
[Upgrading from 0.1.0](#upgrading-from-010) lists every proto field and core
door that differs.

The core is `peachy-mls-core` 0.2.0, and its C ABI version is 2. The server
and the web client run what this entry describes. Peachy's iOS, Android and
Mac apps at their minimums are built from an earlier copy that differs in how
it settles the security-code notice
([Security code changed](identity.md#security-code-changed)). A build exempt
while in store review differs further
([Retired builds](delivery.md#retired-builds)).

### Envelopes

- **Version 3 by the epoch.** A member seals version 3 into every group it
  holds, under the keys of the epoch it seals at. Version 2 (keyed by the
  group id) is sealed only for a seat ask and a link preview, whose reader
  holds no epoch of the group. Every current reader opens versions 2 and 3,
  and nothing else ([The wrapped envelope](delivery.md#the-wrapped-envelope)).
  **Do:** the same; seal through the core's client door, which picks the
  version.
- **Version 1 is refused, and a commit is version 2 or 3.** `SendSealed`
  and `SubmitCommit` refuse a version 1 envelope (unpadded, keyed by the
  group id) with `failed_precondition`; one already in a mailbox is
  delivered, and current readers drop it unread. A commit in any other
  version, or too short to be an envelope, is `invalid_argument`. Both carry
  `peachy-refusal: envelope-retired`; `update-required` answers only a
  Peachy app below its platform's minimum.
  **Do:** stop sealing that version, and seal commits and everything else
  through `Client::seal_envelope`.
- **The clientless envelope door seals seat asks and link previews only.**
  `seal_envelope` (`peachy_mls_seal_envelope`, the free `sealEnvelope` in
  wasm) refuses every other kind with `INVALID_ARGUMENT`. A message, commit,
  typing frame or call signal sealed by the group id would open for a removed
  member or a link holder.
  **Do:** seal everything else through the client's door.
- **The client's envelope door never falls back to the group id.**
  `Client::seal_envelope` refuses a message or commit made at an epoch the
  copy no longer keeps with `STALE_COPY`, anything but a seat ask or a link
  preview from a copy no longer in the group with `NOT_A_MEMBER`, and from a
  group the client does not hold with `NO_SUCH_GROUP`. Receivers still open
  and route a version-2 envelope of kinds 1, 2, 4 and 6; what is inside
  authenticates itself.
  **Do:** on `STALE_COPY` from a seal, encrypt the message again and seal
  that; never resend the old bytes, and do not judge the head.
- **No attachment list beside the envelope.** A `SendSealed` that sets
  `sealed_attachments` (field 7, reserved) is refused with
  `invalid_argument`, and nothing of it is stored: a key named beside the
  envelope ties a sessionless send to the account that uploaded the blob.
  **Do:** name attachments only inside the envelope.

### Builds and devices

- **A retired build is refused.** A call with a session that names a Peachy
  app's build below its platform's minimum (`x-peachy-build`) is refused
  before its handler runs: `failed_precondition`, `peachy-refusal:
  update-required`, unless the operator exempts that build
  ([Retired builds](delivery.md#retired-builds)). A client that sends no such
  header is not judged.
  **Do:** send no `x-peachy-build` and no Peachy app's user agent.
- **Retired devices.** A refused login's devices are sent nothing and
  seated by nobody, and `SendSealed` and `SubmitCommit` name them in
  `retired_device_ids` ([Retired devices](delivery.md#retired-devices)).
  **Do:** act on `retired_device_ids` only through `remove_stale_leaf`, and
  forget each id ten minutes after the server last named it.
- **The protocol floor is published**
  ([The protocol floor](delivery.md#the-protocol-floor)).
  **Do:** read it at start-up, as above, and plan for the date.
- **One-way client refusals.** The same answer names checks switched on for
  good, for every client (`client_refusals`) or for the caller's account
  (`account_client_refusals`); the core enforces each name it knows once
  handed them (`Client::adopt_client_refusals`) and ignores the rest.
  **Do:** hand the core the lists at every open and after every ask, and
  read [Client refusals](#client-refusals) for what each name refuses.
- **A new login proves the device key.** A login new to an install's row
  is refused with `permission_denied` without a valid `key_proof`
  ([Taking over a row](identity.md#taking-over-a-row)).
  **Do:** send `key_proof` on every registration.
- **No device name on the server.** `RegisterDeviceRequest` field 4 (`name`)
  is reserved: the server keeps no device name and drops one an app sends.
  An app seals each device's name in the account store.
- **`ClaimSoleDevice` keeps only the caller's own device.** A kept device
  that did not register under the calling login, or a kept row that is
  neither its twin nor the same login's, is `permission_denied`. The
  identity key a claim clears is never pinned again
  ([ClaimSoleDevice](identity.md#claimsoledevice)).
  **Do:** keep the device this login registered and its twins.

### Welcomes, frames and the account key

- **Only the padded Welcome frame.** A reader refuses a raw Welcome; only
  the padded frame is taken
  ([The padded Welcome frame](delivery.md#the-padded-welcome-frame)). A
  refused frame still spends the key package it names.
  **Do:** keep the key package pool full, and take Welcomes only from the
  delivery service.
- **Signed frames only.** An unsigned typing frame is dropped
  ([Typing](delivery.md#typing)).
- **The account key travels sealed to a link key.** A new device takes the
  account key with `account_key_accept_hybrid`
  ([Pairing a device with no screen](identity.md#pairing-a-device-with-no-screen)).
- **The unvouched account-key opener is out of shipped builds.**
  `account_key_open` exists only with the `fixture` feature;
  `peachy_mls_account_key_open` answers `UNSUPPORTED` otherwise.
  **Do:** open a new device's account key with `account_key_accept_hybrid`.
- **The server-approval switch does not open a version-3 box.** Under
  `server_approval_allowed`, `account_key_accept_hybrid` still opens a
  version-1 box from any approver the server lists, but a version-3 box
  opens only from the approver key the person confirmed on the device,
  switch or not.
  **Do:** a test harness that approves a device with a version-3 box confirms
  the approver key, or seals version 1.
- **What the client door trusts.** Hand the core the trusted server keys
  narrowed by `server_keys_pinned_json`, and an `own_account_identity`
  derived on the device from the account key it holds
  ([The trusted server keys](identity.md#the-trusted-server-keys)).

### Calls

- **A signed call `Joined` binds only with a usable X-Wing key.** One whose
  `media_key_pq` fails ML-KEM-768's modulus check binds nothing, and grants
  are sealed to each participant on its own. A live frame of a signal type
  the core does not know is refused
  ([Participant media keys](calls.md#participant-media-keys)). A live frame
  is checked against the replay window as soon as its signature holds, before
  anything reads the whole tree
  ([The live lane's replay window](calls.md#the-live-lanes-replay-window)).
  A signed `Joined` or `MediaKey` without its participation mark is refused;
  every build at or above the minimum sends it, and `started_at_ms` does not
  order participations.
  **Do:** let the core fill in the `Joined`; never build one by hand.

### The core's API

- **The C ABI is version 2** (`PEACHY_MLS_ABI_VERSION`, returned by
  `peachy_mls_abi_version()`;
  [The C ABI contract](mls-core.md#the-c-abi-contract)).
  The Swift package reads it as `MLSClient.abiVersion` (`abiMatches`
  compares it with its header).
  **Do:** generate every struct and binding from the header, and refuse to
  run when the library's ABI version differs from your header's.
- **One door per mailbox entry.** `process_mailbox_entry`
  (`peachy_mls_group_process_mailbox_entry`, `processMailboxEntry` in wasm
  and Swift) takes the
  mailbox kind with the envelope kind and refuses a commit outside a commit
  entry; `envelope_door` answers the table
  ([MailboxKind](delivery.md#mailboxkind)).
  `peachy_mls_group_process_door` is deprecated, and stays unchanged until
  the ABI version is raised.
  **Do:** route every entry through `process_mailbox_entry`, never by the
  envelope kind alone.
- **One door that judges and removes a server-named leaf.**
  `remove_stale_leaf` (`peachy_mls_group_remove_stale_leaf`, `removeStaleLeaf`)
  stages a removal only where `stale_leaf_removable` allows one, never of
  this device's own leaf.
  **Do:** act on `stale_device_ids` and `retired_device_ids` only through it.
- **Group recovery is in the core.** `recovery_begin`, `recovery_judge`,
  `recovery_read_due` and `recovery_drain_complete`
  (`peachy_mls_group_recovery_begin` and the rest; `recoveryBegin` and the
  rest in wasm and Swift) decide when a copy behind or forked
  forgets the group and asks back in, comparing the head's verifier as well
  as its epoch ([Group recovery](mls-core.md#group-recovery)).
  **Do:** read the head when the core asks, judge it there, and send a seat
  ask on every `REJOIN_*` step.
- **A message sealed past the copy is `STALE_COPY`.** A message or commit
  framed at an epoch past this copy's is `PEACHY_MLS_ERR_STALE_COPY` (23).
  Nothing moved.
  **Do:** treat it as a message that will not open, and judge the head with
  `SEALED_AHEAD`; never rejoin on it alone. From the client's envelope door
  it means what Envelopes above says.
- **A store in the clear is its own error.** A store opened under a key
  that turns out to be plain SQLite is `PEACHY_MLS_ERR_PLAINTEXT_STORE` (21),
  left untouched; `peachy_mls_store_encrypt_in_place` encrypts it, and
  `peachy_mls_client_open_existing` refuses a path with no store
  ([Backends](mls-core.md#backends)).
  **Do:** encrypt, keep the key apart from the store, and never delete a
  store to start over.
- **A store others can write is refused** with
  `PEACHY_MLS_ERR_INSECURE_STORE` (22) when the store or its `-wal`, `-shm`
  or `-journal` is writable by group or others, or is a symbolic link
  (judged on Unix only; [Backends](mls-core.md#backends)).
  **Do:** `chmod go-w` the files, move a store that is itself a link onto
  the file it names, never adopt the file a `-wal`, `-shm` or `-journal`
  link names, and open again; never delete the store.
- **The bundled SQLite trusts a `-wal` file beside the store.** SQLite before
  3.54 (RUSTSEC-2026-0459) can hand back stale memory when it opens a
  database beside a crafted `-wal` file. The bundled SQLCipher carries such
  a SQLite, so the core's dependency check carries an exception for it.
  **Do:** keep the store and its `-wal` in storage only this client can
  write ([Third-party client conformance](delivery.md#third-party-client-conformance)).
- **Named held fates.** `peachy_mls_held_disposition` writes
  `PEACHY_MLS_HELD_ORDINARY`, `PEACHY_MLS_HELD_FORMER_MEMBER` or
  `PEACHY_MLS_HELD_ORPHAN`.
  **Do:** read any other value as a former member's.

### Upgrading from 0.1.0

Every behavior above is new since 0.1.0. These are the differences in the
published proto (`proto/peachy/v1/`) and the core's doors, field by field.
Regenerate every binding from the new proto and header.

**Removed or reserved in the proto.** A 0.1.0 client that still sets one of
these gets the answer given.

- **`GetUserByHandleRequest.handle` (1) is reserved.** The server matches
  `handle_hash` (2) alone, so a lookup that sends only `handle` answers
  `not_found`, as an unknown handle does. This breaks a 0.1.0 client that
  looks people up by the plain handle, and the server makes no exception
  for it: taking the handle in the clear again would hand the server every
  name a person looks up.
  **Do:** send `handle_hash`, SHA-256 of `"peachy username v1:"` and the
  normalized handle ([Handles](profiles.md#handles)).
- **`SendSealedRequest.sealed_attachments` (7) is reserved**, and the
  `SealedAttachment` message is gone. A send that sets it is
  `invalid_argument` (Envelopes, above).
- **`RegisterDeviceRequest.name` (4) is reserved**; the server drops one a
  client sends (Builds and devices, above).
- **`Device.name` (5) is reserved**: no answer carries a device name.
- **`Session.attending` (7) is reserved**: a session no longer says whether
  the person is at the device.

**Added to the proto.**

- **`GetMinSupportedVersionResponse`**: `available_version` (2), the newest
  installable build of an app platform, empty for `protocol`;
  `server_time` (3); `protocol` (4), a new `ProtocolFloor` with
  `envelope_versions`, `next_refused_envelope_version`, `next_refused_at`
  and `client_refusals`; and `account_client_refusals` (5)
  ([The protocol floor](delivery.md#the-protocol-floor)).
- **`SendSealedResponse.retired_device_ids` (5)** and
  **`SubmitCommitResponse.retired_device_ids` (5)**
  ([Retired devices](delivery.md#retired-devices)).
- **The mailbox on the stream**: `StreamEventsRequest.mailbox_device_id`
  (2), and `StreamEventsResponse.mailbox` (19, a `FetchMailboxResponse`)
  ([The mailbox on the stream](delivery.md#the-mailbox-on-the-stream)).
- **`BeatStream`**, with `BeatStreamRequest`, `BeatStreamResponse`, and the
  beat it sends, `StreamEventsResponse.beat` (20, a `StreamBeat`)
  ([A network change](delivery.md#a-network-change)).
- **`FetchVerifierAt`**, with `FetchVerifierAtRequest` and
  `FetchVerifierAtResponse` ([FetchVerifierAt](delivery.md#fetchverifierat)).
- **`CreateSealedMetaUpload`**, with `CreateSealedMetaUploadRequest`,
  answered with `CreateUploadResponse` ([Upload](delivery.md#upload)).
- **`GetCallTokenKeys` and `IssueCallTokens`**, with their requests and
  responses, `CallTokenKey` and the enum `CallTokenPurpose` (`JOIN`,
  `LINK_CREATE`, `GROUP_PHOTO`) ([Upload](delivery.md#upload)).
- **`VerifyPhoneRequest.event_rsvp` (5)**: set only by Peachy's web event
  page, which shows the event-texts disclosure. **Do:** leave it unset.

Nothing else in the proto changed: no field was renumbered or retyped, and
no rpc was removed.

**The core's doors.**

- **Removed**: `peachy_mls_account_key_accept` and
  `peachy_mls_account_key_seal_linked` (the version-2 account-key box; use
  `account_key_accept_hybrid` and `account_key_seal_hybrid`),
  `peachy_mls_note_seal` and `peachy_mls_note_open` (the unsigned self-note;
  use `note_seal_signed`, and `note_sender` then `note_open_signed`), and
  `peachy_mls_resend_requires_commitment`.
- **Added**: `peachy_mls_abi_version`, `peachy_mls_client_adopt_refusals`,
  `peachy_mls_client_open_existing`, `peachy_mls_envelope_door`,
  `peachy_mls_group_process_mailbox_entry`,
  `peachy_mls_group_remove_stale_leaf`, `peachy_mls_store_encrypt_in_place`,
  and the recovery doors `peachy_mls_group_recovery_begin`,
  `peachy_mls_group_recovery_judge`, `peachy_mls_group_recovery_read_due`
  and `peachy_mls_recovery_drain_complete` (The core's API, above).
- **Envelopes**: 0.1.0 sealed version 1 wherever it held no epoch secret;
  0.2.0 seals version 2 there, and the server refuses version 1
  (Envelopes, above). A 0.1.0 client cannot send a seat ask, a link preview
  or anything else it sealed by the group id until it upgrades.

## Client refusals

The names `client_refusals` can carry, and what each refuses. Whether a
name is on now is in the live answer (`GetMinSupportedVersion`), not here.

| Name | What it refuses | Who enforces it |
|---|---|---|
| `signed_revocations` | Removing a person's leaf the server named without the account's signed revocation or a lapsed credential: `stale_leaf_removable` and `remove_stale_leaf` keep a sibling leaf. | the core |
| `own_seat_check` | Seating a device of one's own account whose approval does not verify under a key this device already trusts (`check_own_device_approval`). | each app |

## IPR

This document is dedicated to the public domain under CC0 1.0.

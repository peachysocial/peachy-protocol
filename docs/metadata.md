<!-- SPDX-License-Identifier: CC0-1.0 -->
# Metadata

**Status:** describes the protocol as implemented by the `peachy-protocol`
0.3.0 release. **Revision:** 5, 2026-11-29. **Editor:** Peachy Social, Inc.

What the Peachy server holds about private conversations (every DM and
private group, all end-to-end encrypted with MLS), for how long, and what it
never holds. "The server" is its operator and anyone who obtains its data.
Every push about a private conversation is the same payload.

## The floor

| What the server holds | For how long |
|---|---|
| The account's phone number; its handle, name, photo, cover, profile link and About you in plaintext, with the photos' uncropped originals and crops, and a public name if it chose one ([What stays public](profiles.md#what-stays-public)); its sealed profile and the sealed photos it names; and when it was created | While the account exists. A deleted account leaves a tombstone holding its id, a public id, when it was created, a sync revision, and any moderation restriction placed on it |
| Each session's start time, its app family (such as "Chrome (macOS)"), its push token, and the last day it was used | While the session exists |
| The last day the account was used in the foreground | While the account exists |
| Each device's platform, install id, public key and KeyPackage pool size, when it was added, the day it was last used, and whether its build is below its platform's minimum; for a removed device, when, and the account's signed revocation. No device name | While the account exists |
| Every credential issued to each device: the device key and account key it vouches for, the day it was issued, when it expires, and the day it was revoked | While the account exists |
| For each approved device, which device approved it, when, and the approval's signature; and the account-key box sealed to it and the approver's sealed list of signed-out keys sent with it, also after they are fetched | While the account exists; the boxes until the device is removed or the store is wiped |
| A handed-out KeyPackage, with when it was handed out; the day of a device's latest one | About ten minutes; the day, 30 days |
| After a handed-out KeyPackage is deleted: SHA-256 of its device id and its ref, with the hour ([A Welcome names a package its device published](delivery.md#a-welcome-names-a-package-its-device-published)) | One to two hours |
| A hash of each account's access key ([Access keys](delivery.md#access-keys)) | While the account exists |
| The account's identity key, public, and the day it was set ([The account identity key](identity.md#the-account-identity-key)) | While the account exists, until [ClaimSoleDevice](identity.md#claimsoledevice) or a PIN restore ([Who may certify](identity.md#who-may-certify)) replaces it |
| Each identity key the account moved off, public, and the day it was retired, so it is never pinned again | While the account exists |
| If the person set a PIN: the registration lock's salt and a hash of a token derived from the store key, whether the lock is on, the PIN vault's public key, the day's wrong tries and when they began, the day the PIN was set, the last day any of the account's logins made a request ([UnlockRegistration](identity.md#unlockregistration)), each unlock ticket, how many times a PIN has been set, and when a login without the account key asked the vault for it or unlocked the lock with it | Until the PIN is turned off or ClaimSoleDevice, while the account exists; a ticket until it is used or the next sign-in replaces it; the count while the account exists; the login's time until it ends or a restore completes |
| For an account that set a PIN and was deleted or started over ([ClaimSoleDevice](identity.md#claimsoledevice)), the ask that the PIN vault drop its backup: the account's id, when the ask was queued, how many times it was tried, and when it is next due | Until the vault confirms it, at most 30 days |
| Each conversation's opaque handle, its epoch, the hour of its last commit, and its send-key verifier at each of its last 4096 epochs, each marked own-scope or not ([The verifier log](#the-verifier-log)) | While the handle exists |
| A governed group's stamp set: one public key per admin ([Commit stamps](#commit-stamps)) | While the handle exists |
| The account that opened a handle signed in, to claim it as a community's group ([Commit stamps](#commit-stamps)) | Until the handle's first commit |
| For each community: its name, photo and link page; its roster, with each member's role, when they joined and left, whether by its link and who approved them; its join requests with the note each asker writes, bans and invites, with who decided, banned or invited; the bots its admins say read its Chat; the organization that owns it; and the communities it shares groups with (never which groups) and its share offers, with who offered and accepted. For each organization: its owner, admins, accounts and grants, who follows its accounts, its admin invites and ownership offers with who made and answered each, and a log of their acts | While the community or organization exists; a closed join request 30 days; an invite or a share offer 30 days after it was sent; a share until it ends; an answered or canceled admin invite 30 days; a follow until it ends; the log a year |
| An undelivered envelope: ciphertext, its recipient accounts and devices, the receive time to the second, and one urgent bit | Until every device it is for collects it, or 30 days |
| An encrypted attachment, padded, under an opaque key | 30 days after upload |
| An encrypted group photo under an opaque key, with the hash of its delete token and, until a commit names it, when it was uploaded | Until a member deletes it, or 7 days after upload if no commit names it |
| For each anonymous token spent (a group photo's upload, a call or a call link): a hash of it beside its key's expiry; no account, and not when it was spent | Until its key expires (at most two weeks), then the next sweep (at most hourly, on a key fetch) |
| A group call's id under the conversation's handle and when it was created, and per join a random id, the hash of its secret, its media-server session, the tracks it published and the tracks it pulled from each other join, the epoch it last proved, and when it joined, was last heard from, was last given relays, and left; no account | While the call runs, and up to about an hour after |
| A call link ([Calls](calls.md#call-links-on-participant-keys)): an id derived from its secret, the admin's public key, the approval switch, its sealed name and approvals, hashes of approved devices' passes, and when it was made, expires and was deleted; per call, when it was opened and founded, its asks (sealed, each with the hash of the asker's secret, its outcome, when it was made and last polled, the Welcome that seated it and, on the admin's own ask, its signed join, which shows which joiner is the admin), its commits and signals in order, each with its epoch and time and a commit with the verifier of the epoch it makes, the first epoch's verifier, and the link state's revision and signature; no account | The link 90 days after it was made or last started a call, its row up to 90 days more (90 days once deleted); a call's asks and commits while the call runs, and up to about an hour after; its in-call signals two minutes, and a call's last ones up to about an hour |
| The sealed account store: record ids, padded sizes and the version | While the account exists |
| For each person recently seated, or whose KeyPackages were recently fetched: what is left of each allowance, its bucket ([Welcomes are metered per person](delivery.md#welcomes-are-metered-per-person)) or fetch door, and when it was last spent, to the millisecond; no committer ([The verifier log](#the-verifier-log)) | Until the allowance refills, at most about two hours |
| For each account recently issued anonymous tokens: what is left of each purpose's daily allowance, and when it was last spent | About a day after the last issue |
| Each block a person applies across Peachy, of a person or an organization: who blocked whom, and when | Until it is undone or the blocker's account is deleted; a block of a person also ends when that person's account is deleted |
| A report a person files about someone, a message request's Report spam included: who reported whom, when, the reason, and, only if the reporter chose to include them, the reported message's words as their device showed them; no conversation or message id | Until it is ruled on, and 90 days after; kept if either account is deleted |
| For an install woken because it sat idle (with an urgent envelope waiting, or for 60 days or more), the person's local day it was last woken | Two days |
| At sign-in, the asking IP address beside the phone number; and, in rate buckets, the address alone, and the number alone (two buckets), each with the time of its last sign-in step | While the code is live, and an hour after a wrong code; the buckets up to about 70 minutes after any sign-in |
| A log of requests and server events, with no address | 14 days |
| That one account first reached another, by an identified send or a signed-in commit that seated them: one mark per pair, an HMAC of the two accounts under a server key | 30 days |
| An HMAC of each report token handed out; the token itself rides beside its envelope | The HMAC 30 days or until spent; the token until the device collects it |
| How many new people an account reached today, each under a key held only in memory for that day | Two days |
| An HMAC of the phone number of each new account | 30 days |
| Per account: a report hold and its last challenge pass | While the account exists; a hold until its reports are ruled on |
| An open challenge offer | 12 hours |
| Hourly message counts, and daily usage counts the apps send without a session, across all accounts and with no account, device or conversation | 180 days |

What it sees while it serves a request:

- **Who a send is for**: every device a send names, and at each commit every
  device in the tree and each device a Welcome seats.
- **Sizes**: envelopes are padded to at least 512 bytes and then a bucket,
  commits (all but a resync's external commit) to the tree's shape, and a
  Welcome as in
  [The padded Welcome frame](delivery.md#the-padded-welcome-frame). A
  version 3 or 4 Welcome shows in its clear magic that it carries proofs,
  whose block's length follows the member count alone.
- **Time and address** of every request, and when an account checks its
  conversations.
- **Sign-up checks**: before texting a code, the push token an app sends
  to receive a silent challenge, used once and kept only as a hash for its
  meter; failing that (and always on the web), a captcha, also used for a
  send challenge, whose provider sees the device's IP address.
- **Requests made with a session** name their account: a send or commit
  naming somebody whose access key the sender lacks (a founding with somebody
  new, for one), an identified KeyPackage fetch, an attachment upload, and a
  profile read (which the apps make when a DM opens).
- **A 1:1 call's answer** shows whether the callee accepted the caller's
  message request, or blocked them.

## What the server never holds

These hold for every person's conversations but three kinds. In a
conversation with a bot the server also sees what [Bots](#bots) lists, its
roster included. In a community's own group and an organization's group, the
server also holds the roster and roles of the community or organization (the
floor). In the demo conversations of Peachy's store-review login,
whose other members are devices the server runs, it holds what any member
holds, and those accounts' keys and stores
([Security considerations](identity.md#security-considerations)).

- **G1. A conversation's name.** Its name, topic, photo, admins and policy
  are the group's own state, sealed in MLS.
- **G2. What a message is.** Ids, reply targets, and whether an envelope is a
  message, reaction, receipt, edit or delete. The urgent bit says only
  whether a person acted ([The urgent bit](delivery.md#the-urgent-bit)).
- **G4. Settings.** The account store is sealed record by record, type
  included, under an account key the server never holds (the store-review
  accounts excepted, above; [The model](account-store.md#the-model)). That
  covers the names a person gives contacts and devices.
- **G5. Choices.** Mutes, hidden chats, accepted requests and blocks are store
  records applied on the device. A block mints a new access key; the server
  sees the change, and why only when a report goes with it (Block and report
  spam files one). A block a person also applies across Peachy, and a
  report, are held by the server (the floor).
- **G6. History.** An envelope is deleted once collected
  ([Retention](delivery.md#retention)).
- **G7. Who sends.** A message to other people whose access keys the sender
  holds carries no session ([Access keys](delivery.md#access-keys)).
- **G8. Member lists.** A conversation's group id never reaches the server;
  members' devices enforce roles and policy. A commit made with a session
  names the committer's account. While a commit or a Welcome waits in a
  mailbox, what the server keeps can tie its conversation to the devices it
  waits for ([The verifier log](#the-verifier-log)). A governed group's
  stamp set shows
  how many admins it has and which admin's key made each commit; a
  signed-in commit, the founding always, names that key's admin
  ([Commit stamps](#commit-stamps)).
- **G10. Which conversation a package is for.** A KeyPackage fetch names no
  conversation.
- **G11. Attachment keys.** A key travels only inside the sealed message, and
  no record ties a stored attachment to its uploader
  ([Sealed media](delivery.md#sealed-media)).

## Encrypted handshakes

Every commit and proposal but a resync's external commit is an MLS
`PrivateMessage`, and no `GroupInfo` is published.
Each envelope is wrapped so that its group id, epoch and framing are
ciphertext ([The wrapped envelope](delivery.md#the-wrapped-envelope)).

## The verifier log

For every handle the server keeps the verifier at each of its last 4096
epochs, so it shows how many commits a handle took. Each row marks whether
its commit was own-scope
([Rewinding a wedged head](delivery.md#rewinding-a-wedged-head)), which on a
governed handle shows which commits a member made alone and which an admin
stamped.

A commit's head and log rows and its mailbox entries are written in one
database transaction, and the head holds the hour of its last commit, not
the second. About once an hour the server rewrites, unchanged, every head
that moved and each new log row. While a commit or a Welcome waits in a
mailbox, the server's data can tie the conversation's handle to the devices
it waits for and their accounts.

`FetchVerifierAt` is sessionless ([FetchVerifierAt](delivery.md#fetchverifierat)).

## Admin orders and listings

An admin's order and its `order-done` are ordinary sealed sends to the
community's own group. The commit that carries an order out follows within
seconds in the target group, and a listing's inbox changes with its group's
commits, so timing can link a community's group to a group it owns and a
listing's handle to its community. The server holds a hash of a listing's
reader key, never the key.

## Commit stamps

A group a community or an organization governs holds a stamp set on its
handle: one Ed25519 public key per admin, derived from that admin's account
key and the group id ([Commit stamps](delivery.md#commit-stamps)). One
admin's keys in two groups are unrelated. The server learns:

- **That a group is governed, and how many admins it has**, and when and by
  how many a commit changes the set.
- **Which admin made each commit**, link change and listing change: the key
  is the admin's, not a device's, so it links all of one admin's changes in
  that group across their devices, one restored from the PIN included,
  while they are an admin. With request
  times and addresses, that can single an admin out.
- **Who founded it, for which community or organization.** The founding
  commit that takes a set goes signed in and names it
  (`enroll_community_id`, `enroll_organization_id`), tying a room's handle
  to its community and founder, and the founder to their stamp key. The
  server does not keep the community beside the handle.
- **Who opened a community's own group.** That handle is opened signed in
  and claimed by the community before its founding, so the server holds the
  community's group handle, and who opened it until its first commit. Every
  other handle is opened without a session.

An encrypted event is governed too, by its hosts, and enrolls its set
with no session and no community or organization named
([Encrypted events](#encrypted-events)).

Group state, its name included, stays sealed. A group that is none of
these holds no set and shows none of this.

## Bots

A conversation that seats a bot, and a person's own chat with a bot, add
what [What the server learns](bots.md#what-the-server-learns) lists in full.
In short:

| What | Detail |
|---|---|
| Bot sends | each send a bot's session carries names the bot, the handle and the time; the conversations a bot's device is in, and who added it, kept 30 days after anyone's last send or commit there that names it, or until a commit leaves it out |
| The roster | for each conversation that seats a bot, the accounts the bot may reach there, with the hashed handle, kept with the seat; the OK in a chat a bot founded is a signed-in commit, showing who accepted which bot's chat, and when |
| Who starts with which bot | kept with the seat (Bot sends) |
| Reach and testers | the people a bot's owner lets reach it and a development bot's testers, and each attempt at first contact from outside a bot's reach |
| Person-to-bot chats | which devices hold one, and how often each person writes to each bot |
| Bot commits | for 24 hours, the accounts each of a bot's commits was addressed to, with the conversation's handle (hashed) and epoch, so a commit report can be checked; who reports a bot's commits, kept 30 days |
| The hourly batch | a device's refresh of the bots it knows names every one, including bots seated in its chats |
| Calls | which calls a bot joins and starts, when and for how long, and whether a member removed it: its participant names the bot and its session until the call ends |
| Handle hashes | handles kept for the seat cap and with commit reports are hashed, which hides nothing from the server that routes on them; kept 30 days and with the report |

It never reads a person's bot settings, what was shared with a bot, a bot's
grants, a community's bot approvals (`bap`) and the asks for them, or a chat's
bot settings other than the bots a community's admins say read its Chat (the
floor). It learns when a group or invitation holding a bot opens, or a bot is
picked in the @ picker, only as
[What the server learns](bots.md#what-the-server-learns) says. It never sees
the first word of a sealed message.

A client few people run gets little from the anonymous door. A bot or other
daemon is told apart from the apps by its user agent, its TLS and HTTP/2
fingerprint and the build header it does not send, usually calls from one
fixed address for both its sessionless and identified calls, and often
sends after public events. Its sealed sends are
linkable to it, and should be treated as identified.

## Encrypted events

An encrypted event ([Encrypted events](events.md)) is a governed private
group with a listing's inbox for its link. The server never receives its
title, time, place, description, cover in the clear, guest list, answers or
any count of who is going. It does know which handles are events: this
section lists everything it holds and sees, and what it could work out.

What the server holds for one, each a row it already holds for some
private group, except the reserved ref, which only an event's ask makes:

| What | For how long |
|---|---|
| The conversation's opaque handle, its epoch, the hour of its last commit, and its verifier log, so how many commits it took | While the handle exists |
| The hosts' stamp set: one public key per host ([Commit stamps](#commit-stamps)). It shows that the group is governed, how many hosts it has, when that number changes, and which host's key made each commit | While the handle exists |
| An undelivered envelope: ciphertext, the accounts and devices it waits for, the receive time, one urgent bit | Until collected, or 30 days |
| The cover photo, as an encrypted group photo under an opaque key. No row ties the object to a handle | Until a host deletes it |
| The link's inbox, a handle of its own: SHA-256 of the key a link holder presents (derived from the link's key, which the server never receives) and of its reader key, whether it is closed and when, the sealed invitation, always 2,048 bytes, and THE EVENT'S HANDLE it answers to ([A governed inbox](sealed-messages.md#a-governed-inbox)). It takes its opening, a new invitation, a close, a fetch of the asks and an acknowledgement only under a host's proof (a stamp by a key of that handle's set at its current epoch, beside the event's current send key), so it shows which host's key made each change, as a commit does. The inbox holds no keys of its own | The invitation until the inbox is closed; the rest is never deleted |
| Each ask to come: sealed to the hosts' ask keys and then under the link's listing id, with its arrival time, its padded size (up to 16 KiB; an ask that carries a KeyPackage of its own is about 5) and the hash of the asker's cancel token | Until acknowledged, canceled or 30 days old |
| The ref of the KeyPackage each ask carries, which the asker's device reserves before asking ([A reserved package](delivery.md#a-reserved-package)): the device, the ref and the hour | Until a Welcome that lands names it, or 7 days; at most 16 per device |
| A sealed record in the account store of each person who said yes (the event's `chat` record, `accepted`, [Record values](account-store.md#record-values)): a record like any other, so only that the account's store changed, and when | Until Leave, Decline or a removal takes the yes back |

ONE STORED ROW TIES THE INBOX TO THE EVENT: the inbox names the event's
handle it answers to, so the server checks each call against the hosts as
the event's handle holds them, the way it checks a governed group's link.
Neither handle is tied to an account, except by an undelivered envelope's
recipients. Timing ties the two as well (below), so the stored row adds a
tie the server could already make, not a new one.

Seating a guest also takes one of their KeyPackages and spends the
per-person Welcome allowance, as any seat does (the floor).
The server's own test suite runs an event from founding to a changed
address and searches every row of every table for its title, description,
place, a guest's note and its group id, finding none; it pins the tables
that change, so a table that starts changing fails until it is listed here.

What it sees while it serves a request, and what follows from it:

- **Who a send is for, so how many people are in the event.** Every send
  into the event names its recipient devices, and a commit names every
  device in the tree. While serving one the server sees the devices, and
  through them the accounts, of everyone in the event's group: its hosts,
  and everyone invited, admitted or who answered anything. This is
  [G8](#what-the-server-never-holds), a private chat's member list in
  motion. It does not show who is going: an answer is a sealed send like
  any other ([G2](#what-the-server-never-holds)), and a person who declined
  is still a recipient. But where hosts approve each guest, most people in
  the group are people who asked to come, so the group's size is close to
  the number going.
- **The host.** Commits come under a host's stamp key, a founding that
  seats the host's other devices is made with the host's session, and a host's
  devices are the ones that fetch and clear the inbox.
- **Which handles are events, and which inboxes.** A founding with no
  roster (`enroll_founding`) is only ever an event's, so it says so,
  and the handle keeps it. An inbox whose
  invitation is exactly 2,048 bytes is an event's: that size alone marks
  it, since an ordinary group link's preview is smaller.
- **Answers, by timing and size.** A person's answer is a hello sent when
  they tap, outside the two occasions a hello is otherwise owed, and a
  hello carrying an answer and a note is longer than one without, within
  the padding buckets ([Sizes](#the-floor)). So the server can tell that
  somebody answered and when, never what.
- **Inbox and group, tied by time.** The founding commit and the opening
  of the inbox arrive moments apart from one address. A host's device fetches the inbox and
  commits a seat in the group moments apart, and publishes a new
  invitation after each of its commits. A host's device fetches each
  event's inbox in a call of its own, one after another from one address,
  which still shows that those inboxes share a host.
- **A yes, by timing.** Founding, Accept, an ask that was answered, an
  accepted invitation, Leave, Decline and a removal each write the
  person's account store, under their session. A store write moments after
  an event's founding commit or a seat suggests that account founded or
  accepted that event; the record never says which.
- **An asker and the inbox.** An ask is sent with no session, but the
  asker's device then polls that ask's status from the same address, and
  an ask that follows a sign-up from that address within moments can be
  tied to the new account. The Welcome that seats them then ties that
  account to the event's handle.
- **The cover ties a link holder to the event.** The commit that sets
  the cover names its object key in the clear, in the same request as the
  event's handle. The invitation carries the group photo's own pointer,
  as a group link's preview does, so a link holder's device fetches that
  object by that key right after reading the inbox. A server that
  watched both requests ties each link holder's address to the event's
  handle. The inbox itself is tied to the event at rest anyway: it
  answers to the event's handle.
- **The link page.** A browser opening an event's link requests the same
  page as for a group link; the fragment never reaches the server.
- **Removals.** A removal is three or four commits in a row, and with it a
  new inbox opens while the old one closes. A ban moves the link the same
  way. A host's demotion, stepping down or leave, and a guest's leave,
  move nothing.
- **A guest's own devices.** A guest's device commits its own leaf's
  renewal and its person's new device itself, unstamped and marked
  own-scope, as a member of any governed group does
  ([Own-scope commits](delivery.md#own-scope-commits)). The verifier log
  marks those commits, so the server learns which commits on the handle
  were made under no host's key, and, for one sent signed in, the
  guest's account.
- **A person's new device is handed the answers.** When a commit seats
  another device of an account already in the event, a device of that
  account sends it every answer it holds there in self-notes, one to one,
  moments after the commit ([Answers](events.md#answers)). Each note is
  padded to 16,384 bytes, about 90 answers, so the server learns that the
  account has a new device in that event and how many such notes it took,
  not how many people answered.
- **Notifications fetch nothing.** Of the devices that drain one note,
  only those its `to` names notify. None of them fetches the sender's
  photo to do it ([Notifications](events.md#notifications)), so nothing
  served after the drain tells the notified devices apart.
- **Add to Calendar.** The entry a device writes names no group: its UID is
  a random id kept on the device, and it carries no link to the event
  ([What an event never does](events.md#what-an-event-never-does)). A
  calendar service holding it learns the title, time and place, by the
  person's own tap.

### A server handed the link

A reader checks no host's signature on the invitation
([The invitation](events.md#the-invitation)), so the server, once anybody
hands it an event's link, can serve an invitation the hosts never wrote,
read the asks that follow and seat their senders in a lookalike, as it can
for a private group's link preview. A joiner draws the event only from the
group's own state, so the lookalike holds nothing of the real event.

A Welcome that answers an ask is built from the KeyPackage the ask
carried, which its device never published. The server binds every Welcome
to a package it handed out or a ref its device reserved, so such a Welcome
binds through a reserved ref
([A reserved package](delivery.md#a-reserved-package)), and the server
learns that a device reserved a ref, in which hour, and that a Welcome
later named it.

## Key transparency

The key transparency log ([Key transparency](transparency.md)) holds, for
every account, its account identity key and its certified devices' ids,
keys and account certificates at each version, and who holds each handle
and each phone number's blind index (never the number), for as long as the
log runs: it never removes an entry. Its sessionless rpcs show the server
which address asked about which account, as [What the server
learns](transparency.md#what-the-server-learns) says.

## IPR

This document is dedicated to the public domain under CC0 1.0.

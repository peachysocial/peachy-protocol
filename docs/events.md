<!-- SPDX-License-Identifier: CC0-1.0 -->
# Encrypted events

**Status:** describes the protocol as implemented by the `mls/` core of
this repository. Encrypted events are on for every account since
2026-12-01 (the remote flag `events.sealed`,
[Switching events on](#switching-events-on)).
**Revision:** 7, 2026-12-01. **Editor:** Peachy Social, Inc.

An encrypted event is a private group that only its hosts change. Its
title, time, place, description, cover, guest list and answers live in the
group's own sealed state and in sealed sends between its members' devices.
The server stores no event, and none of those things. An event is
encrypted from its founding or never: an event the server already holds is
not moved under encryption (a host makes an encrypted copy of it instead).
What the server does hold and see for an encrypted event is listed in
[Metadata](metadata.md#encrypted-events).

This document specifies only what an event adds to a private group:

- one key of the group's state, [`ee`](#the-event-state);
- one key of the hello, [`rs`](#answers), a person's answer;
- one block of the link preview, [`ei`](#the-invitation);
- one key of an invitation, [`inv.ee`](#invited-on-peachy);
- the [event link](#the-event-link), a listing's inbox keyed from the link;
- one leaf capability, [`peachy_events`](#the-capability).

Everything else is [Sealed messages](sealed-messages.md) and
[Delivery](delivery.md) unchanged: handles, mailboxes, commits, Welcomes,
the group's policy, join asks, removal, a person's other devices.

The key words MUST, MUST NOT, SHOULD and MAY are as in the other documents
of this set ([Conventions](sealed-messages.md#conventions)).

## The model

| An event's | Is |
|---|---|
| title | the group's name `n` |
| description | the group's topic `t` |
| cover photo | the group photo `a` |
| hosts | the group's admins `adm` |
| guests | the people in the tree |
| time, place and the host's choices | `ee` |
| "Approve guests" | the link's access `lk.a`: `adm`, a host approves each ask; `any`, a host's device seats each ask by itself |
| notes and comments | transcript messages |
| "delete after" | the disappearing timer `dis` |

A group is an event exactly when its state carries a readable `ee`.

## Governed by its hosts

An event is a governed group ([Commit stamps](delivery.md#commit-stamps)):
its state carries `stk` beside `pol.meta` of `"adm"`, and its handle holds
the hosts' stamp set. It takes commits as any governed group does. A
host's device commits under its stamp. Any member's device, a guest's
included, commits changes to its own leaves without one
([Own-scope commits](delivery.md#own-scope-commits)): its leaf's renewal,
its person's new device, an old device dropped. The server takes such a
commit within the handle's own-scope budget and logs it for a rewind, and
every member's core judges it, refusing one that reaches past the
committer's own leaves. A guest's modified app can land a commit honest
devices refuse; a host's device then rewinds the head, as in any governed
group ([Rewinding a wedged head](delivery.md#rewinding-a-wedged-head)).

- **Enrolling.** An event's founding commit enrolls its set as a founding
  with no roster (`SubmitCommitRequest.enroll_founding`, a group rule:
  [Who enrolls](delivery.md#commit-stamps)), with or without a session. The server
  takes it only as the handle's founding commit (epoch 0), only with a
  stamp that verifies under a key of the new set, and never on a call
  link's handle. It checks no roster: an event belongs to no community or
  organization.
- **Only hosts change the event or seat anyone.** Adding, removing and
  every change of the state are a host's. A guest is anyone not in `adm`.
  A link with Approve Guests off lets a host's device seat an asker by
  itself, never a guest's ([The rules](#the-rules)).
- **A key package seats once** (RFC 9420 §16.8). Every device notes the
  KeyPackages each commit it merges seats in the group, whoever committed
  it, and keeps each note for 25 hours, an hour past the 24 a seat ask's
  proof holds. Every door that seats a person's device refuses a package
  it noted (`refuse_spent_key_package` in mls/core/src/group.rs), and a
  device committing proposals leaves a proposed Add of one out, except
  a last-resort package, which §16.8 lets be used again; an ask always
  carries a one-time package. Only the device building a commit reads its
  notes, never one merging or judging it, so devices whose notes differ
  merge the same commits. This is
  the group's rule, not the event's: it holds in every group. It is what
  stops an ask replayed after its asker left. The server can hand the old
  ask to another host's device, which never saw it, and that device would
  otherwise seat a leaf from a package whose private key the asker's
  device forgot when the first Welcome opened, by itself with Approve
  Guests off or on a host's tap. An event's asking device is seated first
  and alone, from its ask's package, so a replay refused there seats none
  of the person's other devices either, nor are their packages claimed for
  it: a host's device clears an ask whose own package it noted as spent
  before listing it or claiming anything. A fresh ask carries a fresh
  package, so a guest who left and asks again is seated at once. A
  device can hold no note of a seat it saw: one seated after the first
  seat, one whose copy of the event was replaced since (a rejoin or a
  resync forgets the copy's notes with it), and one whose store write of
  the note failed. A replay handed only to such a host's device is still
  taken; see [Security considerations](#security-considerations).
- **Joining.** A joiner judges its Welcome
  ([The rules](#the-rules), rule 8): a host signed it, or the joiner's own
  person did, and every host named in `adm` holds a leaf carrying the stamp
  key `stk` names for them. A guest cannot seat anyone else into a copy of
  the event with other hosts.
- **The handle's live set.** A device reads the event's head before it
  takes a Welcome or joins by a resync
  ([FetchConversationHead](delivery.md#fetchconversationhead)), and the head
  carries the digest of the handle's stamp set
  (`ConversationHead.stamp_set_digest`). Only a host's stamped commit moves
  that set; an own-scope commit carries none
  ([Own-scope commits](delivery.md#own-scope-commits)). So a device takes a
  Welcome into an event AT THE HEAD's epoch only when the stamp keys its
  state names (`stk`) are exactly that set, and refuses it otherwise
  (`stamp_keys_invalid`). A guest's own-scope fork that names the guest a
  host, as rule 8 needs of whoever signs a Welcome, never matches, even
  against a copy no head has confirmed yet, which the rejoin rule cannot
  judge against. The set is data the device checks a state against, never
  authority: it only ever refuses, and a server that lies about it can make
  a device refuse a real Welcome, which it can do by dropping it anyway. A
  Welcome below the head, whose epoch the set may have moved past since, is
  judged as before.
- **A person's new device.** A guest's new device holds no copy of the
  event and asks the people its account's records name, never its own
  person ([A device back in by
  itself](delivery.md#a-device-back-in-by-itself)). A host's device answers
  with an Add, a Welcome a host signed; another guest's device answers with
  a resync, and the new device joins by itself, own-scope. It joins an
  event only on the agreeing, settled word of as many people as it needs
  (two when it asked two or more), never on one person's answer: a guest's
  own-scope commit that every honest member refuses still stands as the
  head until a host rewinds it, and one answer at that head would hand the
  new device a time and place no host wrote. The device waits for the
  rewind instead. The group is an event's to the new device when an
  answer it kept at or below the head's epoch carries `ee`, or the state it
  kept of the group did. An answer from above the head is a fork no head
  logged, so it says nothing about what the group is. Then an answer counts only when its state carries `ee` and
  names exactly the handle's live set (above), so a guest's state naming
  the guest a host, or dropping `ee` to read as a chat, counts for nothing
  however many agree with it. Such an answer is forgotten only when the
  device's own kept state says the group is an event's; on another
  answer's word it is set aside and judged again on the next pass. A copy
  it took unconfirmed on such a state, before any answer said the group is
  an event's, is given up when one does, and the device waits. One gap
  remains: a device that names a single person takes that person's word
  alone (there is nobody to agree with). If that person is a guest who
  rewrote `ee` own-scope and kept `stk`, the device draws the rewritten time
  and place until a host rewinds the head; if the guest dropped `ee`, a
  device that kept nothing of the group joins it as a chat.
  Two people of an event naming only each other means one of them is the
  host, so this is a host's own new device whose event has a single guest
  and none of the host's other devices about. A guest's own
  device MAY instead add its person's new device own-scope, as in any
  governed group ([Own-scope commits](delivery.md#own-scope-commits)), and
  the new device takes that Welcome.
- **Asked for.** A device draws an event only from a Welcome that answers
  an ask it sent or an invitation its person accepted. An ask carries a
  KeyPackage the device made for that one ask and published nowhere, and
  the Welcome answers the ask only if it was built from that package
  (`seatOpenedBy`); holding the same link key proves nothing, since every
  link holder has it. The package counts only for an event whose own link
  names the listing asked through and whose hosts' ask keys (`lk.ak`)
  include every key the ask was sealed to; a host of the event asked into
  can still pass off another event they host
  ([Security considerations](#security-considerations)). The device
  forgets the package once it is matched.
  Any other Welcome into an event is a message request like a stranger's
  add ([Blocked accounts](sealed-messages.md#blocked-accounts)): subject
  to blocks, and until the person accepts drawn only as a request (the
  title, date, host and description, with Accept and Decline), never among
  their events, with no place, no reminders and no answer sent. Accepting
  is the person's, not the device's: it is kept in the encrypted account
  store, as `accepted` on the event's `chat` record
  ([Record values](account-store.md#record-values)), so their other
  devices, which a host seats beside the asking one without an ask of
  their own, draw the event as accepted too; Decline and Leave clear it,
  and so does a removal (a commit by somebody else that takes the person's
  last leaf), so a direct Add back is a request again. Only the person's
  acts write it: founding the event, an ask whose Welcome came back, an
  invitation accepted, and Accept. How a device got in never does.
  An invitation is accepted only by the person's own tap: the device that
  took a Join tapped on an invitation keeps that invitation's id and the
  tag it names, and a seat into the event the tag names counts as asked
  for once, the record spent as the event is accepted; a Delete drops it,
  and one nobody served lapses after 30 days. An invitation's `r: join`
  alone never counts: the inviter can write it (an invitation founded
  already answered, or `inv` carried in an event's own state). Nor does a
  Join the device gives by itself, such as a Contact's invitation
  ([Invites](sealed-messages.md#invites)); that seat is a request, as a
  friend's Add is. The person's other devices take the event's standing
  from `accepted`, which the device that took the tap writes once it is
  seated. A device
  that joined by a resync (a new device, or one that lost the group) or
  that another device of the person seated has no Welcome of its own to
  judge, and takes the event's standing from the record alone.
  A notification composed for being seated reads as an invitation to the
  event ("<name> invited you" under its title, or "You're in" for a seat
  that answers the device's own ask), never as a chat's add, and opens the
  event, where an unasked add is drawn as the request it is.
- **Never re-founded.** A device never follows an event into a successor
  (`honor_refounding`, [A commit the policy refuses](delivery.md#a-commit-the-policy-refuses)): a successor need not
  carry `ee` or `acp`, so a host's modified app would turn the event into
  a chat that way.
- **Rejoining.** A device that already knows an event and is handed a
  Welcome into it again ([Rejoining](sealed-messages.md#rejoining)) judges
  the Welcome against the state it kept: the new state MUST carry `ee`,
  MUST keep `x` if it was set, MUST have `acp` of
  `true`, and the Welcome's signer MUST be in the kept `adm`. Otherwise it
  refuses the Welcome and keeps what it had. A device that kept a group's
  state with no `ee` refuses a Welcome back into that group whose state
  carries one (`event_state_invalid`): a chat never becomes an event, by a
  Welcome as by a commit ([The rules](#the-rules), rule 1).

## The capability

`0xF1B9`, `peachy_events`, a leaf capability of the `app` layer
(`mls/fixtures/capabilities.json`), people only. An app declares it when it
opens the core, and only an app that draws an event as an event declares
it. The core does not list it by itself: a client built on the core that
has no event screens stays out of events.

- A commit that sets a state carrying `ee` MUST also add `0xF1B9` to the
  group's `required_capabilities`, keeping what is there. The core does
  this itself for any state it is handed that carries `ee`.
- So no leaf without it can be in an event: the MLS library refuses the
  requirement while a leaf lacks it, and the Add of a leaf that lacks it.
  A client that would draw an event as a chat is never seated in one.
- A receiver refuses a commit, and a joiner a Welcome, whose state carries
  `ee` while the group's context does not require `0xF1B9`.
- A KeyPackage a device published before it declared the capability does
  not list it. A host's device seats only from a package that does, and
  asks for another when the one it is handed does not; such packages lapse
  with their lifetime (`mls/core/src/key_package_lifetime.rs`).

## The event state

`ee` is a JSON object in the group's state
([The group's own state](sealed-messages.md#the-groups-own-state)):

```json
{"v":1,"n":"Rooftop, after hours","t":"Bring a jacket.","adm":["<actor id>"],
 "stk":[{"a":"<actor id>","k":"…"}],"pol":{"add":"adm","meta":"adm"},"acp":true,
 "lk":{"k":"…","r":"…","a":"adm"},
 "ee":{"v":1,"s":1795312800000,"e":1795327200000,"z":"America/Los_Angeles",
       "p":{"n":"The Roof","c":"12 Example St","la":37.77,"lo":-122.42},
       "pa":"day","th":"dusk","cap":40}}
```

| Key | Type | Required | Meaning and rules |
|---|---|---|---|
| `v` | 1 | yes | Format. Never bumped: new keys are added. **Strict.** |
| `s` | integer | no | The start, in milliseconds since the Unix epoch, 1 to 2^53 − 1. Absent: the date is not set yet. |
| `e` | integer | no | The end, same range, greater than `s`. Only with `s`. |
| `z` | string | no | The IANA time zone the host wrote the time in: 1 to 64 characters of `A-Z a-z 0-9 / _ + -`. Only with `s`. |
| `p` | object | no | The place: `{"n":name,"c":address,"la":lat,"lo":lng}`. `n` is 1 to 200 scalars after trimming. `c` is a string of at most 300 scalars, `""` when absent. `la` and `lo` are both present or both absent, numbers with `|la|` ≤ 90 and `|lo|` ≤ 180. |
| `pa` | string | no | When a guest's app shows the place: `"rsvp"` (once they have answered Going or Maybe), `"day"` (from the local midnight that starts the event's day, in `z`) or `"2h"` (from two hours before `s`). Absent, or any other value, reads as `"rsvp"`. There is no value for "at once". |
| `th` | string | no | The page's theme: 1 to 64 characters of `a-z 0-9 -`. A reader that does not know the theme draws its default. |
| `cap` | integer | no | Capacity, 1 to 100,000 ([Capacity](#capacity)). |
| `mg` | integer | no | The most plus-ones one guest may bring, 1 to 20. Absent: none. |
| `cal` | `true` | no | Guests' apps may offer Add to Calendar and Open in Maps. |
| `hd` | `true` | no | The invitation shows only the host and the date ([The invitation](#the-invitation)). |
| `hg` | `true` | no | Guests' apps do not show the guest list or its count. A display rule: every member's device holds the tree. |
| `x` | `true` | no | The event is canceled. Never removed once written. **Strict.** |
| `ro` | `true` | no | The hosts turned Reminders off: no member's device schedules the event's reminders. Absent (every event written before it, and every reader that does not know it): reminders are on. Written only when off; a host turning Reminders on again removes it. |

Reading. Every device has to reach the same verdict on every commit, in
every client that will ever read this format, so almost nothing here can
refuse one:

- **Strict**, and a commit that breaks one is refused: the state's JSON has
  no duplicate key; `ee` is an object whose bytes, exactly as the state
  carries them, are at most 2,048;
  `v` is exactly 1; `x`, when present, is the literal `true`.
- **Every other key is a display field.** A reader treats a value outside
  the table's type or range as absent, and draws the event without it. A
  writer carries through, unchanged, every key it does not mean to change,
  those it cannot read and those it does not know included. A display
  field never refuses a commit.

### The rules

Every member's device judges every commit before merging it, and a joiner
its Welcome, by the group's policy
([The group's policy](mls-core.md#the-groups-policy)). For events the core
adds, with one refusal code, `event_state_invalid` (35):

1. **Only at the founding.** `ee` appears only in the commit that first
   sets the group's state, and only while the tree before that commit
   holds no account but the committer's. A commit that adds `ee` to a
   state that had none, or first sets a state with `ee` in a group that
   already seats somebody else, is refused. A chat never becomes an event,
   with or without a state.
2. **Never removed.** A commit whose new state lacks `ee`, or carries one
   that breaks a strict rule, while the prior state carried `ee`, is
   refused. An event never becomes a chat, and
   [what it stops](#what-an-event-never-does) cannot be undone.
3. **The state an event keeps.** A state carrying `ee` MUST have `acp` of
   `true`, a readable non-empty `adm`, a readable `stk`, `pol.add` and
   `pol.meta` both `"adm"`, and none of `dm`, `cm`, `cg`, `ev`, `lst`,
   `sh`, `org`, `bot`, `bots`, `bat`, `bap`, `d` or `inv`. Otherwise the commit is
   refused. (An event's description is its topic `t`; the group
   description `d` would be a second one. An invitation is a two-person
   group of its own ([Invited on Peachy](#invited-on-peachy)), so an event's
   state never carries `inv`.) With `acp` on, the core already refuses any commit that leaves
   a bot's leaf in the tree
   ([The core's bot rules](bots.md#the-cores-bot-rules)).
4. **Only a host changes it, and only a host adds.** Any change to `ee`
   needs an admin, refused otherwise as `meta_needs_admin`. An Add of
   anyone but the committer's own account needs an admin whatever `lk.a`
   says (`add_needs_admin`): a link that needs no approval does not let a
   guest's device seat anyone, as it would in a chat.
5. **`x` is one-way.** A commit that removes `x` is refused.
6. **The capability.** As in [The capability](#the-capability).
7. **Rejoining.** As in [Governed by its hosts](#governed-by-its-hosts).
8. **A Welcome.** A joiner refuses a Welcome whose state carries `ee`
   unless its signer is in `adm` or is the joiner's own person (never a
   bot), and, for every admin, some leaf of that
   admin in the Welcome's tree carries the stamp key `stk` names for them
   (`judge_leaf_keys`, as for any commit), and no two admins' leaves carry
   the same key. A leaf's stamp key comes with no proof that its device
   holds the private half, so a guest's leaf can copy a host's public key;
   two admins sharing one key is refused (`stamp_keys_invalid`).
   Every admin must hold a leaf: an event naming a host who has no device
   in the tree admits nobody new. So a client promotes only somebody
   already seated, and a host's device demotes a host whose last device
   left.

The core does not bound Adds by `ee.cap`. Only a host adds, and a host may
change `cap`, so a bound would stop nothing a host cannot do anyway, while
making every guest who declined hold a seat.

A committer's core refuses to build a commit these rules refuse, so nothing
is sent and no member splits off.

Fixtures: `mls/fixtures/events.json` (the codec) and the `judge-event-*`
cases of `mls/fixtures/rosters.json` (the rules), replayed in every binding
through the fixture door.

## The event link

```
https://pchy.app/g/#<base64url, no padding>
```

An event's link is a governed inbox's link
([A governed inbox](sealed-messages.md#a-governed-inbox)): the fragment is
1 version byte `0x02` and the 16-byte link key `k`, 17 bytes, 23
characters, read and written by the core's governed inbox codec. It
carries no group id. The path is the group link's, so the request a browser
makes for an event's link is the request it makes for any group's; the
fragment never reaches a server.

`k` is `lk.k` of the event's state. The link's inbox is a head of its own,
at the handle [A listed group's inbox](sealed-messages.md#a-listed-groups-inbox)
derives from `k` (`listing_inbox`, `mls/fixtures/listing-inbox.json`):

| Value | What it is for an event |
|---|---|
| listing id | stands in for the group id outside the group: the invitation and every ask are sealed under it, and an ask is signed for it |
| handle | the link's inbox, a head that never commits |
| approval key | `HMAC-SHA256(k, "peachy listing approval v1")`, first 16 bytes: what a link holder presents to the server |

- **`k` never reaches the server.** An event's inbox is opened under the
  hash of the approval key, and a link holder presents the approval key,
  never `k`, to fetch the invitation, to ask and to renew an ask. The
  server therefore cannot derive the listing id, and cannot open the
  invitation or an ask.
- The event's own handle never takes a link. Nobody outside the group
  learns the group id: a joiner reads it from their Welcome.
- A reader refuses what [A governed inbox](sealed-messages.md#a-governed-inbox)
  says a reader of the link refuses.

### The link's keys

Only hosts write to the inbox or read what waits in it. A guest holds the
link key, as everyone the link was shared with does, and nothing more.

THE LINK'S INBOX IS A GOVERNED INBOX ([A governed
inbox](sealed-messages.md#a-governed-inbox)), governed by the event: it
answers to the event's handle, as a governed group's link answers to the
group's ([Commit stamps](delivery.md#commit-stamps)), and holds no keys of
its own. What follows is how an event uses one.

- **On the inbox.** A host's device opens the inbox naming the event's
  handle (`CreateHandleRequest.governed_by`), after the founding commit
  has enrolled the hosts' stamp keys there
  (`SubmitCommitRequest.enroll_founding`) and before the link's keys are
  written anywhere a guest reads: an event is founded with no link, and
  the link is turned on after, as any link is, the inbox opened first and
  its keys written to the state only once it is open. The server opens one only for a handle
  that exists and holds a stamp set, and only under a host's proof (below)
  over `"peachy inbox open v1" ‖ verifier ‖ join key hash ‖ reader key
  hash`, the head's own, so nobody who derives the inbox from the link's
  key opens it naming the event. The server cannot tell which event a
  link's key belongs to, so somebody who held the key before its head was
  open could still open it naming an event they govern and serve every
  asker a lookalike. A host's device therefore writes a link's keys to the
  state only once its inbox is open, and never opens a key that did not
  open: an inbox found missing moves the link to fresh keys (Rotation,
  below), and a link that would not open at the founding leaves the event
  without one, which the host turns on later. From then on it takes a new
  invitation, a close, a fetch of the waiting asks and an acknowledgement
  only under a host's proof (`GovernorProof`), the one a governed group's
  own link change takes: a stamp by a key of THE EVENT HANDLE'S LIVE SET at
  the event handle's CURRENT epoch, and THE EVENT'S SEND KEY at that epoch
  (`send_key`), whose SHA-256 must be the verifier the event's handle
  holds now. The stamp says a host made the call; the send key,
  which every member at that epoch holds, and the server, which is handed
  it on every call, says the caller is still in the event. A member can
  hand it to anybody, so the two halves are only as separate as the
  members keep them: see [Security considerations](#security-considerations)
  for a removed host and a guest together. The link's reader key `lk.r`
  still names the inbox's own send key, as a listing's does, but on an
  event's inbox it alone changes and reads nothing.
- **What a stamp covers** is the governed inbox's statement
  ([A governed inbox](sealed-messages.md#a-governed-inbox)),
  `"peachy governed inbox v1" ‖ inbox handle ‖ op`, at the event handle's
  current epoch, `op` being the call's own bytes: the invitation's link
  statement, the close, the fetch or the acknowledgement. It names the
  inbox and the event, so it works no other inbox, and carries no time: it names the event's epoch, and the send key
  presented beside it must be the one the event's handle names now. Any
  commit on the event, a rewind's included, moves the handle to a new
  send key, so a proof the server kept lands again only until the event's
  next commit, and only what the inbox already took. A stamp alone would
  verify again after a rewind back to its epoch number (the set is the
  same, since only own-scope commits are rewound); the send key beside it
  would not, since the rewound epoch's send key is a new one.
- **Who is a host there** is whoever the event's handle says. A
  promotion, a demotion and a host's leave are the event's own state
  commits, which move the handle's set; the inbox follows from that
  commit on, with nothing handed to it. A host's removal takes them out
  of `adm` first, in a commit made while their leaf is still in the tree
  ([Removal](#removal)), so that commit drops their stamp key from the
  handle's set before the Remove, which hands the server no set. The
  Remove then moves the event to an epoch their device never reaches, so
  they hold no send key the handle's verifier names either, as a removed
  admin of a governed group can no longer change its link. A host's publish refused because a commit landed meanwhile is
  tried again on a later pass, as a governed group's link change is.
- **The ask keys** are the governed inbox's admins' ask keys, `lk.ak`
  ([A governed inbox](sealed-messages.md#a-governed-inbox)): one per host,
  each written by that host's own device. The invitation lists them
  (`ak`), and an asker seals its ask to every one, so a guest who fetched
  an ask from the server, or was handed one, cannot open it. Each slot of
  the sealed ask names the ask key it is for, so every host's device tells
  an ask sealed to it, one sealed to a co-host and junk apart before
  opening anything, and clears junk at once
  ([A governed inbox](sealed-messages.md#a-governed-inbox), what an admin's
  device does with an ask). Anyone with the link can still put asks in the
  inbox, but they stay only until a device of the host they name passes.
- **Rotation.** A host's device writes a fresh `lk.k` and `lk.r`, so a new
  listing id and a new inbox, when the hosts remove or ban somebody, as a
  private group's link resets on a removal: the person removed held the
  link key and `lk.r`. It does the same when the link's inbox is missing
  (never opened: no inbox head is ever swept), instead of opening it again
  under a key
  others may hold. A host's demotion, stepping down or leave moves
  nothing: it is the event's own commit, which drops their stamp key from
  the event's handle, and the inbox answers to that handle's set from that
  commit on. A guest's leave moves nothing either: a guest holds no power
  over the inbox, could have shared the link while they were in, and a
  leave is anybody's to make. A host who left is taken out of `adm` by the
  host's device that commits the leave, or on a host's next pass ([The
  rules](#the-rules), rule 8). A move opens the new head, commits, then closes the old one;
  a step that fails is retried until it lands or a newer rotation
  replaces it. The moving commit writes `lk.ak` with the mover's own
  entry alone: ask keys are per listing, so the other hosts' entries
  named the old one. Each other host's device then writes its own entry,
  keeping every entry already there, and that commit publishes the
  invitation again with every host's ask key.
  The old inbox takes the close under a stamp by the event handle's
  live set, as any call there.
  Somebody who kept the old link keeps nothing that names the event: not
  its handle, and no key that opens the new invitation or reaches the new
  inbox.
- When the set of hosts changes, a host's device publishes the
  invitation again, so its `ak` lists the hosts' ask keys as they are now:
  the device whose commit changed them, and any host's device on its next
  pass of the asks whose last publish listed other keys. Nothing else
  follows: the inbox already answers to the handle's new set.
- **A demoted host keeps their ask key for the listing.** The listing does
  not move on a demotion, and an ask key is derived from the host's store
  key and the listing id. Until the invitation without their key lands,
  and for every asker who fetched the invitation before it did, asks are
  still sealed to that key too. The demoted host can no longer fetch them
  (no proof), so only with the server's help could they read who asked,
  and those askers' Welcomes then fail the ask-key check and land as
  message requests. Moving the link on every demotion would close this;
  the protocol does not, so that a demotion leaves links already shared
  working.

An event whose `lk` is absent has no link ("Invited Only"). Its hosts
invite people with an invitation
([Invites](sealed-messages.md#invites)), which the invitee answers before
anybody seats them.

A client MUST NOT put an event's link anywhere the server reads: a Feed
post or comment, a field of an event the server holds (its draft and a
host's update included), a profile's About you, location and link, a
community's name and description, the note on a request to join a
community, an organization's or its accounts' words, a bot's listing, a
report's words, or a search's query (people, New Message, places, bots:
a query holding one is not sent). A reported message's quoted copy is
sent with the link taken out, and a person's own name is checked as
well. What is refused is the fragment, since the
fragment is the key: a `#` followed by 23 base64url characters that read
as a version-2 event link (a `0x02` byte and a 16-byte key), anywhere in
the text, whatever host, port, path or query is written before it, the
bare fragment alone included, and again with the text's `%xx` escapes
decoded. Written as a link (`pchy.app` or a `/g` path in the word before
the `#`), the first 23 of a longer run are read, so a key with a word run
onto it (`pchy.app/g/#…tonight`) is still refused. The word before the `#`
runs back to the nearest of six characters, U+0009 to U+000D and U+0020,
and no other: a Unicode space, a separator or an invisible character
(U+00A0, U+0085, U+3000, U+001C, U+FEFF, U+200B) is part of the word. A
longer word only reads more text as a link, so this is the strictest
boundary that still lets a space end a word, and every client writes the
six out rather than asking its platform what whitespace is. A bare `#` takes
exactly 23 (then a character that is not base64url, or the end of the
text), so a hashtag is not refused: a longer run
(`#AmericanFootballChampionship`) is never a bare fragment, and a bare `#`
needs a digit, `-` or `_` among its 23 as well. A real key has none of
the three about 1.3% of the time (its first two characters are always
letters and the other 21 vary: `(52/64)^21`); written bare, it is then
missed, an accepted miss for a best-effort guard, as is a bare key run on
into a word with no break (`#…tonight`). The check covers typed
text only: a link in a QR code or a picture is not seen. Every client
replays one shared set of cases for this check.

## The invitation

What a link holder reads before a host admits them is the inbox's preview,
envelope kind 5 ([The preview](sealed-messages.md#the-preview)), sealed
under the listing id, with two more keys:

```json
{"v":1,"n":"Rooftop, after hours","c":0,"ap":true,"a":{…},"ak":["…"],
 "ei":{"v":1,"s":1795312800000,"e":1795327200000,"z":"America/Los_Angeles",
       "h":"Rae","d":"Bring a jacket."}}
```

| Key | Meaning and rules |
|---|---|
| `c` | MUST be 0. The count of guests never leaves the group. |
| `ei.v` | 1. Any other value: the preview is not an event's. |
| `ei.s`, `ei.e`, `ei.z` | Copies of `ee.s`, `ee.e`, `ee.z`. |
| `ei.h` | The first admin's own public name ([What stays public](profiles.md#what-stays-public)), never a name the writer gave them; at most 100 scalars. |
| `ei.d` | The first 140 scalars of the topic. Absent when the topic is empty. A host's screen says that this much shows to anyone with the link. |
| `ei.x` | `true` when the event is canceled. |
| `ak` | The hosts' ask keys, the governed inbox's ([The link's keys](#the-links-keys)). An asker seals its ask to every key listed. |

- The preview never carries the place, capacity, guests or answers.
- `a` is the group photo's own pointer, without its delete token `x`, as
  a group link's preview carries it
  ([The preview](sealed-messages.md#the-preview)). The commit that set the
  photo keeps its object: it names the object's key
  (`SubmitCommitRequest.meta_object_keys`), the founding commit of an
  event founded with a cover included, so the server takes the object out
  of the pending sweep and no account can later claim it for a profile.
  The invitation needs nothing of its own. A
  link holder's device fetches that object by the key the commit named
  beside the event's handle, which ties the inbox to the event for a
  server that watches; the inbox already answers to the event's handle
  ([The link's keys](#the-links-keys)), so a copy of its own would hide
  nothing.
- With `ee.hd`, the writer sets `n` to `""` and omits `a` and `ei.d`.
- **One size.** The writer pads the inner JSON with trailing spaces so the
  sealed preview is exactly the server's cap, 2,048 bytes. When the JSON
  would not fit, it drops `ei.d`, then `a`, then the last keys of `ak`
  (an event may name 64 hosts, and the longest title and host name leave
  room for about 22 ask keys): the first hosts' keys, in `adm` order, are
  kept, and only those hosts' devices open the asks that follow.
- A reader of an event link MUST treat a preview with no readable `ei` as
  not an event ("This link is no longer valid").
- **Only a host can publish it** ([The link's keys](#the-links-keys)),
  but only the server enforces that. A reader checks no host's signature
  on the preview: it can tell only that whoever sealed it held the link
  key. So the server, given the link by anybody who holds it, can serve
  an invitation the hosts never wrote, naming its own ask keys in
  `ak`, read the asks that follow and seat the askers in a lookalike.
  Even so, once a joiner's device applies its Welcome it draws the event
  from the group's state only, and if that state carries no `ee` it MUST
  NOT draw an event at all.
- **No signed invitation.** The invitation a link opens is as
  trustworthy as the server that serves it, as a private group's link
  preview is. A signature would need a key the link names that outlives
  every change of hosts, and an event has none: any host can demote or
  remove any other, the first host included, as a group's admins can
  ([Removal](#removal)). Anchoring it in the first host's key would give
  the first host a standing no other host has.
- A host's device that commits in an event whose `lk` holds a key
  publishes a fresh preview. A guest's device never does.

Opening a link, asking, waiting, renewing and canceling an ask are a
listing's, with the event's words on the screens. The ask is the signed
seat ask's JSON (`mls/fixtures/join-request.json`), signed for the listing
id, with one more key, `kp`: the one-time KeyPackage message the device
made for this ask, standard padded base64. It is sealed to the hosts' ask
keys ([A governed inbox](sealed-messages.md#a-governed-inbox)), then under
the listing id as envelope kind 3. Before sending it the device reserves
that package's ref
([A reserved package](delivery.md#a-reserved-package)).

## Invited on Peachy

A host invites somebody on Peachy with the invitation any private group
has ([Invites](sealed-messages.md#invites)): a two-person conversation
whose `inv` names the event by its tag and whose `n` is the event's title.
The invitee answers it before anybody seats them, and the Welcome into the
event that follows their Join is one they asked for
([Governed by its hosts](#governed-by-its-hosts), "Asked for").

The invitation carries one more key inside `inv`:

| Key | Type | Required | Meaning and rules |
|---|---|---|---|
| `ee` | `true` | no | The group invited to carries `ee`: this is an encrypted event's invitation. Written by the inviter's device when it founds the invitation, and carried through every rewrite of `inv`. Anything but the literal `true` reads as absent. |

- The invitee's device notifies an invitation carrying `ee` as an event
  invitation, the way it notifies being seated in an event ("<name> invited
  you" under the title, `n`, behind the person's "Event invites" choice),
  never as an add to a chat. A tap opens the invitation, where Join is,
  since the device holds nothing of the event before it is seated. A
  blocked inviter, or an invitation whose tag the person blocked, still
  says nothing.
- `ee` is the inviter's word, as the name and count are. It changes only
  how the invitee is told, never what is seated: the Welcome that follows a
  Join is judged as any event's.
- A reader that does not know `ee` ignores it, as it ignores every unknown
  key inside `inv`, and notifies the invitation as the group invitation it
  otherwise is.

## Admitting people

Only a host's device services the link's inbox. A guest's device MUST NOT
fetch, acknowledge or answer an ask.

- `lk.a` of `any`: a host's device seats each asker by itself, on its next
  pass. The asker waits until one host's device is online.
- `lk.a` of `adm`: a host's device seats an asker on the host's Approve.
- A banned asker is never seated.
- The device checks the ask's proof for the listing id against the asker's
  key package before it seats them, and seats only a leaf that lists
  `0xF1B9`.
- An ask the device already seated or declined is refused when the server
  hands it over again: acknowledged, never seated, never listed as a new
  request. The device keeps the record of asks taken in
  ([Seat asks are taken in once](delivery.md#seat-asks-are-taken-in-once)),
  under the event's group id, until the ask's proof is too old to verify.
  A fresh ask from the same device is another nonce and goes through. The
  record is per device: another host's device that never acted on the ask
  takes it as new.

### Capacity

With `ee.cap`, a host's device MUST NOT seat an asker when the seats taken
would pass it. Seats taken are the people in the tree, hosts aside, whose
latest answer is not `no` (an answer not yet made counts), each with the
plus-ones of their latest answer. A device re-reads the state and counts
again right before its seat commit; two devices cannot both land a seat in
one epoch.

A device that cannot seat an asker for capacity leaves the ask in the
inbox. Asks waiting there are the waitlist, oldest first by arrival; a
later pass seats them when a seat opens. An asker's device renews its ask
every 12 hours, reading the invitation again first and sealing the renewal
to the ask keys it lists then (`ak`), never to the ones its first ask
used, and a renewed ask arrives as a new one, so a place in line
is kept by the hosts' devices (which remember when they first saw each
asker), not by the inbox. Capacity is a host's own rule: a host can pass
it, a guest cannot add anyone.

### Removal

A host removes somebody in three commits, as from a group with a link
([Bans](sealed-messages.md#bans)): the ban, the Remove, then the rotation
of [The link's keys](#the-links-keys). When the person removed is a host,
the ban commit also takes them out of `adm`, while their leaf is still in
the tree, so their stamp key leaves the handle's set before the Remove. So
the link changes with every removal, and links already shared stop working
once the old inbox is closed. Asks still waiting in the old inbox go with
it: an asker's device finds its ask gone and the link not active, and needs
the new link. From an event with no link nobody is banned: a host being
removed is taken out of `adm` in a commit of its own, then removed. A ban
is lifted as in any group, by a host's commit that takes the person out of
`ban`. The commits also rotate the group's keys, as every removal does. A
removed member's device deletes the event's state, answers and messages
when it applies its removal.

A co-host is an admin, and an admin can demote or remove any other admin,
the first host included. That is a group's rule and an event keeps it,
with a group's two limits: the last host cannot step down, and a sole host
who leaves names another host first, as a governed group's last admin
does ([The group's policy](mls-core.md#the-groups-policy)).

## Answers

A person's answer rides their hello ([Hellos](sealed-messages.md#hellos)),
in one more key:

```json
{"peachy":"hello","v":1,"ak":"<access key>","rs":{"s":"going","g":1,"q":"Running late","n":3}}
```

| Key | Type | Required | Meaning and rules |
|---|---|---|---|
| `s` | string | yes | `"going"`, `"maybe"` or `"no"`. |
| `g` | integer | no | Plus-ones, 0 to 20. Absent reads as 0. Read as 0 when `s` is `"no"`. A reader caps it at `ee.mg`. |
| `q` | string | no | A note to the hosts and guests, at most 500 scalars. Absent reads as `""`. |
| `n` | integer | yes | The answer's number for this person in this event, 1 to 2^53 − 1. |

- The author is the MLS sender. Nobody answers for anybody else.
- **Order.** Per person, the valid `rs` with the greatest `n` wins. Between
  equal `n` with different contents, the one whose hello has the lower
  `SHA-256` of its plaintext bytes wins, so every device settles on the
  same answer whatever order they arrived in.
- **Answering.** A device sets `n` to the greater of one more than the
  greatest `n` it holds for its own account in the event, and the time in
  milliseconds since the Unix epoch by its own clock. So two devices of
  one person that answer without having seen each other still order as
  the person acted, to within their clocks, and no device's clock is
  trusted over a greater `n` already seen.
- **Every hello carries it.** A device that holds an answer for its own
  account puts it, unchanged, in every hello it sends in the event. A hello
  is owed after a Welcome and after a commit that brings in a new account,
  so someone seated later receives every member's answer, each signed by
  its own author, with no send beyond the hellos a group already owes.
- **A device of the same account seated later.** A hello goes to the
  devices in the tree when it is sent, and a new device of an account
  already there is owed none, so a person's new phone or browser (or a
  device seated again after a rejoin) would hear no answer given before
  it, their own included. So a device that holds an event, whenever it
  finds in the event's tree a device of its own account (not itself) that
  it has not handed them to, whoever seated it, sends that device every
  answer it holds there in `receipts` self-notes
  ([Self-notes](sealed-messages.md#self-notes)), each with `rc` `{}` and a
  key `rs`: actor id to that person's answer as their hello carried it
  (`s`, `g`, `q`, `n`), with `t`, the tie the receiver would have read off
  that hello, and `at`, when the sender first read it in milliseconds.
  Answers that would not fit one note go in more notes. It hands them once
  per device while that device stays in the tree; one that leaves and
  comes back is handed them again. The receiving device keeps each entry
  as it keeps a hello's `rs` (the greatest `n`, then the lower `t`). The
  account's own devices vouch for each other here as they do for a
  history hand-off. Fixture: the `rs` cases of
  `mls/fixtures/formats/transfer.json`.
- An `rs` that does not read is ignored; the hello's `ak` still counts. A
  reader ignores `rs` in a group whose state carries no `ee`, and a client
  that does not know `rs` ignores it as it ignores every unknown key.
- **Reading `n` and `g` in a hand-off.** In a `receipts` note's `rs`, `n`
  and `g` are read by their value: a JSON number that is a whole number in
  range reads however it is written (`1.0`, `1e3`), and one with a
  fraction, out of range, or not a number drops the entry. A client whose
  JSON reader keeps `1.0` apart from `1` does not refuse it. Only the
  account's own devices write these notes, copying an `n` the hello's
  reader already took, so reading by value lets no answer in that a hello
  would not; it keeps every client agreeing on the same set.
- **Padding a hand-off.** In a group whose state carries `ee`, every
  `receipts` note a device sends a sibling just seated there is padded with
  one more key, `pd`, a string of ASCII spaces, so that its UTF-8 JSON is
  exactly 16,384 bytes, and the answers are packed so each note fits that
  before padding (about 90 to a note). A note that would not fit 16,384
  bytes even alone is padded to the next multiple. The notes go one to one
  in the seconds after a commit seats the sibling, so without padding their
  size would tell the server roughly how many people in the event had
  answered, afresh with each device linked. Padded, a hand-off says only
  how many 16,384-byte notes it took. A reader ignores `pd` as it ignores
  every unknown key. Outside an event nothing is padded. Fixture: the
  `seatNotes` cases of `mls/fixtures/formats/transfer.json`.
- A hello is hint 2 and never `urgent`: an answer is never a chat row,
  never counts as unread and raises no push.

A hello hands its sender's access key to every member, as in any group; in
a large event that is a key in many hands
([Access keys](delivery.md#access-keys)).

## Notes

A host's note is a transcript message in the event's group whose event
card names the event itself: `ev.i` is the event's own id
([Keys of a frame](sealed-messages.md#keys-of-a-frame)). A device draws
one only from a sender in `adm` and only as a top-level message; from
anybody else, or as a reply, it draws nothing.

Every member's device receives and reads every note: it goes to the group
like any other message, never to fewer devices than the group's. Who is
notified is named inside it, in one more key of `ev`:

```json
{"ev":{"i":"<event id>","to":["going","maybe"]}}
```

| Key | Type | Required | Meaning and rules |
|---|---|---|---|
| `to` | array of strings | no | The answers whose people's devices notify: any of `"going"`, `"maybe"` and `"none"` (no answer yet), each at most once. Absent: every member's device but the author's notifies. |

- A device notifies its person of a note when they are a host other than
  the author, or when their own current answer ([Answers](#answers)), or
  `"none"` before one, is in `to`. Somebody who answered `"no"` is never
  in it.
- A `to` that is not an array, is empty, or holds anything but those
  three strings reads as absent. A reader that does not know `to` ignores
  it, as it ignores every unknown key, and notifies everybody.
- `to` is what a regular event's note picks as the statuses it is pushed
  to: "Going and Maybe" writes `["going","maybe"]`, "Everyone invited"
  adds `"none"`.
- **What it says to whom.** The server delivers the note to the group's
  devices as it delivers any message, so it learns nothing of `to`. Each
  member reads `to`, which names answers, not people, and every member's
  device already holds every answer in the event. A device that notifies
  must not then do anything the others don't: see
  [Notifications](#notifications) on photos.

### Who was a host

A note is a host's word, so it is judged as of when it was sent, not as of
whenever the page is drawn. When a device handles a message in an event's
group, it records, with the message, whether the sender was in `adm` of the
state it holds at that moment; for its own, whether its person was when it
sent it. It draws a note only when that record says host. A device handles
a group's messages in order, behind the commits before them, so the state it
holds then is the one the message was sent under; a message sent in an
earlier epoch and opened after a commit is judged against the later state,
which can only be one host change newer. So a guest's earlier event card
never becomes a backdated note when the guest is made a host, and a host's
notes stay when they step down. A row a device filed before it kept this
record is judged against `adm` now.

Every client replays one shared set of cases for notes, `to` and this rule.

The record belongs to the message the device filed, so the message must
stay the one it was. Envelope ids are the delivery service's to assign: a
device never files a frame under an envelope id that already holds another
sender's message, and drops it instead. Otherwise a server could hand a
guest's card over under a host's note's id and give it the note's record.

## Comments and deletes

A comment is a transcript message in the event's group with no event card;
a reply is one whose `r` names a comment's frame id
([Keys of a frame](sealed-messages.md#keys-of-a-frame)). Reactions and
deletes ride the group's lane as a chat's do
([Sealed reactions and deletes](sealed-messages.md)).

- **A host may take down anybody's comment.** A delete marker is honored
  when its sender wrote the line, as in any chat, or when its sender is in
  `adm`. A host's marker is judged against `adm` when the device handles
  the marker, as of the state it holds then, never later when a page is
  drawn: a host who is removed between sending a marker and its arrival
  still had the right when they sent it, and every device decides the same
  way whatever it draws next. A marker naming a line the device does not
  hold yet waits; one from somebody who may not is dropped.
- A delete takes down only the line it names **in this event's group**,
  and only that line's own copies. A frame id is chosen by its author, so a
  device never looks one up, or forgets one, outside the group the marker
  came from.
- A private group has no rule like this: only events give their admins
  someone else's delete, to match a regular event's host.

Every client replays one shared set of cases for deletes.

## History in an event

An event's group always has Advanced Chat Privacy on, so an honest device
never offers a history share in one. A share is a quotation the sharer
vouches for ([History shares](sealed-messages.md#history-shares)), and the
reason an answer never rides one (each answer is signed by its own author)
holds for notes and comments too: a share could put a host's note, or
anyone's comment, in front of a newcomer in words nobody wrote. So, while a
group's state carries `ee`:

- A device files a person history share only when its MLS sender is in
  `adm` of the state the device holds when it handles the share. Any other
  sender's share is refused whole: its messages and its system rows are
  dropped, and the envelope is acknowledged. A device that cannot read the
  group's state when it handles a share (its MLS device did not open)
  keeps the share for a later pass, and never files it unjudged.
- What it files from a host's share is drawn as shared history, the way a
  chat draws a quotation: a comment by its author that names the host who
  shared it ("Shared by <name>"), top level, never replied to, never drawn
  as a note whatever card it carries, and never notified. A live reply to
  it lands in its thread.
- The chat's own rules for a share (only history from before the device's
  join, only into a seat that holds nothing) apply on top.

Every client replays one shared set of cases for sharing and the activity.

## Notifications

Every notification about an event is composed on the device, from the
constant push and what it opened ([The urgent bit](delivery.md#the-urgent-bit)),
the same way on every client: an app, the iPhone's notification extension,
the Mac and web.

- **Comments and replies** notify the event's hosts, never the author.
- **A note** notifies the other hosts and the people its `to` names
  ([Notes](#notes)).
- Only for an event this person has accepted, read from the account
  store's durable `accepted` record (a record that does not read is never
  a yes), and never for one canceled, never from somebody blocked, never
  for a quotation, and only while the person's "Event updates" choice is on.
- **Being seated** is a regular event's invitation only when a Friend or a
  Contact seated the person ("<Name> invited you"), or when the seat
  answers this device's own ask ("You're in", naming nobody). Anybody
  else's seat, an adder nobody can name, or an account store that does not
  read yet, is a **message request**: it folds into the one quiet "Message
  requests" notification, as a stranger's add to a group does, which names
  nobody, shows no words and no title the adder chose, and makes no sound.
  Nothing is said for one of the person's own devices seating them, a
  blocked adder or group, a canceled event, one already accepted, or while
  "Event invites" is off.
- **No photo is fetched to compose one.** A device draws the sender's face
  from a photo it already holds, or from initials, never by fetching it
  for the notice. Only some members' devices notify of a given note (by
  `to`), and every member's device fetched the same envelope; a fetch by
  only the notified ones, moments later, would tell whoever serves the
  photos who answered what.

Every client replays one shared set of cases for these notices.

## What an event never does

While a group's state carries `ee`, a client:

- MUST NOT send the event's state, answers or messages to any service
  other than the delivery path of this document. That includes any AI
  feature, a bot, a place or image search, a cover generator, a calendar
  feed and a link preview fetched from the server. One thing is the
  person's own act, not the client's: a tap that hands the place to the
  platform's maps on the device, a host's place search while editing or
  Open in Maps (`cal`). The screen names where the words go before they
  go, they go from the device straight to that platform's service, never
  through Peachy's server, and a client never does it by itself.
- writes an Add to Calendar entry (`cal`) that carries no link to the event
  and nothing that names its group: its UID is `<id>@pchy.app`, `<id>` a
  random UUID the device draws the first time it writes that event's entry
  and keeps on the device, never the group id; and the title, place and
  description lose every word that holds a link to an event, the event's
  own and any `pchy.app/g` link, or one the link check reads as a key. A
  calendar is kept and synced by another app and its account's servers.
  Every client replays one shared set of cases for the calendar.
- composes every notification about it on the device, from the constant
  push ([The urgent bit](delivery.md#the-urgent-bit)), and schedules its
  reminders on the device from `ee.s`, none while `ee.ro` is `true`. Each
  follows the person's notification choices as a regular event's does:
  an invitation "Event invites", everything else (a change, a note, a
  comment, a reminder) "Event updates", and nothing while their
  notifications are off. An event has no setting of its own, as a regular
  event has none.
- shows the place only from the time `ee.pa` names. This is a display rule:
  a guest's device holds the place from the moment it is seated, and the
  hosts' screens say so.
- keeps a draft of an event on the device only, until its founding.

A state change is drawn from the signed difference of the two states, as a
group's other changes are: a host changing `ee.p` draws "<name> changed the
address." on every device, with a notification the device composes.

When the disappearing timer's last message has gone after the event has
ended, a host's device closes the link's inbox, and each device forgets the
group.

## The server

For an event the server stores no kind of row it does not store for a
governed private group and a listing's inbox, and learns the event's title, time,
place, description, guest list, answers and counts from none of them.
[Metadata](metadata.md#encrypted-events) lists what it holds and sees.

Two things exist only for events: **an inbox that answers to a handle**
([The link's keys](#the-links-keys)): `CreateHandleRequest.governed_by`,
and the inbox statement its stamps cover; and **a reserved package ref**
([A reserved package](delivery.md#a-reserved-package)), which an asker's
device sets aside before it asks.

The link's inbox uses the group link and join inbox rpcs, which are
outside the published subset of the proto
([The group link](delivery.md#commit-stamps)). A client built on the
published subset alone can host an event and be invited into one
([Invited on Peachy](#invited-on-peachy)), but not open or answer its
link.

The web serves the group link's page for an event's link: the same path,
the same bytes. The page reads the fragment in the browser.

There is no conversion. An event the server holds stays a plaintext event:
no rpc moves it under encryption, and a client offers the switch only while
an event is being made. A host who wants an existing event encrypted
duplicates it and turns the switch on in the copy before publishing it.

## Switching events on

Since 2026-12-01 `events.sealed` is on for every account. The rest of this
section is how the server behaves if it is turned off.

The server takes a founding's own enrollment
(`SubmitCommitRequest.enroll_founding`) and opens a governed inbox
(`CreateHandleRequest.governed_by`) only while the remote flag
`events.sealed` is on ([Remote flags](mls-core.md#remote-flags)), and
refuses both with `failed_precondition` while it is off. A signed-in
founding is judged for its account's share, a sessionless one only once
the flag is on for everyone; opening an inbox is sessionless, so it is
taken while the flag is on for anybody. One
exception while it is off: a group that already governs an inbox may open
its next one, so an event founded while the flag was on still moves its
link on a removal ([Removal](#removal)) after the flag is turned off. A
client founds an event only while the flag is on for its account.

A client declares `0xF1B9` only once it holds [The rules](#the-rules) and
reads every form here. Because an event's group requires the capability, a
client that does not declare it is never seated in an event, whatever it
does with the flag. A KeyPackage published before its device declared the
capability lists none and is not seated from
([The capability](#the-capability)). A device that declares a new
capability replaces its pool
([Republish when your capabilities change](delivery.md#publish)), so only
a device that never ran a build declaring `0xF1B9` still offers packages
without it, and such a device cannot be seated in an event anyway.

The server's Welcome binding
([A Welcome names a package its device published](delivery.md#a-welcome-names-a-package-its-device-published))
knows only packages the directory handed out, and an ask's package is
published nowhere. So an asker's device reserves the ask's package's ref
before it sends the ask
([A reserved package](delivery.md#a-reserved-package)), and the binding
takes the host's Welcome that names it.

## Security considerations

- **What a link holder can do.** Read the invitation, and ask. The link
  names no group: its holder learns neither the event's handle nor its
  group id, so they cannot watch the event's head for activity, and after a
  reset they hold nothing that opens the new invitation or a new ask. A
  link holder can also seal an invitation that reads as the event's, and
  the server alone decides whether anyone is served it
  ([The invitation](#the-invitation): no signed invitation). They cannot
  put it in the event's inbox: only a host's proof opens that inbox or
  publishes to it, and a host's device writes a link's keys to the state
  only once its inbox is open, and never opens a key that did not open
  ([The link's keys](#the-links-keys)).
- **A removed host and a guest, together.** The inbox proof has two
  halves: a stamp key in the handle's set, and the event's current send
  key, which every member holds and can hand to anybody. A host's removal
  takes their stamp key out of the handle's set in the commit before the
  Remove ([Removal](#removal)), and the Remove takes the send key past
  their device, so no epoch exists where a guest could hand a removed host
  the half they lack. A client that removed a host with the Remove first
  would open that window until its next state commit: a guest who hands
  the removed host the event's current send key would let them fetch and
  clear the waiting asks, publish an invitation, or close the inbox.
- **Guests' own commits delay a host's inbox calls.** Every inbox proof is
  bound to the event's epoch, and a guest's own-scope commit moves it, so
  a host's call in flight across one is refused and tried again on the
  next pass. Within the handle's own-scope budget, guests can slow the
  hosts' fetches and acks; an ask is delayed, never lost. A listing's
  inbox that is not governed is read under its own reader key, never a
  group's epoch, so its reads never wait on a commit.
- **What a guest holds.** The link key, like any link holder, and
  `lk.r`, which on an event's inbox opens nothing. A guest cannot open the
  inbox, publish an invitation, read or clear an ask, or close the inbox:
  each needs a host's proof, the event's stamp key in the handle's set
  beside the event's send key (which a guest does hold), and opening an
  ask needs a host's ask key. A guest cannot seat anyone, in the
  event or in a copy of it: every member's core refuses a guest's commit
  that reaches past their own leaves, and a joiner refuses a Welcome no
  host signed or whose hosts' leaves do not carry the keys `stk` names.
- **A removed guest** keeps what their device already received, the place
  included. Removal protects what comes after.
- **The place's timing is not cryptographic.** A guest's device holds the
  place once seated. Hosts who need it withheld should approve guests and
  set the place late.
- **A dishonest guest** can lie only about their own answer and can read
  the tree whatever `hg` says. Their own-scope commits are judged by every
  member's core, as in any governed group, so they cannot add or remove
  anyone or change `ee`. A modified app can land an own-scope commit that
  honest devices refuse, within the handle's own-scope budget; a host's
  device rewinds the head ([Rewinding a wedged
  head](delivery.md#rewinding-a-wedged-head)). That stalls the event for at
  most the rewind, as it does any governed group. A new device does not
  take such a head on one guest's word, nor a state naming the guest a host
  or dropping `ee` on anyone's ([Governed by its
  hosts](#governed-by-its-hosts), a person's new device and the handle's
  live set), with the one gap that section names. The link stalls with it:
  until the rewind, hosts' devices are an epoch behind the head, so every
  inbox proof is refused: the invitation can't be republished or closed,
  and no ask is fetched or answered. A link holder can still ask; the ask
  waits in the inbox until the head is rewound.
- **An event nobody asked for.** Being added to an event without asking
  or accepting is a message request: nothing is drawn or scheduled until
  the person accepts and blocks apply. Its notification is the quiet
  message request's, unless a Friend or a Contact seated them
  ([Notifications](#notifications)), so a stranger cannot put a title of
  their choosing on a lock screen with a sound.
- **A guest's history share.** A guest could otherwise quote a host's note
  or anybody's comment, in words nobody wrote, to a newcomer. Only a host's
  share is taken, and drawn as the host's quotation
  ([History in an event](#history-in-an-event)).
- **A dishonest host** can do what a host may do: change anything in `ee`
  but a set `x`, pass the capacity, remove another host. They
  cannot turn the event into a chat or switch off `acp`: every device
  refuses that commit, and refuses a Welcome that would hand it a state
  where that happened.
- **The server** can drop or delay sends and asks, and sees what
  [Metadata](metadata.md#encrypted-events) lists. It cannot read or forge
  the state or an answer, and cannot seat anyone in the event. It cannot
  read the invitation, but once anybody hands it the link it can serve a
  forged one and seat those who ask through it in a lookalike
  ([The invitation](#the-invitation)). A joiner still draws the event only
  from the group's own state, so the lookalike holds nothing of the real
  event.
- **A host's other events.** An ask
  is taken as answered only by a Welcome built from its one-time
  KeyPackage into an event whose own link names the listing asked
  through and whose hosts' ask keys (`lk.ak`) include every key the ask
  was sealed to ([Governed by its hosts](#governed-by-its-hosts), asked
  for). That
  stops anybody who is not a host of the event asked into. It does not
  stop one who is: a host who opened the ask holds its KeyPackage, and the
  link and the ask keys are what they can write, since an ask key's
  public half is in the invitation and nothing ties it to the event that
  lists it. Such a host can write both into the state of another event
  they host and seat the asker there; the asker's device then draws that
  event as the one it asked into, accepted rather than held as a request,
  with its own title, date and hosts. The asker still sees which event it
  is and can leave it. Closing this needs an ask key a host cannot list
  in another event; that is not specified.
- **A lost device.** An event whose only host has one device loses its
  host with that device. Clients SHOULD ask a host with one device to add
  a co-host or link a second device before founding.
- **Display fields can grow.** Only `v`, `x` and the size are strict, so
  a client that adds or widens a display field cannot make another client
  refuse a commit.

## IPR

This document is dedicated to the public domain under CC0 1.0.

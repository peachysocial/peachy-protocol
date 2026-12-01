<!-- SPDX-License-Identifier: CC0-1.0 -->
# Specifications

The specifications of the protocol Peachy's apps speak for private
conversations, and of the MLS core that implements it.

## [Device identity](identity.md)

Revision 4, 2026-11-26.

This document describes how a Peachy device is identified: signing in, the
device key, the server-signed credential an MLS leaf carries (`pdc1`, or a
bot's `pdc3`), the account identity key, letting a new device in, and the
security code two people compare.

## [Delivery](delivery.md)

Revision 3, 2026-11-26.

This document describes how a client moves sealed bytes through the Peachy
server: conversation handles, the wrapped envelope, per-device mailboxes,
commits and Welcomes, the KeyPackage directory, sealed media, and which
builds the server serves.

## [Sealed messages](sealed-messages.md)

Revision 3, 2026-11-26.

This document describes what a Peachy device puts inside an MLS group: the
envelope, message frames, control frames, typing, the group's own state, and
seating and removing devices.

## [Message formats](formats.md)

Revision 3, 2026-11-26.

This document describes the golden tables that pin message frames,
reactions, receipts, edits, deletes, the group's state and the security code
on real bytes.

## [Account store](account-store.md)

Revision 3, 2026-11-26.

This document describes how a person's settings and lists are sealed under
an account key the server never holds (Peachy's own store-review accounts
excepted), and kept the same on all their devices.

## [Profiles](profiles.md)

Revision 2, 2026-11-22.

This document describes how a person's name and photos are sealed under a
profile key and handed to the people they talk to, and what the server keeps
in plaintext.

## [Calls](calls.md)

Revision 2, 2026-11-22.

This document describes how a call's media keys come from the conversation's
MLS epoch, how call signals are encoded and sealed, and the ringing every
client runs.

## [MLS core](mls-core.md)

Revision 3, 2026-11-26.

This document describes the MLS profile every Peachy client speaks
(ciphersuite 0x004F, extensions, group policy, key packages) and the `mls/`
workspace that implements it.

## [Metadata](metadata.md)

Revision 5, 2026-11-29.

This document describes what the Peachy server holds about private
conversations, for how long, and what it never holds.

## [Key transparency](transparency.md)

Revision 1, 2026-11-26.

This document describes the public log of every account's keys and
certified devices, and of who holds each handle and phone number: what is
logged, the rpcs and their gates, the proofs a client checks and where they
travel, the auditor, and what a door refuses under `Require`.

## [Transparency auditing](transparency-auditing.md)

Revision 1, 2026-11-20.

This document describes the key transparency log's auditor interface: what
an auditor is given, what it checks, and how its signature comes to be
required.

## [Bots](bots.md)

Revision 2, 2026-11-26.

This document describes bots: the bot credential, the chat's bot keys, how
members address a bot leaf, the OK in a chat a bot founded, throttling, and the rules the
core judges.

## [Encrypted events](events.md)

Revision 5, 2026-11-29.

This document describes an event held as a private group that only its
hosts change: the event's key of the group's state and the rules every
device judges it by, answers, the invitation a link holder reads, the event
link and the governed inbox behind it, and what the server learns.

## [Changelog](CHANGELOG.md)

What changed on the wire and in the core's API, and what a client of your own
must do about it.

## [Upgrading from 0.2.0 to 0.3.0](upgrading-0.3.md)

Revision 1, 2026-11-24.

This document walks a client of your own from 0.2.0 to 0.3.0, step by step:
the removed core functions, the account key on every start, the two-key
account key, the new proto fields and rpcs, and the leaf update that
announces bot support.

## IPR

This document is dedicated to the public domain under CC0 1.0.

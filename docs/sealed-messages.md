<!-- SPDX-License-Identifier: CC0-1.0 -->
# Sealed messages

**Status:** describes the protocol as implemented by the `peachy-protocol`
0.3.0 release. **Revision:** 3, 2026-11-26. **Editor:** Peachy Social, Inc.

This document specifies what a Peachy device puts inside an MLS group: the
envelope every sealed byte travels in, the plaintext of an application
message, the control frames that share the group with it, typing, and the
group's own state carried in its GroupContext. It also covers how members
seat and remove devices, and what a device keeps when it signs out. With it,
the `mls/` workspace and the golden fixtures, an independent client can
produce bytes the official apps open, and open theirs.

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY" and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
(RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as
shown here.

| Term | Meaning |
|---|---|
| conversation id | A lowercase, hyphenated UUID string, for example `0f8e2a1c-5b7d-4e9a-8c3f-2d1b6a9e7c40`. |
| group id | The MLS `group_id`: the UTF-8 bytes of the conversation id (36 bytes). Every exporter context and envelope key below uses these bytes. A client MUST refuse a group id holding `A-Z` where it founds, takes a Welcome or joins by an external commit (`is_canonical_group_id` in `mls/core/src/group.rs`). |
| actor id | A person's stable account key, a lowercase UUID. It is what MLS credentials name. |
| device id | A device's UUID, as `RegisterDevice` returned it. |
| frame id | The UUID a sender mints for one transcript message (`i`, below). Members name a message to each other by it. |
| envelope id | `MailboxEnvelope.id`: the server's name for one send, the same for every recipient. |
| base64 | RFC 4648 section 4, with `=` padding. |
| base64url | RFC 4648 section 5, without padding. |
| `‖` | Byte concatenation. |
| BE*n* | An unsigned big-endian integer of *n* bits. |

All JSON is UTF-8 (RFC 8259). A writer MUST NOT emit a duplicate key anywhere
in an object. Where this document says a parser is **strict**, the reader
MUST refuse the whole value when any object in it, at any depth, names a key
twice, compared after unescaping. A reader MUST ignore keys it does not know,
unless a section says otherwise. Key order is not significant, except in the
typing frame, whose bytes are pinned.

The ciphersuite is `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`. The core
refuses every `PublicMessage` but a resync's external commit. Credentials, key
packages, commits and the group's lifecycle are specified with the core
(`mls/core`) and in [Device identity](identity.md#the-mls-leaf).

## The layers

One sealed message passes through four layers. From the outside in:

| Layer | What it is | Who can read it |
|---|---|---|
| `SendSealed` request | Recipients, access keys, an `urgent` bit, the payload. | The server. |
| Envelope | `version ‖ nonce ‖ tag ‖ AES-256-GCM(...)`, keyed by the epoch it was sealed at (version 3), or by the group id (version 2). | Members of that epoch; for version 2, anyone who knows the group id. |
| MLS `PrivateMessage` | The application message, its content hint in `authenticated_data`. | Members of that epoch. |
| Plaintext | A transcript frame, a lane frame or a resend ask. | Members of that epoch. |

A typing frame replaces the MLS layer with a frame of its own
([Typing inside the group](#typing-inside-the-group)). A Welcome is never
wrapped in an envelope.

## The envelope

Every sealed byte a conversation sends (application message, commit, seat
ask, typing frame, call signal) is wrapped in an envelope before it reaches
the server. A member MUST seal version 3, keyed by the epoch it was sealed
at, except where one side holds no epoch of the group: a seat ask, a link
preview, a resync answer and a resync's external commit are version 2, keyed
by the group id. A receiver still opens a version 2 envelope of the other
kinds ([The wrapped envelope](delivery.md#the-wrapped-envelope)). The
envelope hides the group id, the epoch and the MLS framing. Its layout,
versions and kinds, and the `handle` that is the server's only name for a
conversation, are specified in
[The wrapped envelope](delivery.md#the-wrapped-envelope) and
[Handles and sender-addressed delivery](delivery.md#handles-and-sender-addressed-delivery).
A receiver MUST drop and acknowledge an envelope of a kind it does not
implement.

### Recipients and your own envelopes

Unless a section says otherwise, a send names every leaf of the sender's
current tree, its own device included ([Who to address](delivery.md#sending)). A device gets its own
envelopes back, recognizes them by nonce and acknowledges them unopened
([Own sends come back](delivery.md#own-sends-come-back)); MLS cannot decrypt
a member's own application message, so the sender records its own message,
and its own authorship, at send time.

## The anonymous door

`SendSealed` and `SubmitCommit` need no session. A sessionless call proves
instead that it may reach the recipients, with each recipient account's
access key ([Access keys](delivery.md#access-keys)), and, for a commit, that
it is a member of the epoch, with the epoch's send key
([SubmitCommit](delivery.md#submitcommit)). Access keys travel only inside
sealed messages (`ak`, [Keys of a frame](#keys-of-a-frame), and
[hellos](#hellos)).

## Size-hiding padding

**Application messages** are padded inside the AEAD with RFC 9420's
`PrivateMessageContent` padding, to a multiple of 256 bytes
(`APPLICATION_PADDING_BLOCK` in `mls/core/src/group.rs`;
`mls/core/tests/padding.rs`): transcript frames, lane frames and resend
answers alike.

**Commits** sent as a `PrivateMessage` are padded the same way to a target no
member's commit could exceed, computed from what every member holds alike,
the public tree as the commit's proposals leave it and the proposals themselves
(`mls/core/src/commit_padding.rs`; `mls/core/tests/commit_sizes.rs`):

1. The largest leaf node of the members that survive the commit, other than
   this commit's joiners, as it would be re-signed as a commit's leaf; plus
   one public key for each level of the tree (the base-2 logarithm of its
   width); plus one HPKE ciphertext for each of those members but one. An
   UpdatePath has at most one node per level and at most one ciphertext per
   other non-joining member, so no real commit is longer.
2. That, plus the commit's proposals, its signature, its confirmation tag and
   the AEAD tag. The proposals are counted as at least one inline
   GroupContextExtensions proposal holding the group's current extensions
   plus 64 bytes, so a rotation, a renewal and a change of the group state
   that grows it by 64 bytes or less are one length.
3. Rounded up to a multiple of 256 bytes.

A sender MUST pad every commit's `PrivateMessageContent` to exactly that
target; the padding is zeros. In a tree of 1,024 members or fewer the
target does not depend on where any member sits or which leaves a commit
last re-signed. A renewal that brings the sender a
credential or capability list larger than its leaf now holds is the one
input not from the tree: a sender MUST add that growth, measured against its
own leaf, to every surviving leaf's figure (what it still shows is in
[The floor](metadata.md#the-floor)). A credential's length is fixed by its
fields ([Format](identity.md#format)). A leave, the one standalone proposal
the protocol takes ([Leaving](#leaving)), is padded to the 256-byte block
like a message. A commit of leaves counts each leave by reference (34 bytes)
toward its proposals, within the floor of step 2. A resync's external
commit is a `PublicMessage` and carries only its envelope's padding, so its
length can show the shape of the tree around the joining device.

**In a tree of more than 1,024 members** step 1 counts, in place of one
ciphertext per other member (about 1.2 KB a member, 5.9 MB at 5,000), the
ciphertexts of the longest UpdatePath any non-joining member could send:
for each member, along its direct path, the size of each copath node's
resolution with this commit's joiners left out, and the largest of those
sums. Step 3 then rounds up to the next step of a ladder that starts at
16 KiB and grows by a quarter at each step, in whole 256-byte blocks. Every
member computes the same figure from the same public tree, so a commit's
own length names no committer. In a sparse wide tree, the next commit's
padded length can narrow where the previous committer sits.

**Welcomes** are padded inside the encryption by a GroupInfo pad of zeros
(`peachy_welcome_pad`; [The padded Welcome frame](delivery.md#the-padded-welcome-frame);
`mls/core/tests/welcome_padding.rs`, `mls/core/tests/welcome_inner_length.rs`).
A padded Welcome's length gives the server the tree's shape and the state's
size to the block. Cores older than 0.3.0 send Welcomes unpadded.

**Typing frames** are padded to 128 bytes
([Typing inside the group](#typing-inside-the-group)), **link previews** with
spaces to 256 bytes ([The preview](#the-preview)), and **account-store values
and self-notes** by their own rule ([Self-notes](#self-notes)).
**Attachments** are padded to a size bucket before they are sealed
([Padded objects](#padded-objects-version-3)).

**Envelopes** are padded to at least 512 bytes and above that to a Padmé
bucket ([The wrapped envelope](delivery.md#the-wrapped-envelope)).

Padding does not hide that a message was sent, when, to which devices, or
the bucket an attachment falls in.

## Content hints

Every application message a device seals, except a call signal, carries a
**content hint** in its MLS `authenticated_data`, readable when the message
itself will not open (`mls/core/src/hint.rs`):

```text
authenticated_data = 0x70 ‖ 0x01 ‖ hint ‖ commitment (16)
```

`commitment` is the author's commitment
([Asking for a message again](#asking-for-a-message-again)): 16 bytes for a
message that may be asked for again, zeros for every other.

| Hint | Name | Sent on | What a receiver does when it cannot open the message |
|---|---|---|---|
| 0 | default | Call records. | Show a "couldn't be opened" placeholder now. Ask for nothing. |
| 1 | resendable | Transcript messages. | Hold a hidden placeholder, send a resend ask, and show the placeholder only if no answer arrives within 1 hour (3,600,000 ms). |
| 2 | implicit | Receipts, resend asks, resend answers, history shares, hellos, group events. | Count it and show nothing. |
| 3 | resendable lane | Reactions, edits, deletes. | As for 1. |

Rules:

- A sender MUST set the hint as in the table. Commits carry none.
- A call signal on the MLS lane carries no hint: its `authenticated_data`
  MUST be `0x63 0x01` followed by 16 zero bytes
  ([The two lanes](calls.md#the-two-lanes)), which a receiver reads as no
  hint.
- `peek_message` in the core reads a message's epoch, hint and commitment
  without any key.
- A receiver MUST treat AAD that does not start with `0x70 0x01`, or a hint
  value it does not know, as "no hint", and a message with no hint as
  implicit. Nothing the server says stands in for a hint.
- The hint also sets the send's `urgent` bit: set for hints 1 and 3, clear
  for 0 and 2 ([The urgent bit](delivery.md#the-urgent-bit)).
- A receiver SHOULD hold at most 200 hidden placeholders; a 201st shows the
  one due soonest. A held loss is always shown in the end.
- An answer to a resend ask clears a hidden placeholder only if it is of the
  same class: a transcript answer clears one held for hint 1, a resent lane
  frame one held for hint 3.

The hint is authenticated once the message opens, and is not confidential
from members; the envelope hides it from the server.

Fixture: `mls/fixtures/formats/content-hint.json`.

## What an application message holds

A receiver classifies the decrypted plaintext of an application message:

1. First byte `0xFF`: a **transcript frame**.
2. Otherwise, UTF-8 JSON object with a non-empty string `peachy`:
   - `"resend-ask"`: a [resend ask](#asking-for-a-message-again).
   - any other value: a **lane frame**, dispatched on that value.
3. Anything else MUST be dropped.

The author of any of these is the MLS sender: the actor id in the decrypted
leaf credential. No frame names its own author, except typing, which is not
an MLS message.

## Transcript messages

A transcript message is something a person wrote. It is sent with
`urgent = true`, content hint 1, and a `client_message_id` derived from the
frame's `i` under a secret only the sending install holds, never `i` itself
([Idempotency](delivery.md#idempotency)). It names the objects it points at
only inside the ciphertext.

### The frame

```text
byte 0    0xFF   (never a UTF-8 lead byte)
byte 1    0x05   (the frame version)
byte 2..  UTF-8 JSON object
```

A reader MUST classify the frame as:

| Condition | Result |
|---|---|
| byte 1 greater than 5 | too new: the client SHOULD say that an update is needed to read it. |
| byte 1 less than 5, no `0xFF` lead, invalid UTF-8 (fatal decoding), not a JSON object, or `i` missing or not a UUID | unreadable. |
| otherwise | a message. |

Fixture: `mls/fixtures/formats/payload.json`.

### Keys of a frame

| Key | Type | Required | Meaning and rules |
|---|---|---|---|
| `i` | string | yes | The frame id, a UUID minted by the sender. Read case-insensitively, then lowercased. |
| `t` | string | yes | The words. A non-string reads as `""`. |
| `a` | array | yes | Attachment pointers, possibly empty ([Attachment pointers](#attachment-pointers)). |
| `p` | object | no | A place: `{"n":name,"c":context,"la":lat,"lo":lng,"r":radius_km}`. `n` is trimmed and MUST be non-empty, `|la|` ≤ 90, `|lo|` ≤ 180, `r` > 0 or read as 0. Otherwise `p` is dropped. |
| `r` | string | no | The parent's frame id, for a reply. Ignored when equal to `i`. Threads are one level deep: a sender replying to a reply MUST name the top-level parent. |
| `b` | `true` | no | Only with `r`: the reply is also shown in the main transcript. |
| `m` | array | no | Mentions: `[{"u":actor id,"h":handle}]`, at most 10, resolved by the sender against the roster. An entry without a string `u` is dropped. `h` is lowercased; `""` when absent. |
| `ma` | `true` | no | The message mentions everyone in a group. |
| `ak` | string | no | The sender's access key: base64 of exactly 16 bytes (22 characters and `==`). Anything else reads as absent, and the rest of the frame survives. |
| `pk` | string | no | The sender's profile key: base64 of exactly 32 bytes (43 characters and `=`), read by the rule `ak` is. A sender includes it only once the server holds the access key it derives ([Sharing the key](profiles.md#sharing-the-key)). |
| `x` | integer | no | The disappearing timer in seconds, 1 to 2,419,200. **Fails closed**: an `x` present with any other value makes the whole frame unreadable. |
| `lp` | object | no | A link preview ([Link previews](#link-previews)). |
| `kt` | string | no | The sender's key transparency proofs: standard base64 of a proof set, at most 16,384 bytes before encoding. Read by the rule `ak` is: anything else reads as absent. It never decides whether the message is shown. |
| `ev`, `st`, `ge`, `c` | object | no | Keys of features outside this specification (`ge` is a group-link event, `c` a call record). A client that does not implement them MUST NOT draw a frame carrying `ge` or `c` as a person's message. |

Rules for writers and readers:

- A malformed optional key is dropped and the rest of the frame decodes,
  except `x`.
- A key the reader does not know is ignored.
- A sender MUST write `x` equal to the conversation's current timer (`dis`,
  [The group's own state](#the-groups-own-state)) and omit it when the timer
  is off.
- A sender SHOULD include `ak` so recipients can reach it through the
  anonymous door. Whether it does MUST NOT depend on whom it has blocked
  ([Blocked accounts](#blocked-accounts)). `ak` and a [hello](#hellos) are
  the only ways a key travels.

### Attachment pointers

Each element of `a` is a pointer to a sealed object:

| Key | Type | Meaning |
|---|---|---|
| `o` | string | Object key, `sealed/<uuid>.bin`. |
| `k` | string | base64 of the 32-byte AES-256 key. |
| `n` | string | base64 nonce: 12 bytes for version 1, the 4-byte nonce prefix for versions 2 and 3. |
| `d` | string | base64 SHA-256 of the true plaintext (its first `s` bytes). |
| `s` | number | True plaintext size in bytes. |
| `m` | string | MIME type. |
| `w`, `h` | number | Width and height in pixels; 0 when unknown. |
| `ms` | number | Duration in milliseconds; 0 when none. |
| `c` | string | Average color as `#rrggbb`, or `""`. |
| `f` | string | File name, or `""`. |
| `v` | number | Pointer version. Absent means 1. Written only when 2 or more. |
| `cs` | number | Chunk size. Written only when `v` ≥ 2. |

A numeric field that is not a finite number greater than 0 reads as 0, and
every number is floored. A reader MUST choose the decryption by `v`, never by
looking at the object:

| `v` | Object format |
|---|---|
| 1 | One-shot AES-256-GCM: `ciphertext ‖ tag(16)`, the 12-byte nonce from `n`, no AAD. Read only. |
| 2 | A `PSA2` object ([Chunked objects](#chunked-objects-psa2)). Read only. |
| 3 | A padded `PSA2` object ([Padded objects](#padded-objects-version-3)). Every sender MUST write version 3. |

**Upload.** A sender calls `CreateUpload` with `UPLOAD_KIND_FILE`,
`SEALED_CLASS_ATTACHMENT`, content type `application/octet-stream` and the
exact ciphertext length, and PUTs the ciphertext to `upload_url` with header
`content-disposition: attachment`, or sends a larger object in parts
([Resumable upload](delivery.md#resumable-upload)). The returned `object_key`
goes in `o`. The send that carries the pointer MUST NOT name the object
outside the ciphertext.

**Download.** The object is at `<media_base_url>/<o>`, `media_base_url`
from `GetMeResponse`. A reader MUST compose the URL itself and MUST NOT
follow a URL found in a message. The object is deleted 30 days after upload,
so a recipient SHOULD download it when the envelope arrives. A 403, 404 or 410
means it is gone. A reader of version 1 MUST check `d` before showing
anything. A reader of version 2 or 3 MAY open each chunk as it arrives
([Reading as it arrives](#reading-as-it-arrives)), but MUST NOT show any of it
before `d` has been checked over the whole file.

**Limits.** A file is at most 90 MiB of plaintext. An object is at most
100,000,000 bytes; the largest padded object is 94,461,405 bytes.

### Chunked objects (PSA2)

```text
header (32 bytes, big-endian):
  "PSA2" (4) ‖ version 0x02 (1) ‖ 0x000000 (3)
  ‖ chunk_size BE32 ‖ plaintext_size BE64 ‖ chunk_count BE32
  ‖ nonce_prefix (4) ‖ 0x00000000 (4)

object = header ‖ chunk_0 ‖ … ‖ chunk_{count-1}
chunk_i = AES-256-GCM(key, nonce = nonce_prefix ‖ BE64(i),
                      aad = header ‖ BE32(i), plaintext slice i)   (ciphertext ‖ tag16)
```

- `chunk_count` = ceil(`plaintext_size` / `chunk_size`), and 1 for an empty
  plaintext. Chunk *i* starts at byte 32 + *i* · (`chunk_size` + 16).
- The object is exactly 32 + `plaintext_size` + 16 · `chunk_count` bytes.
- A reader MUST refuse non-zero reserved bytes, a `chunk_size` of 0, a
  `chunk_count` that does not match, and an object of any other length. A
  header version other than 2 is "too new".
- Chunk size: 64 KiB for a plaintext up to 16 MiB; 2 MiB for 512 MiB or
  more; otherwise ceil(size / 256) rounded up to a multiple of 64 KiB.
- The chunk key and nonce prefix MUST be fresh per object.

### Padded objects (version 3)

Before sealing, the sender pads the plaintext with zero bytes to a bucket:

```text
bucket = 541
while bucket < size: bucket = bucket + ceil(bucket / 20)
```

The `PSA2` header states the padded size, and the chunk size is chosen from
the padded size. The pointer's `s` is the true size. A reader MUST require
the header's size to be at least `s` and every byte past `s` to be zero, and
MUST check `d` over the first `s` bytes. A reader MUST accept any zero tail,
whatever bucket it reaches.

Fixture: `mls/fixtures/formats/chunking.json`.

### Reading as it arrives

A chunk's tag covers the header and the chunk's index, so chunk *i* is
authenticated at its position as soon as its last byte has arrived. A reader
of version 2 or 3 opens the object incrementally:

1. Once 32 bytes are in, read the header with every refusal of
   [Chunked objects](#chunked-objects-psa2); for version 3 the header's size
   MUST be at least `s`. A header whose object would be longer than
   100,000,000 bytes is a refusal, made before anything is allocated for it.
2. Whenever the whole of chunk *i* is in (its plaintext length plus 16 bytes),
   open it, check that every byte at or past `s` is zero, and only then keep
   its bytes below `s`. A reader MUST NOT keep any byte of a chunk whose tag
   has not verified.
3. A byte beyond the object's exact length is a refusal.
4. When every chunk is open and nothing is left over, check `d` over the
   first `s` bytes. On any refusal, at any step, the reader MUST discard what
   it kept for this object and show the attachment as unreadable.

A reader MUST NOT show, play, store or pass on any of the kept bytes before
step 4 has passed: only `d` proves they are the one file the pointer
describes. A download that breaks off resumes at the start of the first
chunk that has not verified ([Download](delivery.md#download)). The vectors
of `mls/fixtures/formats/chunking.json` are fed to openers in arbitrary
slices.

### Link previews

`lp` is a preview the sender built: `{"u":url,"t":title,"d":description,
"dt":published_ms,"im":pointer}`.

- `u` MUST start with `https://` (case-insensitive), be at most 4096
  characters, and appear in `t` of the frame as a whole link: followed only
  by closing punctuation and then whitespace or the end.
- `t` and `d` are clipped to 500 UTF-16 code units, never splitting a
  surrogate pair. `dt` greater than 0 is floored, else 0.
- `im` is an attachment pointer, read by the rules of `a`.
- A preview with neither a title nor a readable image is dropped. A
  malformed `lp` is dropped and the words survive.

### Disappearing messages

When a frame carries `x`, every device deletes the message `x` seconds after
its countdown starts:

- For the author's own devices, the countdown starts at send.
- For anyone else, it starts when the device first shows the message in an
  open, attended transcript, or at the time of a read note from another of
  that person's devices, whichever is earlier. A note stamped in the future
  counts as now.

Expiry deletes the words, attachments and local records. It sends nothing.
Timed messages MUST NOT be included in history shares or own-device
history hand-offs. Fixture: `mls/fixtures/formats/disappearing.json`.

## Lane frames

Lane frames are JSON application messages with a `peachy` tag. Each is sent
with the hint its section names, `urgent` as that hint sets it, and its own
retry key, the same on every retry of one send, never derived from the
message it names or from its content ([Idempotency](delivery.md#idempotency)).
A reaction, an edit and a delete are retried as a message is, in order per
conversation. Every frame parser in this section is strict. A frame with an
unknown `v` MUST be dropped. The MLS sender is the frame's author.

### Reactions

```json
{"peachy":"react","v":1,"m":"<frame id>","e":"👍"}
{"peachy":"react","v":1,"m":"<frame id>","x":true}
```

- `e` MUST be exactly one emoji: one extended grapheme cluster, at most 32
  bytes of UTF-8, made only of `Extended_Pictographic` and
  `Emoji_Component` code points and U+200D, with at least one
  `Extended_Pictographic`, Regional Indicator or U+20E3.
- `"x":true` (a JSON boolean) clears the sender's reaction.
- Each person has at most one reaction per message. Per sender, the latest
  valid frame in mailbox order wins. An invalid frame does not clear an
  earlier one.
- Sent to the whole group, hint 3. Never a notification.

Fixture: `mls/fixtures/formats/reaction.json`.

### Receipts

```json
{"peachy":"receipt","v":1,"k":"read","m":"<frame id>"}
{"peachy":"receipt","v":1,"k":"lane","m":"<envelope id>"}
```

- `k` is `"read"`, `"delivered"` or `"lane"`; a receiver ignores any other
  value. A read or delivered mark is a high-water mark: it covers every
  earlier message by that author, and the latest mark by transcript position
  wins. Read implies delivered.
- `"k":"lane"` is a **lane mark**: `m` is the `MailboxEnvelope.id` of a
  reaction, an edit or a delete, never a message. A receiver MUST NOT keep
  or draw it, even when `m` matches a frame id it holds. A receiver MUST
  also take a `delivered` mark carrying `"l":true` (the JSON boolean) as a
  lane mark; a device MUST NOT send one.
- A device MUST NOT send read marks while the person's read-receipts setting
  is off. Delivered marks still go.
- **When a delivered mark is due.** A device owes a delivered mark when it
  opens an urgent frame from somebody else (hint 1 or 3), whether or not it
  applies the frame, but not for a frame that arrives in an answer to a
  resend ask. Marks are batched per conversation: a device SHOULD wait about
  1.5 seconds after the first mark falls due and then send one mark of each
  kind, naming the last message opened (delivered) or read (read). A device
  MUST NOT send a mark for a frame from its own account or from an account
  it has blocked ([Blocked accounts](#blocked-accounts)), and SHOULD NOT send
  a mark it has already sent for the same message, nor a delivered mark that
  a read mark it sends in the same batch, or has sent, covers.
- **A lane frame is owed the same follow-up as a message.** When a batch
  opened a reaction, an edit or a delete from somebody else and would
  otherwise send nothing, the device MUST send one lane mark, naming the
  newest such frame's envelope id; the "nothing new" rules above don't apply
  to it, and it moves neither line. So the server sees the same quiet send
  about 1.5 seconds after every urgent send a device opened.
- **Read marks are about messages only**, never a reaction, an edit or a
  delete ([G2](metadata.md#what-the-server-never-holds)).
- Hint 2. A receipt is never `urgent`.

**Routing.** A receipt is addressed like every other send, to every leaf in
the sender's current tree, a blocked account's included
([Recipients and your own envelopes](#recipients-and-your-own-envelopes)). A
device MUST NOT address a receipt to only the authors it covers.

**Spacing.** After a batch that sent anything, a device SHOULD send the next
batch into that conversation no sooner than min(300 s, max(1.5 s, 250 ms ×
devices)) later, where devices is the number of leaves in its tree; a read
made from a notification action MAY go at once.

Fixtures: `mls/fixtures/formats/receipt.json`, `mls/fixtures/formats/receipt-route.json`.

### Deletes

```json
{"peachy":"del","v":1,"m":"<frame id>"}
```

- Only the author may withdraw a message: the delete's MLS sender MUST equal
  the target's MLS sender, as this device recorded it. With no record, the
  author the device knows for the row is used. With neither, the delete
  waits.
- A receiver keeps waiting deletes per (frame id, sender), at most 512 frame
  ids per group, oldest forgotten first. When the target can be judged, every
  sender that fails the check is dropped, so a forged delete never blocks the
  real one.
- There is no time limit.
- Honoring a delete removes the words and attachments and leaves a
  tombstone ("This message was deleted"). Hint 3.

Fixture: `mls/fixtures/formats/delete.json`.

### Edits

```json
{"peachy":"edit","v":1,"m":"<frame id>","n":1,"b":"the whole new text"}
```

- `n` is the revision, an integer 1 to 10. `b` is the whole new text and MUST
  NOT be blank after trimming.
- Only the author may edit, judged as for deletes.
- A sender offers Edit for 24 hours after the original and for at most 10
  revisions. A receiver applies an edit received at most 48 hours after the
  target, only when `n` is greater than the revision it has applied, and
  never to a withdrawn message.
- Edits wait like deletes (512 ids per group; the highest revision per
  sender is kept). An edit never notifies. Hint 3.

Fixture: `mls/fixtures/formats/edit.json`.

### Asking for a message again

A device that cannot open a resendable message asks the group for it:

```json
{"peachy":"resend-ask","v":1,"m":"<envelope id>"}
```

`m` is the `MailboxEnvelope.id` of the message that would not open. The ask
is an application message to the whole group, hint 2. A device SHOULD send
at most 10 automatic asks per mailbox drain. A device whose own epoch is
behind the group's MUST rejoin instead of asking ([Rejoining](#rejoining)).

**Who answers.** Each of the author's devices that still holds the words
answers, idempotently. It MUST answer only when the asking device is a
current leaf and every person in the group now was in it when the message
was sent.

A transcript message is answered with:

```json
{"peachy":"resend","v":1,"m":"<envelope id>","d":"<asking device id>",
 "t":"…","a":[…],"p":{…},"i":"…","r":"…","b":true,"x":3600,"lp":{…},"st":{…}}
```

`t`, `a`, `p`, `i`, `r`, `b`, `x`, `lp` and `st` have the frame's meanings
and rules, `x` failing closed. A receiver places the words in the seat of
envelope `m`.

A lane frame is answered from the author's send log (frames kept for 14 days,
or the conversation's timer if shorter, at most 500):

```json
{"peachy":"resend-frame","v":1,"m":"<envelope id>","d":"<asking device id>","f":"<the lane frame, as sent>"}
```

`f` is the original frame's JSON text. A receiver MUST refuse an `f` that is
itself a `resend-frame` or a `resend-ask`. Both answers are hint 2.

**The author's commitment.** Every member can decrypt every answer, so the
lost message names its author in the 16 bytes after its hint
([Content hints](#content-hints)):

```text
commitment = SHA-256("peachy resend author v1"
                     ‖ u32be(len) ‖ group_id ‖ u32be(len) ‖ actor_id
                     ‖ u32be(len) ‖ secret)[0..16]
```

- `actor_id` is the sender's own. `secret` is the transcript frame's `i`,
  lowercased (a random UUID, which the answer carries back as its `i`), or,
  for a lane frame, its whole JSON text, which the answer carries back as
  `f`. A message with no such secret carries zeros and commits to nobody
  (`resend_secret_of` in the core).
- A resendable lane frame MUST carry `z`, standard base64 of 16 random
  bytes a receiver ignores, so its text cannot be guessed against a
  commitment. A stored send's salt SHOULD be the same on every retry of that
  send ([Sending](delivery.md#sending)).
- A receiver that cannot open a message keeps its commitment beside the
  hidden placeholder, and takes an answer only if the commitment computed from
  the answer's MLS sender and the secret the answer carries equals it. A
  mismatch is refused as `not_the_author`, and an answer for a message that
  carried no commitment as `no_commitment`. A refused answer moves nothing on
  screen.

- The order of refusals is `not_for_this_device`, `no_such_row`,
  `wrong_group`, `not_sealed`, `not_the_author`, `no_commitment`,
  `not_asked`, `already_held`. An accepted answer replaces a quotation
  ([History shares](#history-shares)).

**A frame that arrives again.** The same transcript frame (one sender, one
`i`) MAY reach a device in more than one envelope. A receiver:

- MUST file at most one row per (sender, `i`) in a group, and MUST NOT file
  again a frame it deleted or let expire.
- When a frame opens that it has not filed, MUST compute the commitment of
  (group, the MLS sender's actor, `i`) and, if a commitment it kept for an
  unopened envelope of that group equals it and that envelope's placeholder
  still stands, MUST place the message in that placeholder's seat, under
  the unopened envelope's id and at its time, and end its ask. It MUST NOT also file
  the message under the new envelope. Zeros and a frame with no `i` equal
  nothing.
- MUST check an answer that is for this device and from the committed author
  against the frames it has filed before drawing anything: if the answer's
  `i` from that sender is already filed under another envelope, or was
  deleted or expired here, it removes the placeholder and files nothing.
- MUST NOT show a frame or an answer whose placeholder stands at or before
  the time the chat was cleared on this account.
- MUST ask for one message at most 3 times. An ask MAY be made again only
  after this device is seated again in the group, or after a commit that
  adds a device to it; a commit that only updates a leaf does not count.

Fixture: `mls/fixtures/formats/resend.json` (`acceptCases`,
`commitmentCases`).

### History shares

A member who adds somebody MAY share recent history with them, and any
member MAY share with somebody already in the chat. A seat with no Add of
the device's own in front of it (from a listing ask, an approved request, a
group link's ask or an accepted invite) is an add too. A device offers a
share only when it holds a message it would share from before the earliest
seat the offer is for; event and invite cards and system rows don't count.
A share with a bot is this same share, naming the bot
([History to bots](bots.md#history-to-bots)). The share is one or more lane
frames, each at most 131,072 bytes of JSON before encryption, hint 2:

```json
{"peachy":"history","v":2,"share":"<uuid>","chunk":0,"chunks":1,
 "window":"days:30","for":"<actor id>","with":["<actor id>", …],"to":"person",
 "messages":[{"id":"…","by":"<actor id>","at":1790000000000,"text":"…","i":"…","r":"…","b":true,
               "ev":{"i":"<event id>","k":"<card key>"}}]}
```

- `window` is `"nothing"`, `"days:<n>"` or `"everything"`. `for` is the first
  person the share is for and `with` lists all of them when there is more
  than one.
- A reader MUST refuse a `v` other than 2 or a `to` other than `"person"`,
  and a `chunk` outside 0 to `chunks` − 1.
- `ev`, on an event card's entry, is the card's pointer as its envelope
  carries it (events are outside this specification;
  [Keys of a frame](#keys-of-a-frame)). A bad `ev` drops only the pointer.
- A shared message is a **quotation**: the sharer vouches for it. The
  original author's signature is not carried, so a member could put words in
  anyone's mouth with one. A reader therefore MUST file a quotation only:
  - for a message from before its device joined the group: an `at` in a
    whole second strictly earlier than the second of the join (the server's
    time of the latest Welcome that seated the device, else a lower bound
    such as its first join or its registration). With no join time known, a
    reader MUST NOT drop the share: it leaves the envelope unacknowledged
    and reads it again later;
  - and only from a gap the device really missed: an `at` in a whole second
    later than the newest non-quotation message it holds there from before
    the join;
  - into a seat that holds nothing, not even a placeholder: those words come
    back only from their author
    ([Asking for a message again](#asking-for-a-message-again)).

  Any other entry is dropped, and the rest of the share still files.
- After a reader imports a history transfer from another of its account's
  devices ([Handing history to your own new device](#handing-history-to-your-own-new-device))
  into a conversation, it MUST check every quotation in that conversation
  again against the messages it now holds there from before the join that
  are not quotations, and delete each whose `at` is in a whole second from
  the oldest such message's second to the newest's, both included. A
  quotation of a message the transfer carries is replaced by the transfer's
  copy, which also takes a message a share filed elsewhere back into the
  conversation the transfer names. The reader MUST write the transfer's
  messages before the check, and MUST NOT let a share's filing interleave
  with the check in the same conversation. A reader that files two direct
  chats with the same people as one checks the kept one the same way,
  against the latest of their joins. An honest share of a stretch the reader
  missed between two it holds is deleted too. A reader that cannot finish the check
  (no join known, a failed write) runs the import again before it counts it
  as imported.
- The author's own words, the original or a resend, always replace a
  quotation, and a second quotation never rewrites the first.
- A reader MUST name the sharer where the message is explained, and MUST
  keep the attribution when the words leave the app (Copy).

Fixture: `mls/fixtures/formats/history.json`.

### System rows in history

A device draws a group's system rows (a rule change, a join, a leave, the
disappearing timer, the group link's rows) from the commits and signed lane
frames it handles, so a device seated later gets them with the history:

- A person share carries them as `rows` on chunk 0, and a hand-off to the
  account's own device as `sr` on each conversation
  ([Handing history to your own new device](#handing-history-to-your-own-new-device)):
  oldest first, at most 500 (the newest), within the share's window, outside
  a chunk's budget. A `nothing` share carries none.
- An entry is `{"k","e","at","s","j",…}`: the kind (`group_link`,
  `member_left`, `disappearing_timer`), the epoch the change landed at (from
  1; a row with none is not handed), its original time, who did it, who it
  was about, then the kind's own keys. `at` is unix milliseconds; `s` and
  `j` are actor ids, absent or `""` for nobody. `member_left` needs `j` and
  may carry `ct`, how many left (from 1, default 1). `disappearing_timer`
  carries `sec`, the new timer in seconds (from 0). `group_link` carries
  `ev`: `link_on` (with `ap`: `true` when admin approval is on), `link_off`,
  `approval_on`, `approval_off`, `link_reset`, `who_can_join`, `policy`
  (with `pk`, one of `add`, `meta`, `post`, `join`, and `p` and `n`, the
  rule before and after, each `any` or `adm`, never equal), the subject
  events `denied`, `joined`, `requested`, `approved`, `added`, `invited`,
  `revoked` (with `ad`: `true` when an admin revoked it) and `removed`,
  which need `j`, and `listed`, `unlisted`, `shared`, `unshared` (with `c`,
  the community's name, or `""`). A reader drops an entry that breaks
  these, and reads `rows` or `sr` that is not an array as none.
- From a person share a reader takes rows by its quotation rule (above),
  counting the newest row it drew itself as held. From a hand-off it takes
  the rows from before it was first seated, or every row when it is not
  seated yet.
- A reader keys each row from the entry alone, so two copies make one, and
  draws it at its original time. It never passes a handed row on, and never
  lets one decide anything: that reads only rows it drew itself.

### Hellos

A hello hands its sender's access key to everyone in the conversation, so
that a member who never sees the sender write can still reach them through
the anonymous door ([Access keys](delivery.md#access-keys)).

```json
{"peachy":"hello","v":1,"ak":"<access key>"}
```

- `ak` is read exactly as a transcript frame's `ak`
  ([Keys of a frame](#keys-of-a-frame)). A hello without a valid `ak` MUST
  be dropped. A receiver keeps `ak` under the MLS sender's actor id, never
  for its own account.
- Parsing is strict: a duplicate key, a trailing comma or a `v` other than
  the number 1 makes the payload not a hello. An unknown extra key is
  ignored.
- Hint 2, never `urgent`, its own retry key, the same on every retry of one
  send ([Idempotency](delivery.md#idempotency)), addressed like every send
  ([Recipients and your own envelopes](#recipients-and-your-own-envelopes)).
  A hello is never shown, never notifies, and is owed no delivered mark.

Every reader MUST accept a hello. A client MUST:

1. send one hello to the whole tree after it has applied a Welcome;
2. send one hello to the whole tree after it has applied a commit, its own
   included, that brings into the tree an account that was not in it
   before (a new device of an account already there, or of its own
   account, does not count);
3. wait a random time of up to 30 seconds before either;
4. send it through the anonymous door when it holds the key of every
   account in its tree, and with its session otherwise;
5. include `ak` in every transcript frame;
6. not let whether it sends a hello, or to whom, depend on whom it has
   blocked ([Blocked accounts](#blocked-accounts)).

A hello owed is written down, so a relaunch inside the wait still sends it.
A second reason before the first hello has gone keeps the earlier time and
sends one hello under a fresh retry key. A hello that cannot go yet is tried
again a minute later and given up a day after its latest reason. A tree
that holds only the sender's own account is owed nothing.

Fixture: `mls/fixtures/formats/hello.json`.

### Admin orders

A community's admins manage the groups it owns without being in them. An
admin sends an `order` in the community's own group; members' devices check
it against that group's `adm` and carry it out with an ordinary commit in the
target group. The admin never holds the target group's keys.

```json
{"peachy":"order","v":1,"o":"<16 bytes, base64url>","at":1789516800,"g":"<group id>","k":"rm","p":["<actor id>"]}
```

| `k` | Fields | Carried out as |
|---|---|---|
| `rm` | `p`: 1 to 50 distinct actor ids | their leaves removed, and each added to `ban` |
| `post` | `to`: `"any"` or `"adm"` | `pol.post` |
| `join` | `to`, and `wj` when set | `pol.join` and `wj` |
| `name` | `n` | the name |
| `unshare` | `c`: a community id | that community taken out of `sh` |
| `unban` | `p`: as `rm` | each taken out of `ban` |

`o` is 16 random bytes, unpadded base64url. `at` is the sender's clock in
whole seconds. `g` is a group id, or `"*"` with `rm` and `unban` only: every
group the community owns. Any other `k` MUST be dropped. No order adds
anyone, makes an admin or reads anything.

A device reads a community's authority only from the community group it
pinned ([Pins](#pins)); an order in any other group is dropped. It takes an
order only when the MLS sender is a person leaf whose actor is in that
group's `adm` at that epoch, `at` is at most 7 days old and at most 5
minutes ahead, and `o` is new. The target group must be under the community
([Pins](#pins); `under_community`, door call `underCommunity`). A device
that is in the target group and may make the change under the group's
policy ([Only admins edit group info](#only-admins-edit-group-info)) waits a
random 2 to 20 seconds, reads both groups again and commits. After its
commit lands it sends:

```json
{"peachy":"order-done","v":1,"o":"<the order's o>","g":"<group id>"}
```

An order is done for a group when the change is in its state at the epoch a
device reads; a device that finds it done does nothing. `order-done` is a
hint for the admins' log, never an input. A device about to send into a
group first carries out any order it can, without the wait. An order nobody
carries out lapses 7 days after `at`. A device that may remove but not ban
removes, and until an admin's device adds the ban no device seats anyone a
live `rm` names (`readdBlocked`), until an `unban` taken after it. Orders are
ordered by when this device took them, never by `at`. A community admin's
device re-adding someone a live `rm` names sends the `unban` first.

Both frames are sent with hint 2 (implicit), so neither wakes a device: an
order is carried out when a member's device next runs. A device that does
not hold the community's group (a bot, a guest community's member) never
sees an order, and sends to the target's tree as it stands until a member
carries the order out. The core decides whether an order is taken and what carrying it out commits; every client replays one
golden table of cases through it.

A device MUST NOT send a `join` order with `to` of `"adm"` for a group the
`dir` marks `au` (the literal `true`); `order_refusal` (door call
`orderRefusal`, asked by `encode`) answers `{"refused": "auto-join"}`. A
device that receives one carries it out like any other `join` order.

### Guest orders

A group one community owns can be shared into guest communities. The
owner's admins remove anyone; a guest's admins remove the people their
community placed, by a `guest-order` checked against a record the shared
group holds.

**The share record** is the group's `sh` entry for a guest,
`{"c", "n", "gg", "sd", "p"}`, written only by the group's admins. In a
group that is not governed, a guest order acts on nothing and no device
places anyone by a tag in `p`.

- `c` and `n` are the guest community's id and name.
- `gg` is the guest community's group id.
- `sd`, the guest admins digest, is `base64url(SHA-256("peachy guest admins
  v1" ‖ 0x00 ‖ for each entry of the guest group's `stk`, sorted by key: key
  ‖ u8 len(actor) ‖ actor))` ([Commit stamps](delivery.md#commit-stamps)).
  The accepting device writes `sg` and `sd` on the share offer
  ([Invites](#invites)) from the guest group it holds; the offering device
  copies them into the entry.
- `p` is one 8-character tag per person the guest placed,
  `base64url(SHA-256("peachy guest seat v1" ‖ 0x00 ‖ group id ‖ 0x00 ‖
  actor)[..6])`, concatenated, sorted and distinct; at most 512 tags across
  all of `sh`. The commit that seats a guest's person writes their tag under
  that guest and removes it from every other's; a removal strips it. Nobody
  in the owner's tree is tagged.

**The frame** goes, hint 2, into the shared group, or into the guest's
group for a member of both to forward unchanged:

```json
{"peachy":"guest-order","v":1,"o":"<16 bytes, base64url>","at":1789516800,"g":"<group id>","c":"<guest community id>","gg":"<guest group id>","k":"rm","p":["<actor id>"],"ks":[{"a":"<actor id>","k":"<stamp key>"}],"a":"<signer actor id>","s":"<64 bytes, base64url>","ac":"<96 bytes, base64url>"}
```

| `k` | Fields | Carried out as |
|---|---|---|
| `rm` | `p`: 1 to 50 distinct actor ids | the named people the guest placed, removed |
| `leave` | none | everyone the guest placed, removed, and the guest taken out of `sh` |
| `keys` | `l` | the record's `sd` moved; nobody removed |

- `ks` is the guest group's `stk` as the signer holds it. `s` is the
  signer's stamp key signature, for the guest group, over `"peachy guest
  order v1" ‖ 0x00 ‖ lp(o) ‖ BE64(at) ‖ lp(g) ‖ lp(c) ‖ lp(gg) ‖ lp(k) ‖
  BE16(n) ‖ lp(p)… ‖ admins digest(ks)` (`lp`: a u8 length, then the bytes;
  `p` sorted, `n` its count).
- `ac`, required, is the signer certificate: the signer's account identity
  key `ik` (32 bytes) and its signature (64) over the guest signer statement
  for `gg`, `a` and the stamp key `ks` gives `a`
  ([The account identity key](identity.md#the-account-identity-key)), as
  unpadded base64url, exactly 128 characters. It is made at every sign, and
  covered by neither the signature nor the id. A frame whose `ac` is missing
  or isn't 128 characters, 96 bytes and a usable key is not an order.
- An order's id is `base64url(SHA-256("peachy guest order id v1" ‖ 0x00 ‖
  lp(o) ‖ BE64(at) ‖ lp(g) ‖ lp(c) ‖ lp(gg) ‖ lp(k) ‖ BE16(n) ‖ lp(p)… ‖
  lp(a))[..16])`. It is local, never on the wire; a re-signed copy keeps it.

**Key links.** `l` carries up to 4 links `{"f": <an admin set>, "s":
<signature>}`, each signed by a key of `f` over `"peachy guest keys v1" ‖
0x00 ‖ lp(gg) ‖ digest(f) ‖ digest(to)`, `to` the set the change left. The
core signs one, with the committer's stamp key, in every commit that changes
a governed group's `stk`, and keeps the newest 4 in the state as `glk`,
oldest first, within 6 KiB, the newest always kept. The signing door
attaches the longest suffix of `glk` that leads to the current `stk`, and
signs nothing from a guest group copy that is not settled.

An order stands on the record when `ks`'s digest is `sd`, or when a path of
links leads from `sd`'s set to `ks`, each link's `f` the set the path is at
and its signature verifying. A key keeps the actor the record, or the first
set on the path naming it, gives it; a step naming a known key under
another actor is not taken. The search backtracks over the order's links
and those of other copies held for that guest (at most 16, verified copies'
first). The signer's name comes from `ac` alone (step 5b).

**Sending.** When a guest admin change commits, one `keys` order goes into
each shared group the guest lists, from the committing device when its
account is in the new set, else from the first device in the new set that
merges it, after a random 2 to 20 seconds, unless one for the new set was
already seen there. A guest admin's device records each `rm` and `leave`
before signing, and sends it again (same `o`, `at` and fields, re-signed
under the current `ks`) when its last send failed, the guest's admins digest
moved, or a day passed. An order closes when a settled copy of the group
shows it done (`gone`), when its signer leaves the guest's admins
(`not-admin`), or 7 days after `at`.

**Judging.** One core function decides, in order:

1. Drop it when it doesn't parse, names another group, or is more than 7
   days old or 5 minutes ahead.
2. Leave it when this device holds no state for the group.
3. Drop it when `sh` doesn't name `c` with that `gg`; leave it when the
   entry has no `sd`.
4. Drop it when `s` doesn't verify under `a`'s key in `ks`, or `ac` doesn't
   verify under its own `ik` over (`gg`, `a`, the key `ks` gives `a`)
   (`bad-signature`).
5. Drop it when its id was closed here (`seen`). An id closes only when this
   device carried a verified copy, or a verified copy judged against a
   settled copy of the group is `leave` `in-place`. Copies are held keyed by
   id and the SHA-256 of their wire, and relayed by the same key.
   - 5a. Wait, holding the copy, when `ks` isn't the record or reached from
     it by valid links (`unknown-keys` when no link's `f` is the record, else
     `bad-link`).
   - 5b. Wait while this device can't prove that `ik` is `a`'s
     (`signer-unproven`): proven when `a` is its own account and `ik` the
     identity key of the account key it holds, when `ik` is a current pin
     for `a`, or, for an `a` with no pin and no retired key, when a key
     transparency search this device made found `ik` in `a`'s live value at
     a head less than a day old (never a proof bundle); under `REQUIRE` a pin
     proves only once it is itself proven, or marked verified (the account
     store's `verifiedKey`). The server's directory is never asked. A
     waiting copy gets one search for its signer, at most 8 in flight per
     guest group, none while key transparency is off
     ([Key transparency doors](mls-core.md#key-transparency-doors)).
6. Leave it when the group's state is not governed (`ungoverned`).
7. Wait while the stamp-set digest the server answers for the guest group's
   handle is unread or isn't `ks`'s. The server can only delay an order this
   way.
8. Leave it when this device doesn't hold the owner community's group, or
   may not make the change under the group's policy.
9. Carry it out. A person goes only when seated, not this device's, in
   neither the owner's tree nor the group's `adm`, placed by this guest (a
   tag in its `p`, or its tree when this device holds it) and by no other.

A copy is **verified** when its latest judging passed steps 4, 5a and 5b,
and **standing** when it also passed step 7. Copies rank by receipt order,
never `at`, and an unverified copy never displaces a verified one: at most
4 verified copies of one id and 64 open per signer, 2 unverified copies of
one id per MLS sender and 64 in all, and 512 copies on the device. Any
member can make a device hold copies it signed itself, within these caps.
The host
book (`guestHost`) decides the hold and the closing for every client.

A guest's removal never bans. The device waits a random 2 to 20 seconds,
judges again and commits; before sending into the group it carries out any
order it can, without the wait. No `order-done` is sent or read for a guest
order. When an owner's admin stops sharing with a guest, the same rule names
who goes. Every client replays one golden table of cases through the core.

### Resync confirmations

```json
{"peachy":"resync-confirm","v":1}
```

A device whose copy of a governed group is settled sends this frame, hint 2,
to the asking account's devices only, when it takes a seat ask from a
device that already holds a leaf in its tree (the roots door's
`seatAskStep` answers `confirm`; `resync_confirm(group_id, asker_device)`
gives the wire, or nothing for an unconfirmed copy, a bot's device or an
asker with no leaf).

When the group's copy is unconfirmed and the MLS sender is a person (not a
bot, not this account) whom this account's records name for the group, the
frame confirms the copy ([Confirming a copy](delivery.md#confirming-a-copy)),
since it opens only at an epoch descending from the reader's own join. It
is read leniently: keys besides
`peachy` and `v` are ignored, and only a `v` other than 1 drops it. The core
writes and reads it as `encodeResyncConfirm` and `parseResyncConfirm`.

## Typing inside the group

A typing indicator is not an MLS application message. It is a frame keyed
from the epoch, wrapped in an envelope of kind 4 and relayed without being
stored ([Typing](delivery.md#typing)).

```text
unsigned  = {"peachy":"typing","s":<ms>,"t":<true|false>,"u":"<actor id>","v":1}
statement = "peachy typing signature v1" ‖ 0x00 ‖ u32be(len) ‖ group_id
            ‖ u64be(epoch) ‖ unsigned
plaintext = {"g":"<base64 signature>","peachy":"typing","s":<ms>,"t":…,"u":…,"v":1}
padded    = plaintext ‖ 0x00 …   (to a multiple of 128 bytes, at least 128)
key       = MLS-Exporter("peachy typing v1", context = group_id, length = 32)
frame     = nonce (12) ‖ AES-256-GCM(key, nonce, padded)   (no AAD)
```

- The JSON keys MUST be written in exactly this order (alphabetical), with
  no whitespace. `t` true means "still composing", false is an explicit
  stop; `u` is the composer's actor id; `s` is the sender's clock in
  milliseconds, strictly increasing per sender; `g` is standard base64 of the
  Ed25519 signature by the sender's own leaf signature key over `statement`.
  A real frame is two blocks, 284 bytes.
- The nonce MUST be fresh and random per frame.
- A receiver strips trailing `0x00` bytes and parses strictly: a duplicate
  key, another `v`, an empty `u`, a non-boolean `t`, an `s` that is not a
  whole number, a `g` that is not 64 bytes, or a frame missing `g` or `s` is
  ignored, as is a frame whose `u` is its own actor or that does not open.
- A receiver MUST drop a signed frame unless the signature verifies, with
  `verify_strict`, under the leaf key of a current leaf whose credential names
  `u`, at the receiver's own epoch. It MUST drop a frame whose `s` is more
  than 120 seconds from its own agreed clock (its wall clock corrected by the
  server's, [The live lane's replay window](calls.md#the-live-lanes-replay-window);
  a sender stamps `s` on its own), and one whose `s` it has already taken
  from that leaf in that epoch. There is no high-water mark: an older stamp
  still inside the window that was never taken is accepted.
- `t: true` is a heartbeat. A sender sends it on the first keystroke and
  every 10 seconds while composing. It sends `t: false` after 3 seconds
  idle, when the field is emptied, or when the conversation closes. A
  receiver expires an indicator 15 seconds after the last `true`, and clears
  it when a message from that person arrives.
- A device MUST NOT address typing to the devices of an account it has
  blocked, and sends none into a conversation with no other account left
  once they are taken out ([Blocked accounts](#blocked-accounts)).

Fixture: `mls/fixtures/formats/typing.json`.

### The key is the epoch's exporter secret, not the application ratchet

Heartbeats on the application ratchet would spend a generation for every
receiver and could push a sleeping device past the 1000-generation limit.
The exporter secret is per epoch, so every member derives the key and the
leaf signature names the sender.

## The group's own state

A private group's state is the GroupContext extension `peachy_group_meta`,
type `0xF1A9` (RFC 9420 private-use range). Its value is UTF-8 JSON, at least
1 byte and at most 16 384 bytes, or 65 536 for a community's own group in
the long form ([A long directory](#a-long-directory);
`mls/core/src/group_meta.rs`); a receiver refuses a commit past the cap. It
is changed by a `GroupContextExtensions` proposal in a commit. A joiner
reads it from the Welcome.

Rules for the proposal:

- It MUST change this extension and nothing else, and MUST add `0xF1A9` to
  `required_capabilities` (keeping what is there). The core checks this
  (`group_meta_change`).
- Every leaf MUST advertise `0xF1A9` in its capabilities.
- PSK proposals, ReInit and SelfRemove are refused. A member cannot commit a
  Remove of its own leaf; how it leaves is in [Leaving](#leaving).
- The proposal travels inline in its sender's own commit. A proposal by
  reference is refused ([The proposal rules](mls-core.md#the-proposal-rules)).

### The value

```json
{"v":1,"n":"Sunday climbers","adm":["<actor id>"],"pol":{"add":"any"},"dis":86400}
```

| Key | Type | Meaning |
|---|---|---|
| `v` | 1 | Format. A reader MUST refuse any other value. New keys are added; existing keys never change meaning. |
| `n` | string | The name ([The name is in the group](#the-name-is-in-the-group)). May be empty. |
| `t` | string | The topic. Peachy's clients draw it under no chat's name since 2026-11-30; a group without `d` shows it in its info as its description, and a community's listing still shows an entry's copy. Same character rules as `n`, at most 1,000 scalars and 4,000 bytes ([Long topics](#long-topics)). Written only when non-empty. |
| `a` | object | The group photo ([The group photo](#the-group-photo)). |
| `d` | string | The description ([The group description](#the-group-description)): the character rules of `t`, line breaks allowed, at most 480 scalars and 1,920 bytes. Written only when non-empty. |
| `adm` | array | Admins: 1 to 64 distinct actor ids. A group whose `adm`, `pol`, `lk` and `ban` all read is a policy group ([The group's policy](mls-core.md#the-groups-policy)). |
| `pol` | object | The policy ([Policy](#policy)). |
| `stk` | array | Stamp keys: 1 to 64 entries `{a, k}`, an admin in `adm` and their account's Ed25519 stamp key for this group (base64url, 32 bytes), computed by the core from the admins' leaves ([The stamp keys are the leaves'](delivery.md#the-stamp-keys-are-the-leaves)). With `pol.meta` of `"adm"` it makes the group governed ([Commit stamps](delivery.md#commit-stamps)). |
| `dm` | `true` | A direct chat: a 1:1, a note to self, or an unnamed chat of several people. Every member is an admin and the name is empty ([A direct chat](delivery.md#founding-a-conversation)). |
| `dis` | integer | The disappearing timer in seconds, 1 to 2,419,200. Absent means off. |
| `ban` | array | Banned actor ids ([Bans](#bans)). |
| `lk` | object | The group link, `{"k":…,"r":…,"a":"any"|"adm"|"off"}`; on a community's own group, the community link's key ([The community link's key](#the-community-links-key)). Other group links are out of scope ([Bans](#bans)). |
| `inv` | object | Marks an invite ([Invites](#invites)). |
| `pnd` | object | The group's pending invites, invitee to inviter ([Invites](#invites)). |
| `cg` | string | This group is community `cg`'s own group, never drawn as a chat. Never beside `cm`. |
| `dir` | array | Only beside `cg`: the community's open groups, `[{g, n, t?, k, au?, rb?, ra?}]` ([A long directory](#a-long-directory)): group id, copies of its name and topic, its join key, `au` for a group everyone joins, `rb` its reading bots ([bots.md](bots.md)), `ra` its own admins (1 to 64 distinct actor ids). Written only by an admin, except as [Only admins edit group info](#only-admins-edit-group-info) allows. |
| `dl` | `true` | Only beside `cg`: the long form of the directory ([A long directory](#a-long-directory)). Anything but the literal `true` reads as absent. |
| `dto` | array | Only beside `cg`: groups an admin took out of the directory, newest last, at most 64, written only by an admin. No member lists such a group again, nor one it holds an honored successor of. |
| `cm` | string | This group belongs to community `cm`. Never beside `cg`. |
| `jk` | string | Only beside `cm`: the open group's join key, 16 bytes as 22 base64url characters. Absent: the group is not listed. |
| `acp` | any | Advanced Chat Privacy: while on, no member's app sends the conversation's messages to Peachy's AI notification feature (outside this specification) or to a bot ([bots.md](bots.md)). |
| `ev` | any | State of a feature outside this specification. |
| `ee` | object | This group is an encrypted event: its time, place and the host's choices ([The event state](events.md#the-event-state)). Written only by the founding commit and never removed. |
| `xdir` | array | In a community's own group: further listed groups, `[{g, n, t?, k, rb?, ra?, o?, on?}]`, at most 40, never with `au`. `o` and `on` name the community that owns a group shared in; no `o` is a group brought in. |
| `lst` | object | `{"c":<community id>,"k":<join key>}`: this group is brought into community `c`, its join inbox opened by `k`. |
| `sh` | array | The communities this group is shared with, `[{"c":…,"n":…,"gg"?:…,"sd"?:…,"p"?:…}]`, at most 10, in the order they accepted ([Guest orders](#guest-orders)). |
| `glk` | array | In a governed group: the key links between its admin sets, `[{"f":<an admin set>,"s":<signature>}]`. Written only by the core ([Guest orders](#guest-orders)). |
| `wj` | string | Who can join, as words for a listed group's join sheet. The character rules of `t`, line breaks allowed. |
| `lr` | string | A listed group's reader key: 16 bytes, unpadded base64url, the only key that reads and clears the listing's inbox ([A listed group's inbox](#a-listed-groups-inbox)). Written only by an admin. |
| `own` | string | In a community's own group or an organization's group: the owner's actor id, read only while `pol.meta` is `adm` and the person is in `adm`. Any admin may move it; it is never removed. |
| `og` | object | In a community's own group: `{"o":<organization id>,"g":<its group id>}`, the organization group whose admins this community's `adm` carries ([Pins](#pins)). |
| `org` | string | In an organization's group: the organization's id. |
| `prev` | string | The group this one was founded again from, written at the founding ([A commit the policy refuses](delivery.md#a-commit-the-policy-refuses)). |
| `bot`, `bots`, `bat`, `bap` | | The chat's bots ([The chat's bot keys](bots.md#the-chats-bot-keys)). |

The parser is strict. A value that does not parse is unreadable, and an
unreadable value is not a rename: the reader keeps what it showed before.

A writer MUST carry through, unchanged, every key it does not mean to change,
including `adm`, `pol`, `dm`, `dis`, `acp`, `lk`, `ban`, `inv`, `cg`, `dir`,
`cm`, `jk`, the out-of-scope keys and any key it does not know.

Fixtures: `mls/fixtures/formats/group-meta.json` for the value;
`mls/fixtures/rosters.json` for the policy.

### A long directory

A community's own group lists its open groups in `dir`, in one of two forms:

| | Short form | Long form |
|---|---|---|
| Marked by | no `dl` | `"dl": true` |
| `dir` entries | at most 40 | at most 200 |
| An entry's `t` | a copy of the group's topic | never written |
| The whole value | at most 16,384 bytes | at most 65,536 bytes |

- A reader on this core takes a `dir` of up to 200 in either form and
  refuses the whole value past that; a receiver holds a commit only to its
  form's byte cap. The writer holds every change to its form's entry count
  (`check_directory_form`).
- A device writes `dl` only when every leaf, a bot's included, lists
  `peachy_long_directory` (0xF1B7), as this core's leaves do. A leaf seated
  later is not checked; one without 0xF1B7 refuses a `dir` past 40, and its
  core a value past 16,384 bytes.

### Long topics

A group's topic `t` is at most 1,000 Unicode scalars and 4,000 bytes of
UTF-8; a reader before 0.3.0 refuses the whole state past 500 scalars or
1,000 bytes. Every writer carries through a topic another device wrote. `wj`
stays at 500 scalars and 1,000 bytes.

### The group description

A group's description `d` is what the group says about itself at length:
what it is for, its rules, its links. It is drawn in the group's info (a
two-line preview under its name, and a page holding all of it) and on the
card at the top of a group request, never in a list or a header.

- **The rule.** The character rules of `t` with a line break (U+000A, only)
  allowed, at most 480 Unicode scalars and 1,920 bytes of UTF-8. A writer
  trims its ends and refuses, never repairs, one that breaks the rule. Empty
  is no description, and is written as the key's absence.
- **Lenient on read.** A `d` that is not a string, or breaks the rule, reads
  as no description. It never makes the value unreadable, and a writer
  carries it through like any key it does not mean to change.
- **Who changes it** is judged like the name: under `pol.meta`, by the same
  check every member's core runs before a merge
  ([Only admins edit group info](#only-admins-edit-group-info)).
- **The row.** A commit that changes it draws "<name> changed the group
  description.", or "<name> removed the group description." when it takes it
  away. The row is drawn from commits a device applies, and is not handed in
  history ([System rows in history](#system-rows-in-history)).
- **No phase.** A reader before `d` keeps it as a key it does not know, and
  carries it through its own commits.

Fixtures: `descriptions` and `descriptionReads` in
`mls/fixtures/formats/group-meta.json`.

### The name is in the group

The name lives only in the group's state. The server never holds it, except
in the store-review login's demo conversations, whose other members it runs
([Security considerations](identity.md#security-considerations)).

- `n` is at most 100 Unicode scalar values.
- It MUST NOT contain C0 or C1 controls, U+007F, bidi controls (U+200E,
  U+200F, U+202A to U+202E, U+2066 to U+2069), U+00AD, U+180E, U+200B,
  U+200C, U+2060 to U+2064, U+FEFF, U+115F, U+1160, U+3164, U+2800, or tag
  characters U+E0000 to U+E007F. U+200D is allowed.
- A name that breaks a rule is refused, never repaired. A writer MUST NOT
  commit one. A reader MUST treat a value carrying one as unreadable.
- An empty name is allowed. The client then titles the conversation from
  its roster.

### The group photo

`a` has exactly these nine keys:

| Key | Value |
|---|---|
| `v` | 3 |
| `o` | `sealed-meta/<lowercase uuid>.bin` |
| `k` | base64 32-byte key |
| `n` | base64 4-byte nonce prefix |
| `d` | base64 SHA-256 of the plaintext |
| `s` | plaintext size, 1 to 5,000,000 |
| `m` | `image/jpeg`, `image/png` or `image/webp` |
| `cs` | chunk size, at least 1 |
| `x` | the delete token: 43 base64url characters |

The object is a version 3 sealed object, uploaded with no session through
`CreateSealedMetaUpload` ([Upload](delivery.md#upload)), never
`CreateUpload`. It stays pending until an accepted commit lists it in
`SubmitCommitRequest.meta_object_keys`, and is deleted 7 days after upload if
none does; once kept, it lasts until a member deletes it. A client that
cannot use that door MUST NOT set a group photo. The member
who replaces the photo SHOULD delete the old object with
`DeleteSealedObject{object_key, delete_token}`. A reader composes the URL from
its own `media_base_url`, never from the value.

### Policy

`pol` is `{"add":…,"meta":…,"acp":…,"rm":…}`, each `"any"` or `"adm"`.
Absent keys take defaults: `add` any, `meta` any, `acp` adm (any in a DM),
`rm` adm. `pol.bot` is in [The chat's bot keys](bots.md#the-chats-bot-keys).

Two more keys, changed only by an admin, are kept by devices and read past
by the core: `pol.post`, who can send messages (`"adm"`: only admins post to
the transcript, members still react and reply in threads, a device drops a
post that breaks it, and a value that does not read means `"adm"`), and
`pol.join`, whether a listed group's admins approve joiners. A device that
reads them MUST write them explicitly (`"any"` or `"adm"`) and MUST NOT
delete them; a missing key reads as `"any"`. A drop by a commit that also
changed something else, while some leaf does not list the capability that
reads the key (`0xF1AE` for `post`, `0xF1AF` for `join`), is an accident: an
admin's device that reads the key waits a random 2 to 20 s and, if it is
still missing, commits the prior value. Any other drop stands.

Every member's device judges every commit before merging it (`judge_commit`
in `mls/core/src/policy.rs`) by [The group's policy](mls-core.md#the-groups-policy).
A device that founds a group MUST write `adm`. The server does not enforce
the policy: a commit that breaks it is accepted into the order, every honest
member refuses to merge it, and the group cannot advance past it.

### Only admins edit group info

Under `pol.meta: "adm"`, every member's core (`judge_commit`) refuses a
commit from someone not in `adm` that changes any key of the state: the
name, topic, photo and timer, `adm`, `own`, `og`, `cg`, `cm`, `lst`, `xdir`,
`sh`, `lk`, `lr`, `pol`, `wj`, and every key the core does not know. A plain
member may still:

- write `inv`, answering their own invitation ([Invites](#invites)), at most
  512 bytes;
- add entries to `dir`, keeping every entry in order, each new one a group
  it did not list and `dto` does not name, with no `au` and an `ra` that
  reads when present, leaving `dir` at most 40 entries and 8 KiB of JSON;
- move an entry of `dir` or `xdir` whose `ra` names them: its `k`, `n`, `t`
  and `ra` only.

A device MUST found a community's own group, an organization's group and
every group a community lists with `pol.meta: "adm"`, `pol.rm: "adm"` and
`stk` naming its own stamp key (a **governed** group). A group founded
otherwise is never brought under the rule in place: an admin founds it again
([A commit the policy refuses](delivery.md#a-commit-the-policy-refuses)).

**Only admins remove** in a governed group; a member leaves by themselves
([Leaving](#leaving)). Removing a leaf of somebody `adm` names takes an
admin whatever `pol.rm` says, and the core refuses a commit that would leave
no one in `adm` holding a leaf (deny code 29).

**Only admins commit** in a governed group, other than a member's
[own-scope commits](delivery.md#own-scope-commits). A member leaves by
proposal and adds nobody else. A device that rejoins a governed group takes a Welcome back only from someone
in `adm` of the state it kept.

### Pins

A device takes a community's or an organization's admins only from a group
it pinned for it: a community's own group it founded, or else the first one
it was seated in whose `cg` names the community and whose handle the server
names for it; an organization's group from the community group's `og`, only
while that group's `pol.meta` is `"adm"`. A pin moves only to the pinned
group's honored successor
([A commit the policy refuses](delivery.md#a-commit-the-policy-refuses)), of
several the one whose handle the server names. Any other group claiming
the same `cg`, `og` or `org` changes nothing.

A group is under a community, for its orders, its listed inbox's seating
and every copy a device writes into it, only if it is governed, its own `cm`
or `lst.c` names the community, and the pinned group's `dir`, or an `xdir`
entry without `o`, lists it. An ungoverned group's `cm` or `lst` binds
nothing. An organization's communities are only its governed ones.

### Bans

`ban` lists actor ids that may not be added: lowercase UUIDs, no duplicates,
oldest first, at most 100. An empty list is the same state as no list, and a
writer MUST omit it rather than write `[]`. A writer adding a 101st entry
drops the oldest.

- An Add of a banned actor is refused by every member, whoever commits it
  (deny code 22).
- Only an admin may change `ban`.
- To let a banned person back, an admin first commits a meta that removes
  them from `ban`, then adds them in a second commit.

An implementation that never writes `lk` MUST still carry `lk` and `ban`
through and honor them when judging commits: an `lk` whose `a` is `any` lets
any member add, whatever `pol.add` says.

A group may also carry `lb`, its link's refusal list
([The refusal list](#the-refusal-list)). Policy does not judge it; like any
unknown key, an implementation MUST carry it through unchanged.

### The refusal list

`lb` lets a banned person's own client refuse the link's preview, while the
delivery service learns nothing about who is banned. It is
`{"s": <32 random bytes, 43 unpadded base64url characters>, "b": <unpadded
base64url of 9-byte entries>}`.

- **An entry** is a 6-byte beacon and a 3-byte check. The beacon is
  `HKDF-SHA256(ikm = X25519(s, P), salt = group id, info = "peachy link ban
  v1" || S)` cut to 6 bytes, where `P` is the banned account's identity key
  mapped to its Montgomery form and `S = X25519(s, 9)`. The check is the
  first 3 bytes of `SHA-256("peachy link ban entry v1" || actor id ||
  beacon)`. An entry is live only while its check matches an actor in
  `ban`, so lifting a ban needs no change to `lb`.
- **The writer.** An admin's device that bans an actor whose identity key it
  holds adds their entry, drops dead ones, keeps at most 100, and mints `s`
  with the first. A ban without an entry is valid.
- **The block.** A preview writer whose group carries `lb` adds `b` to the
  preview ([The preview](#the-preview)): `{"s": S, "n": <16 random bytes>,
  "t": <100 six-byte slots>}`, all unpadded base64url. Each live beacon
  gives one slot, `HMAC-SHA256(beacon, "peachy link ban tag v1" || n)` cut
  to 6 bytes; every other slot is random, and the slots are shuffled.
- **The test.** A joiner holding its account key computes its own beacon
  from `X25519(a, S)` and looks for its slot. On a match the client shows
  nothing of the preview.

`mls/fixtures/link-ban.json` pins every step.

### The community link's key

A community's link is `https://pchy.app/c/<slug>#<k>`. The slug goes to the
server; `k` never does. `k` is the `k` of the community's own group's `lk`:
16 random bytes, exactly 22 unpadded base64url characters, whose last
character's 4 spare bits are zero. A fragment that is anything else reads as
no key. From `k`, by HMAC-SHA256 keyed with its 16 bytes over an ASCII label:

| Value | Label | Taken as |
|---|---|---|
| link id | `peachy community link id v1` | the first 16 bytes, version-4 and variant bits set, as a lowercase UUID |
| join key | `peachy community link join v1` | the first 16 bytes |

The link id stands in for a group id: an ask is signed for it and sealed
under it, and the link's inbox is the handle `SHA-256("peachy handle v1" ‖
link id)`, a head of its own that never commits, read with `r` and closed
while `lk.a` is `"off"`. Its send key is HMAC-SHA256 keyed with `lk.r`'s 16
bytes over `peachy community link head v1` (all 32 bytes).

- **Joining.** Once on the community's roster and not in its group, the
  joiner's device sends a signed seat ask (envelope kind 3) for the link id
  to the link's inbox, again every 12 hours until a Welcome lands, for up to
  7 days.
- **Seating.** While `lk.a` is `"any"` and the roster names the asker, a
  member's device seats them in the community's group, after checking the
  ask's proof for the link id against the asker's key package. It acks every
  other ask, a stranger's only after 5 minutes.
- **Reset** writes a fresh `k` and `r`, so a new link id, handle and join
  key.

### A listed group's inbox

A listed group (a community's open group, `cm` with `jk`, or a group brought
in, `lst`) takes asks in an inbox that is a head of its own, keyed as the
community link's is, from the listing's join key `k` (`jk` or `lst.k`) and
its reader key `lr`:

| Value | Derivation |
|---|---|
| listing id | HMAC-SHA256 keyed with `k`'s 16 bytes over `peachy listing id v1`, the first 16 bytes, version-4 and variant bits set, as a lowercase UUID |
| handle | `SHA-256("peachy handle v1" ‖ listing id)` |
| send key | HMAC-SHA256 keyed with `lr`'s 16 bytes over `peachy listing head v1` (all 32 bytes) |

The device that makes a fresh `k` and `lr` opens the head before writing
either anywhere, so nobody can claim it first; only `lr` reads and clears
the inbox, and the head never commits. An ask names the group's own id, as
any seat ask does. `listing_inbox(k, lr)` (C `peachy_mls_listing_inbox`,
wasm `listingInbox`) derives every value in the table, the approval key and
each key's SHA-256 as JSON, every byte value unpadded base64url; an asker,
who holds only `k`, passes no `lr` and gets the handle and the two keys an
ask may present. Golden vectors: `mls/fixtures/listing-inbox.json`.

**Reset link**, by any admin of a governed group, writes a fresh `k` and `lr`, so a
new listing id and head. The admin's commit moves the directory entry to the
new `k`; once it lands, the old head is closed, and asks waiting there stay
readable with the old `lr` until they expire after 30 days. In a governed
group, the first admin device that sees a removal resets the link, so the removed
person or bot reads no later ask; unlisting the group or removing it from
its community closes its head too. In a listed group that is not governed
nothing resets the listing, so a removed member keeps reading its join asks.
A device that finds a fresh listing's
head already taken resets the listing.

A listing's inbox may instead be on the group's own handle, read by `k` (or
the approval key). An asker tries the listing's own head first and, when it
is not found, the group's own head with the same key. A device whose person
is an admin of both the group and its community gives such a listing a head
of its own, as Reset link does.

### A governed inbox

*Used by one kind of group so far, an encrypted event ([Encrypted
events](events.md), capability `0xF1B9`), whose hosts are its admins.*

A governed inbox is a listing's inbox ([A listed group's
inbox](#a-listed-groups-inbox)) that ANSWERS TO A GOVERNED GROUP'S HANDLE,
as a governed group's own link answers to the group ([Commit
stamps](delivery.md#commit-stamps)), and takes asks only for that group's
admins. It holds no keys of its own.

- **Opening it.** An admin's device opens the head naming the governing
  group's handle (`CreateHandleRequest.governed_by`), which must exist and
  hold a stamp set, with `inbox_only` and both hashes. It does so before the
  listing's keys are written anywhere anybody else reads, so nobody who
  derives the inbox from the link's key opens it first; a key whose head
  did not open is never opened again, and the link moves to fresh keys
  instead. The open carries a governor proof (below) whose op is
  `"peachy inbox open v1" ‖ verifier ‖ join key hash ‖ reader key hash`,
  the head's own.
- **The governor proof** (`GovernorProof`: `stamp`, `send_key`) rides every
  call that changes or reads the inbox: the open, the preview
  (`SetGroupLinkRequest.governor`), the read of the asks
  (`JoinInbox.governor`), their clearing
  (`AckJoinRequestsRequest.governor`) and the close
  (`CloseListingInboxRequest.governor`). `stamp` is the commit stamp over
  the governing handle at its CURRENT epoch with no new set, by a key of
  that handle's live set, whose "commit" is the inbox statement
  `"peachy governed inbox v1" ‖ inbox handle ‖ op`; `send_key` is the
  governing group's send key at that epoch, whose SHA-256 must be the
  verifier the handle holds now. The ops are the preview's link statement
  (as on a governed group's own link), `"peachy inbox close v1"`,
  `"peachy inbox fetch v2"`, and `"peachy inbox ack v1" ‖ SHA-256(the ids,
  lowercased, sorted, joined by a line feed)`. The proof names the inbox
  and the group, carries no time, and lands only until the group's next
  commit, which moves the send key. On a governed inbox the reader key
  alone changes and reads nothing. `SendJoinRequest` and
  `FetchGroupLinkPreview` are unchanged: anybody with the link asks and
  reads the preview. The core makes the proof
  (`inbox_proof`; C `peachy_mls_client_inbox_proof`, wasm `inboxProof`,
  Swift `inboxProof(groupID:inbox:op:)`, Kotlin `MlsClient.inboxProof`).
- **Who is an admin there** is whoever the governing handle's set says. A
  promotion, a demotion and an admin's leave are the group's own state
  commits, which move the set. An admin's removal takes them out of `adm`
  in a commit made before the Remove, while their leaf is still in the
  tree, so their key leaves the set first; the Remove then moves the send
  key past their device.
- **The admins' ask keys** (`lk.ak`). Each admin has an ask key for a
  listing, derived from their account's store key ([The held account
  key](account-store.md#the-held-account-key)) and the listing id, the same
  on all their devices: X25519, secret `HKDF-SHA256(store key, salt =
  empty, info = "peachy admin ask key v1" ‖ 0x00 ‖ listing id)`, clamped,
  the listing id as its lowercase UUID text in UTF-8.
  `lk.ak` lists them, `[{"a":<actor id>,"e":<ask key>}]`, the public half
  as unpadded base64url, at most 64. An admin's device writes its own
  entry, every other entry kept. A reader takes them through the core
  (`askKeys`), which reads them leniently (an entry that does not read is
  left out, as is a second entry for one actor) and cuts them to the
  state's admins, in `adm` order: an entry for anybody else is never a key
  of the inbox. A move to fresh listing keys writes the mover's own entry
  alone, since ask keys are per listing. The ask keys open asks and stamp
  nothing. The preview lists them beside its other keys, `ak`, a list of
  the keys alone.
- **An ask is for the admins alone.** It is sealed to every ask key the
  preview lists before it is sealed under the listing id:
  `0x02 ‖ n ‖ n × (R ‖ E ‖ w) ‖ c`, where `n` is one byte, 1 to 64, each
  slot (`R` and `E` 32 bytes each, `w` 48) names the ask key `R`
  it is for, and the asker draws a fresh 32-byte content key and, per ask
  key `R`, a fresh X25519 pair `(e, E)`;
  `w = AES-256-GCM(HKDF-SHA256(X25519(e, R), salt = empty, info =
  "peachy admin ask v1" ‖ 0x00 ‖ E ‖ R, L = 32), nonce = 0^12, content
  key)`; and `c = AES-256-GCM(content key, nonce = 0^12, the signed seat
  ask)`. A member who is no admin, or the server, opens the outer seal at
  most. An admin's device opens it with `openAsk` (C
  `peachy_mls_client_open_ask`), which tries only a slot naming that
  admin's key and answers nothing when there is none or it does not open.
  A reader refuses any other version byte: version 1, whose slots named no
  key, is no sealed ask.
- **What an admin's device does with an ask** is read from the keys its
  slots name, before anything is opened (`askFate` on the governed inbox
  codec: the ask, this admin's ask key, and the keys the state lists now,
  `askKeys`), so that every admin tells junk from another admin's ask at
  once:
  - **`mine`**: a slot names this admin's key. The device opens it; one
    that does not open there, or opens and is no signed seat ask, is
    cleared (acked) at once, since nobody else was meant to open that slot.
  - **`others`**: no slot names this admin's key, but one names another
    key the state lists now. It is left for that admin, whose device opens
    it or clears it as junk, and cleared here once it is 24 hours old: the
    asker's preview may have been read before this admin's entry was
    written, or after a move named the mover alone.
  - **`nobody`**: no slot names a key the state lists now (a former admin's,
    an old listing's, a made-up one), or it is no sealed ask. No admin can
    ever open it, so it is cleared at once.

  An ask that does not open under the listing id, or is no seat ask, is
  cleared at once too. So anyone holding the link can put asks in the
  inbox, but no admin's device leaves junk there longer than the next pass
  of a device of the admin its slots name. A verified ask that is stale or
  from the future is cleared once it is 24 hours old.
- **What the server meters.** Anybody can open a governed inbox, so the
  server charges a caller's address by the work it asks for: every
  governor proof by the keys of the governing set it can make the server
  try, at most eight governed inboxes in one fetch, each inbox once; and
  every ask by its bytes across all inboxes, with a governed inbox taking
  thirty asks from one address at once, then one a minute.
- **The carried key package.** The ask carries a one-time KeyPackage the
  asking device made for it and never published. The core keeps a record
  of each seat: `seatOpenedBy` answers whether the Welcome that seated
  this device opened that package (so only somebody who read the ask built
  it), and `keyPackageSpent` whether a package already seated a device in
  the group, so an ask carrying it again is a replay (C
  `peachy_mls_client_seat_opened_by`, `peachy_mls_client_key_package_spent`).
- **The link** (version 2). `https://pchy.app/g/#<fragment>`, the fragment
  1 version byte `0x02` and the listing's 16-byte key `k`, unpadded
  base64url: 17 bytes, 23 characters. It carries no group id, and `k`
  never reaches the server: the head is opened under the hash of the
  approval key, and a link holder presents the approval key to fetch the
  preview, to ask and to renew an ask. A reader MUST refuse any other
  version byte, any other length, and a `k` that `listing_inbox` refuses;
  a group-link reader refuses version `0x02`, as it refuses every version
  it does not know.

The core's one reader and writer of these forms is the governed inbox codec
(`encodeLink`, `decodeLink`, `askKeys`, `sealAsk`, `askFate`; C
`peachy_mls_governed_inbox_codec`, wasm `governedInboxCodec`, Swift
`GovernedInboxCodec`, Kotlin `Envelope.governedInboxCodec`), and an admin's
ask key comes from `askKey` (C `peachy_mls_client_ask_key`). Golden vectors:
the `governed` cases of `mls/fixtures/listing-inbox.json`.

### Invites

`inv` marks a two-person conversation that is an invitation into another
group: `{"t":tag}` while unanswered, then `{"t":tag,"r":"join"|"no"|"void"}`.

```text
t = base64url(SHA-256("peachy invite v1" ‖ 0x00 ‖ group_id ‖ 0x00 ‖ invitee_actor_id)[0..16])
```

The tag names the target group only to a device that already holds it.
`inv` is never written on a direct chat.

The inviter's device founds the invitation with the invitee's devices and its
own. Besides `t` and `r`, `inv` MAY carry `c`, the target group's member count,
an integer from 1 to 500, and `p: true`, meaning the inviter listed the invitee
in the target group's `pnd`. A reader treats each that does not read as
absent, and ignores any other key inside `inv`. The invitation's `n` is the
target group's name; it carries no `a` and names no member. A writer of `r`
MUST carry `c` and `p` through. An encrypted event's invitation also
carries `ee: true` ([Invited on Peachy](events.md#invited-on-peachy)).

**A share offer** is an invitation whose `inv` also carries `sh`,
`{"c", "n", "g", "k"}`: the owner community's id and name, the shared group's
id and its join key. It writes no `pnd` and sends no `added`. The invitee, an
admin of another community, lists the group in that community's `xdir` and
accepts with `r: join` plus `sc` and `sn`, that community's id and name, and
`sg` and `sd`, its community group's id and admins digest
([Guest orders](#guest-orders)), when that group has stamp keys. The
offerer's device adds `{"c": sc, "n": sn, "gg": sg, "sd": sd}` to the group's
`sh`, then seats the invitee. A writer of `r` carries `sh` through. A client
that does not implement sharing MUST NOT answer or serve an `inv` that
carries `sh`.

`dn: true` marks an invitation the inviter's account has served: the device
that seated the invitee, or found them already in the target group, commits
it, `r` left `join`, before it forgets the invitation. A reader takes only
the literal `true`. A device that reads `r: join` with `dn` ends the
invitation without seating anyone or writing the target group's state. A
later `r: no` or `r: void` carries `dn` through.

The invitee answers by a commit to the invitation's own state: `r: join` to
accept, `r: no` to decline. A bot writes `r: join` on each invitation it
receives. The device that sees `r: join` seats the invitee in the target
group by an ordinary add; one that can no longer do so writes `r: void`.

`pnd`, on the target group, is an object from each invited actor id to the
actor id of who invited them, at most 500 entries. A reader that cannot read
it treats it as absent and MUST still carry it through unchanged, and MUST NOT
write a `pnd` over it. A writer builds every change from the value on its own
tree, and MUST NOT add an entry to a list of 500. The inviter writes the
entry when it sends the invitation, where its own rule allows the meta
change, and sends the `added` group event then; the device that seats the
invitee removes the entry and sends `added` again. An `added` event is
backed when its subject is in the tree or is in `pnd` under the event's
sender; one only `pnd` backs is drawn without the invitee's name except on
the inviter's own devices.

A reader counts a `pnd` entry only while the inviter's own backed `added`
for it is the newest of that inviter's `added` events and the `revoked`
events about that invitee. Cancelling is a `revoked` group event about the
invitee, sent before the commit that removes the entry. It is backed when
its subject is not in the tree and its sender is an admin, or sent an
`added` about that invitee that this device kept while only `pnd` backed it;
`pnd` never backs it. A reader keeps, with the row, whether its sender was
an admin when it arrived, and counts a `revoked` against an inviter's
invitation only when the sender is that inviter or was an admin. Rows are
ordered by the server's time. A device of the inviter's that holds a counted
`revoked` for an invitation marked `p`, newer than its own `added`, writes
`r: void`. A cancel whose `revoked` was not sent MUST NOT remove the entry.

An invitation that closes without the inviter's device seating the invitee
ends the entry that inviter listed. After `r: no`, that device removes the
entry and sends no group event: a decline MUST NOT send a `revoked`. After
`r: void`, while the invitee is not in the tree, it sends `revoked` first;
for an invitee already in the tree it only removes the entry.

A device that declines an invitation as a block keeps its tag: it answers
`r: no` to every later invitation carrying that tag, whoever sends it, and
leaves the target group if it is seated in it directly.

## Membership

Every change of membership is a commit, built in one epoch, submitted with
`SubmitCommit`, and merged only after the server accepts it. A device MUST
clear a staged commit the server refused. An Add carries one Welcome per
added device in `SubmitCommitRequest.welcomes`. A device added later reads
nothing sent before its Welcome.

### Removal

A removed member reads nothing sealed at an epoch after its removal, since
every later epoch derives from secrets the removed leaf never held
(`mls/core/tests/removal.rs`). A Welcome that would move a group back to an
epoch the removed leaf held is refused
([Welcome semantics](delivery.md#welcome-semantics);
`mls/core/tests/stale_welcome.rs`).

- A device MUST remove the leaves the server names in `stale_device_ids`
  (revoked devices) that the core's `stale_leaf_removable` allows
  ([Revocation reaches a seated leaf through the roster](identity.md#revocation-reaches-a-seated-leaf-through-the-roster)).
  This only ever removes.
- A removal names the leaf by its index and its leaf key from one roster
  read, so a leaf that another commit emptied and refilled since that read
  is not removed ([The commit lifecycle](mls-core.md#the-commit-lifecycle)).
- Removing a person takes every leaf of theirs in ONE commit, one inline
  Remove per leaf (`remove_person`, `mls/core/tests/remove_person.rs`). A
  removed device with no leaf of its person left ends; with one left, it
  asks for its seat back.
- Messages a removed member already opened stay on its devices.
- A removal is not a device revocation.

**Who removed whom.** A Remove commit alone names no remover (cleanups and
rewinds are plain Removes too). A remover is named only by the signed
group event `{"k":"removed","s":<subject actor id>}` (`ge`, beside the
`added` and `revoked` events of [Invites](#invites)). A reader keeps it only
when the sender is not the subject, the subject holds no leaf in the tree,
the newest commit this device applied that took the subject's last leaf was
signed by the sender, and the event arrived within 10 minutes of that
commit. A subject the commit names as leaving took their own last leaf,
whoever committed it. Anything else is dropped. A reader that does not know
the kind drops it, as it does any unknown `ge` kind.

### Leaving

A member cannot commit its own removal (RFC 9420 §12.2), so another member's
device commits it (`begin_leave`, `follow_leave` and `commit_proposals`
in `mls/core/src/group.rs`; `mls/core/tests/leave.rs`,
`mls/core/tests/leave_lands.rs`):

1. The leaving device proposes the removal of each leaf of its own person,
   its own included (`begin_leave`): one Remove proposal per leaf, each sent
   alone to the group's leaves as a message (envelope kind 1, not urgent).
   It forgets the conversation at once, keeps the group as a **leaving
   stub** with a leaving record beside it (step 5), and writes the person's
   leave record, on which the person's other devices forget the group
   (`forget_group`, then `forget_remembered_roster`;
   [Record values](account-store.md#record-values)). A person alone in the
   group, with no leaf of anybody else's, forgets the group and sends
   nothing.
2. Every member's device takes each proposal through the message door, which
   takes a leave, an Update of its sender's own leaf and an Add, and no other
   proposal, and keeps it in the proposal store with the bytes it arrived as.
3. After the drain, each device that kept a leave waits a random 0 to 3
   seconds, catches up, and commits the proposals still kept: one commit
   naming each by reference and carrying nothing else (in a governed group,
   only an admin's device commits). The commit **carries the proposal
   messages it names**, in the same entry, ahead of the commit
   ([The carried commit](delivery.md#the-carried-commit)). A device never
   commits a leave of its own person. The server takes one commit for the
   epoch; the other devices clear theirs.
4. Every device that applies the commit, its maker included, takes the
   carried proposals through the message door first, then the commit. Who
   left is each person all of whose leaves the commit removed by that
   person's own proposals (`CommitOutcome::left`). A device the commit
   removes because its own person left asks for no seat back.
5. **The leave is sent again until it takes.** A different commit that takes
   the proposals' epoch first drops them, so the leaving device follows the
   group's commits through the stub (`follow_leave`): a commit that moves the
   group on with this device still seated gets the leave proposed again at
   the new epoch, once per epoch, to the stub's leaves (`leave_recipients`);
   the commit that removes this device ends the leave, and the group, its
   kept roster and the leaving record are forgotten. The stub is in no list
   and makes no commit or send of its own; only its commit entries are read.
   It survives a restart. A Welcome into the group's id, or forgetting the
   group, ends the leave. A commit this device cannot apply gives the leave
   up: the person's leaves stay in the others' trees until an admin removes
   them or they lapse past their grace
   ([Refreshing a seated leaf](identity.md#refreshing-a-seated-leaf)).

A Remove by reference is taken only when the leaf it removes belongs to the
person who proposed it, and is judged as theirs
([The proposal rules](mls-core.md#the-proposal-rules)).

### Seating a person's second device

A device that knows a group but holds no leaf in it, while the member list
still names its actor, sends a **seat ask** (envelope kind 3) to the
group's leaves, as specified in [Rejoin with a sealed seat ask](delivery.md#rejoin-with-a-sealed-seat-ask)
and [Seat asks are taken in once](delivery.md#seat-asks-are-taken-in-once).

**The member's answer.** A member's device seats the asker only when the
asker's person holds a leaf in its own tree, is its own person (but not a
device the account removed), or is someone it is itself still adding
(`pending_actors`), or is a person the group's state awaits (`aw`, a
person whose expired leaves were taken out,
[An expired device](bots.md#an-expired-device)); any other asker, and a
person whose last leaf it saw leave, is `NotAMember` (verdict 7). Seeing a person leave also drops them
from the roster a device keeps for a group it forgot
([A Welcome into a group this device knew](delivery.md#a-welcome-into-a-group-this-device-knew)).

### Seating your own new devices

A brand-new device knows no group id, and the server knows none to tell it,
so **every device seats its own account's other devices in every group it is
in.** After an approval, at start and on every sessions change, a device
lists its account's devices (`ListDevices`), keeps those that are live,
approved and account-certified, and adds each one that has no leaf. An Add of
the committer's own actor is always allowed by the policy.

### Rejoining

A device whose tree no longer matches the group (it missed a commit, the
mailbox reported `lost`, or its verifier disagrees with the head) forgets the
group and sends a seat ask addressed to the leaves it last saw. The core
paces it (`recovery_judge`, [Group recovery](mls-core.md#group-recovery)): a
fork or stranded rejoin of one group waits nothing the first time, then 10
minutes, doubling to at most 6 hours; a rejoin after a lost mailbox is not
paced. It keeps the envelopes it could not open; the reseat hands it the
envelope secrets of the epochs it missed, and each message then becomes a
placeholder and a resend ask to its author by its content hint
([Rejoin with a sealed seat ask](delivery.md#rejoin-with-a-sealed-seat-ask)).

Forgetting a group forgets its MLS state, not the device's history. A rejoin
is not a join for "sent before this device joined". The re-seated leaf keeps
its device id, and an author MUST NOT refuse its ask because it answered
that device id for the same message before the rejoin.

An ask the device sent before it forgot the group MUST NOT count as asked
once the device forgets the group or is re-seated: each such placeholder
goes back to unasked and is asked for again once the Welcome lands (within
the 10 automatic asks of that drain). The 14 days an ask may stand still run
from the message's arrival: a re-armed ask past them is not sent, and the
placeholder says it cannot be recovered.

Forgetting a copy keeps its roster, and the Welcome that brings the device
back is drawn against it
([A Welcome into a group this device knew](delivery.md#a-welcome-into-a-group-this-device-knew)).

### Blocked accounts

A block is a `contact` record in the person's account store
([Account store](account-store.md)). A block kept on the blocker's devices
is enforced only by them: a blocked person with a session can still fetch
the blocker's KeyPackages, add the blocker to a group and send to the
blocker's devices. A block the person also applies across Peachy
([`acrossPeachy`](account-store.md)) closes the directory between the two:
`FetchKeyPackages` and `ListPeopleDevices` answer each as having no device
for the other, and a signed-in `SubmitCommit` from one MUST NOT carry a
Welcome for the other ([SubmitCommit](delivery.md#submitcommit)). A
sessionless send names no sender and goes as before; the block's new access
key reaches the blocked person only in a conversation they still share.

- A device MUST identify the sender of anything it opens by the sender's leaf
  credential, never by a payload field.
- A device MUST NOT show a message, reaction, edit or typing indicator from a
  blocked account, and MUST NOT draw a notification for one.
- **A blocked account does not put the blocker in a group.** A device MUST
  answer an unanswered invitation from a blocked account `no` at once, and
  MUST NOT draw it or notify about it. A device seated directly in an
  ordinary group (no link, not a DM, room, community group or event chat) by
  a blocked account's signed Welcome MUST leave it as soon as it reads the
  tree ([Leaving](#leaving), with no leave record), and MUST NOT draw it or
  notify about it, unless this device already drew that group before.
- **A device MUST NOT send a blocked account anything in answer to it:** no
  delivered mark for its messages, reactions, edits or deletes, and no read
  mark naming its messages; no typing frame
  ([Typing inside the group](#typing-inside-the-group)); no reply to its
  call, in any conversation, a request included (no ring, no `Direct`
  ([Direct 1:1 calls](calls.md#direct-11-calls)), no `busy`, no
  `need_permission`); and no answer to its resend ask
  ([Asking for a message again](#asking-for-a-message-again)).
- **Everything else goes as before.** The device's own messages, reactions
  and keys (`ak`, `pk`) go to every leaf of a conversation that seats a
  blocked account, as do marks owed to somebody else. A block mints a new
  profile key and access key ([Rotation](profiles.md#rotation)), which a
  blocked person who shares a conversation still receives there, so they
  can still reach the blocker's devices without a session; the devices
  discard what arrives.
- Blocking across Peachy, which the person chooses separately, is held by
  the server ([The floor](metadata.md#the-floor)).

## Self-notes

A device writes to its account's other devices with `SendSelfNote`. The
payload is at most 1 MiB. `device_id` empty sends to every own device;
otherwise to one. Notes arrive as `MAILBOX_KIND_SELF_NOTE`. Every note is
signed by the sending device's own Ed25519 key (the one its MLS leaf
carries):

```text
payload = id (16 random bytes) ‖ note
k2(id)  = HKDF-SHA256(ikm = store_key, salt = empty,
                      info = "peachy self note v2" ‖ 0x00 ‖ id, L = 32)
body    = u8(len(sender)) ‖ sender ‖ BE64(issued_at_ms) ‖ json
sig     = Ed25519(sender's device key, "peachy-self-note-v2" ‖ 0x00 ‖ id ‖ body)
note    = 0x02 ‖ nonce (12) ‖ AES-256-GCM(k2(id), nonce, pad(body ‖ sig), aad = id)
pad(p)  = p ‖ 0x80 ‖ 0x00 …   (to a multiple of 256 bytes, always at least one byte added)
```

`store_key` is the held account key's first 32 bytes
([The held account key](account-store.md#the-held-account-key)).
`sender` is the sending device's device id (1 to 255 bytes). The JSON is at
most 65,463 bytes, less the sender id's length. The signature is inside the
seal, and the key domain differs from the account store's. This is
`note_seal_signed`, `note_sender` and `note_open_signed` in
`mls/core/src/account_store.rs`; fixture: `mls/fixtures/account-store.json`.
A note of any other version, the unsigned `0x01` included, is refused.

A receiver:

1. Reads the claimed sender (`note_sender`) and looks it up in its own
   account's device list. The device MUST be another of the account's devices,
   not revoked, approved, and certified by the account identity key; otherwise
   the note is dropped. A note sent to all of the account's devices reaches
   its sender too, which drops it here as its own.
2. Opens it against that device's signing key (`note_open_signed`), which
   refuses a note issued more than 7 days ago or more than 10 minutes ahead of
   the receiver's clock.
3. Drops a note whose id it has acted on in the last 7 days and 10 minutes
   (the longest a note stays fresh), so a note acts once.
4. Acts on a `transfer` note only while it is waiting for its own hand-off,
   and on a `history` note only when the asking device `d` is the sender.

`mls/fixtures/formats/self-note-trust.json` pins these rules. The account's
history goes only to a device on the approval chain
([Handing history to your own new device](#handing-history-to-your-own-new-device)).

A device MUST NOT send a `read` note while its account has no other live
device that could open it (approved, not revoked and holding the account
key, as `ListDevices` last told it), nor when it cannot tell.

| `peachy` | Body | Meaning |
|---|---|---|
| `read` | `{"v":1,"g":conversation id,"m":envelope id,"at":ms}` | The read position moved. Debounced to one per conversation per 2 seconds. Never for a message not yet sent. |
| `receipts` | `{"v":1,"g":…,"rc":{actor:{"r":[frame ids],"d":[frame ids]}},"re":{frame id:[reaction]},"rs":{actor:answer}}` | Receipt marks for a conversation, to a device just seated in it. At most 16 of each per reader, oldest first. `re` carries the reactions that stand, clears included. `rs` carries an encrypted event's answers to a device of the account newly in its tree ([Answers](events.md#answers)). |
| `transfer` | `{"v":1,"f":3,"ptr":pointer}` or `{"v":1,"f":3,"none":true}` | A history hand-off, or none to hand off. The pointer's key is sealed to the recipient device (`kb`, [Handing history to your own new device](#handing-history-to-your-own-new-device)). |
| `history` | `{"v":1,"d":device id,"f":held format}` | A device asks a sibling for a hand-off. |
| `calls` | — | Not specified here. A device that does not implement it drops it. |

### Signed notes

Every note is signed (above), since anyone who holds the account key could
seal an unsigned one.

### Handing history to your own new device

The device that approves a new device of the same account uploads a transfer
document as a sealed attachment and sends a `transfer` note to that device
only. The document is JSON:

```json
{"peachy":"transfer","v":1,"f":3,"conversations":[
  {"g":"<conversation id>","read":"<envelope id>","p":["<actor id>"],"q":true,
   "rc":{…},
   "messages":[{"id":"<envelope id>","i":"<frame id>","by":"<actor id>","at":1790000000000,
                "text":"…","r":"","b":false,"a":[pointer, …],"re":[reaction, …]}]}]}
```

- Messages are oldest first. `text` is omitted for a message with
  attachments and no words; a message with neither is dropped.
- `p` lists the members as the approver holds them; `q` is written only when
  the conversation is an unanswered message request. `rc` is always written.
- A **reaction** is `{"by":actor,"e":emoji,"s":mailbox position,"at":ms}`; in
  a `receipts` note `"x":true` takes the place of `e` for a clear. One with no
  reactor, or not exactly one emoji and no clear, is dropped, and a reactor
  repeated on one message keeps the first.
- An attachment whose object the approver could not re-upload goes without
  `o` and `k`.
- For a conversation the device did not hold, the importer puts its read
  position at the newest message carried; `read` is the approver's own
  position. For a conversation the device holds, the importer adds what it
  lacks and never moves its read position.
- Format `f` is 3: 1 is words only, 2 adds attachments and receipts, 3 adds
  reactions. A device that holds an older format MAY ask a sibling with a
  `history` note.

A device hands its history to a sibling only when it can vouch for it:
`check_own_device_key`, run on the sibling's id, signing key,
`approved_by_device_id` and `approval_signature` from the device list, MUST
answer `known` or `approved` (the sibling is on this device's approval
chain, or its approval verifies under a key that is;
[What the adder checks](identity.md#what-the-adder-checks)). Any other
answer gets the `none` note. Neither the list's `account_certified` flag nor
a leaf in a group's tree is that evidence. The hand-off the approver sends
as it approves skips the check: it has just signed that approval. `answers`
in `mls/fixtures/formats/self-note-trust.json` pins it.

**The document's key, sealed to the device it goes to.** A `transfer` note's
pointer carries `kb` in place of `k`: the document's 32-byte key sealed to
the recipient device's own Ed25519 signing key, as its X25519 point, and
bound to that device's id:

```text
R    = the recipient's signing key, as listed for the device id it is sent to
e, E = a fresh X25519 key pair; E = X25519(e, base point)
k    = HKDF-SHA256(ikm = X25519(e, Montgomery(R)), salt = empty,
                   info = "peachy transfer key v1" ‖ 0x00 ‖ E ‖ R ‖ device id (ASCII), L = 32)
kb   = base64(0x01 ‖ E (32) ‖ nonce (12) ‖ AES-256-GCM(k, nonce, key (32), aad = 0x01 ‖ E))
```

The box is 93 bytes (`transfer_key_seal` and `transfer_key_open` in
`mls/core/src/account_store.rs`; `mls/fixtures/account-store.json` pins the
opening, `transferKeyOpen`, refusals included). Its key domain is its own.

- A sender seals to the signing key it has just vouched for: the key the
  approval it signs names, or the listed key on which `check_own_device_key`
  answered `known` or `approved`. It writes no `k` in the note's pointer.
- A reader opens `kb` with its own signing seed and device id and reads the
  result as `k`, ignoring any `k` beside it. A `kb` that does not open, or a
  pointer with no `kb`, is nothing to import.

Fixture: `mls/fixtures/formats/transfer.json`.

## Sign-out

- **Sign-out** (`SignOut`) MUST NOT delete the device's MLS state or its
  plaintext archive. It closes the MLS client and drops stream cursors. A
  device that signs in again as the same account resumes its seats.
- **A device another device removed** (`RevokeDevice`) MUST erase its archive,
  MLS state, account key and install ids when it next signs in, and register
  as a new device.
- **Deleting the account** MUST close the MLS client first and then delete its
  storage and seed, so no open handle keeps the files alive.
- A device SHOULD reset its read-note debounce on sign-out.

## The preview

Envelope kind 5 carries a group link's preview. It is sealed as version 2,
under the group id, so only someone who knows the group id (a link holder)
can open it. It is published at the conversation's head and is never
placed in a mailbox. Its inner bytes are JSON padded with trailing spaces to
a multiple of 256 bytes:

```json
{"v":1,"n":"<name>","c":<member count>,"ap":<approval required>,"a":{<photo pointer without "x">}}
```

A reader ignores unknown keys and refuses the preview when `v` is not 1, `n`
is not a string, `c` is not a non-negative integer, or `ap` is not a boolean.
A photo pointer that does not read is dropped. Where the group carries `lb`,
the preview also carries its refusal block `b`
([The refusal list](#the-refusal-list)) and is padded to exactly 1,792 bytes;
a reader that does not test it ignores it as any unknown key. A client MUST drop and acknowledge a
kind 5 envelope found in a mailbox. Group links are otherwise out of scope.

## Out of scope

Group links and join inboxes (beyond the community link's and a listed
group's keys above), the delivery service's calls that open, send to, read and
close those inboxes, the call rpcs, and the keys and kinds marked above as outside
this specification are not specified here. They are named only so
a reader can skip them safely. Call signaling is in [Calls](calls.md).

## Golden fixtures

Every format above is pinned by a golden table under `mls/fixtures/formats/`
that the official clients replay, named in each section; the other
`mls/fixtures/` files are replayed through the fixture door
([The fixture door](mls-core.md#the-fixture-door)). [Message formats](formats.md)
says how to read the tables, and which formats have none, for which the prose
above is the specification ([What is not here](formats.md#what-is-not-here)).

## Security considerations

- **Members enforce membership.** The server cannot read the group's policy
  ([Policy](#policy)), except in the store-review login's demo conversations,
  whose other members it runs. Every member's device checks a commit before
  merging it, and a group whose admin list cannot be read has no admin and
  never gains one.
- **A content hint is read before the message is authenticated**
  ([Content hints](#content-hints)). A receiver MUST treat it as a hint.
- **Padding hides length only to a block or bucket**
  ([Size-hiding padding](#size-hiding-padding)).
- **Blocking is enforced on the blocker's devices**
  ([Blocked accounts](#blocked-accounts)). Blocking across Peachy, a
  separate step, is held by the server.
- **A device's first pin of a community's group takes the server's word**
  ([Pins](#pins)): until it has pinned one, it pins the group whose handle
  the server names for the community, so whoever the server lets set that
  handle chooses whose admins the device takes as the community's.
- **Receipts and typing tell co-members when a person reads and types.** That
  is their purpose. The server relays them sealed, so it sees when they are
  sent, not what they say.

## IPR

This document is dedicated to the public domain under CC0 1.0.

## References

- [RFC 2119] "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997. <https://www.rfc-editor.org/rfc/rfc2119>
- [RFC 8174] "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017. <https://www.rfc-editor.org/rfc/rfc8174>
- [RFC 9420] "The Messaging Layer Security (MLS) Protocol", RFC 9420, July 2023. <https://www.rfc-editor.org/rfc/rfc9420>
- [RFC 8032] "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, January 2017. <https://www.rfc-editor.org/rfc/rfc8032>
- [RFC 5869] "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", RFC 5869, May 2010. <https://www.rfc-editor.org/rfc/rfc5869>
- [SP 800-38D] NIST, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC", SP 800-38D, November 2007. <https://doi.org/10.6028/NIST.SP.800-38D>
- [FIPS 180-4] NIST, "Secure Hash Standard (SHS)", FIPS 180-4, August 2015. <https://doi.org/10.6028/NIST.FIPS.180-4>
- [RFC 4648] "The Base16, Base32, and Base64 Data Encodings", RFC 4648, October 2006. <https://www.rfc-editor.org/rfc/rfc4648>
- [RFC 8259] "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, December 2017. <https://www.rfc-editor.org/rfc/rfc8259>
- [RFC 9562] "Universally Unique IDentifiers (UUIDs)", RFC 9562, May 2024. <https://www.rfc-editor.org/rfc/rfc9562>

<!-- SPDX-License-Identifier: MIT -->

# peachy-kt-auditor

The reference external auditor of Peachy's key transparency log: it replays
every log entry, runs every check of `peachy-keytrans`'s auditor, keeps its
state durably, and publishes and submits the heads it signs.

```
peachy-kt-auditor keygen --key auditor.key       # prints your public key
peachy-kt-auditor run    --config auditor.json   # poll, check, persist, publish, sign, submit
peachy-kt-auditor verify --config auditor.json   # check only: no key, writes nothing
peachy-kt-auditor status --config auditor.json   # size, last head, lag
peachy-kt-auditor rotate --key auditor.key --new-key next.key --id <id>
```

Set `firstSignedPosition` in `auditor.json` to the position the log first
signed for your key, from its registration: a new key starts only with it.
Keep the key in a directory the auditor can write: beside it, the auditor
records that the key has signed (`auditor.key.signed`), and with no state
and no head of its own it never starts that key again. Exit code 2 is a
failed check, with its evidence in the state directory: never restart past
it.

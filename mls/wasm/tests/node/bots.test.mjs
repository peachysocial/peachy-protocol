// SPDX-License-Identifier: MIT
// The bot doors (docs/mls-core.md §Bot doors), driven through the
// wasm binding: a bot seated by `groupAddBotWithMeta`, read back by
// `groupMemberKind`, and taken out by `groupRemoveWithMeta`, each one commit
// carrying the group's state and the membership change together.
//
// Needs the node package with both test features:
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture

import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { testAccountKey } from './test-account.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { MlsClient, TestIssuer, signingKeyPublicKey, accountIdentityPublicKey } = require(
  resolve(here, '../../pkg-node/peachy_mls_wasm.js'),
);

const NOW = Math.floor(Date.now() / 1000) - 3_600;
const LIFETIME = 30 * 86_400;
const enc = new TextEncoder();
const GROUP = enc.encode('11111111-1111-4111-8111-111111111111');

const meta = (extra) => enc.encode(`{"v":1,"n":"Walk","adm":["actor-ada"],"pol":{"bot":"adm"}${extra}}`);
const SEATED = meta(
  ',"bot":"member","bots":[{"a":"actor-bot","by":"actor-ada","at":1794400000,"o":"actor-bo","gr":[]}],"bat":1794400000',
);

/** The credential each actor's client was opened with, by actor id. */
const TOKENS = new Map();

function open(iss, actorId, deviceId, seedByte, bot) {
  const seed = new Uint8Array(32).fill(seedByte);
  const publicKey = signingKeyPublicKey(seed);
  const token = bot
    ? iss.issueBot(actorId, deviceId, publicKey, NOW, NOW + LIFETIME)
    : iss.issue(actorId, deviceId, publicKey, NOW, NOW + LIFETIME);
  TOKENS.set(actorId, typeof token === 'string' ? new TextEncoder().encode(token) : new Uint8Array(token));
  return new MlsClient(iss.publishedJson(), token, seed, accountIdentityPublicKey(testAccountKey(actorId)));
}

function groupOfAda(iss) {
  const ada = open(iss, 'actor-ada', 'device-ada', 31);
  ada.createGroup(GROUP);
  ada.setGroupMeta(GROUP, meta(''));
  ada.mergePendingCommit(GROUP);
  return ada;
}

test('a bot is seated, read as a bot and removed', () => {
  const iss = new TestIssuer(new Uint8Array(32).fill(7));
  const ada = groupOfAda(iss);
  const bot = open(iss, 'actor-bot', 'device-bot', 32, true);

  // No bot yet: nothing requires f1ab.
  assert.equal(ada.groupRequiresBotAware(GROUP), false);
  const seat = ada.groupAddBotWithMeta(GROUP, bot.generateKeyPackage(), SEATED);
  assert.ok(seat.welcome instanceof Uint8Array && seat.welcome.length > 0);
  ada.mergePendingCommit(GROUP);
  bot.joinFromWelcome(seat.welcome);
  // Every leaf lists f1ab, so the seating requires it.
  assert.equal(ada.groupRequiresBotAware(GROUP), true);
  assert.throws(() => ada.groupRequiresBotAware(new TextEncoder().encode('44444444-4444-4444-8444-444444444444')));
  assert.deepEqual(ada.groupMeta(GROUP), SEATED);

  const roster = ada.roster(GROUP);
  assert.equal(roster.length, 2);
  let botEntry;
  roster.forEach((entry, position) => {
    // The credential each leaf presented, byte for byte.
    assert.deepEqual(
      new Uint8Array(ada.groupMemberCredential(GROUP, position)),
      TOKENS.get(entry.identity.actorId),
    );
    // Both leaves are this core's, so both carry f1ab (a release's leaf
    // that lacks it is the core's and the compat harness's test).
    assert.equal(ada.groupMemberSupportsBot(GROUP, position), true);
    const kind = ada.groupMemberKind(GROUP, position);
    if (entry.identity?.actorId === 'actor-bot') {
      // A pdc3 names no owner: a device takes it from GetBot.
      assert.deepEqual(kind, { kind: 1, ownerKind: 0, owner: '' });
      botEntry = entry;
    } else {
      assert.deepEqual(kind, { kind: 0, ownerKind: 0, owner: '' });
    }
  });
  assert.ok(botEntry);
  assert.throws(() => ada.groupMemberKind(GROUP, 2), /no roster entry/);
  assert.throws(() => ada.groupMemberCredential(GROUP, 2), /no roster entry/);
  assert.throws(() => ada.groupMemberSupportsBot(GROUP, 2), /no roster entry/);

  assert.throws(() => ada.groupRemoveWithMeta(GROUP, [{ leafIndex: -1, expectedLeafKey: botEntry.leafKey }], meta('')), /leaves/);
  assert.throws(() => ada.groupRemoveWithMeta(GROUP, 'nope', meta('')), /leaves/);
  assert.throws(() =>
    ada.groupRemoveWithMeta(GROUP, [{ leafIndex: botEntry.leafIndex, expectedLeafKey: new Uint8Array(32) }], meta(',"bot":"member","bat":1794400000')),
  );
  assert.equal(ada.hasPendingCommit(GROUP), false);

  const removal = ada.groupRemoveWithMeta(
    GROUP,
    [{ leafIndex: botEntry.leafIndex, expectedLeafKey: botEntry.leafKey }],
    meta(',"bot":"member","bat":1794400000'),
  );
  assert.equal(removal.welcome, null);
  ada.mergePendingCommit(GROUP);
  assert.equal(ada.roster(GROUP).length, 1);
  assert.deepEqual(ada.groupMemberKind(GROUP, 0), { kind: 0, ownerKind: 0, owner: '' });
});

test("a person's key package is not seated as a bot", () => {
  const iss = new TestIssuer(new Uint8Array(32).fill(7));
  const ada = groupOfAda(iss);
  const cy = open(iss, 'actor-cy', 'device-cy', 33);
  assert.throws(() => ada.groupAddBotWithMeta(GROUP, cy.generateKeyPackage(), SEATED));
  assert.equal(ada.hasPendingCommit(GROUP), false);
});

// `refusedCommitter` (docs/bots.md §Stopping a bot): asked after
// `processCommit` threw. A commit that did not open names nobody, since its
// framing is anyone's to write, nor does one the door took. The positive
// answer needs a commit a member's own client refuses to build, so it is
// proved in the core (mls/core/tests/bot_doors.rs,
// `a_bots_refused_commit_names_the_bot`).
test('a refused commit that did not open names no committer', () => {
  const iss = new TestIssuer(new Uint8Array(32).fill(7));
  const ada = groupOfAda(iss);
  const bot = open(iss, 'actor-bot', 'device-bot', 32, true);
  const seat = ada.groupAddBotWithMeta(GROUP, bot.generateKeyPackage(), SEATED);
  ada.mergePendingCommit(GROUP);
  bot.joinFromWelcome(seat.welcome);

  // The bot's own leaf update, the one commit a bot makes.
  const update = bot.selfUpdate(GROUP);
  bot.mergePendingCommit(GROUP);
  const tampered = new Uint8Array(update.commit);
  tampered[tampered.length - 1] ^= 0x01;

  assert.equal(ada.refusedCommitter(GROUP, update.commit), undefined);
  assert.throws(() => ada.processCommit(GROUP, tampered));
  assert.equal(ada.refusedCommitter(GROUP, tampered), undefined);
  ada.processCommit(GROUP, update.commit);
  assert.equal(ada.refusedCommitter(GROUP, update.commit), undefined);
});

// SPDX-License-Identifier: MIT
// The seal gate and the stuck rule, replayed through the BUILT wasm package.
//
// `mls/fixtures/formats/seal-gate.json` pins what a device answers before a
// person's send is sealed (mls/core/src/seal_gate.rs, docs/mls-core.md
// §The seal gate), and two tables of `mls/fixtures/formats/commit-refusal.json`
// pin the recovery driver's stuck rule on evidence alone and the
// single-reading strand of a message sealed ahead (mls/core/src/recovery.rs).
// `mls/core/tests/seal_gate.rs` and `mls/core/tests/recovery.rs` replay them
// in Rust; this is the same files through `evaluateFixtureCase`, then the
// doors themselves on two real clients: a seal's record noted and read back,
// and the gate answering from a judged reading.
//
// Keep it in step with the three other replays:
// mls/core/tests/seal_gate.rs,
// mls/swift/Tests/PeachyMLSTests/SealGateFixtureTests.swift and
// the Android binding's `SealGateFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/seal-gate.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { testAccountKey } from './test-account.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, '../../pkg-node');
const entry = resolve(pkgDir, 'peachy_mls_wasm.js');

if (!existsSync(entry)) {
  throw new Error(
    `no build at ${pkgDir}. Run:\n` +
      '  wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture',
  );
}

const require = createRequire(import.meta.url);
const { evaluateFixtureCase, MlsClient, TestIssuer, signingKeyPublicKey, accountIdentityPublicKey } = require(entry);

const formats = resolve(here, '../../../fixtures/formats');
const gateFixture = JSON.parse(readFileSync(resolve(formats, 'seal-gate.json'), 'utf8'));
const refusalFixture = JSON.parse(readFileSync(resolve(formats, 'commit-refusal.json'), 'utf8'));

test('every seal gate case gets the answer it expects, through the wasm door', () => {
  assert.equal(gateFixture.gateFreshMs, 120000);
  assert.ok(gateFixture.cases.length >= 25, 'the table has its cases');
  const failures = [];
  for (const testCase of gateFixture.cases) {
    assert.equal(testCase.kind, 'seal_gate', `case ${testCase.id}`);
    const raw = evaluateFixtureCase(JSON.stringify(testCase));
    try {
      assert.deepStrictEqual(JSON.parse(raw), testCase.expect);
    } catch {
      failures.push(`  ${testCase.id}\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${raw}`);
    }
  }
  assert.deepEqual(failures, [], `${failures.length} seal gate cases disagree:\n${failures.join('\n')}`);
});

test('a seal gate case the door cannot read is refused', () => {
  assert.throws(() =>
    evaluateFixtureCase(JSON.stringify({ kind: 'seal_gate', reading: null, nowMs: 1, mailboxQuiet: false })),
  );
});

test('the stuck rule on evidence and the sealed-ahead strand replay through the wasm door', () => {
  const failures = [];
  for (const [table, atLeast] of [
    ['stuckBehindOnEvidence', 12],
    ['sealedAhead', 10],
  ]) {
    const cases = refusalFixture[table];
    assert.ok(cases.length >= atLeast, `${table} has its cases`);
    for (const testCase of cases) {
      assert.equal(testCase.kind, 'stuck_behind', testCase.name);
      const answers = JSON.parse(evaluateFixtureCase(JSON.stringify(testCase))).events;
      assert.equal(answers.length, testCase.events.length, testCase.name);
      testCase.events.forEach((event, i) => {
        const answer = answers[i];
        let want;
        if (event.clear === true) want = { cleared: true };
        else if ('drainCompleteStartedAtMs' in event) want = { recheck: event.recheck };
        else want = { stuck: event.stuck, strands: event.strands ?? event.stuck };
        try {
          assert.deepStrictEqual(answer, want);
        } catch {
          failures.push(`  ${table}: ${testCase.name} [${i}]\n    expected ${JSON.stringify(want)}\n    actual   ${JSON.stringify(answer)}`);
        }
      });
    }
  }
  assert.deepEqual(failures, [], `${failures.length} events disagree:\n${failures.join('\n')}`);
});

test('the binding carries the gate doors', () => {
  for (const door of ['recoveryNoteAsOf', 'sealGate', 'sealGateNoteUnmoved']) {
    assert.equal(typeof MlsClient.prototype[door], 'function', door);
  }
});

// ---- The doors, on two real clients ----------------------------------------

const NOW = Math.floor(Date.now() / 1000) - 3_600;
const enc = new TextEncoder();

function member(iss, actorId, deviceId, seedByte) {
  const seed = new Uint8Array(32).fill(seedByte);
  const token = iss.issue(actorId, deviceId, signingKeyPublicKey(seed), NOW, NOW + 30 * 86_400);
  return new MlsClient(iss.publishedJson(), token, seed, accountIdentityPublicKey(testAccountKey(actorId)));
}

function headOf(client, group) {
  const key = client.exportSecret(group, 'peachy sealed-sender v1', group, 32);
  return { epoch: client.epoch(group), verifier: new Uint8Array(createHash('sha256').update(key).digest()) };
}

/** Ada founds `name` and seats Bo at the head. */
function pair(name) {
  const iss = new TestIssuer(new Uint8Array(32).fill(7));
  const ada = member(iss, 'actor-ada', 'device-ada', 1);
  const bo = member(iss, 'actor-bo', 'device-bo', 2);
  const group = enc.encode(name);
  ada.createGroup(group);
  const added = ada.addMember(group, bo.generateKeyPackage());
  ada.mergePendingCommit(group);
  const seated = headOf(ada, group);
  bo.joinFromWelcomeAtHead(added.welcome, seated.epoch, seated.verifier);
  return { ada, bo, group };
}

test('a sealed transcript message has a record, and the noted answer is read back', () => {
  const { bo, group } = pair('wasm-sent-record');
  const frameId = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';
  assert.equal(bo.sentRecord(group, frameId), undefined, 'nothing sealed yet');
  const frame = new Uint8Array([0xff, 5, ...enc.encode(JSON.stringify({ i: frameId.toUpperCase(), t: 'hi', a: [] }))]);
  const epoch = bo.epoch(group);
  bo.encryptWithHint(group, frame, 1);
  const kept = JSON.parse(bo.sentRecord(group, frameId));
  assert.equal(kept.epoch, epoch);
  assert.equal(kept.state, 'unverified');
  assert.equal(kept.serverAtMs, null);
  bo.sentNoteAnswer(group, frameId, 5_000_000, 0);
  const noted = JSON.parse(bo.sentRecord(group, frameId));
  assert.equal(noted.serverAtMs, 5_000_000);
  assert.equal(noted.state, 'unverified');
  // A second answer never replaces the first attempt's time.
  bo.sentNoteAnswer(group, frameId, 6_000_000, 0);
  assert.equal(JSON.parse(bo.sentRecord(group, frameId)).serverAtMs, 5_000_000);
  assert.deepEqual(bo.sentDue(group, 7_000_000), []);
});

test('the gate answers from the reading the judge kept', () => {
  const { ada, bo, group } = pair('wasm-seal-gate');
  const T = 1_800_000_000_000;
  const read = (head, asOf, now) => {
    assert.equal(bo.recoveryBegin(group), 'read_head');
    bo.recoveryNoteAsOf(group, asOf);
    return bo.recoveryJudge(group, 'check', head.epoch, head.verifier, true, now);
  };
  assert.equal(bo.sealGate(group, T, false), 'read_wanted');
  assert.throws(() => bo.recoveryNoteAsOf(group, T), 'no begin came first');
  assert.equal(bo.sealGateNoteUnmoved(group, T), false);

  assert.equal(read(headOf(bo, group), T, 1_000), 'in_step');
  assert.equal(bo.sealGate(group, T + 60_000, false), 'go');
  assert.equal(bo.sealGate(group, T + 120_000, false), 'read_wanted');
  assert.equal(bo.sealGateNoteUnmoved(group, T + 100_000), true);
  assert.equal(bo.sealGate(group, T + 120_000, false), 'go');

  ada.selfUpdate(group);
  ada.mergePendingCommit(group);
  const ahead = headOf(ada, group);
  assert.equal(read(ahead, T + 200_000, 2_000), 'behind');
  assert.equal(bo.sealGate(group, T + 201_000, false), 'go_unverified');
  assert.equal(bo.sealGate(group, T + 201_000, true), 'hold');
  bo.recoveryDrainComplete(1_500, true, 2_100);
  assert.equal(bo.sealGate(group, T + 202_000, false), 'read_wanted');
  assert.equal(read(ahead, T + 203_000, 2_200), 'behind');
  assert.equal(bo.sealGate(group, T + 204_000, false), 'hold');
  assert.equal(bo.sealGate(enc.encode('no such group'), T, false), 'go_unverified');
  assert.throws(() => bo.sealGate(group, 1.5, false));
});

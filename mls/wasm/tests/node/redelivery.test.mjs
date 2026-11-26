// SPDX-License-Identifier: MIT
// The golden sent-record table, replayed through the BUILT wasm package.
//
// `mls/fixtures/formats/redelivery.json` pins what a device keeps about its
// own transcript messages and how each record is judged
// (mls/core/src/sent.rs, docs/mls-core.md §The sent record).
// `mls/core/tests/redelivery.rs` replays it in Rust; this is the same file
// through `evaluateFixtureCase`, and a check that the binding carries every
// door a JavaScript client calls.
//
// Keep it in step with the three other replays:
// mls/core/tests/redelivery.rs,
// mls/swift/Tests/PeachyMLSTests/RedeliveryFixtureTests.swift and
// the Android binding's `RedeliveryFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/redelivery.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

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
const { evaluateFixtureCase, MlsClient } = require(entry);

const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/formats/redelivery.json'), 'utf8'));

test('every case gets the verdict it expects, through the wasm door', () => {
  assert.equal(fixture.sentKept, 2000);
  assert.equal(fixture.commitTimesKept, 64);
  assert.equal(fixture.sentDueMax, 100);
  assert.equal(fixture.sentResendsMax, 3);
  assert.ok(fixture.cases.length >= 30, 'the table has its cases');
  const failures = [];
  for (const testCase of fixture.cases) {
    assert.equal(testCase.kind, 'redelivery', `case ${testCase.id}`);
    const raw = evaluateFixtureCase(JSON.stringify(testCase));
    try {
      assert.deepStrictEqual(JSON.parse(raw), testCase.expect);
    } catch {
      failures.push(`  ${testCase.id}\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${raw}`);
    }
  }
  assert.deepEqual(failures, [], `${failures.length} redelivery cases disagree:\n${failures.join('\n')}`);
});

test('a step the door does not know is refused', () => {
  assert.throws(() =>
    evaluateFixtureCase(JSON.stringify({ kind: 'redelivery', steps: [{ resend: { group: 'g' } }], read: {} })),
  );
});

test('the binding carries every sent-record door', () => {
  for (const door of [
    'sentNoteAnswer',
    'sentForget',
    'commitTimeNote',
    'sentNoteInStep',
    'sentJudge',
    'sentNoteResent',
    'sentDue',
    'sentRecord',
  ]) {
    assert.equal(typeof MlsClient.prototype[door], 'function', door);
  }
});

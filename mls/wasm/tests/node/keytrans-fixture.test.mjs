// SPDX-License-Identifier: MIT
// The golden key transparency fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/keytrans.json` pins `peachy-keytrans`, the verifier the core's
// key transparency doors run: encodings, proofs, the log's responses and the
// wire (the rpc envelope, gates, bundles and sets). Each case goes through
// `evaluateFixtureCase` (kind "keytrans") with the file's `verifier` beside
// it, and the answer must be the case's own `{expect}` or `{expectError}`;
// `prefix_tree` cases build a log's tree, which no client does, and are
// skipped by the door.
//
// Keep it in step with the three other replays:
// mls/core/tests/keytrans_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/KeyTransparencyFixtureTests.swift and
// the Android binding's `KeyTransparencyFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/keytrans-fixture.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const entry = resolve(here, '../../pkg-node/peachy_mls_wasm.js');
if (!existsSync(entry)) {
  throw new Error(
    'no build at mls/wasm/pkg-node. Run:\n' +
      '  wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture',
  );
}
const { evaluateFixtureCase } = createRequire(import.meta.url)(entry);
const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/keytrans.json'), 'utf8'));

test('the fixture is the format this build reads', () => {
  assert.equal(fixture.version, 1);
  assert.equal(typeof fixture.verifier, 'object');
  // A floor, under today's count, so a replay that stopped finding cases
  // cannot read as a clean pass over nothing.
  assert.ok(fixture.cases.length >= 150, `only ${fixture.cases.length} cases`);
  for (const testCase of fixture.cases) {
    assert.equal(testCase.kind, 'keytrans', `case ${testCase.id} has no kind: "keytrans"`);
  }
});

// The cases a build must answer before it may hold the production set while a
// second auditor signs (docs/transparency.md §Tree heads): a head that also
// names an auditor this build does not carry is judged as the same head
// without it, under the development set and under the production shape (one
// live slot), and a new live auditor instance's key is still read and checked
// as before. Each must be in the fixture and replayed, not only pass when
// present.
const UNKNOWN_AUDITOR_CASES = [
  'head/unknown-auditor-skipped',
  'head/unknown-auditor-skipped-live',
  'head/unknown-auditor-skipped-live-new-instance',
  'head/unknown-auditor-skipped-live-new-instance-check',
  'head/unknown-auditor-skipped-live-new-instance-accepted',
];

test('every case gets the answer it expects, through the wasm door', () => {
  const failures = [];
  const ids = new Set();
  const replayedIds = new Set();
  let replayed = 0;
  let skipped = 0;
  let responses = 0;
  let wire = 0;
  for (const testCase of fixture.cases) {
    const id = testCase.id ?? '<no id>';
    assert.ok(!ids.has(id), `two cases share the id ${JSON.stringify(id)}`);
    ids.add(id);
    let got;
    try {
      got = JSON.parse(evaluateFixtureCase(JSON.stringify({ ...testCase, verifier: fixture.verifier })));
    } catch (err) {
      failures.push(`${id} (${testCase.call}): refused: ${err.message}`);
      continue;
    }
    if (isDeepStrictEqual(got, { skipped: true })) {
      assert.equal(testCase.call, 'prefix_tree', `${id}: only prefix_tree is skipped`);
      skipped += 1;
      continue;
    }
    const want = 'expect' in testCase ? { expect: testCase.expect } : { expectError: testCase.expectError };
    if (!isDeepStrictEqual(got, want)) {
      failures.push(`${id} (${testCase.call}):\n    expected ${JSON.stringify(want)}\n    actual   ${JSON.stringify(got)}`);
    }
    replayedIds.add(id);
    replayed += 1;
    if (testCase.call.startsWith('verify_')) responses += 1;
    if (testCase.call.startsWith('kt_') || testCase.call.startsWith('proof_') || testCase.call === 'check_gate') wire += 1;
  }
  assert.deepEqual(failures, []);
  for (const id of UNKNOWN_AUDITOR_CASES) assert.ok(replayedIds.has(id), `${id} was not replayed`);
  assert.ok(replayed > 100, `only ${replayed} cases replayed`);
  assert.ok(responses > 30, 'the fixture lost its response cases');
  assert.ok(wire > 80, 'the fixture lost its wire cases');
  assert.ok(skipped > 0, 'no prefix_tree case was skipped');
});

test('a case without its verifier is refused, not answered', () => {
  const testCase = fixture.cases.find((c) => c.call === 'verify_distinguished');
  assert.ok(testCase, 'the fixture has a verify_distinguished case');
  assert.throws(() => evaluateFixtureCase(JSON.stringify(testCase)));
});

// SPDX-License-Identifier: MIT
// The golden encrypted-events fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/events.json` pins the event codec (mls/core/src/event.rs;
// docs/events.md): the `ee` key of a group's state, the answer a hello
// carries and the invitation a link holder reads.
// `mls/core/tests/events_fixture.rs` replays it in Rust; this is the same file
// through `evaluateFixtureCase`, and again through `eventCodec`, the export
// the web app calls.
//
// Keep it in step with the three other replays:
// mls/core/tests/events_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/EventsFixtureTests.swift and
// the Android binding's `EventsFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/events.test.mjs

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
const { evaluateFixtureCase, eventCodec } = require(entry);

const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/events.json'), 'utf8'));

test('every case gets the answer it expects through the fixture door', () => {
  assert.equal(fixture.version, 1);
  assert.ok(fixture.cases.length >= 150, `only ${fixture.cases.length} cases`);
  const ops = new Set(fixture.cases.map((c) => c.request?.op));
  for (const op of ['readState', 'checkFoundingState', 'readAnswer', 'writeAnswer', 'readPreview', 'writePreview']) {
    assert.ok(ops.has(op), `no case calls ${op}`);
  }
  const ids = new Set();
  const failures = [];
  for (const testCase of fixture.cases) {
    assert.ok(!ids.has(testCase.id), `two cases share the id ${testCase.id}`);
    ids.add(testCase.id);
    assert.equal(testCase.kind, 'event', `case ${testCase.id}`);
    let raw;
    try {
      raw = evaluateFixtureCase(JSON.stringify(testCase));
      assert.deepStrictEqual(JSON.parse(raw), testCase.expect);
    } catch (err) {
      failures.push(`  ${testCase.id}\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${raw ?? err}`);
    }
  }
  assert.deepEqual(failures, [], `${failures.length} event cases disagree:\n${failures.join('\n')}`);
});

test('the export the app calls answers the same, and throws where the fixture says error', () => {
  for (const testCase of fixture.cases) {
    const request = JSON.stringify(testCase.request);
    if (testCase.expect.error) {
      assert.throws(() => eventCodec(request), `case ${testCase.id}`);
    } else {
      assert.deepStrictEqual(JSON.parse(eventCodec(request)), testCase.expect.response, `case ${testCase.id}`);
    }
  }
});

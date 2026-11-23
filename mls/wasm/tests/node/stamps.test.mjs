// SPDX-License-Identifier: MIT
// The golden commit-stamp fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/stamps.json` pins a device's stamp key for a group, the
// handle, the stamp set's digest, the message a stamp signs and the check
// (mls/core/src/stamps.rs; docs/delivery.md §Commit stamps).
// `mls/core/tests/stamps_fixture.rs` replays it in Rust; this is the same file
// through `evaluateFixtureCase`.
//
// Keep it in step with the three other replays:
// mls/core/tests/stamps_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/StampsFixtureTests.swift and
// the Android binding's `StampsFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/stamps.test.mjs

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
const { evaluateFixtureCase } = require(entry);

const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/stamps.json'), 'utf8'));

test('every case gets the verdict it expects through the fixture door', () => {
  assert.equal(fixture.version, 1);
  const calls = new Set(fixture.cases.map((c) => c.call));
  for (const call of ['key', 'handle', 'setDigest', 'stamp', 'verify']) {
    assert.ok(calls.has(call), `no case calls ${call}`);
  }
  const ids = new Set();
  const failures = [];
  for (const testCase of fixture.cases) {
    assert.ok(!ids.has(testCase.id), `two cases share the id ${testCase.id}`);
    ids.add(testCase.id);
    assert.equal(testCase.kind, 'stamp', `case ${testCase.id}`);
    let raw;
    try {
      raw = evaluateFixtureCase(JSON.stringify(testCase));
      assert.deepStrictEqual(JSON.parse(raw), testCase.expect);
    } catch (err) {
      failures.push(`  ${testCase.id}\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${raw ?? err}`);
    }
  }
  assert.deepEqual(failures, [], `${failures.length} stamp cases disagree:\n${failures.join('\n')}`);
});

test('a set out of order is refused: the caller sorts', () => {
  const three = fixture.cases.find((c) => c.id === 'set-digest/three');
  const reversed = { kind: 'stamp', call: 'setDigest', keys: [...three.keys].reverse() };
  assert.throws(() => evaluateFixtureCase(JSON.stringify(reversed)));
});

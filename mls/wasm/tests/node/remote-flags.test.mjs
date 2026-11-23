// SPDX-License-Identifier: MIT
// The golden remote-flags fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/remote-flags.json` pins the bucket hash, every rule of the
// evaluation and the protobuf reader (mls/core/src/remote_flags.rs).
// `mls/core/tests/remote_flags_fixture.rs` replays it in Rust; this is the same
// file through `evaluateFixtureCase`, with the fixture's `registry` handed to
// each `evaluate` case.
//
// It also drives the binding's OWN door, which the web client calls: every
// `evaluate` case goes again through `evaluateRemoteFlags`, with the case's
// `documentHex` as the served bytes, and must give the same answer.
//
// Keep it in step with the three other replays:
// mls/core/tests/remote_flags_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/RemoteFlagsFixtureTests.swift and
// the Android binding's `RemoteFlagsFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/remote-flags.test.mjs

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
const { evaluateFixtureCase, evaluateRemoteFlags } = require(entry);

const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/remote-flags.json'), 'utf8'));

const hex = (text) => Uint8Array.from(text.match(/../g) ?? [], (byte) => parseInt(byte, 16));

test('every case gets the verdict it expects, through the fixture door and the product door', () => {
  assert.equal(fixture.version, 1);
  const calls = new Set(fixture.cases.map((c) => c.call));
  for (const call of ['bucket', 'evaluate', 'decode']) assert.ok(calls.has(call), `no case calls ${call}`);
  const ids = new Set();
  const failures = [];
  for (const testCase of fixture.cases) {
    assert.ok(!ids.has(testCase.id), `two cases share the id ${testCase.id}`);
    ids.add(testCase.id);
    assert.equal(testCase.kind, 'remote_flags', `case ${testCase.id}`);
    const input = testCase.call === 'evaluate' ? { ...testCase, registry: fixture.registry } : testCase;
    let raw;
    try {
      raw = evaluateFixtureCase(JSON.stringify(input));
      assert.deepStrictEqual(JSON.parse(raw), testCase.expect);
    } catch (err) {
      failures.push(`  ${testCase.id}\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${raw ?? err}`);
    }
    if (testCase.call !== 'evaluate') continue;
    assert.equal(typeof testCase.documentHex, 'string', `case ${testCase.id} has no documentHex`);
    let product;
    try {
      product = evaluateRemoteFlags(
        JSON.stringify(fixture.registry),
        hex(testCase.documentHex),
        JSON.stringify(testCase.context),
        JSON.stringify(testCase.held),
      );
      assert.deepStrictEqual(JSON.parse(product), testCase.expect);
    } catch (err) {
      failures.push(
        `  ${testCase.id} (product door)\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${product ?? err}`,
      );
    }
  }
  assert.deepEqual(failures, [], `${failures.length} remote-flags cases disagree:\n${failures.join('\n')}`);
});

test('the product door refuses a document it cannot read', () => {
  const context = JSON.stringify({
    platform: 'ios',
    build: '1',
    channel: 'app_store',
    serverNow: '2026-11-20T12:00:00Z',
  });
  const registry = JSON.stringify(fixture.registry);
  assert.ok(JSON.parse(evaluateRemoteFlags(registry, new Uint8Array(), context, '[]')).values);
  assert.throws(() => evaluateRemoteFlags(registry, Uint8Array.of(0x12, 0x05), context, '[]'));
  assert.throws(() =>
    evaluateRemoteFlags(registry, new Uint8Array(), context.replace('app_store', 'beta'), '[]'),
  );
});

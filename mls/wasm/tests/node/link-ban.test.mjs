// SPDX-License-Identifier: MIT
// The golden refusal-list fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/link-ban.json` pins the link's refusal list
// (mls/core/src/link_ban.rs; docs/sealed-messages.md §The refusal list).
// `mls/core/tests/link_ban_fixture.rs` replays it in Rust; this is the same
// file through `evaluateFixtureCase`, and the two doors the web calls.
//
// Keep it in step with the three other replays:
// mls/core/tests/link_ban_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/LinkBanFixtureTests.swift and
// the Android binding's `LinkBanFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/link-ban.test.mjs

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
const { evaluateFixtureCase, linkPreviewWithBlock, linkBanTest } = require(entry);

const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/link-ban.json'), 'utf8'));
const byId = new Map(fixture.cases.map((c) => [c.id, c]));

test('every case gets the verdict it expects through the fixture door', () => {
  assert.equal(fixture.version, 1);
  const calls = new Set(fixture.cases.map((c) => c.call));
  for (const call of ['public', 'beacon', 'entry', 'live', 'block', 'previewWithBlock', 'test', 'afterBan']) {
    assert.ok(calls.has(call), `no case calls ${call}`);
  }
  const ids = new Set();
  const failures = [];
  for (const testCase of fixture.cases) {
    assert.ok(!ids.has(testCase.id), `two cases share the id ${testCase.id}`);
    ids.add(testCase.id);
    assert.equal(testCase.kind, 'link_ban', `case ${testCase.id}`);
    let raw;
    try {
      raw = evaluateFixtureCase(JSON.stringify(testCase));
      assert.deepStrictEqual(JSON.parse(raw), testCase.expect);
    } catch (err) {
      failures.push(`  ${testCase.id}\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${raw ?? err}`);
    }
  }
  assert.deepEqual(failures, [], `${failures.length} link_ban cases disagree:\n${failures.join('\n')}`);
});

test("the doors the web calls agree with the table", () => {
  const enc = new TextEncoder();
  const group = enc.encode('0f0e0d0c-0b0a-4908-8706-050403020100');
  const withList = byId.get('preview/with-list');
  const preview = linkPreviewWithBlock(enc.encode(withList.inner), enc.encode(withList.meta));
  assert.equal(preview.length, 1792);
  for (const id of ['test/banned-one-key-form', 'test/banned-two-key-form', 'test/a-stranger']) {
    const c = byId.get(id);
    assert.equal(linkBanTest(Buffer.from(c.accountKeyHex, 'hex'), group, preview), c.expect.banned, id);
  }
  const none = byId.get('preview/no-list');
  const untouched = linkPreviewWithBlock(enc.encode(none.inner), enc.encode(none.meta));
  assert.equal(new TextDecoder().decode(untouched), none.inner);
});

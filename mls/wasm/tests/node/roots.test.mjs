// SPDX-License-Identifier: MIT
// The roots door (`evaluateRoots`, peachy_mls_core::evaluate_roots), replayed
// through the BUILT wasm package the web client calls: bot approval on the
// send path (mls/fixtures/formats/bot-ask.json), and in the monorepo the
// admin orders and the sealed `own` and `lr` reader rules. Keep it in step with
// mls/core/tests/roots_fixtures.rs,
// mls/swift/Tests/PeachyMLSTests/RootsFixtureTests.swift and
// the Android binding's `RootsFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/roots.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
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
const { evaluateRoots, guestHost, guestSent } = require(entry);
const repo = resolve(here, '../../../..');
const load = (path) => JSON.parse(readFileSync(resolve(repo, path), 'utf8'));
const ask = (request) => JSON.parse(evaluateRoots(JSON.stringify(request)));

test('bot approval is the core rule, on the send path too', () => {
  const asks = load('mls/fixtures/formats/bot-ask.json');
  for (const c of asks.cases.filter((c) => c.call === 'approvedHere')) assert.equal(ask(c), c.expect, c.id);
  for (const c of asks.sendPath) assert.equal(ask({ ...c, call: 'sendPath' }), c.expect, c.id);
});

test('a call the door does not know is refused', () => {
  assert.throws(() => evaluateRoots(JSON.stringify({ call: 'promote' })));
});

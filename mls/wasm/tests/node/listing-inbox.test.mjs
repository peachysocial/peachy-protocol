// SPDX-License-Identifier: MIT
// The golden listing-inbox fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/listing-inbox.json` pins where a listed group's asks go and
// what opens its head (mls/core/src/listing_inbox.rs). The other
// replays: mls/core/tests/listing_inbox_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/ListingInboxFixtureTests.swift and
// the Android binding's `ListingInboxFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/listing-inbox.test.mjs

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
const { listingInbox } = require(entry);

const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/listing-inbox.json'), 'utf8'));

test('every case derives what it expects, through the wasm door', () => {
  assert.equal(fixture.version, 1);
  const failures = [];
  for (const c of fixture.cases) {
    let got;
    try {
      got = JSON.parse(listingInbox(c.joinKey, c.readerKey ?? null));
    } catch (err) {
      if (c.expect) failures.push(`${c.id}: refused: ${err.message}`);
      else if (!String(err.message).includes(c.expectError)) failures.push(`${c.id}: wrong refusal ${err.message}`);
      continue;
    }
    if (!c.expect) failures.push(`${c.id}: expected a refusal naming ${c.expectError}`);
    else
      try {
        assert.deepEqual(got, c.expect);
      } catch {
        failures.push(`${c.id}: expected ${JSON.stringify(c.expect)}, got ${JSON.stringify(got)}`);
      }
  }
  assert.deepEqual(failures, []);
});

// SPDX-License-Identifier: MIT
// The golden listing-inbox fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/listing-inbox.json` pins where a listed group's asks go and
// what opens its head (mls/core/src/listing_inbox.rs), and its `governed`
// cases a governed inbox's link, ask keys and sealed asks, replayed through
// the fixture door and through `governedInboxCodec`, the export the web app
// calls. The other
// replays: mls/core/tests/listing_inbox_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/ListingInboxFixtureTests.swift and
// the Android binding's `ListingInboxFixtureTest` (not in this repository) (and, for
// `governed`, mls/swift/Tests/PeachyMLSTests/GovernedInboxTests.swift and
// the Android binding's `GovernedInboxTest` (not in this repository)).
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
const { listingInbox, evaluateFixtureCase, governedInboxCodec } = require(entry);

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

test('every governed case gets the answer it expects through the fixture door', () => {
  assert.ok(fixture.governed.length >= 20, `only ${fixture.governed.length} governed cases`);
  const failures = [];
  for (const c of fixture.governed) {
    assert.equal(c.kind, 'governed_inbox', `case ${c.id}`);
    let raw;
    try {
      raw = evaluateFixtureCase(JSON.stringify(c));
      assert.deepStrictEqual(JSON.parse(raw), c.expect);
    } catch (err) {
      failures.push(`  ${c.id}\n    expected ${JSON.stringify(c.expect)}\n    actual   ${raw ?? err}`);
    }
  }
  assert.deepEqual(failures, [], `${failures.length} governed cases disagree:\n${failures.join('\n')}`);
});

test('the governed inbox codec the app calls answers the same, and throws where the fixture says error', () => {
  for (const c of fixture.governed) {
    // An admin's case is asked as that admin, through the fixture door only.
    if (c.accountKey || c.sealWith) continue;
    const request = JSON.stringify(c.request);
    if (c.expect.error) {
      assert.throws(() => governedInboxCodec(request), `case ${c.id}`);
    } else {
      assert.deepStrictEqual(JSON.parse(governedInboxCodec(request)), c.expect.response, `case ${c.id}`);
    }
  }
});

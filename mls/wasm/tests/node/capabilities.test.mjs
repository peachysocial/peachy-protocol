// SPDX-License-Identifier: MIT
// The golden capabilities fixture, replayed through the BUILT wasm package.
//
// `mls/fixtures/capabilities.json` is the code point table the core compiles in
// (mls/core/src/capabilities.rs) and its cases: what an app may declare,
// coverage over a group's leaves and over key packages, a floor, a leaf's drift
// from its build and the last-resort republish.
// `mls/core/tests/capabilities_fixture.rs` replays it in Rust; this is the same
// file through `evaluateFixtureCase`.
//
// It also drives the binding's OWN doors, which the web client calls:
// `declareAppCapabilities`, `advertisedCapabilities`, `groupSupports`,
// `adoptRemoteFlags` (a floor flag), `keyPackagesSupport` and
// `ownLeafCapabilityDrift`.
//
// Keep it in step with the three other replays:
// mls/core/tests/capabilities_fixture.rs,
// mls/swift/Tests/PeachyMLSTests/CapabilitiesFixtureTests.swift and
// the Android binding's `CapabilitiesFixtureTest` (not in this repository).
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/capabilities.test.mjs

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
const {
  evaluateFixtureCase,
  keyPackagesSupport,
  signingKeyPublicKey,
  accountIdentityPublicKey,
  MlsClient,
  TestIssuer,
} = require(entry);

const fixture = JSON.parse(readFileSync(resolve(here, '../../../fixtures/capabilities.json'), 'utf8'));

const PROBE = 0xf1ac;
const BOT_AWARE = 0xf1ab;

test('every case gets the verdict it expects, through the wasm door', () => {
  assert.equal(fixture.version, 1);
  const calls = new Set(fixture.cases.map((c) => c.call));
  for (const call of ['table', 'declare', 'group', 'key_packages', 'drift', 'judge', 'last_resort']) {
    assert.ok(calls.has(call), `no case calls ${call}`);
  }
  const ids = new Set();
  const failures = [];
  for (const testCase of fixture.cases) {
    assert.ok(!ids.has(testCase.id), `two cases share the id ${testCase.id}`);
    ids.add(testCase.id);
    assert.equal(testCase.kind, 'capabilities', `case ${testCase.id}`);
    let raw;
    try {
      raw = evaluateFixtureCase(JSON.stringify(testCase));
      assert.deepStrictEqual(JSON.parse(raw), testCase.expect);
    } catch (err) {
      failures.push(`  ${testCase.id}\n    expected ${JSON.stringify(testCase.expect)}\n    actual   ${raw ?? err}`);
    }
  }
  assert.deepEqual(failures, [], `${failures.length} capabilities cases disagree:\n${failures.join('\n')}`);
});

test('the capability doors decide coverage, take a floor flag and refuse the core\'s own code point', () => {
  const NOW = Math.floor(Date.now() / 1000) - 3_600;
  const issuer = new TestIssuer(new Uint8Array(32).fill(7));
  const device = (actorId, deviceId, tag) => {
    const seed = new Uint8Array(32).fill(tag);
    const token = issuer.issue(actorId, deviceId, signingKeyPublicKey(seed), NOW, NOW + 30 * 86_400);
    return new MlsClient(issuer.publishedJson(), token, seed, accountIdentityPublicKey(testAccountKey(actorId)));
  };
  const ada = device('actor-ada', 'device-ada', 0x11);
  const bo = device('actor-bo', 'device-bo', 0x22);
  const cy = device('actor-cy', 'device-cy', 0x33);
  ada.declareAppCapabilities(Uint16Array.of(PROBE));
  bo.declareAppCapabilities([PROBE]);
  assert.deepEqual(Array.from(ada.advertisedCapabilities()), [0xf1a9, 0xf1aa, 0xf1ab, PROBE, 0xf1b0, 0xf1b2, 0xf1b6, 0xf1b7]);
  assert.deepEqual(Array.from(cy.advertisedCapabilities()), [0xf1a9, 0xf1aa, 0xf1ab, 0xf1b0, 0xf1b2, 0xf1b6, 0xf1b7]);
  assert.throws(() => ada.declareAppCapabilities([BOT_AWARE]), '0xF1AB (bot_aware) is the core\'s own: refused');
  assert.deepEqual(Array.from(ada.advertisedCapabilities()), [0xf1a9, 0xf1aa, 0xf1ab, PROBE, 0xf1b0, 0xf1b2, 0xf1b6, 0xf1b7], 'nothing changed');

  const group = new TextEncoder().encode('capabilities-room');
  ada.createGroup(group);
  for (const joiner of [bo, cy]) {
    const added = ada.addMember(group, joiner.generateKeyPackage());
    ada.mergePendingCommit(group);
    joiner.joinFromWelcome(added.welcome);
  }
  assert.equal(ada.groupSupports(group, PROBE), false, "Cy's leaf does not list it");
  ada.adoptRemoteFlags(JSON.stringify({ 'peachy_probe.floor': true }));
  assert.equal(ada.groupSupports(group, PROBE), true, 'the floor flag holds');
  ada.adoptRemoteFlags('{}');
  assert.equal(ada.groupSupports(group, PROBE), true, 'a floor stays for the life of the client');
  assert.throws(() => ada.adoptRemoteFlags('not json'));

  assert.equal(keyPackagesSupport([ada.generateKeyPackage(), bo.generateKeyPackage()], PROBE), true);
  assert.equal(keyPackagesSupport([ada.generateKeyPackage(), cy.generateKeyPackage()], PROBE), false);
  assert.equal(keyPackagesSupport([], PROBE), false, 'no evidence is never coverage');
  assert.throws(() => keyPackagesSupport([new TextEncoder().encode('not a key package')], PROBE));

  // Cy's build now reads the probe: his leaf in the room lacks it.
  cy.declareAppCapabilities([PROBE]);
  const drift = JSON.parse(cy.ownLeafCapabilityDrift(group));
  assert.deepEqual(drift.missing, [PROBE]);
  assert.deepEqual(drift.unknown, []);
  assert.deepEqual(drift.requiredMissing, []);
  assert.equal(typeof drift.renewalDue, 'boolean');
  assert.deepEqual(JSON.parse(ada.ownLeafCapabilityDrift(group)), {
    missing: [],
    unknown: [],
    requiredMissing: [],
    renewalDueAt: null,
    renewalDue: false,
  });
  ada.free();
  bo.free();
  cy.free();
});

// SPDX-License-Identifier: MIT
// The key transparency doors through the BUILT package
// (docs/transparency.md §The core's doors). What they verify is the core's
// (mls/core/tests/keytrans_*.rs); this holds that each door reaches
// JavaScript as the web client calls it: the mode is a number that comes
// back, a code that names no mode throws with nothing changed, the read
// doors answer while key transparency is off, and the request and apply
// doors throw then, saying why.
//
//   wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture
//   node --test mls/wasm/tests/node/keytrans.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { testAccountKey } from './test-account.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const entry = resolve(here, '../../pkg-node/peachy_mls_wasm.js');
if (!existsSync(entry)) {
  throw new Error(
    'no build at mls/wasm/pkg-node. Run:\n' +
      '  wasm-pack build mls/wasm --target nodejs --dev --out-dir pkg-node -- --features test-issuer,fixture',
  );
}
const { MlsClient, TestIssuer, signingKeyPublicKey, accountIdentityPublicKey } = createRequire(import.meta.url)(entry);

const NOW = Math.floor(Date.now() / 1000) - 3_600;
const LIFETIME = 30 * 86_400;
const OFF = 0;
const COMPARE = 1;

function open(actorId, deviceId) {
  const iss = new TestIssuer(new Uint8Array(32).fill(9));
  const seed = new Uint8Array(32).fill(41);
  const token = iss.issue(actorId, deviceId, signingKeyPublicKey(seed), NOW, NOW + LIFETIME);
  return new MlsClient(iss.publishedJson(), token, seed, accountIdentityPublicKey(testAccountKey(actorId)));
}

test('the mode crosses as a number and comes back', () => {
  const client = open('actor-ada', 'device-ada-phone');
  assert.equal(client.ktMode(), OFF, 'off until the build says');

  client.setKtMode(COMPARE, 'development');
  // What was asked, or off when this build carries no log for the server
  // (the development set needs `development-keys`): never another mode.
  assert.ok([COMPARE, OFF].includes(client.ktMode()), `mode ${client.ktMode()}`);

  client.setKtMode(OFF, 'development');
  assert.equal(client.ktMode(), OFF);

  assert.throws(() => client.setKtMode(3, 'development'), /not a key transparency mode/);
  assert.equal(client.ktMode(), OFF, 'a refused mode changes nothing');
});

test('the read doors answer while off', () => {
  const client = open('actor-ada', 'device-ada-phone');
  const status = client.ktStatus('actor-bo', new Uint8Array(32).fill(3), 'device-bo-phone', new Uint8Array(32).fill(4));
  assert.equal(typeof status, 'string');
  assert.equal(JSON.parse(status).state, 'not_ready');
  assert.equal(typeof JSON.parse(client.ktStatus('actor-bo', new Uint8Array(0), 'device-bo', new Uint8Array(0))).state, 'string');

  const proof = client.ktOwnProof();
  assert.ok(proof instanceof Uint8Array);
  assert.equal(proof.length, 0, 'no proof is an empty array');
});

test('every door is reachable, and off refuses with a reason', () => {
  const client = open('actor-ada', 'device-ada-phone');
  const bytes = new Uint8Array([1, 2, 3]);
  const doors = {
    ktHeadRequest: () => client.ktHeadRequest(),
    ktApplyHead: () => client.ktApplyHead(bytes, bytes),
    ktAcceptAuditorKey: () => client.ktAcceptAuditorKey(new Uint8Array(32).fill(5)),
    ktAuditorCheckRequest: () => client.ktAuditorCheckRequest(),
    ktApplyAuditorCheck: () => client.ktApplyAuditorCheck(bytes, bytes),
    ktSelfCheckRequest: () => client.ktSelfCheckRequest('{}'),
    ktApplySelfCheck: () => client.ktApplySelfCheck('{}', '{}'),
    ktProofRequest: () => client.ktProofRequest(),
    ktApplyProof: () => client.ktApplyProof(bytes, bytes),
    ktReceiveProof: () => client.ktReceiveProof(bytes),
    ktReceiveProofSet: () => client.ktReceiveProofSet(bytes),
    ktSearchRequest: () => client.ktSearchRequest('{"actorId":"actor-bo"}'),
    ktApplySearch: () => client.ktApplySearch(bytes, bytes),
    ktPendingChecks: () => client.ktPendingChecks(),
    ktCountsTake: () => client.ktCountsTake(),
    ktEvidence: () => client.ktEvidence(),
    ktWipe: () => client.ktWipe(),
  };
  for (const [name, call] of Object.entries(doors)) {
    assert.equal(typeof client[name], 'function', `${name} is exported`);
    try {
      call();
    } catch (err) {
      assert.ok(err instanceof Error, `${name} throws an Error`);
      assert.match(err.message, /key transparency/, `${name}: ${err.message}`);
    }
  }

  // The head request is the one every client sends first: off, it throws
  // and says why.
  assert.throws(() => client.ktHeadRequest(), /key transparency/);

  // The whole-client reads answer JSON when they answer.
  for (const read of [() => client.ktPendingChecks(), () => client.ktCountsTake(), () => client.ktEvidence()]) {
    let text;
    try {
      text = read();
    } catch {
      continue;
    }
    assert.equal(typeof text, 'string');
    JSON.parse(text);
  }
});

test('the auditor key is checked under k before it is trusted', () => {
  const client = open('actor-ada', 'device-ada-phone');
  client.setKtMode(COMPARE, 'production');
  const none = client.ktAuditorCheckRequest();
  assert.ok(none instanceof Uint8Array);
  assert.equal(none.length, 0, 'nothing pending yet');

  const key = signingKeyPublicKey(new Uint8Array(32).fill(7));
  client.ktAcceptAuditorKey(key);
  const request = client.ktAuditorCheckRequest();
  assert.ok(request.length > 0, 'a KtSearch for the pending key');
  const label = Buffer.concat([Buffer.from([0x6b]), Buffer.from(key)]);
  assert.ok(Buffer.from(request).includes(label), "the request names the key's k label");

  // Bytes that are not the log's answer throw; they are not an outcome.
  assert.throws(() => client.ktApplyAuditorCheck(request, new Uint8Array([1, 2, 3])));
  assert.throws(() => client.ktAcceptAuditorKey(new Uint8Array(31)), /32 bytes/);
});

test('the wipe forgets what key transparency kept', () => {
  const client = open('actor-ada', 'device-ada-phone');
  client.setKtMode(COMPARE, 'production');
  client.ktAcceptAuditorKey(signingKeyPublicKey(new Uint8Array(32).fill(7)));
  assert.ok(client.ktAuditorCheckRequest().length > 0, 'a key is pending');

  client.ktWipe();
  assert.equal(client.ktMode(), OFF, 'key transparency stops');
  client.setKtMode(COMPARE, 'production');
  assert.equal(client.ktAuditorCheckRequest().length, 0, 'nothing pending after the wipe');

  client.ktWipe();
  client.ktWipe();
});

test('the in-band doors answer for a held group', () => {
  const client = open('actor-ada', 'device-ada-phone');
  const group = new TextEncoder().encode('group-kt-in-band');
  client.createGroup(group);
  assert.deepEqual(JSON.parse(client.ktFrameProofs(group)), {}, 'off: no kt key');
  const state = JSON.parse(client.ktInBandState(group));
  assert.equal(state.writes, false);
  assert.equal(state.why, 'off');
  client.ktFrameProofsSent(group, 'not base64');
  client.ktFrameProofsSent(group, '');
  client.ktFrameProofsSent(group, 'AAAA', ['device-bo-phone']);
  client.ktFrameProofsSent(group, 'AAAA', null);
  assert.deepEqual(JSON.parse(client.ktFrameProofs(group)), {});

  const unknown = new TextEncoder().encode('group-nobody-holds');
  assert.throws(() => client.ktFrameProofs(unknown));
  assert.throws(() => client.ktInBandState(unknown));
  client.ktFrameProofsSent(unknown, 'AAAA');
});


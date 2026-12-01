import test from 'node:test';
import assert from 'node:assert/strict';
import { SignJWT, CompactSign, UnsecuredJWT } from 'jose';

import { verifyLocalClaims } from './claims.mjs';
const key = new TextEncoder().encode('KEY_SENTINEL_TEST_ONLY_01234567!');
assert.equal(key.byteLength, 32);
const base = { iss: 'test-issuer', aud: 'test-app', sub: 'demo', exp: 1767225601 };
const invalid = { ok: false, error: 'INVALID_TOKEN' };
const payloadSentinel = 'PAYLOAD_SENTINEL_DO_NOT_LOG';
const exceptionSentinel = 'EXCEPTION_SENTINEL_DO_NOT_LOG';
const sign = (payload, alg = 'HS256', signingKey = key) =>
  new SignJWT(payload).setProtectedHeader({ alg }).sign(signingKey);
const rawSign = (payload) => new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
  .setProtectedHeader({ alg: 'HS256' }).sign(key);

// These guards detect accidental fetch/logging; they are not OS network isolation.
globalThis.fetch = () => { throw new Error('NETWORK_FORBIDDEN'); };
async function check(token, expected, verificationKey = key) {
  const writes = [];
  const originals = [process.stdout.write, process.stderr.write];
  let result;
  try {
    process.stdout.write = process.stderr.write = (chunk) => { writes.push(String(chunk)); return true; };
    result = await verifyLocalClaims(token, verificationKey);
  } finally {
    [process.stdout.write, process.stderr.write] = originals;
  }
  const serialized = JSON.stringify(result);
  for (const sentinel of [token, new TextDecoder().decode(key), payloadSentinel, exceptionSentinel]) {
    if (typeof sentinel === 'string' && sentinel.length > 0) {
      assert.equal(serialized.includes(sentinel), false, 'result must not expose input');
      assert.equal(writes.join('').includes(sentinel), false, 'logs must not expose input');
    }
  }
  assert.equal(writes.length, 0, 'verification must be silent');
  assert.deepEqual(result, expected);
}

test('valid and fixed-clock expiration boundaries', async () => {
  await check(await sign(base), { ok: true, subject: 'demo' });
  for (const exp of [1767225600, 1767225599]) await check(await sign({ ...base, exp }), invalid);
});
test('wrong audience', async () => {
  await check(await sign({ ...base, aud: 'other-app' }), invalid);
});
test('issuer, signature, algorithm and decoded-only rejection', async () => {
  await check(await sign({ ...base, iss: 'other-issuer' }), invalid);
  await check(await sign(base, 'HS256', new Uint8Array(32).fill(7)), invalid);
  const token = await sign(base);
  const parts = token.split('.');
  parts[1] = Buffer.from(JSON.stringify({ ...base, sub: 'forged' })).toString('base64url');
  await check(parts.join('.'), invalid);
  await check(await sign(base, 'HS384', key), invalid);
  await check(new UnsecuredJWT(base).encode(), invalid);
  await check(JSON.stringify(base), invalid);
  for (const input of ['', 'TOKEN_SENTINEL', null, 42]) await check(input, invalid);
  await check(token, invalid, new Uint8Array(31));
  await check(token, invalid, { toString() { throw new Error(exceptionSentinel); } });
});
test('required claims and exact subject schema', async () => {
  for (const name of Object.keys(base)) {
    const payload = { ...base }; delete payload[name];
    await check(await sign(payload), invalid);
  }
  for (const sub of [null, 42, false, {}, [], '', 'x'.repeat(33), 'démo', 'demo\n', 'a\0b', '\x7f']) {
    await check(await rawSign({ ...base, sub }), invalid);
  }
  for (const sub of ['a', 'x'.repeat(32)]) await check(await sign({ ...base, sub }), { ok: true, subject: sub });
  for (const exp of ['1767225601', null, true, {}]) await check(await rawSign({ ...base, exp }), invalid);
  for (const name of ['extra', 'iat', 'nbf', '__proto__', 'constructor']) {
    await check(await rawSign({ ...base, [name]: payloadSentinel }), invalid);
  }
});
test('payload and exception diagnostics never escape', async () => {
  await check(await sign({ ...base, aud: payloadSentinel }), invalid);
  const hostile = { toString() { throw new Error(exceptionSentinel); } };
  await check(hostile, invalid);
});

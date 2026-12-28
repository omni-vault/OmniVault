// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
import assert from 'node:assert/strict';
import { test } from 'node:test';
import loadArgon2id from '../vendor/argon2id.mjs';
import { fromHex, hex } from '../src/lib/bytes.js';
import { totp } from '../src/lib/totp.js';
import { baseDomain, matchesUrl } from '../src/lib/match.js';
import {
  checkKdf, decryptSym, decryptSymString, decryptUserKey, deriveMasterKey, encryptSym, hkdfExpand, splitKey, stretchMasterKey,
} from '../src/providers/bitwarden/crypto.js';

test('argon2id library build – RFC 9106 §5.3 test vector', async () => {
  const argon2id = await loadArgon2id();
  const tag = argon2id({
    password: new Uint8Array(32).fill(1),
    salt: new Uint8Array(16).fill(2),
    secret: new Uint8Array(8).fill(3),
    ad: new Uint8Array(12).fill(4),
    passes: 3, memorySize: 32, parallelism: 4, tagLength: 32,
  });
  assert.equal(hex(tag), '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
});

test('HKDF-Expand – RFC 5869 test case 1', async () => {
  const prk = fromHex('077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5');
  const info = fromHex('f0f1f2f3f4f5f6f7f8f9');
  assert.equal(hex(await hkdfExpand(prk, info, 42)),
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
});

test('EncString type 2 round trip and MAC check', async () => {
  const key = splitKey(crypto.getRandomValues(new Uint8Array(64)));
  const enc = await encryptSym('geheim äöü', key);
  assert.match(enc, /^2\./);
  assert.equal(await decryptSymString(enc, key), 'geheim äöü');
  const other = splitKey(crypto.getRandomValues(new Uint8Array(64)));
  await assert.rejects(decryptSym(enc, other), /MAC/);
});

test('User key unwrap with PBKDF2 master key; wrong password is detected', async () => {
  const kdf = { kdf: 0, kdfIterations: 600000 };
  const mk = await deriveMasterKey('correct horse', 'User@Example.com ', kdf);
  const userKey = crypto.getRandomValues(new Uint8Array(64));
  const protectedKey = await encryptSym(userKey, await stretchMasterKey(mk));
  assert.deepEqual(await decryptUserKey(protectedKey, mk), userKey);
  const wrong = await deriveMasterKey('wrong', 'user@example.com', kdf);
  await assert.rejects(decryptUserKey(protectedKey, wrong), { code: 'bad_password' });
});

test('KDF settings from the server: lowest and highest accepted, everything outside refused, gaps filled', async () => {
  const pbkdf2 = (kdfIterations) => ({ kdf: 0, kdfIterations });
  const argon = (o) => ({ kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4, ...o });
  for (const ok of [pbkdf2(5000), pbkdf2(100_000), pbkdf2(2_000_000),
    argon({ kdfIterations: 2, kdfMemory: 16, kdfParallelism: 1 }), argon({ kdfIterations: 10, kdfMemory: 1024, kdfParallelism: 16 })]) {
    assert.deepEqual(checkKdf(ok), ok);
  }
  const weak = [pbkdf2(1), pbkdf2(4999), pbkdf2(0), pbkdf2(-1), pbkdf2(5000.5), pbkdf2(NaN), pbkdf2('600000'),
    argon({ kdfIterations: 1 }), argon({ kdfMemory: 15 }), argon({ kdfParallelism: 0 })];
  for (const kdf of weak) await assert.rejects(deriveMasterKey('pw', 'a@example.com', kdf), { code: 'weak_kdf' }, JSON.stringify(kdf));
  const high = [pbkdf2(2_000_001), argon({ kdfIterations: 11 }), argon({ kdfMemory: 1025 }), argon({ kdfParallelism: 17 })];
  for (const kdf of high) await assert.rejects(deriveMasterKey('pw', 'a@example.com', kdf), { code: 'unsupported' }, JSON.stringify(kdf));
  for (const kdf of [{ kdf: 2, kdfIterations: 600_000 }, { kdf: 'toString' }, {}, null]) {
    assert.throws(() => checkKdf(kdf), { code: 'unsupported' }, JSON.stringify(kdf));
  }
  assert.deepEqual(checkKdf({ kdf: 0 }), pbkdf2(600_000));
  assert.deepEqual(checkKdf({ kdf: 1, kdfIterations: null }), argon());
});

test('TOTP – RFC 6238 SHA-1 vector at T=59s', async () => {
  const r = await totp('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8', 59_000);
  assert.equal(r.code, '94287082');
});

test('URL matching by registrable domain', () => {
  assert.equal(baseDomain('accounts.google.com'), 'google.com');
  assert.equal(baseDomain('www.bbc.co.uk'), 'bbc.co.uk');
  assert.ok(matchesUrl({ uris: ['https://login.example.org/x'] }, 'https://www.example.org/'));
  assert.ok(!matchesUrl({ uris: ['https://example.org'] }, 'https://example.org.evil.com/'));
});

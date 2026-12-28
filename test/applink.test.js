// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// The channel to the desktop app: the same bytes as the app's Rust code (vectors from OmniVault-Desktop), refusals.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { Channel, code, commitment, importPsk, startLink, startPairing } from '../src/lib/applink.js';
import { concat, fromHex, hex, utf8 } from '../src/lib/bytes.js';

const v = JSON.parse(await readFile(new URL('./fixtures/applink.json', import.meta.url), 'utf8'));
const { subtle } = globalThis.crypto;

/** The key pair of the vectors, from its private key. */
async function seeded() {
  const der = concat(fromHex('302e020100300506032b656e04220420'), fromHex(v.seeds.extension));
  const { x } = await subtle.exportKey('jwk', await subtle.importKey('pkcs8', der, { name: 'X25519' }, true, ['deriveBits']));
  return { priv: await subtle.importKey('pkcs8', der, { name: 'X25519' }, false, ['deriveBits']), pub: new Uint8Array(Buffer.from(x, 'base64url')) };
}
const link = async (key = v.paired.key, id = v.paired.id) => startLink(fromHex(id), await importPsk(fromHex(key)), await seeded());

test('pairing gives the bytes and the code of the app', async () => {
  const p = v.pairing;
  const hs = await startPairing(await seeded());
  assert.equal(hex(await hs.first()), p.first);
  const ch = await hs.finish(fromHex(p.second));
  const own = fromHex(v.numbers.extension);
  assert.equal(hex(await ch.seal(await commitment(hs.hash, own))), p.commit);
  const app = await ch.open(fromHex(p.number));
  assert.equal(hex(app), v.numbers.app);
  assert.equal(await code(hs.hash, app, own), p.code);
  assert.equal(hex(await ch.seal(own)), p.reveal);
  assert.equal(hex(await ch.open(fromHex(p.keys))), v.paired.id + v.paired.key);
});

test('a paired connection gives the bytes of the app', async () => {
  const hs = await link();
  assert.equal(hex(await hs.first()), v.link.first);
  const ch = await hs.finish(fromHex(v.link.second));
  assert.equal(hex(await ch.seal(fromHex(v.link.question))), v.link.ask);
});

test('an app without the key is refused', async () => {
  for (const wrong of [await link('00'.repeat(32)), await link(v.paired.key, '00'.repeat(16))]) {
    await wrong.first();
    await assert.rejects(wrong.finish(fromHex(v.link.second)));
  }
  const cut = await link();
  await cut.first();
  await assert.rejects(cut.finish(fromHex(v.link.second).slice(0, 47)));
});

/** Two channels that belong together, without a handshake. */
class Plain { async seal(p) { return concat(p, new Uint8Array(16)); } async open(p) { return p.slice(0, -16); } }
test('long messages are split; cut off, extended and later messages are refused', async () => {
  const pair = () => [new Channel(new Plain(), new Plain()), new Channel(new Plain(), new Plain())];
  for (const n of [0, 1, 65518, 65519, 200_000]) {
    const [a, b] = pair();
    assert.equal((await b.open(await a.seal(new Uint8Array(n)))).length, n);
  }
  const [a, b] = pair();
  const long = await a.seal(new Uint8Array(70_000));
  await assert.rejects(b.open(long.slice(0, 65535)));
  await assert.rejects(b.open(await a.seal(utf8('x'))), 'stays closed');
  await assert.rejects(a.seal(new Uint8Array(700 * 1024 + 1)));
});

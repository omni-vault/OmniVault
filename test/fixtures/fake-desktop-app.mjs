#!/usr/bin/env node
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Simulated desktop app as a native-messaging host. FAKE_APP_STATE is a JSON file that the test reads and changes:
// { mode: 'open' | 'closed' | 'declines' | 'stopped' | 'impostor', locked, code, id, key, shown, asked, login }
// `fill` adds the question to `asked` and is answered once the test sets `login`: { username, password }, or 'no'.
import { readFileSync, writeFileSync } from 'node:fs';
import { Channel, Cipher, code, commitment, hkdf, importPsk, startLink, startPairing } from '../../src/lib/applink.js';
import { b64, concat, fromB64 } from '../../src/lib/bytes.js';

const FILE = process.env.FAKE_APP_STATE;
const state = () => JSON.parse(readFileSync(FILE, 'utf8'));
const change = (patch) => writeFileSync(FILE, JSON.stringify({ ...state(), ...patch }));
const EMPTY = new Uint8Array();
const { subtle } = globalThis.crypto;
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

/** The app's side of the handshake that the extension begins. */
async function answer(hs, first) {
  if (hs.psk) {
    const [ck, h, k] = await hkdf(hs.ck, hs.psk, 3);
    hs.ck = ck;
    await hs.mixHash(h);
    hs.cipher = new Cipher(k);
  }
  const theirs = first.slice(0, 32);
  await hs.ephemeral(theirs);
  if (hs.cipher) await hs.cipher.open(first.slice(32), hs.hash);
  await hs.mixHash(first.slice(32));
  await hs.ephemeral(hs.own.pub);
  const pub = await subtle.importKey('raw', theirs, { name: 'X25519' }, false, []);
  await hs.mixKey(new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, hs.own.priv, 256)));
  const body = await hs.cipher.seal(EMPTY, hs.hash);
  await hs.mixHash(body);
  const [inp, out] = await hkdf(hs.ck, EMPTY, 2);
  return { reply: concat(hs.own.pub, body), channel: new Channel(new Cipher(out), new Cipher(inp)) };
}

/** Waits for a change or for the next request, like the app. */
async function until(done) {
  waiting = true;
  while (waiting && !done()) await new Promise((r) => setTimeout(r, 50));
  waiting = false;
}

let waiting = false;
let pairing;
let link;
let opened;
const ok = (more) => ({ ok: true, ...more });
const no = (error) => ({ ok: false, error });

async function handle(m) {
  const s = state();
  if (s.mode === 'stopped') return no('core-not-running');
  const d = fromB64(m.d ?? '');
  if (m.op === 'show') { change({ shown: (s.shown ?? 0) + 1 }); return ok(); }
  if (m.op === 'pair' && m.step === 'start') {
    if (s.mode === 'closed') return no('not-open');
    const hs = await startPairing();
    const { reply, channel } = await answer(hs, d);
    pairing = { hs, channel, own: random(32), name: m.name };
    return ok({ d: b64(reply) });
  }
  if (m.op === 'pair' && m.step === 'commit') {
    pairing.commitment = await pairing.channel.open(d);
    return ok({ d: b64(await pairing.channel.seal(pairing.own)) });
  }
  if (m.op === 'pair' && m.step === 'reveal') {
    const theirs = await pairing.channel.open(d);
    if (b64(await commitment(pairing.hs.hash, theirs)) !== b64(pairing.commitment)) return no('refused');
    change({ code: await code(pairing.hs.hash, pairing.own, theirs), name: pairing.name });
    if (s.mode === 'declines') { await new Promise((r) => setTimeout(r, 1500)); return no('declined'); }
    const id = random(16);
    const key = random(32);
    change({ id: b64(id), key: b64(key) });
    return ok({ d: b64(await pairing.channel.seal(concat(id, key))) });
  }
  if (m.op === 'open') {
    if (m.id !== s.id) return no('not-paired');
    opened = m;
    if (s.mode === 'mute') await until(() => state().mode !== 'mute');
    if (s.mode === 'fresh') { // started, but not unlocked yet
      if (m.wait) await until(() => state().mode !== 'fresh');
      if (state().mode === 'fresh') return no('locked');
    }
    if (s.mode === 'impostor') return ok({ d: b64((await answer(await startPairing(), d.slice(0, 32))).reply) });
    const { reply, channel } = await answer(await startLink(fromB64(s.id), await importPsk(fromB64(s.key))), d);
    link = channel;
    return ok({ d: b64(reply) });
  }
  if (m.op === 'msg') {
    const { op, locked, ...more } = JSON.parse(new TextDecoder().decode(await link.open(d)));
    const reply = async (r) => ok({ d: b64(await link.seal(new TextEncoder().encode(JSON.stringify(r)))) });
    if (op === 'fill') {
      change({ asked: [...(state().asked ?? []), { ...more, front: opened.front }], login: null });
      await until(() => state().login);
      const { login } = state();
      change({ ended: (state().ended ?? 0) + 1 });
      return reply(login && login !== 'no' ? { ok: true, ...login } : { ok: false, error: 'no' });
    }
    if (op === 'lock') change({ locked: true });
    if (op === 'wait') await until(() => state().locked !== locked);
    return reply({ ok: true, locked: state().locked, version: '0.0.0' });
  }
  return m.op === 'close' ? ok() : no('unknown-op');
}

let buffer = Buffer.alloc(0);
let queue = Promise.resolve();
process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  while (buffer.length >= 4 && buffer.length >= 4 + buffer.readUInt32LE(0)) {
    const end = 4 + buffer.readUInt32LE(0);
    const m = JSON.parse(buffer.subarray(4, end));
    buffer = buffer.subarray(end);
    if (state().mode !== 'old') waiting = false; // an old helper forwards nothing while a question waits
    queue = queue.then(() => handle(m)).catch(() => no('refused')).then((r) => {
      const out = Buffer.from(JSON.stringify(r));
      const size = Buffer.alloc(4);
      size.writeUInt32LE(out.length);
      process.stdout.write(Buffer.concat([size, out]));
    });
  }
});

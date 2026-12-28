// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// The encrypted channel to the OmniVault desktop app: Noise NN for the one-time pairing, NNpsk0 for every connection
// after it (X25519, AES-256-GCM, SHA-256), on WebCrypto only. The app's side is crates/link in OmniVault-Desktop; the
// vectors in test/fixtures/applink.json are shared with it.
import { concat } from './bytes.js';

const { subtle } = globalThis.crypto;
const te = new TextEncoder();
const EMPTY = new Uint8Array();
const NOISE_MAX = 65535;
const TAG = 16;
const PART = NOISE_MAX - TAG - 1;
/** Longest message; in base64 and JSON it stays below the 1 MiB that browsers accept from a native host. */
export const MAX_MESSAGE = 700 * 1024;

const refused = () => new Error('refused');
const sha256 = async (...l) => new Uint8Array(await subtle.digest('SHA-256', concat(...l)));

/** The pairing key as a CryptoKey that no script can read again. */
export const importPsk = (raw) => subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);

export async function hkdf(salt, ikm, count) {
  const key = ikm instanceof Uint8Array ? await importPsk(ikm) : ikm;
  const bits = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: EMPTY }, key, count * 256));
  return Array.from({ length: count }, (_, i) => bits.slice(i * 32, i * 32 + 32));
}

async function keyPair() {
  const k = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  return { priv: k.privateKey, pub: new Uint8Array(await subtle.exportKey('raw', k.publicKey)) };
}

/** One direction: AES-256-GCM with a counter as nonce, so a repeated or missing message is refused. */
export class Cipher {
  constructor(raw) {
    this.key = subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    this.n = 0;
  }

  params(ad) {
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setBigUint64(4, BigInt(this.n++));
    return { name: 'AES-GCM', iv, additionalData: ad, tagLength: TAG * 8 };
  }

  async seal(plain, ad = EMPTY) { return new Uint8Array(await subtle.encrypt(this.params(ad), await this.key, plain)); }

  async open(sealed, ad = EMPTY) { return new Uint8Array(await subtle.decrypt(this.params(ad), await this.key, sealed)); }
}

/** The extension's side of the handshake (the initiator): first() goes to the app, finish() takes its answer. */
export class Handshake {
  static async start(prologue, psk, own) {
    const s = new Handshake();
    const name = te.encode(`Noise_NN${psk ? 'psk0' : ''}_25519_AESGCM_SHA256`);
    s.hash = concat(name, new Uint8Array(32 - name.length));
    s.ck = s.hash;
    s.psk = psk;
    s.own = own ?? await keyPair(); // given only by the test that replays the vectors
    await s.mixHash(prologue);
    return s;
  }

  async mixHash(data) { this.hash = await sha256(this.hash, data); }

  async mixKey(ikm) {
    const [ck, k] = await hkdf(this.ck, ikm, 2);
    this.ck = ck;
    this.cipher = new Cipher(k);
  }

  async ephemeral(pub) {
    await this.mixHash(pub);
    if (this.psk) await this.mixKey(pub);
  }

  async first() {
    if (this.psk) {
      const [ck, h, k] = await hkdf(this.ck, this.psk, 3);
      this.ck = ck;
      await this.mixHash(h);
      this.cipher = new Cipher(k);
    }
    await this.ephemeral(this.own.pub);
    const body = this.cipher ? await this.cipher.seal(EMPTY, this.hash) : EMPTY;
    await this.mixHash(body);
    return concat(this.own.pub, body);
  }

  /** Returns the channel; throws when the other side does not have the key. */
  async finish(second) {
    if (second.length !== 32 + TAG) throw refused();
    const theirs = second.slice(0, 32);
    await this.ephemeral(theirs);
    const pub = await subtle.importKey('raw', theirs, { name: 'X25519' }, false, []);
    await this.mixKey(new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, this.own.priv, 256)));
    const body = second.slice(32);
    await this.cipher.open(body, this.hash);
    await this.mixHash(body);
    const [out, inp] = await hkdf(this.ck, EMPTY, 2);
    return new Channel(new Cipher(out), new Cipher(inp));
  }
}

/** Messages after the handshake. After the first failure the channel stays closed. */
export class Channel {
  constructor(out, inp) { this.out = out; this.in = inp; this.closed = false; }

  async guard(work) {
    if (this.closed) throw refused();
    this.closed = true;
    const r = await work();
    this.closed = false;
    return r;
  }

  seal(plain) {
    return this.guard(async () => {
      if (plain.length > MAX_MESSAGE) throw new Error('too long');
      const parts = Math.max(1, Math.ceil(plain.length / PART));
      const out = [];
      for (let i = 0; i < parts; i++) out.push(await this.out.seal(concat([i + 1 < parts ? 1 : 0], plain.slice(i * PART, (i + 1) * PART))));
      return concat(...out);
    });
  }

  open(sealed) {
    return this.guard(async () => {
      const out = [];
      let more = true;
      for (let at = 0; at < sealed.length; at += NOISE_MAX) {
        const p = await this.in.open(sealed.slice(at, at + NOISE_MAX));
        if (!more || !(p[0] === 0 || p[0] === 1)) throw refused();
        more = p[0] === 1;
        out.push(p.slice(1));
      }
      if (more) throw refused();
      return concat(...out);
    });
  }
}

export const startPairing = (own) => Handshake.start(te.encode('OmniVault pair v1'), null, own);
export const startLink = (id, psk, own) => Handshake.start(concat(te.encode('OmniVault link v1'), id), psk, own);

/** What the extension sends before it learns the app's number, so that neither side can choose its number later. */
export const commitment = (hash, number) => sha256(te.encode('OmniVault pair commit v1'), hash, number);

/** The six digits that both sides show. */
export async function code(hash, app, extension) {
  const d = await sha256(te.encode('OmniVault pair code v1'), hash, app, extension);
  return String(new DataView(d.buffer).getBigUint64(0) % 1000000n).padStart(6, '0');
}

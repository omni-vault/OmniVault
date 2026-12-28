// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Safeguards that must not regress: which page a login belongs to, authenticated values, asking again, frame tickets.
import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';

/* ---------- a browser with storage only (before the sources are loaded: they look for it once) ---------- */
const area = () => {
  const m = new Map();
  return {
    get: async (keys) => Object.fromEntries([keys].flat().filter((k) => m.has(k)).map((k) => [k, structuredClone(m.get(k))])),
    set: async (o) => { for (const [k, v] of Object.entries(o)) m.set(k, structuredClone(v)); },
    remove: async (keys) => { for (const k of [keys].flat()) m.delete(k); },
    clear: () => m.clear(),
  };
};
const storage = { local: area(), session: area() };
globalThis.chrome = { runtime: { getURL: (p) => `chrome-extension://x/${p}` }, storage };
const { EMAIL, PASSWORD, fakeBitwarden } = await import('./fake-bitwarden.js');
const { b64 } = await import('../src/lib/bytes.js');
const { URI_MATCH, downgradesToHttp, matchesUrl } = await import('../src/lib/match.js');
const { default: BitwardenProvider } = await import('../src/providers/bitwarden/index.js');
const { decryptSym, encryptSym, splitKey } = await import('../src/providers/bitwarden/crypto.js');
const { createReauth, makeVerifier, GRANT_MS } = await import('../src/background/reauth.js');
const { isEmbedPage, issueTicket, mayCall } = await import('../src/background/embed-tickets.js');
const { createPinLock } = await import('../src/lib/pinlock.js');
beforeEach(() => { storage.local.clear(); storage.session.clear(); });

/* ---------- addresses ---------- */

const login = (uri, match) => ({ uris: [uri], uriMatch: [match] });

test('match rules of an entry are honoured, unknown ones match nothing', () => {
  const page = 'https://app.example.com/login?x=1';
  assert.ok(matchesUrl(login('https://www.example.com', null), page), 'default: by domain');
  assert.ok(matchesUrl({ uris: ['example.com'] }, page), 'providers without rules');
  assert.ok(!matchesUrl(login('https://example.com', URI_MATCH.NEVER), 'https://example.com/'));
  assert.ok(!matchesUrl(login('https://example.com', 42), 'https://example.com/'));
  assert.ok(!matchesUrl(login('https://www.example.com', URI_MATCH.HOST), page));
  assert.ok(matchesUrl(login('app.example.com', URI_MATCH.HOST), page));
  assert.ok(!matchesUrl(login('https://app.example.com:8443', URI_MATCH.HOST), page));
  assert.ok(matchesUrl(login('https://app.example.com/login', URI_MATCH.STARTS_WITH), page));
  assert.ok(!matchesUrl(login('https://app.example.com/admin', URI_MATCH.STARTS_WITH), page));
  assert.ok(!matchesUrl(login('https://app.example.com/login', URI_MATCH.EXACT), page));
  assert.ok(matchesUrl(login('^https://app\\.example\\.com/', URI_MATCH.REGEX), page));
  assert.ok(!matchesUrl(login('(', URI_MATCH.REGEX), page), 'a broken expression matches nothing');
  assert.ok(matchesUrl({ uris: ['https://a.example', 'https://example.com'], uriMatch: [URI_MATCH.NEVER, null] }, page), 'each address has its own rule');
});

test('hosts without a domain: another port is another service', () => {
  assert.ok(matchesUrl(login('http://localhost:3000'), 'http://localhost:3000/a'));
  assert.ok(!matchesUrl(login('http://localhost:3000'), 'http://localhost:4000/'));
  assert.ok(!matchesUrl(login('https://192.168.1.1'), 'https://192.168.1.1:8443/'));
  assert.ok(matchesUrl(login('192.168.1.1'), 'https://192.168.1.1:8443/'), 'a bare address names no port');
  assert.ok(matchesUrl(login('https://example.com'), 'https://example.com:8443/'), 'domains: any port');
});

test('a login stored for https is not simply filled on http', () => {
  const item = login('https://example.com');
  assert.ok(downgradesToHttp(item, 'http://www.example.com/'));
  assert.ok(!downgradesToHttp(item, 'https://www.example.com/'));
  assert.ok(!downgradesToHttp(login('http://example.com'), 'http://example.com/'));
  assert.ok(!downgradesToHttp(login('example.com'), 'http://example.com/'), 'no scheme stored: no promise broken');
  assert.ok(!downgradesToHttp(login('https://localhost'), 'http://localhost:3000/'));
});

/* ---------- Bitwarden values ---------- */

/** The same value without its MAC (type 0). */
async function withoutMac(text, key) {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const k = await crypto.subtle.importKey('raw', key.enc, 'AES-CBC', false, ['encrypt']);
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, k, new TextEncoder().encode(text)));
  return `0.${b64(iv)}|${b64(data)}`;
}

test('Bitwarden: values without a MAC only for keys that have none', async () => {
  const key = splitKey(crypto.getRandomValues(new Uint8Array(64)));
  await assert.rejects(decryptSym(await withoutMac('swapped', key), key), /nicht gegen Veränderung/);
  assert.equal(new TextDecoder().decode(await decryptSym(await encryptSym('fine', key), key)), 'fine');
  const old = splitKey(crypto.getRandomValues(new Uint8Array(32)));
  assert.equal(new TextDecoder().decode(await decryptSym(await withoutMac('old account', old), old)), 'old account');
});

test('Bitwarden: a server that lowers the known key derivation needs a confirmation', async () => {
  const config = { id: 'a', server: 'https://vault.example.org', email: EMAIL };
  const calls = [];
  const serve = async (kdf) => {
    const handle = await fakeBitwarden({ kdf });
    globalThis.fetch = async (url, init = {}) => {
      const u = new URL(url);
      calls.push(u.pathname);
      const r = handle(u.pathname, { ...init, body: init.body instanceof URLSearchParams ? init.body.toString() : init.body });
      return new Response(JSON.stringify(r.body), { status: r.status });
    };
  };
  await serve({ kdf: 0, kdfIterations: 6000 });
  const first = await BitwardenProvider.login(config, { password: PASSWORD });
  Object.assign(config, first.configPatch);
  assert.equal(config.kdfSeen.kdfIterations, 6000);
  assert.equal((await BitwardenProvider.login(config, { password: PASSWORD })).configPatch, undefined, 'nothing new to remember');

  await serve({ kdf: 0, kdfIterations: 5000 });
  calls.length = 0;
  const e = await BitwardenProvider.login(config, { password: PASSWORD }).catch((x) => x);
  assert.equal(e.code, 'kdf_lowered');
  assert.deepEqual(calls, ['/identity/accounts/prelogin'], 'nothing derived from the password was sent');
  const again = await BitwardenProvider.login(config, { password: PASSWORD, acceptKdf: e.data.key });
  assert.equal(again.configPatch.kdfSeen.kdfIterations, 5000);

  await serve({ kdf: 0, kdfIterations: 7000 });
  assert.equal((await BitwardenProvider.login(config, { password: PASSWORD })).configPatch.kdfSeen.kdfIterations, 7000, 'raising is fine');
});

/* ---------- asking again ---------- */

test('asking again: the master password opens protected entries of one account for a moment', async (t) => {
  let locked = 0;
  const reauth = createReauth({ lockAll: async () => { locked++; } });
  const verifier = await makeVerifier('right');
  assert.ok(!JSON.stringify(verifier).includes('right'));
  await reauth.remember('a', verifier);
  const item = { accountId: 'a', name: 'Bank', reprompt: true };
  await reauth.assertOpen({ ...item, reprompt: false });
  const e = await reauth.assertOpen(item).catch((x) => x);
  assert.deepEqual([e.code, e.data], ['reprompt', { accountId: 'a', name: 'Bank', method: 'password' }]);
  await assert.rejects(reauth.grant('a', 'wrong'), { code: 'bad_password' });
  await assert.rejects(reauth.assertOpen(item), { code: 'reprompt' });
  await reauth.grant('a', 'right');
  await reauth.assertOpen(item);
  await assert.rejects(reauth.assertOpen({ ...item, accountId: 'b' }), { code: 'reprompt' }, 'only this account');
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + GRANT_MS + 1 });
  await assert.rejects(reauth.assertOpen(item), { code: 'reprompt' }, 'only for a moment');
  assert.equal(locked, 0);
});

test('asking again: five wrong answers lock everything; accounts without a password use the PIN', async () => {
  let locked = 0;
  const reauth = createReauth({ lockAll: async () => { locked++; } });
  assert.equal(await reauth.method('keepass'), 'none');
  await storage.local.set({ pinLock: await createPinLock('246810') });
  assert.equal(await reauth.method('keepass'), 'pin');
  await reauth.verify('keepass', '246810');
  for (let i = 0; i < 4; i++) await assert.rejects(reauth.verify('keepass', '111111'), { code: 'bad_password' });
  assert.equal(locked, 0);
  await assert.rejects(reauth.verify('keepass', '111111'), { code: 'locked' });
  assert.equal(locked, 1);
});

/* ---------- pages embedded in web pages ---------- */

test('embedded pages: a ticket works for one document, one page and its calls only', async () => {
  const tab = { id: 7 };
  const frame = (page, documentId, extra = {}) => ({ tab, frameId: 3, documentId, url: `chrome-extension://x/${page}`, ...extra });
  assert.ok(isEmbedPage('chrome-extension://x/inline-menu.html') && !isEmbedPage('chrome-extension://x/popup.html'));
  assert.equal(await issueTicket('popup.html', { tab }), null);
  const ticket = await issueTicket('inline-menu.html', { tab });
  const mine = frame('inline-menu.html', 'd1');
  assert.ok(!await mayCall('inlineItems', undefined, mine), 'no ticket');
  assert.ok(!await mayCall('inlineItems', 'made-up', mine));
  assert.ok(!await mayCall('inlineItems', '__proto__', mine));
  assert.ok(!await mayCall('inlineItems', ticket, { ...mine, tab: { id: 8 } }), 'another tab');
  assert.ok(await mayCall('inlineItems', ticket, mine));
  assert.ok(await mayCall('inlineFill', ticket, mine));
  assert.ok(!await mayCall('inlineItems', ticket, frame('inline-menu.html', 'd2', { frameId: 4 })), 'a second document');
  assert.ok(!await mayCall('exportItems', ticket, mine), 'calls of the popup');
  assert.ok(!await mayCall('savePending', ticket, frame('save-bar.html', 'd1')), 'another page');
  assert.ok(await mayCall('settings', undefined, mine));
});

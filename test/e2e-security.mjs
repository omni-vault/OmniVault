// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Browser test for the safeguards: pages that embed or cover OmniVault's list, entries that ask for the master
// password, unencrypted pages and servers, export, and what is left after locking. Simulated Bitwarden server.
// Usage: node test/e2e-security.mjs [path-to-playwright]
import http from 'node:http';
import { EMAIL, PASSWORD } from './fake-bitwarden.js';
import { extensionCopy, launch, LOGIN_PAGE, startServers } from './servers.mjs';

const { chromium } = await import(process.argv[2] ?? 'playwright');
const { ORIGIN, bw, close: closeServers } = await startServers({ bwPort: 8861, pbPort: 8862, extraItems: 0 });
const WEB_PORT = 8863;
const web = http.createServer((req, res) => { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end(req.url === '/login.html' ? LOGIN_PAGE : '<!doctype html><title>x</title>'); });
await new Promise((r) => { web.listen(WEB_PORT, r); });
// a site and a server that are not "localhost" for the browser
const PLAIN = `http://shop.example.com:${WEB_PORT}`;
const PLAIN_SERVER = 'http://vault.example.com:8861';

const ext = await extensionCopy({ hosts: ['http://*.example.com/*'] });
const { ctx, extId } = await launch(chromium, ext, { args: ['--host-resolver-rules=MAP *.example.com 127.0.0.1', '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable', '--no-proxy-server'] });
await ctx.grantPermissions(['clipboard-read', 'clipboard-write']);
let failures = 0;
const check = (cond, msg) => { console.log(`${cond ? 'ok  ' : 'FAIL'} ${msg}`); if (!cond) failures++; };
const frameOf = (page, file) => page.frames().find((f) => f.url().endsWith(`/${file}`));
const waitFrame = async (page, file) => {
  for (let i = 0; i < 100; i++) { const f = frameOf(page, file); if (f) { await f.waitForLoadState(); return f; } await page.waitForTimeout(100); }
  throw new Error(`${file} did not appear`);
};

try {
  const popup = await ctx.newPage();
  const errors = [];
  const csp = [];
  popup.on('pageerror', (e) => errors.push(e.message));
  popup.on('console', (m) => { if (/Content Security Policy/.test(m.text())) csp.push(m.text()); });
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  const raw = (type, payload = {}) => popup.evaluate(([t, p]) => chrome.runtime.sendMessage({ type: t, ...p }), [type, payload]);
  const msg = async (type, payload) => { const r = await raw(type, payload); if (!r.ok) throw new Error(r.error); return r.result; };
  const session = (key) => popup.evaluate((k) => chrome.storage.session.get(k).then((r) => r[k]), key);
  const answer = async (text) => {
    await popup.waitForSelector('#dialog[open]');
    if (text !== undefined) { await popup.waitForSelector('#dialog-input:not([hidden])'); await popup.fill('#dialog-input', text); }
    await popup.click('#dialog-ok');
  };
  const addAccount = async (server) => {
    await popup.click('#btn-new');
    await popup.click('#menu [role=menuitem]:has-text("Konto hinzufügen")');
    await popup.selectOption('#acc-fields select[name=server]', '__custom');
    await popup.fill('input[name=server__custom]', server);
    await popup.fill('#acc-fields input[name=email]', EMAIL);
    const note = await popup.isVisible('#acc-plain');
    await popup.click('#acc-submit');
    await popup.fill('#form-unlock input[name=password]', PASSWORD);
    return note;
  };

  /* ---------- a server without encryption ---------- */
  check(await addAccount(PLAIN_SERVER), 'http server: note at the address field');
  await popup.click('#unlock-submit');
  await popup.waitForSelector('#dialog[open]');
  check((await popup.textContent('#dialog-text')).includes('vault.example.com') && bw.flow.tokenForms.length === 0, 'http server: asked before anything is sent');
  await popup.click('#dialog-cancel');
  await popup.waitForSelector('#unlock-error:not([hidden])');
  check(bw.flow.tokenForms.length === 0, 'cancelled: no sign-in');
  await popup.click('#unlock-submit');
  await answer();
  await popup.waitForSelector('#view-main:not([hidden]) .item');
  const plainId = (await msg('state')).accounts[0].id;
  check(true, 'allowed for this server: signed in');
  await msg('removeAccount', { id: plainId });
  await popup.reload();

  check(!await addAccount(ORIGIN), 'localhost: no note');
  await popup.click('#unlock-submit');
  await popup.waitForSelector('#view-main:not([hidden]) .item');
  const accountId = (await msg('state')).accounts[0].id;

  /* ---------- a page embeds OmniVault's list itself ---------- */
  await msg('setSettings', { patch: { inlineMenu: true, offerSave: true } });
  const site = await ctx.newPage();
  await site.goto(`${ORIGIN}/login.html`);
  await site.evaluate((src) => {
    const f = document.createElement('iframe');
    f.src = src;
    addEventListener('message', (e) => { if (e.data?.ovReady) e.source.postMessage({ ovTicket: 'made-up' }, '*'); });
    document.body.append(f);
  }, `chrome-extension://${extId}/inline-menu.html`);
  const foreign = await waitFrame(site, 'inline-menu.html');
  await foreign.waitForSelector('#list .note');
  check(!await foreign.$('.row') && !(await foreign.textContent('body')).includes('alice'), 'list embedded by the page itself shows no logins');

  /* ---------- a page covers the list ---------- */
  await site.reload();
  const openList = async () => {
    await site.click('#u');
    await site.waitForFunction(() => !!document.querySelector('omnivault-inline'));
    const box = await site.locator('#u').boundingBox();
    await site.mouse.click(box.x + box.width - 15, box.y + box.height / 2);
    const f = await waitFrame(site, 'inline-menu.html');
    await f.waitForSelector('.row');
    return f;
  };
  let menu = await openList();
  await menu.waitForSelector('.row:not([disabled])');
  await site.evaluate(() => {
    const d = document.createElement('div');
    d.id = 'cover';
    d.popover = 'manual';
    d.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;margin:0;border:0;background:#fff;pointer-events:none';
    document.documentElement.append(d);
    d.showPopover();
  });
  await site.waitForTimeout(700);
  const spot = await (await menu.$('.row')).boundingBox();
  await site.mouse.click(spot.x + 20, spot.y + 10);
  await site.waitForTimeout(400);
  check(await site.inputValue('#p') === '', 'a click on the covered list fills nothing');
  await site.evaluate(() => document.getElementById('cover').remove());

  /* ---------- entries that ask for the master password ---------- */
  await site.reload();
  const github = (await msg('items')).find((i) => i.name === 'GitHub');
  bw.sync.Ciphers.find((c) => (c.Id ?? c.id) === github.id).Reprompt = 1;
  await msg('sync', { id: accountId });
  check((await raw('secret', { accountId, itemId: github.id, field: 'password' })).code === 'reprompt', 'protected entry: password only after asking');
  menu = await openList();
  await menu.click('.row:has-text("GitHub")');
  await menu.waitForSelector('.note');
  check((await menu.textContent('.note')).includes('Master-Passwort') && await site.inputValue('#p') === '', 'protected entry: not filled from the list');
  await popup.reload();
  await popup.click('.item:has-text("GitHub")');
  await answer('wrong');
  await popup.waitForFunction(() => /Falsches Passwort/.test(document.querySelector('#dialog-text').textContent));
  await answer(PASSWORD);
  await popup.waitForSelector('#view-item:not([hidden])');
  check(true, 'protected entry: opens with the master password');

  /* ---------- a login stored for https on an http page ---------- */
  const { id: shopId } = await msg('saveItem', { accountId, data: { type: 'login', name: 'Plain shop', username: 'me', password: 'shop-pw', uris: ['https://shop.example.com'], notes: '' } }).then(async () => (await msg('items')).find((i) => i.name === 'Plain shop'));
  const shop = await ctx.newPage();
  await shop.goto(`${PLAIN}/login.html`);
  const tabId = await popup.evaluate(async (u) => (await chrome.tabs.query({})).find((t) => t.url?.startsWith(u))?.id, PLAIN);
  const warned = await msg('fill', { accountId, itemId: shopId, tabId });
  if (warned.insecure !== PLAIN) console.log(tabId, JSON.stringify(warned));
  check(warned.insecure === PLAIN && await shop.inputValue('#p') === '', 'https login on an http page: asks first');
  await msg('fill', { accountId, itemId: shopId, tabId, allowHttp: PLAIN });
  check(await shop.inputValue('#p') === 'shop-pw', 'filled after confirming');

  /* ---------- copying turned off ---------- */
  await popup.bringToFront();
  await msg('sync', { id: accountId });
  await popup.reload();
  await popup.waitForSelector('.item');
  const visibleCopies = () => popup.evaluate(() => [...document.querySelectorAll('.copies')].filter((x) => x.offsetParent).length);
  check(await visibleCopies() > 0, 'copy buttons by default');
  await popup.evaluate(() => navigator.clipboard.writeText('before'));
  await popup.evaluate(() => chrome.runtime.sendMessage({ type: 'setSettings', patch: { noCopy: true } }));
  await popup.reload();
  await popup.waitForSelector('.item');
  check(await visibleCopies() === 0, 'copying turned off: no copy buttons');
  await popup.click('.item:has-text("Plain shop")');
  await popup.waitForSelector('#view-item:not([hidden])');
  check(await visibleCopies() === 0, 'none in the entry either');
  const taken = await popup.evaluate(() => {
    const r = document.createRange(); r.selectNodeContents(document.querySelector('#view-item'));
    getSelection().removeAllRanges(); getSelection().addRange(r);
    return document.execCommand('copy');
  });
  await popup.keyboard.press('Control+c');
  check(await popup.evaluate(() => navigator.clipboard.readText()) === 'before', `selecting and Ctrl+C copy nothing (${taken})`);
  await msg('setSettings', { patch: { noCopy: false } });

  /* ---------- export ---------- */
  check(!(await raw('exportItems', { accountIds: [accountId], format: 'json' })).ok, 'export without the master password refused');
  check(!(await raw('exportItems', { accountIds: [accountId], format: 'json', secrets: { [accountId]: 'wrong' } })).ok, 'export with a wrong one refused');
  check((await msg('exportItems', { accountIds: [accountId], format: 'json', secrets: { [accountId]: PASSWORD } })).count > 0, 'export with the master password');

  /* ---------- nothing is left after locking ---------- */
  await site.bringToFront();
  await site.reload();
  await site.fill('#u', 'new@example.org');
  await site.fill('#p', 'Typed-Password-1');
  await site.click('button');
  await waitFrame(site, 'save-bar.html');
  check(Object.keys(await session('pendingSaves') ?? {}).length === 1, 'typed login waits for the answer');
  await msg('lockAll');
  const left = JSON.stringify(await popup.evaluate(() => chrome.storage.session.get(null)));
  check(!left.includes('Typed-Password-1') && !left.includes('gh-pass') && !(await session('verifiers')), 'locked: no typed password, no hashes left');

  check(csp.length === 0, `nothing blocked by the content security policy${csp.length ? `: ${csp[0]}` : ''}`);
  check(errors.length === 0, `no errors in the popup${errors.length ? `: ${errors.join(' | ')}` : ''}`);
} catch (e) {
  console.error(e);
  failures++;
} finally {
  await ctx.close();
  web.close();
  closeServers();
}
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exit(failures ? 1 : 0);

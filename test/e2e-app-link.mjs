// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Browser test for the desktop app: Chromium → pairing window and settings → native messaging → simulated app.
// Usage: node test/e2e-app-link.mjs [path-to-playwright] [screenshot-dir]
import { createServer } from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { extensionCopy, launch } from './servers.mjs';

const pwPath = process.argv[2] ?? 'playwright';
const shots = process.argv[3] ?? tmpdir();
const { chromium } = await import(pwPath);

const FAKE_APP_STATE = join(mkdtempSync(join(tmpdir(), 'omnivault-app-link-')), 'state.json');
const state = () => JSON.parse(readFileSync(FAKE_APP_STATE, 'utf8'));
const set = (patch) => writeFileSync(FAKE_APP_STATE, JSON.stringify({ ...state(), ...patch }));
writeFileSync(FAKE_APP_STATE, '{"mode":"closed","locked":false}');
const { ctx, extId, profile } = await launch(chromium, await extensionCopy({ permissions: ['nativeMessaging'], hosts: ['http://127.0.0.1/*'] }), { env: { FAKE_APP_STATE } });

// two sites: localhost and 127.0.0.1 (another site for the browser and for OmniVault)
const FORM = '<form><input name="user" id="u"><input type="password" id="p"><button>ok</button></form>';
const server = createServer((req, res) => {
  const port = server.address().port;
  res.setHeader('content-type', 'text/html; charset=utf-8');
  res.end(req.url === '/framed' ? `<h1>framed</h1><iframe width="400" height="200" src="http://127.0.0.1:${port}/login"></iframe>` : req.url === '/empty' ? '<h1>nothing</h1>' : `<h1>login</h1>${FORM}`);
});
await new Promise((r) => server.listen(0, r));
const SITE = `http://localhost:${server.address().port}`;

let failures = 0;
const check = (cond, msg) => { console.log(`${cond ? 'ok  ' : 'FAIL'} ${msg}`); if (!cond) failures++; };

try {
  const errors = [];
  const open = async (path, width, height) => {
    const page = await ctx.newPage();
    page.on('pageerror', (e) => errors.push(e.message));
    await page.setViewportSize({ width, height });
    await page.goto(`chrome-extension://${extId}/${path}`);
    return page;
  };
  const link = await open('app-link.html', 440, 440);
  const refused = async (text, why) => {
    await link.waitForSelector('#link-error:not([hidden])');
    check((await link.textContent('#link-error')).includes(text), why);
  };
  await link.click('#link-go');
  await refused('findet die Desktop-App nicht', 'no app installed');

  mkdirSync(join(profile, 'NativeMessagingHosts'), { recursive: true });
  writeFileSync(join(profile, 'NativeMessagingHosts', 'org.omnivault.desktop.json'), JSON.stringify({
    name: 'org.omnivault.desktop', description: 'test', type: 'stdio', path: resolve('test/fixtures/fake-desktop-app.mjs'), allowed_origins: [`chrome-extension://${extId}/`],
  }));
  await link.click('#link-go');
  await refused('Entsperre zuerst', 'the app does not wait for a browser');

  const pair = async (mode, answer) => {
    set({ mode, code: null });
    await link.click('#link-go');
    await link.waitForSelector('#link-code:not([hidden])');
    const digits = (await link.textContent('#link-digits')).replace(' ', '');
    for (let i = 0; i < 50 && !state().code; i++) await link.waitForTimeout(50);
    check(/^\d{6}$/.test(digits) && digits === state().code, 'both sides show the same six digits');
    if (answer) await link.click(answer);
  };
  await pair('open', null);
  check(await link.evaluate(() => document.activeElement.id) === 'link-different', 'Enter does not confirm the code');
  await link.screenshot({ path: join(shots, 'app-link-code.png') });
  await link.click('#link-different');
  await refused('Die Codes waren verschieden', 'different codes: refused');

  const popup = await open('popup.html', 380, 560);
  const settings = async () => {
    await popup.reload();
    await popup.waitForSelector('#empty:not([hidden])');
    await popup.click('#btn-settings');
    await popup.waitForSelector('#desktop-setting button');
    await popup.waitForTimeout(700);
    return popup.textContent('#desktop-state');
  };
  const shows = async (text, why) => {
    const ok = await popup.waitForFunction((x) => document.querySelector('#desktop-state').textContent.includes(x), text, { timeout: 5000 }).then(() => true, () => false);
    check(ok, `${why}${ok ? '' : `: ${await popup.textContent('#desktop-state')}`}`);
  };
  await settings();
  check(await popup.isVisible('#desktop-link'), 'a refused pairing is not stored');
  check(!/\[object|null/.test(await popup.textContent('#view-settings')), 'settings show no internal values');

  await pair('declines', null);
  await refused('nicht bestätigt', 'declined in the app');
  await pair('open', '#link-same');
  await link.waitForFunction(() => document.querySelector('#link-status').textContent.includes('ist mit der Desktop-App verbunden'));
  check(await link.isHidden('#link-go') && await link.isHidden('#link-error'), `connected as ${state().name}`);

  await settings();
  await shows('ist entsperrt', 'settings: unlocked');
  await popup.evaluate(() => document.querySelector('#desktop-setting').previousElementSibling.scrollIntoView());
  await popup.screenshot({ path: join(shots, 'app-link-settings.png') });
  await popup.click('#desktop-lock');
  await popup.waitForFunction(() => document.querySelector('#desktop-state').textContent.includes('ist gesperrt'));
  check(state().locked === true && await popup.isHidden('#desktop-lock'), 'locked through the extension');
  set({ locked: false });
  await shows('ist entsperrt', 'the app reports by itself that it was unlocked');
  set({ locked: true });
  await shows('ist gesperrt', 'and that it was locked');
  const second = await open('popup.html', 380, 560);
  await second.waitForSelector('#empty:not([hidden])');
  await second.click('#btn-settings');
  await second.waitForFunction(() => document.querySelector('#desktop-state')?.textContent.includes('ist gesperrt'));
  set({ locked: false });
  await second.waitForFunction(() => document.querySelector('#desktop-state').textContent.includes('ist entsperrt'));
  await shows('ist entsperrt', 'two open views both hear about it');
  await second.close();
  set({ mode: 'fresh', locked: true });
  await settings();
  await shows('zeigt sich erst nach dem Entsperren', 'after a start the app cannot prove itself yet');
  set({ mode: 'open', locked: false });
  await shows('ist entsperrt', 'and reports when it can');
  // a helper of an older version: the open question cannot be ended, but nothing may hang because of it
  set({ mode: 'old' });
  await popup.waitForTimeout(300);
  await popup.click('#desktop-lock');
  check(await popup.waitForFunction(() => !document.querySelector('#desktop-lock'), null, { timeout: 8000 }).then(() => true, () => false) && state().locked === true, 'an old helper does not stop the next question');
  set({ mode: 'open', locked: false });
  await settings();
  await popup.click('#desktop-show');
  await popup.waitForTimeout(700);
  check(state().shown === 1, 'the app was asked to show its window');

  // after a restart the extension knows its connection, although the app does not answer yet
  set({ mode: 'mute' });
  await popup.goto('about:blank');
  const cdp = await ctx.newCDPSession(popup);
  await cdp.send('ServiceWorker.enable');
  await cdp.send('ServiceWorker.stopAllWorkers'); // what a reload does to the background script
  await popup.waitForTimeout(300);
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.click('#btn-settings');
  await popup.waitForSelector('#desktop-setting button');
  check(await popup.isHidden('#desktop-link') && (await popup.textContent('#desktop-state')).includes('wird gefragt'), 'restarted: connected, and the app is being asked');
  check(await popup.waitForFunction(() => document.querySelector('#desktop-state').textContent.includes('antwortet nicht'), null, { timeout: 12000 }).then(() => true, () => false), 'a silent app gets a message');
  set({ mode: 'open', locked: false });
  await settings();
  await shows('ist entsperrt', 'and the state is right once it answers');

  // logins from the app
  const msg = (type, payload = {}) => popup.evaluate(([t, p]) => chrome.runtime.sendMessage({ type: t, ...p }).then((r) => { if (!r.ok) throw new Error(r.error); return r.result; }), [type, payload]);
  const until = async (done) => { for (let i = 0; i < 100; i++) { if (await done()) return true; await popup.waitForTimeout(50); } return false; };
  const site = await ctx.newPage();
  await site.goto(`${SITE}/login`);
  const tabId = await popup.evaluate((u) => chrome.tabs.query({ url: `${u}/*` }).then((l) => l[0].id), 'http://localhost');
  const asked = () => state().asked ?? [];
  const question = async (n) => { check(await until(() => asked().length === n), `question ${n} reached the app`); return asked()[n - 1] ?? {}; };
  const values = (where = site) => where.evaluate(() => `${document.querySelector('#u').value} ${document.querySelector('#p').value}`);
  const notice = () => site.evaluate(() => !!document.querySelector('omnivault-notice'));

  const [win] = await Promise.all([ctx.waitForEvent('page'), popup.evaluate(() => chrome.windows.create({ url: 'popup.html?window=1', type: 'popup', width: 420, height: 620 }))]);
  win.on('pageerror', (e) => errors.push(e.message));
  await win.waitForSelector('#desktop-bar:not([hidden])');
  await site.bringToFront();
  await win.waitForSelector('#app-fill');
  await win.waitForFunction(() => document.querySelector('#desktop-bar [role=status]').textContent.includes('entsperrt'));
  await win.screenshot({ path: join(shots, 'app-link-bar.png') });
  await win.click('#app-fill');
  let q = await question(1);
  check(q.url === `${SITE}/login` && !q.frame && q.choose === true && q.front === true, `the app gets the address of the page (${JSON.stringify(q)})`);
  await win.waitForSelector('#app-cancel');
  await win.screenshot({ path: join(shots, 'app-link-asking.png') });
  check(await values() === ' ', 'nothing is filled before the confirmation');
  set({ login: { username: 'anna', password: 'aus-der-app' } });
  check(await until(async () => await values() === 'anna aus-der-app'), 'the confirmed login is filled');
  await win.waitForSelector('#app-fill');
  const leaks = await popup.evaluate(async () => JSON.stringify([await chrome.storage.session.get(), await chrome.storage.local.get()]));
  check(!leaks.includes('aus-der-app'), 'the password is not kept');

  await win.click('#app-fill');
  await question(2);
  await win.click('#app-cancel');
  check(await until(() => state().ended === 2), 'cancelled in the browser: the app hears it at once');
  await win.waitForSelector('#app-fill');

  await site.reload();
  await win.click('#app-fill');
  await question(3);
  set({ login: 'no' });
  check(await until(notice) && await values() === ' ', 'refused in the app: a note, nothing filled');

  set({ mode: 'old' });
  await site.goto(`${SITE}/login`);
  await msg('desktopFill', { tabId });
  await question(4);
  await win.click('#app-cancel');
  check(await win.waitForSelector('#app-fill', { timeout: 1000 }).then(() => true, () => false), 'cancelling works at once, even with an old helper');
  await popup.waitForTimeout(2500);
  set({ mode: 'open', ended: 3 });
  await site.goto(`${SITE}/login`);
  await msg('desktopFill', { tabId });
  await question(5);
  await site.goto(SITE.replace('localhost', '127.0.0.1') + '/login');
  check(await until(() => state().ended === 4), 'the tab went to another site: the question ends');
  await popup.waitForTimeout(300);
  check(await values() === ' ', 'and that site gets nothing');

  await site.goto(`${SITE}/framed`);
  await msg('desktopFill', { tabId });
  q = await question(6);
  check(q.url === `${SITE}/framed` && q.frame === `${SITE.replace('localhost', '127.0.0.1')}/login`, 'embedded form: the app gets both addresses');
  set({ login: { username: 'bert', password: 'rahmen' } });
  const inner = site.frames().find((f) => f.url().includes('127.0.0.1'));
  check(await until(async () => await values(inner) === 'bert rahmen'), 'and the form in the frame is filled');

  await site.goto(`${SITE}/empty`);
  await msg('desktopFill', { tabId });
  check(await until(notice) && asked().length === 6, 'no login form: the app is not asked');

  await msg('setSettings', { patch: { inlineMenu: true, offerSave: true } });
  await site.goto(`${SITE}/login`);
  await site.click('#u');
  await site.waitForFunction(() => !!document.querySelector('omnivault-inline'));
  const box = await site.locator('#u').boundingBox();
  await site.mouse.click(box.x + box.width - 15, box.y + box.height / 2);
  const menu = () => site.frames().find((f) => f.url().includes('/inline-menu.html'));
  check(await until(() => !!menu()), 'the list in the login field opens');
  await menu().waitForSelector('.row.app:not([disabled])');
  await site.screenshot({ path: join(shots, 'app-link-inline.png') });
  await menu().click('.row.app');
  q = await question(7);
  check(q.url === `${SITE}/login` && !q.choose, 'the list in the login field asks the app');
  set({ login: { username: 'carla', password: 'aus-der-liste' } });
  check(await until(async () => await values() === 'carla aus-der-liste'), 'and fills the login');

  set({ mode: 'fresh', locked: true });
  await site.goto(`${SITE}/login`);
  await msg('desktopFill', { tabId });
  await popup.waitForTimeout(500);
  check(asked().length === 7, 'app not unlocked yet: it waits');
  set({ mode: 'open', locked: false });
  await question(8);
  set({ login: { username: 'dora', password: 'nach-dem-entsperren' } });
  check(await until(async () => await values() === 'dora nach-dem-entsperren'), 'and fills after unlocking');
  await win.close();
  await site.close();

  set({ mode: 'impostor' });
  await settings();
  await shows('fehlgeschlagen', 'a program without the key is refused');
  set({ mode: 'stopped' });
  await settings();
  await shows('läuft gerade nicht', 'the app is not running');
  set({ mode: 'open', id: 'AAAA' });
  await settings();
  await shows('kennt diesen Browser nicht mehr', 'removed in the app');

  await popup.click('#desktop-unlink');
  await popup.click('dialog[open] button:has-text("Trennen")');
  await popup.waitForSelector('#desktop-link');
  await settings();
  check(await popup.isVisible('#desktop-link'), 'disconnected');
  check(!errors.length, `no script errors (${errors.join('; ')})`);
} catch (e) {
  console.error(e);
  failures++;
} finally {
  await ctx.close();
  server.close();
}
console.log(failures ? `${failures} failed` : 'all ok');
process.exit(failures ? 1 : 0);

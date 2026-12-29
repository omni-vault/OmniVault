// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Browser test for the desktop app: Chromium → pairing window and settings → native messaging → simulated app.
// Usage: node test/e2e-app-link.mjs [path-to-playwright] [screenshot-dir]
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
const { ctx, extId, profile } = await launch(chromium, await extensionCopy({ permissions: ['nativeMessaging'] }), { env: { FAKE_APP_STATE } });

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
  await settings();
  check(await popup.isVisible('#desktop-link'), 'a refused pairing is not stored');
  check(!/\[object|null/.test(await popup.textContent('#view-settings')), 'settings show no internal values');

  await pair('declines', null);
  await refused('nicht bestätigt', 'declined in the app');
  await pair('open', '#link-same');
  await link.waitForFunction(() => document.querySelector('#link-status').textContent.includes('ist mit der Desktop-App verbunden'));
  check(await link.isHidden('#link-go') && await link.isHidden('#link-error'), `connected as ${state().name}`);

  check((await settings()).includes('ist entsperrt'), 'settings: unlocked');
  await popup.evaluate(() => document.querySelector('#desktop-setting').previousElementSibling.scrollIntoView());
  await popup.screenshot({ path: join(shots, 'app-link-settings.png') });
  await popup.click('#desktop-lock');
  await popup.waitForFunction(() => document.querySelector('#desktop-state').textContent.includes('ist gesperrt'));
  check(state().locked === true && await popup.isHidden('#desktop-lock'), 'locked through the extension');
  const shows = async (text, why) => {
    const ok = await popup.waitForFunction((x) => document.querySelector('#desktop-state').textContent.includes(x), text, { timeout: 5000 }).then(() => true, () => false);
    check(ok, `${why}${ok ? '' : `: ${await popup.textContent('#desktop-state')}`}`);
  };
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

  set({ mode: 'impostor' });
  check((await settings()).includes('fehlgeschlagen'), 'a program without the key is refused');
  set({ mode: 'stopped' });
  check((await settings()).includes('läuft gerade nicht'), 'the app is not running');
  set({ mode: 'open', id: 'AAAA' });
  check((await settings()).includes('kennt diesen Browser nicht mehr'), 'removed in the app');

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
}
console.log(failures ? `${failures} failed` : 'all ok');
process.exit(failures ? 1 : 0);

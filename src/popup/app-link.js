// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// The window that pairs this browser with the desktop app: shows the code and asks whether it is the same in the app.
import { initLanguage, t, translateDom } from '../i18n/index.js';
import { ext } from '../lib/browser.js';
import { pair } from '../lib/desktop.js';

try { await initLanguage(); translateDom(); } finally { document.documentElement.classList.remove('i18n-pending'); }

const $ = (id) => document.getElementById(id);
const VIEWS = { start: ['link-start', 'link-go'], code: ['link-code', 'link-different', 'link-same'], status: ['link-status'] };
const show = (view) => { for (const [name, ids] of Object.entries(VIEWS)) for (const id of ids) $(id).hidden = name !== view; };
const say = (text) => { $('link-status').textContent = text; show('status'); };
document.title = `OmniVault – ${t('Mit App verbinden')}`;

/** Shows the digits; resolves with the user's answer. The refusing button has the focus, so that Enter confirms nothing. */
function confirm(digits) {
  $('link-digits').textContent = `${digits.slice(0, 3)} ${digits.slice(3)}`;
  show('code');
  $('link-different').focus();
  return new Promise((resolve) => {
    $('link-different').onclick = () => resolve(false);
    $('link-same').onclick = () => { say(t('Bestätige den Code jetzt auch in der Desktop-App.')); resolve(true); };
  });
}

$('link-go').addEventListener('click', async () => {
  $('link-error').hidden = true;
  try {
    // permissions.request must be the first await in the user gesture (Firefox)
    if (!await ext.permissions.request({ permissions: ['nativeMessaging'] })) throw new Error(t('Ohne diese Erlaubnis kann OmniVault nicht mit der Desktop-App sprechen.'));
    say(t('Verbindung wird aufgebaut …'));
    await pair(confirm);
    say(t('Dieser Browser ist mit der Desktop-App verbunden.'));
    ext.runtime.sendMessage({ type: 'desktopRefresh' }).catch(() => {}); // settings that are still open
    $('link-close').focus();
  } catch (e) {
    show('start');
    $('link-error').textContent = e.message;
    $('link-error').hidden = false;
  }
});
$('link-close').addEventListener('click', () => window.close());
$('link-go').focus();

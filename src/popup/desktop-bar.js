// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// The paired desktop app above the item list: its state, a login from it for the open page, lock, and show. It never
// lists what the app holds: the user picks and confirms every login in the app itself.
import { ext } from '../lib/browser.js';
import { S } from './state.js';
import { $, call, el, icon, t, toast } from './ui.js';

let port = null;
let state = { linked: false };

export function drawDesktopBar() {
  const s = state;
  const bar = $('#desktop-bar');
  bar.hidden = !s.linked;
  if (!s.linked) return;
  const button = (id, label, run, more = {}) => el('button', { type: 'button', id, onclick: async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    try { await run(); } catch (x) { toast(x.message); }
    b.disabled = false;
    if (id !== 'app-fill') call('desktopRefresh').catch(() => {});
  }, ...more }, label);
  const small = (id, name, title, run) => button(id, icon(name, { size: 15 }), run, { className: 'icon', title, 'aria-label': title });
  const text = s.asking ? t('Bestätige in der Desktop-App.')
    : s.checking ? t('Desktop-App wird gefragt …')
    : s.error ? s.error
      : !s.running ? t('Desktop-App läuft nicht')
        : s.locked ? t('Desktop-App gesperrt') : t('Desktop-App entsperrt');
  bar.replaceChildren(
    el('span', { role: 'status' }, text),
    ...(s.asking ? [button('app-cancel', t('Abbrechen'), () => call('desktopCancel'), { className: 'secondary' })] : [
      S.tab ? button('app-fill', t('Login aus App …'), () => call('desktopFill', { tabId: S.tab.id }), {
        className: 'secondary', title: t('Du wählst und bestätigst den Login in einem Fenster der Desktop-App. Vorher erfährt der Browser nichts über deine Einträge.'),
      }) : '',
      s.running && s.sure && !s.locked ? small('app-lock', 'lock', t('App sperren'), () => call('desktopLock')) : '',
      small('app-show', 'window', t('In der App suchen'), () => call('desktopShow')),
    ]),
  );
}

/** The app reports changes by itself for as long as this page is visible. */
function follow() {
  if (document.hidden) { port?.disconnect(); port = null; return; }
  if (port) return;
  const mine = ext.runtime.connect({ name: 'desktop' });
  port = mine;
  mine.onMessage.addListener((s) => { state = s; drawDesktopBar(); });
  mine.onDisconnect.addListener(() => { if (port === mine) port = null; });
}

export function initDesktopBar() {
  document.addEventListener('visibilitychange', follow);
  window.addEventListener('focus', follow);
  follow();
}

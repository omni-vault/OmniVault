// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// User settings (storage.local) with defaults.
import { LANGUAGES, PSEUDO } from '../i18n/index.js';
import { ext } from '../lib/browser.js';
import { GENERATOR_DEFAULTS, normalizeGenerator } from '../lib/generator.js';

export const DEFAULT_SETTINGS = {
  autoLockMinutes: 15, // 0 = never (still locked when the browser closes)
  maxSessionHours: 0, // 0 = no limit; otherwise the master password is needed again after this time, whatever happens
  lockOnSystemLock: true, // lock when the OS screen locks (idle API)
  clipboardSeconds: 30, // 0 = do not clear
  noCopy: false, // nothing may be copied from OmniVault to the clipboard
  actionOpens: 'popup', // 'popup' | 'sidebar': what a click on the toolbar icon opens
  autoSyncMinutes: 0, // 0 = off; otherwise unlocked accounts are re-synced in the background
  inlineMenu: false, // OmniVault button in login fields (needs access to websites)
  offerSave: false, // offer to save / update logins after a form is sent (needs access to websites)
  passkeys: false, // answer passkey requests of websites with passkeys from the vault (needs access to websites)
  blockedSites: [], // hosts where OmniVault neither fills nor offers to save (subdomains included)
  language: 'auto', // 'auto' = browser language, otherwise a code from LANGUAGES
  copyTotpAfterFill: false, // after filling a login with TOTP, copy the current code (cleared like other copies)
  // kind and options of the generator (password, passphrase, PIN, username), see lib/generator.js
  generator: GENERATOR_DEFAULTS,
};

/** Host names from what the user typed: addresses are reduced to their host, anything else is dropped. */
function normalizeSites(list) {
  const hosts = (Array.isArray(list) ? list : []).map((s) => {
    try { return new URL(/^https?:\/\//i.test(s) ? s : `https://${String(s).trim()}`).hostname.replace(/^www\./, ''); } catch { return ''; }
  });
  return [...new Set(hosts.filter(Boolean))].slice(0, 500);
}

export async function getSettings() {
  const { settings = {} } = await ext.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...settings, generator: normalizeGenerator(settings.generator) };
}

// one change at a time: two quick changes (e.g. after a permission prompt) must not overwrite each other
let queue = Promise.resolve();
export function setSettings(patch) {
  const run = queue.then(() => applySettings(patch));
  queue = run.catch(() => {});
  return run;
}

async function applySettings(patch) {
  const next = { ...(await getSettings()), ...patch };
  next.autoLockMinutes = Math.max(0, Math.min(24 * 60, Math.round(Number(next.autoLockMinutes) || 0)));
  next.maxSessionHours = Math.max(0, Math.min(168, Math.round(Number(next.maxSessionHours) || 0)));
  next.blockedSites = normalizeSites(next.blockedSites);
  next.clipboardSeconds = Math.max(0, Math.min(600, Math.round(Number(next.clipboardSeconds) || 0)));
  next.autoSyncMinutes = Math.max(0, Math.min(24 * 60, Math.round(Number(next.autoSyncMinutes) || 0)));
  if (!['popup', 'sidebar'].includes(next.actionOpens)) next.actionOpens = 'popup';
  next.inlineMenu = !!next.inlineMenu;
  next.offerSave = !!next.offerSave;
  next.passkeys = !!next.passkeys;
  next.copyTotpAfterFill = !!next.copyTotpAfterFill;
  next.noCopy = !!next.noCopy;
  next.generator = normalizeGenerator(next.generator);
  if (next.language !== 'auto' && next.language !== PSEUDO && !LANGUAGES.some((l) => l.code === next.language)) next.language = 'auto';
  await ext.storage.local.set({ settings: next });
  return next;
}

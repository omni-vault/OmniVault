// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Asking again who is there: before an export, and before an entry whose owner wants the master password for it
// (Bitwarden's "master password re-prompt") is shown, copied, filled or edited.
// At sign-in a salted hash of the password is kept with the open sessions (memory only, sealed with them when a PIN or
// the device is set up), so the check needs no server. Accounts without a password of their own (KeePassXC, command
// line tools) are confirmed with OmniVault's PIN if there is one.
import { t, tn } from '../i18n/index.js';
import { b64, fromB64, utf8 } from '../lib/bytes.js';
import { ext } from '../lib/browser.js';
import { seal, unseal } from '../lib/pinlock.js';

const VERIFIERS = 'verifiers';
const FAILS = 'reauthFails';
const GRANTS = 'reauthGrants';
export const REAUTH_KEYS = [VERIFIERS, FAILS, GRANTS];
const ATTEMPTS = 5;
const ROUNDS = 600_000;
/** How long entries of an account stay open after its master password was entered. */
export const GRANT_MS = 60_000;

const get = async (key, empty) => (await ext.storage.session.get(key))[key] ?? empty;

async function derive(password, salt) {
  const { subtle } = globalThis.crypto;
  const key = await subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveBits']);
  return b64(new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ROUNDS }, key, 256)));
}

/** Salted hash that later tells whether a password is the one the account was opened with. */
export async function makeVerifier(password) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return { salt: b64(salt), hash: await derive(password, salt) };
}
export async function checkVerifier(verifier, password) {
  return !!verifier && await derive(String(password ?? ''), fromB64(verifier.salt)) === verifier.hash;
}

/** `lockAll`: called after too many wrong answers. */
export function createReauth({ lockAll }) {
  const error = (message, code, data) => Object.assign(new Error(message), { code, data });

  async function method(accountId) {
    if ((await get(VERIFIERS, {}))[accountId]) return 'password';
    const { pinLock } = await ext.storage.local.get('pinLock');
    return pinLock ? 'pin' : 'none';
  }

  /** Throws unless `secret` is the account's password or OmniVault's PIN, whichever method() names. */
  async function verify(accountId, secret) {
    const how = await method(accountId);
    if (how === 'none') return;
    let ok;
    if (how === 'password') ok = await checkVerifier((await get(VERIFIERS, {}))[accountId], secret);
    else {
      const { pinLock } = await ext.storage.local.get('pinLock');
      ok = await unseal(pinLock, await seal(pinLock, true), secret).catch(() => false);
    }
    if (ok) { await ext.storage.session.remove(FAILS); return; }
    const fails = (await get(FAILS, 0)) + 1;
    if (fails >= ATTEMPTS) {
      await lockAll();
      throw error(t('Zu viele Fehlversuche – alle Konten wurden gesperrt'), 'locked');
    }
    await ext.storage.session.set({ [FAILS]: fails });
    const message = how === 'pin' ? t('Falsche PIN') : t('Falsches Passwort');
    throw error(tn(ATTEMPTS - fails, '{error} – noch {n} Versuch', '{error} – noch {n} Versuche', { error: message }), 'bad_password');
  }

  return {
    method,
    verify,
    async remember(accountId, verifier) {
      if (verifier) await ext.storage.session.set({ [VERIFIERS]: { ...(await get(VERIFIERS, {})), [accountId]: verifier } });
    },
    async forget(accountId) {
      for (const key of [VERIFIERS, GRANTS]) {
        const { [accountId]: gone, ...rest } = await get(key, {});
        if (gone !== undefined) await ext.storage.session.set({ [key]: rest });
      }
    },
    /** For the sealed state: the hashes come back with the sessions. */
    exportAll: () => get(VERIFIERS, {}),
    importAll: (all) => ext.storage.session.set({ [VERIFIERS]: all ?? {} }),

    /** The master password was entered for an account: its protected entries are open for a moment. */
    async grant(accountId, secret) {
      await verify(accountId, secret);
      await ext.storage.session.set({ [GRANTS]: { ...(await get(GRANTS, {})), [accountId]: Date.now() + GRANT_MS } });
    },
    /** Throws `reprompt` when the entry asks for the master password and it was not entered just now. */
    async assertOpen(item) {
      if (!item.reprompt || (await get(GRANTS, {}))[item.accountId] > Date.now()) return;
      throw error(t('Dieser Eintrag verlangt das Master-Passwort. Bitte über das OmniVault-Symbol öffnen oder ausfüllen.'), 'reprompt',
        { accountId: item.accountId, name: item.name, method: await method(item.accountId) });
    },
  };
}

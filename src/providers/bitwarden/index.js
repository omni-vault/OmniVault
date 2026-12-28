// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Bitwarden & Vaultwarden provider: login (password or personal API key), sync of all item types,
// create / edit (logins, notes, cards, identities, custom fields) / favorite / folders / trash with restore /
// move personal items into an organization (collections).
import { mark, t, tn } from '../../i18n/index.js';
import { b64, fromB64 } from '../../lib/bytes.js';
import { cborToPlain, decodeCbor } from '../../lib/cbor.js';
import { Provider, ProviderError } from '../provider.js';
import * as api from './api.js';
import * as send from './send.js';
import {
  checkKdf, decryptBuffer, decryptKey, decryptRsa, decryptSym, decryptSymString, decryptUserKey,
  deriveMasterKey, encryptBuffer, encryptSym, keyBytes, masterPasswordHash, openCose, splitKey,
} from './crypto.js';

/** Item types inside an encryption-v2 cipher blob (typeData.type) → Bitwarden's cipher type numbers. */
const BLOB_TYPES = { login: 1, secureNote: 2, card: 3, identity: 4, sshKey: 5 };

/**
 * Encryption-v2 accounts are read-only for now: writing in the old format under a v2 user key would produce
 * items the official apps may reject.
 */
const V2_READ_ONLY = mark('Dieses Konto nutzt Bitwardens neues Verschlüsselungsformat. OmniVault kann es bisher nur lesen.');

/**
 * Opens a cipher blob (cipher.data = {"format_version":1,"wrapped_cek","envelope"}) → the decrypted content in
 * the shape the server uses for legacy ciphers, with plain values. null if `data` is not a blob.
 */
async function openBlob(data, itemKey) {
  let sealed;
  try { sealed = typeof data === 'string' ? JSON.parse(data) : null; } catch { sealed = null; }
  if (!sealed || sealed.format_version == null) return null;
  if (sealed.format_version !== 1) throw new ProviderError(t('Unbekanntes Eintragsformat {n}', { n: sealed.format_version }), 'unsupported');
  const cek = await decryptKey(sealed.wrapped_cek, itemKey);
  const { bytes } = await openCose(fromB64(sealed.envelope), cek);
  const payload = cborToPlain(decodeCbor(bytes));
  if (payload?.version !== '1' || !payload.content) throw new ProviderError(t('Unbekanntes Eintragsformat {n}', { n: payload?.version ?? '?' }), 'unsupported');
  const c = payload.content;
  const { type, ...typeData } = c.typeData ?? {};
  return {
    type: BLOB_TYPES[type], name: c.name, notes: c.notes,
    login: type === 'login' ? { ...typeData, fido2Credentials: typeData.fido2Credentials } : null,
    card: type === 'card' ? typeData : null,
    identity: type === 'identity' ? typeData : null,
    sshKey: type === 'sshKey' ? { ...typeData, keyFingerprint: typeData.fingerprint } : null,
    fields: c.fields ?? [], passwordHistory: c.passwordHistory ?? [],
  };
}

/** Server refusals around Send in words people understand (the servers answer in English). */
const SEND_ERRORS = [
  [/premium status to use file sends/i, mark('Datei-Sends gibt es bei Bitwarden nur mit Premium. Text-Sends funktionieren ohne.')],
  [/confirm your email to use file sends/i, mark('Für Datei-Sends musst du zuerst deine E-Mail-Adresse bei Bitwarden bestätigen.')],
  [/not enough storage|storage limit/i, mark('Nicht genug Speicherplatz für die Datei. Lösche alte Datei-Sends oder Anhänge.')],
  [/file uploads are disabled/i, mark('Der Server erlaubt keine Datei-Sends.')],
  [/enterprise policy.*only able to delete/i, mark('Eine Richtlinie deiner Organisation erlaubt keine neuen Sends; bestehende kannst du nur löschen.')],
  [/enterprise policy.*hide your email/i, mark('Eine Richtlinie deiner Organisation verbietet, die E-Mail-Adresse zu verbergen.')],
  [/deletion date that far/i, mark('Das Löschdatum darf höchstens 31 Tage in der Zukunft liegen.')],
  [/deletion date in the past/i, mark('Das Löschdatum muss in der Zukunft liegen.')],
  [/expiration date (in the past|.*already expired)|already expired/i, mark('Das Ablaufdatum muss in der Zukunft liegen.')],
  [/expiration date greater than the deletion date/i, mark('Das Ablaufdatum darf nicht nach dem Löschdatum liegen.')],
];
function sendError(e) {
  const hit = SEND_ERRORS.find(([re]) => re.test(e?.message ?? ''));
  if (!hit) return e;
  const x = new ProviderError(t(hit[1]), e.code ?? 'server');
  x.status = e.status;
  return x;
}

const TWO_FACTOR_LABELS = {
  0: mark('Authenticator-App (TOTP)'),
  1: mark('E-Mail-Code'),
  2: mark('Duo'),
  3: mark('YubiKey OTP'),
  6: mark('Duo (Organisation)'),
  7: mark('FIDO2 / WebAuthn (experimentell)'),
};
const SUPPORTED_2FA = [0, 1, 2, 3, 6, 7];
/** Duo (personal and organization): confirmed in Duo's own page in a tab, no code to type. */
const DUO = [2, 6];
const DUO_CONNECTOR = 'duo-redirect-connector.html';
/**
 * FIDO2 / WebAuthn (experimental): the server binds the assertion to the web vault's origin, so OmniVault asks for it
 * in a tab of the web vault (see background/webauthn-2fa.js). Also confirmed in the browser, no code to type.
 */
const WEBAUTHN = 7;
const IN_TAB = [...DUO, WEBAUTHN];
/** A page of the web vault that is meant for WebAuthn (its Permissions-Policy allows it); any page there would do. */
const WEBAUTHN_PAGE = 'webauthn-connector.html';

const randomB64url = (n) => b64(crypto.getRandomValues(new Uint8Array(n))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** PKCE (RFC 7636): verifier and its S256 challenge. */
async function pkce() {
  const verifier = randomB64url(32);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  return { verifier, challenge: b64(digest).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') };
}

/** Claims of the request JWT in the Duo address (signed by the server, not encrypted): state, redirect_uri, … */
function duoRequest(authUrl) {
  try {
    const jwt = new URL(authUrl).searchParams.get('request');
    const part = jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(new TextDecoder().decode(fromB64(part + '='.repeat((4 - (part.length % 4)) % 4))));
  } catch { return {}; }
}
const duoState = (authUrl) => duoRequest(authUrl).state ?? null;

/**
 * Where Duo sends the browser back: the server fixes it ({vault}/duo-redirect-connector.html?client=…) and names it
 * in the request; the configured server address is the fallback.
 */
function duoReturnUrl(authUrl, ep) {
  const r = duoRequest(authUrl).redirect_uri;
  try { if (r && new URL(r).pathname.endsWith(`/${DUO_CONNECTOR}`)) return r; } catch { /* below */ }
  return `${ep.vault}/${DUO_CONNECTOR}`;
}

/**
 * The challenge for the security key (TwoFactorProviders2["7"]), reduced to what navigator.credentials.get needs. The
 * relying party is the web vault's domain; the browser refuses any other there, so check it first for a clear message.
 * The U2F AppID extension only for https (browsers reject it otherwise, e.g. a local test server).
 */
function webauthnRequest(data, ep) {
  const host = new URL(ep.vault).hostname;
  const ok = data && typeof data.challenge === 'string' && Array.isArray(data.allowCredentials);
  if (!ok) throw new ProviderError(t('Der Server hat keine Anfrage für den Sicherheitsschlüssel geliefert.'), 'server');
  const rpId = typeof data.rpId === 'string' && data.rpId ? data.rpId : host;
  if (host !== rpId && !host.endsWith(`.${rpId}`)) {
    throw new ProviderError(t('Der Server erwartet den Sicherheitsschlüssel für {rpId}, dieses Konto nutzt aber {host}. Bitte die Server-Adresse des Kontos prüfen oder mit dem API-Schlüssel anmelden.', { rpId, host }), 'server');
  }
  const appid = data.extensions?.appid;
  return {
    challenge: data.challenge,
    rpId,
    timeout: Number.isFinite(data.timeout) ? data.timeout : 60_000,
    userVerification: ['required', 'preferred', 'discouraged'].includes(data.userVerification) ? data.userVerification : 'discouraged',
    allowCredentials: data.allowCredentials.filter((c) => typeof c?.id === 'string')
      .map((c) => ({ id: c.id, ...(Array.isArray(c.transports) ? { transports: c.transports.filter((x) => typeof x === 'string') } : {}) })),
    ...(typeof appid === 'string' && appid.startsWith('https://') ? { appid } : {}),
  };
}

/**
 * Accounts without a master password (trusted devices, Key Connector) get their user key some other way, which
 * OmniVault does not implement: say so instead of failing with a puzzling decryption error.
 */
function assertMasterPassword(tok) {
  const o = tok?.userDecryptionOptions;
  if (!o || o.hasMasterPassword !== false) return;
  if (o.keyConnectorOption) throw new ProviderError(t('Dieses Konto entsperrt mit Key Connector statt mit einem Master-Passwort. Das unterstützt OmniVault nicht.'), 'unsupported');
  if (o.trustedDeviceOption) throw new ProviderError(t('Dieses Konto entsperrt über vertrauenswürdige Geräte statt mit einem Master-Passwort. Das unterstützt OmniVault nicht.'), 'unsupported');
  throw new ProviderError(t('Dieses Konto hat kein Master-Passwort. OmniVault kann den Tresor ohne Master-Passwort nicht entschlüsseln.'), 'unsupported');
}

/** KDF settings from a token response (current servers send them) – null if absent. */
function tokenKdf(tok) {
  const k = tok?.userDecryptionOptions?.masterPasswordUnlock?.kdf;
  if (k?.kdfType != null) return { kdf: k.kdfType, kdfIterations: k.iterations, kdfMemory: k.memory, kdfParallelism: k.parallelism };
  if (tok?.kdf != null && tok.kdfIterations) return { kdf: tok.kdf, kdfIterations: tok.kdfIterations, kdfMemory: tok.kdfMemory, kdfParallelism: tok.kdfParallelism };
  return null;
}

const kdfText = (k) => (k.kdf === 0 ? `PBKDF2, ${k.kdfIterations}` : `Argon2id, ${k.kdfIterations} × ${k.kdfMemory} MiB`);
const kdfKey = (k) => [k.kdf, k.kdfIterations, k.kdfMemory ?? 0, k.kdfParallelism ?? 0].join(':');

/**
 * Settings to derive with, checked against the limits and against those this account used last: a server that lowers
 * them would get a hash of the master password that is easier to guess. `accepted`: kdfKey of the lower settings the
 * user confirmed. → { kdf, patch } with what to remember.
 */
function assertKdf(serverKdf, config, accepted) {
  const kdf = checkKdf(serverKdf);
  const seen = config.kdfSeen;
  const lower = seen && (kdf.kdf < seen.kdf || (kdf.kdf === seen.kdf
    && (kdf.kdfIterations < seen.kdfIterations || (kdf.kdfMemory ?? 0) < (seen.kdfMemory ?? 0))));
  if (lower && accepted !== kdfKey(kdf)) {
    throw Object.assign(new ProviderError(t('Der Server verlangt eine schwächere Schlüsselableitung als bisher. Die Anmeldung wurde abgebrochen, bevor das Passwort verwendet wurde.'), 'kdf_lowered'),
      { data: { before: kdfText(seen), now: kdfText(kdf), key: kdfKey(kdf) } });
  }
  return { kdf, patch: seen && kdfKey(seen) === kdfKey(kdf) ? null : { kdfSeen: kdf } };
}

const protectedKeyOf = (tok) => tok.key ?? tok.userDecryptionOptions?.masterPasswordUnlock?.masterKeyEncryptedUserKey;

const CIPHER_TYPES = { 1: 'login', 2: 'note', 3: 'card', 4: 'identity', 5: 'ssh' };
const TYPE_IDS = { login: 1, note: 2, card: 3, identity: 4, ssh: 5 };
const FIELD_TYPES = { 0: 'text', 1: 'hidden', 2: 'boolean', 3: 'linked' };
// Bitwarden LinkedIdType values for login/card/identity fields that a "linked" custom field can point to.
const LINKED = {
  100: mark('Benutzername'), 101: mark('Passwort'),
  300: mark('Karteninhaber'), 301: mark('Ablaufmonat'), 302: mark('Ablaufjahr'), 303: mark('Prüfnummer'), 304: mark('Marke'), 305: mark('Kartennummer'),
};
const CARD_FIELDS = ['cardholderName', 'brand', 'number', 'expMonth', 'expYear', 'code'];
// Passkeys (login.fido2Credentials): every field is encrypted except creationDate.
const PASSKEY_FIELDS = ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'userHandle', 'userName',
  'counter', 'rpName', 'userDisplayName', 'discoverable'];
const IDENTITY_FIELDS = ['title', 'firstName', 'middleName', 'lastName', 'address1', 'address2', 'address3', 'city', 'state',
  'postalCode', 'country', 'company', 'email', 'phone', 'ssn', 'username', 'passportNumber', 'licenseNumber'];

const encOrNull = async (v, key) => (v == null || v === '' ? null : encryptSym(String(v), key));

async function encryptObject(src, names, key) {
  const out = {};
  for (const n of names) out[n] = await encOrNull(src[n], key);
  return out;
}

/** Checksum Bitwarden stores (encrypted) with each address: SHA-256 of the plain address, base64. */
const uriChecksum = async (uri) => b64(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(uri))));

/**
 * Addresses → login.uris. A kept address keeps its match rule wherever it moves in the list; a changed one takes over
 * the rule of the address it replaces.
 */
async function encryptUris(uris = [], key, existing = null) {
  const old = existing?.uris ?? [];
  const rules = existing?.uriMatch ?? [];
  return Promise.all((uris ?? []).map(async (u, n) => {
    const at = old[n] === u ? n : old.indexOf(u);
    const match = at >= 0 ? rules[at] : n < old.length && !uris.includes(old[n]) ? rules[n] : null;
    return { uri: await encOrNull(u, key), uriChecksum: u ? await encOrNull(await uriChecksum(u), key) : null, match: match ?? null };
  }));
}

/** Passkey records (with their private keys) → login.fido2Credentials; null for none. */
async function encryptPasskeys(passkeys, key) {
  if (!passkeys?.length) return null;
  return Promise.all(passkeys.map(async (p) => ({
    ...await encryptObject(p, PASSKEY_FIELDS, key), creationDate: p.creationDate ?? new Date().toISOString(),
  })));
}

// An old-format symmetric EncString (type 0 or 2); everything else in a cipher (ids, dates, numbers) stays as it is.
const SYM_ENC = /^[02]\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+(\|[A-Za-z0-9+/=]+)?$/;

/** Re-encrypts every EncString inside `v` (string, array, object) from key `from` to key `to`. */
async function reencrypt(v, from, to) {
  if (typeof v === 'string') return SYM_ENC.test(v) ? encryptSym(await decryptSym(v, from), to) : v;
  if (Array.isArray(v)) return Promise.all(v.map((x) => reencrypt(x, from, to)));
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, x] of Object.entries(v)) out[k] = await reencrypt(x, from, to);
    return out;
  }
  return v;
}

/** Custom fields from the editor (text, hidden, boolean); linked fields cannot be edited and are kept. */
async function encryptFields(fields, rawFields = [], key) {
  const kept = (rawFields ?? []).filter((f) => f.type === 3);
  const edited = [];
  for (const f of fields) {
    if (!f.name && !f.value) continue;
    const type = { text: 0, hidden: 1, boolean: 2 }[f.type] ?? 0;
    const value = type === 2 ? (f.value === true || f.value === 'true' ? 'true' : 'false') : f.value;
    edited.push({ name: await encOrNull(f.name, key), value: await encOrNull(value, key), type, linkedId: null });
  }
  return [...edited, ...kept];
}

function deviceName() {
  return api.DEVICE_TYPE === 3 ? 'firefox' : 'chrome';
}

class BitwardenProvider extends Provider {
  static id = 'bitwarden';
  static label = 'Bitwarden / Vaultwarden';
  static status = 'ready';
  static unlockLabel = mark('Master-Passwort');
  static unlockOptions = ['apikey'];
  static capabilities = { write: true, types: ['login', 'note', 'card', 'identity'], fields: true, createFolder: true, trash: true, restore: true, attachments: true, attachmentUpload: true, passkeys: true, organizations: true, send: true, emergencyAccess: true };
  static configFields = [
    {
      // Bitwarden runs exactly two cloud regions; anything else is self-hosted (incl. Vaultwarden).
      name: 'server', label: mark('Server'), type: 'select', default: 'bitwarden.com',
      options: [
        { value: 'bitwarden.com', label: mark('bitwarden.com – Cloud USA') },
        { value: 'bitwarden.eu', label: mark('bitwarden.eu – Cloud EU') },
      ],
      custom: { label: mark('Selbst gehostet / Vaultwarden …'), placeholder: 'https://vault.example.org' },
    },
    { name: 'email', label: mark('E-Mail'), type: 'email', required: true },
    {
      // SSO: sign-in through the organization's identity provider; the master password still decrypts the vault.
      name: 'login', label: mark('Anmeldung'), type: 'select', default: 'password',
      options: [
        { value: 'password', label: mark('Mit Master-Passwort') },
        { value: 'sso', label: mark('Mit SSO anmelden (Single Sign-On der Organisation)') },
      ],
    },
    {
      name: 'ssoIdentifier', label: mark('Organisations-Kennung'), type: 'text', required: true, showWhen: { field: 'login', value: 'sso' },
      hint: mark('Die SSO-Kennung, die deine Organisation für „Enterprise Single Sign-On“ vergeben hat.'),
    },
  ];

  /* ---------- login ---------- */

  static async login(config, creds) {
    if (creds.pending) return this.#continueLogin(config, creds);
    if (config.login === 'sso' && !creds.clientId) return this.#startSso(config);
    const ep = api.endpoints(config.server);
    const email = config.email.trim();
    const deviceId = config.deviceId || crypto.randomUUID();
    const { kdf, patch } = assertKdf(await api.prelogin(ep, email), config, creds.acceptKdf);
    const configPatch = config.deviceId && !patch ? undefined : { deviceId, ...patch };
    const masterKey = await deriveMasterKey(creds.password, email, kdf);

    if (creds.clientId) {
      // Personal API key: the server authenticates the key, the master password only decrypts the vault.
      const tok = await api.apiKeyGrant(ep, { clientId: creds.clientId, clientSecret: creds.clientSecret, deviceId, deviceName: deviceName() });
      assertMasterPassword(tok);
      const protectedKey = protectedKeyOf(tok);
      if (!protectedKey) throw new ProviderError(t('Server lieferte keinen verschlüsselten Benutzerschlüssel'), 'server');
      const userKey = await decryptUserKey(protectedKey, masterKey);
      return {
        status: 'ok',
        configPatch,
        session: {
          accessToken: tok.access_token, refreshToken: null, expiresAt: Date.now() + (tok.expires_in ?? 3600) * 1000,
          apiKey: { clientId: creds.clientId, clientSecret: creds.clientSecret, deviceId },
          userKey: b64(userKey),
        },
      };
    }

    const hash = await masterPasswordHash(masterKey, creds.password);
    if (creds.requestEmailCode) {
      await api.sendEmailCode(ep, { email, hash, deviceId });
      return { status: 'needs_2fa', configPatch, twoFactorProviders: [{ id: '1', label: t(TWO_FACTOR_LABELS[1]) }] };
    }

    const provider = Number(creds.twoFactorProvider ?? 0);
    const code = creds.twoFactorCode?.replace(/\s/g, '');
    const res = await api.passwordGrant(ep, {
      email, hash, deviceId, deviceName: deviceName(),
      twoFactor: code && !IN_TAB.includes(provider) ? { code, provider } : null,
      newDeviceOtp: creds.deviceOtp?.trim(),
    });
    const grant = { type: 'password', email, hash, deviceId };
    const next = this.#afterGrant(ep, res, grant, IN_TAB.includes(provider) ? provider : null);
    if (next.status !== 'token') return { ...next, configPatch, pending: next.pending && { ...next.pending, masterKey: b64(masterKey) } };
    return { status: 'ok', configPatch, session: await this.#newSession(next.token, masterKey) };
  }

  /**
   * Login steps that leave the popup: Duo, the security key (WebAuthn) and the organization's sign-in (SSO) run in a
   * browser tab. The background keeps `pending` (memory only, a few minutes) while the tab is open and passes it back
   * with the address the tab reached (`creds.browserUrl`), the security key's answer (`creds.webauthnResponse`), or with
   * what the user types afterwards (master password, 2FA code).
   */
  static async #continueLogin(config, creds) {
    const ep = api.endpoints(config.server);
    const p = creds.pending;
    const deviceId = p.grant?.deviceId ?? config.deviceId;
    if (p.kind === 'browser' && p.step === 'webauthn') {
      // the assertion as JSON (the format Bitwarden and Vaultwarden read); the server checks challenge and origin
      if (typeof creds.webauthnResponse !== 'string') throw new ProviderError(t('Anmeldung abgelaufen – bitte erneut beginnen.'), 'session_expired');
      let res;
      try {
        res = await this.#grant(ep, p.grant, { code: creds.webauthnResponse, provider: WEBAUTHN });
      } catch (e) {
        if (e.code !== 'server') throw e;
        throw new ProviderError(t('Der Server hat den Sicherheitsschlüssel nicht angenommen: {msg} Klappt es weiter nicht, hilft die Anmeldung mit dem API-Schlüssel.', { msg: e.message }), 'server');
      }
      // asked for the second factor again: the answer did not count
      if (res.status === 'needs_2fa') throw new ProviderError(t('Der Server hat den Sicherheitsschlüssel nicht angenommen. Klappt es weiter nicht, hilft die Anmeldung mit dem API-Schlüssel.'), 'server');
      return p.grant.type === 'code' ? this.#afterSso(ep, res, p.grant) : this.#finishPassword(ep, res, p);
    }
    if (p.kind === 'browser') {
      const url = new URL(creds.browserUrl);
      const error = url.searchParams.get('error');
      if (error) throw new ProviderError(t('Anmeldung abgebrochen: {msg}', { msg: url.searchParams.get('error_description') || error }), 'server');
      const code = url.searchParams.get('code') ?? url.searchParams.get('duo_code');
      const state = url.searchParams.get('state');
      if (!code || (p.state && state !== p.state)) throw new ProviderError(t('Die Rückmeldung im Tab passt nicht zu dieser Anmeldung. Bitte erneut versuchen.'), 'server');
      if (p.step === 'sso') {
        // the organization confirmed the user: exchange the code (PKCE) for tokens
        const grant = { type: 'code', code, verifier: p.verifier, redirectUri: p.redirectUri, deviceId };
        return this.#afterSso(ep, await api.codeGrant(ep, { ...grant, deviceName: deviceName() }), grant);
      }
      // Duo: the server checks "<code>|<state>" with Duo
      const res = await this.#grant(ep, p.grant, { code: `${code}|${state}`, provider: p.provider });
      return p.grant.type === 'code' ? this.#afterSso(ep, res, p.grant) : this.#finishPassword(ep, res, p);
    }
    if (p.kind === 'code') {
      // second factor after the organization's sign-in: the same code once more, with the factor
      const provider = Number(creds.twoFactorProvider ?? 0);
      const code = creds.twoFactorCode?.replace(/\s/g, '');
      if (!IN_TAB.includes(provider) && !code) throw new ProviderError(t('Bitte den Code eingeben.'), 'bad_password');
      const res = await this.#grant(ep, p.grant, IN_TAB.includes(provider) ? null : { code, provider });
      return this.#afterSso(ep, res, p.grant, IN_TAB.includes(provider) ? provider : null);
    }
    if (p.kind === 'token') {
      // signed in through the organization; the master password decrypts the vault
      const { kdf, patch } = assertKdf(p.kdf ?? await api.prelogin(ep, config.email.trim()), config, creds.acceptKdf);
      const masterKey = await deriveMasterKey(creds.password, p.salt || config.email.trim(), kdf);
      return { status: 'ok', configPatch: patch ?? undefined, session: await this.#newSession(p.token, masterKey) };
    }
    throw new ProviderError(t('Anmeldung abgelaufen – bitte erneut beginnen.'), 'session_expired');
  }

  static #grant(ep, grant, twoFactor) {
    return grant.type === 'code'
      ? api.codeGrant(ep, { ...grant, deviceName: deviceName(), twoFactor })
      : api.passwordGrant(ep, { ...grant, deviceName: deviceName(), twoFactor });
  }

  /** Password login after Duo: the master key kept in `pending` decrypts the vault. */
  static async #finishPassword(ep, res, p) {
    const next = this.#afterGrant(ep, res, p.grant, null);
    if (next.status !== 'token') return { ...next, pending: next.pending && { ...next.pending, masterKey: p.masterKey } };
    return { status: 'ok', session: await this.#newSession(next.token, fromB64(p.masterKey)) };
  }

  /** After the code grant of an SSO login: second factor, or ask for the master password. */
  static #afterSso(ep, res, grant, inTab = null) {
    const next = this.#afterGrant(ep, res, grant, inTab);
    if (next.status === 'needs_2fa') return { ...next, pending: { kind: 'code', grant } };
    if (next.status !== 'token') return next;
    const tok = next.token;
    assertMasterPassword(tok);
    if (!protectedKeyOf(tok)) throw new ProviderError(t('Server lieferte keinen verschlüsselten Benutzerschlüssel'), 'server');
    const token = { access_token: tok.access_token, refresh_token: tok.refresh_token, expires_in: tok.expires_in, key: protectedKeyOf(tok) };
    // the salt is the account's e-mail address; the server names it, in case it differs from the one typed
    const salt = tok.userDecryptionOptions?.masterPasswordUnlock?.salt;
    return { status: 'needs_password', pending: { kind: 'token', token, kdf: tokenKdf(tok), salt } };
  }

  /**
   * Common handling of a token response: a second factor (Duo → browser tab with the address the server named;
   * security key → tab of the web vault with the server's challenge), a new-device code, or the token.
   */
  static #afterGrant(ep, res, grant, inTab) {
    if (res.status === 'needs_device_otp') return { status: 'needs_device_otp' };
    if (res.status === 'ok') return { status: 'token', token: res.token };
    const usable = res.providers.filter((p) => SUPPORTED_2FA.includes(p));
    if (!usable.length) {
      throw new ProviderError(
        t('Nur nicht unterstützte 2FA-Methoden aktiv ({methods}). Anmeldung mit API-Schlüssel ist möglich.', { methods: res.providers.map((p) => (TWO_FACTOR_LABELS[p] ? t(TWO_FACTOR_LABELS[p]) : p)).join(', ') }),
        'unsupported');
    }
    // only Duo or only a security key set up: straight to the tab, nothing to choose
    if (inTab == null && usable.length === 1 && IN_TAB.includes(usable[0])) inTab = usable[0];
    if (inTab === WEBAUTHN && usable.includes(WEBAUTHN)) {
      return {
        status: 'needs_browser',
        browser: { kind: 'webauthn', url: `${ep.vault}/${WEBAUTHN_PAGE}`, origin: new URL(ep.vault).origin, request: webauthnRequest(res.providerData?.[String(WEBAUTHN)], ep) },
        pending: { kind: 'browser', step: 'webauthn', provider: WEBAUTHN, grant },
      };
    }
    const duo = inTab;
    if (duo != null && usable.includes(duo)) {
      const authUrl = res.providerData?.[String(duo)]?.authUrl;
      if (!authUrl || !/^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)[:/])/.test(authUrl)) throw new ProviderError(t('Der Server hat keine Duo-Adresse geliefert. Ist Duo für dieses Konto richtig eingerichtet?'), 'server');
      return {
        status: 'needs_browser',
        browser: { url: authUrl, returnUrl: duoReturnUrl(authUrl, ep), kind: 'duo' },
        pending: { kind: 'browser', step: 'duo', provider: duo, state: duoState(authUrl), grant },
      };
    }
    return { status: 'needs_2fa', twoFactorProviders: usable.map((p) => ({ id: String(p), label: t(TWO_FACTOR_LABELS[p]) })) };
  }

  /** Starts the organization's sign-in (SSO): PKCE, then the authorize address in a tab. */
  static async #startSso(config) {
    const ep = api.endpoints(config.server);
    const identifier = (config.ssoIdentifier ?? '').trim();
    if (!identifier) throw new ProviderError(t('Bitte die SSO-Kennung der Organisation im Konto eintragen.'), 'config');
    const deviceId = config.deviceId || crypto.randomUUID();
    const ssoToken = await api.ssoPrevalidate(ep, identifier);
    const { verifier, challenge } = await pkce();
    const state = randomB64url(24);
    const redirectUri = api.ssoRedirectUri(ep);
    return {
      status: 'needs_browser',
      configPatch: config.deviceId ? undefined : { deviceId },
      browser: { url: api.ssoAuthorizeUrl(ep, { identifier, state, challenge, ssoToken }), returnUrl: redirectUri, kind: 'sso' },
      pending: { kind: 'browser', step: 'sso', state, verifier, redirectUri, grant: { deviceId } },
    };
  }

  /** Token response + master key → stored session. */
  static async #newSession(tok, masterKey) {
    assertMasterPassword(tok);
    const protectedKey = protectedKeyOf(tok);
    if (!protectedKey) throw new ProviderError(t('Server lieferte keinen verschlüsselten Benutzerschlüssel'), 'server');
    const userKey = await decryptUserKey(protectedKey, masterKey);
    return {
      accessToken: tok.access_token,
      refreshToken: tok.refresh_token,
      expiresAt: Date.now() + (tok.expires_in ?? 3600) * 1000,
      userKey: b64(userKey),
    };
  }

  static async #refresh(ep, s) {
    if (s.apiKey) {
      const tok = await api.apiKeyGrant(ep, { ...s.apiKey, deviceName: deviceName() });
      return { ...s, accessToken: tok.access_token, expiresAt: Date.now() + (tok.expires_in ?? 3600) * 1000 };
    }
    const tok = await api.refreshGrant(ep, s.refreshToken);
    return {
      ...s,
      accessToken: tok.access_token,
      refreshToken: tok.refresh_token ?? s.refreshToken,
      expiresAt: Date.now() + (tok.expires_in ?? 3600) * 1000,
    };
  }

  /** Runs fn(token) with a valid access token; refreshes once on expiry or 401. */
  static async #withToken(ep, session, fn) {
    let s = session;
    if (Date.now() > s.expiresAt - 60_000) s = await this.#refresh(ep, s);
    let r = await fn(s.accessToken);
    if (r?.unauthorized) {
      s = await this.#refresh(ep, s);
      r = await fn(s.accessToken);
      if (r?.unauthorized) throw new ProviderError(t('Nicht autorisiert – bitte neu anmelden'), 'session_expired');
    }
    return { result: r, session: s !== session ? s : undefined };
  }

  /* ---------- sync ---------- */

  static async sync(config, session) {
    const ep = api.endpoints(config.server);
    const { result: data, session: renewed } = await this.#withToken(ep, session, (token) => api.sync(ep, token));
    const s = renewed ?? session;

    const userKey = splitKey(fromB64(s.userKey));
    const readOnly = !!userKey.cose;
    const orgKeys = await this.#orgKeys(data.profile, userKey);

    const folderNames = {};
    for (const f of data.folders ?? []) {
      folderNames[f.id] = await decryptSymString(f.name, userKey).catch(() => '');
    }

    const items = [];
    const trash = [];
    let failed = 0;
    for (const c of data.ciphers ?? []) {
      try {
        const item = await this.#decryptCipher(c, { userKey, orgKeys, folderNames, accountId: config.id });
        if (readOnly) item.canEdit = false;
        if (c.deletedDate) trash.push({ ...item, deletedDate: c.deletedDate }); else items.push(item);
      } catch (e) {
        failed++;
        console.warn('OmniVault: cannot decrypt item', c.id, e);
      }
    }
    // organizations with the collections the user may put items into (names are encrypted with the org key)
    const organizations = [];
    for (const o of data.profile?.organizations ?? []) {
      if (!orgKeys[o.id] || orgKeys[o.id].cose) continue;
      const collections = [];
      for (const c of (data.collections ?? []).filter((x) => x.organizationId === o.id)) {
        collections.push({ id: c.id, name: await decryptSymString(c.name, orgKeys[o.id]).catch(() => '') || c.id, readOnly: !!c.readOnly, hidePasswords: !!c.hidePasswords, manage: !!c.manage });
      }
      collections.sort((a, b) => a.name.localeCompare(b.name, 'de'));
      organizations.push({ id: o.id, name: o.name ?? o.id, collections });
    }
    const userId = data.profile?.id;
    return {
      items,
      trash,
      organizations,
      folders: Object.entries(folderNames).map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name, 'de')),
      // remember the user id: current Vaultwarden requires it as `encryptedFor` when writing ciphers
      session: userId && userId !== s.userId ? { ...s, userId } : renewed,
      warning: [readOnly ? t(V2_READ_ONLY) : null,
        failed ? tn(failed, '{n} Eintrag konnte nicht entschlüsselt werden', '{n} Einträge konnten nicht entschlüsselt werden') : null,
      ].filter(Boolean).join(' ') || undefined,
      readOnly,
    };
  }

  static async #orgKeys(profile, userKey) {
    const keys = {};
    const orgs = profile?.organizations ?? [];
    if (!orgs.length || !profile.privateKey) return keys;
    const privateKey = await decryptSym(profile.privateKey, userKey);
    for (const o of orgs) {
      if (!o.key) continue;
      try {
        keys[o.id] = splitKey(await decryptRsa(o.key, privateKey));
      } catch (e) {
        console.warn('OmniVault: cannot decrypt organization key', o.id, e);
      }
    }
    return keys;
  }

  static async #cipherKey(c, { userKey, orgKeys }) {
    let key = c.organizationId ? orgKeys[c.organizationId] : userKey;
    if (!key) throw new ProviderError(t('Schlüssel fehlt'), 'crypto');
    if (c.key) key = await decryptKey(c.key, key); // per-item key
    return key;
  }

  static async #decryptCipher(raw, { userKey, orgKeys, folderNames, accountId }) {
    const key = await this.#cipherKey(raw, { userKey, orgKeys });
    // encryption v2: everything sensitive sits in one sealed blob with plain values inside
    const blob = await openBlob(raw.data, key);
    const c = blob ? { ...raw, ...blob, type: blob.type ?? raw.type } : raw;
    const d = blob ? async (v) => (v == null ? undefined : String(v)) : (v) => (v == null ? undefined : decryptSymString(v, key));
    const obj = async (src, names) => {
      if (!src) return undefined;
      const out = {};
      for (const n of names) out[n] = await d(src[n]);
      return out;
    };

    const item = {
      id: c.id,
      accountId,
      provider: 'bitwarden',
      type: CIPHER_TYPES[c.type] ?? 'other',
      name: (await d(c.name)) ?? '',
      notes: await d(c.notes),
      folderId: c.folderId ?? null,
      folder: c.folderId ? folderNames[c.folderId] : undefined,
      favorite: !!c.favorite,
      organizationId: c.organizationId ?? null,
      collectionIds: c.organizationId ? [...(c.collectionIds ?? [])] : undefined,
      canEdit: c.edit !== false && !blob && !key.cose,
      revisionDate: c.revisionDate,
      uris: [],
      uriMatch: [], // Bitwarden's match rule per address, see lib/match.js
      reprompt: Number(c.reprompt) > 0, // ask for the master password before showing or filling it
      fields: [],
      passwordHistory: [],
      // internal: raw cipher and its key for re-encryption on edit (memory only, stripped before reaching the UI)
      _raw: raw,
      _key: key.cose ? undefined : b64(keyBytes(key)),
      _cipherKey: key, // in memory only (attachments); v2 keys cannot be written back as bytes
    };
    if (c.login) {
      item.username = await d(c.login.username);
      item.password = await d(c.login.password);
      item.totp = await d(c.login.totp);
      for (const u of c.login.uris ?? []) {
        const uri = await d(u.uri);
        if (!uri) continue;
        // the checksum is encrypted next to the address: if both do not belong together, someone swapped values
        const sum = blob ? null : await d(u.uriChecksum);
        if (sum && sum !== await uriChecksum(uri)) { console.warn('OmniVault: address without a valid checksum left out', c.id); continue; }
        item.uris.push(uri);
        item.uriMatch.push(u.match ?? null);
      }
      if (c.login.fido2Credentials?.length) {
        // what the interface may see; the private keys stay in _passkeyKeys (stripped like all internal fields)
        item.passkeys = [];
        item._passkeyKeys = {};
        for (const f of c.login.fido2Credentials) {
          const p = await obj(f, PASSKEY_FIELDS);
          p.creationDate = f.creationDate ?? null;
          if (blob) { p.counter = String(f.counter ?? 0); p.discoverable = String(!!f.discoverable); }
          item._passkeyKeys[p.credentialId] = p.keyValue;
          delete p.keyValue;
          item.passkeys.push(p);
        }
      }
    }
    item.card = await obj(c.card, CARD_FIELDS);
    item.identity = await obj(c.identity, IDENTITY_FIELDS);
    if (c.sshKey) {
      item.ssh = { privateKey: await d(c.sshKey.privateKey), publicKey: await d(c.sshKey.publicKey), fingerprint: await d(c.sshKey.keyFingerprint) };
    }
    for (const f of c.fields ?? []) {
      item.fields.push({
        name: await d(f.name), value: await d(f.value), type: FIELD_TYPES[f.type] ?? 'text',
        linkedLabel: f.linkedId != null && LINKED[f.linkedId] ? t(LINKED[f.linkedId]) : undefined,
      });
    }
    item.attachments = [];
    for (const a of c.attachments ?? []) {
      const fileName = await decryptSymString(a.fileName, key).catch(() => '');
      item.attachments.push({ id: a.id, fileName: fileName || t('Anhang'), size: Number(a.size) || 0 });
    }
    for (const h of c.passwordHistory ?? []) {
      item.passwordHistory.push({ password: await d(h.password), lastUsedDate: h.lastUsedDate });
    }
    if (item.card) {
      const last = item.card.number ? `*${item.card.number.replace(/\s/g, '').slice(-4)}` : '';
      item.subtitle = [item.card.brand, last].filter(Boolean).join(' ');
    }
    if (item.identity) item.subtitle = [item.identity.firstName, item.identity.lastName].filter(Boolean).join(' ') || item.identity.email;
    if (item.ssh) item.subtitle = item.ssh.fingerprint;
    return item;
  }

  /* ---------- write ---------- */

  /** User id: from the session, the access token (JWT `sub`) or the profile endpoint. */
  static async #userId(ep, session) {
    if (session.userId) return { userId: session.userId };
    try {
      const sub = JSON.parse(atob(session.accessToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))).sub;
      if (sub) return { userId: sub, session: { ...session, userId: sub } };
    } catch { /* not a JWT */ }
    const { result, session: renewed } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'GET', '/accounts/profile'));
    const id = result.body?.id ?? result.body?.Id;
    return { userId: id, session: id ? { ...(renewed ?? session), userId: id } : renewed };
  }

  static #session(session) {
    return { userKey: splitKey(fromB64(session.userKey)) };
  }

  /**
   * Create or update. For updates, fields OmniVault does not edit (passkeys, attachments metadata,
   * card/identity details, custom fields …) are passed through unchanged as ciphertext.
   */
  static #assertWritable(session) {
    if (splitKey(fromB64(session.userKey)).cose) throw new ProviderError(t(V2_READ_ONLY), 'readonly');
  }

  static async saveItem(config, session, existing, data) {
    this.#assertWritable(session);
    const ep = api.endpoints(config.server);
    const enc = async (v, key) => (v == null || v === '' ? null : encryptSym(String(v), key));
    let body;
    let key;
    if (existing) {
      const raw = existing._raw;
      key = splitKey(fromB64(existing._key));
      body = {
        type: raw.type, folderId: data.folderId !== undefined ? data.folderId : raw.folderId ?? null,
        organizationId: raw.organizationId ?? null, favorite: data.favorite ?? !!raw.favorite, reprompt: raw.reprompt ?? 0,
        key: raw.key ?? null, name: await enc(data.name ?? existing.name, key), notes: data.notes !== undefined ? await enc(data.notes, key) : raw.notes ?? null,
        login: raw.login ?? null, card: raw.card ?? null, identity: raw.identity ?? null, secureNote: raw.secureNote ?? null,
        sshKey: raw.sshKey ?? null, fields: raw.fields ?? null, passwordHistory: raw.passwordHistory ?? null,
        lastKnownRevisionDate: raw.revisionDate ?? null,
      };
      if (data.fields) body.fields = await encryptFields(data.fields, raw.fields, key);
      if (raw.type === 3 && data.card) body.card = await encryptObject(data.card, CARD_FIELDS, key);
      if (raw.type === 4 && data.identity) body.identity = await encryptObject(data.identity, IDENTITY_FIELDS, key);
      if (raw.type === 1 && data.type === 'login') {
        const login = { ...(raw.login ?? {}) };
        login.username = await enc(data.username, key);
        login.totp = await enc(data.totp, key);
        login.uris = await encryptUris(data.uris, key, existing);
        if (data.passkeys !== undefined) login.fido2Credentials = await encryptPasskeys(data.passkeys, key);
        if ((data.password ?? '') !== (existing.password ?? '')) {
          login.password = await enc(data.password, key);
          login.passwordRevisionDate = new Date().toISOString();
          if (existing.password) {
            // like the official clients: keep the previous password in the history (max. 5)
            body.passwordHistory = [{ password: raw.login.password, lastUsedDate: new Date().toISOString() }, ...(raw.passwordHistory ?? [])].slice(0, 5);
          }
        }
        body.login = login;
      }
    } else {
      key = this.#session(session).userKey;
      const type = TYPE_IDS[data.type] ?? 1;
      body = {
        type, folderId: data.folderId ?? null, organizationId: null, favorite: !!data.favorite, reprompt: 0,
        name: await enc(data.name, key), notes: await enc(data.notes, key),
        login: type === 1 ? {
          username: await enc(data.username, key), password: await enc(data.password, key), totp: await enc(data.totp, key),
          uris: await encryptUris(data.uris, key),
          fido2Credentials: await encryptPasskeys(data.passkeys, key),
        } : null,
        secureNote: type === 2 ? { type: 0 } : null,
        card: type === 3 ? await encryptObject(data.card ?? {}, CARD_FIELDS, key) : null,
        identity: type === 4 ? await encryptObject(data.identity ?? {}, IDENTITY_FIELDS, key) : null,
        fields: data.fields?.length ? await encryptFields(data.fields, [], key) : null,
      };
    }
    const path = existing ? `/ciphers/${existing.id}` : '/ciphers';
    let s = session;
    const userId = await this.#userId(ep, session).then((r) => { if (r.session) s = r.session; return r.userId; });
    if (userId) body.encryptedFor = userId;
    const { result, session: renewed } = await this.#withToken(ep, s, (token) => api.authed(ep, token, existing ? 'PUT' : 'POST', path, body));
    if (renewed) s = renewed;
    const saved = await this.#decryptAfterWrite(result.body, config, s, existing);
    return { item: saved, session: s !== session ? s : undefined };
  }

  static async #decryptAfterWrite(cipher, config, session, existing) {
    // The fields are encrypted with `fieldKey` (item key if present, otherwise user/org key).
    const fieldKey = existing ? splitKey(fromB64(existing._key)) : this.#session(session).userKey;
    const item = await this.#decryptCipher({ ...cipher, key: null }, {
      userKey: fieldKey, orgKeys: cipher.organizationId ? { [cipher.organizationId]: fieldKey } : {},
      folderNames: {}, accountId: config.id,
    });
    item._raw = cipher; // keeps the item key (cipher.key) for later edits
    item._key = b64(new Uint8Array([...fieldKey.enc, ...(fieldKey.mac ?? [])]));
    return item;
  }

  static async setFavorite(config, session, existing, favorite) {
    const ep = api.endpoints(config.server);
    const { session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'PUT', `/ciphers/${existing.id}/partial`, {
      folderId: existing._raw.folderId ?? null, favorite: !!favorite,
    }));
    const item = { ...existing, favorite: !!favorite, _raw: { ...existing._raw, favorite: !!favorite } };
    return { item, session: s };
  }

  /** Downloads and decrypts one attachment → { fileName, data (base64) }. */
  static async downloadAttachment(config, session, item, attachmentId) {
    const ep = api.endpoints(config.server);
    const meta = item._raw.attachments?.find((a) => a.id === attachmentId);
    if (!meta) throw new ProviderError(t('Anhang nicht gefunden'), 'not_found');
    const { result, session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'GET', `/ciphers/${item.id}/attachment/${attachmentId}`));
    const href = result.body?.url ?? meta.url;
    if (!href) throw new ProviderError(t('Keine Download-Adresse für den Anhang'), 'server');
    const res = await fetch(new URL(href, ep.api));
    if (!res.ok) throw new ProviderError(t('Anhang: HTTP {status}', { status: res.status }), 'server');
    const itemKey = item._cipherKey ?? splitKey(fromB64(item._key));
    const key = meta.key ? await decryptKey(meta.key, itemKey) : itemKey;
    const data = await decryptBuffer(await res.arrayBuffer(), key);
    return { fileName: (await decryptSymString(meta.fileName, itemKey).catch(() => '')) || t('Anhang'), data: b64(data), session: s };
  }

  /**
   * Adds a file to an item like the official apps: a fresh 64-byte file key encrypts the file (EncArrayBuffer); the
   * key and the file name are encrypted with the item key (or, for items without one, the user/organization key).
   * The server then hands out where the encrypted file goes: to itself (Vaultwarden, self-hosted) or to a signed
   * Azure Blob URL (bitwarden.com/.eu). `data` is the plain file as base64.
   */
  static async uploadAttachment(config, session, existing, { fileName, data }) {
    this.#assertWritable(session);
    if (existing.canEdit === false) throw new ProviderError(t('Dieser Eintrag kann nicht bearbeitet werden.'), 'readonly');
    const name = String(fileName ?? '').trim();
    if (!name) throw new ProviderError(t('Der Anhang braucht einen Dateinamen.'), 'config');
    const ep = api.endpoints(config.server);
    const wrapKey = splitKey(fromB64(existing._key));
    const fileKey = globalThis.crypto.getRandomValues(new Uint8Array(64));
    const encFile = await encryptBuffer(fromB64(data), splitKey(fileKey));
    let s = session;
    const renew = (r) => { if (r.session) s = r.session; return r.result; };
    const request = {
      key: await encryptSym(fileKey, wrapKey), fileName: await encryptSym(name, wrapKey), fileSize: encFile.length,
      adminRequest: false, lastKnownRevisionDate: existing._raw?.revisionDate ?? null,
    };
    const meta = renew(await this.#withToken(ep, s, (token) => api.authed(ep, token, 'POST', `/ciphers/${existing.id}/attachment/v2`, request))).body;
    if (!meta?.attachmentId) throw new ProviderError(t('Der Server hat keinen Platz für den Anhang angelegt.'), 'server');
    try {
      if (meta.fileUploadType === 1) {
        await api.azureUpload(meta.url, encFile);
      } else if (meta.fileUploadType === 0 || meta.fileUploadType == null) {
        renew(await this.#withToken(ep, s, (token) => api.authedUpload(ep, token, `/ciphers/${existing.id}/attachment/${meta.attachmentId}`, name, encFile)));
      } else {
        throw new ProviderError(t('Unbekannte Upload-Art des Servers ({type}).', { type: meta.fileUploadType }), 'unsupported');
      }
    } catch (e) {
      // don't leave an empty attachment entry behind
      await this.#withToken(ep, s, (token) => api.authed(ep, token, 'DELETE', `/ciphers/${existing.id}/attachment/${meta.attachmentId}`)).catch(() => {});
      throw e;
    }
    return this.#reloadItem(config, ep, s, session, existing);
  }

  /** Removes one attachment from an item for good (Bitwarden has no trash for attachments). */
  static async deleteAttachment(config, session, existing, attachmentId) {
    this.#assertWritable(session);
    if (existing.canEdit === false) throw new ProviderError(t('Dieser Eintrag kann nicht bearbeitet werden.'), 'readonly');
    if (!existing._raw?.attachments?.some((a) => a.id === attachmentId)) throw new ProviderError(t('Anhang nicht gefunden'), 'not_found');
    const ep = api.endpoints(config.server);
    const { session: renewed } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'DELETE', `/ciphers/${existing.id}/attachment/${attachmentId}`));
    return this.#reloadItem(config, ep, renewed ?? session, session, existing);
  }

  /* ---------- Send ---------- */

  /** The account's own Sends (decrypted; text and notes included, see send.js). */
  static async listSends(config, session) {
    const ep = api.endpoints(config.server);
    const { result, session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'GET', '/sends'));
    const userKey = splitKey(fromB64((s ?? session).userKey));
    const sends = [];
    for (const raw of result.body?.data ?? []) {
      try { sends.push(await send.decryptSend(raw, userKey, ep)); } catch (e) { console.warn('OmniVault: cannot decrypt Send', raw.id, e); }
    }
    sends.sort((a, b) => String(b.revisionDate ?? '').localeCompare(String(a.revisionDate ?? '')));
    return { sends, session: s };
  }

  /**
   * Creates (id null) or changes a Send. A new file Send carries `file: { fileName, data (base64) }`; the encrypted
   * file goes to the server itself or to the signed Azure Blob URL it hands out, as with attachments.
   */
  static async saveSend(config, session, id, data) {
    this.#assertWritable(session);
    const ep = api.endpoints(config.server);
    const userKey = this.#session(session).userKey;
    let s = session;
    const renew = (r) => { if (r.session) s = r.session; return r.result; };
    const call = (method, path, body) => this.#withToken(ep, s, (token) => api.authed(ep, token, method, path, body)).then(renew).catch((e) => { throw sendError(e); });
    let raw;
    if (id) {
      const existing = (await call('GET', `/sends/${id}`)).body;
      const sendKey = await send.ownerSendKey(existing, userKey);
      raw = (await call('PUT', `/sends/${id}`, await send.sendRequest(data, { userKey, sendKey, existing }))).body;
    } else if (data.type === 'file') {
      const fileName = String(data.file?.fileName ?? '').trim();
      if (!fileName || !data.file?.data) throw new ProviderError(t('Bitte eine Datei wählen.'), 'config');
      const sendKey = globalThis.crypto.getRandomValues(new Uint8Array(16));
      const encFile = await send.encryptSendFile(fromB64(data.file.data), sendKey);
      const body = await send.sendRequest(data, { userKey, sendKey, fileName, fileLength: encFile.length });
      const meta = (await call('POST', '/sends/file/v2', body)).body;
      raw = meta?.sendResponse;
      if (!raw?.id || !raw.file?.id) throw new ProviderError(t('Der Server hat keinen Platz für die Datei angelegt.'), 'server');
      try {
        if (meta.fileUploadType === 1) {
          await api.azureUpload(meta.url, encFile, { failed: (status) => t('Die Datei konnte nicht hochgeladen werden (HTTP {status}).', { status }) });
        } else if (meta.fileUploadType === 0 || meta.fileUploadType == null) {
          renew(await this.#withToken(ep, s, (token) => api.authedUpload(ep, token, `/sends/${raw.id}/file/${raw.file.id}`, body.file.fileName, encFile)));
        } else {
          throw new ProviderError(t('Unbekannte Upload-Art des Servers ({type}).', { type: meta.fileUploadType }), 'unsupported');
        }
      } catch (e) {
        // don't leave a Send without its file behind
        await this.#withToken(ep, s, (token) => api.authed(ep, token, 'DELETE', `/sends/${raw.id}`)).catch(() => {});
        throw sendError(e);
      }
    } else {
      const sendKey = globalThis.crypto.getRandomValues(new Uint8Array(16));
      raw = (await call('POST', '/sends', await send.sendRequest(data, { userKey, sendKey }))).body;
    }
    return { send: await send.decryptSend(raw, userKey, ep), session: s !== session ? s : undefined };
  }

  static async deleteSend(config, session, id) {
    const ep = api.endpoints(config.server);
    const { session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'DELETE', `/sends/${id}`)).catch((e) => { throw sendError(e); });
    return { session: s };
  }

  static async removeSendPassword(config, session, id) {
    const ep = api.endpoints(config.server);
    const { result, session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'PUT', `/sends/${id}/remove-password`)).catch((e) => { throw sendError(e); });
    const userKey = splitKey(fromB64((s ?? session).userKey));
    return { send: await send.decryptSend(result.body, userKey, ep), session: s };
  }

  /** Fetches an item again after a change the server answers without the full cipher. */
  static async #reloadItem(config, ep, s, original, existing) {
    const { result, session: renewed } = await this.#withToken(ep, s, (token) => api.authed(ep, token, 'GET', `/ciphers/${existing.id}`));
    if (renewed) s = renewed;
    const saved = await this.#decryptAfterWrite(result.body, config, s, existing);
    return { item: { ...saved, folder: existing.folder }, session: s !== original ? s : undefined };
  }

  static async createFolder(config, session, { name }) {
    this.#assertWritable(session);
    const ep = api.endpoints(config.server);
    const enc = await encryptSym(name, this.#session(session).userKey);
    const { result, session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'POST', '/folders', { name: enc }));
    return { folder: { id: result.body.id, name }, session: s };
  }

  /**
   * Moves a personal item into an organization (Bitwarden's way of sharing): the item key – or, for items without
   * one, every encrypted value – is re-encrypted with the organization key and the item is put into the chosen
   * collections. Attachments keep their content; their names and keys are re-encrypted as well.
   */
  static async moveToOrganization(config, session, existing, { organizationId, collectionIds }) {
    this.#assertWritable(session);
    const raw = existing._raw;
    if (raw.organizationId) throw new ProviderError(t('Der Eintrag gehört bereits einer Organisation.'), 'config');
    if (!collectionIds?.length) throw new ProviderError(t('Bitte mindestens eine Sammlung wählen.'), 'config');
    const ep = api.endpoints(config.server);
    const { userKey } = this.#session(session);
    // the organization key comes with the profile (encrypted for the user's private key)
    const { result: prof, session: renewed } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'GET', '/accounts/profile'));
    let s = renewed ?? session;
    const profile = api.normalizeKeys(prof.body);
    const orgKey = (await this.#orgKeys(profile, userKey))[organizationId];
    if (!orgKey) throw new ProviderError(t('Schlüssel der Organisation fehlt'), 'crypto');
    if (orgKey.cose) throw new ProviderError(t(V2_READ_ONLY), 'readonly');

    const fieldKey = splitKey(fromB64(existing._key)); // item key if the item has one, otherwise the user key
    const cipher = {
      type: raw.type, organizationId, folderId: raw.folderId ?? null, favorite: !!raw.favorite, reprompt: raw.reprompt ?? 0,
      name: raw.name, notes: raw.notes ?? null, login: raw.login ?? null, card: raw.card ?? null, identity: raw.identity ?? null,
      secureNote: raw.secureNote ?? null, sshKey: raw.sshKey ?? null, fields: raw.fields ?? null,
      passwordHistory: raw.passwordHistory ?? null, lastKnownRevisionDate: raw.revisionDate ?? null, key: null,
    };
    if (raw.key) {
      // the values stay encrypted with the item key; only the item key moves to the organization key
      cipher.key = await encryptSym(keyBytes(fieldKey), orgKey);
    } else {
      for (const k of ['name', 'notes', 'login', 'card', 'identity', 'secureNote', 'sshKey', 'fields', 'passwordHistory']) {
        cipher[k] = await reencrypt(cipher[k], fieldKey, orgKey);
      }
    }
    if (raw.attachments?.length) {
      cipher.attachments2 = {};
      for (const a of raw.attachments) {
        // very old attachments are encrypted directly with the item's key and would have to be uploaded again
        if (!a.key && !raw.key) throw new ProviderError(t('Dieser Eintrag hat Anhänge im alten Format. Bitte in einer Bitwarden-App in die Organisation verschieben.'), 'unsupported');
        cipher.attachments2[a.id] = raw.key
          ? { fileName: a.fileName, key: a.key ?? null }
          : { fileName: await reencrypt(a.fileName, fieldKey, orgKey), key: await reencrypt(a.key, fieldKey, orgKey) };
      }
    }
    const userId = await this.#userId(ep, s).then((r) => { if (r.session) s = r.session; return r.userId; });
    if (userId) cipher.encryptedFor = userId;
    const { result, session: renewed2 } = await this.#withToken(ep, s, (token) => api.authed(ep, token, 'PUT', `/ciphers/${existing.id}/share`, { cipher, collectionIds }));
    if (renewed2) s = renewed2;
    const item = await this.#decryptCipher(result.body, { userKey, orgKeys: { [organizationId]: orgKey }, folderNames: {}, accountId: config.id });
    return { item: { ...item, folder: existing.folder }, session: s !== session ? s : undefined };
  }

  /**
   * Changes the collections of an organization item. Only the assignment changes; nothing is re-encrypted, and the
   * server checks that the user may edit every collection that is added or removed. Uses `collections_v2` (current
   * Bitwarden and Vaultwarden) and falls back to the older `collections` endpoint on servers without it.
   * `collectionIds` is the complete new assignment; `readOnlyIds` are collections the user may only read. Those are
   * left out of the request: both servers keep them as they are (Vaultwarden refuses a request that names them).
   */
  static async setCollections(config, session, existing, { collectionIds, readOnlyIds = [] }) {
    this.#assertWritable(session);
    const raw = existing._raw;
    if (!raw.organizationId) throw new ProviderError(t('Der Eintrag gehört keiner Organisation.'), 'config');
    const ids = [...new Set(collectionIds ?? [])];
    if (!ids.length) throw new ProviderError(t('Bitte mindestens eine Sammlung wählen.'), 'config');
    const fixed = new Set(readOnlyIds);
    const writable = ids.filter((id) => !fixed.has(id));
    const ep = api.endpoints(config.server);
    const put = (path) => this.#withToken(ep, session, (token) => api.authed(ep, token, 'PUT', `/ciphers/${existing.id}/${path}`, { collectionIds: writable }));
    let res;
    let cipher;
    let unavailable = false;
    try {
      res = await put('collections_v2');
      unavailable = !!res.result.body?.unavailable;
      cipher = res.result.body?.cipher ?? null;
    } catch (e) {
      if (e.status !== 404 && e.status !== 405) throw e;
      res = await put('collections');
      cipher = res.result.body;
    }
    // the user may have given up their own access (e.g. the remaining collection only lets others see the item)
    if (unavailable) return { resync: true, unavailable: true, session: res.session };
    const revisionDate = cipher?.revisionDate ?? raw.revisionDate;
    const item = {
      ...existing, collectionIds: ids, revisionDate,
      _raw: { ...raw, collectionIds: ids, revisionDate, ...(cipher?.edit !== undefined ? { edit: cipher.edit } : {}) },
    };
    if (cipher?.edit === false) item.canEdit = false;
    return { item, session: res.session };
  }

  /** Restores an item from the trash. */
  static async restoreItem(config, session, existing) {
    const ep = api.endpoints(config.server);
    const { result, session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'PUT', `/ciphers/${existing.id}/restore`));
    const item = await this.#decryptAfterWrite(result.body, config, s ?? session, existing);
    return { item: { ...item, folder: existing.folder }, session: s };
  }

  /** Deletes an item from the trash for good. */
  static async purgeItem(config, session, existing) {
    const ep = api.endpoints(config.server);
    const { session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'DELETE', `/ciphers/${existing.id}`));
    return { purgedId: existing.id, session: s };
  }

  static async deleteItem(config, session, existing) {
    const ep = api.endpoints(config.server);
    // Soft delete: the item goes to the trash and can be restored in the web vault.
    const { session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'PUT', `/ciphers/${existing.id}/delete`));
    return { deletedId: existing.id, session: s };
  }

  /* ---------- emergency access: as trusted contact, view only ---------- */

  /** Accounts that granted this user emergency access ("granted"), with status, type and waiting period. */
  static async listEmergencyGrants(config, session) {
    const ep = api.endpoints(config.server);
    const { result, session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'GET', '/emergency-access/granted'));
    const grants = (result.body?.data ?? []).map((g) => ({
      id: g.id,
      status: Number(g.status),
      type: Number(g.type) === 1 ? 'takeover' : 'view',
      waitTimeDays: Number(g.waitTimeDays) || 0,
      name: g.name || '',
      email: g.email || '',
    }));
    grants.sort((a, b) => (a.name || a.email).localeCompare(b.name || b.email, 'de'));
    return { grants, session: s };
  }

  /** Asks for access; the grantor is told and may approve or reject, otherwise the server opens it after the wait. */
  static async initiateEmergencyAccess(config, session, grantId) {
    const ep = api.endpoints(config.server);
    const { session: s } = await this.#withToken(ep, session, (token) => api.authed(ep, token, 'POST', `/emergency-access/${encodeURIComponent(grantId)}/initiate`));
    return { session: s };
  }

  /**
   * The grantor's own items once access is approved. The server hands out the grantor's user key encrypted with
   * this user's public key (RSA-OAEP); the private key comes from the profile, decrypted with the own user key.
   * The items are marked read only and are never stored.
   */
  static async viewEmergencyAccess(config, session, grantId) {
    const ep = api.endpoints(config.server);
    let s = session;
    const call = async (method, path) => {
      const r = await this.#withToken(ep, s, (token) => api.authed(ep, token, method, path));
      if (r.session) s = r.session;
      return r.result.body;
    };
    const view = await call('POST', `/emergency-access/${encodeURIComponent(grantId)}/view`);
    if (!view?.keyEncrypted) throw new ProviderError(t('Der Server hat keinen Schlüssel für den Notfallzugriff geliefert.'), 'server');
    let encPrivateKey = (await call('GET', '/accounts/profile'))?.privateKey;
    if (!encPrivateKey) encPrivateKey = (await call('GET', '/sync?excludeDomains=true'))?.profile?.privateKey;
    if (!encPrivateKey) throw new ProviderError(t('Schlüssel fehlt'), 'crypto');
    const userKey = splitKey(fromB64(s.userKey));
    const privateKey = await decryptSym(encPrivateKey, userKey);
    let grantorKey;
    try {
      grantorKey = splitKey(await decryptRsa(view.keyEncrypted, privateKey));
    } catch {
      throw new ProviderError(t('Der Schlüssel für den Notfallzugriff passt nicht zu deinem Konto.'), 'crypto');
    }
    const items = [];
    let failed = 0;
    for (const c of view.ciphers ?? []) {
      if (c.deletedDate || c.organizationId) continue;
      try {
        const item = await this.#decryptCipher(c, { userKey: grantorKey, orgKeys: {}, folderNames: {}, accountId: config.id });
        item.canEdit = false;
        items.push(item);
      } catch (e) {
        failed++;
        console.warn('OmniVault: cannot decrypt item', c.id, e);
      }
    }
    items.sort((a, b) => a.name.localeCompare(b.name, 'de'));
    return { items, failed, session: s !== session ? s : undefined };
  }

  /**
   * Opens an account-restricted encrypted export ({ encrypted: true, encKeyValidation_DO_NOT_EDIT, folders, items },
   * as Bitwarden writes it without an export password): its values are EncStrings under this account's user key or,
   * for an organization export, under an organization key. encKeyValidation_DO_NOT_EDIT tells which key fits.
   * Returns { items, failed } decrypted like synced items (nothing is stored), or throws 'wrong_account'.
   */
  static async decryptExport(config, session, doc) {
    if (doc?.encrypted !== true || doc.passwordProtected || typeof doc.encKeyValidation_DO_NOT_EDIT !== 'string' || !Array.isArray(doc.items)) {
      throw new ProviderError(t('Kein verschlüsselter Bitwarden-Export'), 'format');
    }
    let s = session;
    const userKey = splitKey(fromB64(s.userKey));
    const fits = (key) => decryptSym(doc.encKeyValidation_DO_NOT_EDIT, key).then(() => true, () => false);
    let fileKey = (await fits(userKey)) ? userKey : null;
    let orgKeys = {};
    if (!fileKey || doc.items.some((c) => c.organizationId)) {
      const ep = api.endpoints(config.server);
      const r = await this.#withToken(ep, s, (token) => api.authed(ep, token, 'GET', '/sync?excludeDomains=true'));
      if (r.session) s = r.session;
      orgKeys = await this.#orgKeys(r.result.body?.profile, userKey).catch(() => ({}));
      for (const key of Object.values(orgKeys)) if (!fileKey && !key.cose && await fits(key)) fileKey = key;
    }
    if (!fileKey) {
      throw new ProviderError(t('Dieser verschlüsselte Export stammt aus einem anderen Bitwarden-Konto oder einer Organisation, auf die dieses Konto keinen Zugriff hat.'), 'wrong_account');
    }
    const folderNames = {};
    for (const f of doc.folders ?? []) folderNames[f.id] = await decryptSymString(f.name, fileKey).catch(() => '');
    const items = [];
    let failed = 0;
    for (const c of doc.items) {
      if (c.deletedDate) continue;
      try {
        items.push(await this.#decryptCipher(c, { userKey: fileKey, orgKeys, folderNames, accountId: config.id }));
      } catch (e) {
        failed++;
        console.warn('OmniVault: cannot decrypt exported item', e);
      }
    }
    return { items, failed, session: s !== session ? s : undefined };
  }
}

export default BitwardenProvider;

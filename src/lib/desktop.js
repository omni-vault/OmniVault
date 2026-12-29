// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Talks to the OmniVault desktop app through its native-messaging host. A connection lasts for one task: nothing has to
// survive when the browser ends the service worker, and on Windows only a host that was just started can bring the
// app's window to the front.
import { t } from '../i18n/index.js';
import { b64, fromB64 } from './bytes.js';
import { ext } from './browser.js';
import { code, commitment, importPsk, startLink, startPairing } from './applink.js';

const HOST = 'org.omnivault.desktop';
const te = new TextEncoder();
const EMPTY = new Uint8Array();

const fail = (message, reason) => Object.assign(new Error(message), { code: reason });

function reason(error) {
  switch (error) {
    case 'missing': return t('Der Browser findet die Desktop-App nicht. Öffne OmniVault auf dem Computer und richte diesen Browser dort unter „Einstellungen → Browser“ ein.');
    case 'core-not-running': return t('Die Desktop-App läuft nicht.');
    case 'not-open': return t('Entsperre zuerst die Desktop-App und wähle dort unter „Einstellungen → Browser“ den Knopf „Browser verbinden“.');
    case 'busy': return t('Die Desktop-App verbindet gerade einen anderen Browser.');
    case 'declined': return t('In der Desktop-App wurde nicht bestätigt.');
    case 'not-paired': return t('Die Desktop-App kennt diesen Browser nicht mehr. Trenne die Verbindung hier und verbinde neu.');
    case 'in-use': return t('Diese Verbindung wird schon von einem anderen Browser benutzt.');
    default: return t('Die Verbindung zur Desktop-App ist fehlgeschlagen.');
  }
}

/** One started host; answers come in the order of the questions. */
class Host {
  constructor() {
    this.waiting = [];
    this.port = ext.runtime.connectNative(HOST);
    this.port.onMessage.addListener((m) => this.waiting.shift()?.resolve(m));
    this.port.onDisconnect.addListener(() => {
      void ext.runtime.lastError; // read, or Chrome reports it as unhandled
      this.gone = true;
      for (const w of this.waiting.splice(0)) w.reject(fail(reason('missing'), 'missing'));
    });
  }

  async ask(message) {
    if (this.gone) throw fail(reason('missing'), 'missing');
    const r = await new Promise((resolve, reject) => { this.waiting.push({ resolve, reject }); this.port.postMessage(message); });
    if (r?.ok !== true) throw fail(reason(r?.error), r?.error);
    return r;
  }

  end() { this.port.disconnect(); }
}

async function withHost(work) {
  if (!ext.runtime.connectNative) throw fail(reason('missing'), 'missing'); // the permission is not granted
  const host = new Host();
  try {
    return await work(host);
  } catch (e) {
    // a failed decryption has no text of its own: the other side does not have the key or changed something
    throw typeof e.code === 'string' ? e : fail(reason('refused'), 'refused');
  } finally {
    host.end();
  }
}

/* ---------- the stored pairing ---------- */

function db(mode, work) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('omnivault-desktop', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('link');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction('link', mode);
      const r = work(tx.objectStore('link'));
      tx.oncomplete = () => { open.result.close(); resolve(r.result); };
      tx.onerror = tx.onabort = () => { open.result.close(); reject(tx.error); };
    };
  });
}

/** `{ id, key }` or undefined. The key cannot be exported, not even by OmniVault itself. */
const stored = () => db('readonly', (s) => s.get('link'));
export const isLinked = async () => !!(await stored());
export const unlink = () => db('readwrite', (s) => s.delete('link'));

/* ---------- pairing ---------- */

async function browserName() {
  if (navigator.brave) return 'Brave';
  const info = await ext.runtime.getBrowserInfo?.().catch(() => null);
  if (info?.name) return info.name;
  return /Edg\//.test(navigator.userAgent) ? 'Edge' : /Vivaldi/.test(navigator.userAgent) ? 'Vivaldi' : 'Chrome';
}

/**
 * Pairs with the app. `confirm(code)` shows the six digits and resolves to whether the user sees the same ones in the
 * app. Nothing is stored unless both sides said yes: otherwise a program that poses as the app could be believed later.
 */
export function pair(confirm) {
  return withHost(async (host) => {
    const hs = await startPairing();
    const step = async (name, bytes, more) => fromB64((await host.ask({ op: 'pair', step: name, d: b64(bytes), ...more })).d);
    const channel = await hs.finish(await step('start', await hs.first(), { name: await browserName() }));
    const own = crypto.getRandomValues(new Uint8Array(32));
    const app = await channel.open(await step('commit', await channel.seal(await commitment(hs.hash, own))));
    const digits = await code(hs.hash, app, own);
    const answer = step('reveal', await channel.seal(own)).then((d) => channel.open(d));
    answer.catch(() => {}); // it can fail while the user still compares
    const confirmed = confirm(digits);
    // a "no" here counts at once, and so does a "no" or the end of the time in the app
    const same = await Promise.race([confirmed, answer.then(() => confirmed)]);
    const both = same ? await answer : EMPTY;
    if (both.length !== 48) throw fail(t('Nicht verbunden: Die Codes waren verschieden. Trenne diesen Browser auch in der Desktop-App.'), 'different');
    const link = { id: both.slice(0, 16), key: await importPsk(both.slice(16)) };
    both.fill(0);
    await db('readwrite', (s) => s.put(link, 'link'));
  });
}

/* ---------- questions ---------- */

let queue = Promise.resolve();
/** Questions that are not answered yet, without `nextState`. */
let urgent = 0;
/** Ends the open `nextState`, so that a question does not have to wait for it. */
let release = () => {};

/** One connection after the other, because the app accepts a pairing only once at a time. */
function inTurn(work) {
  const run = queue.then(() => withHost(async (host) => {
    const link = await stored();
    if (!link) throw fail(reason('not-paired'), 'not-paired');
    return work(host, link);
  }));
  queue = run.catch(() => {});
  return run;
}

/** Opens the encrypted channel; returns a function that asks one question. */
async function connect(host, link, more) {
  const hs = await startLink(link.id, link.key);
  const { d } = await host.ask({ op: 'open', id: b64(link.id), d: b64(await hs.first()), ...more });
  const channel = await hs.finish(fromB64(d));
  return async (question) => {
    const r = await host.ask({ op: 'msg', d: b64(await channel.seal(te.encode(JSON.stringify(question)))) });
    return JSON.parse(new TextDecoder().decode(await channel.open(fromB64(r.d))));
  };
}

async function ask(op) {
  urgent++;
  release();
  try {
    return await inTurn(async (host, link) => {
      const answer = await (await connect(host, link))({ op });
      await host.ask({ op: 'close' });
      return answer;
    });
  } finally {
    urgent--;
  }
}

/** Whether the user is deciding in the app at the moment. */
let asking = false;
let known;
const report = (state) => { known = state; for (const tell of watchers) tell({ ...state, asking }); };

/**
 * Asks for the login for a page: `{ url, frame, choose }`, where `frame` is the address of an embedded
 * form and `choose` asks again even if the app has a confirmed login. The user picks and confirms it in a
 * window of the app, so the answer can take minutes. Resolves to `{ username, password }`, or to null without telling
 * why (refused, nothing there, too late, or ended by `signal`).
 */
export async function requestLogin(question, signal) {
  urgent++;
  release();
  asking = true;
  report(known ?? { linked: true });
  try {
    return await inTurn(async (host, link) => {
      let closed;
      const close = () => { closed ??= host.ask({ op: 'close' }).catch(() => {}); };
      if (signal.aborted) return null;
      signal.addEventListener('abort', close);
      try {
        const send = await connect(host, link, { front: true, wait: true });
        if (signal.aborted) return null;
        const { ok, username, password } = await send({ op: 'fill', ...question });
        return ok === true && !signal.aborted ? { username: String(username ?? ''), password: String(password ?? '') } : null;
      } catch (e) {
        if (signal.aborted) return null;
        throw e;
      } finally {
        close();
        await closed; // the app has to be done with this connection before the next one
      }
    });
  } finally {
    urgent--;
    asking = false;
    report(known);
  }
}

const proven = ({ locked, version }) => ({ linked: true, running: true, sure: true, locked: !!locked, version: String(version) });

/**
 * What the settings show. `sure` is false when the app could not prove that it is the paired one: after its start it
 * can read the key only once it was unlocked.
 */
export async function status() {
  if (!await isLinked()) return { linked: false };
  try {
    return proven(await ask('status'));
  } catch (e) {
    if (e.code === 'locked') return { linked: true, running: true, sure: false, locked: true };
    if (e.code === 'core-not-running') return { linked: true, running: false };
    return { linked: true, error: e.message };
  }
}

/**
 * The state after `last` as soon as the app reports a change by itself, for example that it was unlocked. After a start
 * of the app its answer to `open` comes only then, because it cannot prove itself earlier.
 */
function nextState(last) {
  return inTurn(async (host, link) => {
    const stop = () => { if (urgent || again || !watchers.size) throw fail('', 'stopped'); };
    stop();
    let closed;
    release = () => { closed ??= host.ask({ op: 'close' }).catch(() => {}); };
    try {
      const question = await connect(host, link, last.sure ? {} : { wait: true });
      stop();
      return proven(await question(last.sure ? { op: 'wait', locked: last.locked } : { op: 'status' }));
    } catch (e) {
      stop();
      throw e;
    } finally {
      release();
      release = () => {};
      await closed; // the app has to be done with this connection before the next one
    }
  });
}

const watchers = new Set();
let watching = false;
let again = false;

/** Reports the state to `tell` now and after every change, until the returned function is called. */
export function watch(tell) {
  watchers.add(tell);
  if (asking) tell({ ...(known ?? { linked: true }), asking });
  refresh().catch(() => {});
  return () => { watchers.delete(tell); if (!watchers.size) release(); };
}

/** Looks again. Needed after an action, because an app that is not running cannot report its start. */
export async function refresh() {
  again = true;
  if (watching) { release(); return; }
  watching = true;
  try {
    let state;
    while (watchers.size) {
      if (again) {
        again = false;
        state = await status();
      }
      report(state);
      if (!state.running && !again) break;
      if (again) continue;
      try {
        state = await nextState(state);
      } catch (e) {
        if (e.code !== 'stopped') await new Promise((r) => setTimeout(r, 1000)); // for example an app that just ended
        again = true;
      }
    }
  } finally {
    watching = false;
  }
}

export const lockApp = () => ask('lock');
/** Brings the app's window to the front and starts the app if needed. Unlocking happens only there. */
export const showApp = () => withHost((host) => host.ask({ op: 'show' }));

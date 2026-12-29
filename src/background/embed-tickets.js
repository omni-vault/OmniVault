// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// OmniVault's own pages inside web pages (list in a login field, save bar, passkey dialog). The browser lets any page
// embed them, so being embedded proves nothing: each needs a one-time ticket that only OmniVault's content script can
// get and that it hands to the frame it created itself. The first document that uses a ticket owns it.
import { ext } from '../lib/browser.js';

const KEY = 'embedTickets';
const MAX_AGE = 15 * 60_000;

/** What each embedded page may ask for. `settings` (the language) needs no ticket. */
const ALLOWED = {
  'inline-menu.html': ['inlineItems', 'inlineFill', 'inlineApp', 'passkeyChoose'],
  'save-bar.html': ['pendingSaveInfo', 'savePending', 'dismissPending'],
  'passkey.html': ['passkeyInfo', 'passkeyChoose', 'passkeyCancel', 'popOut'],
};

async function tickets() {
  const { [KEY]: all = {} } = await ext.storage.session.get(KEY);
  for (const [id, x] of Object.entries(all)) if (Date.now() - x.at > MAX_AGE) delete all[id];
  return all;
}
// one change at a time: several frames may ask at once
let queue = Promise.resolve();
const change = (fn) => {
  const run = queue.then(fn);
  queue = run.catch(() => {});
  return run;
};

const pageOf = (url) => { try { return new URL(url).pathname.slice(1); } catch { return ''; } };
export const isEmbedPage = (url) => Object.hasOwn(ALLOWED, pageOf(url));

/** A ticket for one of the pages, for the content script in `sender`. */
export const issueTicket = (page, sender) => change(async () => {
  if (!Object.hasOwn(ALLOWED, page)) return null;
  const all = await tickets();
  const id = crypto.randomUUID();
  all[id] = { page, tabId: sender.tab.id, at: Date.now() };
  await ext.storage.session.set({ [KEY]: all });
  return id;
});

/** Whether an embedded page may make this call. */
export const mayCall = (type, ticket, sender) => change(async () => {
  const page = pageOf(sender.url);
  if (type === 'settings') return true;
  if (!ALLOWED[page]?.includes(type) || typeof ticket !== 'string') return false;
  const all = await tickets();
  const x = Object.hasOwn(all, ticket) ? all[ticket] : null;
  if (!x || x.page !== page || x.tabId !== sender.tab?.id) return false;
  const owner = `${sender.frameId}:${sender.documentId ?? ''}`;
  if (x.owner) return x.owner === owner;
  x.owner = owner;
  await ext.storage.session.set({ [KEY]: all });
  return true;
});

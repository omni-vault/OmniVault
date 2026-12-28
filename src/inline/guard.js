// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// For OmniVault's pages that web pages show in a frame: proof that OmniVault opened the frame, and that the user can
// really see what they click on (a page could cover the frame, make it transparent or slip it under the pointer).
import { t } from '../i18n/index.js';
import { ext } from '../lib/browser.js';

/** Time the page must have been visible before a click counts: nobody can react faster to something new. */
const SETTLE_MS = 500;
const HANDSHAKE_MS = 5000;

let ticket = null;

/** Asks the content script that created this frame for its ticket (it answers only the frame it created). */
export function handshake() {
  return new Promise((resolve) => {
    const onMessage = (e) => {
      // the answer comes from the surrounding document, whatever its origin; a made-up ticket is worth nothing
      if (e.source !== parent || typeof e.data?.ovTicket !== 'string') return;
      window.removeEventListener('message', onMessage);
      ticket = e.data.ovTicket;
      resolve(true);
    };
    window.addEventListener('message', onMessage);
    parent.postMessage({ ovReady: true }, '*');
    setTimeout(() => { window.removeEventListener('message', onMessage); resolve(!!ticket); }, HANDSHAKE_MS);
  });
}

export const call = (type, payload = {}) => ext.runtime.sendMessage({ type, ...payload, ticket }).then((r) => {
  if (!r?.ok) throw new Error(r?.error ?? t('Fehler'));
  return r.result;
});

/* ---------- visibility ---------- */

// Chrome's IntersectionObserver v2 reports whether the frame is painted as it is: not covered, transparent, filtered
// or transformed, across all surrounding pages. Browsers without it (Firefox) report the size and position only.
let visibleSince = null;
const v2 = 'isVisible' in IntersectionObserverEntry.prototype;
new IntersectionObserver((entries) => {
  const e = entries.at(-1);
  const seen = e.isIntersecting && (!v2 || e.isVisible);
  visibleSince = seen ? visibleSince ?? performance.now() : null;
}, v2 ? { trackVisibility: true, delay: 100 } : {}).observe(document.documentElement);

/** Resolves once the page has been visible long enough for a click to count (or after a while anyway). */
export async function settled(limit = 3000) {
  const end = performance.now() + limit;
  while (performance.now() < end && !(visibleSince !== null && performance.now() - visibleSince >= SETTLE_MS)) {
    await new Promise((r) => setTimeout(r, 50));
  }
}

/** Whether this event is a real user action on something they can see. Throws with the reason to show if not. */
export function assertDeliberate(event) {
  if (!event.isTrusted) throw new Error(t('Fehler'));
  if (visibleSince === null || performance.now() - visibleSince < SETTLE_MS) {
    throw new Error(t('Die Webseite verdeckt dieses Fenster. Bitte das OmniVault-Symbol in der Symbolleiste benutzen.'));
  }
}

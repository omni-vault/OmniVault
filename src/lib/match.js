// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// URL matching between a tab and vault items, by registrable domain (Public Suffix List).
import { registrableDomain } from './psl.js';

export function hostOf(url) {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:/i.test(url) ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** Registrable domain ("example.co.uk" for "www.example.co.uk"); IP addresses, "localhost" and suffixes stay as they are. */
export function baseDomain(host) {
  if (!host) return null;
  return registrableDomain(host) ?? host;
}

/** Bitwarden's match detection per website address (login.uris[].match); null or missing = the default, by domain. */
export const URI_MATCH = { DOMAIN: 0, HOST: 1, STARTS_WITH: 2, EXACT: 3, REGEX: 4, NEVER: 5 };

const parse = (url) => {
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`); } catch { return null; }
};
const hasScheme = (url) => /^[a-z][a-z0-9+.-]*:\/\//i.test(url);
const portOf = (u) => u.port || { 'https:': '443', 'http:': '80' }[u.protocol] || '';

/** Same registrable domain. Hosts without one (localhost, IP addresses) serve unrelated things on other ports. */
function sameDomain(uri, page) {
  const a = hostOf(uri);
  const b = hostOf(page);
  if (!a || !b || baseDomain(a) !== baseDomain(b)) return false;
  if (registrableDomain(b)) return true;
  const x = parse(uri);
  const y = parse(page);
  if (!x || !y) return true;
  // an address stored as a bare name ("localhost", "192.168.1.1") names no port: any port will do
  return (!x.port && !hasScheme(uri)) || portOf(x) === portOf(y);
}

/** Whether one stored address belongs to the page, under its match rule. An unknown rule matches nothing. */
function uriMatches(uri, rule, page) {
  switch (rule ?? URI_MATCH.DOMAIN) {
    case URI_MATCH.DOMAIN: return sameDomain(uri, page);
    case URI_MATCH.HOST: { const x = parse(uri); const y = parse(page); return !!x && !!y && x.host === y.host; }
    case URI_MATCH.STARTS_WITH: return page.startsWith(uri);
    case URI_MATCH.EXACT: return page === uri;
    case URI_MATCH.REGEX: try { return new RegExp(uri, 'i').test(page); } catch { return false; }
    default: return false; // NEVER, and rules this version does not know
  }
}

/**
 * True if any of the item's URIs belongs to the tab URL: by registrable domain, or as the item's match rules say
 * (`uriMatch`, parallel to `uris`; only Bitwarden has them). `siteHints` are sites known without decrypting the
 * item (pass/gopass: from the entry's path) that are not stored as its websites.
 */
export function matchesUrl(item, tabUrl) {
  if (!hostOf(tabUrl)) return false;
  return (item.uris ?? []).some((u, n) => uriMatches(u, item.uriMatch?.[n], tabUrl))
    || (item.siteHints ?? []).some((u) => sameDomain(u, tabUrl));
}

/** http on this computer never crosses a network. */
export function isLocalHost(host) {
  return !!host && (host === 'localhost' || host.endsWith('.localhost') || /^127(\.\d{1,3}){3}$/.test(host) || host === '[::1]');
}

/**
 * True if filling the login on this page would send a password over plain http although it is stored for https:
 * the page is http (not on this computer), the item has an https address and none with http for the same site.
 */
export function downgradesToHttp(item, tabUrl) {
  const page = parse(tabUrl);
  if (!page || page.protocol !== 'http:' || isLocalHost(page.hostname)) return false;
  const uris = item.uris ?? [];
  return uris.some((u) => /^https:/i.test(u))
    && !uris.some((u) => /^http:/i.test(u) && baseDomain(hostOf(u)) === baseDomain(page.hostname));
}

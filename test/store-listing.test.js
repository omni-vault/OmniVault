// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Keeps STORE_LISTING.md and PRIVACY.md in step with the permissions the package asks for.
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';

const read = (path) => readFile(new URL(`../${path}`, import.meta.url), 'utf8');
const base = JSON.parse(await read('src/manifest.base.json'));
const build = await read('build.mjs');
const listing = await read('STORE_LISTING.md');
const privacy = await read('PRIVACY.md');

/** Strings in the array literal that follows `marker` in build.mjs. */
function buildArray(marker) {
  const at = build.indexOf(marker);
  assert.ok(at >= 0, `build.mjs no longer contains ${marker}`);
  const body = build.slice(at + marker.length, build.indexOf(']', at));
  return [...body.matchAll(/'([^']+)'/g)].map((m) => m[1]);
}

const chromeOnly = buildArray("permissions: [...base.permissions,");
const apiPermissions = [...base.permissions, ...chromeOnly, ...base.optional_permissions];
const origins = [...base.host_permissions, ...base.optional_host_permissions];

/** The rows of the Chrome permission table: the first cell of each row after its header. */
function permissionRows() {
  const start = listing.indexOf('| Permission | Justification |');
  assert.ok(start >= 0, 'STORE_LISTING.md has no permission table');
  const rows = [];
  for (const line of listing.slice(start).split('\n').slice(2)) {
    if (!line.startsWith('|')) break;
    rows.push(line.split('|')[1]);
  }
  return rows;
}

/** Origin patterns (https://…/*) that the code asks for at run time. */
async function requestedOrigins(dir = new URL('../src/', import.meta.url).pathname) {
  const found = new Set();
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) for (const o of await requestedOrigins(path)) found.add(o);
    else if (entry.name.endsWith('.js')) {
      for (const m of (await readFile(path, 'utf8')).matchAll(/['"](https?:\/\/[^'"\s]*\/\*)['"]/g)) found.add(m[1]);
    }
  }
  return found;
}

test('every API permission has a row in the store permission table', () => {
  const rows = permissionRows();
  for (const p of apiPermissions) {
    assert.ok(rows.some((cell) => cell.includes(`\`${p}\``)), `STORE_LISTING.md: no justification for "${p}"`);
  }
});

test('the store permission table lists no permission the package does not ask for', () => {
  for (const cell of permissionRows()) {
    if (/host permissions/i.test(cell)) continue;
    const names = [...cell.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    for (const name of names) assert.ok(apiPermissions.includes(name), `STORE_LISTING.md justifies "${name}", which the manifest no longer has`);
  }
});

test('the permission count in STORE_LISTING.md is current', () => {
  const m = listing.match(/asks for (\d+) permissions/);
  assert.ok(m, 'STORE_LISTING.md no longer states the number of permissions');
  // API permissions + one row for the host permissions + one for the optional host permissions
  const expected = apiPermissions.length + 2;
  assert.equal(Number(m[1]), expected, `STORE_LISTING.md says ${m[1]} permissions, the Chrome package has ${expected}`);
});

test('every host permission appears in the store permission table', () => {
  const table = permissionRows().join('\n');
  for (const o of origins) assert.ok(table.includes(`\`${o}\``), `STORE_LISTING.md: no justification for host permission ${o}`);
});

test('every origin requested at run time is explained in the listing and in PRIVACY.md', async () => {
  const optional = new Set(origins);
  for (const o of await requestedOrigins()) {
    if (optional.has(o)) continue; // the broad patterns themselves have their own row
    const host = o.replace(/^https?:\/\/(\*\.)?/, '').replace(/\/\*$/, '');
    assert.ok(listing.includes(host), `STORE_LISTING.md does not mention ${host}, which the code requests`);
    assert.ok(privacy.includes(host), `PRIVACY.md does not mention ${host}, which the code requests`);
  }
});

test('optional API permissions are explained in PRIVACY.md', () => {
  const words = { nativeMessaging: /Native Messaging/, cookies: /\bcookies\b/i };
  for (const p of base.optional_permissions) {
    assert.ok(words[p], `no PRIVACY.md wording known for optional permission "${p}": add it to this test`);
    assert.match(privacy, words[p], `PRIVACY.md does not explain the optional permission "${p}"`);
  }
});

test('Firefox data categories appear in the listing and in PRIVACY.md', () => {
  const inPrivacy = {
    authenticationInfo: /authentication information/i,
    personallyIdentifyingInfo: /personal information/i,
    financialAndPaymentInfo: /payment information/i,
  };
  for (const c of buildArray('data_collection_permissions: { required: [')) {
    assert.ok(listing.includes(`\`${c}\``), `STORE_LISTING.md does not map the Firefox data category ${c}`);
    assert.ok(inPrivacy[c], `no PRIVACY.md wording known for data category ${c}: add it to this test`);
    assert.match(privacy, inPrivacy[c], `PRIVACY.md does not name the data category ${c}`);
  }
});

// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Copyright (c) 2026 Die OmniVault-Mitwirkenden
// Item list with search and type filter.
import { ext } from '../lib/browser.js';
import { openItem } from './detail.js';
import { runDevice } from './device-flow.js';
import { S, isToolbarPopup, refresh, windowed } from './state.js';
import { $, TYPE_LABEL, ask, badge, call, copy, el, icon, t, tn, toast, typeIcon, uiLanguage } from './ui.js';

export function hostOf(u) {
  try { return new URL(u).hostname; } catch { return u; }
}
const hostPort = (u) => { try { return new URL(u).host; } catch { return u; } };

export async function fillItem(i) {
  const tab = S.tab;
  if (!tab) return toast(t('Keine Webseite zum Ausfüllen'));
  // logins belong to a site (the page or a login form embedded in it); cards and identities fill any payment or
  // address form. A login that belongs to neither only ever goes into the page's own origin.
  const force = i.type === 'login' && !i.matches && !i.frameMatch;
  if (force && !await ask(t('Dieser Eintrag gehört nicht zur aktuellen Seite. Trotzdem ausfüllen?'), { ok: t('Ausfüllen') })) return;
  const args = { accountId: i.accountId, itemId: i.id, tabId: tab.id, force };
  let r = await call('fill', args);
  if (r.confirm?.length) {
    // a form of another site embedded in the page: once per pair of sites
    if (!await ask(t('Das Formular stammt von {frame} und ist in {page} eingebettet. Dort ausfüllen? OmniVault fragt für diese Kombination nicht noch einmal.',
      { frame: r.confirm.map(hostPort).join(', '), page: hostPort(r.top) }), { ok: t('Ausfüllen') })) return;
    args.allow = { top: r.top, frames: r.confirm };
    r = await call('fill', args);
  }
  if (r.insecure) {
    if (!await ask(t('{host} ist unverschlüsselt (http), dieser Login ist aber für https gespeichert. Andere im Netzwerk könnten das Passwort mitlesen. Trotzdem ausfüllen?', { host: hostPort(r.insecure) }), { ok: t('Trotzdem ausfüllen'), danger: true })) return;
    r = await call('fill', { ...args, allowHttp: r.insecure });
  }
  if (!r.filled) {
    if (r.hidden?.length) return toast(t('Das eingebettete Formular von {origin} ist verdeckt oder unsichtbar und wurde nicht ausgefüllt.', { origin: hostPort(r.hidden[0]) }));
    if (i.type === 'login') return toast(r.noAccess ? t('Kein Anmeldeformular gefunden. Eingebettete Formulare anderer Websites erreicht OmniVault nur mit Zugriff auf Webseiten.') : t('Kein Anmeldeformular gefunden'));
    return toast(r.noAccess ? t('Kein passendes Formular gefunden. Eingebettete Formulare anderer Websites erreicht OmniVault nur mit Zugriff auf Webseiten.') : t('Kein passendes Formular gefunden'));
  }
  if (force) await offerAddress(i, tab).catch((e) => toast(e.message));
  if (windowed) {
    toast(t('Ausgefüllt'));
    await ext.windows.update(tab.windowId, { focused: true });
  } else if (await isToolbarPopup()) {
    window.close();
  } else toast(t('Ausgefüllt'));
}

/** A login without any address was filled here: offer to remember the site, so it is found and checked next time. */
async function offerAddress(i, tab) {
  if (i.uris?.length || !i.canEdit || !S.state.providers.find((p) => p.id === i.provider)?.capabilities?.write) return;
  const { origin, host } = new URL(tab.url);
  if (!await ask(t('Für „{name}“ ist keine Website gespeichert. {host} hinzufügen?', { name: i.name, host }), { ok: t('Hinzufügen'), cancel: t('Nein') })) return;
  const item = await call('item', { accountId: i.accountId, itemId: i.id });
  await call('saveItem', { accountId: i.accountId, itemId: i.id, data: {
    type: 'login', name: item.name, username: item.username ?? '', password: item.password ?? '', totp: item.totp ?? '', uris: [origin],
    notes: item.notes ?? '', folderId: item.folderId ?? null, favorite: !!item.favorite,
  } });
}

export function renderItems() {
  const q = $('#search').value.trim().toLowerCase();
  const type = $('#filter-type').value;
  const filtered = S.items.filter((i) => (!type || (type === 'fav' ? i.favorite : i.type === type)) && (!q ||
    [i.name, i.username, i.folder, i.subtitle, i.accountLabel, i.accountShort, ...(i.uris ?? [])]
      .some((v) => v?.toLowerCase().includes(q))));
  const matching = filtered.filter((i) => i.matches || i.frameMatch);
  const rest = filtered.filter((i) => !i.matches && !i.frameMatch)
    .sort((a, b) => (b.favorite - a.favorite) || a.name.localeCompare(b.name, uiLanguage()));

  const group = (title, list) => list.length && el('div', { className: 'group' },
    el('h3', { className: 'group-title' }, title), el('div', { className: 'rows' }, list.map(itemNode)));
  $('#items').replaceChildren(...[
    group(t('Passend zu dieser Seite'), matching),
    group(q || type ? t('Treffer') : t('Alle Einträge'), rest.slice(0, 300)),
  ].filter(Boolean));

  // all accounts locked by the timer and a PIN or the device set up: offer them right here
  const allLocked = !S.state.accounts.some((a) => a.unlocked);
  const pinForm = $('#pin-unlock');
  const pinWanted = !!S.state.pin?.sealed && allLocked;
  const deviceWanted = !!S.state.device?.sealed && allLocked;
  $('#quick-unlock').hidden = !pinWanted && !deviceWanted;
  if (pinForm.hidden === pinWanted) { pinForm.hidden = !pinWanted; if (pinWanted) $('#pin-input').focus(); }
  const deviceBox = $('#device-unlock');
  if (deviceBox.hidden === deviceWanted) {
    deviceBox.hidden = !deviceWanted;
    if (deviceWanted && !pinWanted) $('#device-unlock-btn').focus();
  }
  $('#device-label').hidden = pinWanted; // under the PIN form the button speaks for itself
  $('#device-unlock-btn').classList.toggle('secondary', pinWanted);

  const empty = $('#empty');
  empty.hidden = filtered.length > 0;
  empty.textContent = !S.state.accounts.length
    ? t('Noch kein Konto verbunden. Über „Neu“ oben rechts ein Konto hinzufügen.')
    : !S.state.accounts.some((a) => a.unlocked)
      ? t('Alle Konten sind gesperrt. Konto oben anklicken zum Entsperren.')
      : t('Keine Einträge gefunden.');
}

function itemNode(i) {
  const quick = (field, label) => el('button', {
    className: 'secondary copies',
    onclick: async (e) => {
      e.stopPropagation();
      try {
        const v = await call('secret', { accountId: i.accountId, itemId: i.id, field });
        await copy(field === 'totp' ? v?.code : v, field === 'totp' ? t('TOTP ({s} s)', { s: v?.remaining }) : label);
      } catch (x) { toast(x.message); }
    },
  }, label);
  const open = () => openItem(i.accountId, i.id).catch((x) => toast(x.message));
  const host = i.uris?.[0] ? hostOf(i.uris[0]) : '';
  const meta = [i.username ?? i.subtitle, host, i.folder].filter(Boolean).join(' · ');
  // matches a login form embedded in the page, not the page itself
  const embedded = i.frameMatch ? el('div', { className: 'meta embedded' }, t('Eingebettetes Formular von {host}', { host: hostPort(i.frameMatch) })) : null;
  return el('div', {
    className: 'item', vars: { '--acc-h': i.accountHue }, 'data-account': i.accountId, 'data-id': i.id,
    tabindex: '0', role: 'button', 'aria-label': t('{name} öffnen', { name: i.name }),
    onclick: () => open(),
    onkeydown: (e) => { if (e.key === 'Enter' && e.target === e.currentTarget) open(); },
  },
  el('div', { className: 'top' },
    el('span', { className: 'type-ico', title: TYPE_LABEL[i.type] ?? '' }, typeIcon(i.type)),
    el('div', { className: 'name', title: i.name }, i.name || t('(ohne Namen)')),
    i.favorite ? el('span', { className: 'fav', title: t('Favorit') }, icon('starFilled', { size: 14 })) : null,
    i.hasPasskey ? el('span', { className: 'pk', title: t('Mit Passkey') }, icon('passkey', { size: 14 })) : null,
    badge(i.accountShort, i.accountHue, i.accountLabel)),
  el('div', { className: 'meta' }, meta || ' '),
  embedded,
  i.type === 'login' ? el('div', { className: 'btns' },
    S.tab ? el('button', { onclick: (e) => { e.stopPropagation(); fillItem(i).catch((x) => toast(x.message)); } }, t('Ausfüllen')) : null,
    i.username ? quick('username', t('Benutzer')) : null,
    i.hasPassword ? quick('password', t('Passwort')) : null,
    i.hasTotp ? quick('totp', 'TOTP') : null) : null);
}

export function initList() {
  $('#pin-unlock').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('#pin-error');
    err.hidden = true;
    $('#pin-submit').disabled = true;
    try {
      const { unlocked } = await call('unlockWithPin', { pin: $('#pin-input').value });
      $('#pin-input').value = '';
      toast(tn(unlocked, '{n} Konto entsperrt', '{n} Konten entsperrt'));
    } catch (x) {
      err.textContent = x.message; err.hidden = false;
    } finally {
      $('#pin-submit').disabled = false;
      await refresh();
    }
  });
  $('#device-unlock-btn').addEventListener('click', async () => {
    const err = $('#device-error');
    err.hidden = true;
    $('#device-unlock-btn').disabled = true;
    try {
      const r = await runDevice('unlock');
      if (r.deferred) return;
      toast(tn(r.unlocked, '{n} Konto entsperrt', '{n} Konten entsperrt'));
    } catch (x) {
      err.textContent = x.message; err.hidden = false;
    } finally {
      $('#device-unlock-btn').disabled = false;
      await refresh();
    }
  });
  $('#search').addEventListener('input', renderItems);
  $('#filter-type').addEventListener('change', renderItems);
}

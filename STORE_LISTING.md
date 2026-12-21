# Store listings

Texts for the Chrome Web Store and for addons.mozilla.org (AMO), ready to paste. The published listings are
[OmniVault in the Chrome Web Store](https://chromewebstore.google.com/detail/omnivault/nkikoegklogmlgcecbmfcamcgjmpjkpi) and
[OmniVault on AMO](https://addons.mozilla.org/en-US/firefox/addon/omnivault/). They describe version 0.5.6 and
follow [PRIVACY.md](PRIVACY.md) and the permissions in [`src/manifest.base.json`](src/manifest.base.json) and
[`build.mjs`](build.mjs). When a permission, a destination or a feature changes, update this file together with
PRIVACY.md.

Name and short description are not entered here: both stores take them from the package (`_locales/*/messages.json`,
key `extDescription`), in all 8 languages. The English short description is:

```
One place for all your password managers: search, copy and fill logins from several services.
```

(95 characters; Chrome allows 132, AMO 250.)

## Shared texts

### Description

The text below is the Chrome Web Store description. AMO uses an earlier variant with the lists of supported password
managers by name (AMO accepts it; its description is Markdown, not HTML).

Do not list password manager names or other brands in the description: the Chrome Web Store rejected 0.5.6 twice
for "excessive keywords", first for the list of helper-based managers, then for the list of directly connected
services (Dec 2026). Describe them in prose; the full list lives in README.md. When a manager is added, update the
count.

```
OmniVault works with 11 password managers and brings their entries into one interface. Search across all your accounts at once, copy and fill logins, sign in with passkeys and move entries between managers, without giving up the manager you already use.

OmniVault connects directly to popular cloud and self-hosted password managers, with no extra software. An optional local helper on your computer adds managers that come with a command-line tool, and a popular offline password database app. The README on GitHub lists all supported managers.

Features
• One search across all connected accounts
• Autofill with an inline menu, save new logins, TOTP codes
• Passkeys
• Create and edit logins, notes, cards and identities
• Move and copy entries between password managers
• Password and passphrase generator, check for leaked passwords (the password itself never leaves the browser)
• Import from .kdbx files, CSV and the export files of other password managers
• Side panel, keyboard shortcuts, 8 languages

Privacy: There are no OmniVault servers. No telemetry, analytics or tracking. Your data goes only to the password manager servers you add yourself and to programs on your own computer that you register yourself. The optional leak check sends only the first 5 characters of a password's hash to a public breach database. Vaults are decrypted in the browser; master passwords are never stored.

Permissions: Access to websites, to self-hosted servers, to programs on your computer and to cookies is optional. OmniVault asks for it only when you use a feature that needs it, and you can withdraw it at any time.

OmniVault is an independent open-source project (MPL-2.0) and is not affiliated with or endorsed by any of the password manager vendors. All trademarks belong to their owners.

Source code and documentation: https://github.com/omni-vault/OmniVault
```

### Links

| Field | Value |
|---|---|
| Homepage | https://omnivau.lt |
| Support | https://github.com/omni-vault/OmniVault/issues |
| Privacy policy | https://omnivau.lt/privacy.html (shows PRIVACY.md; the full text on GitHub stays the source) |
| License | Mozilla Public License 2.0 |

### Test instructions for reviewers

```
OmniVault needs a password manager account to show anything. The quickest way is a free Bitwarden account (https://vault.bitwarden.com or https://vault.bitwarden.eu):
1. Open OmniVault, click the plus sign at the top right, then "Add account", choose Bitwarden and the region, enter the e-mail address and master password.
2. Add a login for any website in the vault (in OmniVault or Bitwarden's web vault), open that website and click the OmniVault icon in the login field, or press Ctrl+Shift+L.
Inline autofill asks for access to all websites only when it is turned on in the settings; without it, filling works through the toolbar popup (activeTab).
The local helper (native/) for pass, 1Password, KeePassXC and others is optional and not needed for the review.
```

## Chrome Web Store

### Store listing tab

| Field | Value |
|---|---|
| Category | Privacy & Security (under "Make Chrome Yours"); if not offered: Tools |
| Language | English (a German listing with the German screenshots is optional) |
| Description | see [Description](#description) |
| Graphics | Store icon 128×128 (`src/icons/icon128.png`, also in the package); five screenshots 1280×800 in English and German from `tools/store-screenshots.mjs`; small promo tile 440×280 and marquee 1400×560, made separately (the script only takes screenshots) |

### Privacy practices tab

**Single purpose**

```
OmniVault is a password manager client: it lets the user search, view, fill, edit and organize the entries of the password manager accounts they connect (such as Bitwarden, Passbolt or HashiCorp Vault) in one interface.
```

**Permission justifications**

The Chrome package asks for 13 permissions. `offscreen` and `sidePanel` exist only in the Chrome build.

| Permission | Justification |
|---|---|
| `storage` | Stores the user's account settings (server address, e-mail), preferences and encrypted keys locally, and the unlocked session in session storage. |
| `activeTab` | Fills a login into the current page only when the user clicks fill in the popup, uses the keyboard shortcut or the context menu. Also used for "Scan QR code on the page": one screenshot of the visible tab, decoded in memory to read a one-time-code QR code, on that click only. |
| `scripting` | Injects the fill script into the current tab after a user action, or, if the user turned on inline autofill, into pages to find login forms and show the OmniVault button. |
| `clipboardWrite` | Copies a username, password or one-time code to the clipboard when the user clicks copy. |
| `alarms` | Locks the vault after the inactivity time the user set, runs scheduled sync and clears copied passwords from the clipboard after the timeout. |
| `idle` | Locks all accounts when the computer's screen locks or the system is idle, if the user enabled this. |
| `contextMenus` | Adds "Fill login" and "Generate password" to the right-click menu in input fields. |
| `offscreen` | Clears copied passwords from the clipboard after the timeout (the service worker has no clipboard access) and runs the Argon2 key derivation in a worker so the extension stays responsive. |
| `sidePanel` | Shows the vault in Chrome's side panel as an alternative to the popup. |
| `nativeMessaging` (optional) | Requested only when the user adds a pass, gopass, 1Password, LastPass, Dashlane, Proton Pass or KeePassXC account: OmniVault talks to the local helper or keepassxc-proxy that the user installed and registered. Never requested at install. |
| `cookies` (optional) | Requested only for Passbolt accounts with two-factor sign-in: Passbolt issues its session refresh token only as a cookie of the user's Passbolt server. OmniVault reads and removes exactly that cookie of that server. No other cookies are read, changed or sent. |
| Host permissions `https://*.bitwarden.com/*`, `https://*.bitwarden.eu/*` | API access to Bitwarden's cloud servers (api., identity. and vault. subdomains) for accounts on bitwarden.com or bitwarden.eu. |
| Optional host permissions `https://*/*`, `http://*/*` | Never requested at install. Requested only for: the address of a self-hosted server the user adds (Vaultwarden, Passbolt, Vault/OpenBao, Psono; http only for servers in the user's own network without TLS); `*.blob.core.windows.net` when the user downloads or adds an attachment or a file Send in a Bitwarden cloud account (Bitwarden stores attachments there); `api.pwnedpasswords.com` when the user runs the breach check; all sites if the user turns on inline autofill, saving logins or passkeys. |

**Remote code**

Answer: **No, I am not using remote code.**

```
All JavaScript and WebAssembly is in the package. The CSP allows 'wasm-unsafe-eval' only to instantiate the bundled Argon2 WebAssembly module (key derivation for Bitwarden accounts). There is no eval, no new Function and no script loaded from the network.
```

**Data usage**

Tick these data types:

| Data type | Why |
|---|---|
| Personally identifiable information | Identities stored in the vault, the account e-mail address. |
| Authentication information | Logins, passwords, passkeys, one-time codes, the master password hash sent to the user's own server. |
| Financial and payment information | Payment cards stored in the vault. |
| Website content | Form fields on pages where the user fills or saves a login. |

Leave unticked: health information, personal communications, location, web history, user activity. The address of the
current page is only compared with the vault in the browser and is never sent anywhere; a website address is stored
only as part of a login the user saves, which is covered by "Authentication information".

Tick all three certifications:

- I do not sell or transfer user data to third parties, outside of the approved use cases
- I do not use or transfer user data for purposes that are unrelated to my item's single purpose
- I do not use or transfer user data to determine creditworthiness or for lending purposes

Privacy policy URL: see [Links](#links).

### Distribution tab

- Visibility: Public
- Regions: All regions

## addons.mozilla.org

Version 0.5.6 was submitted with an English description, the category Privacy & Security, MPL-2.0 and a short privacy
policy. The texts below are the reference for the listing and for later versions; the homepage and the privacy link
point to omnivau.lt since the website moved there (December 2026).

### Listing

| Field | Value |
|---|---|
| Summary | taken from the package (see top of this file) |
| Description | the variant with the manager lists (see [Description](#description)) |
| Categories | Privacy & Security |
| Tags | `password manager`, `privacy`, `security` |
| Support e-mail | optional, leave empty unless a public address exists |
| Support site | https://github.com/omni-vault/OmniVault/issues |
| Homepage | https://omnivau.lt |
| License | Mozilla Public License 2.0 |
| Platforms | Firefox desktop only (desktop `strict_min_version` 140.0; `gecko_android.strict_min_version` 142.0 is set only because `data_collection_permissions` needs it, leave Android unchecked on upload) |

### Privacy policy (AMO field)

AMO shows this text on its own page. It summarizes PRIVACY.md and links to the full version.

```
OmniVault Privacy Policy (summary)

There are no OmniVault servers. The OmniVault project does not receive, collect or store any of your data. No telemetry, analytics, advertising, tracking, crash reports or remote configuration.

Where your data goes: only to destinations you choose.
- The servers of the password manager accounts you add (Bitwarden or Vaultwarden, Passbolt, HashiCorp Vault/OpenBao, Psono): sign-in data and your vault in the encrypted form the server stores.
- Azure Blob Storage, only for attachments and file Sends of bitwarden.com / bitwarden.eu accounts (encrypted before upload).
- Have I Been Pwned, only when you run the breach check: the first 5 characters of each password's SHA-1 hash, never the password.
- Programs on your own computer (the optional OmniVault helper or KeePassXC), only if you install and register them.

Master passwords are never stored. Decrypted keys and sign-in tokens are kept only in the browser's session memory. Nothing is sold or shared with third parties.

Optional permissions (access to websites and self-hosted servers, Native Messaging, cookies for Passbolt) are requested only when you use the feature that needs them and can be withdrawn at any time in Firefox's add-on settings.

Full policy: https://omnivau.lt/privacy.html
```

### Data collection consent (manifest)

Firefox shows the data categories from `browser_specific_settings.gecko.data_collection_permissions` in `build.mjs`
at installation. They match the Chrome data types above:

| Firefox category | Chrome data type |
|---|---|
| `authenticationInfo` | Authentication information |
| `personallyIdentifyingInfo` | Personally identifiable information |
| `financialAndPaymentInfo` | Financial and payment information |

"Website content" has no counterpart that applies: Firefox's `websiteContent` covers content transmitted off the
device, and OmniVault sends page content only as part of a login the user saves (already `authenticationInfo`).

### Notes to reviewer

```
Build: the code is bundled with esbuild; the source archive (omnivault-<version>-source.zip) is attached to the version.
  Requirements: Node.js and npm.
  npm install
  npm run package
  The Firefox package is written to dist/packages/ and is byte-identical to the uploaded one (see SHA256SUMS).

Third-party code in vendor/ is built from the upstream sources at pinned commits; vendor/sources.json lists repository, commit and hashes. `npm run vendor:fetch` clones the sources and verifies the hashes, `npm run vendor:build` rebuilds the files (needs clang with the wasm32 target). See DEVELOPMENT.md.

The CSP contains 'wasm-unsafe-eval' only for the bundled Argon2 WebAssembly module. No remote code is loaded.

Optional permissions: <all_urls> host access is requested only for self-hosted servers the user adds, for inline autofill when the user turns it on, for Bitwarden attachments (*.blob.core.windows.net) and for the breach check (api.pwnedpasswords.com). nativeMessaging is requested only for local password manager accounts, cookies only for Passbolt two-factor sessions.
```

Then add the [test instructions](#test-instructions-for-reviewers).

## Keeping the texts in sync

Four places describe the same permissions and data flows:

1. `src/manifest.base.json` and the per-browser additions in `build.mjs` (permissions, host permissions,
   `data_collection_permissions`)
2. `PRIVACY.md` (the source of the privacy policy)
3. `privacy.html` in the [omni-vault.github.io](https://github.com/omni-vault/omni-vault.github.io) repository, which
   shows PRIVACY.md word for word with the same "Last updated" date
4. This file (permission table, data-usage answers, AMO privacy summary)

`test/store-listing.test.js` (part of `npm test`) checks 1 against 2 and 4: every permission and every origin the code
requests must have a row in the permission table above, the table must not list permissions the package no longer
asks for, and every Firefox data category must appear here and in PRIVACY.md. It cannot see the website: when
PRIVACY.md changes, update `privacy.html` in the same step. Also read the store texts again before every submission,
because the test checks names, not wording.

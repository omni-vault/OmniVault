# OmniVault

**One browser extension for all your password managers.**

OmniVault brings the entries from several password managers into a single interface in Chrome, Firefox and other
Chromium-based browsers. Search across all your accounts at once, copy and fill logins, sign in with passkeys, and
move entries between managers – without giving up the manager you already use.

**Website:** [omnivau.lt](https://omnivau.lt) · **Install:** [Chrome Web Store](https://chromewebstore.google.com/detail/omnivault/nkikoegklogmlgcecbmfcamcgjmpjkpi) ·
[Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/omnivault/)

> OmniVault is an independent open-source project. It is not affiliated with, endorsed by or sponsored by Bitwarden
> Inc., Passbolt S.A., Proton AG, AgileBits Inc. (1Password), LastPass US LP, Dashlane SAS or esaqa GmbH (Psono). All trademarks
> belong to their owners.

## Supported password managers

| Password manager | How OmniVault connects | Read | Write |
|---|---|:-:|:-:|
| **Bitwarden** (bitwarden.com, bitwarden.eu) | Directly; your vault is decrypted in the browser | ✅ | ✅ |
| **Vaultwarden** and self-hosted Bitwarden | Directly | ✅ | ✅ |
| **Passbolt** v4 and v5 (incl. sharing) | Directly; OpenPGP in the browser | ✅ | ✅ |
| **HashiCorp Vault / OpenBao** (KV secrets engine v2) | Directly over the HTTP API (token or userpass) | ✅ | ✅ |
| **Psono** (self-hosted or psono.pw) | Directly; end-to-end encryption in the browser | ✅ | ✅ (logins and notes) |
| **pass** (password-store) | Local helper → `pass` + GnuPG | ✅ | ✅ |
| **gopass** | Local helper → `gopass` + GnuPG | ✅ | ✅ |
| **1Password** | Local helper → official `op` CLI | ✅ | ✅ |
| **LastPass** | Local helper → official `lpass` CLI | ✅ | ✅ |
| **Dashlane** | Local helper → official `dcli` CLI | ✅ (logins, notes, identities and IDs; no cards) | – (the CLI is read-only) |
| **Proton Pass** | Local helper → official `pass-cli` | ✅ | ✅ |
| **KeePassXC** | KeePassXC's own browser integration (`keepassxc-proxy`) | ✅ | ✅ (logins) |
| **KeePass files, browser exports and others** | Import a KeePass database (`.kdbx`), a CSV, JSON or KeePass XML export, an encrypted Bitwarden export, a 1Password `.1pux` or a Proton Pass ZIP/PGP export into any account above | – | – |

Proton Pass support is on hold: Proton currently only offers its CLI on paid plans. It works once the CLI is enabled
for your account.

For a detailed, per-feature overview see [FEATURES.md](FEATURES.md).

### HashiCorp Vault / OpenBao

OmniVault reads and writes the KV secrets engine (version 2) of a HashiCorp Vault or OpenBao server. In the account
form you enter the server address, the KV mount (default `secret`), optionally a path prefix (only secrets below it
are shown) and a namespace (sent as `X-Vault-Namespace`), and choose how to sign in: with a token or with username
and password (`userpass` auth method). The token is kept in session memory only and renewed (`renew-self`) while
you use it.

How secrets map to entries:

| In Vault / OpenBao | In OmniVault |
|---|---|
| Path `web/github` (below mount and prefix) | Folder `web`, title `github` |
| Key `username` (or `login`, `user`) | Username |
| Key `password` | Password |
| Key `url` (or `uri`, `website`; several addresses separated by spaces or line breaks) | Website addresses |
| Key `notes` | Notes |
| Key `totp` (or `otp`; a secret or an `otpauth://` URI) | TOTP |
| Any other key | Hidden custom field |
| Secret without a `password` key | Secure note |

Key names are matched case-insensitively and written back as they were; new entries use the first name in each row.
Values that are not strings (numbers, lists) stay unchanged unless you edit them. The list is built recursively
with `LIST` on the metadata path (at most 2000 entries and 12 folder levels); secret values are read only when an
entry is opened, copied or filled. Edits use check-and-set, so a change made elsewhere in the meantime is reported
as a conflict instead of being overwritten. Deleting is a soft delete of the current version: the entry appears in
*Tools → Trash* and can be restored (`undelete`) or removed for good (all versions and metadata). Renaming or moving
writes the secret at the new path and soft-deletes the old one. Paths the token may not list or read are skipped
with a notice. The *Version history* of an entry shows, for each of its older versions, what it held where the next version
differs (username, password, websites, notes, TOTP, custom fields; secret values hidden until revealed); the versions
are read only when you open it (this needs the `read` capability on the entry's `metadata` path), and deleted or
destroyed versions are left out.

### Psono

OmniVault signs in to a Psono server (self-hosted or psono.pw) the way Psono's own clients do: the password never
leaves the browser – OmniVault derives the login key from it with scrypt, opens a session with a fresh key pair and
decrypts the account's keys locally (they are kept in session memory only). In the account form you enter the address
of the Psono API – usually ending in `/server`, e.g. `https://www.psono.pw/server`; if you enter the site address,
OmniVault tries `/server` itself – and your username (`name@example.org`). As second factor OmniVault answers an
authenticator app (TOTP), a YubiKey OTP or a Duo passcode; security keys are not supported yet. On first sign-in
OmniVault remembers the server's signing key and refuses to sign in if it changes. Locking an account ends its
session on the server.

OmniVault shows the default password datastore with its folders and shared folders (also those shared with you
read-only). Website and application passwords become logins, notes notes, TOTP entries and bookmarks logins without a
password; cards and identities are shown read-only, and other types (SSH and GPG keys, connections, …) show their values
as hidden custom fields. You can create logins and notes, edit website and application passwords and notes (values
OmniVault does not show, such as auto-submit or attachments, are kept), move them between folders of the datastore or
of one shared folder, create folders at the top level, delete entries into Psono's trash and restore them or remove
them for good. A change made elsewhere in the meantime is reported as a conflict instead of being overwritten.
Secrets are read during a sync, but passwords and other secret values are kept only when an entry is opened, copied
or filled. Not supported yet: attachments, password history, passkeys, sharing, API keys and accounts that sign in
via LDAP, SAML or OIDC.

## Features

**Everyday use**
- All accounts in one list, even several of the same manager, each with its own color tag
- Logins for the current website shown first; search by name, username, address, folder or account
- One-click copy of username, password and TOTP code (copying can be turned off completely); live TOTP codes in the
  detail view
- Fill logins with a click or a keyboard shortcut; optional OmniVault button inside login fields and a
  "Save login?" prompt – also in login and payment forms embedded from other sites (asks once per pair of sites)
- Create and edit logins, notes, cards and identities, custom fields and folders (as far as each manager supports them)
- Generator for passwords, passphrases (EFF wordlist), PINs and usernames (random word, plus address, catch-all
  address), with strength meter and a history of recently generated passwords
- Optionally copy the TOTP code right after filling a login; read a TOTP QR code from the current page into a login
- Sharing: Passbolt items and folders with people and groups (a shared folder passes the change on to the entries you own inside); Bitwarden / Vaultwarden items by moving them into an organization
  and its collections, and by changing the collections of organization items

**Passkeys**
- Create passkeys on websites and sign in with them, stored in your Bitwarden or Vaultwarden account in the same
  format the official Bitwarden apps use
- If OmniVault has no matching passkey, your browser's own passkey handling takes over
- In Chromium-based browsers also inside embedded frames of other sites, but only where the page allows WebAuthn
  for that frame (Permissions Policy); the dialog names both the frame and the page. In Firefox, requests from
  embedded frames go to the browser
- The PRF and largeBlob extensions are not offered: Bitwarden's passkey format has no place to keep them

**Tools across managers**
- Copy, move or mirror entries between accounts and providers
- Find duplicates within and across accounts, plus reused and weak passwords (checked locally only) and, if you
  allow it, passwords known from data breaches (Have I Been Pwned; only the first 5 characters of each password's
  SHA-1 hash are sent)
- Import exports from other managers (also encrypted Bitwarden exports, 1Password `.1pux`, Proton Pass ZIP and PGP); export to
  password-protected Bitwarden JSON (importable by Bitwarden and Vaultwarden), plain Bitwarden JSON or CSV
- Trash view for Bitwarden / Vaultwarden
- Attachments: download them; in Bitwarden / Vaultwarden also add and delete them (up to 30 MB per file)
- Bitwarden emergency access as a trusted contact (Bitwarden / Vaultwarden, *Tools → Emergency access*): see who
  granted you access, with its status and waiting period, request access and, once it is approved, view and copy
  that person's items – read only, never filled in, searched or exported. Inviting, confirming, approving and
  takeover stay in the Bitwarden apps.
- Bitwarden Send (Bitwarden / Vaultwarden): share text or a file (up to 30 MB) through an encrypted link with a
  deletion date, optional expiry, access limit and password; list, edit, copy the link, remove the password, delete.
  The key is part of the link, so the server never sees the content. File Sends on bitwarden.com need Premium

**Languages:** English, German, Spanish, French, Italian, Portuguese (Brazil), Simplified Chinese and Japanese.
OmniVault follows your browser language; you can change it under *Settings → Appearance → Language*.

## Installation

### From the browser's add-on store

- **Chrome, Edge, Brave and other Chromium browsers:** [OmniVault in the Chrome Web Store](https://chromewebstore.google.com/detail/omnivault/nkikoegklogmlgcecbmfcamcgjmpjkpi)
- **Firefox 140 or later (desktop):** [OmniVault on Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/omnivault/)

Your browser keeps OmniVault up to date. Then continue with [Add your accounts](#3-add-your-accounts).

### From source

To try the newest code or to check the build yourself, build OmniVault from source and load it into your browser.
The packages in the stores are built the same way (`npm run package`); the checksums of each release are on its
[GitHub release](https://github.com/omni-vault/OmniVault/releases).

### 1. Build

You need [Node.js](https://nodejs.org/) and git.

```bash
git clone https://github.com/omni-vault/OmniVault.git
cd OmniVault
npm ci
npm run build        # creates dist/chrome and dist/firefox
```

### 2. Load into your browser

- **Chrome, Edge, Brave and other Chromium browsers:** open `chrome://extensions`, turn on *Developer mode*, click
  *Load unpacked* and select the `dist/chrome` folder.
- **Firefox 140 or later:** open `about:debugging#/runtime/this-firefox`, click *Load Temporary Add-on…* and
  select `dist/firefox/manifest.json`. Temporary add-ons are removed when Firefox closes.

### 3. Add your accounts

Click the OmniVault icon, then *New* (the plus sign at the top right) → *Add account*, and pick your password manager.

- **Bitwarden, Vaultwarden, Passbolt, HashiCorp Vault / OpenBao, Psono:** sign in directly in OmniVault. For a self-hosted server, enter its address;
  your browser will ask once for permission to access it.
- **Ways to sign in to Bitwarden / Vaultwarden:** master password, with an authenticator app (TOTP), e-mail code,
  YubiKey OTP, Duo or – experimentally – a security key or passkey (FIDO2 / WebAuthn) as the second factor; with your
  organization's single sign-on (*Sign in with SSO* plus the organization identifier), followed by your master
  password; or with a personal API key. Duo and SSO open in a new tab; once you are done there, OmniVault closes the
  tab and the popup continues where it left off. For a security key, OmniVault opens your web vault in a tab and asks
  for the key in a small box of its own there (the server only accepts keys used on the web vault's own address); if
  that does not work for you, the API key does. Accounts that unlock without a master password (trusted devices,
  Key Connector) are not supported yet.
- **Passbolt with a second factor** (authenticator app or YubiKey): OmniVault stays signed in when the session is
  renewed, if you allow the optional "cookies" permission it asks for when you enter the code (https servers only;
  OmniVault reads and deletes only Passbolt's own session cookie, see [PRIVACY.md](PRIVACY.md)). Otherwise the code is
  asked for again after about 5 minutes – unless you tick *Remember the second factor for 30 days*, which also applies
  to the Passbolt web app in this browser.
- **pass, gopass, 1Password, LastPass, Dashlane, Proton Pass:** these need the local helper described below.
- **KeePassXC:** uses KeePassXC's own browser integration, see [KeePassXC](#keepassxc) below.

### Local helper for pass, gopass, 1Password, LastPass, Dashlane and Proton Pass

These managers have no open network API, but they do have official command-line tools. OmniVault talks to those tools
through a small local helper (Python 3.8+, standard library only). OmniVault never ships or replaces the official
tools – you install them and sign in yourself.

1. Install the official tool and sign in in your terminal, then check that it works:
   `pass ls`, `gopass ls`, `op whoami`, `lpass status`, `dcli status` or `pass-cli info`.
2. Get the helper: download `omnivault-helper-<version>.zip` from the
   [latest release](https://github.com/omni-vault/OmniVault/releases/latest) and unpack it, or use the `native/`
   folder of a clone. Then register it:

   ```bash
   cd omnivault-helper-<version>                   # or: cd native
   python3 install.py                              # OmniVault from the Chrome Web Store, and Firefox
   python3 install.py --chrome-id <EXTENSION-ID>   # additionally a build you loaded unpacked
   python3 install.py --firefox-only               # Firefox only
   python3 install.py --uninstall                  # remove everything again
   ```

   The ID of an unpacked build is shown on `chrome://extensions` (Developer mode must be on).

3. In OmniVault, add the account and click *Connect*. Your browser asks once for permission to communicate with
   native applications. For pass and gopass you can choose to *decrypt items only when opening, copying or
   filling*: the list then comes from the file names and the site from the path (e.g. `websites/github.com/ada`),
   see [native/README.md](native/README.md).
4. After updating OmniVault, run `install.py` again: it replaces the helper and tells you the old and the new version.

What the official tools allow through the helper:

- **Attachments** can be downloaded from 1Password, LastPass and Proton Pass (up to 30 MB per file). Uploading is
  not possible through these tools.
- **1Password:** cards and identities can be created and edited. `op` cannot write an identity's address (a new
  address is kept in the notes) and does not show passkeys; saving a login with a passkey through `op` removes the
  passkey, so edit such logins in the 1Password app.
- **Dashlane:** read-only, because the official `dcli` can only read. Install it from the
  [releases](https://github.com/Dashlane/dashlane-cli/releases) or with `brew install dashlane/tap/dashlane-cli`, sign in
  once with `dcli sync` and keep the master password saved (the default). Logins (with TOTP), secure notes and
  secrets are shown; the helper removes passwords and notes from the list and fetches an entry when you open it.
- **Password history:** LastPass's and Proton Pass's tools don't output it. For 1Password it is shown if `op`
  includes it in its output (not documented by 1Password; `native/selftest.py` tells you).

If a tool is installed in an unusual location, see [native/README.md](native/README.md) for environment
variables and troubleshooting.

### KeePassXC

KeePassXC doesn't need the OmniVault helper: OmniVault speaks KeePassXC's publicly documented browser protocol
through the `keepassxc-proxy` program that comes with KeePassXC. Messages are end-to-end encrypted between
OmniVault and KeePassXC.

1. In KeePassXC, open *Settings → Browser Integration* and enable it. Under *Advanced*, turn on
   *Allow keepassxc-proxy to list all entries*, otherwise OmniVault can't show your entries.
2. Register OmniVault with the proxy:

   ```bash
   cd native                                       # or the unpacked omnivault-helper-<version> folder
   python3 install.py --keepassxc                  # add --chrome-id <EXTENSION-ID> for an unpacked build
   ```

   The script finds `keepassxc-proxy` in the usual places; otherwise pass `--keepassxc-proxy <PATH>`. It doesn't
   touch KeePassXC's own configuration.
3. In OmniVault, add a KeePassXC account and click *Connect*. KeePassXC asks you to accept the connection and to
   give it a name. You can remove it later in KeePassXC under *Database → Database Settings → Browser Integration*.

Through this protocol OmniVault can list, fill, create, edit and delete logins, show the current TOTP code and create
groups. Notes, custom fields, TOTP secrets and moving entries are not available via KeePassXC's interface.

## Keyboard shortcuts

| Action | Default shortcut |
|---|---|
| Open OmniVault | `Alt+Shift+O` |
| Fill the matching login on the current page | `Ctrl+Shift+L` (macOS: `⌘+Shift+L`) |

Change them at `chrome://extensions/shortcuts`, or in Firefox under *Add-ons → gear menu → Manage Extension
Shortcuts*. You can also right-click any input field and choose *Fill with OmniVault* or *Insert strong password*.

## Security and privacy

What OmniVault stores and where it sends data is described in detail in the [privacy policy](PRIVACY.md).

- **No master passwords are stored.** Decrypted keys live only in the browser's session memory and are discarded
  when you lock OmniVault, after the inactivity timeout you choose, when your computer locks and when the browser
  closes.
- **PIN unlock (optional).** After an automatic lock you can unlock with a 4–12 digit PIN. The PIN only opens a
  sealed copy of your session that exists in memory; five wrong attempts discard it, and after a browser restart your
  master password is required again.
- **Unlock with your device (optional, Chrome and other Chromium browsers).** Instead of or next to the PIN, Windows
  Hello, Touch ID, your phone or a security key can reopen OmniVault after an automatic lock. OmniVault creates a
  passkey for itself (bound to the extension, no website can use it) and uses the authenticator's PRF extension: only
  after you verify yourself on the device does it return the secret from which the key for the sealed session copy is
  derived. Your device counts failed attempts. As with the PIN, this only works until the browser restarts, and it
  does not protect against malicious software that already runs in your browser profile. Firefox does not let
  extensions create passkeys for themselves, so the option is not offered there.
- **No telemetry, no OmniVault servers.** OmniVault talks only to your password manager's server or to its official
  local tool. Password checks, imports and exports happen entirely in your browser.
- **Filling only when you ask.** Websites never receive your entries on their own. OmniVault fills on a click and asks
  first if the page address doesn't match the entry. A login form embedded in a page (an iframe) only gets the logins
  of its own site, never those of the page around it; hidden or covered frames are never filled, and for a form of
  another site OmniVault asks once and shows where it filled.
- **Passkeys are site-bound.** A website only gets its own passkey back; private keys never reach the popup UI and
  leave the background only encrypted, on their way to your server.
- **No weak key derivation (Bitwarden, Vaultwarden).** The server sets how expensive guessing your master password is.
  OmniVault stops the sign-in before using the password if the server asks for less than 5,000 PBKDF2 iterations (or
  Argon2id below 2 iterations, 16 MiB, 1 lane). That blocks a manipulated server, but it is only a floor: Bitwarden's
  current default is 600,000 iterations, which you can set in the web vault.
  If a server asks for less than it did before for the same account, OmniVault stops and shows you both values.
- **Server pinning (Passbolt, Psono).** OmniVault remembers your Passbolt or Psono server's key on first sign-in and
  refuses to sign in if it changes. The keys of the people you share Passbolt entries with are remembered too: you
  confirm the fingerprint of a new recipient, and a changed key stops sharing and saving until you confirm it.
- **Asking again.** Entries marked "master password re-prompt" in Bitwarden ask for it before OmniVault shows, copies,
  fills or edits them (the entry's account then stays open for a minute). An export asks for the master password of
  every account in it, or for the PIN if an account has no password of its own.
- **Unencrypted connections.** A login stored for https is filled on an http page only after you confirm it, and
  OmniVault connects to a server over http only if you allow it for that server (except on your own computer).
- **Bitwarden's match rules count.** "Host", "Starts with", "Exact", "Regular expression" and "Never" work as in
  Bitwarden's own apps. On addresses without a domain (localhost, IP addresses) the port has to match as well.
- **Optional limits.** Settings → Security can ask for the master passwords again after 4 to 24 hours, whatever you
  do in between; Settings → On web pages can turn OmniVault off for certain websites.
- **Command-line tools get secrets via stdin,** never on the command line. One exception is editing entries in
  Proton Pass, whose CLI only accepts new values as arguments; see [native/README.md](native/README.md).
- **Established cryptography.** OmniVault uses WebCrypto, [OpenPGP.js](https://github.com/openpgpjs/openpgpjs),
  [argon2id](https://github.com/openpgpjs/argon2id), [@noble/ciphers](https://github.com/paulmillr/noble-ciphers),
  [@noble/hashes](https://github.com/paulmillr/noble-hashes) (scrypt) and [TweetNaCl.js](https://github.com/dchest/tweetnacl-js)
  instead of home-grown crypto, and contains no code from the official password manager clients.
- **Minimal permissions.** Access to self-hosted servers and to native applications is requested only when you
  add such an account. Access to Bitwarden's cloud file storage (Azure Blob Storage) is requested only when you
  first upload an attachment or create a file Send in a bitwarden.com or bitwarden.eu account. The cookies permission
  is requested only when you enter the second factor of a Passbolt account.

Found a security issue? Please report it privately via
[GitHub's security advisories](https://github.com/omni-vault/OmniVault/security/advisories/new) instead of a public
issue.

## Reproducing the release build

The packages uploaded to the browser stores are built from this repository without any changes. To reproduce them
(e.g. for an add-on review):

- Node.js 22 (tested with 22.22.0), npm, and esbuild 0.28.2 (pinned in `package.json`) on Linux, macOS or Windows.
- `npm ci`, then `npm run package`. This builds `dist/chrome` and `dist/firefox` and writes
  `omnivault-<version>-chrome.zip`, `omnivault-<version>-firefox.zip`, `omnivault-helper-<version>.zip` (the local
  helper) and `omnivault-<version>-source.zip` together with `SHA256SUMS` to `dist/packages/`. The archives are reproducible: the same sources give byte-identical files.
  In an unpacked source archive (no git repository) the same command builds only the browser packages, which can be
  compared with the uploaded ones.
- The only build step for OmniVault's own code is esbuild, which combines OmniVault's own files from `src/` into one file per entry point;
  nothing is minified, and source maps are included. The third-party libraries in `vendor/` (OpenPGP.js, argon2id,
  @noble/ciphers, TweetNaCl.js, the Argon2 reference implementation) are shipped as separate files, built from unmodified upstream sources. How they are built
  from those sources at pinned commits is described in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
  (`npm run vendor:fetch`, `npm run vendor:build`); `vendor/sources.json` pins every upstream commit, and the
  source archives of OpenPGP.js and argon2id are in `vendor/sources/`.

What changed in each version: [CHANGELOG.md](CHANGELOG.md).

## Feedback and contributing

Bug reports and feature requests are welcome in the
[issue tracker](https://github.com/omni-vault/OmniVault/issues). The interface translations were machine-generated, so
corrections from native speakers are especially appreciated.

Developer documentation – build scripts, tests, project layout and how translations work – is in
[DEVELOPMENT.md](DEVELOPMENT.md).

## License

OmniVault is licensed under the [Mozilla Public License 2.0](LICENSE). © The OmniVault contributors.

Third-party components and their licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Trademarks

Bitwarden is a registered trademark of Bitwarden Inc. Passbolt is a trademark of Passbolt S.A.
([passbolt.com](https://www.passbolt.com)). LastPass is a trademark of LastPass US LP. 1Password is a trademark of
AgileBits Inc. Dashlane is a trademark of Dashlane SAS. Proton and Proton Pass are trademarks of Proton AG. HashiCorp Vault is a trademark of HashiCorp.
OpenBao is a Linux Foundation project; its trademarks are held by LF Projects, LLC. Psono is a product of esaqa GmbH.
All other names are trademarks of their respective owners and are used only to describe compatibility. OmniVault is
not affiliated with, endorsed by or sponsored by any of them.

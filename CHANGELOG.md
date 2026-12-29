# Changelog

## Unreleased

### New
- **OmniVault is in the Chrome Web Store and on Firefox Add-ons.** The website moved to [omnivau.lt](https://omnivau.lt);
  the old address omni-vault.github.io forwards there. The README now starts with the store links; building from
  source is still described.
- **Local helper as its own download:** every release carries `omnivault-helper-<version>.zip` (the `native/` folder
  with the license), so you don't need a clone of the repository for pass, gopass, 1Password, LastPass, Dashlane,
  Proton Pass or KeePassXC. `npm run package` builds it.
- **`install.py` knows OmniVault's Chrome Web Store ID:** `python3 install.py` is enough for the store version;
  `--chrome-id` is only needed for a build you loaded unpacked (and is added to the store ID, not instead of it).

- **Connect with the desktop app** (Settings → Desktop app): both sides show a six-digit code that you compare and
  confirm once. After that the extension shows whether the app is locked, and can open and lock it. The app reports by
  itself when it is unlocked or locked. Everything between
  the two is end-to-end encrypted, and a program that only poses as the app is refused. The extension keeps working
  without the app.
- **Fill in logins from the desktop app:** *Login from app …* above the item list, the last entry of the list in a login
  field, and the keyboard shortcut or the context menu when no login in the extension fits. You choose and confirm the
  login in a window of the app, which shows the address and warns when it does not belong to the item. Until then the
  extension learns nothing about what the app holds. One-time codes and passkeys from the app are not part of this yet.

### Security
- **Entries with "master password re-prompt" ask for it** before OmniVault shows, copies, fills or edits them.
- **Bitwarden's match rules are honoured** ("Host", "Starts with", "Exact", "Regular expression", "Never"); addresses
  without a domain also compare the port, and an address whose stored checksum does not fit is left out.
- **Values in Bitwarden accounts must be authenticated.** Only very old accounts whose key has no authentication part
  can still hold values without it.
- **The list in login fields, the save prompt and the passkey dialog** only work in frames OmniVault opened itself, and
  only react to clicks while they are really visible.
- **Unencrypted connections:** filling an https login on an http page asks first, and so does connecting to a server
  over http; the address field explains why.
- **Export asks for the master password** of every exported account (or the PIN).
- **Locking clears more:** clipboard, typed logins waiting for "Save login?" and generated passwords go with the last
  account. New setting: ask for the master passwords at the latest after 4 to 24 hours.
- **Weaker key derivation than before** (Bitwarden) and **changed keys of Passbolt recipients** stop the action until you
  confirm them; the fingerprint of a new recipient is shown before sharing.
- **Copying to the clipboard can be turned off** (Settings → Security, off by default): no copy buttons, and neither the
  keyboard nor selecting text takes anything out of OmniVault.
- **Websites can be excluded** (Settings → On web pages), and a login without an address offers to store the current one.
- Stricter content security policy for all pages of the extension.
- Settings explain what they mean for your security right where you change them.
- **Bitwarden / Vaultwarden: lower limit for the key derivation.** The server tells OmniVault how much work goes into
  hashing the master password. OmniVault used to accept any value, so a compromised server could have asked for a
  single round and then guessed the password far more easily. Sign-in now stops before the password is used if the
  server asks for less than 5,000 PBKDF2 iterations, or for Argon2id less than 2 iterations, 16 MiB or 1 lane; values
  above Bitwarden's usual range are refused too. If your account is affected, raise its KDF settings in the web vault.

## 0.5.6 – 2026-11-23

### New
- **Psono** as a new password manager (self-hosted or psono.pw), connected directly like Bitwarden: OmniVault signs in
  the way Psono's own clients do (scrypt login key, session key pair, the account's keys decrypted only in the
  browser), with an authenticator app, YubiKey OTP or Duo passcode as second factor. It shows the default password
  datastore with its folders and shared folders, creates logins and notes, edits website and application passwords and
  notes (keeping values it does not show), moves entries within the datastore or one shared folder, creates folders,
  and deletes into Psono's trash with restore and permanent removal. The server's signing key is pinned on first
  sign-in; locking ends the session on the server. Cards, identities and other entry types are read-only;
  attachments, password history, passkeys and sharing are not supported yet. The host permission for the server is
  requested when you sign in.
- **Security key or passkey as Bitwarden's second factor (experimental):** accounts with FIDO2 / WebAuthn two-step
  login can now sign in without the API key. Bitwarden and Vaultwarden only accept a key used on the web vault's own
  address, so OmniVault opens your web vault in a tab and shows a small box of its own there; after a click, your
  browser asks the security key, the answer goes back to OmniVault, the tab closes and the popup continues (also after
  it was closed). Only on your server's address, only in that tab, no new permission. If it does not work for you,
  sign in with the API key as before.
- **Unlock with your device** (Settings → Security, Chrome and other Chromium browsers): after an automatic lock,
  Windows Hello, Touch ID, your phone or a security key reopens your accounts, next to or instead of the PIN. OmniVault
  creates a passkey for itself and derives the key for the sealed session copy from the device's PRF answer, which it
  only gives after you verify yourself. From the toolbar popup the confirmation runs in a small window of its own
  (the system dialog would close the popup), and the popup opens again afterwards. As with the PIN, only until the
  browser restarts. Not available in Firefox, which does not let extensions create passkeys for themselves.
- **Passphrases** in the generator: 3–20 words from the EFF Large Wordlist (7,776 words), your choice of separator,
  optional capital letters and a digit. The strength meter shows the real entropy (log2(7776) ≈ 12.9 bits per word).
- **Usernames** in the generator: a random word (optionally with a number), a plus address
  (`name+random@your-domain`, from your email address) or a catch-all address (`random@your-domain`). Everything is
  generated locally; no alias services are used. A new die next to the username in the editor uses these settings;
  right-click it to open the username generator. The password die now creates a passphrase if that is the kind you
  chose in the generator.
- **Copy the TOTP code after filling** (Settings → Security, off by default): after a login with a one-time code is
  filled in, its current code goes to the clipboard and is cleared after the usual delay; a short notice on the page
  says so. Works for the popup, the keyboard shortcut, the context menu and the button in login fields.
- **Scan a TOTP QR code on the page** (button next to the one-time code in the editor): OmniVault takes one screenshot
  of the visible part of the tab, finds the QR code, checks that it is a valid `otpauth://totp/…` code and takes it
  over, filling in an empty name and username from it. The screenshot is processed in the popup's memory only and is
  never stored or sent. It needs OmniVault to be opened from its toolbar button, keyboard shortcut or context menu
  (activeTab); no new permission.
- **Password-protected export** (Tools → Import/Export, now the default): a Bitwarden JSON file encrypted with an
  export password of your choice, in the format of Bitwarden's own password-protected export, so Bitwarden,
  Vaultwarden and OmniVault can import it. You enter the password twice and see its strength; Argon2id (64 MiB) or
  PBKDF2-SHA256 (600,000 iterations). The unencrypted JSON and CSV exports are still there.
- **Import of encrypted exports and archives**: password-protected Bitwarden exports (asking for the password and
  saying clearly when it is wrong), Bitwarden exports encrypted with the account key (only into the unlocked Bitwarden
  account they came from), 1Password `.1pux` archives (logins, notes, cards, identities, custom fields, one-time codes,
  tags; attachments are uploaded when the target account can store them, otherwise counted in the report), Proton Pass
  ZIP exports and PGP-encrypted Proton Pass exports (passphrase), and Bitwarden ZIP exports. Archives are unpacked in
  memory only, with limits against ZIP bombs; ZIP64 and password-protected ZIP files are refused with a message.

- **Version history for HashiCorp Vault / OpenBao**: entries with older versions show "Version history" in the
  detail view. Only when you open it does OmniVault read the version list and the older versions (at most 20);
  each one lists what it held where the next version differs – username, password, websites, notes, TOTP and custom
  fields, with the date it was replaced. Passwords, TOTP secrets and custom fields stay hidden until you reveal them
  and can be copied; a field that did not exist yet is shown as "(not set)". Deleted and destroyed versions are
  skipped, and nothing is kept once you leave the entry. Needs the `read` capability on the entry's `metadata` path.
- **pass and gopass: decrypt entries only when needed** (new account setting "Decrypt items", default unchanged):
  with "Only when opening, copying or filling" the list is built from the file names without running gpg, and an
  entry is decrypted when you open it, copy a value, fill it in or a tool needs it – one confirmation instead of one
  per entry with a key on a security key or smartcard. "Matching this page", the keyboard shortcut and the list in
  the login field use the site in the path (`web/github.com`, `websites/github.com/ada` with ada as the user name);
  these hints are never written into the files. Entries whose site is only inside the file are matched once they have
  been opened. Needs the updated host: run `native/install.py` again; OmniVault says so if the installed host is
  older, and `install.py` now prints which host version it replaces.
- **Dashlane: identities and IDs** (passport, ID card, driver's licence, social security and tax number) are read
  with `dcli id` (Dashlane CLI 6.2642.0 or later) and shown as identities, read only. The list holds only the type
  and the holder's name; numbers and dates are read when you open the entry. Payment cards cannot be read: `dcli`
  has no command for them.

### Improvements
- **Export of SSH keys**: SSH key items are now part of the Bitwarden JSON export (type 5), and importing them keeps
  the keys in hidden fields of a note.
- **Passbolt with a second factor stays signed in.** Until now, a Passbolt account with TOTP or YubiKey asked for the
  code again whenever its access token expired (after about 5 minutes by default). Now OmniVault renews the session
  through Passbolt's refresh endpoint, which keeps the confirmation. Passbolt hands out the next refresh token only as
  a cookie, so OmniVault asks for the optional "cookies" permission when you enter the code: it reads only Passbolt's
  `refresh_token` cookie of that server, keeps the value in memory and deletes the cookie right away. All requests of
  an account wait while its token is renewed, so the old token is never sent again (Passbolt would void the
  confirmation), and a refresh token is never used twice (Passbolt would e-mail a security warning). This needs an
  https server; without the permission or on an http server, the code is asked for again as before.
- **"Remember the second factor for 30 days"** (Passbolt, when you enter the code): Passbolt's own option; the code is
  then not asked for in this browser for 30 days – this also applies to the Passbolt web app. No new permission.
- **Filling in embedded frames**: login forms embedded in a page (for example a bank's or a partner's sign-in in an
  iframe) and card forms of payment providers can now be filled – with a click, the keyboard shortcut, the context
  menu and the OmniVault button in the field. A login only goes into a frame whose own website matches it, never
  because the page around it does; hidden, tiny or covered frames are never filled. For a form of another site than
  the page, OmniVault asks once per pair of sites (Settings → On websites lets you forget these answers), and every
  fill into an embedded form shows a short note in the page naming its site. "For this site" in the list now also
  shows the logins of embedded login forms, marked as such, and "Save login?" works in embedded forms. No new
  permissions; forms embedded from other sites need the existing access to websites.

## 0.5.5 – 2026-10-26

### Improvements
- **Argon2 no longer blocks OmniVault**: unlocking an account with a high Argon2 memory setting (up to 1 GiB), unlocking
  with a PIN and opening a KeePass database now compute the key in a separate worker. Other accounts, the popup and
  the "Decrypting …" indicator keep responding meanwhile, and the memory is released as soon as the key is derived.

### Bitwarden and Vaultwarden
- **Emergency access as a trusted contact** (Tools → Emergency access): see who granted you emergency access, with
  status and waiting period, request access and, once approved, view and copy their items. Read only: these items
  are never filled in, searched or exported and are forgotten when you lock. Inviting, confirming and takeover stay
  in the Bitwarden apps.

### Fixes
- **Passbolt stayed signed in for only about 10 minutes**: Passbolt's access tokens last 5 minutes, and the second
  renewal reused a refresh token that Passbolt only accepts once (Passbolt treats this as an attack and notifies the
  user and the administrators). OmniVault now gets a new token by signing in again with the key that is already
  unlocked, and no longer keeps a refresh token.
- **Self-hosted servers on a non-standard port in Firefox**: Firefox ignores permissions that include a port, so
  requests to e.g. `https://vault.example.org:8443` were blocked. OmniVault now asks for the host without the port.
- Going back from an item opened in Tools (or reopening the popup) now returns to the tab you were on instead of the
  first one.

## 0.5.4 – 2026-10-26

### New password managers
- **KeePassXC** through KeePassXC's own browser integration (`keepassxc-proxy`): list, fill, TOTP, create, edit and
  delete logins, create groups.
- **HashiCorp Vault / OpenBao** (KV v2), directly from the extension: token or username/password sign-in, conflict
  detection, trash with restore.
- **gopass** through the local helper; mounted stores appear as folders.
- **Dashlane** (read only) through the official `dcli` command-line tool.

### Bitwarden and Vaultwarden
- Sign in with **Duo** as the second factor and with your organization's **single sign-on (SSO)**, followed by your
  master password. Accounts that unlock without a master password get a clear message.
- **Bitwarden Send**: create, edit, copy the link of and delete text and file Sends (Tools → Send).
- **Attachments**: add and delete files.
- **Organizations**: move personal items into an organization and change an item's collections.
- Accounts that use Bitwarden's new encryption format (not yet enabled by Bitwarden) can be read.

### Other password managers
- 1Password: create and edit cards and identities.
- 1Password, LastPass, Proton Pass: download attachments.
- 1Password, LastPass, Proton Pass: a change made elsewhere in the meantime is no longer overwritten.
- Passbolt: share folders, including their subfolders and items.

### Everyone
- **Import KeePass databases (`.kdbx`)** directly: KDBX 3.1 and 4.x, password and/or key file. KeePass XML imports
  now keep custom fields as fields.
- **Password check against data breaches** (Have I Been Pwned), only after you allow it; only the first 5 characters
  of each password's hash are sent.
- **Passkeys in embedded frames** (Chrome) when the page explicitly allows it; the dialog names both sites.
- Automatic sync now actually runs at the chosen interval (it was postponed every time the background restarted).
- Mirror rules no longer store item contents to compare versions, only a hash (before, pass passwords could end up
  in the browser's local storage).
- After unlocking an account with a very high Argon2 memory setting, that memory is now released again.
- Tool tabs no longer break words across lines in some languages; Japanese and Chinese use one term for items.

### Firefox
- Firefox **140 or later** is required. At installation Firefox asks you to agree to the transfer of sign-in data,
  personal information (identities) and payment information (cards) to the servers you add.
- Final add-on ID `omnivault@royaltysoft.works`. If you use the local helper with Firefox, run `install.py` again.
- Fixed an error in the popup when it closed while Firefox moved the focus.

### Privacy and releases
- Privacy policy: [PRIVACY.md](PRIVACY.md).
- Release packages are built reproducibly with `npm run package`.

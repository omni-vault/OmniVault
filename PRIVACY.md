# OmniVault Privacy Policy

*Last updated: December 29, 2026*

OmniVault shows the entries of the password managers you connect in one interface. This policy explains what data
OmniVault handles, where it is kept and where it is sent. It applies to the OmniVault extension for Chrome, Firefox and
other Chromium-based browsers, to the optional local helper in the [`native/`](native/) folder of this repository, and to
the [OmniVault desktop app](https://github.com/omni-vault/OmniVault-Desktop).

The extension and the app are separate programs. The section [Desktop app](#desktop-app) describes the app. The other
sections about data, storage, websites and permissions describe the extension and its helper.

## In short

- **There are no OmniVault servers.** The OmniVault project does not receive, collect or store any of your data.
- **No telemetry, no analytics, no advertising, no tracking,** no crash reports and no remote configuration.
- OmniVault sends your data **only to the password manager servers you add yourself** and to **programs on your own
  computer** that you install and register yourself.
- Nothing is sold or shared with third parties.
- Master passwords are never stored. Decrypted keys and sign-in tokens are kept only in the browser's session memory.
- The desktop app also keeps them in memory only, unless you turn on Windows Hello *Also after a restart*. It keeps
  offline copies of Bitwarden accounts on your disk, with the contents of the entries encrypted.
- Firefox asks you at installation to agree to the transfer of **authentication information, personal information
  (identities) and payment information (cards)**. These are the categories OmniVault sends – encrypted where the
  password manager encrypts them – to the servers you add; nothing goes to the OmniVault project.

## Where your data goes

OmniVault only talks to the following destinations. All of them are chosen by you.

| Destination | When | What is sent |
|---|---|---|
| The **Bitwarden-compatible server** of an account you add: `bitwarden.com` or `bitwarden.eu` (`api.` and `identity.` subdomains) or the address of your self-hosted server (e.g. Vaultwarden) | When you sign in, unlock, sync, edit, share or delete entries and attachments | Your e-mail address, a hash derived from your master password (never the password itself), two-factor codes you enter (or your security key's signed answer), a random device identifier created by OmniVault, the browser type (`chrome` or `firefox`), sign-in tokens, and your vault data in the end-to-end encrypted form the server stores |
| **Duo** and your **organization's sign-in page** (SSO identity provider), in a browser tab | Only if your Bitwarden-compatible account uses Duo as its second factor, or you chose "Sign in with SSO" | OmniVault opens the address your Bitwarden server names (Duo, or the server's SSO page for the organization identifier you entered) in an ordinary tab. You sign in there as on any website; OmniVault sends nothing to these pages itself. When the tab comes back to your server's web vault page, OmniVault reads the one-time code from that address and closes the tab |
| **Azure Blob Storage** (`*.blob.core.windows.net`) | Only when you download or add an attachment, or create a file Send, in a `bitwarden.com` or `bitwarden.eu` account | The attachment or Send file, encrypted in the browser before upload, sent to the signed address your Bitwarden server hands out. This is where Bitwarden's cloud keeps attachments |
| The **Passbolt server** of an account you add | When you sign in, sync, edit, share or delete entries | Your user ID, the answers to the server's sign-in challenge, two-factor codes you enter, sign-in tokens and cookies set by your Passbolt server, and your entries encrypted with OpenPGP. Your private key and its passphrase never leave the browser |
| The **HashiCorp Vault or OpenBao server** of an account you add (only the address you enter) | When you sign in, sync, open, edit, delete or restore entries | Your token, or your username and password for the `userpass` sign-in (which returns a token); the namespace you entered; requests to list, read, write, delete and restore secrets below the mount and path you configured (when you open an entry's version history, also its version list and older versions, which are shown only in that view and not kept), and the secret values you save. The token is renewed with the server while you use the account |
| The **Psono server** of an account you add (only the address you enter) | When you sign in, sync, open, edit, delete or restore entries, and when you lock the account (to end the session) | Your username, a login key derived from your password with scrypt (never the password itself), two-factor codes you enter, a random device identifier created by OmniVault and the device name "OmniVault", the time of each request (Psono's protection against replayed requests), a session public key and sign-in token, and your entries and folders in the end-to-end encrypted form the server stores. Requests and answers are additionally encrypted with the session key |
| The **OmniVault local helper** on your computer (Native Messaging host `org.omnivault.host`) | Only if you install it and add a pass, gopass, 1Password, LastPass, Dashlane or Proton Pass account | Requests to list, read, create, change or delete entries. The helper passes them to the official command-line tool of that password manager (`pass`, `gopass`, `op`, `lpass`, `dcli`, `pass-cli`), which you installed and signed in to yourself. Those tools talk to their own services under their own privacy policies. The helper itself makes no network connections and writes no logs |
| **Have I Been Pwned** (`api.pwnedpasswords.com`) | Only when you check passwords against data breaches (Tools → Check) and have allowed access to this address | For each password, the first 5 characters of its SHA-1 hash (k-anonymity); the answer, padded with fake entries, is compared in your browser. No passwords, usernames or websites |
| **KeePassXC** on your computer (through `keepassxc-proxy`, registered as `org.omnivault.keepassxc`) | Only if you add a KeePassXC account | Requests in KeePassXC's browser-integration protocol, end-to-end encrypted between OmniVault and KeePassXC. KeePassXC asks you to approve the connection |
| The **OmniVault desktop app** on your computer (Native Messaging host `org.omnivault.desktop`) | Only if you connect the two (Settings → Desktop app), then while OmniVault's window or its settings are open, and when you ask for a login from the app | The name of the browser when you connect, then the question whether the app is locked and the requests to lock it or to show its window. While the window or the settings are open, the connection stays open so that the app can report a change. When you ask for a login: the address of the page and, if the form is embedded, the address of the form; the app answers with the user name and password you confirm there, which OmniVault fills in and does not store. None of OmniVault's own entries or passwords are sent. Except for the request to show the window, this is end-to-end encrypted between OmniVault and the app |

**Bitwarden Send.** When you create or edit a Send (Tools → Send), OmniVault encrypts its name, text, notes, file
name and file in the browser with a new key of its own and sends only the encrypted form to your Bitwarden-compatible
server, together with the options you chose (dates, access limit, disabled, hide e-mail) and, if you set a password,
a hash of it. That key is part of the Send link, so **anyone who has the link can read the Send** (with the password,
if one is set); the server cannot. OmniVault puts the link on the clipboard only when you copy it and does not send
it anywhere else.

**Bitwarden emergency access.** If someone made you their emergency contact in Bitwarden, *Tools → Emergency
access* asks your Bitwarden-compatible server for that list and, when you request access, tells the server so (the
server then informs that person). After approval OmniVault fetches their items from the same server and decrypts them
in the browser. They are kept only in the memory of OmniVault's background page – not in any browser storage – for at
most ten minutes and are deleted when you lock the account; they are never filled into websites or exported.

Bitwarden, Passbolt and the other services process the data they receive according to their own privacy policies.
OmniVault does not change what those services store; it acts like their own clients.

OmniVault does not contact any other server. In particular it does not load icons or favicons from the internet,
does not check for updates itself (your browser updates extensions) and does not send any data when it is installed
or removed.

## What is stored in your browser

OmniVault uses the extension storage of your browser. Nothing is stored anywhere else.

### Local storage (kept until you remove it or uninstall OmniVault)

- **Account settings:** the name, color and short code you give each account, the server address, your e-mail
  address or user ID, the random device identifier for Bitwarden-compatible and Psono servers, the fingerprint of your
  Passbolt server's key and the signing key of your Psono server (to detect if they change), and the connection ID and public identification key that KeePassXC
  assigns to OmniVault.
- **Desktop app:** if you connected it, the connection ID and the shared key, in a form that scripts can use but not
  read. *Disconnect* in the settings deletes both.
- **Passbolt private key:** the private key you load from your Passbolt recovery kit, in the passphrase-protected
  form it comes in. The passphrase is never stored.
- **Bitwarden-compatible accounts:** the key derivation settings your server used last (to notice if they get weaker),
  and, if you allowed an unencrypted connection, the address you allowed it for.
- **Passbolt recipients:** the user IDs and key fingerprints of people you share entries with (to notice if a key
  changes). Removing the account deletes them.
- **Your settings,** such as the auto-lock time, clipboard clearing time, websites where OmniVault stays off, language, generator options (including the
  email address or domain you enter for generated usernames) and which website features you turned on.
- **PIN unlock (if you turn it on):** a key pair whose private part is encrypted with a key derived from your PIN
  (Argon2id). The PIN itself is not stored.
- **Device unlock (if you turn it on, Chromium browsers):** the ID of the passkey OmniVault created for itself on your
  device, the transports your device reported (such as "internal" or "usb"), a random salt, and a key pair whose
  private part is encrypted with a key derived from your device's answer for that salt. Your device's answer, your
  fingerprint or face and the passkey's private key never reach OmniVault; the passkey stays on your device (or in the
  password manager of your operating system, which may sync it). Removing device unlock deletes these values and asks
  the browser to tell your device's password manager that the passkey is no longer used.
- **Passkey site index:** salted SHA-256 hashes of the websites for which your accounts hold passkeys, so OmniVault
  can tell that a locked account may have a passkey for the current site. The website addresses themselves are not
  stored.
- **Favorites** for accounts whose password manager has no favorites of its own (entry IDs only).
- **Mirror rules** you create between accounts, the IDs of the entries they copied, a revision date or a hash of each
  copied entry, and the result of the last run (counts and error messages, which can include entry names).
- **Websites where you chose "never save"** for the "Save login?" prompt (host names).
- **Passbolt token renewal:** while a renewal is under way, the address of that Passbolt server (no token), so that a
  renewal cut off by a crash can be cleaned up at the next browser start (see "Permissions").
- **Embedded forms you allowed:** pairs of website addresses (the page and a login or payment form of another site
  embedded in it) for which you confirmed filling. Settings → On websites → "Forget" deletes them.

### Session storage (in memory only, cleared when the browser closes)

- Decrypted vault keys and sign-in tokens of unlocked accounts (for HashiCorp Vault / OpenBao: the token; for Psono:
  the session token and key, and the account's decrypted private and secret keys) (and, if you sign in to a Bitwarden-compatible server
  with a personal API key, that key). They are deleted when you lock an account, when OmniVault locks itself after
  the inactivity time you set, when your computer's screen locks (if enabled) and when the browser closes.
- For Passbolt accounts with a second factor: the refresh token Passbolt issued for the session (see "Permissions"
  below). It goes when the account locks.
- For each unlocked account, a salted hash of the password you unlocked it with (PBKDF2, 600,000 iterations), so that
  OmniVault can ask for it again before an export or a protected entry without contacting the server. It goes when the
  account locks (with PIN or device unlock it is sealed together with the sessions).
- After filling in a login from the desktop app: a salted SHA-256 hash of it for that tab, so that OmniVault does not
  offer to save it.
- If PIN unlock is on: the locked sessions, sealed with the PIN key pair, and the count of wrong PIN attempts.
  Five wrong attempts delete them.
- If device unlock is on: the locked sessions, sealed with the device key pair; and, while the device window is open,
  its window number and where to continue afterwards.
- The last ten passwords, passphrases or PINs created with the generator, so you can look them up again (generated
  usernames are not kept). They are deleted when all accounts are locked.
- A login you just submitted on a website, for up to three minutes, while the "Save login?" prompt is offered. Closing the
  tab or locking all accounts deletes it earlier.
- For each tab, the frame in which you last opened the list of the OmniVault button (frame number and the address of
  its website), so that filling goes into that frame.
- While a Bitwarden-compatible sign-in waits in a tab (Duo, security key or SSO), for up to ten minutes: the step
  reached, the tab's number and the address it should return to (for a security key: the web vault's address, the
  server's challenge and a random one-time value that ties the answer to this sign-in), and what the next step needs –
  after Duo or the security key the key derived from your master password, after SSO the sign-in tokens. Locking the
  account or finishing the sign-in deletes it.
- While a Psono sign-in waits for the second factor, for up to ten minutes: the half-open session (token, session key,
  device identifier) and the account's keys decrypted with your password, so that the code completes the sign-in.
  Locking the account or finishing the sign-in deletes it.
- Short-lived technical state, such as open passkey requests and when the clipboard is due to be cleared.

Your decrypted entries are kept only in the memory of the extension's background process while an account is
unlocked. They are not written to disk by OmniVault. For pass and gopass accounts set to decrypt items only when
needed, the helper lists only the file names, and an entry's content is decrypted (and then kept in that memory until
the next sync or lock) only when you open, copy or fill it, or a tool you start needs it.

## Websites

- OmniVault does not read the websites you visit unless you allow it. Filling from the popup, the keyboard shortcut
  or the context menu only works on the page you are on, and only after you act. To find the form, OmniVault looks at
  the page and the frames embedded in it that it may access (forms, the address of each frame, and whether a frame is
  visible); this stays in the browser. Without access to websites it only reaches the page's own address, not forms
  embedded from other sites.
- If you turn on the OmniVault button in login fields, the "Save login?" prompt or passkeys, OmniVault asks for
  access to websites. With that access it adds a small script to pages and the frames embedded in them that looks for login forms, shows the
  OmniVault button, offers to save a login you submit (the user name and password stay in the browser and are only
  saved to the account you pick), and answers passkey requests of the page (and, in Chromium-based browsers, of
  frames embedded in it that the page allows to use passkeys; to check that permission, OmniVault looks at the
  frame's permissions policy and the addresses of the pages around it). The address of the page is used to find
  matching entries. Nothing from the page is sent anywhere unless you save it to one of your accounts.
- OmniVault fills a login only into the website it belongs to and asks first if the address does not match. A login
  form embedded in a page counts as part of its own website, not of the page around it.

## Clipboard

When you copy a user name, password or code, OmniVault puts it on your system clipboard and clears the clipboard
again after the time you set (30 seconds by default; you can turn this off), and at once when all accounts are locked. If you turn on "Copy the verification
code (TOTP) after filling in a login", OmniVault also puts the current one-time code of a login on the clipboard right
after filling it in, and clears it in the same way. With "Turn off copying to the clipboard", OmniVault puts nothing
on the clipboard at all. OmniVault never reads your clipboard.

## Screenshots of the current page

When you click "Scan QR code on the page" in the editor, OmniVault takes one screenshot of the visible part of the
current tab to find a QR code for one-time codes. This happens only on that click. The screenshot is analyzed inside
OmniVault's window, in memory, and discarded right away; it is never stored, never sent anywhere, and nothing but
the `otpauth://` code it contains is used. The browser allows this only for the tab you opened OmniVault on (or,
if you granted it, with access to all websites).

## Files

Exports, downloaded attachments and imported files are handled entirely in your browser. An export or attachment is
saved only where you choose; an import file is read only when you select it.
An import file – including ZIP archives, PGP-encrypted and password-protected exports – is unpacked and decrypted
in the browser's memory only and never written anywhere else; its password is used once and not stored. The export
password of a password-protected export is not stored either. An account-restricted Bitwarden export is decrypted
with the key of the Bitwarden account you choose as the target; for an organization's export OmniVault asks your
Bitwarden server for your organization keys, as it does when syncing. Attachments from a 1Password export are
uploaded, encrypted like any other attachment, only to the account you import into.

## Permissions

OmniVault asks for the browser permissions it needs to work. Access to websites, to self-hosted servers, to
Bitwarden's cloud file storage, to programs on your computer (Native Messaging) and to cookies (Passbolt) is optional and requested only
when you use a feature that needs it. You can withdraw these permissions at any time in your browser's extension
settings.

**Cookies (optional, Passbolt with a second factor).** When you enter the code of a Passbolt account on a server with
https, OmniVault asks for the "cookies" permission. Passbolt hands out the token for renewing the session only as a
cookie (`refresh_token`) of your Passbolt server. Right after each renewal OmniVault reads exactly this cookie of that
server, keeps its value in memory with the session (cleared when the account locks or the browser closes) and
deletes the cookie from the browser. If a renewal was cut off, OmniVault takes the token from that cookie the next
time, or deletes it at the next browser start. If Passbolt's own web app or extension had a `refresh_token` cookie in
your browser, OmniVault puts it back unchanged after the renewal. OmniVault reads, changes and sends no other cookies,
and the value never leaves your browser except to your Passbolt server. Note that browsers grant this permission for
every site OmniVault may access (your servers, and websites if you allowed access to them); OmniVault uses it only for
the Passbolt cookie described here. Without the permission, OmniVault asks for the code again when the session
expires. You can withdraw it at any time in the browser's extension settings.

**Passbolt's "remember for 30 days".** If you tick it when entering the code, Passbolt stores its confirmation cookie
for 30 days in your browser; Passbolt's web app in the same browser uses it too.

For Duo and SSO sign-ins OmniVault watches only the tab it opened itself, and only to see when it arrives back at your
server's address – which it may access anyway for that account. No further permission is needed or requested.

For a security key as second factor (experimental), OmniVault opens your server's web vault (for bitwarden.com and
bitwarden.eu: `vault.bitwarden.com` / `vault.bitwarden.eu`) in a tab and shows a small
box of its own on that page (only on your server's address, only in that tab). After you click it, your browser asks
your security key or passkey to sign the server's challenge; the signed answer (which contains no secret and only
works for this one sign-in) goes to OmniVault's background and from there to your server, nowhere else. It uses the
access to your server that the account already has; no further permission is needed or requested.

## Desktop app

The app follows the same principles: no OmniVault servers, no telemetry, no advertising, no crash reports. It talks to
the password managers you add, to programs on your computer and, only if you start the check, to Have I Been Pwned. If you
let it look for updates, it also asks GitHub.

### Where the app sends data

| Destination | When | What is sent |
|---|---|---|
| The **Bitwarden-compatible server** of an account you add | When you sign in, sync (every 10 minutes unless you change it), edit, share or delete entries and attachments, and when you use Sends or emergency access | The same as from the extension, but with the client type `desktop`, your operating system (Windows, macOS or Linux) as the device type, the device name "OmniVault Desktop" and a random device identifier of its own |
| **Duo** and your **organization's sign-in page** (SSO) | Only if your account uses them | Duo opens in a window of its own, which has no access to the app and keeps no cookies. The SSO page opens in your browser, and the answer comes back to the app on a port of your own computer |
| **Azure Blob Storage** (`*.blob.core.windows.net`) | Only for attachments and file Sends of a `bitwarden.com` or `bitwarden.eu` account | The encrypted file |
| The **Passbolt, HashiCorp Vault, OpenBao or Psono server** of an account you add | When you sign in, sync, open, edit, share or delete entries | The same kinds of data as from the extension. Private keys, passphrases and Psono passwords are not sent |
| **Programs on your computer** (`gpg`, `git`, `op`, `lpass`, `dcli`) | Only if you add a pass, gopass, 1Password, LastPass or Dashlane account | Requests to list, read, create, change or delete entries. The programs talk to their own services under their own privacy policies. For a password store under git, the app records changes locally and pushes nothing |
| **Have I Been Pwned** (`api.pwnedpasswords.com`) | Only when you start the check for known breaches | For each password, the first 5 characters of its SHA-1 hash, and the program name "OmniVault-Desktop". No passwords, usernames or websites |
| **GitHub** (`github.com` and its file servers under `*.githubusercontent.com`) | Only if you let the app look for updates: shortly after each start, then once a day, or every hour after a failed attempt. Also when you click *Check now* or install an update | The program name "OmniVault-Desktop". When a new version is loaded, the name of its file shows the version and whether it is for Windows or Linux. No identifier and nothing about your accounts |
| The **OmniVault extension** in a browser you connected | When the extension asks | Whether the app is locked, and the app's version. After you confirm it in a window of the app: the user name and password of one login. Until the app is locked, the same address then gets the same login without another question |

Every server you connect to sees your IP address, as with any connection.

**Updates:** at the first start the app asks how it should be updated. Nothing is preselected, and before you answer it does
not contact GitHub for updates. *Automatically in the background* also loads new versions by itself; *Only tell me* loads one
after you click. With *Do not look for updates* the app asks GitHub only when you click *Check now*. You can change this in the
settings.

KeePass files are opened on your computer and sent nowhere. Before the first change after opening a file, the app keeps the
previous version next to it, with `.bak` at the end of the name and encrypted like the file itself. If the file is in a folder that another program
synchronizes, that program handles it under its own terms.

The app shows its window with a component of your operating system: WebKitGTK on Linux and Microsoft Edge WebView2 on
Windows. Microsoft describes in
[Data and privacy in WebView2](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/data-privacy) which data
that component may collect. OmniVault has no part in this.

### What the app stores on your computer

The app keeps its files in `%APPDATA%\OmniVault` (Windows) or `~/.config/omnivault` (Linux):

- **Accounts:** kind, name, color, server address, your e-mail address or user name, and what is needed to find the account
  again, such as the path of a file, key file or program, an organization identifier for SSO, the client ID of an API key,
  and the server key of a Passbolt or Psono account. No passwords and no private keys.
- **Offline copies** of Bitwarden-compatible accounts, so that you can read them without a connection. The contents of the
  entries are encrypted as on the server, and your master password opens them. Your e-mail address, the name in your
  profile, the names of your organizations, IDs and dates are readable in these files. In the settings you can have copies
  deleted that were not renewed for some days; removing the account deletes its copy.
- **Protected settings**, encrypted and signed in the file `private.json`: your security settings, such as the auto-lock time,
  clearing the clipboard and the check for known breaches, the server addresses you confirmed, the accounts each connected
  browser may use, and the next three points.
- **Answers to security questions** (protected): servers you allowed without encryption, key derivation settings, paths and
  checksums of external programs, and the IDs and key fingerprints of people you share Passbolt entries with.
- **Mirror rules** (protected): accounts, folders and IDs of copied entries, a revision date or hash of each, and the result
  of the last run, which can include entry names in error messages.
- **Auto-type** (protected): the paths of programs you confirmed, with a hash of the entry's ID.
- **One entry in the keychain of your system** (Windows Credential Manager, or the keyring on Linux), named "OmniVault
  settings": a key that can read the protected settings but not sign them. The key that signs is encrypted with the keys of
  your Bitwarden-compatible accounts. If you have no such account, the keychain holds the signing key. If there is no usable
  keychain either, the protected settings are not encrypted, and the app says so in its settings.
- **Other settings**, readable because the app needs them before you unlock it: language, keyboard shortcut, whether closing
  the window quits the app, when offline copies are deleted, a random device identifier, and favorites for accounts whose
  password manager has none (entry IDs only).
- **Updates:** your choice, the time of the last successful check, the newest version seen, and a loaded update until it is
  installed.
- **Connected browsers:** a name, the times of connecting and of last use, and the key of the connection,
  encrypted with the keys of your Bitwarden-compatible accounts. To let browsers find the app, a small file with the app's
  path is registered with each browser you set up.
- **PIN (if you set one):** a key pair whose private part is encrypted with a key derived from the PIN. The PIN is not stored.
- **Windows Hello (if you set it up):** a key pair whose private part is encrypted with a key that only Windows Hello can
  produce. The key of Windows Hello itself stays in Windows, in the TPM security chip where Windows uses one. Your face, your
  fingerprint and your Windows Hello PIN never reach OmniVault.
- **Windows Hello also after a restart (off by default):** the open sessions, that is keys and sign-in tokens, encrypted with a
  key behind Windows Hello. KeePass and Passbolt accounts are left out. Turning the option off, or *Use the master password*
  on the lock screen, deletes the file.

The component that shows the window also keeps the width of the columns and the options of the password generator in a
folder of its own.

Decrypted entries, keys, sign-in tokens and the last generated passwords are kept in memory only, apart from the option
above. Locking discards them. With a PIN or Windows Hello, a sealed copy of the sessions stays in memory until you close the
app. The app writes no log files.

### Clipboard, auto-type and files in the app

- **Clipboard:** what you copy is cleared after the time you set (30 seconds by default) and when the app locks. To clear only
  its own text, the app then compares it with what is on the clipboard. The text is marked so that Windows and Linux clipboard
  managers do not keep it, which programs can ignore. The app reads a picture from the clipboard only when you ask it to read
  a QR code from there.
- **Auto-type:** the app looks at the program and the title of the window that was active before it, to show you where it would
  type. The title is not stored. What it types goes to that window.
- **Files:** exports and attachments are saved in your Downloads folder. Both are readable for anyone who can
  open the file unless you protect an export with a password. Some external programs hand over attachments only as a file; the
  app then uses a private temporary folder and deletes it right away.

## Your choices

- Lock all accounts at any time with the lock button; remove an account to delete its stored settings and keys.
- Removing OmniVault from your browser deletes everything it stored.
- Removing an account in the desktop app deletes its settings and its offline copy. The app's other files stay until you delete
  the folder named under [What the app stores on your computer](#what-the-app-stores-on-your-computer), and the entry
  "OmniVault settings" until you delete it in the keychain of your system.
- Choose in the desktop app's settings whether it looks for updates.
- The local helper is removed with `python3 install.py --uninstall` (see [native/README.md](native/README.md)).
- Your data in Bitwarden, Passbolt and the other password managers is managed through those services.

## Children

OmniVault is a general-purpose tool and is not directed at children.

## Changes

If this policy changes, the new version is published in this file in OmniVault's public repository and on
[omnivau.lt/privacy.html](https://omnivau.lt/privacy.html), together with the date of the change. The file's history
shows every earlier version.

## Contact

OmniVault is an open-source project. Questions about this policy are welcome in the
[issue tracker](https://github.com/omni-vault/OmniVault/issues). Please report security issues privately through
[GitHub's security advisories](https://github.com/omni-vault/OmniVault/security/advisories/new).

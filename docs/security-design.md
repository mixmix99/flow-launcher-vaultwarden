# Security design

Status: **sign-in with 2FA, the encrypted settings and cache, unlocking, search and copying are implemented.** Server behaviour was read from the source of Vaultwarden 1.38.0.

## Ground rules

1. **No encryption is broken, bypassed or weakened.** The plugin does what every Bitwarden-compatible client does: the owner signs in to their own account, and the vault is decrypted locally with their own master password. There is no guessing, no recovery and no way around the master password or 2FA. If the owner chooses to stay unlocked, the key they unlocked with the master password is kept, see [Staying unlocked](#staying-unlocked).
2. **Read-only.** The plugin never creates, changes or deletes vault items.
3. **No home-made algorithms.** Primitives come from .NET, plus a maintained library for Argon2id. Formats .NET does not offer directly (COSE, XAES-256-GCM) are composed from .NET primitives and must pass the official published test vectors.
4. **Fail closed.** Unknown formats, failed integrity checks and unsupported algorithms are errors. Nothing falls back to something weaker.
5. **Nothing secret in plain text on disk**, in logs, or in Flow's query box (Flow saves its query history). Item names are the one exception, see [Flow's history](#flows-history).

## Sign-in and 2FA

2FA is required whenever the server asks for it. The dialog is a separate window.

Only HTTPS addresses are accepted, except for a server on this computer. Redirects are not followed.

1. Ask the server for the key derivation settings. Refuse values that are too weak (below 5,000 PBKDF2 iterations, or 2 iterations and 16 MiB for Argon2id) or that would freeze the computer. In that case no login hash is sent.
2. Derive the master key locally. Send only the login hash, never the master password.
3. If the account uses 2FA, the server refuses the login and lists the available methods (`TwoFactorProviders2`).
4. The dialog shows the supported methods. The login is repeated with the chosen method and the code.
5. The server returns an access token (2 hours) and a refresh token (30 days, renewed on use). The access token is never stored.

The typed password is copied into a byte array, which is cleared after the login. The login hash stays in memory while the window is open, so a wrong code does not need the password again.

| Method | ID | Plan | How |
| --- | --- | --- | --- |
| Authenticator app | 0 | first version | 6-digit code |
| Email | 1 | first version | request a code with `two-factor/send-email-login`, then enter it |
| YubiKey OTP | 3 | first version | touch the key, it types the code |
| Passkey / FIDO2 | 7 | second step | Windows' own security key dialog (`webauthn.dll`), bound to the server's domain; needs a prototype |
| Duo | 2 | later | needs a browser round trip through the server's connector page |
| Recovery code | 8 | **never** | using it removes all 2FA from the account |

If an account only has unsupported methods, the plugin says so.

**When is 2FA asked?** At the first sign-in, and again when the session ended: not used for 30 days, sessions deauthorized, password changed, or signed out. Unlocking is not a sign-in. It works offline and needs the master password, but no 2FA code.

**Not used on purpose:**

- *Remember this device*: the token skips 2FA for 30 days by default. The refresh token already avoids repeated prompts, so storing it would only add risk.
- *Personal API key*: the server skips 2FA for API key logins.

## Encrypted settings

The complete account list (name, server, email, device ID) and the tokens are stored as DPAPI-protected data. Only harmless options, such as the times for locking and clearing the clipboard, stay readable. The master password is never stored. If the stored accounts cannot be read, for example under another Windows user, nothing is overwritten until the user resets them.

## Encrypted cache

The cache makes search instant and lets the vault open offline. One file per account, with a random file name, in the local (not roaming) profile.

| Layer | Protects | Opens with |
| --- | --- | --- |
| 1. Vault encryption | item contents, as received from the server | the user or organization key, so the master password |
| 2. AES-256-GCM over the complete payload | everything layer 1 leaves readable: organization names, IDs, dates, item types | a key derived (HKDF-SHA256) from the user key **and** a random file secret |
| 3. Windows DPAPI | the file secret, and the header needed before unlocking (derivation settings, wrapped user key) | the Windows user |

A copied cache file therefore needs both the Windows account and the master password, unless the user chose to [stay unlocked](#staying-unlocked).

- Every write uses a new file secret and nonce, and replaces the file atomically.
- Format version, account and server are authenticated, so files cannot be swapped between accounts.
- A damaged or changed file is deleted and loaded again from the server. It is never partly used.
- Decrypted items and the search index are never written to disk. The one exception is a file the user saves on purpose, see [Files](#files).
- Removing an account, or a session the server revoked, deletes the cache. If the user key was replaced on the server, the vault is locked and loaded again with the master password. Only an answer from Vaultwarden itself counts, not an unreachable server or the error page of a proxy.
- When an open vault is searched and its last check is older than 10 minutes, the plugin asks the server in the background whether it changed.

## Staying unlocked

Two options trade security for comfort. The user asked for them, and both are off by default.

| Option | What it does | What it costs |
| --- | --- | --- |
| Lock time "Never" | vaults are not locked after a time, at sleep or when Windows is locked | keys stay in memory until Flow closes or the user types `vw lock` |
| Unlock vaults when Flow starts | the user key of each opened vault is stored, so no master password is needed at the next start | **the Windows account alone then opens the vaults**, for anyone and any program that can use it |

The stored key:

- is one file per account next to the cache, protected with DPAPI for the Windows user and tied to the account. It is never stored in a readable form, and it is not the master password.
- is deleted when the option is turned off, on `vw lock`, when the account is removed, and when the server ended the session. After `vw lock`, the vault stays locked until the master password is entered.
- stays when the vaults lock on their own or Flow closes. With this option, an automatic lock can therefore be undone by restarting Flow.
- is not used if it is damaged or belongs to another account. The master password is asked for instead.

Items marked for master password re-prompt still ask for it.

## In memory

- Vault keys exist only while unlocked. They are cleared on lock, after 15 minutes without use (adjustable), at sleep, when Windows is locked, and on exit. The automatic lock [can be turned off](#staying-unlocked). Locking also wins against a synchronization that is still running.
- Items stay encrypted. Name, username, addresses and notes are decrypted for search (notes not for items marked for re-prompt); a password only at the moment it is copied.
- Items marked for master password re-prompt ask again before a secret is copied.
- Passwords an organization hides from the user are not offered.
- Copied secrets are excluded from Windows clipboard history and cloud sync, and cleared after 30 seconds (adjustable), unless something else was copied since.
- Only `http` and `https` addresses can be opened, because other kinds could start programs.

## Files

Files of an item stay on the server until the user saves one. The file is loaded, checked and decrypted in memory, then written **unencrypted** to the place the user chose. Its name from the vault is cleaned, so it cannot lead to another folder. The access token is never sent to the address a file is loaded from.

## Flow's history

Flow Launcher writes the title, the second line and the typed search text of **every opened row** to `History.json` in its own settings folder, without encryption, and before the plugin is asked. A plugin cannot prevent this. Therefore:

- No row contains a secret.
- Item names, the names of accounts and organizations, and the server of the first website (without the rest of the address, which can contain tokens) can end up there when a row is opened. Search would be useless without them.
- User names are not shown in search rows unless the user turns that on. They are always visible in the menu of an item, which Flow does not record.

## What this cannot protect against

- Malware or another Flow plugin running as the same Windows user **while the vault is unlocked**. Flow runs all .NET plugins in one process.
- A keylogger capturing the master password.
- Someone with access to the Windows account *and* the master password. If the user stays unlocked after a restart, the Windows account is enough. 2FA protects the server login, not the local cache.
- .NET strings cannot be reliably erased. Secrets are held in byte arrays where possible, and strings are kept short-lived.

## Must be true before the first release

- All official password-login test vectors pass, for V1 and V2 accounts, including organization items. *Done.*
- Changed, truncated and swapped cache files are rejected in tests. *Done.*
- A test searches the settings and cache files for known plain values and finds none. *Done.*
- Sign-in was tried against a real Vaultwarden test server with each supported 2FA method. *Done for authenticator app and email codes (1.38.0); YubiKey is still open.*

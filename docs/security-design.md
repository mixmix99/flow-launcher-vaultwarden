# Security design

Status: **sign-in with 2FA and the encrypted account settings are implemented.** The encrypted cache, unlocking, search and copying are design only. Server behaviour was read from the source of Vaultwarden 1.38.0.

## Ground rules

1. **No encryption is broken, bypassed or weakened.** The plugin does what every Bitwarden-compatible client does: the owner signs in to their own account, and the vault is decrypted locally with their own master password. There is no guessing, no recovery and no way around the master password or 2FA.
2. **Read-only.** The plugin never creates, changes or deletes vault items.
3. **No home-made algorithms.** Primitives come from .NET, plus a maintained library for Argon2id. Formats .NET does not offer directly (COSE, XAES-256-GCM) are composed from .NET primitives and must pass the official published test vectors.
4. **Fail closed.** Unknown formats, failed integrity checks and unsupported algorithms are errors. Nothing falls back to something weaker.
5. **Nothing secret in plain text on disk**, in logs, or in Flow's query box (Flow saves its query history).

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

The complete account list (name, server, email, device ID) and the tokens are stored as DPAPI-protected data. Only harmless options, such as the lock timeout, stay readable. The master password is never stored. If the stored accounts cannot be read, for example under another Windows user, nothing is overwritten until the user resets them.

## Encrypted cache

The cache makes search instant and lets the vault open offline. One file per account, with a random file name, in the local (not roaming) profile.

| Layer | Protects | Opens with |
| --- | --- | --- |
| 1. Vault encryption | item contents, as received from the server | the user or organization key, so the master password |
| 2. AES-256-GCM over the complete payload | everything layer 1 leaves readable: organization names, IDs, dates, item types | a key derived (HKDF-SHA256) from the user key **and** a random file secret |
| 3. Windows DPAPI | the file secret, and the header needed before unlocking (derivation settings, wrapped user key) | the Windows user |

A copied cache file therefore needs both the Windows account and the master password.

- Every write uses a new file secret and nonce, and replaces the file atomically.
- Format version, account and server are authenticated, so files cannot be swapped between accounts.
- A damaged or changed file is deleted and loaded again from the server. It is never partly used.
- Decrypted items and the search index are never written to disk.
- Signing out, removing an account, or a session the server revoked deletes the cache.

## In memory

- Vault keys exist only while unlocked. They are cleared on lock, idle, sleep, Windows lock and exit.
- Items stay encrypted. Name, username and address are decrypted for search; a password only at the moment it is copied.
- Items marked for master password re-prompt ask again.
- Copied secrets are excluded from Windows clipboard history and cloud sync, and cleared after a short time.

## What this cannot protect against

- Malware or another Flow plugin running as the same Windows user **while the vault is unlocked**. Flow runs all .NET plugins in one process.
- A keylogger capturing the master password.
- Someone with access to the Windows account *and* the master password. 2FA protects the server login, not the local cache.
- .NET strings cannot be reliably erased. Secrets are held in byte arrays where possible, and strings are kept short-lived.

## Must be true before the first release

- All official password-login test vectors pass, for V1 and V2 accounts, including organization items.
- Changed, truncated and swapped cache files are rejected in tests.
- A test searches the settings and cache files for known plain values and finds none.
- Sign-in was tried against a real Vaultwarden test server with each supported 2FA method. *Done for authenticator app and email codes (1.38.0); YubiKey is still open.*

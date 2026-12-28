# Vaultwarden for Flow Launcher

An unofficial [Flow Launcher](https://www.flowlauncher.com) plugin to search your own [Vaultwarden](https://github.com/dani-garcia/vaultwarden) vaults. Keyword: `vw`.

> **Under development.** There is no release yet.

## Use

1. Open the plugin settings in Flow and sign in to your server. Codes from an authenticator app, by email or from a YubiKey are supported.
2. Type `vw` and a search text. It is looked for in names, user names, websites and notes.

| Key | On an item |
| --- | --- |
| Enter | copy the password, or the first secret of other item types |
| Ctrl+Enter | copy the user name |
| Alt+Enter | copy the one-time code |
| Menu (Shift+Enter or right arrow) | all fields, open the website, save files |

`vw lock` locks all vaults, `vw sync` loads changes. Vaults lock on their own after 15 minutes without use, at sleep, and when Windows is locked. Copied values are removed from the clipboard after 30 seconds.

**Good to know:** Flow keeps the text of every opened result in its own history, unencrypted. This includes the names of items and their website, but never passwords. User names are therefore hidden in search results unless you turn them on.

## Goals

- Connects directly to your server, without the Bitwarden CLI
- Several servers and accounts at the same time
- Two-factor authentication
- An encrypted local cache for fast and offline search
- Read-only: it never changes your vault

How your data is protected, and what the plugin cannot protect against: [docs/security-design.md](docs/security-design.md).

## Build

Needs the .NET 9 SDK on Windows.

```powershell
.\Scripts\Build.ps1
dotnet test Vaultwarden.sln
```

The live tests are skipped unless a disposable test server runs on this computer, see [AGENTS.md](AGENTS.md).

## Not affiliated

This project is not affiliated with, endorsed by or supported by Bitwarden Inc., Vaultwarden or Flow Launcher. Bitwarden is a trademark of Bitwarden Inc.

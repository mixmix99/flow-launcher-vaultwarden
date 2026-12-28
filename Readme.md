# Vaultwarden for Flow Launcher

An unofficial [Flow Launcher](https://www.flowlauncher.com) plugin to search your own [Vaultwarden](https://github.com/dani-garcia/vaultwarden) vaults. Keyword: `vw`.

> **Under development.** You can add accounts and sign in, with codes from an authenticator app, by email or from a YubiKey. Reading and searching the vault does not work yet.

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

The live sign-in tests are skipped unless a disposable test server runs on this computer, see [AGENTS.md](AGENTS.md).

## Not affiliated

This project is not affiliated with, endorsed by or supported by Bitwarden Inc., Vaultwarden or Flow Launcher. Bitwarden is a trademark of Bitwarden Inc.

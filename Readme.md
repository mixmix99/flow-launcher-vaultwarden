# Vaultwarden for Flow Launcher

An unofficial [Flow Launcher](https://www.flowlauncher.com) plugin to search your own [Vaultwarden](https://github.com/dani-garcia/vaultwarden) vaults. Keyword: `vw`.

<img src="docs/images/search.png" width="700" alt="Searching for github in Flow Launcher shows three items with their websites">

## Install

The plugin is not in Flow's plugin store yet. Type this into Flow's search bar:

```
pm install https://github.com/mixmix99/flow-launcher-vaultwarden/releases/latest/download/Flow.Launcher.Plugin.Vaultwarden.zip
```

Flow then asks to install a plugin "by Unknown Author". It shows that for every install from an address. To update, run the same line again.

## Use

1. Open **Settings → Plugins → Vaultwarden** in Flow, click **Add account** and sign in to your server. Codes from an authenticator app, by email or from a YubiKey are supported.
2. Type `vw` and a search text. It is looked for in names, user names, websites and notes.

| Key | On an item |
| --- | --- |
| Enter | copy the password, or the first secret of other item types |
| Ctrl+Enter | copy the user name |
| Alt+Enter | copy the one-time code |
| Menu (Shift+Enter or right arrow) | all fields, open the website, save files |

The menu of an item shows everything it contains. Secrets stay hidden:

<img src="docs/images/item-menu.png" width="700" alt="Menu of an item: user name, password, one-time code, website, fields, notes and a file">

`vw lock` locks all vaults, `vw sync` loads changes. Vaults lock on their own after 15 minutes without use, at sleep, and when Windows is locked. Copied values are removed from the clipboard after 30 seconds. Both times can be changed in the settings. There you can also turn the automatic lock off, or let the vaults open without the master password when Flow starts. Both are more convenient but less secure, see [Staying unlocked](docs/security-design.md#staying-unlocked).

<img src="docs/images/settings.png" width="700" alt="Settings page with two accounts, lock and clipboard times and the search option">

**Good to know:** Flow keeps the text of every opened result in its own history, unencrypted. This includes the names of items and their website, but never passwords. User names are therefore hidden in search results unless you turn them on.

The pictures are rendered with example data in Flow's dark theme.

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

## License

Free to use for everyone, privately and at work. Selling it, or publishing copies, modified versions or forks, is not allowed. See [LICENSE](LICENSE).
The included libraries keep their own licenses, see [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## Not affiliated

This project is not affiliated with, endorsed by or supported by Bitwarden Inc., Vaultwarden or Flow Launcher. Bitwarden is a trademark of Bitwarden Inc.

# Repository AGENTS

Agent-neutral guidance for the whole repository.

## What this is

A [Flow Launcher](https://www.flowlauncher.com) plugin (C#, .NET 9, WPF) that searches the user's own Vaultwarden vaults. Keyword `vw`. It talks to the server directly, supports several accounts, and is read-only.

**Read [docs/security-design.md](docs/security-design.md) before changing anything about sign-in, cryptography, storage, clipboard or logging.** Deviating from it needs the user's decision, and the document changes in the same commit.

## Layout

```text
Flow.Launcher.Plugin.Vaultwarden/        Flow plugin: rows, dialogs, settings panel
Flow.Launcher.Plugin.Vaultwarden.Core/   vault client: protocol, cryptography, encrypted storage; no Flow dependency
Flow.Launcher.Plugin.Vaultwarden.Tests/  xUnit
Scripts/                                 Build, Publish (installs into Flow), Package, Get-ReleaseVersion
.github/workflows/                       build.yml (PR + main), release.yml (tag current-release)
```

## Rules

- **This repository is public.** Never commit real server addresses, email addresses, vault data, tokens or settings files. Tests use synthetic data only.
- Never log or print secrets, request bodies, or responses of the login and sync endpoints.
- Never take a master password or 2FA code through Flow's query box, because Flow saves the query history.
- No own cryptographic algorithms. Every format needs a test against official test vectors.
- Do not copy code or test vectors from Bitwarden's repositories without checking the license with the user first.
- Code style: block-scoped namespaces, fixed member order with regions, XML docs on every member, `is { Count: > 0 }` instead of `.Any()`, `nameof()`, single-line `if` without braces.
- Every change to logic needs a test. User-facing texts are English.
- Work on a branch and open a pull request. `main` takes squash merges only and needs the `build` check.

## Definition of done

1. `dotnet test Vaultwarden.sln` is green with no new warnings.
2. The change was tried in Flow, or it is stated plainly that it was not.
3. Readme and the security design are current.

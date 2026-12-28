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

## Live tests

The tests in `Integration/` sign in to a real Vaultwarden. They are skipped unless both variables point to this computer, and they create throwaway accounts. Never point them at a real server. Run them after every change to sign-in or protocol.

```powershell
docker network create vwtest
docker run -d --name vwtest-mail --network vwtest -p 127.0.0.1:18025:8025 axllent/mailpit
docker run -d --name vwtest-server --network vwtest -p 127.0.0.1:18080:80 -e I_REALLY_WANT_VOLATILE_STORAGE=true -e DOMAIN=http://localhost:18080 -e SMTP_HOST=vwtest-mail -e SMTP_PORT=1025 -e SMTP_SECURITY=off -e SMTP_FROM=test@example.com -e LOGIN_RATELIMIT_SECONDS=1 -e LOGIN_RATELIMIT_MAX_BURST=200 vaultwarden/server:1.38.0
$env:VAULTWARDEN_TEST_URL = 'http://localhost:18080'
$env:VAULTWARDEN_TEST_MAIL_URL = 'http://localhost:18025'
dotnet test Vaultwarden.sln
docker rm -f vwtest-server vwtest-mail; docker network rm vwtest
```

## Official test vectors

`OfficialVectorTests` decrypts Bitwarden's official test accounts. The files stay outside this repository because of their license. Clone `bitwarden/sdk-internal` somewhere else and point the variable to the folder. Run them after every change to cryptography or item formats.

```powershell
$env:VAULTWARDEN_TEST_VECTORS = '<clone>\test-vectors\users'
```

## Definition of done

1. `dotnet test Vaultwarden.sln` is green with no new warnings.
2. The change was tried in Flow, or it is stated plainly that it was not.
3. Readme and the security design are current.

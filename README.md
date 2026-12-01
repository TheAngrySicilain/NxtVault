<p align="center"><img src="assets/brand/nxtvault-wordmark.svg" alt="NxtVault" width="360"></p>

# NxtVault

A local-first, zero-knowledge password manager for Windows: WinUI 3 desktop app plus a Chrome/Edge
extension, with first-class support for server logins, SSH keys, API keys and IP addresses.

> **Status: pre-alpha.** Do not store real secrets in it. It has not been independently audited.

- Roadmap: [PLAN.md](PLAN.md)
- Rules for contributors (human and AI): [CLAUDE.md](CLAUDE.md)
- Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Cryptography: [docs/CRYPTO_SPEC.md](docs/CRYPTO_SPEC.md)
- Dependencies and licenses: [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)

## Build

Requires the .NET 10 SDK (pinned in `global.json`) on Windows 10 2004+ / Windows 11.

```powershell
dotnet restore NxtVault.slnx
dotnet build NxtVault.slnx
dotnet test NxtVault.slnx
```

## Layout

```
src/Vault.Core        crypto, key hierarchy, domain models (no I/O, no UI)
src/Vault.Storage     SQLite repository (encrypted fields)
src/Vault.Import      importers / exporters
src/Vault.Ipc         extension <-> app protocol
src/Vault.App         WinUI 3 desktop app
src/Vault.NativeHost  Chrome native-messaging host (Native AOT)
tests/                xUnit tests, architecture rules, fuzzers
```

# Dependencies

Every third-party package must be listed here with why it is needed, its license, and evidence it
is maintained (CLAUDE.md rule 9). `Vault.Architecture.Tests` fails the build if a package in
`Directory.Packages.props` is missing from this file. Preferred licenses: MIT / Apache-2.0 / BSD.

Versions are pinned centrally in `Directory.Packages.props`, locked with `packages.lock.json`, and
audited by NuGet Audit (build) and `dotnet list package --vulnerable` (CI).

## In use

| Package | Used by | Why | License | Maintenance (checked 2026-11-30) |
|---|---|---|---|---|
| `NSec.Cryptography` | Vault.Core | libsodium bindings: Argon2id, XChaCha20-Poly1305 (and X25519 in Phase 5). The **only** package Vault.Core may use (enforced by architecture test). | MIT | Active; 26.4.0 targets net9.0+ and libsodium 1.0.22 |
| `libsodium` | Vault.Core (transitive via NSec) | Native libsodium binaries. Pinned explicitly so upgrades of the native crypto are deliberate. | ISC | Active; 1.0.22 is the latest release |
| `Microsoft.Data.Sqlite` | Vault.Storage | SQLite access for the vault file (PLAN.md stack). Brings SQLitePCLRaw 2.1.13 (`bundle_e_sqlite3`, `core`, `provider`, `lib.e_sqlite3`, Apache-2.0) with the native SQLite library. The file only ever holds ciphertext; it is opened with `trusted_schema=OFF`, schema validation and `quick_check` because vault files are hostile input. | MIT | Microsoft, ships with each .NET release (10.0.15) |
| `CommunityToolkit.Mvvm` | Vault.Presentation | MVVM source generators (observable properties, relay commands) so ViewModels stay small and testable (PLAN.md stack). Compile-time generation, no reflection. | MIT | .NET Foundation, active (8.4.2) |
| `System.Security.Cryptography.ProtectedData` | Vault.App | DPAPI (CurrentUser) for the device copy of the Secret Key (CRYPTO_SPEC §4.4). Microsoft's supported wrapper instead of hand-written P/Invoke. | MIT | Microsoft, ships with each .NET release (10.0.15) |
| `Microsoft.WindowsAppSDK` | Vault.App | WinUI 3 UI framework (PLAN.md stack) | Microsoft Software License (redistributable) | Microsoft, frequent releases (2.7.0) |
| `Microsoft.Windows.SDK.BuildTools` | Vault.App | Windows SDK build tooling required by Windows App SDK | Microsoft Software License | Microsoft, frequent releases |
| `xunit.v3` | tests | Test framework (PLAN.md stack). Runs on Microsoft Testing Platform (`global.json` → `test.runner`), so no VSTest adapter or `Microsoft.NET.Test.Sdk` is needed. | Apache-2.0 | Active (4.0.x) |
| `FluentAssertions` | tests | Assertions (PLAN.md stack). **Pinned to 7.x**: 8.0+ moved to a commercial Xceed license. 7.x stays Apache-2.0. Dependabot ignores ≥ 8. If 7.x stops receiving fixes, switch to the Apache-2.0 fork `AwesomeAssertions` (API-compatible). | Apache-2.0 (7.x) | Maintenance releases on 7.x (7.2.2) |

## Bundled data

| File | Used by | Source | License | Integrity |
|---|---|---|---|---|
| `src/Vault.Core/Resources/eff_large_wordlist.txt` | Passphrase generator | EFF large wordlist, https://www.eff.org/dice (downloaded 2026-11-30) | CC BY 3.0 US. Attribution: "EFF Large Wordlist" by the Electronic Frontier Foundation | Unmodified; SHA-256 `ADDD3553…6B903E` asserted by `PasswordGeneratorTests` |

## Planned (add to the table above when introduced, after re-checking)

| Package | Phase | Why | License | Notes |
|---|---|---|---|---|
| `CsvHelper` | 4 | CSV/TSV parsing | MS-PL / Apache-2.0 dual | Check maintenance at Phase 4 |
| `ClosedXML` | 4 | .xlsx reading (no formula evaluation) | MIT | Check maintenance at Phase 4 |
| `SharpFuzz` | 4 | Fuzzing harness | MIT | Check at Phase 4 |
| SSH key parsing (`SshNet.Security.*` or own parser) | 4 | OpenSSH / PPK keys | Check | Prefer a small own parser over a large dependency; decide at Phase 4 |
| Public Suffix List (`tldts` or bundled PSL data) | 6 | eTLD+1 matching in the extension | MIT / MPL-2.0 (PSL data) | Decide at Phase 6 |
| `vite`, `vitest`, `@playwright/test`, `typescript` | 6 | Extension build and tests (dev only) | MIT / Apache-2.0 | |
| WiX Toolset | 7 | MSI installer | MS-RL | Build-time only |

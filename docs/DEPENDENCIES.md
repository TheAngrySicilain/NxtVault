# Dependencies

Every third-party package must be listed here with why it is needed, its license, and evidence it
is maintained (CLAUDE.md rule 9). `Vault.Architecture.Tests` fails the build if a package in
`Directory.Packages.props` is missing from this file. Preferred licenses: MIT / Apache-2.0 / BSD.

Versions are pinned centrally in `Directory.Packages.props`, locked with `packages.lock.json`, and
audited by NuGet Audit (build) and `dotnet list package --vulnerable` (CI).

## In use

| Package | Used by | Why | License | Maintenance (checked 2026-11-30) |
|---|---|---|---|---|
| `Microsoft.WindowsAppSDK` | Vault.App | WinUI 3 UI framework (PLAN.md stack) | Microsoft Software License (redistributable) | Microsoft, frequent releases (2.7.0) |
| `Microsoft.Windows.SDK.BuildTools` | Vault.App | Windows SDK build tooling required by Windows App SDK | Microsoft Software License | Microsoft, frequent releases |
| `xunit.v3` | tests | Test framework (PLAN.md stack). Runs on Microsoft Testing Platform (`global.json` → `test.runner`), so no VSTest adapter or `Microsoft.NET.Test.Sdk` is needed. | Apache-2.0 | Active (4.0.x) |
| `FluentAssertions` | tests | Assertions (PLAN.md stack). **Pinned to 7.x**: 8.0+ moved to a commercial Xceed license. 7.x stays Apache-2.0. Dependabot ignores ≥ 8. If 7.x stops receiving fixes, switch to the Apache-2.0 fork `AwesomeAssertions` (API-compatible). | Apache-2.0 (7.x) | Maintenance releases on 7.x (7.2.2) |

## Planned (add to the table above when introduced, after re-checking)

| Package | Phase | Why | License | Notes |
|---|---|---|---|---|
| `NSec.Cryptography` | 1 | libsodium bindings: Argon2id, XChaCha20-Poly1305, X25519 | MIT (libsodium: ISC) | Active (26.4.0). Only package allowed in Vault.Core. |
| `Microsoft.Data.Sqlite` | 2 | SQLite storage | MIT | Microsoft |
| `CommunityToolkit.Mvvm` | 3 | MVVM source generators | MIT | Active (8.4.x) |
| `CsvHelper` | 4 | CSV/TSV parsing | MS-PL / Apache-2.0 dual | Check maintenance at Phase 4 |
| `ClosedXML` | 4 | .xlsx reading (no formula evaluation) | MIT | Check maintenance at Phase 4 |
| `SharpFuzz` | 4 | Fuzzing harness | MIT | Check at Phase 4 |
| SSH key parsing (`SshNet.Security.*` or own parser) | 4 | OpenSSH / PPK keys | Check | Prefer a small own parser over a large dependency; decide at Phase 4 |
| Public Suffix List (`tldts` or bundled PSL data) | 6 | eTLD+1 matching in the extension | MIT / MPL-2.0 (PSL data) | Decide at Phase 6 |
| `vite`, `vitest`, `@playwright/test`, `typescript` | 6 | Extension build and tests (dev only) | MIT / Apache-2.0 | |
| WiX Toolset | 7 | MSI installer | MS-RL | Build-time only |

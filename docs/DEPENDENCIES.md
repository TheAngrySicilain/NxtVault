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
| `DocumentFormat.OpenXml` | Vault.Import | Reads .xlsx/.xlsm cell values for import (PLAN.md §5.1). Chosen over ClosedXML (which wraps it) to minimize transitive code: we need only streaming reads of stored values. Opened read-only with `MaxCharactersInPart` (zip-bomb guard), markup-compatibility processing off; formulas are never evaluated, macros never touched. Brings `DocumentFormat.OpenXml.Framework` (MIT). | MIT | Microsoft / .NET Foundation, active (3.5.1, 2026-03) |
| `SharpFuzz` | tests/Vault.Fuzz only | Coverage-guided fuzzing harness for the importers and IPC parsers (PLAN.md Phase 4). Never shipped. Brings `dnlib` (MIT) for instrumentation. | MIT | Active (2.3.0, 2026-06) |
| `CommunityToolkit.Mvvm` | Vault.Presentation | MVVM source generators (observable properties, relay commands) so ViewModels stay small and testable (PLAN.md stack). Compile-time generation, no reflection. | MIT | .NET Foundation, active (8.4.2) |
| `System.Security.Cryptography.ProtectedData` | Vault.App | DPAPI (CurrentUser) for the device copy of the Secret Key (CRYPTO_SPEC §4.4). Microsoft's supported wrapper instead of hand-written P/Invoke. | MIT | Microsoft, ships with each .NET release (10.0.15) |
| `Microsoft.WindowsAppSDK` | Vault.App | WinUI 3 UI framework (PLAN.md stack) | Microsoft Software License (redistributable) | Microsoft, frequent releases (2.7.0) |
| `Microsoft.Windows.SDK.BuildTools` | Vault.App | Windows SDK build tooling required by Windows App SDK | Microsoft Software License | Microsoft, frequent releases |
| `xunit.v3` | tests | Test framework (PLAN.md stack). Runs on Microsoft Testing Platform (`global.json` → `test.runner`), so no VSTest adapter or `Microsoft.NET.Test.Sdk` is needed. | Apache-2.0 | Active (4.0.x) |
| `FluentAssertions` | tests | Assertions (PLAN.md stack). **Pinned to 7.x**: 8.0+ moved to a commercial Xceed license. 7.x stays Apache-2.0. Dependabot ignores ≥ 8. If 7.x stops receiving fixes, switch to the Apache-2.0 fork `AwesomeAssertions` (API-compatible). | Apache-2.0 (7.x) | Maintenance releases on 7.x (7.2.2) |

## Installer (build time only, nothing ships at runtime)

| Package | Version | Why | License | Notes |
|---|---|---|---|---|
| `WixToolset.Sdk` (MSBuild SDK) | 5.0.2 | Builds the per-user MSI (`installer/`) | MS-RL | Referenced via `Sdk="WixToolset.Sdk/5.0.2"` |
| `WixToolset.Bal.wixext` | 5.0.2 | Standard bootstrapper UI for `NxtVault-Setup-*.exe` (`installer/bundle/`) | MS-RL | |

**License decision pending (owner):** WiX 6.0 and later are distributed under the "Open Source
Maintenance Fee" EULA (OSMFEULA), which asks organizations that earn revenue from their product to
pay a maintenance fee. We stay on 5.0.2 (MS-RL, last 5.x release) until the project owner decides.
Dependabot should not move these to 6+ without that decision.

## Extension (npm, development only)

The shipped extension has **no runtime dependencies**: crypto is WebCrypto, the Public Suffix List
algorithm is our own port, and the data files are copied from the .NET projects. Dev tools are
pinned to exact versions published at least two weeks before adoption, installed with
`npm ci --ignore-scripts` (no install-time code), from the official registry only.

| Package | Version | Why | License |
|---|---|---|---|
| `typescript` | 7.0.2 | Type checking | Apache-2.0 |
| `vite` | 8.3.8 | Bundling (background, popup, capture script) | MIT |
| `vitest` | 5.1.0 | Unit tests | MIT |
| `@playwright/test` | 1.65.1 | E2E tests in Chromium | Apache-2.0 |
| `@types/chrome`, `@types/node` | 0.3.7, 26.6.6 | Type definitions | MIT |

## Decided against

| Package | Instead | Why |
|---|---|---|
| `CsvHelper` (PLAN.md) | Own RFC 4180 parser (`Vault.Import.Text.CsvParser`, ~150 lines) | Smaller attack surface, no reflection-based mapping, limits enforced inside the tokenizer, fully covered by fuzzing. |
| `ClosedXML` (PLAN.md) | `DocumentFormat.OpenXml` directly | ClosedXML adds a large layer (formula engine, styling) we must not use on hostile files. |
| `SshNet.Security.*` | Own parser (`Vault.Import.Ssh`) | We only read public-key blobs for fingerprints and never decrypt private keys; a few bounds-checked reads replace a large dependency. RSA/EC PEM public parts use `System.Security.Cryptography`. |

## Bundled data

| File | Used by | Source | License | Integrity |
|---|---|---|---|---|
| `src/Vault.Core/Resources/eff_large_wordlist.txt` | Passphrase generator | EFF large wordlist, https://www.eff.org/dice (downloaded 2026-11-30) | CC BY 3.0 US. Attribution: "EFF Large Wordlist" by the Electronic Frontier Foundation | Unmodified; SHA-256 `ADDD3553…6B903E` asserted by `PasswordGeneratorTests` |

| `src/Vault.Ipc/Resources/public_suffix_list.dat` | eTLD+1 origin matching (IPC_PROTOCOL §7) | https://publicsuffix.org/list/public_suffix_list.dat, version 2026-11-29_08-21-45_UTC (commit a41d7641) | MPL-2.0 (file-level copyleft; we ship it unmodified) | SHA-256 `EA32CC08…B66C19`; refresh before each release |

## Planned (add to the table above when introduced, after re-checking)

| Package | Phase | Why | License | Notes |
|---|---|---|---|---|

# Fuzzing

Every parser of untrusted input must either succeed or throw `ImportFormatException`.
Any other exception, a hang, or a crash is a bug.

Targets (`tests/Vault.Fuzz`): `csv`, `txt`, `keyvalue`, `xlsx`, `sshkey`, `sshconfig`, and for IPC
`ipcframe` (pre-session frame handling of `IpcConnection`) and `origin` (origin policy + PSL).
For IPC the contract is stronger: no exception may escape at all.

## 1. Always-on: mutation tests in CI

`tests/Vault.Import.Tests/FuzzSmokeTests.cs` mutates the fixtures 1 500 times per target on every
`dotnet test`. Deterministic seed, so failures are reproducible.

## 2. Time-boxed mutation run (no instrumentation)

```powershell
dotnet build tests/Vault.Fuzz -c Release
$exe = "tests/Vault.Fuzz/bin/Release/net10.0/Vault.Fuzz.exe"
& $exe csv --smoke 600 tests/Vault.Import.Tests/Fixtures
```

Crashing or slow (> 5 s) inputs are written next to the executable as `crash-*.bin` / `slow-*.bin`.

## 3. Coverage-guided (SharpFuzz + libFuzzer)

```powershell
dotnet tool install --global SharpFuzz.CommandLine
dotnet publish tests/Vault.Fuzz -c Release -o out/fuzz
sharpfuzz out/fuzz/Vault.Import.dll        # instrument the library under test
# libfuzzer-dotnet-windows.exe from https://github.com/Metalnem/libfuzzer-dotnet/releases
libfuzzer-dotnet-windows.exe --target_path=out/fuzz/Vault.Fuzz.exe --target_arg=csv `
    -max_total_time=3600 -timeout=10 -rss_limit_mb=2048 corpus/csv
```

Seed each `corpus/<target>` directory from `tests/Vault.Import.Tests/Fixtures` (and a small .xlsx
for `xlsx`). Add every crash input as a regression test before fixing it.

## Log

| Date | Mode | Targets | Duration | Result |
|---|---|---|---|---|
| 2026-11-30 | CI mutation tests | all 6 | 1 500 inputs each | No failures |
| 2026-11-30 | `--smoke` (uninstrumented), 6 targets in parallel | csv 75.8 M, txt 67.5 M, keyvalue 77.3 M, sshconfig 91.1 M, xlsx 11.0 M executions | 10 min each (1 h total) | **1 bug:** `sshkey` threw `PlatformNotSupportedException` on an EC PEM key with an unknown curve OID (after 19 674 executions). Fixed; regression fixture `regressions/sshkey-unknown-ec-curve.pem`. Other targets: no crashes. |
| 2026-11-30 | `--smoke` | sshkey (after fix) | 10 min | Second bug: overlapping BEGIN/END markers → `ArgumentOutOfRangeException`. Fixed (regression `regressions/sshkey-argument-out-of-range.bin`); re-run: 83.1 M executions, no crashes. |
| 2026-11-30 | `--smoke` | ipcframe, origin | seconds | Two bugs: invalid UTF-8 inside a JSON string → `InvalidOperationException` from `GetString()`; unconvertible host → `UriFormatException` from `Uri.IdnHost` (same pattern also fixed in the importer's duplicate detector). Regression tests added. |
| 2026-11-30 | `--smoke` | ipcframe, origin (after fix) | 3 min each | 13.5 M / 23.0 M executions, no crashes. |

Coverage-guided libFuzzer runs (§3) have not been done yet; schedule them before release (Phase 8).

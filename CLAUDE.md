# CLAUDE.md: Password Vault

This is a password manager. Security comes before convenience, speed or cleverness. Read `PLAN.md` before any task and work on one phase at a time.

## Stack
- C# / .NET 10, WinUI 3 (Windows App SDK), CommunityToolkit.Mvvm
- Crypto: NSec (libsodium): Argon2id, XChaCha20-Poly1305, X25519
- Storage: Microsoft.Data.Sqlite with app-level encryption
- Extension: TypeScript, Manifest V3, Vite
- Tests: xUnit, FluentAssertions, Vitest, Playwright, SharpFuzz
- No C++ in this repo.

## Hard security rules (never break these)
1. **Never invent cryptography.** Use only the primitives in `docs/CRYPTO_SPEC.md`, through NSec or `System.Security.Cryptography`. No custom ciphers, no hand-rolled MACs, no `System.Random` for anything security-related.
2. **Never log, print, serialize to plaintext, or put in exception messages:** passwords, keys, API secrets, SSH private keys, passphrases, TOTP secrets, IP addresses or hostnames from the vault.
3. **Every sensitive field is encrypted before it reaches disk**, including IPs and hostnames. Only ids, item type, timestamps and the format version may be plaintext.
4. **Key material lives in `SecretBuffer` / `byte[]`** and is wiped with `CryptographicOperations.ZeroMemory` when done. Keep plaintext lifetimes short.
5. **Crypto stays in `Vault.Core`.** UI, ViewModels and the extension never touch keys directly.
6. **No network calls** unless a feature in PLAN.md explicitly calls for one and it is opt-in.
7. **The browser extension never stores vault data** and fills only on explicit user action, only on exact https eTLD+1 matches, never in cross-origin iframes.
8. **Treat every imported file and every IPC message as hostile**: validate, enforce size limits, never evaluate formulas or code.
9. **No new dependencies** without saying why, checking the license (MIT/Apache/BSD preferred) and checking it's actively maintained.
10. If a request conflicts with these rules, stop and explain instead of working around them.

## How to work
- Use real test data only from fake fixtures. Never ask for or use real credentials.
- Write tests with every change; crypto and parsers need tamper, malformed-input and edge-case tests.
- Update `docs/CRYPTO_SPEC.md` and `docs/IPC_PROTOCOL.md` whenever behavior they describe changes.
- Run `dotnet build` and `dotnet test` (and `npm test` in /extension) before saying a task is done.
- Commit at the end of each phase with a clear message.
- Project dependency rule: Core → nothing; Storage/Import/Ipc → Core; App/NativeHost → everything else.

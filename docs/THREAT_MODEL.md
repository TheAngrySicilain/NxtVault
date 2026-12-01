# NxtVault Threat Model

Status: **Draft v0.1** (Phase 0). Review at the end of every phase and before any release.

NxtVault is a local-first, zero-knowledge password manager for Windows: a WinUI 3 desktop app, a
Chromium (Chrome/Edge) extension, and a native-messaging host that links them. There is no server
and no sync in v1.

## 1. Assets

| Asset | Sensitivity | Where it lives |
|---|---|---|
| Master password | Critical | Only in the user's head; in process memory briefly during unlock |
| Secret Key (optional, 128-bit) | Critical (with vault file) | Local key file (DPAPI-protected) + printed recovery sheet |
| Vault Key (VK) and derived subkeys | Critical | Process memory while unlocked only |
| Per-item keys | Critical | Wrapped in the vault file; plaintext in memory only while an item is open |
| Item contents: passwords, TOTP secrets, SSH private keys and passphrases, API secrets, notes | Critical | Encrypted in the vault file; plaintext in memory only while needed |
| Item metadata: titles, URLs, usernames, **hostnames, IP addresses, ports** | High (reveals infrastructure) | Encrypted in the vault file, same as secrets |
| Extension pairing key | High | Desktop app (encrypted in vault) + `chrome.storage.session`/local in extension |
| Code-signing key | Critical (supply chain) | CI secret store only, never in repo |

## 2. Trust boundaries

```
 Web page (untrusted) ──► content script ──► extension service worker ──► Chrome native messaging
                                                                                 │
                                    VaultHost.exe (sees ciphertext only) ◄───────┘
                                                 │  named pipe (current-user ACL, caller signature check)
                                                 ▼
                                Vault.App (holds unlocked vault) ──► Vault.Core (all crypto)
                                                 │
                                                 ▼
                                     Vault file on disk (SQLite, encrypted fields)
```

1. **Web page ↔ extension.** Pages are hostile. They can spoof forms, use look-alike domains,
   embed cross-origin iframes, hide fields, and try to trigger fills.
2. **Extension ↔ native host ↔ app.** Any local process running as the same user can try to
   connect to the pipe or impersonate the host. All messages are end-to-end encrypted between the
   paired extension and the app, so the host and the pipe carry only ciphertext.
3. **App ↔ disk.** The vault file can be copied, tampered with or rolled back by anyone with
   file access.
4. **Import files.** Hostile input (CSV/TSV/TXT/XLSX/SSH key/ssh_config).
5. **Build and update pipeline.** Dependencies, CI and the update channel.

## 3. Adversaries and what we promise

### In scope (we defend against these)

| # | Adversary | Goal | Main mitigations |
|---|---|---|---|
| A1 | **Thief with the vault file** (stolen laptop, backup, cloud copy) | Recover secrets offline | Argon2id with tuned high cost; every sensitive field AEAD-encrypted; optional Secret Key makes offline guessing infeasible even with a weak password; KDF parameter floor (no downgrade) |
| A2 | **File tamperer** | Make the app accept modified data, swap ciphertexts between items, downgrade KDF | AEAD with associated data binding vault id + item id + type + format version; header bound into vault-key wrap AD; KDF floor; tamper tests |
| A3 | **Other Windows user on the same PC** | Read vault or talk to the app | Vault file in the user profile with default ACLs; pipe ACL = current user SID only; DPAPI CurrentUser for local key material |
| A4 | **Malicious website** | Harvest credentials via autofill, phishing look-alikes, invisible iframes | Fill only on explicit user action; exact https scheme + eTLD+1 match (Public Suffix List); no fill in cross-origin iframes, over http, or into hidden fields |
| A5 | **Rogue extension / local process impersonating the extension or the app** | Get credentials over IPC | `allowed_origins` = our extension ID only; pairing with X25519 + user-confirmed code; per-message AEAD + replay counters; caller process path + Authenticode check on the pipe |
| A6 | **Network attacker** | Anything | No network in v1. Later opt-in features (breach check, update check) use TLS and never send secrets (k-anonymity for breach check, signed manifest for updates) |
| A7 | **Hostile import file** | Crash, hang, code execution, formula injection | Size and row limits, no formula evaluation, no macros, no XML DTDs, fuzzing (SharpFuzz) |
| A8 | **Shoulder-surfer / screen recorder / clipboard snooper** | Read secrets off screen or clipboard | Secrets masked by default; `WDA_EXCLUDEFROMCAPTURE`; clipboard excluded from history and roaming, cleared after 30 s if unchanged |
| A9 | **Online guesser at the unlock screen** | Guess master password interactively | Argon2id cost per attempt + rising delay after failures |
| A10 | **Brute-force against a stolen *unlocked-then-locked* machine** (memory dump after lock) | Find keys in RAM | Keys wiped on lock (`ZeroMemory`, libsodium secure memory); plaintext lifetimes kept short. Best effort; see limits below |

### Out of scope (stated honestly)

| Adversary | Why we can't fully defend |
|---|---|
| **Malware running as the same user while the vault is unlocked** (keyloggers, memory scrapers, injected DLLs) | It can read what the user sees and what the process holds. We reduce exposure (short lifetimes, capture blocking) but cannot prevent it. |
| **Compromised OS, kernel or administrator** | Can read any process memory, install drivers, replace binaries. |
| **User exporting to plaintext CSV and leaving it around** | We warn, require re-entering the master password, and offer delete-after-import, but cannot control the file afterwards. Secure deletion on SSDs cannot be guaranteed. |
| **Physical attacks on a running, unlocked machine** (cold boot, DMA) | Mitigated by OS features (BitLocker, Kernel DMA protection), not by us. |
| **A weak master password without the Secret Key** | Argon2id slows guessing but cannot save a password like `summer2024`. We show a strength meter and recommend the Secret Key. |
| **Rollback to an older, validly encrypted vault file** | An attacker with file write access can replace the vault with an older genuine copy. We keep a monotonic counter in the DPAPI-protected local state to *detect* this on the same machine (Phase 2), but cannot prevent it across machines. |

## 4. Known residual risks and limits

- **.NET strings cannot be reliably wiped.** Secrets shown in WinUI text boxes become managed
  strings. We keep secrets in `byte[]`/`SecretBuffer` wherever possible, avoid string
  conversions in Core, and never log them.
- **GC may copy managed arrays** before they are pinned. `SecretBuffer` allocates pinned arrays
  from the start; long-lived keys live in libsodium-managed memory (NSec `Key`).
- **Windows Hello unlock** stores a second copy of the Vault Key wrapped by a key derived from a
  TPM-backed Hello signature. Anyone who can get Windows Hello to sign as the user (the user
  themselves, or malware while the user approves a Hello prompt) can unlock. We limit this with
  a forced master-password unlock after reboot and at least every 7 days.
- **`item_hosts` link table** reveals *which* items share a host (not what the host is). Accepted
  trade-off (PLAN.md §3.3).
- **Item sizes.** Ciphertext length leaks approximate plaintext length. Payloads are padded to
  256-byte buckets to blur this.
- **Timestamps and item types** are plaintext by design (needed for sorting and migrations).

## 5. Security requirements traced to mitigations

| Requirement | Enforced by |
|---|---|
| No custom crypto | `docs/CRYPTO_SPEC.md`; code review; analyzers CA5350/5351/5394 as errors |
| No `System.Random` | Analyzer CA5394 (error) + architecture test |
| Crypto only in Vault.Core | Dependency rule + architecture tests |
| Every sensitive field encrypted | Phase 2 raw-database scan test |
| Secrets never logged | Code review; no logging framework in Core; Phase 8 log scan test |
| Hostile input handling | Limits + fuzzing (Phase 4) + malicious IPC client test (Phase 5) |
| No network by default | Architecture test (Phase 8: no `HttpClient` outside opt-in features) |
| Supply chain | Central package versions, lock files, NuGet audit, pinned CI actions, Dependabot, CodeQL |

## 6. Open questions (resolve before the phase that needs them)

1. Exactly how "master password required after restart" is enforced for Windows Hello
   (Phase 3). Proposal in CRYPTO_SPEC §7.
2. Extension-side storage of the pairing key: `chrome.storage.session` (lost on browser restart,
   needs re-pairing confirmation) vs. `chrome.storage.local` (persists, readable by anyone with
   profile access). Decide in Phase 5.
3. Rollback detection counter: deferred from Phase 2 to Phase 3, because it needs DPAPI-protected
   local state that belongs to the app, not to the storage library. Until then an attacker with
   write access can swap in an older genuine vault file undetected.

## 12. Phase 7 notes (installer, signing, updates)

- Per-user install (no elevation); uninstall never deletes the vault, backups or settings.
- Release workflow: tests gate packaging; our binaries, the MSI and the bundle are Authenticode-signed
  with a certificate from a protected `release` environment; the decoded .pfx is deleted in an
  `always()` step; signatures are verified before publishing; SHA256SUMS for every artifact; releases
  are drafts that a human publishes.
- Update check: opt-in, two anonymous HTTPS GETs, Ed25519-verified manifest (CRYPTO_SPEC §15), no
  automatic download/install, no rollback offers. A compromised feed host can at most hide updates.
- Residual: if the update signing key or the code-signing certificate leaks, an attacker could
  advertise a malicious installer. Keep both in CI secrets with environment protection; rotate the
  update key by shipping a new public key in a signed release.
- Residual: unsigned development builds rely only on path checks between app and native host.

## 11. Phase 6 notes (browser extension)

- No content scripts by default and no host permissions: a malicious page cannot talk to the
  extension or trigger a fill. Fill requires a click in the popup (or the shortcut), which also
  grants `activeTab` for that tab only.
- The origin sent to the app comes from the browser's tab URL, not from page script; the app
  enforces https + same eTLD+1 and re-checks at fill time; the injected function re-checks
  `location.origin`, refuses iframes and fills only visible fields (honeypot and look-alike tests
  in Playwright).
- Popup messages are accepted only from extension pages; the optional capture script can only
  report a submission from a top-level https frame matching the sender URL.
- Pairing key: non-extractable CryptoKey in IndexedDB. Anyone with the browser profile can still
  *use* it while the browser runs (same-user malware is out of scope), but the vault must also be
  unlocked and every request is origin-checked by the app.
- Captured logins (opt-in) live in `chrome.storage.session` (memory only, trusted contexts only) and
  are dropped when the tab closes or the user dismisses them.
- Residual: once filled, the password is in the page's DOM, where page scripts can read it. That is
  inherent to form filling; the exact-site rule is the protection.

## 10. Phase 5 notes (native host and IPC)

- Layers a local attacker must defeat to get a password over IPC: (1) Chrome's `allowed_origins`
  plus the host's own origin allow list, (2) pipe ACL (current user only, NETWORK denied),
  (3) app-side check that the client is our `VaultHost.exe` (path; signature when signed),
  (4) pairing key from a user-confirmed 6-word code, (5) per-session AES-GCM with strict sequence
  numbers, (6) vault unlocked, (7) app-side origin rules (https, same eTLD+1, re-checked at fill).
- Pipe squatting is detected (`FILE_FLAG_FIRST_PIPE_INSTANCE`): if another process owns the name,
  the app disables browser integration instead of joining it; the host also verifies the server is
  `Vault.App.exe`. Even a squatter that got frames would only see ciphertext.
- The native host never parses message content beyond the 64 KiB size check and never writes
  anything but frames to stdout.
- `logins` never returns secrets; item ids never leave the app (opaque per-session handles).
- Pairing prompts are rate-limited (one pending, 10 s cooldown, 2-minute timeout) so a hostile
  local process cannot spam approval dialogs.
- Residual: malware running as the same user could patch `VaultHost.exe` in a per-user install
  directory; when unsigned (dev builds) only the path is checked. Same-user malware is out of scope
  (§3); signed releases (Phase 7) close the gap.

## 9. Phase 4 notes (import / export)

- All importers are fed from a single size-checked byte buffer (32 MiB) and enforce row (100 000),
  column (64) and cell (64 KiB) limits; SSH keys 64 KiB, ssh_config 1 MiB / 10 000 hosts.
- Nothing is ever evaluated: CSV/XLSX formulas are plain text (XLSX: only the cached value is read),
  macros are never touched, ssh_config `Include` is never followed, `Match` is never evaluated.
- XLSX: Open XML SDK in read-only mode with `MaxCharactersInPart` (zip-bomb guard); any exception
  from the third-party parser becomes `ImportFormatException`.
- SSH keys: only public blobs are parsed (bounds-checked); private keys are stored verbatim and never
  decrypted by the importer.
- Error and warning messages report row numbers, never cell contents.
- Imports are all-or-nothing (single transaction); imported records always get fresh random ids.
- Plaintext CSV export requires re-entering the master password plus an explicit acknowledgement and
  guards against CSV/formula injection.
- Deleting the plaintext source is best effort (overwrite + delete); the UI states that SSDs, synced
  folders and shadow copies may keep the data.
- Fuzzing: see `docs/FUZZING.md`.

## 8. Phase 3 notes (desktop app)

- Whole main window is excluded from capture (`WDA_EXCLUDEFROMCAPTURE`), so screenshots, recording
  and screen sharing show it black.
- Clipboard: every copy uses `IsAllowedInHistory = false, IsRoamable = false`; secrets are cleared
  after 30 s (configurable 5–300 s) only if the clipboard still holds the same value (SHA-256 compare).
- Auto-lock: system-wide idle (`GetLastInputInfo`), workstation lock / user switch
  (`WTSQuerySessionInformation`), sleep/resume (sampling gap ≥ 30 s), optional minimize, window close
  and unhandled exceptions. Lock wipes keys, clears the index and closes the file.
- Text boxes have spell check and text prediction disabled so values never reach input dictionaries.
- Unlock throttling persists across restarts (plain JSON: it only limits guessing through this UI;
  offline attackers face Argon2id instead).
- Secret Key device copy: DPAPI CurrentUser with vault-id entropy.
- Copy-SSH-command output is built only from allow-listed characters, so a crafted hostname such as
  `-oProxyCommand=...` cannot become an ssh option.
- Residual: ViewModels hold field values as .NET strings while an item is open (WinUI text controls
  require strings). They become garbage when the editor closes and the vault locks, but cannot be
  wiped deterministically.
- Residual: in unpackaged desktop apps the Windows Hello prompt is not parented to our window and can
  appear behind it. Cosmetic, not a security issue.
- Rollback detection (open question 3) is moved to Phase 8.

## 7. Phase 2 notes

- The vault file is parsed as hostile input: schema objects are whitelisted (no triggers/views),
  `trusted_schema=OFF`, integrity check on open, header shape validated, all SQL parameterized.
- Tampered or swapped records fail authentication and are reported per record, so one bad row
  cannot hide the rest of the vault and cannot be silently accepted.
- Plaintext `deleted_at` is advisory; the authenticated payload decides whether an item is trashed.
- Acceptance test: a populated vault and its backup are scanned byte-for-byte (UTF-8, UTF-16 LE/BE,
  upper/lower case) for every fake secret, hostname, URL and IP; none may appear.

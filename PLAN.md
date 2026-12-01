# Password Vault: Build Plan and Pathway

A local-first, zero-knowledge password manager for Windows, with a WinUI 3 desktop app, a Chrome (and Edge) extension, and support for server credentials, SSH keys, API keys and IP addresses.

This document is the roadmap. Work through it phase by phase with Claude Code in VS Code. Each phase has its own goal, the work to do, a starter prompt, and a "done when" checklist. Keep `CLAUDE.md` (the rules file) in the repo root so Claude follows the security rules on every task.

---

## 1. Recommended stack

| Layer | Choice | Why |
|---|---|---|
| Language | **C# on .NET 10 (LTS)** | Memory-safe, first-class WinUI support, strong built-in crypto APIs, supported into late 2028. |
| Desktop UI | **WinUI 3 (Windows App SDK, latest stable)** | Native, modern Windows UI (Fluent design). |
| UI pattern | **MVVM with CommunityToolkit.Mvvm** | Keeps the security logic out of UI code, so it can be tested. |
| Cryptography | **libsodium via `NSec.Cryptography`**, plus .NET `System.Security.Cryptography` | Argon2id (key derivation), XChaCha20-Poly1305 (encryption), X25519 (pairing). These are proven, audited building blocks. Never write your own crypto. |
| Storage | **SQLite (`Microsoft.Data.Sqlite`)** holding **encrypted item blobs** | One file, reliable, transactional. Every secret field is encrypted before it reaches the database. |
| Windows unlock | **Windows Hello (`KeyCredentialManager`)** plus the TPM | Fast unlock without typing the master password every time. |
| Browser extension | **TypeScript + Manifest V3 + Vite** | The current Chrome extension standard. The same build also works in Edge, Brave and other Chromium browsers. |
| Extension ↔ app link | **Chrome Native Messaging → small C# host exe (Native AOT) → named pipe → desktop app** | No network ports open, no local web server. Only Chrome can start the host, and only for your extension's ID. |
| Import | **CsvHelper** (CSV/TSV/TXT), **ClosedXML** (Excel .xlsx) | Mature, MIT-licensed libraries. |
| Installer | **WiX Toolset v5+ (MSI)**, self-contained Windows App SDK | A real installable app. It can also register the Chrome native-messaging host in the registry (MSIX makes that hard; see §9). |
| Code signing | **Authenticode certificate** (or Azure Trusted Signing) | Windows SmartScreen trust, and lets the app check that the native host is genuine. |
| Tests | **xUnit**, **FluentAssertions**, **Vitest** + **Playwright** (extension), **SharpFuzz** (importer fuzzing) | |
| CI and security scans | **GitHub Actions**, **CodeQL**, **Dependabot**, Roslyn security analyzers | |

### Do you need C++?

**No, and I recommend you don't use it for v1.** Everything here, including the low-level Windows calls (locking memory, blocking screen capture, named pipe security), can be done from C# with P/Invoke. C++ is not memory-safe, so putting it in the most sensitive part of a password manager *adds* risk. Your "hard to break" goal is better served by C# plus libsodium, which is already a hardened native C library that you call from C#.

If you later want a native core (for example to share it with a Mac or Linux version), choose **Rust** over C++ for that piece.

---

## 2. Security architecture (the part that makes it hard to break)

### 2.1 Key hierarchy

```
Master password ─┐
                 ├─ Argon2id (memory-hard; 64–256 MiB, tuned to ~0.5–1 s) ──► Key-Encryption Key (KEK)
Random salt ─────┘                                                           │
                                                                             ▼
                                    Vault Key (random 256-bit) ◄── wrapped (encrypted) by KEK
                                             │
                                             ▼
                          Per-item keys (random 256-bit) ◄── wrapped by Vault Key
                                             │
                                             ▼
                          Item payload (JSON) ◄── XChaCha20-Poly1305 with per-item key
```

- **The master password is never stored**, not even as a hash. Proof that it's correct comes from successfully decrypting the vault key (the AEAD authentication tag fails if it's wrong).
- **Changing the master password** only re-wraps the Vault Key. Items aren't re-encrypted.
- **Windows Hello unlock**: a second copy of the Vault Key is wrapped by a key derived from a Windows Hello / TPM-backed credential. Require the master password again after a restart and at least every 7 days (configurable).
- **Optional "Secret Key"**: a random 128-bit value mixed into the key derivation, stored only on this device and on a printed recovery sheet. It makes a stolen vault file practically impossible to brute-force, even with a weak master password.
- KDF parameters, algorithm IDs and the format version are stored in the vault header, so you can strengthen them later without breaking old vaults.

### 2.2 What gets encrypted

Everything sensitive: titles, usernames, passwords, URLs, **IP addresses**, hostnames, ports, notes, SSH keys and API keys. The only plaintext fields in the database are the item ID, item type, created/modified timestamps and the format version. Search runs on an in-memory index built after unlock and discarded on lock.

### 2.3 Runtime protections

- **Auto-lock** on idle (default 5 minutes), on Windows lock/sleep/user switch, and when the window is minimized (optional).
- **Clipboard**: copy with `ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false }`, so secrets never enter Windows clipboard history or cloud sync. Clear it after 30 s, but only if it still holds what you put there.
- **Screen capture**: `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on windows that show secrets.
- **Memory**: hold keys in `byte[]` / libsodium secure memory, wipe with `CryptographicOperations.ZeroMemory`, and keep plaintext alive as briefly as possible. Be realistic: .NET strings can't be reliably wiped, so keep secrets out of strings where you can and never log them.
- **Brute-force throttling** on unlock attempts (rising delay).
- **Password generator** uses `RandomNumberGenerator` only.
- **Atomic, versioned saves**: write to a temp file, flush, then replace. Keep the last N encrypted backups.

### 2.4 Threat model (write `docs/THREAT_MODEL.md` in Phase 0)

| Protects against | Does NOT protect against (state this honestly) |
|---|---|
| Stolen laptop or stolen vault file | Malware running as the same user while the vault is unlocked (keyloggers, memory scrapers) |
| Other Windows users on the same PC | A compromised OS or admin-level attacker |
| Malicious websites trying to trick autofill | A user who exports to plaintext CSV and leaves it lying around |
| Other extensions or processes impersonating the extension or the app | |
| Network attackers (there is no network in v1) | |

---

## 3. Data model

### 3.1 Item types

| Type | Fields |
|---|---|
| **Web Login** | title, URLs (several), username, password, TOTP secret (optional), notes, **linked hosts/IPs** |
| **Server Login** | title, hostname, **IP addresses (several)**, port, protocol (SSH/RDP/FTP/SFTP/DB/Other), username, password, environment (prod/staging/dev), notes |
| **SSH Key** | title, private key (OpenSSH/PEM/PPK), passphrase, public key, fingerprint (SHA256, auto-computed), key type (ed25519/rsa/ecdsa), username, **linked hosts/IPs and ports** |
| **API Key** | title, service, key ID, secret, endpoint URL, environment, scopes, expiry date (with reminder), **allowed/source IPs** |
| **Secure Note** | title, body |
| **Database Credential** *(nice to have)* | engine, host, **IPs**, port, database, username, password, connection string |

### 3.2 Hosts and IP addresses (first-class, so one server links to everything)

Make **Host** its own entity, linked many-to-many to items. One server's IPs then show up on its SSH key, its root login and its web panel login, and a search for an IP finds all three.

```csharp
public sealed record Host(
    Guid Id,
    string Label,                 // "prod-db-01"
    string? Hostname,             // "db01.example.com"
    List<IpEntry> Addresses,
    int? DefaultPort,
    string? Environment,          // prod / staging / dev
    string? Notes);

public sealed record IpEntry(
    string Value,                 // "10.0.4.17", "2001:db8::5", or "10.0.4.0/24"
    IpKind Kind,                  // V4, V6, CidrV4, CidrV6
    string? Label);               // "public", "private", "VPN", "bastion"

// Item ↔ Host link carries per-link details
public sealed record HostLink(Guid HostId, int? Port, string? Username, string? Role); // Role: "jump host", "target"
```

- Validate with `IPAddress.TryParse` and `IPNetwork.TryParse` (built into .NET 8+). Store the normalized form.
- Features: search by IP or CIDR ("show everything in 10.0.4.0/24"), "copy `ssh user@ip -p port`" button, and a duplicate-IP warning.
- Hosts and IPs are encrypted like every other field (see §2.2).

### 3.3 Storage layout (SQLite)

```
vault_header(id, format_version, kdf_algo, kdf_params, salt, wrapped_vault_key, wrapped_vault_key_hello, created_at)
items(id, type, encrypted_key, encrypted_payload, created_at, modified_at, deleted_at)
hosts(id, encrypted_payload, modified_at)
item_hosts(item_id, host_id, encrypted_link_payload)
attachments(id, item_id, encrypted_key, encrypted_blob)       -- for key files later
```

`item_hosts` gives away which items share a host, but not what the host is. That's an accepted trade-off. To hide even that, store the links inside the encrypted item payload instead.

---

## 4. Chrome extension design

```
[Web page] ◄─ content script (fill only on user click)
     │
[Extension service worker (MV3)] ── chrome.runtime.connectNative ──►
[VaultHost.exe (C#, Native AOT)] ── named pipe (current-user ACL) ──► [WinUI Desktop App: holds unlocked vault]
```

- **The extension never stores the vault.** It asks the desktop app for "credentials matching this site" and gets back only those.
- **Pairing**: on first connect the app shows a 6-word code; the user confirms it in both places; both sides then derive a shared key with X25519. All messages are encrypted end-to-end with that key, so even the native host and the pipe only carry ciphertext.
- **Named pipe security**: the ACL allows only the current user's SID. The app checks the connecting process's path and Authenticode signature (`GetNamedPipeClientProcessId`).
- **Native host manifest** `allowed_origins` lists only your extension ID. Pin the ID during development with the manifest `key` field.
- **Origin matching** uses eTLD+1 from the Public Suffix List and requires an exact scheme match (https). Never fill over http, in cross-origin iframes, or into hidden fields.
- **Fill on user action only** (clicking the field icon, popup or keyboard shortcut). No silent autofill on page load; that's how "autofill harvesting" attacks work.
- **Save prompt**: detect form submission and offer "Save to Vault?"
- Minimal permissions: `nativeMessaging`, `activeTab`, `storage`, `scripting`. Avoid `<all_urls>` host permissions if you can.
- Strict content security policy, no remote code, no `eval`.

---

## 5. Import

### 5.1 File formats

| Format | Library | Notes |
|---|---|---|
| CSV | CsvHelper | Detect delimiter and encoding (UTF-8 with or without BOM, UTF-16) |
| Tab-delimited (.tsv / .txt) | CsvHelper with `\t` | |
| Plain .txt | Custom parser | Supports `key: value` blocks separated by blank lines, and delimited lines |
| Excel (.xlsx) | ClosedXML | Pick the sheet, detect the header row. Never execute macros (.xlsm is read as data only). |
| OpenSSH key files / PuTTY .ppk | Custom + `SshNet.Security` / own parser | Read the key, compute the fingerprint, keep the passphrase |
| `~/.ssh/config` | Custom parser | Creates **Hosts** (HostName/IP, Port, User, IdentityFile) and links them to imported keys. Very useful for your server use case. |

### 5.2 Browser imports

| Source | How |
|---|---|
| Chrome / Edge / Brave / Opera / Vivaldi | User exports **Passwords CSV** from browser settings (`name,url,username,password,note`) |
| Firefox | Exported CSV (`url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged`) |
| Safari | Exported CSV (`Title,URL,Username,Password,Notes,OTPAuth`) |
| Other password managers (later) | Bitwarden JSON/CSV, KeePass XML, LastPass CSV, 1Password .1pux |

**Do not read browser password databases directly** (Chrome's `Login Data` file). Since Chrome 127 those passwords use app-bound encryption, so it won't work reliably, and it's exactly what password-stealing malware does. Antivirus will flag your app. Use the browser's own CSV export.

### 5.3 Import wizard UX

1. Pick a file → auto-detect the format/browser profile.
2. **Column mapping** screen (auto-mapped, user can change it), and pick the target item type (Web Login / Server Login / API Key...).
3. Preview the first 20 rows with passwords masked.
4. **Duplicate detection** (same URL + username, or same host + username): skip / merge / keep both.
5. Import in one transaction (all or nothing).
6. Show a warning that the exported CSV holds plaintext passwords, with a "Delete source file" button (overwrite then delete). Explain honestly that on SSDs secure deletion can't be guaranteed, so the user should empty the Recycle Bin and not sync that folder.

Importers must treat every file as hostile: size limits, row limits, no formula evaluation, and fuzz tests (Phase 4).

### 5.4 Export

- **Encrypted export** (default): a portable vault file protected by a separate export password.
- **Plaintext CSV**: only after re-entering the master password, with a clear warning.

---

## 6. Solution structure

```
PasswordVault/
├─ NxtVault.slnx                 # solution (repo root is NxtVault/)
├─ CLAUDE.md                     # rules for Claude Code (security guardrails)
├─ PLAN.md                       # this file
├─ docs/
│  ├─ THREAT_MODEL.md
│  ├─ CRYPTO_SPEC.md             # exact algorithms, parameters, file format
│  └─ IPC_PROTOCOL.md            # extension ↔ app message schema
├─ src/
│  ├─ Vault.Core/                # crypto, key hierarchy, domain models (no UI, no I/O)
│  ├─ Vault.Storage/             # SQLite repository, migrations, backups
│  ├─ Vault.Import/              # CSV/TSV/TXT/XLSX/browser/SSH importers + exporters
│  ├─ Vault.Ipc/                 # shared message contracts, pairing, pipe protocol
│  ├─ Vault.Presentation/        # ViewModels + service contracts (platform-neutral, unit-tested)
│  ├─ Vault.App/                 # WinUI 3 app (Views, Windows platform services)
│  └─ Vault.NativeHost/          # console exe launched by Chrome (Native AOT)
├─ extension/                    # TypeScript MV3 extension (Vite)
│  ├─ src/background/  src/content/  src/popup/
│  └─ manifest.json
├─ tests/
│  ├─ Vault.Core.Tests/          # includes crypto known-answer tests
│  ├─ Vault.Storage.Tests/
│  ├─ Vault.Import.Tests/        # + sample files from every browser
│  ├─ Vault.Ipc.Tests/
│  └─ Vault.Fuzz/
├─ installer/                    # WiX project
└─ .github/workflows/            # build, test, CodeQL
```

**Dependency rule:** `Core` depends on nothing. `Storage`, `Import` and `Ipc` depend on `Core`. `App` and `NativeHost` sit on top. This keeps the crypto testable and stops UI code from touching keys directly.

---

## 7. Phased pathway (do these in order with Claude Code)

Each phase ends with working, tested code. Commit at the end of every phase. Paste the starter prompt into Claude Code in VS Code, with `CLAUDE.md` in the repo.

### Phase 0: Foundation (about 1 week)
**Goal:** repo, solution, docs, CI.
- Create the solution and projects from §6, `Directory.Build.props` (nullable on, warnings as errors, analyzers on), `.editorconfig`.
- Write `THREAT_MODEL.md` and `CRYPTO_SPEC.md` from §2.
- GitHub Actions: build + test + CodeQL. Turn on Dependabot.

> **Prompt:** "Read PLAN.md and CLAUDE.md. Do Phase 0: create the .NET 10 solution with the projects and dependency rules from §6, Directory.Build.props with nullable and warnings-as-errors, a GitHub Actions workflow that builds and tests, and draft docs/THREAT_MODEL.md and docs/CRYPTO_SPEC.md from §2. Don't write any app logic yet."

**Done when:** `dotnet build` and `dotnet test` pass in CI. The docs exist and you've reviewed them.

### Phase 1: Crypto core (1–2 weeks), the most important phase
**Goal:** `Vault.Core` can create, unlock, lock and re-key a vault in memory.
- Argon2id KDF with calibration; key wrapping; per-item encryption with XChaCha20-Poly1305 and associated data (item ID + type + version, so a ciphertext can't be swapped between items).
- `SecretBuffer` type that wipes itself on dispose.
- Password generator (length, character sets, passphrases).
- Tests: known-answer vectors, wrong password fails, tampered ciphertext fails, items can't be swapped, re-key works.

> **Prompt:** "Do Phase 1 from PLAN.md. Implement the key hierarchy in §2.1 in Vault.Core using NSec (libsodium): Argon2id with calibration, vault key wrapping, per-item XChaCha20-Poly1305 with associated data binding item id/type/version. Add a disposable SecretBuffer that zeroes memory. Write thorough xUnit tests including tamper and wrong-password cases. Follow CRYPTO_SPEC.md exactly and update it if anything changes."

**Done when:** all tests pass, and you've read through the crypto code yourself or had someone review it.

### Phase 2: Storage and data model (1–2 weeks)
**Goal:** encrypted SQLite vault with all item types, Hosts and IPs.
- Schema from §3.3, migrations, atomic save, rotating encrypted backups.
- Item types from §3.1, `Host` / `IpEntry` / `HostLink` from §3.2, IP and CIDR validation and normalization.
- In-memory search index (title, URL, username, hostname, **IP, including CIDR range queries**).

> **Prompt:** "Do Phase 2 from PLAN.md. Build Vault.Storage with the SQLite schema in §3.3 where only ids, type and timestamps are plaintext. Add all item types from §3.1 and the Host/IpEntry/HostLink model from §3.2 with IPv4/IPv6/CIDR validation. Add an in-memory search index that supports searching by IP and by CIDR range. Atomic writes plus last-10 encrypted backups. Tests for everything, including opening the raw .db file and asserting no plaintext secrets or IPs appear."

**Done when:** a test that scans the raw database file finds no plaintext secrets, hostnames or IPs.

### Phase 3: WinUI 3 desktop app (2–4 weeks)
**Goal:** a usable app.
- Screens: first-run setup (master password strength meter, recovery sheet), unlock (password / Windows Hello), vault list with filters by type/tag/environment, item editors for each type, **Hosts view** (one server with all its linked logins, keys and API keys), password generator, settings.
- Services: auto-lock, clipboard with clear and no-history, screen-capture block, Windows Hello unlock, "copy SSH command".
- Packaging check: unpackaged, self-contained Windows App SDK.

> **Prompt:** "Do Phase 3 from PLAN.md. Build the WinUI 3 app in Vault.App with CommunityToolkit.Mvvm. Screens and services as listed in Phase 3. ViewModels must call Vault.Core/Storage through interfaces; no crypto in views. Implement the runtime protections in §2.3. Start with setup + unlock + list + Web Login editor, then add the other item types and the Hosts view."

**Done when:** you can create a vault, add one of each item type, link an SSH key and a server login to the same host, lock, and unlock with Windows Hello.

### Phase 4: Import and export (1–2 weeks)
**Goal:** everything in §5.
- Importers + wizard UI. Sample test files for each browser and format (fake data only).
- Fuzz the parsers with SharpFuzz.

> **Prompt:** "Do Phase 4 from PLAN.md. Implement the importers in §5.1 and §5.2 and the wizard in §5.3, plus encrypted and plaintext export (§5.4). Create fake sample export files for Chrome, Edge, Firefox, Safari, an .xlsx, a TSV, a key:value .txt, and an ssh config, and test each one. Add size and row limits and a SharpFuzz harness for each parser."

**Done when:** every sample imports correctly, duplicates are handled, and the fuzzers run for an hour without crashing.

### Phase 5: Native host and IPC (1–2 weeks)
**Goal:** a secure channel from browser to app.
- `Vault.NativeHost` (Native AOT): reads Chrome's length-prefixed JSON on stdin/stdout and relays it to the pipe.
- Named pipe server in the app: current-user ACL, client signature check, pairing with X25519 plus confirmation code, encrypted messages, replay protection (counters/nonces).
- Document the messages in `IPC_PROTOCOL.md`: `hello`, `pair`, `getLoginsForOrigin`, `fill`, `saveLogin`, `generatePassword`, `lockState`.

> **Prompt:** "Do Phase 5 from PLAN.md. Build Vault.NativeHost as a Native AOT console app implementing Chrome native messaging framing, and a named pipe server in Vault.App with the security in §4 (current-user ACL, caller signature check, X25519 pairing with a user-confirmed code, encrypted and replay-protected messages). Write docs/IPC_PROTOCOL.md first, then implement it, then add tests including a fake malicious client."

**Done when:** an unpaired or unsigned client is rejected, and a paired test client can fetch logins for one origin only.

### Phase 6: Chrome extension (2–3 weeks)
**Goal:** autofill and save in Chrome and Edge.
- MV3 service worker, content script with field detection, popup UI (search, fill, generate, lock status).
- Pairing flow, origin matching with the Public Suffix List, fill on user action only, save prompt on submit.
- Vitest unit tests + Playwright end-to-end tests against local test pages, including phishing look-alike domains and iframe attacks.

> **Prompt:** "Do Phase 6 from PLAN.md. Build the MV3 extension in /extension with TypeScript and Vite, following §4 exactly: minimal permissions, fill only on user action, eTLD+1 matching with the Public Suffix List, no filling in cross-origin iframes or over http. Talk to the app only through the protocol in docs/IPC_PROTOCOL.md. Add Playwright tests with local pages covering login forms, look-alike domains and malicious iframes."

**Done when:** it fills on real sites you use, and every attack test page is refused.

### Phase 7: Installer and signing (1 week)
**Goal:** a signed, installable MSI.
- WiX MSI: installs the app + native host, registers `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.yourname.vault` (plus Edge's key `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\...`), Start-menu shortcut, clean uninstall (removes registry keys, **keeps the vault** unless the user chooses otherwise).
- Sign every exe, dll and the MSI.
- Auto-update check (signed update manifest). **Opt-in and off by default** (CLAUDE.md rule 6); sends no vault data.
  Implemented as a notification only (Ed25519-signed manifest, CRYPTO_SPEC §15); it never downloads or installs.

> **Prompt:** "Do Phase 7 from PLAN.md. Create a WiX v5 installer in /installer for the self-contained app and native host, registering the native messaging host for Chrome and Edge under HKCU, with a clean uninstall that preserves the user's vault. Add a CI job that builds and signs the MSI using a certificate from GitHub secrets."

**Done when:** installs and uninstalls cleanly on a fresh Windows 11 VM and the extension connects after install.

### Phase 8: Hardening and release (ongoing)
- Run Claude Code's `/security-review` on every phase's changes; fix what it finds.
- Manual pen-test checklist: memory dump while locked (no keys present), vault file tampering, clipboard history, screen capture, IPC impersonation, importer abuse.
- Optional opt-in features: Have I Been Pwned breach check (k-anonymity API, only the first 5 hash characters leave the machine), password health report, API-key expiry reminders.
- **Before you trust it with real secrets, get an independent security audit.** This is standard for password managers and the single most valuable step for "hard to break".

### Later (v2 ideas)
- **SSH agent**: act as the Windows OpenSSH agent (`\\.\pipe\openssh-ssh-agent`), so `ssh` uses keys from the vault without them ever touching disk. A great fit for your server use case.
- TOTP code generator, file attachments, Firefox extension.
- End-to-end encrypted sync (self-hosted), mobile app.

---

## 8. Rough timeline

About **12–20 weeks** of part-time work for a solid v1, with Phases 1 and 5 needing the most care. Don't rush Phase 1; everything else depends on it.

## 9. Key decisions and trade-offs

| Decision | Chosen | Alternative | Reason |
|---|---|---|---|
| Native language | C# only | C++ helper DLL | Memory safety; P/Invoke covers the Windows APIs |
| Encryption | XChaCha20-Poly1305 (libsodium) | AES-256-GCM (.NET built-in) | Random 192-bit nonces remove the risk of nonce reuse. AES-GCM is also fine if you prefer zero extra dependencies. |
| Installer | WiX MSI | MSIX | MSIX virtualizes registry writes, which breaks native-messaging registration without extra work |
| Browser import | CSV export from the browser | Read browser databases | Reliability (app-bound encryption) and not looking like malware |
| Sync | None in v1 | Cloud sync | Local-only keeps the attack surface tiny; add E2E sync later |

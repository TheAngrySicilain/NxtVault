# NxtVault Cryptography Specification

Status: **Draft v0.2** (Phase 1, implemented in `Vault.Core`). Vault format version: **1**.
This document is normative: `Vault.Core` must implement exactly this. Any change to behaviour
described here must update this file in the same commit (CLAUDE.md).

> This design composes standard primitives in standard ways. It still needs an independent
> cryptographic review before NxtVault is trusted with real secrets (PLAN.md Phase 8).

## 1. Principles

1. Only the primitives in §2, only through NSec (libsodium) or `System.Security.Cryptography`.
2. Every ciphertext is AEAD and carries associated data (AD) that binds it to its exact place
   in the vault. Moving, swapping or relabelling a ciphertext must make decryption fail.
3. Every key has exactly one purpose. Subkeys are derived with HKDF and distinct `info` labels.
4. All randomness comes from the OS CSPRNG (`RandomNumberGenerator`) or libsodium `randombytes`.
5. The master password is never stored. Proof of a correct password is a successful AEAD
   decryption of the wrapped Vault Key.
6. Algorithm identifiers and parameters live in the header so they can be strengthened later.
7. Failure is uniform: any decryption/authentication failure surfaces as a single
   `VaultAuthenticationException` with no detail about which check failed.

## 2. Primitives

| Purpose | Primitive | Implementation | Sizes |
|---|---|---|---|
| Password KDF | **Argon2id v1.3** (`crypto_pwhash_argon2id`) | NSec `PasswordBasedKeyDerivationAlgorithm.Argon2id` | salt 16 B, output 32 B, parallelism 1 (libsodium fixed) |
| AEAD | **XChaCha20-Poly1305-IETF** | NSec `AeadAlgorithm.XChaCha20Poly1305` | key 32 B, nonce 24 B (random), tag 16 B |
| Key derivation from keys | **HKDF-SHA-256** (RFC 5869) | `System.Security.Cryptography.HKDF` | output 32 B |
| Key agreement (IPC) | **X25519** | NSec `KeyAgreementAlgorithm.X25519` (WebCrypto in the extension) | 32 B keys |
| IPC message AEAD | **AES-256-GCM** | `System.Security.Cryptography.AesGcm` (WebCrypto in the extension) | key 32 B, nonce 12 B = counter, tag 16 B |
| IPC key confirmation | **HMAC-SHA-256** | `System.Security.Cryptography.HMACSHA256` | 32 B |
| Hash / fingerprints | **SHA-256** | `System.Security.Cryptography.SHA256` | 32 B |
| Randomness | OS CSPRNG | `RandomNumberGenerator` (BCryptGenRandom) | n/a |
| Constant-time compare | n/a | `CryptographicOperations.FixedTimeEquals` | n/a |
| Local-only protection (Secret Key file, counters) | **DPAPI**, CurrentUser scope | `System.Security.Cryptography.ProtectedData` | n/a |

Forbidden: `System.Random`, MD5/SHA-1 for security, AES-ECB/CBC without MAC, RSA encryption,
hand-written MACs, counters or timestamps as AEAD nonces for at-rest data, any non-AEAD cipher.

## 3. Encodings

- Integers: little-endian, fixed width (`u8`, `u16`, `u32`, `i64`).
- UUIDs: 16 bytes in RFC 9562 (big-endian) byte order (`Guid.TryWriteBytes(span, bigEndian: true, ...)`).
  Item/host/vault ids are random (v4) UUIDs from the CSPRNG.
- Text: UTF-8, no BOM.
- **Labels** in AD and HKDF `info` are ASCII and always encoded as `u8 length || bytes`, so no two
  AD layouts can collide. Below, `L("x")` means that encoding of the string `NxtVault/v1/x`.
- **AEAD envelope** (every ciphertext stored anywhere): `nonce (24) || ciphertext || tag (16)`.
  The nonce is 24 fresh random bytes per encryption. Envelope length < 40, or a plaintext
  length > 16 MiB, is rejected before decryption (uniform authentication failure).
- **Padding**: plaintext payloads are padded with ISO/IEC 7816-4 (`0x80` then `0x00`s) to the next
  multiple of 256 bytes, always adding at least one byte. Unpadding happens only after AEAD
  verification succeeds; malformed padding is treated as an authentication failure.

## 4. Password handling and KDF

### 4.1 Password input

- The password is taken as UTF-8 bytes of the **NFC-normalized** text. No trimming.
- Normalization and encoding work on spans into pinned buffers that are wiped afterwards
  (`PasswordEncoding.FromChars`), so Core never creates a password `string`.
- Empty passwords, passwords over 4 096 chars, and invalid Unicode (lone surrogates) are rejected
  with messages that never echo the input. Strength is advised (UI), not enforced by crypto.

### 4.2 Argon2id parameters

| Field | Default | Floor (unlock refuses below) | Ceiling (unlock refuses above) |
|---|---|---|---|
| memory `m` | 256 MiB (262 144 KiB) | 64 MiB (65 536 KiB) | 1 GiB (1 048 576 KiB) |
| passes `t` | calibrated, ≥ 3 | 3 | 32 |
| parallelism `p` | 1 | 1 | 1 |
| salt | 16 random bytes | 16 bytes | 16 bytes |

The floor stops downgrade attacks via a tampered header; the ceiling stops a tampered header from
making unlock hang or exhaust memory.

**Calibration** (on vault creation; password change keeps the current cost unless new parameters
are supplied): with `m = 256 MiB`, time one derivation at `t = 3`; if it took less than 500 ms,
set `t = ceil(3 × 500 ms / elapsed)`, clamped to `[3, 32]`. If the derivation fails to allocate,
retry with 128 MiB, then 64 MiB. Never go below the floor; if even 64 MiB fails, vault creation fails.

### 4.3 Key hierarchy

```
MDK  = Argon2id(password, salt, m, t, p=1, len=32)
KEK  = HKDF-SHA256(IKM = MDK [|| SecretKey], salt = vault_id, info = L(kek-label), L=32)
         kek-label = "kek/password"            (no Secret Key)
                   = "kek/password+secret-key" (Secret Key enabled)
VK   = 32 random bytes  (created once per vault; rotated only by explicit re-key, §8.2)

Subkeys of VK (HKDF-Expand only; VK is already uniformly random):
  K_itemwrap = HKDF-Expand-SHA256(VK, info = L("subkey/item-wrap"), 32)
  K_host     = HKDF-Expand-SHA256(VK, info = L("subkey/host"), 32)
  K_link     = HKDF-Expand-SHA256(VK, info = L("subkey/item-host-link"), 32)

IK_i = 32 random bytes per item (created with the item; replaced if the item is re-keyed)
```

`MDK` is wiped as soon as `KEK` is derived. `KEK` is wiped as soon as `VK` is unwrapped.
VK is never used directly as an AEAD key.

### 4.4 Secret Key (optional)

- 16 random bytes (128 bits), generated at vault creation if the user opts in.
- Shown to the user once for the printed recovery sheet as `NV1-` + 30 Crockford Base32
  characters in six dash-separated groups of five: 26 characters encode the 16 key bytes
  (big-endian bit order, final 2 padding bits zero), then 4 check characters = the first 4
  Crockford Base32 characters of SHA-256(secret key bytes). The check only catches typos; it is
  not a security feature.
- Parsing is case-insensitive, ignores dashes/whitespace and the `NV1-` prefix, maps `I`/`L` → `1`
  and `O` → `0`, and rejects non-canonical padding bits, wrong length, or a failed check.
- Stored on this device at `%LOCALAPPDATA%\NxtVault\keys\<vault_id>.sk`, protected with DPAPI
  (CurrentUser) using `vault_id` as optional entropy.
- The header records only a flag `secret_key_required`; the key itself never enters the vault file.
- If the flag is set and the Secret Key file is missing, unlock asks for the recovery-sheet value.
- If the flag is clear, any supplied Secret Key is ignored. Clearing the flag in a tampered header
  changes both the KEK label and `header_params`, so unlock fails.
- Generating, formatting and parsing live in `Vault.Core` (`SecretKeyCodec`); the DPAPI file is
  written by the app (Phase 3), since Core does no I/O.

## 5. Vault header

Stored in table `vault_header` (single row). Plaintext fields:

| Field | Type | Notes |
|---|---|---|
| `vault_id` | 16 B | random UUID |
| `format_version` | u16 | `1` |
| `kdf_algo` | u8 | `1` = Argon2id v1.3 |
| `kdf_m_kib`, `kdf_t`, `kdf_p` | u32 each | §4.2 |
| `salt` | 16 B | |
| `secret_key_required` | u8 | 0/1 |
| `wrapped_vk` | envelope | §6.1 |
| `hello_*` | see §7 | optional |
| `created_at` | i64 unix ms | |

`header_params` = canonical encoding used inside AD:
`u8 kdf_algo || u32 kdf_m_kib || u32 kdf_t || u32 kdf_p || salt(16) || u8 secret_key_required`.

## 5a. Vault file (Phase 2, `Vault.Storage`)

- SQLite file, `PRAGMA application_id = 0x4E585456` ("NXTV"), `PRAGMA user_version = 1` (schema version).
- Tables: `vault_header` (single row, `singleton = 1`), `items`, `hosts`, `item_hosts`, `attachments`
  (PLAN.md §3.3). Ids are 16-byte BLOBs in RFC 9562 byte order; timestamps are INTEGER unix ms.
- Plaintext columns: ids, `items.type`, `created_at`/`modified_at`/`deleted_at`, `hosts.modified_at`,
  and the §5 header fields. Everything else is an AEAD envelope.
- Opened with `trusted_schema=OFF`, `cell_size_check=ON`, `secure_delete=ON`, `journal_mode=DELETE`,
  `synchronous=FULL`, `locking_mode=EXCLUSIVE`, `foreign_keys=ON`. On open the file must pass:
  application id, schema version, `quick_check`, an exact set of tables with no triggers, views or
  extra indexes, and exactly one header row. Any failure is a `VaultFormatException`.
- Every mutation is one SQLite transaction; re-key writes header, key wraps, hosts and links in a
  single transaction.
- Backups: SQLite online backup to `<name>.<UTC timestamp>.nxtbak.tmp`, fsync, rename to `.nxtbak`;
  the newest 10 are kept. Backups contain the same ciphertext as the vault.
- A record that fails authentication or holds invalid contents is not loaded and is reported
  (`VaultStore.Issues`), never silently dropped or "repaired". Links to missing items/hosts are
  reported as dangling.

### Payload encoding

Decrypted payloads are UTF-8 JSON (System.Text.Json source generation, camelCase, nulls omitted,
enums as strings, max depth 16, no comments or trailing commas, strict numbers). The item type is
not in the JSON; it comes from the authenticated `type` column. IP entries are
`{"value": "<normalized>", "label": "..."}` and are re-validated with the strict parser on read
(IPv4 dotted-quad only, no leading zeros, no zone ids, CIDR without host bits). Serialization
writes into pinned buffers that are wiped (`SecretBufferWriter`).

## 6. Records

Notation: `Seal(key, plaintext, AD)` = XChaCha20-Poly1305 with a fresh random nonce, output as an
envelope (§3).

### 6.1 Vault Key wrap (password)

```
wrapped_vk = Seal(KEK, VK,
  AD = L("vault-key/password") || vault_id || u16 format_version || header_params)
```

Binding `header_params` means flipping the Secret Key flag, the salt or any KDF parameter is
detected even when it would not otherwise change the derived key.

### 6.2 Item

Columns: `id`, `type`, `encrypted_key`, `encrypted_payload`, `created_at`, `modified_at`, `deleted_at`.

```
encrypted_key     = Seal(K_itemwrap, IK_i,
                      AD = L("item-key") || vault_id || item_id || u16 item_type || u16 format_version)
encrypted_payload = Seal(IK_i, Pad(UTF8(JSON payload)),
                      AD = L("item") || vault_id || item_id || u16 item_type || u16 format_version)
```

The JSON payload contains a `meta` object with the authoritative `created_at`, `modified_at` and
`deleted_at`. The plaintext columns are copies for sorting only; if they disagree with `meta`, the
app trusts `meta` and reports possible tampering. This prevents an attacker from silently
"un-deleting" or hiding items by editing plaintext columns.

### 6.3 Host

```
hosts.encrypted_payload = Seal(K_host, Pad(UTF8(JSON host)),
  AD = L("host") || vault_id || host_id || u16 format_version)
```

### 6.4 Item ↔ host link

```
item_hosts.encrypted_link_payload = Seal(K_link, Pad(UTF8(JSON link)),
  AD = L("item-host-link") || vault_id || item_id || host_id || u16 format_version)
```

### 6.5 Attachments (later)

Reserved: `Seal(IK_i, blob, AD = L("attachment") || vault_id || item_id || attachment_id || u16 format_version)`.

## 7. Windows Hello unlock (implemented in Phase 3: `HelloUnlock`, `VaultSessionService`)

Goal: unlock without typing the master password, but only within the same Windows logon session
in which the master password was last used, and never more than 7 days after that.

1. **Credential**: `KeyCredentialManager.RequestCreateAsync("NxtVault." + hex(vault_id), ReplaceExisting)`
   creates a TPM-backed RSA-2048 key gated by Windows Hello.
2. **Determinism check**: at enrolment, sign the same challenge twice. RSASSA-PKCS1-v1_5 is
   deterministic; if the two signatures differ, Hello unlock is disabled for this vault.
3. **Session secret**: on every successful *master-password* unlock, generate 32 random bytes
   `S_sess` and store them with `CredWrite` using `CRED_PERSIST_SESSION` (cleared by Windows on
   logoff and reboot).
4. **Challenge**: 32 random bytes `hello_challenge`, regenerated at every re-enrolment.
5. **Key**: `sig = Sign_Hello(hello_challenge)`;
   `K_hello = HKDF-SHA256(IKM = sig || S_sess, salt = hello_challenge, info = L("kek/hello"), 32)`.
6. **Wrap**:
   ```
   hello_wrapped_vk = Seal(K_hello, VK,
     AD = L("vault-key/hello") || vault_id || u16 format_version || hello_challenge || i64 hello_created_at)
   ```
7. **Unlock**: refuse (and delete the Hello wrap) if `now - hello_created_at > 7 days` (configurable
   down, not up), or if `S_sess` is missing. Otherwise sign, derive, open.
8. Re-enrol (steps 3–6) after a master-password unlock when `S_sess` is missing for this logon
   session or the enrolment is older than 24 hours (avoids a Hello prompt on every unlock while
   keeping the 7-day window rolling).

Implementation notes:
- Stored as `vault_header.wrapped_vault_key_hello` =
  `u8 version(1) || hello_challenge(32) || i64 hello_created_at_ms || envelope`. Any other length or
  version is a `VaultFormatException`.
- `S_sess` lives in Windows Credential Manager (`CRED_TYPE_GENERIC`, `CRED_PERSIST_SESSION`), target
  `NxtVault/hello-session/<vault_id>`.
- Signatures shorter than 64 or longer than 1024 bytes are rejected as authentication failures.
- An enrolment dated more than 5 minutes in the future is treated as expired.
- Changing the master password or re-keying deletes the enrolment in the same transaction as the
  header change, and deletes `S_sess`.
- An expired enrolment is deleted when detected.

Residual risk: see THREAT_MODEL §4.

## 8. Lifecycle operations

### 8.1 Change master password

The current password (and Secret Key, if required) is verified first by unwrapping the stored VK
and comparing it in constant time with the session's VK. Then: new salt (reusing the old salt is
rejected), same cost unless new parameters are supplied, new KEK, re-wrap VK (§6.1), delete the
Hello wrap and re-enrol. Items are not re-encrypted. The header is replaced atomically (Phase 2).

### 8.2 Re-key vault (VK rotation)

Requires the password (verified as in §8.1). New VK; re-wrap every `IK_i` with the new
`K_itemwrap`; re-encrypt all host and link payloads with the new `K_host`/`K_link`; wrap the new VK
under the existing KDF parameters. Every old record is authenticated before its replacement is
produced; any failure aborts the whole re-key. Item payloads are unchanged. One transaction.

### 8.3 Lock

Dispose every key object and `SecretBuffer`; clear the in-memory search index; drop decrypted
item caches. After lock, no key material remains in managed buffers owned by Vault.Core.

## 9. Memory handling

- Raw key bytes live in `SecretBuffer`: a pinned array (`GC.AllocateArray<byte>(n, pinned: true)`)
  that is wiped with `CryptographicOperations.ZeroMemory` on `Dispose` and in its finalizer.
- While unlocked, `VaultSession` holds the VK in a `SecretBuffer` (needed to re-wrap it on password
  change, re-key and Hello enrolment) and the three VK subkeys as NSec `Key` objects (libsodium
  memory) with `KeyExportPolicies.None`. Per-item keys exist only for the duration of one operation.
- `VaultSession` is thread-safe: `Lock()` from another thread waits for in-flight operations and
  later calls throw `ObjectDisposedException`.
- Maximum record payload: 16 MiB minus one padding block.
- No key or plaintext is ever converted to `string` inside Vault.Core.
- No key, password or plaintext appears in exception messages, `ToString()` or logs.

## 10. Unlock throttling

Failed unlocks add a delay before the next attempt: attempts 1–3 none, then 1, 2, 4, 8, 16, 30 s
(cap). The failure counter is stored DPAPI-protected next to the vault so restarting the app does
not reset it, and is cleared on success. (Argon2id cost is the main defence; this limits
interactive guessing.)

## 11. Password generator

- Random passwords (length 4–256): each character chosen with
  `RandomNumberGenerator.GetInt32(alphabet.Length)` (unbiased). Every enabled class must appear;
  otherwise the whole password is regenerated (rejection sampling keeps the distribution uniform
  over valid passwords). Optional exclusion of look-alikes `I l 1 O 0 o |`.
- Passphrases (4–20 words): EFF large wordlist (7 776 words, 12.9 bits/word), default 6 words
  (≈ 77 bits); optional capitalization (no entropy added) and one random digit appended to one
  random word (+ log2(10 × words) bits). The wordlist is embedded unmodified and hash-checked.
- Report entropy as `length × log2(alphabet)` or `words × log2(7776)` (+ digit bits).

## 12. IPC (implemented in Phase 5: `Vault.Core.Ipc`; wire format in `docs/IPC_PROTOCOL.md`)

- **Why AES-256-GCM here:** the browser extension can only use WebCrypto, which has no
  XChaCha20-Poly1305. AES-GCM is safe because every session derives fresh, direction-specific keys
  and nonces are strict counters (`00000000 || u64 BE seq`, seq ≥ 1), so a (key, nonce) pair is never
  reused. At-rest encryption stays XChaCha20-Poly1305.
- **Pairing:** ephemeral X25519 on both sides (app keys live in libsodium memory, never exported).
  `transcript = SHA-256(L("ipc/pair") || ext_pub || app_pub || ext_nonce || app_nonce || pairing_id)`;
  `K_pair = HKDF(shared, salt = transcript, info = L("ipc/pair-key"))`;
  code = `HKDF(shared, transcript, L("ipc/pair-code"), 24)` → six u32 BE mod 7776 → EFF words
  (≈ 77 bits; modulo bias < 2⁻²⁰ per word, irrelevant for a comparison code). libsodium rejects
  low-order points (all-zero shared secret).
- **Key confirmation:** `HMAC-SHA256(K_pair, L("ipc/pair-proof-ext"|"ipc/pair-proof-app"))`, compared in
  constant time, after the user confirmed the code in both places.
- **Sessions:** `K_e2a`/`K_a2e = HKDF(K_pair, salt = ext_nonce || app_nonce, info = L("ipc/e2a"|"ipc/a2e"))`;
  AD = `L("ipc/msg") || pairing_id || u8 direction || u64 BE seq`. Wrong seq, failed tag or a
  reflected message poisons the channel and closes the connection.
- **Storage:** `K_pair` in the app is DPAPI-protected (CurrentUser, pairing id as entropy); in the
  extension it is a non-extractable WebCrypto key (Phase 6).

## 13. Export (Phase 4)

- **Encrypted export** is a complete, independent vault file (§5a) with a new random vault id,
  its own export password, freshly calibrated (or supplied) KDF parameters and **no Secret Key**,
  so it can be opened on any device. Every non-trashed item, host and link is re-encrypted under
  the export vault's keys; because the vault id differs, no ciphertext from the source vault is
  reused or valid in it. Importing an export opens it like a vault (same checks, same failures)
  and gives every imported record a fresh random id.
- **Plaintext CSV** is produced only after the master password (and Secret Key) is re-verified
  (`VaultCrypto.VerifyPassword`, constant-time comparison of the unwrapped Vault Key). Cells that
  start with `= + - @ TAB CR` are prefixed with `'` to stop spreadsheet formula execution; the
  importer strips that prefix again for NxtVault CSV files.

## 14. Required tests (Phase 1)

- Known-answer tests: Argon2id (libsodium test vectors), XChaCha20-Poly1305
  (draft-irtf-cfrg-xchacha §A.3.1), HKDF-SHA256 (RFC 5869 test cases 1–3).
- Round trips for every record type.
- Wrong password fails; wrong Secret Key fails; missing Secret Key fails.
- Tamper: flip every byte of every envelope → fails. Modify each AD field (vault id, item id,
  type, version, header params) → fails.
- Swap: item A's payload under item B's id → fails; host ↔ link payload swap → fails.
- KDF params below floor or above ceiling → rejected before running Argon2id.
- Truncated/short envelopes and bad padding → uniform failure.
- Password change keeps items readable; re-key keeps items readable and old VK no longer opens.
- `SecretBuffer` is zeroed after `Dispose`.

## 15. Update manifest signature (Phase 7)

- Opt-in only (`AppSettings.CheckForUpdates`, default off). Development builds have no feed and never connect.
- Manifest: UTF-8 JSON ≤ 16 KiB, `{"product":"NxtVault","version","url"(https, no user info),"sha256"(64 hex),"published"}`.
- Signature: **Ed25519** (NSec) over `L("update-manifest") || manifest bytes` (domain separated, so no
  other Ed25519 signature by the same key can be replayed as a manifest), Base64 in `<manifest-url>.sig`.
- The 32-byte public key is compiled into the app at release time (`NxtVaultUpdatePublicKey`); the
  private key exists only as a CI secret. Verification happens before the JSON is parsed.
- Only a strictly newer version is reported (no rollback offers). Nothing is downloaded or installed
  automatically; the user downloads the Authenticode-signed installer and can compare its SHA-256.

## 16. Change log

| Version | Date | Change |
|---|---|---|
| 0.1 | 2026-11-30 | Initial draft (Phase 0). |
| 0.7 | 2026-11-30 | Phase 7: signed update manifest (§15, Ed25519). |
| 0.6 | 2026-11-30 | Phase 5: IPC crypto (§12), AES-256-GCM and HMAC-SHA256 added to §2 for IPC only. |
| 0.5 | 2026-11-30 | Phase 4: encrypted export format and plaintext export rules (§13); `VerifyPassword`. |
| 0.4 | 2026-11-30 | Phase 3: Windows Hello implemented (§7 notes, 24 h re-enrol rule, enrolment encoding). |
| 0.3 | 2026-11-30 | Phase 2: vault file format and hardening (§5a), payload encoding. No change to cryptographic formats. |
| 0.2 | 2026-11-30 | Phase 1 implementation details: calibration by linear scaling; Secret Key text = 26 + 4 check chars; password-change/re-key verify the current password; size limits; session key storage; generator options. No change to formats or derivations. |

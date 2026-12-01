# NxtVault IPC Protocol (extension ↔ desktop app)

Status: **v1, Phase 5.** Normative for `Vault.Core.Ipc` (crypto), `Vault.Ipc` (framing, messages,
dispatcher), `Vault.NativeHost` (relay), `Vault.App` (pipe server) and the extension (Phase 6).

```
[content script] → [extension service worker] ─ chrome.runtime.connectNative ─►
[VaultHost.exe]  ─ \\.\pipe\NxtVault.Ipc.v1.<user SID> ─► [Vault.App]
```

The native host and the pipe carry only the frames below; everything after the handshake is
end-to-end encrypted between the paired extension and the app.

## 1. Transport framing

| Hop | Framing | Max payload |
|---|---|---|
| Chrome ↔ native host (stdin/stdout) | Chrome native messaging: `u32 little-endian length || UTF-8 JSON` | 64 KiB (host rejects larger; Chrome limits host→browser to 1 MB) |
| Native host ↔ app (named pipe) | `u32 little-endian length || UTF-8 JSON` (same bytes, relayed unchanged) | 64 KiB |

A zero length, a length above the limit, truncated data, or invalid UTF-8/JSON closes the
connection. The native host never interprets message contents beyond the size check.

## 2. Who may connect

1. **Chrome/Edge**: the host manifest's `allowed_origins` lists only the NxtVault extension id. The
   host also checks its first command-line argument (`chrome-extension://<id>/`) against a built-in
   allow list and exits otherwise.
2. **Pipe**: created by the app with an ACL granting only the current user (and denying the
   NETWORK SID), `PIPE_REJECT_REMOTE_CLIENTS`, and `FILE_FLAG_FIRST_PIPE_INSTANCE` (the app refuses
   to start the server if another process already owns the name).
3. **Client process check (app side)**: `GetNamedPipeClientProcessId` → image path must be the
   `VaultHost.exe` next to `Vault.App.exe`; when the app is Authenticode-signed, the host must be
   validly signed by the same certificate.
4. **Server process check (host side)**: `GetNamedPipeServerProcessId` → image path must be the
   `Vault.App.exe` next to the host.
5. **Pairing** (§4): even a process that passes 2–4 cannot read or send anything without the
   pairing key, which requires a user-confirmed code.

## 3. Cryptography (see CRYPTO_SPEC §12)

| Purpose | Primitive |
|---|---|
| Key agreement | X25519 (NSec in the app, WebCrypto in the extension) |
| Key derivation | HKDF-SHA-256 |
| Message encryption | AES-256-GCM, 96-bit nonce = `00 00 00 00 || u64 BE seq`, 128-bit tag |
| Transcript / code | SHA-256, HKDF |

Labels use the CRYPTO_SPEC encoding `L("x")` = `u8 len || "NxtVault/v1/x"`. All binary values in
JSON are standard Base64 (with padding).

## 4. Pairing

```
ext → app  {"t":"pair_init","ext_pub":B64(32),"ext_nonce":B64(16)}
app → ext  {"t":"pair_offer","pairing_id":B64(16),"app_pub":B64(32),"app_nonce":B64(16)}
        both: shared     = X25519(own_priv, peer_pub)
              transcript = SHA-256( L("ipc/pair") || ext_pub || app_pub || ext_nonce || app_nonce || pairing_id )
              K_pair     = HKDF-SHA256(IKM = shared, salt = transcript, info = L("ipc/pair-key"), 32)
              code       = HKDF-SHA256(IKM = shared, salt = transcript, info = L("ipc/pair-code"), 24)
                           → six u32 big-endian values, each mod 7776 → EFF large wordlist words
        both show the 6-word code; the user confirms it matches in BOTH places.
ext → app  {"t":"pair_confirm","pairing_id":…,"proof":B64(HMAC-SHA256(K_pair, L("ipc/pair-proof-ext")))}
app → ext  {"t":"pair_done","pairing_id":…,"proof":B64(HMAC-SHA256(K_pair, L("ipc/pair-proof-app")))}
```

- The app keeps the pending pairing (ephemeral private key) in memory only until the user confirms
  in the app **and** a valid `pair_confirm` arrives; then it stores `{pairing_id, K_pair, created}`
  DPAPI-protected (CurrentUser) in `%LOCALAPPDATA%\NxtVault\pairings.dat`. Rejected/expired
  (2 minutes) pairings are discarded.
- The extension stores `pairing_id` and `K_pair` as a **non-extractable** WebCrypto key in
  IndexedDB only after the user confirmed and `pair_done`'s proof verified.
- At most one pending pairing at a time; new `pair_init` messages are refused for 10 s after one.
- Pairing works while the vault is locked (it grants no vault access by itself).
- Unpairing: the app's Settings list pairings and can revoke them; the extension can forget its key.

## 5. Session

```
ext → app  {"t":"hello","pairing_id":B64(16),"nonce":B64(16)}
app → ext  {"t":"hello_ok","nonce":B64(16)}          (or {"t":"error","error":"unknown_pairing"} and close)
        K_e2a = HKDF-SHA256(IKM = K_pair, salt = ext_nonce || app_nonce, info = L("ipc/e2a"), 32)
        K_a2e = HKDF-SHA256(IKM = K_pair, salt = ext_nonce || app_nonce, info = L("ipc/a2e"), 32)
then, each direction:
           {"t":"msg","seq":<n>,"ct":B64(AES-256-GCM(K_dir, nonce(seq), AD, plaintext))}
           AD = L("ipc/msg") || pairing_id || u8 dir (1 = ext→app, 2 = app→ext) || u64 BE seq
```

- `seq` starts at 1 in each direction and must be exactly previous + 1. Any gap, repeat,
  decryption failure, or unexpected frame type closes the session (replay protection; fresh
  nonces make every session's keys unique, so old sessions cannot be replayed into new ones).
- Unknown or revoked `pairing_id` → `error` + close. No information about the vault is ever sent
  before a valid session exists.

## 6. Requests (inside encrypted `msg` frames)

Every request: `{"id": <int>, "type": "<type>", ...}`. Every response:
`{"id": <same>, "ok": true, ...}` or `{"id": <same>, "ok": false, "error": "<code>"}`.

| type | Request fields | Response fields | Notes |
|---|---|---|---|
| `status` | (none) | `locked: bool` | Allowed while locked. |
| `logins` | `origin` | `logins: [{ref, title, username}]` | Never returns secrets. Max 50. |
| `fill` | `origin`, `ref` | `username`, `password`, `totp?` | Item must match `origin` (§7) at the moment of the request. |
| `save` | `origin`, `username`, `password`, `title?` | `ref` | Adds a Web Login with URL = `origin`. |
| `generate` | `length?` (12–128, default 24) | `password` | Uses the vault generator. |

Error codes: `locked`, `bad_request`, `origin_not_allowed`, `not_found`, `too_large`, `internal`.

`ref` is an opaque per-session random handle mapped to an item id inside the app (item ids are
never exposed to the browser). Handles die with the session.

Limits: strings ≤ 4 096 chars (password ≤ 1 024), JSON depth ≤ 4, unknown fields ignored, unknown
`type` → `bad_request`.

## 7. Origin rules (enforced in the app; the extension checks too)

- `origin` must be exactly `https://<host>[:<port>]` (no path, query, fragment, user info), with a
  valid DNS name or IP literal. Anything else → `origin_not_allowed`.
- An item matches when one of its URLs uses `https` **and** its site equals the origin's site,
  where site = registrable domain (eTLD+1) from the Public Suffix List, or the exact IP literal.
  `http` URLs never match. Subdomains of the same eTLD+1 match (`login.example.com` ↔
  `www.example.com`); look-alikes (`examp1e.com`, `example.com.evil.net`) do not.
- The public suffix list is embedded (`Vault.Ipc/Resources/public_suffix_list.dat`).

## 8. Versioning

Frame type strings and labels carry the version (`NxtVault/v1/`, pipe name `.v1.`). A future v2
uses new labels and a new pipe name; v1 peers then fail the handshake cleanly.

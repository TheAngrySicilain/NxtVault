# NxtVault browser extension (Chrome / Edge, Manifest V3)

Talks to the NxtVault desktop app through the native host (`docs/IPC_PROTOCOL.md`). It never stores
vault data: it holds only its pairing key (a non-extractable WebCrypto key in IndexedDB) and, if you
enable save detection, a just-submitted login in memory-only session storage until you choose
Save or Dismiss.

## Security rules it follows (CLAUDE.md rule 7)

- **Fills only on explicit user action**: you open the popup (or press Ctrl+Shift+L) and click Fill.
  No content script runs on pages by default; the fill function is injected on demand with
  `activeTab` + `scripting`.
- **Top frame only** (`frameIds: [0]`), and the injected code refuses to run inside any iframe.
- **https only, exact site**: the tab's https origin is sent to the app, which returns only logins
  whose https URL has the same eTLD+1 (Public Suffix List); the injected code re-checks that the
  page origin did not change in between.
- **Visible fields only**: hidden, off-screen, transparent, tiny or `aria-hidden` inputs are never filled.
- Permissions: `nativeMessaging`, `activeTab`, `storage`, `scripting`. No host permissions; the
  optional "Offer to save logins" feature asks for `https://*/*` at runtime and can be turned off.
- Strict CSP, no remote code, no `eval`, no `innerHTML`, no runtime npm dependencies.

## Develop

```powershell
cd extension
npm ci --ignore-scripts
npm test              # Vitest (includes C#/TypeScript crypto interop vectors)
npm run build         # → dist/ (load unpacked in chrome://extensions)
npx playwright install chromium
npm run e2e           # Playwright: fill rules, look-alikes, iframes, honeypots, extension load
```

The manifest `key` pins the development id to `magpmemjnmjjlbjhonoopbmjlndcoiaa`. Register the native
host for that id with `tools/register-native-host-dev.ps1`, and put `VaultHost.exe` next to
`Vault.App.exe` (the app only trusts a host in its own folder).

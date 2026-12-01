<p align="center">
  <img src="assets/brand/nxtvault-wordmark.svg" alt="NxtVault" width="380">
</p>

<p align="center">
  <strong>A local-first, zero-knowledge password manager for Windows</strong><br>
  WinUI 3 desktop app + Chrome/Edge extension with first-class support for servers, SSH keys, API keys, and IP addresses.
</p>

<p align="center">
  <a href="https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-Setup-0.1.0-win-x64.exe">
    <img src="https://img.shields.io/badge/Download_Installer-NxtVault_v0.1.0_(Windows_x64)-0078D4?style=for-the-badge&logo=windows11&logoColor=white" alt="Download NxtVault Installer for Windows x64">
  </a>
  <a href="https://github.com/TheAngrySicilain/NxtVault/releases/latest">
    <img src="https://img.shields.io/badge/All_Downloads-GitHub_Releases-24292F?style=for-the-badge&logo=github&logoColor=white" alt="GitHub Releases">
  </a>
</p>

<p align="center">
  <strong>Quick Download (Windows 10/11 64-bit):</strong>
  <a href="https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-Setup-0.1.0-win-x64.exe">NxtVault-Setup-0.1.0-win-x64.exe</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-0.1.0-win-x64.msi">MSI</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-0.1.0-win-x64-portable.zip">Portable ZIP</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-extension-0.1.0.zip">Chrome/Edge Extension</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/SHA256SUMS">SHA256SUMS</a>
</p>

> [!WARNING]
> **Status: Pre-alpha (v0.1.0).** NxtVault has not yet been independently audited. Do not rely on it as the sole store for critical production secrets yet.

---

## Download & Install

Requires **64-bit Windows 10 (version 2004 or later) or Windows 11**. No separate .NET runtime download is needed — the installer is completely self-contained.

| Download | Format | Best For |
|---|---|---|
| **[NxtVault-Setup-0.1.0-win-x64.exe](https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-Setup-0.1.0-win-x64.exe)** | **Windows Installer (Recommended)** | Standard guided setup wizard. Installs per-user with no admin prompt and registers the Chrome/Edge connector. |
| [NxtVault-0.1.0-win-x64.msi](https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-0.1.0-win-x64.msi) | Windows Installer MSI | Managed deployments via Intune, Group Policy, or `msiexec`. |
| [NxtVault-0.1.0-win-x64-portable.zip](https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-0.1.0-win-x64-portable.zip) | Portable Archive | Running directly without installing — unzip and run `Vault.App.exe`. |
| [NxtVault-extension-0.1.0.zip](https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-extension-0.1.0.zip) | Chrome / Edge Extension (MV3) | Pre-built unpacked browser extension ready to load in Chrome or Edge. |
| [SHA256SUMS](https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/SHA256SUMS) | Checksum List | Verifying download integrity before running. |

> [!NOTE]
> **Windows SmartScreen note:** Pre-alpha builds are currently **unsigned** (no paid Authenticode certificate yet), so Windows SmartScreen will show *"Windows protected your PC"*. Verify the file's SHA-256 checksum against `SHA256SUMS`, then click **More info** → **Run anyway** if you trust the build (or [build from source](#build-from-source)).

### Verify Your Download

```powershell
Get-FileHash .\NxtVault-Setup-0.1.0-win-x64.exe -Algorithm SHA256
# Compare the output hash with the matching line in SHA256SUMS.
```

### What the Installer Does

- Installs **for the current user only** into `%LOCALAPPDATA%\Programs\NxtVault` (no administrator rights or UAC prompt required).
- Creates a **NxtVault** Start Menu shortcut.
- Registers the native messaging host (`com.nxtvault.host`) for **Google Chrome and Microsoft Edge** under `HKCU\Software\...\NativeMessagingHosts`.
- Upgrades cleanly in place when installing a newer version.

**Uninstalling** (Windows **Settings → Apps → Installed apps → NxtVault**) removes the app, Start Menu shortcut, and browser host registration. It **never deletes your vault file** (default: `Documents\NxtVault\vault.nxtvault`), backups, or settings in `%LOCALAPPDATA%\NxtVault`. Without your master password (and Secret Key, if enabled), the vault file cannot be opened.

---

## Features

- **Built for developers, sysadmins, and everyday logins**
  - **Web Logins** — URLs, usernames, passwords, TOTP secrets, notes, and linked hosts.
  - **Server Logins** — hostnames, multiple IPv4/IPv6/CIDR addresses, ports, protocols (SSH, RDP, FTP, SFTP, DB), and environment tags (`prod` / `staging` / `dev`).
  - **SSH Keys** — private/public keys (OpenSSH/PEM/PPK), passphrases, automatic SHA-256 fingerprints, linked hosts, and one-click `ssh user@host -p port` copy.
  - **API Keys** — service, key ID, secret, endpoint URL, scopes, expiry tracking, and allowed IPs.
  - **Secure Notes** — encrypted freeform text.
  - **First-class Hosts & IP Search** — link a single host/server to multiple logins and keys, and search across your vault by IP address or CIDR range (e.g. `10.0.4.0/24`).
- **Zero-knowledge, local-first security**
  - **Argon2id** key derivation + **XChaCha20-Poly1305** authenticated encryption via `NSec` (libsodium).
  - Every item is encrypted with its own random 256-bit key wrapped by your Vault Key, stored in a single local SQLite file (`*.nxtvault`).
  - All sensitive fields — including titles, URLs, hostnames, and IP addresses — are encrypted before touching disk.
  - Optional **128-bit Secret Key** for extra defense against offline cracking.
  - **Windows Hello** unlock backed by TPM / `KeyCredentialManager`.
  - **Runtime protections** — auto-lock on idle/sleep/lock, clipboard auto-clear (excluded from Windows Clipboard History and cloud sync), screen-capture exclusion (`WDA_EXCLUDEFROMCAPTURE`), and explicit memory wiping (`CryptographicOperations.ZeroMemory`).
- **Safe Chrome & Edge Browser Extension (Manifest V3)**
  - Never stores vault data locally; talks to the desktop app over **Chrome Native Messaging → Native AOT `VaultHost.exe` → user-ACL named pipe**.
  - End-to-end encrypted with **X25519** after a **6-word pairing confirmation** between the extension and the desktop app.
  - Fills credentials **only on explicit user action** on exact `https` eTLD+1 matches (never auto-fills silently or into cross-origin iframes).
- **Importers, Generator & Backups**
  - Import from CSV/TSV, Excel (`.xlsx`), key-value text files, `~/.ssh/config`, and SSH key files — with optional source-file shredding.
  - Cryptographically secure password generator (`RandomNumberGenerator`) and strength estimator.
  - Atomic saves with encrypted rolling backups.

---

## Chrome / Edge Extension Setup

The browser extension is not yet published on the Chrome Web Store. To install it right now:

1. Download **[NxtVault-extension-0.1.0.zip](https://github.com/TheAngrySicilain/NxtVault/releases/download/v0.1.0/NxtVault-extension-0.1.0.zip)** and unzip it to a folder on your PC (or build it yourself: `cd extension; npm ci --ignore-scripts; npm run build` and use `extension/dist`).
2. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
3. Click **Load unpacked** and select the unzipped extension folder.
4. Open and unlock **NxtVault**, click the extension icon in your browser, choose **Pair with NxtVault**, and verify that the **six pairing words** match in both windows.

> **Portable ZIP users:** The portable build does not register the browser connector automatically. To connect the extension to a portable build, run `tools/register-native-host-dev.ps1` (see [extension/README.md](extension/README.md)).

---

## Documentation

- [Roadmap & Design Plan](PLAN.md)
- [Cryptography Specification](docs/CRYPTO_SPEC.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Extension IPC Protocol](docs/IPC_PROTOCOL.md)
- [Dependencies & Licenses](docs/DEPENDENCIES.md)
- [Fuzzing Guide](docs/FUZZING.md)
- [Manual Penetration-Test Checklist](docs/PENTEST_CHECKLIST.md)
- [Contributor Security Rules](CLAUDE.md)

---

## Build from Source

Requires **Windows 10 (2004+) / Windows 11** and the **.NET 10 SDK** (pinned in [global.json](global.json)).

```powershell
dotnet restore NxtVault.slnx
dotnet build NxtVault.slnx
dotnet test --solution NxtVault.slnx
```

### Build the Installer Locally

Requires the **Visual Studio C++ build tools** (to link the Native AOT `VaultHost.exe`). WiX Toolset v5 is restored automatically from NuGet.

```powershell
./tools/build-installer.ps1 -Version 0.1.0
# Optional: -ExtensionId <32-char id> -CertificatePath <pfx> -CertificatePassword <pw>
```

Outputs are written to `artifacts\release\`:

```text
NxtVault-Setup-0.1.0-win-x64.exe        Self-contained Windows installer (~79 MB)
NxtVault-0.1.0-win-x64.msi              Per-user MSI package (~79 MB)
NxtVault-0.1.0-win-x64-portable.zip     Portable app folder (~100 MB)
SHA256SUMS                              SHA-256 checksums
```

---

## Repository Layout

```text
src/Vault.Core          Cryptography, key hierarchy, domain models (no I/O, no UI)
src/Vault.Storage       Encrypted SQLite repository and atomic vault persistence
src/Vault.Import        CSV, XLSX, key-value, and SSH config/key importers & exporters
src/Vault.Ipc           End-to-end encrypted extension <-> desktop app protocol
src/Vault.Presentation  MVVM view models and service contracts
src/Vault.App           WinUI 3 desktop application
src/Vault.NativeHost    Chrome/Edge native-messaging host (Native AOT)
extension/              Chrome/Edge Manifest V3 extension (TypeScript + Vite)
installer/              WiX v5 per-user MSI (Package.wxs) and Setup.exe bootstrapper
tools/                  Installer build script, dev host registration, update-signing helper
tests/                  xUnit test suites, architecture tests, and SharpFuzz harnesses
```

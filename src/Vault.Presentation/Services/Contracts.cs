using Vault.Core.Crypto;

namespace Vault.Presentation.Services;

/// <summary>Non-secret user settings, stored as plain JSON in the user's local app data.</summary>
public sealed record AppSettings
{
    public string? VaultPath { get; init; }

    /// <summary>Lock after this much system-wide inactivity. 0 disables (not recommended).</summary>
    public int AutoLockMinutes { get; init; } = 5;

    public int ClipboardClearSeconds { get; init; } = 30;

    public bool LockOnMinimize { get; init; }

    public bool HelloEnabled { get; init; }

    /// <summary>Master password required at least this often even with Hello (1–7).</summary>
    public int HelloMaxAgeDays { get; init; } = 7;

    /// <summary>Backups folder; null = "Backups" next to the vault file.</summary>
    public string? BackupDirectory { get; init; }

    public int BackupsToKeep { get; init; } = 10;

    /// <summary>Opt-in (CLAUDE.md rule 6): check for a newer signed release at startup. Off by default.</summary>
    public bool CheckForUpdates { get; init; }

    public AppSettings Normalized() => this with
    {
        AutoLockMinutes = Math.Clamp(AutoLockMinutes, 0, 240),
        ClipboardClearSeconds = Math.Clamp(ClipboardClearSeconds, 5, 300),
        HelloMaxAgeDays = Math.Clamp(HelloMaxAgeDays, 1, 7),
        BackupsToKeep = Math.Clamp(BackupsToKeep, 1, 100),
    };
}

public interface ISettingsStore
{
    AppSettings Load();

    void Save(AppSettings settings);
}

/// <summary>Clipboard that keeps secrets out of clipboard history and cloud sync and clears them later.</summary>
public interface IClipboardService
{
    /// <summary>Copies a secret: excluded from history/roaming, cleared after <paramref name="clearAfter"/> if unchanged.</summary>
    void CopySecret(string text, TimeSpan clearAfter);

    /// <summary>Copies non-secret text (e.g. a username or SSH command), still excluded from history/roaming.</summary>
    void CopyText(string text);
}

/// <summary>Windows Hello (KeyCredentialManager) for one key per vault.</summary>
public interface IWindowsHelloService
{
    Task<bool> IsAvailableAsync();

    /// <summary>
    /// Has Hello sign <paramref name="challenge"/> with the vault's key, creating the key if asked.
    /// Returns null if the user cancelled or Hello is unavailable. The signature is key material:
    /// pass it straight to Core and wipe it.
    /// </summary>
    Task<byte[]?> SignAsync(Guid vaultId, byte[] challenge, bool createIfMissing);

    Task DeleteAsync(Guid vaultId);
}

/// <summary>Logon-session secret for Hello unlock (CRYPTO_SPEC §7): gone after logoff or reboot.</summary>
public interface ISessionSecretStore
{
    SecretBuffer? Read(Guid vaultId);

    void Write(Guid vaultId, SecretBuffer secret);

    void Delete(Guid vaultId);
}

/// <summary>Device copy of the vault's Secret Key, protected with DPAPI (CRYPTO_SPEC §4.4).</summary>
public interface ISecretKeyStore
{
    SecretBuffer? Load(Guid vaultId);

    void Save(Guid vaultId, SecretBuffer secretKey);

    void Delete(Guid vaultId);
}

/// <summary>Persists failed-unlock counts so restarting the app does not reset throttling.</summary>
public interface IThrottleStore
{
    ThrottleState Load(Guid vaultId);

    void Save(Guid vaultId, ThrottleState state);
}

public sealed record ThrottleState(int Failures, DateTimeOffset? LastFailure);

public interface IFileDialogService
{
    Task<string?> PickNewVaultPathAsync();

    Task<string?> PickExistingVaultAsync();

    /// <summary>CSV, TSV, TXT, XLSX, NxtVault export, SSH key or ssh_config.</summary>
    Task<string?> PickImportFileAsync();

    Task<string?> PickSavePathAsync(string suggestedName, string extension, string description);
}

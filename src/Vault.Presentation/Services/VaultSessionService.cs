using System.Security.Cryptography;
using Vault.Core;
using Vault.Core.Crypto;
using Vault.Storage;

namespace Vault.Presentation.Services;

public enum UnlockOutcome
{
    Success,
    WrongPassword,
    SecretKeyRequired,
    Throttled,
    InvalidFile,
    FileNotFound,
    HelloUnavailable,
    HelloExpired,
    Cancelled,
}

public sealed record UnlockResult(UnlockOutcome Outcome, TimeSpan RetryAfter = default);

/// <summary>
/// Owns the open <see cref="VaultStore"/> and the lock/unlock lifecycle, throttling, Secret Key
/// lookup and Windows Hello. ViewModels go through this; none of them touch keys.
/// </summary>
public sealed class VaultSessionService(
    ISettingsStore settings,
    ISecretKeyStore secretKeys,
    IThrottleStore throttle,
    IWindowsHelloService hello,
    ISessionSecretStore sessionSecrets,
    TimeProvider time)
{
    /// <summary>Re-enrol Hello after a password unlock if the enrolment is older than this.</summary>
    public static readonly TimeSpan HelloRefreshAfter = TimeSpan.FromHours(24);

    public VaultStore? Store { get; private set; }

    /// <summary>Opt-in update checker (set by the app; null in tests).</summary>
    public UpdateChecker? Updates { get; set; }

    /// <summary>Version of the running app, for update comparison.</summary>
    public Version AppVersion { get; set; } = new(0, 0, 0);

    /// <summary>Browser pairings (set by the app when the IPC server is running).</summary>
    public Vault.Ipc.IPairingStore? Pairings { get; set; }

    /// <summary>Tests only: fixed KDF cost instead of per-machine calibration.</summary>
    internal KdfParameters? KdfOverride { get; set; }

    public bool IsUnlocked => Store is { IsLocked: false };

    public event EventHandler? Locked;

    public event EventHandler? Unlocked;

    public AppSettings Settings => settings.Load().Normalized();

    public void SaveSettings(AppSettings value) => settings.Save(value.Normalized());

    /// <summary>Creates a vault, stores its Secret Key on this device and opens it. Returns the Secret Key text for the recovery sheet.</summary>
    public async Task<string?> CreateAsync(string path, string password, bool useSecretKey)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var (store, secretKey) = await Task.Run(() =>
        {
            using var pw = PasswordEncoding.FromChars(password);
            return VaultStore.Create(path, pw, new VaultCreationOptions { UseSecretKey = useSecretKey, Kdf = KdfOverride?.WithNewSalt() }, time);
        }).ConfigureAwait(true);

        string? recoveryText = null;
        using (secretKey)
        {
            if (secretKey is not null)
            {
                secretKeys.Save(store.Header.VaultId, secretKey);
                recoveryText = SecretKeyCodec.Format(secretKey);
            }
        }

        SaveSettings(Settings with { VaultPath = path });
        Store = store;
        BackupQuietly();
        Unlocked?.Invoke(this, EventArgs.Empty);
        return recoveryText;
    }

    public static VaultHeader? TryReadHeader(string? path)
    {
        if (string.IsNullOrEmpty(path) || !File.Exists(path))
        {
            return null;
        }

        try
        {
            return VaultStore.ReadHeader(path);
        }
        catch (VaultException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>True if the vault needs a Secret Key that is not stored on this device.</summary>
    public bool NeedsSecretKeyInput(VaultHeader header)
    {
        ArgumentNullException.ThrowIfNull(header);
        if (!header.SecretKeyRequired)
        {
            return false;
        }

        using var stored = secretKeys.Load(header.VaultId);
        return stored is null;
    }

    public TimeSpan ThrottleRemaining(Guid vaultId) => UnlockThrottle.Remaining(throttle.Load(vaultId), time.GetUtcNow());

    public async Task<UnlockResult> UnlockWithPasswordAsync(string path, string password, string? secretKeyText)
    {
        if (!File.Exists(path))
        {
            return new UnlockResult(UnlockOutcome.FileNotFound);
        }

        var header = TryReadHeader(path);
        if (header is null)
        {
            return new UnlockResult(UnlockOutcome.InvalidFile);
        }

        var wait = ThrottleRemaining(header.VaultId);
        if (wait > TimeSpan.Zero)
        {
            return new UnlockResult(UnlockOutcome.Throttled, wait);
        }

        SecretBuffer? secretKey = null;
        var enteredSecretKey = false;
        try
        {
            if (header.SecretKeyRequired)
            {
                secretKey = secretKeys.Load(header.VaultId);
                if (secretKey is null)
                {
                    if (string.IsNullOrWhiteSpace(secretKeyText) || !SecretKeyCodec.TryParse(secretKeyText, out secretKey))
                    {
                        return new UnlockResult(UnlockOutcome.SecretKeyRequired);
                    }

                    enteredSecretKey = true;
                }
            }

            VaultStore store;
            try
            {
                var key = secretKey;
                store = await Task.Run(() =>
                {
                    using var pw = PasswordEncoding.FromChars(password);
                    return VaultStore.Open(path, pw, key, time);
                }).ConfigureAwait(true);
            }
            catch (VaultAuthenticationException)
            {
                return RecordFailure(header.VaultId);
            }
            catch (VaultFormatException)
            {
                return new UnlockResult(UnlockOutcome.InvalidFile);
            }
            catch (ArgumentException)
            {
                return RecordFailure(header.VaultId);
            }

            throttle.Save(header.VaultId, new ThrottleState(0, null));
            if (enteredSecretKey)
            {
                secretKeys.Save(header.VaultId, secretKey!);
            }

            Store = store;
            BackupQuietly();
            await RefreshHelloAsync().ConfigureAwait(true);
            Unlocked?.Invoke(this, EventArgs.Empty);
            return new UnlockResult(UnlockOutcome.Success);
        }
        finally
        {
            secretKey?.Dispose();
        }
    }

    public async Task<bool> CanUseHelloAsync(string? path)
    {
        var header = TryReadHeader(path);
        if (header is null || !Settings.HelloEnabled || !await hello.IsAvailableAsync().ConfigureAwait(true))
        {
            return false;
        }

        using var secret = sessionSecrets.Read(header.VaultId);
        return secret is not null && SafeReadHello(path!) is not null;
    }

    public async Task<UnlockResult> UnlockWithHelloAsync(string path)
    {
        var header = TryReadHeader(path);
        if (header is null)
        {
            return new UnlockResult(UnlockOutcome.InvalidFile);
        }

        var enrollment = SafeReadHello(path);
        using var secret = sessionSecrets.Read(header.VaultId);
        if (enrollment is null || secret is null || !await hello.IsAvailableAsync().ConfigureAwait(true))
        {
            return new UnlockResult(UnlockOutcome.HelloUnavailable);
        }

        var signature = await hello.SignAsync(header.VaultId, enrollment.Challenge.ToArray(), createIfMissing: false).ConfigureAwait(true);
        if (signature is null)
        {
            return new UnlockResult(UnlockOutcome.Cancelled);
        }

        try
        {
            Store = VaultStore.OpenWithHello(path, signature, secret, TimeSpan.FromDays(Settings.HelloMaxAgeDays), time);
        }
        catch (HelloExpiredException)
        {
            return new UnlockResult(UnlockOutcome.HelloExpired);
        }
        catch (VaultAuthenticationException)
        {
            return new UnlockResult(UnlockOutcome.HelloUnavailable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signature);
        }

        Unlocked?.Invoke(this, EventArgs.Empty);
        return new UnlockResult(UnlockOutcome.Success);
    }

    /// <summary>
    /// Turns Hello on: creates the Hello key, checks its signatures are deterministic (signs twice),
    /// and enrols. Returns false if Hello is unavailable, cancelled, or not deterministic.
    /// </summary>
    public async Task<bool> EnableHelloAsync()
    {
        var store = RequireStore();
        if (!await hello.IsAvailableAsync().ConfigureAwait(true))
        {
            return false;
        }

        var vaultId = store.Header.VaultId;
        var challenge = HelloUnlock.NewChallenge();
        var first = await hello.SignAsync(vaultId, challenge, createIfMissing: true).ConfigureAwait(true);
        var second = first is null ? null : await hello.SignAsync(vaultId, challenge, createIfMissing: false).ConfigureAwait(true);
        try
        {
            if (first is null || second is null || !CryptographicOperations.FixedTimeEquals(first, second))
            {
                await hello.DeleteAsync(vaultId).ConfigureAwait(true);
                return false;
            }

            Enroll(store, challenge, first);
            SaveSettings(Settings with { HelloEnabled = true });
            return true;
        }
        finally
        {
            if (first is not null)
            {
                CryptographicOperations.ZeroMemory(first);
            }

            if (second is not null)
            {
                CryptographicOperations.ZeroMemory(second);
            }
        }
    }

    public async Task DisableHelloAsync()
    {
        var store = RequireStore();
        store.RemoveHello();
        sessionSecrets.Delete(store.Header.VaultId);
        await hello.DeleteAsync(store.Header.VaultId).ConfigureAwait(true);
        SaveSettings(Settings with { HelloEnabled = false });
    }

    public void ChangePassword(string current, string next)
    {
        var store = RequireStore();
        using var currentPw = PasswordEncoding.FromChars(current);
        using var nextPw = PasswordEncoding.FromChars(next);
        using var secretKey = store.Header.SecretKeyRequired ? secretKeys.Load(store.Header.VaultId) : null;
        store.ChangePassword(currentPw, nextPw, secretKey);
        sessionSecrets.Delete(store.Header.VaultId); // Hello enrolment was removed with the header change
    }

    public void Rekey(string password)
    {
        var store = RequireStore();
        using var pw = PasswordEncoding.FromChars(password);
        using var secretKey = store.Header.SecretKeyRequired ? secretKeys.Load(store.Header.VaultId) : null;
        store.Rekey(pw, secretKey);
        sessionSecrets.Delete(store.Header.VaultId);
    }

    /// <summary>Re-confirms the master password (e.g. before a plaintext export).</summary>
    public bool VerifyMasterPassword(string password)
    {
        var store = RequireStore();
        if (string.IsNullOrEmpty(password))
        {
            return false;
        }

        using var pw = PasswordEncoding.FromChars(password);
        using var secretKey = store.Header.SecretKeyRequired ? secretKeys.Load(store.Header.VaultId) : null;
        return store.VerifyPassword(pw, secretKey);
    }

    public string BackupNow()
    {
        var store = RequireStore();
        return store.CreateBackup(BackupDirectory(store), Settings.BackupsToKeep);
    }

    /// <summary>The Secret Key as recovery-sheet text, for re-printing. Null if the vault has none.</summary>
    public string? RevealSecretKeyText()
    {
        var store = RequireStore();
        using var key = secretKeys.Load(store.Header.VaultId);
        return key is null ? null : SecretKeyCodec.Format(key);
    }

    public void Lock()
    {
        var store = Store;
        Store = null;
        if (store is null)
        {
            return;
        }

        store.Lock();
        Locked?.Invoke(this, EventArgs.Empty);
    }

    private VaultStore RequireStore() => Store is { IsLocked: false } s ? s : throw new InvalidOperationException("The vault is locked.");

    private UnlockResult RecordFailure(Guid vaultId)
    {
        var state = throttle.Load(vaultId);
        var updated = new ThrottleState(state.Failures + 1, time.GetUtcNow());
        throttle.Save(vaultId, updated);
        return new UnlockResult(UnlockOutcome.WrongPassword, UnlockThrottle.DelayAfter(updated.Failures));
    }

    private async Task RefreshHelloAsync()
    {
        var store = Store!;
        if (!Settings.HelloEnabled || !await hello.IsAvailableAsync().ConfigureAwait(true))
        {
            return;
        }

        var vaultId = store.Header.VaultId;
        using (var existing = sessionSecrets.Read(vaultId))
        {
            var enrollment = SafeReadHello(store);
            var fresh = existing is not null && enrollment is not null && time.GetUtcNow() - enrollment.CreatedAt < HelloRefreshAfter;
            if (fresh)
            {
                return;
            }
        }

        var challenge = HelloUnlock.NewChallenge();
        var signature = await hello.SignAsync(vaultId, challenge, createIfMissing: false).ConfigureAwait(true);
        if (signature is null)
        {
            return;
        }

        try
        {
            Enroll(store, challenge, signature);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signature);
        }
    }

    private void Enroll(VaultStore store, byte[] challenge, byte[] signature)
    {
        using var secret = HelloUnlock.NewSessionSecret();
        store.EnrollHello(challenge, signature, secret);
        sessionSecrets.Write(store.Header.VaultId, secret);
    }

    private static HelloEnrollment? SafeReadHello(string path)
    {
        try
        {
            return VaultStore.ReadHelloEnrollment(path);
        }
        catch (VaultException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static HelloEnrollment? SafeReadHello(VaultStore store)
    {
        try
        {
            return store.ReadOwnHelloEnrollment();
        }
        catch (VaultFormatException)
        {
            return null;
        }
    }

    private string BackupDirectory(VaultStore store) =>
        Settings.BackupDirectory ?? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(store.FilePath))!, "Backups");

    private void BackupQuietly()
    {
        try
        {
            BackupNow();
        }
        catch (IOException)
        {
            // A failed backup must not block unlocking; Settings shows the last backup state.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

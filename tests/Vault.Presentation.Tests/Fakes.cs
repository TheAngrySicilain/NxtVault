using System.Security.Cryptography;
using Vault.Core.Crypto;
using Vault.Presentation.Services;

namespace Vault.Presentation.Tests;

internal sealed class ManualTime(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;

    public override DateTimeOffset GetUtcNow() => Now;

    public void Advance(TimeSpan by) => Now += by;
}

internal sealed class MemorySettings : ISettingsStore
{
    public AppSettings Value { get; set; } = new();

    public AppSettings Load() => Value;

    public void Save(AppSettings settings) => Value = settings;
}

internal sealed class MemoryThrottle : IThrottleStore
{
    public Dictionary<Guid, ThrottleState> States { get; } = [];

    public ThrottleState Load(Guid vaultId) => States.GetValueOrDefault(vaultId) ?? new ThrottleState(0, null);

    public void Save(Guid vaultId, ThrottleState state) => States[vaultId] = state;
}

/// <summary>Holds copies; tests can check what was stored.</summary>
internal sealed class MemorySecretStore : ISecretKeyStore, ISessionSecretStore
{
    public Dictionary<Guid, byte[]> Values { get; } = [];

    public SecretBuffer? Load(Guid vaultId) => Values.TryGetValue(vaultId, out var v) ? SecretBuffer.CopyOf(v) : null;

    public void Save(Guid vaultId, SecretBuffer secretKey) => Values[vaultId] = secretKey.ReadOnlySpan.ToArray();

    public SecretBuffer? Read(Guid vaultId) => Load(vaultId);

    public void Write(Guid vaultId, SecretBuffer secret) => Save(vaultId, secret);

    public void Delete(Guid vaultId) => Values.Remove(vaultId);
}

/// <summary>Deterministic "Hello": HMAC of the challenge under a per-vault key (like an RSA PKCS#1 signature).</summary>
internal sealed class FakeHello : IWindowsHelloService
{
    private readonly Dictionary<Guid, byte[]> _keys = [];

    public bool Available { get; set; } = true;

    public bool UserCancels { get; set; }

    public bool NonDeterministic { get; set; }

    public int SignCount { get; private set; }

    public Task<bool> IsAvailableAsync() => Task.FromResult(Available);

    public Task<byte[]?> SignAsync(Guid vaultId, byte[] challenge, bool createIfMissing)
    {
        SignCount++;
        if (!Available || UserCancels)
        {
            return Task.FromResult<byte[]?>(null);
        }

        if (createIfMissing)
        {
            _keys[vaultId] = RandomNumberGenerator.GetBytes(32);
        }

        if (!_keys.TryGetValue(vaultId, out var key))
        {
            return Task.FromResult<byte[]?>(null);
        }

        var signature = new byte[256];
        HMACSHA256.HashData(key, challenge).CopyTo(signature, 0);
        if (NonDeterministic)
        {
            RandomNumberGenerator.Fill(signature.AsSpan(32));
        }

        return Task.FromResult<byte[]?>(signature);
    }

    public Task DeleteAsync(Guid vaultId)
    {
        _keys.Remove(vaultId);
        return Task.CompletedTask;
    }
}

internal sealed class RecordingClipboard : IClipboardService
{
    public List<(string Text, TimeSpan? ClearAfter)> Copies { get; } = [];

    public void CopySecret(string text, TimeSpan clearAfter) => Copies.Add((text, clearAfter));

    public void CopyText(string text) => Copies.Add((text, null));
}

internal sealed class FakeFiles : IFileDialogService
{
    public string? Next { get; set; }

    public Task<string?> PickNewVaultPathAsync() => Task.FromResult(Next);

    public Task<string?> PickExistingVaultAsync() => Task.FromResult(Next);

    public Task<string?> PickImportFileAsync() => Task.FromResult(Next);

    public Task<string?> PickSavePathAsync(string suggestedName, string extension, string description) => Task.FromResult(Next);
}

/// <summary>Everything a test needs, with a temp folder that is deleted afterwards.</summary>
internal sealed class Harness : IDisposable
{
    public const string Pw = "Fake master passphrase 4 tests!";

    public Harness()
    {
        Directory.CreateDirectory(Dir);
        Service = NewService();
    }

    public string Dir { get; } = Path.Combine(Path.GetTempPath(), "nxtvault-ui-tests", Guid.NewGuid().ToString("N"));

    public string VaultPath => Path.Combine(Dir, "vault.nxtvault");

    public ManualTime Time { get; } = new(new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero));

    public MemorySettings Settings { get; } = new();

    public MemorySecretStore SecretKeys { get; } = new();

    public MemorySecretStore SessionSecrets { get; } = new();

    public MemoryThrottle Throttle { get; } = new();

    public FakeHello Hello { get; } = new();

    public RecordingClipboard Clipboard { get; } = new();

    public FakeFiles Files { get; } = new();

    public VaultSessionService Service { get; private set; }

    /// <summary>A fresh service over the same stores (simulates restarting the app).</summary>
    public VaultSessionService NewService()
    {
        Service = new VaultSessionService(Settings, SecretKeys, Throttle, Hello, SessionSecrets, Time)
        {
            KdfOverride = KdfParameters.Create(KdfParameters.MinMemoryKiB, KdfParameters.MinIterations),
        };
        return Service;
    }

    public async Task<string?> CreateVaultAsync(bool secretKey = false)
    {
        var text = await Service.CreateAsync(VaultPath, Pw, secretKey);
        return text;
    }

    public void Dispose()
    {
        Service.Lock();
        try
        {
            Directory.Delete(Dir, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}

using Vault.Core.Crypto;
using Vault.Core.Model;

namespace Vault.Ipc;

/// <summary>What the IPC layer may ask of the vault. Implemented by the app on its UI thread.</summary>
public interface IIpcVaultBackend
{
    Task<bool> IsLockedAsync();

    /// <summary>Non-trashed web logins (called only while unlocked).</summary>
    Task<IReadOnlyList<VaultItem>> WebLoginsAsync();

    Task<VaultItem?> GetItemAsync(Guid id);

    /// <summary>Adds a web login and returns its id.</summary>
    Task<Guid> SaveWebLoginAsync(WebLogin login);

    Task<string> GeneratePasswordAsync(int length);
}

public sealed record PairingInfo(string PairingId, DateTimeOffset CreatedAt);

/// <summary>Stores pairing keys (DPAPI-protected in the app).</summary>
public interface IPairingStore
{
    SecretBuffer? Load(ReadOnlySpan<byte> pairingId);

    void Save(ReadOnlySpan<byte> pairingId, SecretBuffer pairingKey);

    void Delete(ReadOnlySpan<byte> pairingId);

    IReadOnlyList<PairingInfo> List();
}

/// <summary>Shows the pairing code in the app and returns true only if the user confirms it matches.</summary>
public interface IPairingApprover
{
    Task<bool> ApproveAsync(string code, CancellationToken cancellationToken);
}

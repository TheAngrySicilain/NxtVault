using System.Text;
using Vault.Core;
using Vault.Core.Generation;
using Vault.Core.Model;
using Vault.Ipc;

namespace Vault.Presentation.Services;

/// <summary>
/// Serves IPC requests from the open vault. Every call runs through <paramref name="dispatch"/>
/// (the UI thread in the app) because the vault store is single-threaded.
/// </summary>
public sealed class SessionIpcBackend(VaultSessionService session, Func<Func<object?>, Task<object?>> dispatch) : IIpcVaultBackend
{
    public async Task<bool> IsLockedAsync() => (bool)(await dispatch(() => !session.IsUnlocked).ConfigureAwait(false))!;

    public async Task<IReadOnlyList<VaultItem>> WebLoginsAsync() =>
        (IReadOnlyList<VaultItem>)(await dispatch(() => session.Store is { IsLocked: false } s
            ? s.Items.Where(i => i.Type == ItemType.WebLogin).ToList()
            : new List<VaultItem>()).ConfigureAwait(false))!;

    public async Task<VaultItem?> GetItemAsync(Guid id) =>
        (VaultItem?)await dispatch(() => session.Store is { IsLocked: false } s ? s.GetItem(id) : null).ConfigureAwait(false);

    public async Task<Guid> SaveWebLoginAsync(WebLogin login) =>
        (Guid)(await dispatch(() =>
        {
            var store = session.Store ?? throw new InvalidOperationException("The vault is locked.");
            return store.AddItem(login).Id;
        }).ConfigureAwait(false))!;

    public Task<string> GeneratePasswordAsync(int length)
    {
        using var secret = PasswordGenerator.Generate(new PasswordOptions { Length = length });
        return Task.FromResult(Encoding.ASCII.GetString(secret.Value.ReadOnlySpan));
    }
}

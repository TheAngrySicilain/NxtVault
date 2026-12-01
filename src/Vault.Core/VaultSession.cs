using NSec.Cryptography;
using Vault.Core.Crypto;

namespace Vault.Core;

/// <summary>
/// An unlocked vault: holds the Vault Key and its purpose-specific subkeys (CRYPTO_SPEC §4.3) and
/// encrypts/decrypts records. <see cref="Lock"/> (or <see cref="Dispose"/>) wipes all key material.
/// Thread-safe: locking from a timer thread while the UI is using the session is safe.
/// </summary>
public sealed class VaultSession : IDisposable
{
    /// <summary>Largest record payload accepted (padding needs one extra block).</summary>
    public const int MaxPayloadBytes = Aead.MaxPlaintextBytes - Padding.BlockSize;

    private readonly Lock _gate = new();
    private SecretBuffer? _vaultKey;
    private Key? _itemWrapKey;
    private Key? _hostKey;
    private Key? _linkKey;

    /// <summary>Takes ownership of <paramref name="vaultKey"/>.</summary>
    internal VaultSession(Guid vaultId, ushort formatVersion, SecretBuffer vaultKey)
    {
        VaultId = vaultId;
        FormatVersion = formatVersion;
        _vaultKey = vaultKey;
        try
        {
            _itemWrapKey = ImportSubkey(vaultKey, KeyDerivation.ItemWrapLabel);
            _hostKey = ImportSubkey(vaultKey, KeyDerivation.HostLabel);
            _linkKey = ImportSubkey(vaultKey, KeyDerivation.LinkLabel);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public Guid VaultId { get; }

    public ushort FormatVersion { get; }

    public bool IsLocked
    {
        get
        {
            lock (_gate)
            {
                return _vaultKey is null;
            }
        }
    }

    // ---------------- Items ----------------

    /// <summary>Encrypts a new item with a fresh random per-item key.</summary>
    public EncryptedItem EncryptItem(Guid itemId, ItemType type, ReadOnlySpan<byte> payload)
    {
        RequireId(itemId, nameof(itemId));
        RequirePayloadSize(payload);
        using var itemKey = SecretBuffer.Random(Aead.KeySize);
        lock (_gate)
        {
            var wrapKey = _itemWrapKey ?? throw Locked();
            var encryptedKey = Aead.Seal(wrapKey, itemKey.ReadOnlySpan, AssociatedData.ItemKey(VaultId, FormatVersion, itemId, type));
            var encryptedPayload = SealPadded(itemKey.ReadOnlySpan, payload, AssociatedData.ItemPayload(VaultId, FormatVersion, itemId, type));
            return new EncryptedItem(itemId, type, encryptedKey, encryptedPayload);
        }
    }

    /// <summary>Replaces an item's payload, keeping its per-item key. Authenticates the existing key first.</summary>
    public EncryptedItem UpdateItem(EncryptedItem existing, ReadOnlySpan<byte> newPayload)
    {
        ArgumentNullException.ThrowIfNull(existing);
        RequirePayloadSize(newPayload);
        using var itemKey = UnwrapItemKey(existing);
        var encryptedPayload = SealPadded(itemKey.ReadOnlySpan, newPayload, AssociatedData.ItemPayload(VaultId, FormatVersion, existing.Id, existing.Type));
        return existing with { EncryptedPayload = encryptedPayload };
    }

    /// <summary>Decrypts an item payload. Caller owns (and must dispose) the result.</summary>
    public SecretBuffer DecryptItem(EncryptedItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        using var itemKey = UnwrapItemKey(item);
        return OpenPadded(itemKey.ReadOnlySpan, item.EncryptedPayload.Span, AssociatedData.ItemPayload(VaultId, FormatVersion, item.Id, item.Type));
    }

    // ---------------- Hosts and links ----------------

    public EncryptedHost EncryptHost(Guid hostId, ReadOnlySpan<byte> payload)
    {
        RequireId(hostId, nameof(hostId));
        RequirePayloadSize(payload);
        lock (_gate)
        {
            var key = _hostKey ?? throw Locked();
            return new EncryptedHost(hostId, SealPadded(key, payload, AssociatedData.Host(VaultId, FormatVersion, hostId)));
        }
    }

    public SecretBuffer DecryptHost(EncryptedHost host)
    {
        ArgumentNullException.ThrowIfNull(host);
        lock (_gate)
        {
            var key = _hostKey ?? throw Locked();
            return OpenPadded(key, host.EncryptedPayload.Span, AssociatedData.Host(VaultId, FormatVersion, host.Id));
        }
    }

    public EncryptedHostLink EncryptLink(Guid itemId, Guid hostId, ReadOnlySpan<byte> payload)
    {
        RequireId(itemId, nameof(itemId));
        RequireId(hostId, nameof(hostId));
        RequirePayloadSize(payload);
        lock (_gate)
        {
            var key = _linkKey ?? throw Locked();
            return new EncryptedHostLink(itemId, hostId, SealPadded(key, payload, AssociatedData.HostLink(VaultId, FormatVersion, itemId, hostId)));
        }
    }

    public SecretBuffer DecryptLink(EncryptedHostLink link)
    {
        ArgumentNullException.ThrowIfNull(link);
        lock (_gate)
        {
            var key = _linkKey ?? throw Locked();
            return OpenPadded(key, link.EncryptedPayload.Span, AssociatedData.HostLink(VaultId, FormatVersion, link.ItemId, link.HostId));
        }
    }

    // ---------------- Lifecycle ----------------

    /// <summary>Wipes all key material. Every later call throws <see cref="ObjectDisposedException"/>.</summary>
    public void Lock() => Dispose();

    public void Dispose()
    {
        lock (_gate)
        {
            _itemWrapKey?.Dispose();
            _hostKey?.Dispose();
            _linkKey?.Dispose();
            _vaultKey?.Dispose();
            _itemWrapKey = null;
            _hostKey = null;
            _linkKey = null;
            _vaultKey = null;
        }
    }

    public override string ToString() => $"VaultSession({(IsLocked ? "locked" : "unlocked")})";

    /// <summary>Copy of the Vault Key for re-wrapping (password change, re-key). Caller disposes.</summary>
    internal SecretBuffer CopyVaultKey()
    {
        lock (_gate)
        {
            var vaultKey = _vaultKey ?? throw Locked();
            return SecretBuffer.CopyOf(vaultKey.ReadOnlySpan);
        }
    }

    /// <summary>Test hook: the Vault Key's backing array, so tests can check it is wiped on lock.</summary>
    internal byte[] VaultKeyBackingArrayForTests
    {
        get
        {
            lock (_gate)
            {
                return (_vaultKey ?? throw Locked()).BackingArrayForTests;
            }
        }
    }

    internal SecretBuffer UnwrapItemKey(EncryptedItem item)
    {
        lock (_gate)
        {
            var wrapKey = _itemWrapKey ?? throw Locked();
            return Aead.OpenKey(wrapKey, item.EncryptedKey.Span, AssociatedData.ItemKey(VaultId, FormatVersion, item.Id, item.Type));
        }
    }

    internal byte[] WrapItemKey(Guid itemId, ItemType type, SecretBuffer itemKey)
    {
        lock (_gate)
        {
            var wrapKey = _itemWrapKey ?? throw Locked();
            return Aead.Seal(wrapKey, itemKey.ReadOnlySpan, AssociatedData.ItemKey(VaultId, FormatVersion, itemId, type));
        }
    }

    private static Key ImportSubkey(SecretBuffer vaultKey, string label)
    {
        using var raw = KeyDerivation.Expand(vaultKey, label);
        return Aead.ImportKey(raw.ReadOnlySpan);
    }

    private static byte[] SealPadded(Key key, ReadOnlySpan<byte> payload, byte[] associatedData)
    {
        using var padded = Padding.Pad(payload);
        return Aead.Seal(key, padded.ReadOnlySpan, associatedData);
    }

    private static byte[] SealPadded(ReadOnlySpan<byte> rawKey, ReadOnlySpan<byte> payload, byte[] associatedData)
    {
        using var key = Aead.ImportKey(rawKey);
        return SealPadded(key, payload, associatedData);
    }

    private static SecretBuffer OpenPadded(Key key, ReadOnlySpan<byte> envelope, byte[] associatedData)
    {
        using var padded = Aead.Open(key, envelope, associatedData);
        return Padding.Unpad(padded);
    }

    private static SecretBuffer OpenPadded(ReadOnlySpan<byte> rawKey, ReadOnlySpan<byte> envelope, byte[] associatedData)
    {
        using var key = Aead.ImportKey(rawKey);
        return OpenPadded(key, envelope, associatedData);
    }

    private static void RequireId(Guid id, string name)
    {
        if (id == Guid.Empty)
        {
            throw new ArgumentException("Id must not be empty.", name);
        }
    }

    private static void RequirePayloadSize(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxPayloadBytes)
        {
            throw new ArgumentException("Payload exceeds the maximum record size.", nameof(payload));
        }
    }

    private static ObjectDisposedException Locked() => new(nameof(VaultSession), "The vault is locked.");
}

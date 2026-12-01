using Vault.Core.Crypto;

namespace Vault.Core;

/// <summary>Item type. Stored in plaintext and bound into every item's associated data.</summary>
public enum ItemType : ushort
{
    WebLogin = 1,
    ServerLogin = 2,
    SshKey = 3,
    ApiKey = 4,
    SecureNote = 5,
    DatabaseCredential = 6,
}

/// <summary>Plaintext vault header (CRYPTO_SPEC §5). Nothing in here is secret.</summary>
public sealed record VaultHeader(
    Guid VaultId,
    ushort FormatVersion,
    KdfParameters Kdf,
    bool SecretKeyRequired,
    ReadOnlyMemory<byte> WrappedVaultKey,
    DateTimeOffset CreatedAt)
{
    /// <summary>header_params: <c>kdf params || u8 secret_key_required</c>.</summary>
    internal void WriteHeaderParams(ByteWriter writer)
    {
        Kdf.WriteTo(writer);
        writer.U8(SecretKeyRequired ? (byte)1 : (byte)0);
    }
}

/// <summary>An encrypted item as stored (CRYPTO_SPEC §6.2). Only id and type are plaintext.</summary>
public sealed record EncryptedItem(Guid Id, ItemType Type, ReadOnlyMemory<byte> EncryptedKey, ReadOnlyMemory<byte> EncryptedPayload);

/// <summary>An encrypted host record (CRYPTO_SPEC §6.3).</summary>
public sealed record EncryptedHost(Guid Id, ReadOnlyMemory<byte> EncryptedPayload);

/// <summary>An encrypted item↔host link (CRYPTO_SPEC §6.4).</summary>
public sealed record EncryptedHostLink(Guid ItemId, Guid HostId, ReadOnlyMemory<byte> EncryptedPayload);

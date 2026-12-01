namespace Vault.Core.Crypto;

/// <summary>Associated-data layouts from CRYPTO_SPEC §6. One method per record kind.</summary>
internal static class AssociatedData
{
    public static byte[] VaultKeyPassword(VaultHeader header)
    {
        var writer = new ByteWriter()
            .Label("vault-key/password")
            .Uuid(header.VaultId)
            .U16(header.FormatVersion);
        header.WriteHeaderParams(writer);
        return writer.ToArray();
    }

    public static byte[] ItemKey(Guid vaultId, ushort formatVersion, Guid itemId, ItemType type) =>
        new ByteWriter().Label("item-key").Uuid(vaultId).Uuid(itemId).U16((ushort)type).U16(formatVersion).ToArray();

    public static byte[] ItemPayload(Guid vaultId, ushort formatVersion, Guid itemId, ItemType type) =>
        new ByteWriter().Label("item").Uuid(vaultId).Uuid(itemId).U16((ushort)type).U16(formatVersion).ToArray();

    public static byte[] Host(Guid vaultId, ushort formatVersion, Guid hostId) =>
        new ByteWriter().Label("host").Uuid(vaultId).Uuid(hostId).U16(formatVersion).ToArray();

    public static byte[] HostLink(Guid vaultId, ushort formatVersion, Guid itemId, Guid hostId) =>
        new ByteWriter().Label("item-host-link").Uuid(vaultId).Uuid(itemId).Uuid(hostId).U16(formatVersion).ToArray();
}

using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>HKDF-SHA256 derivations (CRYPTO_SPEC §4.3). All outputs are 32 bytes.</summary>
internal static class KeyDerivation
{
    public const int KeySize = 32;

    public const string KekPasswordLabel = "kek/password";
    public const string KekPasswordAndSecretKeyLabel = "kek/password+secret-key";
    public const string ItemWrapLabel = "subkey/item-wrap";
    public const string HostLabel = "subkey/host";
    public const string LinkLabel = "subkey/item-host-link";

    /// <summary>KEK = HKDF-SHA256(IKM = MDK [|| SecretKey], salt = vault_id, info = L(label)).</summary>
    public static SecretBuffer DeriveKek(SecretBuffer masterDerivedKey, SecretBuffer? secretKey, Guid vaultId)
    {
        var secretLength = secretKey?.Length ?? 0;
        using var ikm = new SecretBuffer(masterDerivedKey.Length + secretLength);
        masterDerivedKey.ReadOnlySpan.CopyTo(ikm.Span);
        secretKey?.ReadOnlySpan.CopyTo(ikm.Span[masterDerivedKey.Length..]);

        var salt = new ByteWriter().Uuid(vaultId).ToArray();
        var info = ByteWriter.EncodeLabel(secretKey is null ? KekPasswordLabel : KekPasswordAndSecretKeyLabel);

        var kek = new SecretBuffer(KeySize);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm.ReadOnlySpan, kek.Span, salt, info);
        return kek;
    }

    /// <summary>Subkey = HKDF-Expand-SHA256(uniform key, info = L(label)).</summary>
    public static SecretBuffer Expand(SecretBuffer uniformKey, string label)
    {
        var subkey = new SecretBuffer(KeySize);
        HKDF.Expand(HashAlgorithmName.SHA256, uniformKey.ReadOnlySpan, subkey.Span, ByteWriter.EncodeLabel(label));
        return subkey;
    }
}

using Vault.Core.Crypto;

namespace Vault.Core.Tests;

internal static class TestSupport
{
    /// <summary>The cheapest parameters the floor allows, so tests stay fast while exercising real limits.</summary>
    public static KdfParameters FastKdf() => KdfParameters.Create(KdfParameters.MinMemoryKiB, KdfParameters.MinIterations);

    public static SecretBuffer Password(string text) => PasswordEncoding.FromChars(text);

    public static VaultCreationResult NewVault(string password = "correct horse battery staple", bool useSecretKey = false)
    {
        using var pw = Password(password);
        return VaultCrypto.Create(pw, new VaultCreationOptions { Kdf = FastKdf(), UseSecretKey = useSecretKey });
    }

    public static byte[] Flip(ReadOnlyMemory<byte> source, int index)
    {
        var copy = source.ToArray();
        copy[index] ^= 0x01;
        return copy;
    }
}

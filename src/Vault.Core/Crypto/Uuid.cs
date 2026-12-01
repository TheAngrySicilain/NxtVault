using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>Random (version 4) UUIDs drawn explicitly from the OS CSPRNG (CRYPTO_SPEC §3).</summary>
public static class Uuid
{
    public static Guid NewRandom()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x40); // version 4
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80); // RFC 9562 variant
        return new Guid(bytes, bigEndian: true);
    }
}

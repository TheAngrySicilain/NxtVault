namespace Vault.Core.Crypto;

/// <summary>
/// ISO/IEC 7816-4 padding to a multiple of <see cref="BlockSize"/> (CRYPTO_SPEC §3), so ciphertext
/// length only reveals plaintext size in 256-byte buckets. Unpadding happens only after AEAD
/// verification, so there is no padding oracle.
/// </summary>
internal static class Padding
{
    public const int BlockSize = 256;
    private const byte Marker = 0x80;

    public static SecretBuffer Pad(ReadOnlySpan<byte> data)
    {
        var paddedLength = checked(((data.Length / BlockSize) + 1) * BlockSize);
        var padded = new SecretBuffer(paddedLength);
        data.CopyTo(padded.Span);
        padded.Span[data.Length] = Marker;
        return padded;
    }

    /// <summary>Returns the unpadded length, or -1 if the padding is malformed.</summary>
    public static int UnpaddedLength(ReadOnlySpan<byte> padded)
    {
        if (padded.Length == 0 || padded.Length % BlockSize != 0)
        {
            return -1;
        }

        var index = padded.Length - 1;
        while (index >= 0 && padded[index] == 0)
        {
            index--;
        }

        if (index < 0 || padded[index] != Marker || padded.Length - index > BlockSize)
        {
            return -1;
        }

        return index;
    }

    /// <summary>Unpads into a new exact-length buffer. Malformed padding is an authentication failure.</summary>
    public static SecretBuffer Unpad(SecretBuffer padded)
    {
        var length = UnpaddedLength(padded.ReadOnlySpan);
        if (length < 0)
        {
            throw new VaultAuthenticationException();
        }

        return SecretBuffer.CopyOf(padded.ReadOnlySpan[..length]);
    }
}

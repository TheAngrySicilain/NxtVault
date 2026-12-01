using System.Security.Cryptography;
using NSec.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>
/// XChaCha20-Poly1305 envelopes: <c>nonce(24) || ciphertext || tag(16)</c> with a fresh random
/// nonce per encryption (CRYPTO_SPEC §3). The only AEAD entry point in the codebase.
/// </summary>
internal static class Aead
{
    public const int KeySize = 32;
    public const int NonceSize = 24;
    public const int TagSize = 16;
    public const int Overhead = NonceSize + TagSize;

    /// <summary>Hard cap on any single plaintext (hostile-input guard).</summary>
    public const int MaxPlaintextBytes = 16 * 1024 * 1024;

    private static readonly AeadAlgorithm s_algorithm = AeadAlgorithm.XChaCha20Poly1305;

    /// <summary>Imports raw key bytes into libsodium-managed memory. Not exportable.</summary>
    public static Key ImportKey(ReadOnlySpan<byte> rawKey)
    {
        if (rawKey.Length != KeySize)
        {
            throw new ArgumentException("AEAD keys must be 32 bytes.", nameof(rawKey));
        }

        var parameters = new KeyCreationParameters { ExportPolicy = KeyExportPolicies.None };
        return Key.Import(s_algorithm, rawKey, KeyBlobFormat.RawSymmetricKey, in parameters);
    }

    public static byte[] Seal(Key key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        if (plaintext.Length > MaxPlaintextBytes)
        {
            throw new ArgumentException("Plaintext exceeds the maximum record size.", nameof(plaintext));
        }

        var envelope = new byte[NonceSize + plaintext.Length + TagSize];
        RandomNumberGenerator.Fill(envelope.AsSpan(0, NonceSize));
        s_algorithm.Encrypt(key, envelope.AsSpan(0, NonceSize), associatedData, plaintext, envelope.AsSpan(NonceSize));
        return envelope;
    }

    public static byte[] Seal(ReadOnlySpan<byte> rawKey, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        using var key = ImportKey(rawKey);
        return Seal(key, plaintext, associatedData);
    }

    /// <summary>Deterministic variant used only by known-answer tests.</summary>
    internal static byte[] SealWithNonceForTests(ReadOnlySpan<byte> rawKey, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        using var key = ImportKey(rawKey);
        var output = new byte[plaintext.Length + TagSize];
        s_algorithm.Encrypt(key, nonce, associatedData, plaintext, output);
        return output;
    }

    /// <summary>Opens an envelope. Any failure throws <see cref="VaultAuthenticationException"/>.</summary>
    public static SecretBuffer Open(Key key, ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> associatedData)
    {
        if (envelope.Length < Overhead || envelope.Length - Overhead > MaxPlaintextBytes)
        {
            throw new VaultAuthenticationException();
        }

        var plaintext = new SecretBuffer(envelope.Length - Overhead);
        if (!s_algorithm.Decrypt(key, envelope[..NonceSize], associatedData, envelope[NonceSize..], plaintext.Span))
        {
            plaintext.Dispose();
            throw new VaultAuthenticationException();
        }

        return plaintext;
    }

    public static SecretBuffer Open(ReadOnlySpan<byte> rawKey, ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> associatedData)
    {
        using var key = ImportKey(rawKey);
        return Open(key, envelope, associatedData);
    }

    /// <summary>Opens an envelope whose plaintext must be a 32-byte key.</summary>
    public static SecretBuffer OpenKey(Key key, ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> associatedData)
    {
        var opened = Open(key, envelope, associatedData);
        if (opened.Length != KeySize)
        {
            opened.Dispose();
            throw new VaultAuthenticationException();
        }

        return opened;
    }
}

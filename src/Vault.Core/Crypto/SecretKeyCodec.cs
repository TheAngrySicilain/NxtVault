using System.Security.Cryptography;
using System.Text;

namespace Vault.Core.Crypto;

/// <summary>
/// The optional 128-bit Secret Key and its recovery-sheet text form (CRYPTO_SPEC §4.4):
/// <c>NV1-</c> + 26 Crockford Base32 characters of key + 4 check characters
/// (first 4 Base32 chars of SHA-256(key)), shown as six groups of five.
/// The check characters only catch typos; they are not a security feature.
/// </summary>
public static class SecretKeyCodec
{
    public const int KeySize = 16;
    public const string Prefix = "NV1-";

    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private const int KeyChars = 26;
    private const int CheckChars = 4;
    private const int TotalChars = KeyChars + CheckChars;
    private const int GroupSize = 5;

    public static SecretBuffer Generate() => SecretBuffer.Random(KeySize);

    /// <summary>
    /// Text for the recovery sheet. This necessarily produces a <see cref="string"/>; show it once,
    /// print it, and drop the reference.
    /// </summary>
    public static string Format(SecretBuffer secretKey)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        if (secretKey.Length != KeySize)
        {
            throw new ArgumentException("Secret Key has the wrong length.", nameof(secretKey));
        }

        Span<char> chars = stackalloc char[TotalChars];
        try
        {
            Encode(secretKey.ReadOnlySpan, chars[..KeyChars]);
            WriteCheck(secretKey.ReadOnlySpan, chars[KeyChars..]);

            var builder = new StringBuilder(Prefix.Length + TotalChars + (TotalChars / GroupSize));
            builder.Append(Prefix);
            for (var i = 0; i < TotalChars; i++)
            {
                if (i > 0 && i % GroupSize == 0)
                {
                    builder.Append('-');
                }

                builder.Append(chars[i]);
            }

            return builder.ToString();
        }
        finally
        {
            chars.Clear();
        }
    }

    /// <summary>
    /// Parses user-typed text. Case-insensitive; ignores dashes and whitespace; accepts Crockford
    /// substitutions (I/L → 1, O → 0). Returns false for wrong length, bad characters or a failed check.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<char> text, out SecretBuffer? secretKey)
    {
        secretKey = null;
        text = text.Trim();
        if (text.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            text = text[Prefix.Length..];
        }

        Span<char> chars = stackalloc char[TotalChars];
        var count = 0;
        try
        {
            foreach (var raw in text)
            {
                if (raw == '-' || char.IsWhiteSpace(raw))
                {
                    continue;
                }

                if (count == TotalChars)
                {
                    return false;
                }

                var c = char.ToUpperInvariant(raw) switch
                {
                    'I' or 'L' => '1',
                    'O' => '0',
                    var other => other,
                };
                if (Alphabet.IndexOf(c, StringComparison.Ordinal) < 0)
                {
                    return false;
                }

                chars[count++] = c;
            }

            if (count != TotalChars)
            {
                return false;
            }

            var key = new SecretBuffer(KeySize);
            if (!Decode(chars[..KeyChars], key.Span))
            {
                key.Dispose();
                return false;
            }

            Span<char> expectedCheck = stackalloc char[CheckChars];
            WriteCheck(key.ReadOnlySpan, expectedCheck);
            if (!expectedCheck.SequenceEqual(chars[KeyChars..]))
            {
                key.Dispose();
                return false;
            }

            secretKey = key;
            return true;
        }
        finally
        {
            chars.Clear();
        }
    }

    private static void WriteCheck(ReadOnlySpan<byte> key, Span<char> destination)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(key, hash);
        Span<char> encoded = stackalloc char[52];
        Encode(hash, encoded);
        encoded[..destination.Length].CopyTo(destination);
    }

    /// <summary>Big-endian bit packing, 5 bits per char, final partial group zero-padded.</summary>
    private static void Encode(ReadOnlySpan<byte> data, Span<char> destination)
    {
        int buffer = 0, bits = 0, index = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5 && index < destination.Length)
            {
                bits -= 5;
                destination[index++] = Alphabet[(buffer >> bits) & 31];
            }

            buffer &= (1 << bits) - 1;
        }

        if (bits > 0 && index < destination.Length)
        {
            destination[index++] = Alphabet[(buffer << (5 - bits)) & 31];
        }
    }

    private static bool Decode(ReadOnlySpan<char> chars, Span<byte> destination)
    {
        int buffer = 0, bits = 0, index = 0;
        foreach (var c in chars)
        {
            buffer = (buffer << 5) | Alphabet.IndexOf(c, StringComparison.Ordinal);
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                if (index >= destination.Length)
                {
                    return false;
                }

                destination[index++] = (byte)(buffer >> bits);
                buffer &= (1 << bits) - 1;
            }
        }

        // Canonical encoding only: leftover padding bits must be zero.
        return index == destination.Length && buffer == 0;
    }
}

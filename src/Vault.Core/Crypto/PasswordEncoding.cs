using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Vault.Core.Crypto;

/// <summary>
/// Turns typed password characters into KDF input: UTF-8 of the NFC-normalized text, no trimming
/// (CRYPTO_SPEC §4.1). Works on spans so no unwipeable <see cref="string"/> is created here.
/// </summary>
public static class PasswordEncoding
{
    /// <summary>Upper bound on password length in characters (hostile-input guard).</summary>
    public const int MaxChars = 4096;

    private static readonly UTF8Encoding s_strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static SecretBuffer FromChars(ReadOnlySpan<char> password)
    {
        if (password.IsEmpty)
        {
            throw new ArgumentException("Password must not be empty.", nameof(password));
        }

        if (password.Length > MaxChars)
        {
            throw new ArgumentException("Password is too long.", nameof(password));
        }

        int normalizedLength;
        try
        {
            normalizedLength = password.GetNormalizedLength(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            // Never include the input in the message.
            throw new ArgumentException("Password contains invalid Unicode.", nameof(password));
        }

        var normalized = GC.AllocateArray<char>(normalizedLength, pinned: true);
        try
        {
            if (!password.TryNormalize(normalized, out var written, NormalizationForm.FormC))
            {
                throw new ArgumentException("Password contains invalid Unicode.", nameof(password));
            }

            ReadOnlySpan<char> chars = normalized.AsSpan(0, written);
            int byteCount;
            try
            {
                byteCount = s_strictUtf8.GetByteCount(chars);
            }
            catch (EncoderFallbackException)
            {
                throw new ArgumentException("Password contains invalid Unicode.", nameof(password));
            }

            var bytes = new SecretBuffer(byteCount);
            s_strictUtf8.GetBytes(chars, bytes.Span);
            return bytes;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(normalized.AsSpan()));
        }
    }
}

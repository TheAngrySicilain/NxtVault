using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>
/// A Windows Hello enrolment stored in the vault header (CRYPTO_SPEC §7). Not secret by itself:
/// opening it needs the Hello signature and the logon-session secret.
/// Encoding: <c>u8 version(1) || challenge(32) || i64 created_at_ms || envelope</c>.
/// </summary>
public sealed record HelloEnrollment(ReadOnlyMemory<byte> Challenge, DateTimeOffset CreatedAt, ReadOnlyMemory<byte> WrappedVaultKey)
{
    private const byte EncodingVersion = 1;
    private const int FixedSize = 1 + HelloUnlock.ChallengeSize + 8;

    public byte[] Encode()
    {
        var bytes = new byte[FixedSize + WrappedVaultKey.Length];
        bytes[0] = EncodingVersion;
        Challenge.Span.CopyTo(bytes.AsSpan(1));
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(1 + HelloUnlock.ChallengeSize), CreatedAt.ToUnixTimeMilliseconds());
        WrappedVaultKey.Span.CopyTo(bytes.AsSpan(FixedSize));
        return bytes;
    }

    /// <exception cref="VaultFormatException">Malformed enrolment.</exception>
    public static HelloEnrollment Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != FixedSize + Aead.Overhead + Aead.KeySize || bytes[0] != EncodingVersion)
        {
            throw new VaultFormatException("The Windows Hello enrolment is malformed.");
        }

        var createdMs = BinaryPrimitives.ReadInt64LittleEndian(bytes[(1 + HelloUnlock.ChallengeSize)..]);
        DateTimeOffset created;
        try
        {
            created = DateTimeOffset.FromUnixTimeMilliseconds(createdMs);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new VaultFormatException("The Windows Hello enrolment is malformed.", ex);
        }

        return new HelloEnrollment(bytes.Slice(1, HelloUnlock.ChallengeSize).ToArray(), created, bytes[FixedSize..].ToArray());
    }
}

/// <summary>Windows Hello enrolment has expired or was made in the future; the master password is required.</summary>
public sealed class HelloExpiredException : VaultException
{
    public HelloExpiredException()
        : base("Windows Hello unlock has expired. Unlock with the master password.")
    {
    }

    public HelloExpiredException(string message)
        : base(message)
    {
    }

    public HelloExpiredException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Crypto for Windows Hello unlock (CRYPTO_SPEC §7). The app obtains the Hello signature over the
/// challenge and the logon-session secret; everything else happens here.
/// <c>K_hello = HKDF-SHA256(IKM = signature || S_sess, salt = challenge, info = L("kek/hello"))</c>.
/// </summary>
public static class HelloUnlock
{
    public const int ChallengeSize = 32;
    public const int SessionSecretSize = 32;
    public const int MinSignatureSize = 64;
    public const int MaxSignatureSize = 1024;
    public const string KekLabel = "kek/hello";

    /// <summary>Hard upper bound; settings may only shorten it.</summary>
    public static readonly TimeSpan MaxAllowedAge = TimeSpan.FromDays(7);

    /// <summary>Clock skew tolerated for enrolments dated slightly in the future.</summary>
    public static readonly TimeSpan AllowedClockSkew = TimeSpan.FromMinutes(5);

    public static byte[] NewChallenge() => RandomNumberGenerator.GetBytes(ChallengeSize);

    public static SecretBuffer NewSessionSecret() => SecretBuffer.Random(SessionSecretSize);

    public static HelloEnrollment Enroll(VaultSession session, VaultHeader header, ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> signature, SecretBuffer sessionSecret, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(sessionSecret);
        if (session.VaultId != header.VaultId)
        {
            throw new ArgumentException("Session and header belong to different vaults.", nameof(header));
        }

        ValidateInputs(challenge, signature, sessionSecret);
        var createdAt = DateTimeOffset.FromUnixTimeMilliseconds(now.ToUnixTimeMilliseconds());

        using var kek = DeriveKek(challenge, signature, sessionSecret);
        using var vaultKey = session.CopyVaultKey();
        var wrapped = Aead.Seal(kek.ReadOnlySpan, vaultKey.ReadOnlySpan, AssociatedData(header, challenge, createdAt));
        return new HelloEnrollment(challenge.ToArray(), createdAt, wrapped);
    }

    /// <exception cref="HelloExpiredException">Older than <paramref name="maxAge"/> (capped at 7 days) or dated in the future.</exception>
    /// <exception cref="VaultAuthenticationException">Wrong signature/session secret or tampered enrolment.</exception>
    public static VaultSession Unlock(VaultHeader header, HelloEnrollment enrollment, ReadOnlySpan<byte> signature, SecretBuffer sessionSecret, DateTimeOffset now, TimeSpan maxAge)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(enrollment);
        ArgumentNullException.ThrowIfNull(sessionSecret);
        if (header.FormatVersion != VaultCrypto.CurrentFormatVersion)
        {
            throw new VaultFormatException("Unsupported vault format version.");
        }

        var limit = maxAge > MaxAllowedAge || maxAge <= TimeSpan.Zero ? MaxAllowedAge : maxAge;
        var age = now - enrollment.CreatedAt;
        if (age > limit || age < -AllowedClockSkew)
        {
            throw new HelloExpiredException();
        }

        ValidateInputs(enrollment.Challenge.Span, signature, sessionSecret);
        using var kek = DeriveKek(enrollment.Challenge.Span, signature, sessionSecret);
        using var key = Aead.ImportKey(kek.ReadOnlySpan);
        SecretBuffer? vaultKey = Aead.OpenKey(key, enrollment.WrappedVaultKey.Span, AssociatedData(header, enrollment.Challenge.Span, enrollment.CreatedAt));
        try
        {
            var session = new VaultSession(header.VaultId, header.FormatVersion, vaultKey);
            vaultKey = null; // owned by the session
            return session;
        }
        finally
        {
            vaultKey?.Dispose();
        }
    }

    private static SecretBuffer DeriveKek(ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> signature, SecretBuffer sessionSecret)
    {
        using var ikm = new SecretBuffer(signature.Length + sessionSecret.Length);
        signature.CopyTo(ikm.Span);
        sessionSecret.ReadOnlySpan.CopyTo(ikm.Span[signature.Length..]);
        var kek = new SecretBuffer(KeyDerivation.KeySize);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm.ReadOnlySpan, kek.Span, challenge, ByteWriter.EncodeLabel(KekLabel));
        return kek;
    }

    private static byte[] AssociatedData(VaultHeader header, ReadOnlySpan<byte> challenge, DateTimeOffset createdAt) =>
        new ByteWriter()
            .Label("vault-key/hello")
            .Uuid(header.VaultId)
            .U16(header.FormatVersion)
            .Bytes(challenge)
            .I64(createdAt.ToUnixTimeMilliseconds())
            .ToArray();

    private static void ValidateInputs(ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> signature, SecretBuffer sessionSecret)
    {
        if (challenge.Length != ChallengeSize)
        {
            throw new ArgumentException("Challenge has the wrong length.", nameof(challenge));
        }

        if (signature.Length is < MinSignatureSize or > MaxSignatureSize)
        {
            throw new VaultAuthenticationException();
        }

        if (sessionSecret.Length != SessionSecretSize)
        {
            throw new ArgumentException("Session secret has the wrong length.", nameof(sessionSecret));
        }
    }
}

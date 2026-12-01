namespace Vault.Core.Crypto;

public enum KdfAlgorithm : byte
{
    /// <summary>Argon2id v1.3 (libsodium crypto_pwhash_argon2id).</summary>
    Argon2id = 1,
}

/// <summary>
/// Password KDF parameters stored in the vault header (CRYPTO_SPEC §4.2). Limits are enforced
/// before any derivation: the floor blocks downgrade attacks, the ceiling blocks DoS via a
/// tampered header.
/// </summary>
public sealed record KdfParameters
{
    public const int SaltSize = 16;
    public const uint MinMemoryKiB = 64 * 1024;          // 64 MiB
    public const uint MaxMemoryKiB = 1024 * 1024;        // 1 GiB
    public const uint DefaultMemoryKiB = 256 * 1024;     // 256 MiB
    public const uint MinIterations = 3;
    public const uint MaxIterations = 32;
    public const uint RequiredParallelism = 1;

    private readonly byte[] _salt;

    public KdfParameters(KdfAlgorithm algorithm, uint memoryKiB, uint iterations, uint parallelism, ReadOnlySpan<byte> salt)
    {
        Algorithm = algorithm;
        MemoryKiB = memoryKiB;
        Iterations = iterations;
        Parallelism = parallelism;
        _salt = salt.ToArray();
    }

    public KdfAlgorithm Algorithm { get; }

    public uint MemoryKiB { get; }

    public uint Iterations { get; }

    public uint Parallelism { get; }

    public ReadOnlySpan<byte> Salt => _salt;

    /// <summary>Fresh parameters with a new random salt.</summary>
    public static KdfParameters Create(uint memoryKiB, uint iterations)
    {
        Span<byte> salt = stackalloc byte[SaltSize];
        System.Security.Cryptography.RandomNumberGenerator.Fill(salt);
        var parameters = new KdfParameters(KdfAlgorithm.Argon2id, memoryKiB, iterations, RequiredParallelism, salt);
        parameters.Validate();
        return parameters;
    }

    /// <summary>Same cost, new salt (used when the password changes).</summary>
    public KdfParameters WithNewSalt() => Create(MemoryKiB, Iterations);

    /// <exception cref="VaultFormatException">Parameters are outside the allowed limits.</exception>
    public void Validate()
    {
        var valid = Algorithm == KdfAlgorithm.Argon2id
            && _salt.Length == SaltSize
            && MemoryKiB is >= MinMemoryKiB and <= MaxMemoryKiB
            && Iterations is >= MinIterations and <= MaxIterations
            && Parallelism == RequiredParallelism;

        if (!valid)
        {
            throw new VaultFormatException("Key-derivation parameters are outside the allowed limits.");
        }
    }

    /// <summary><c>u8 algo || u32 m_kib || u32 t || u32 p || salt(16)</c> (part of header_params, §5).</summary>
    internal void WriteTo(ByteWriter writer) =>
        writer.U8((byte)Algorithm).U32(MemoryKiB).U32(Iterations).U32(Parallelism).Bytes(_salt);

    public bool Equals(KdfParameters? other) =>
        other is not null
        && Algorithm == other.Algorithm
        && MemoryKiB == other.MemoryKiB
        && Iterations == other.Iterations
        && Parallelism == other.Parallelism
        && _salt.AsSpan().SequenceEqual(other._salt);

    public override int GetHashCode() => HashCode.Combine(Algorithm, MemoryKiB, Iterations, Parallelism);
}

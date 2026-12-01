using System.Diagnostics;
using System.Security.Cryptography;
using NSec.Cryptography;

namespace Vault.Core.Crypto;

/// <summary>Argon2id via libsodium (CRYPTO_SPEC §4).</summary>
public static class PasswordKdf
{
    public const int OutputSize = 32;

    /// <summary>Target duration for one derivation when calibrating.</summary>
    public static readonly TimeSpan CalibrationTarget = TimeSpan.FromMilliseconds(500);

    /// <summary>Derives the 32-byte master-derived key (MDK). Validates limits first.</summary>
    public static SecretBuffer DeriveMasterKey(SecretBuffer password, KdfParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(parameters);
        parameters.Validate();
        if (password.Length == 0)
        {
            throw new ArgumentException("Password must not be empty.", nameof(password));
        }

        return DeriveRaw(password.ReadOnlySpan, parameters.Salt, parameters.MemoryKiB, parameters.Iterations, OutputSize);
    }

    /// <summary>Raw Argon2id with no policy checks. Used by known-answer tests and calibration only.</summary>
    internal static SecretBuffer DeriveRaw(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, long memoryKiB, long iterations, int outputLength)
    {
        var argonParameters = new Argon2Parameters
        {
            DegreeOfParallelism = 1,
            MemorySize = memoryKiB,
            NumberOfPasses = iterations,
        };
        var algorithm = PasswordBasedKeyDerivationAlgorithm.Argon2id(in argonParameters);

        var output = new SecretBuffer(outputLength);
        try
        {
            algorithm.DeriveBytes(password, salt, output.Span);
            return output;
        }
        catch
        {
            output.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Picks parameters for this machine (CRYPTO_SPEC §4.2): 256 MiB (falling back to 128, then
    /// 64 MiB if allocation fails), and passes scaled from one t=3 measurement toward ~500 ms.
    /// </summary>
    public static KdfParameters Calibrate() => Calibrate(MeasureOnce);

    internal static KdfParameters Calibrate(Func<uint, uint, TimeSpan> measure)
    {
        uint[] memoryCandidates = [KdfParameters.DefaultMemoryKiB, 128 * 1024, KdfParameters.MinMemoryKiB];
        foreach (var memoryKiB in memoryCandidates)
        {
            TimeSpan elapsed;
            try
            {
                elapsed = measure(memoryKiB, KdfParameters.MinIterations);
            }
            catch (Exception ex) when (ex is OutOfMemoryException or CryptographicException or InsufficientMemoryException)
            {
                continue;
            }

            var iterations = KdfParameters.MinIterations;
            if (elapsed > TimeSpan.Zero && elapsed < CalibrationTarget)
            {
                var scaled = Math.Ceiling(KdfParameters.MinIterations * (CalibrationTarget / elapsed));
                iterations = (uint)Math.Clamp(scaled, KdfParameters.MinIterations, KdfParameters.MaxIterations);
            }

            return KdfParameters.Create(memoryKiB, iterations);
        }

        throw new InsufficientMemoryException("Not enough memory to derive keys at the minimum safe cost.");
    }

    private static TimeSpan MeasureOnce(uint memoryKiB, uint iterations)
    {
        Span<byte> password = stackalloc byte[32];
        Span<byte> salt = stackalloc byte[KdfParameters.SaltSize];
        RandomNumberGenerator.Fill(password);
        RandomNumberGenerator.Fill(salt);

        var stopwatch = Stopwatch.StartNew();
        using (DeriveRaw(password, salt, memoryKiB, iterations, OutputSize))
        {
            stopwatch.Stop();
        }

        return stopwatch.Elapsed;
    }
}

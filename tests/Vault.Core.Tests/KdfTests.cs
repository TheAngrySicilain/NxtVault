using System.Security.Cryptography;
using System.Text;
using Vault.Core.Crypto;

namespace Vault.Core.Tests;

public class KdfParametersTests
{
    private static readonly byte[] s_salt = new byte[16];

    [Theory]
    [InlineData(KdfParameters.MinMemoryKiB - 1, 3u, 1u, 16)]
    [InlineData(KdfParameters.MaxMemoryKiB + 1, 3u, 1u, 16)]
    [InlineData(KdfParameters.MinMemoryKiB, 2u, 1u, 16)]
    [InlineData(KdfParameters.MinMemoryKiB, 33u, 1u, 16)]
    [InlineData(KdfParameters.MinMemoryKiB, 3u, 2u, 16)]
    [InlineData(KdfParameters.MinMemoryKiB, 3u, 1u, 15)]
    [InlineData(KdfParameters.MinMemoryKiB, 3u, 1u, 17)]
    public void Out_of_range_parameters_are_rejected(uint memoryKiB, uint iterations, uint parallelism, int saltLength)
    {
        var parameters = new KdfParameters(KdfAlgorithm.Argon2id, memoryKiB, iterations, parallelism, new byte[saltLength]);
        var act = parameters.Validate;
        act.Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Unknown_algorithm_is_rejected()
    {
        var parameters = new KdfParameters((KdfAlgorithm)2, KdfParameters.MinMemoryKiB, 3, 1, s_salt);
        FluentActions.Invoking(parameters.Validate).Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Derivation_refuses_bad_parameters_before_running_argon2()
    {
        using var password = TestSupport.Password("pw");
        var huge = new KdfParameters(KdfAlgorithm.Argon2id, uint.MaxValue, 3, 1, s_salt);

        var act = () => PasswordKdf.DeriveMasterKey(password, huge);

        act.Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Create_uses_random_salt()
    {
        var a = KdfParameters.Create(KdfParameters.MinMemoryKiB, 3);
        var b = KdfParameters.Create(KdfParameters.MinMemoryKiB, 3);

        a.Salt.ToArray().Should().NotEqual(b.Salt.ToArray());
        a.Should().NotBe(b);
        a.WithNewSalt().Salt.ToArray().Should().NotEqual(a.Salt.ToArray());
    }

    [Fact]
    public void Encoding_layout_is_canonical()
    {
        var salt = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var parameters = new KdfParameters(KdfAlgorithm.Argon2id, 0x00010000, 3, 1, salt);
        var writer = new ByteWriter();

        parameters.WriteTo(writer);

        writer.ToArray().Should().Equal(Convert.FromHexString("01" + "00000100" + "03000000" + "01000000" + "000102030405060708090a0b0c0d0e0f"));
    }

    [Fact]
    public void Same_inputs_give_same_key_and_different_salt_gives_different_key()
    {
        using var password = TestSupport.Password("pw");
        var parameters = TestSupport.FastKdf();

        using var a = PasswordKdf.DeriveMasterKey(password, parameters);
        using var b = PasswordKdf.DeriveMasterKey(password, parameters);
        using var c = PasswordKdf.DeriveMasterKey(password, parameters.WithNewSalt());

        a.ReadOnlySpan.ToArray().Should().Equal(b.ReadOnlySpan.ToArray());
        a.ReadOnlySpan.ToArray().Should().NotEqual(c.ReadOnlySpan.ToArray());
    }
}

public class CalibrationTests
{
    [Fact]
    public void Fast_machine_scales_passes_toward_target()
    {
        var parameters = PasswordKdf.Calibrate((_, _) => TimeSpan.FromMilliseconds(100));

        parameters.MemoryKiB.Should().Be(KdfParameters.DefaultMemoryKiB);
        parameters.Iterations.Should().Be(15); // ceil(3 * 500/100)
    }

    [Fact]
    public void Slow_machine_keeps_minimum_passes()
    {
        var parameters = PasswordKdf.Calibrate((_, _) => TimeSpan.FromSeconds(2));
        parameters.Iterations.Should().Be(KdfParameters.MinIterations);
    }

    [Fact]
    public void Very_fast_machine_is_capped()
    {
        var parameters = PasswordKdf.Calibrate((_, _) => TimeSpan.FromTicks(1));
        parameters.Iterations.Should().Be(KdfParameters.MaxIterations);
    }

    [Fact]
    public void Falls_back_to_less_memory_but_never_below_floor()
    {
        var parameters = PasswordKdf.Calibrate((m, _) =>
            m > 128 * 1024 ? throw new CryptographicException() : TimeSpan.FromSeconds(1));
        parameters.MemoryKiB.Should().Be(128 * 1024);

        var act = () => PasswordKdf.Calibrate((_, _) => throw new CryptographicException());
        act.Should().Throw<InsufficientMemoryException>();
    }

    [Fact]
    public void Real_calibration_produces_valid_parameters()
    {
        var parameters = PasswordKdf.Calibrate();
        FluentActions.Invoking(parameters.Validate).Should().NotThrow();
    }
}

public class PasswordEncodingTests
{
    [Fact]
    public void Composed_and_decomposed_forms_give_identical_bytes()
    {
        using var composed = PasswordEncoding.FromChars("café");
        using var decomposed = PasswordEncoding.FromChars("café");

        composed.ReadOnlySpan.ToArray().Should().Equal(decomposed.ReadOnlySpan.ToArray());
        composed.ReadOnlySpan.ToArray().Should().Equal(Encoding.UTF8.GetBytes("café"));
    }

    [Fact]
    public void Whitespace_is_not_trimmed()
    {
        using var padded = PasswordEncoding.FromChars(" pw ");
        padded.Length.Should().Be(4);
    }

    [Fact]
    public void Empty_password_is_rejected()
    {
        var act = () => PasswordEncoding.FromChars(ReadOnlySpan<char>.Empty);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Invalid_unicode_is_rejected_without_echoing_input()
    {
        var act = () => PasswordEncoding.FromChars("secret\ud800value");
        act.Should().Throw<ArgumentException>()
            .Which.Message.Should().NotContain("secret").And.NotContain("value");
    }

    [Fact]
    public void Overlong_password_is_rejected()
    {
        var act = () => PasswordEncoding.FromChars(new string('a', PasswordEncoding.MaxChars + 1));
        act.Should().Throw<ArgumentException>();
    }
}

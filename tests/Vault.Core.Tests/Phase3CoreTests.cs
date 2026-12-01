using System.Security.Cryptography;
using Vault.Core.Crypto;
using Vault.Core.Generation;
using Vault.Core.Model;

namespace Vault.Core.Tests;

public sealed class HelloUnlockTests : IDisposable
{
    private static readonly DateTimeOffset s_now = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
    private readonly VaultCreationResult _vault = TestSupport.NewVault();
    private readonly byte[] _signature = RandomNumberGenerator.GetBytes(256);
    private readonly SecretBuffer _sessionSecret = HelloUnlock.NewSessionSecret();

    public void Dispose()
    {
        _vault.Dispose();
        _sessionSecret.Dispose();
    }

    [Fact]
    public void Enrol_then_unlock_gives_working_session()
    {
        var item = _vault.Session.EncryptItem(Uuid.NewRandom(), ItemType.WebLogin, "x"u8);
        var enrollment = Enroll();

        using var session = HelloUnlock.Unlock(_vault.Header, enrollment, _signature, _sessionSecret, s_now.AddHours(1), TimeSpan.FromDays(7));

        using var plaintext = session.DecryptItem(item);
        plaintext.ReadOnlySpan.ToArray().Should().Equal("x"u8.ToArray());
    }

    [Fact]
    public void Encoding_round_trips_and_rejects_malformed()
    {
        var enrollment = Enroll();
        var decoded = HelloEnrollment.Decode(enrollment.Encode());

        decoded.CreatedAt.Should().Be(enrollment.CreatedAt);
        decoded.Challenge.ToArray().Should().Equal(enrollment.Challenge.ToArray());

        var bytes = enrollment.Encode();
        FluentActions.Invoking(() => HelloEnrollment.Decode(bytes.AsSpan(0, bytes.Length - 1))).Should().Throw<VaultFormatException>();
        bytes[0] = 2;
        FluentActions.Invoking(() => HelloEnrollment.Decode(bytes)).Should().Throw<VaultFormatException>();
    }

    [Fact]
    public void Wrong_signature_or_session_secret_fails()
    {
        var enrollment = Enroll();
        using var otherSecret = HelloUnlock.NewSessionSecret();

        FluentActions.Invoking(() => HelloUnlock.Unlock(_vault.Header, enrollment, RandomNumberGenerator.GetBytes(256), _sessionSecret, s_now, TimeSpan.FromDays(7)))
            .Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => HelloUnlock.Unlock(_vault.Header, enrollment, _signature, otherSecret, s_now, TimeSpan.FromDays(7)))
            .Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => HelloUnlock.Unlock(_vault.Header, enrollment, new byte[10], _sessionSecret, s_now, TimeSpan.FromDays(7)))
            .Should().Throw<VaultAuthenticationException>();
    }

    [Fact]
    public void Tampered_enrolment_fields_fail()
    {
        var enrollment = Enroll();
        var otherChallenge = HelloUnlock.NewChallenge();

        FluentActions.Invoking(() => HelloUnlock.Unlock(_vault.Header, enrollment with { CreatedAt = enrollment.CreatedAt.AddMinutes(1) }, _signature, _sessionSecret, s_now, TimeSpan.FromDays(7)))
            .Should().Throw<VaultAuthenticationException>("created_at is bound in the AD");
        FluentActions.Invoking(() => HelloUnlock.Unlock(_vault.Header, enrollment with { Challenge = otherChallenge }, _signature, _sessionSecret, s_now, TimeSpan.FromDays(7)))
            .Should().Throw<VaultAuthenticationException>();
        FluentActions.Invoking(() => HelloUnlock.Unlock(_vault.Header with { VaultId = Uuid.NewRandom() }, enrollment, _signature, _sessionSecret, s_now, TimeSpan.FromDays(7)))
            .Should().Throw<VaultAuthenticationException>();
    }

    [Theory]
    [InlineData(7 * 24 + 1, 7)]
    [InlineData(25, 1)]
    [InlineData(-1, 7)]
    public void Expired_or_future_enrolments_are_refused(int hoursFromNow, int maxDays)
    {
        var enrollment = Enroll();
        var act = () => HelloUnlock.Unlock(_vault.Header, enrollment, _signature, _sessionSecret, s_now.AddHours(hoursFromNow), TimeSpan.FromDays(maxDays));
        act.Should().Throw<HelloExpiredException>();
    }

    [Fact]
    public void Max_age_cannot_be_raised_above_seven_days()
    {
        var enrollment = Enroll();
        var act = () => HelloUnlock.Unlock(_vault.Header, enrollment, _signature, _sessionSecret, s_now.AddDays(8), TimeSpan.FromDays(30));
        act.Should().Throw<HelloExpiredException>();
    }

    private HelloEnrollment Enroll() =>
        HelloUnlock.Enroll(_vault.Session, _vault.Header, HelloUnlock.NewChallenge(), _signature, _sessionSecret, s_now);
}

public class PasswordStrengthTests
{
    [Theory]
    [InlineData("", StrengthLevel.VeryWeak)]
    [InlineData("password", StrengthLevel.VeryWeak)]
    [InlineData("Password123", StrengthLevel.VeryWeak)]
    [InlineData("aaaaaaaaaaaaaaaaaaaa", StrengthLevel.VeryWeak)]
    [InlineData("abcdefghijklmnop", StrengthLevel.VeryWeak)]
    [InlineData("qwertyuiop", StrengthLevel.VeryWeak)]
    public void Weak_patterns_score_low(string password, StrengthLevel expected)
    {
        PasswordStrength.Estimate(password).Level.Should().Be(expected);
    }

    [Theory]
    [InlineData("correct horse battery staple")]
    [InlineData("T7#kQ9!vR2@pLm4$")]
    [InlineData("Fake master passphrase 4 tests!")]
    public void Long_or_random_passwords_score_well(string password)
    {
        PasswordStrength.Estimate(password).Level.Should().BeOneOf(StrengthLevel.Strong, StrengthLevel.VeryStrong);
    }

    [Fact]
    public void Longer_is_stronger()
    {
        PasswordStrength.Estimate("xK9#mQ2v").Bits.Should().BeLessThan(PasswordStrength.Estimate("xK9#mQ2vLp7&").Bits);
    }
}

public class SshCommandTests
{
    [Theory]
    [InlineData("deploy", "10.0.4.17", 22, "ssh deploy@10.0.4.17")]
    [InlineData("deploy", "10.0.4.17", null, "ssh deploy@10.0.4.17")]
    [InlineData("root", "db01.example.test", 2222, "ssh root@db01.example.test -p 2222")]
    [InlineData(null, "2001:db8::5", 22, "ssh 2001:db8::5")]
    [InlineData("svc.user_1", "host-1", 22, "ssh svc.user_1@host-1")]
    public void Builds_safe_commands(string? user, string host, int? port, string expected)
    {
        SshCommand.Build(user, host, port).Should().Be(expected);
    }

    [Theory]
    [InlineData("deploy", "-oProxyCommand=calc", 22)]
    [InlineData("-oProxyCommand=calc", "10.0.4.17", 22)]
    [InlineData("deploy", "host; rm -rf ~", 22)]
    [InlineData("deploy", "host`whoami`", 22)]
    [InlineData("de ploy", "host", 22)]
    [InlineData("deploy", "$(id)", 22)]
    [InlineData("deploy", "10.0.4.0/24", 22)]
    [InlineData("deploy", "host", 0)]
    [InlineData("deploy", "host", 70000)]
    [InlineData("deploy", "", 22)]
    [InlineData("deploy", "-host", 22)]
    [InlineData("deploy", "host-.example", 22)]
    public void Refuses_anything_unsafe(string? user, string host, int? port)
    {
        SshCommand.Build(user, host, port).Should().BeNull();
    }
}

using Vault.Core.Crypto;
using Vault.Presentation.Services;

namespace Vault.Presentation.Tests;

public class SessionServiceTests
{
    [Fact]
    public async Task Create_unlock_lock_cycle()
    {
        using var h = new Harness();
        var unlocked = 0;
        var locked = 0;
        h.Service.Unlocked += (_, _) => unlocked++;
        h.Service.Locked += (_, _) => locked++;

        (await h.CreateVaultAsync()).Should().BeNull("no Secret Key requested");
        h.Service.IsUnlocked.Should().BeTrue();
        h.Settings.Value.VaultPath.Should().Be(h.VaultPath);
        Directory.EnumerateFiles(Path.Combine(h.Dir, "Backups")).Should().ContainSingle("a backup is taken on create");

        h.Service.Lock();
        h.Service.IsUnlocked.Should().BeFalse();

        (await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null)).Outcome.Should().Be(UnlockOutcome.Success);
        (unlocked, locked).Should().Be((2, 1));
    }

    [Fact]
    public async Task Wrong_passwords_are_throttled_and_survive_restart()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        h.Service.Lock();

        for (var i = 0; i < UnlockThrottle.FreeAttempts; i++)
        {
            (await h.Service.UnlockWithPasswordAsync(h.VaultPath, "wrong", null)).Outcome.Should().Be(UnlockOutcome.WrongPassword);
        }

        var service = h.NewService(); // app restart
        var blocked = await service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null);
        blocked.Outcome.Should().Be(UnlockOutcome.Throttled);
        blocked.RetryAfter.Should().BeGreaterThan(TimeSpan.Zero);

        h.Time.Advance(UnlockThrottle.MaxDelay);
        (await service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null)).Outcome.Should().Be(UnlockOutcome.Success);
        h.Throttle.States.Values.Single().Failures.Should().Be(0, "success resets the counter");
    }

    [Fact]
    public async Task Secret_key_is_kept_on_device_and_asked_for_when_missing()
    {
        using var h = new Harness();
        var text = await h.CreateVaultAsync(secretKey: true);
        text.Should().StartWith(SecretKeyCodec.Prefix);
        h.SecretKeys.Values.Should().ContainSingle();
        h.Service.RevealSecretKeyText().Should().Be(text);
        h.Service.Lock();

        // Same device: the stored key is used automatically.
        (await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null)).Outcome.Should().Be(UnlockOutcome.Success);
        h.Service.Lock();

        // "New device": key missing, so it must be typed from the recovery sheet.
        h.SecretKeys.Values.Clear();
        var header = VaultSessionService.TryReadHeader(h.VaultPath)!;
        h.Service.NeedsSecretKeyInput(header).Should().BeTrue();
        (await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null)).Outcome.Should().Be(UnlockOutcome.SecretKeyRequired);
        (await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, "NV1-garbage")).Outcome.Should().Be(UnlockOutcome.SecretKeyRequired);
        (await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, text!.ToLowerInvariant())).Outcome.Should().Be(UnlockOutcome.Success);
        h.SecretKeys.Values.Should().ContainSingle("a typed key is remembered on this device after it works");
    }

    [Fact]
    public async Task Invalid_or_missing_files_are_reported()
    {
        using var h = new Harness();
        (await h.Service.UnlockWithPasswordAsync(Path.Combine(h.Dir, "missing.nxtvault"), "x", null)).Outcome.Should().Be(UnlockOutcome.FileNotFound);

        var junk = Path.Combine(h.Dir, "junk.nxtvault");
        await File.WriteAllTextAsync(junk, "not a vault", TestContext.Current.CancellationToken);
        (await h.Service.UnlockWithPasswordAsync(junk, "x", null)).Outcome.Should().Be(UnlockOutcome.InvalidFile);
    }

    [Fact]
    public async Task Hello_unlock_full_flow()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        (await h.Service.EnableHelloAsync()).Should().BeTrue();
        h.Settings.Value.HelloEnabled.Should().BeTrue();
        h.SessionSecrets.Values.Should().ContainSingle();
        h.Service.Lock();

        (await h.Service.CanUseHelloAsync(h.VaultPath)).Should().BeTrue();
        (await h.Service.UnlockWithHelloAsync(h.VaultPath)).Outcome.Should().Be(UnlockOutcome.Success);
        h.Service.Store!.Items.Should().BeEmpty();
    }

    [Fact]
    public async Task Hello_needs_password_after_reboot_or_signout()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        await h.Service.EnableHelloAsync();
        h.Service.Lock();

        h.SessionSecrets.Values.Clear(); // Windows dropped CRED_PERSIST_SESSION credentials

        (await h.Service.CanUseHelloAsync(h.VaultPath)).Should().BeFalse();
        (await h.Service.UnlockWithHelloAsync(h.VaultPath)).Outcome.Should().Be(UnlockOutcome.HelloUnavailable);

        // A password unlock re-enrols for the new session.
        (await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null)).Outcome.Should().Be(UnlockOutcome.Success);
        h.SessionSecrets.Values.Should().ContainSingle();
        h.Service.Lock();
        (await h.Service.UnlockWithHelloAsync(h.VaultPath)).Outcome.Should().Be(UnlockOutcome.Success);
    }

    [Fact]
    public async Task Hello_expires_after_max_age()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        await h.Service.EnableHelloAsync();
        h.Service.Lock();

        h.Time.Advance(TimeSpan.FromDays(7) + TimeSpan.FromMinutes(1));

        (await h.Service.UnlockWithHelloAsync(h.VaultPath)).Outcome.Should().Be(UnlockOutcome.HelloExpired);
        (await h.Service.CanUseHelloAsync(h.VaultPath)).Should().BeFalse("the expired enrolment was deleted");
    }

    [Fact]
    public async Task Hello_is_refused_if_signatures_are_not_deterministic_or_cancelled()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();

        h.Hello.NonDeterministic = true;
        (await h.Service.EnableHelloAsync()).Should().BeFalse();

        h.Hello.NonDeterministic = false;
        h.Hello.UserCancels = true;
        (await h.Service.EnableHelloAsync()).Should().BeFalse();
        h.Settings.Value.HelloEnabled.Should().BeFalse();
    }

    [Fact]
    public async Task Changing_password_or_rekeying_invalidates_hello()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        await h.Service.EnableHelloAsync();

        h.Service.ChangePassword(Harness.Pw, "Another fake passphrase 99!");
        h.SessionSecrets.Values.Should().BeEmpty();
        h.Service.Lock();
        (await h.Service.CanUseHelloAsync(h.VaultPath)).Should().BeFalse();
        (await h.Service.UnlockWithPasswordAsync(h.VaultPath, "Another fake passphrase 99!", null)).Outcome.Should().Be(UnlockOutcome.Success);

        h.Service.Rekey("Another fake passphrase 99!");
        h.SessionSecrets.Values.Should().BeEmpty();
    }

    [Fact]
    public async Task Hello_refresh_is_skipped_when_recent()
    {
        using var h = new Harness();
        await h.CreateVaultAsync();
        await h.Service.EnableHelloAsync();
        h.Service.Lock();
        var before = h.Hello.SignCount;

        await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null);
        h.Hello.SignCount.Should().Be(before, "a fresh enrolment in this session needs no extra Hello prompt");

        h.Service.Lock();
        h.Time.Advance(TimeSpan.FromDays(2));
        await h.Service.UnlockWithPasswordAsync(h.VaultPath, Harness.Pw, null);
        h.Hello.SignCount.Should().Be(before + 1, "older than a day: re-enrol");
    }
}

public class PolicyTests
{
    [Theory]
    [InlineData(0, 0)]
    [InlineData(2, 0)]
    [InlineData(3, 1)]
    [InlineData(4, 2)]
    [InlineData(5, 4)]
    [InlineData(7, 16)]
    [InlineData(8, 30)]
    [InlineData(100, 30)]
    public void Throttle_delays(int failures, int seconds)
    {
        UnlockThrottle.DelayAfter(failures).Should().Be(TimeSpan.FromSeconds(seconds));
    }

    [Fact]
    public void Auto_lock_policy()
    {
        var settings = new AppSettings { AutoLockMinutes = 5 };
        var calm = new IdleSample(TimeSpan.FromMinutes(1), false, false, TimeSpan.FromSeconds(2));

        AutoLockPolicy.ShouldLock(calm, settings).Should().BeFalse();
        AutoLockPolicy.ShouldLock(calm with { SystemIdle = TimeSpan.FromMinutes(5) }, settings).Should().BeTrue();
        AutoLockPolicy.ShouldLock(calm with { WorkstationLocked = true }, settings).Should().BeTrue();
        AutoLockPolicy.ShouldLock(calm with { SinceLastSample = TimeSpan.FromMinutes(10) }, settings).Should().BeTrue("sleep/resume");
        AutoLockPolicy.ShouldLock(calm with { WindowMinimized = true }, settings).Should().BeFalse();
        AutoLockPolicy.ShouldLock(calm with { WindowMinimized = true }, settings with { LockOnMinimize = true }).Should().BeTrue();
        AutoLockPolicy.ShouldLock(calm with { SystemIdle = TimeSpan.FromHours(9) }, settings with { AutoLockMinutes = 0 }).Should().BeFalse();
    }

    /// <summary>
    /// Regression: the app locked itself every 2 seconds because it read SessionState (offset 12,
    /// WTSActive = 0) instead of SessionFlags (offset 16). Bytes captured from a real unlocked
    /// Windows 11 console session.
    /// </summary>
    [Fact]
    public void Wts_session_info_is_parsed_at_the_right_offset()
    {
        var unlocked = Convert.FromHexString("010000000000000001000000000000000100000043006F006E0073006F006C00");
        WtsSessionInfo.IsLocked(unlocked).Should().BeFalse("SessionFlags = 1 (unlocked), even though SessionState = 0 (active)");

        var locked = (byte[])unlocked.Clone();
        locked[16] = 0;
        WtsSessionInfo.IsLocked(locked).Should().BeTrue();

        var unknown = (byte[])unlocked.Clone();
        unknown[16] = unknown[17] = unknown[18] = unknown[19] = 0xFF;
        WtsSessionInfo.IsLocked(unknown).Should().BeFalse("unknown state must not lock");
        WtsSessionInfo.IsLocked(unlocked.AsSpan(0, 12)).Should().BeFalse("truncated data");
    }

    [Fact]
    public void Settings_are_clamped()
    {
        var s = new AppSettings { AutoLockMinutes = -5, ClipboardClearSeconds = 1, HelloMaxAgeDays = 30, BackupsToKeep = 0 }.Normalized();
        (s.AutoLockMinutes, s.ClipboardClearSeconds, s.HelloMaxAgeDays, s.BackupsToKeep).Should().Be((0, 5, 7, 1));
    }
}

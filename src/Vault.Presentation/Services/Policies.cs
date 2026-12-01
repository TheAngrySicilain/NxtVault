namespace Vault.Presentation.Services;

/// <summary>Rising delay after failed unlocks (CRYPTO_SPEC §10): 3 free tries, then 1, 2, 4, 8, 16, 30 s.</summary>
public static class UnlockThrottle
{
    public const int FreeAttempts = 3;
    public static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(30);

    public static TimeSpan DelayAfter(int failures)
    {
        if (failures < FreeAttempts)
        {
            return TimeSpan.Zero;
        }

        var exponent = Math.Min(failures - FreeAttempts, 5);
        var seconds = Math.Min(1 << exponent, (int)MaxDelay.TotalSeconds);
        return TimeSpan.FromSeconds(seconds);
    }

    /// <summary>How long the user must still wait before the next attempt.</summary>
    public static TimeSpan Remaining(ThrottleState state, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.LastFailure is not { } last)
        {
            return TimeSpan.Zero;
        }

        var wait = DelayAfter(state.Failures) - (now - last);
        return wait > TimeSpan.Zero ? wait : TimeSpan.Zero;
    }
}

/// <summary>
/// Parses <c>WTSINFOEXW</c> from <c>WTSQuerySessionInformation(WTSSessionInfoEx)</c>.
/// Layout: <c>DWORD Level</c>, then the 8-byte-aligned union <c>WTSINFOEX_LEVEL1_W</c> at offset 8:
/// <c>ULONG SessionId</c> (8), <c>WTS_CONNECTSTATE_CLASS SessionState</c> (12), <c>LONG SessionFlags</c> (16).
/// SessionFlags: 0 = WTS_SESSIONSTATE_LOCK, 1 = WTS_SESSIONSTATE_UNLOCK, -1 = unknown.
/// </summary>
public static class WtsSessionInfo
{
    private const int FlagsOffset = 16;
    private const int SessionStateLock = 0;

    /// <summary>True only when Windows explicitly reports the session as locked.</summary>
    public static bool IsLocked(ReadOnlySpan<byte> info) =>
        info.Length >= FlagsOffset + 4
        && System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(info) == 1
        && System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(info[FlagsOffset..]) == SessionStateLock;
}

/// <summary>Signals sampled by the platform's idle monitor (PLAN.md §2.3).</summary>
public sealed record IdleSample(TimeSpan SystemIdle, bool WorkstationLocked, bool WindowMinimized, TimeSpan SinceLastSample);

/// <summary>Decides when to auto-lock: idle timeout, Windows lock/user switch, sleep/resume gap, optional minimize.</summary>
public static class AutoLockPolicy
{
    /// <summary>A gap this large between samples means the machine slept or hibernated.</summary>
    public static readonly TimeSpan SuspendGap = TimeSpan.FromSeconds(30);

    public static bool ShouldLock(IdleSample sample, AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(sample);
        ArgumentNullException.ThrowIfNull(settings);

        if (sample.WorkstationLocked || sample.SinceLastSample >= SuspendGap)
        {
            return true;
        }

        if (settings.LockOnMinimize && sample.WindowMinimized)
        {
            return true;
        }

        return settings.AutoLockMinutes > 0 && sample.SystemIdle >= TimeSpan.FromMinutes(settings.AutoLockMinutes);
    }
}

using Wolfstare.Core.Enforcement;

namespace Wolfstare.Core.Tests.Enforcement;

/// <summary>
/// When a website takeover may engage, and when it must be released because DNS through the
/// sinkhole stopped working. A takeover whose resolver can't answer doesn't block websites —
/// it takes the whole internet away.
/// </summary>
public sealed class TakeoverGuardTests
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan FirstBackoff = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(30);

    private static TakeoverGuard NewGuard() => new(Interval, failuresToRelease: 2, FirstBackoff, MaxBackoff);

    private static long Ms(TimeSpan t) => (long)t.TotalMilliseconds;

    [Fact]
    public void AFreshGuardMayEngageImmediately()
        => Assert.True(NewGuard().MayEngage(nowMs: 0));

    [Fact]
    public void AFailedEngageHoldsOffForTheBackoff()
    {
        var guard = NewGuard();

        guard.EngageFailed(nowMs: 0);

        Assert.False(guard.MayEngage(Ms(FirstBackoff) - 1));
        Assert.True(guard.MayEngage(Ms(FirstBackoff)));
    }

    [Fact]
    public void RepeatedFailuresDoubleTheBackoffUpToTheCap()
    {
        // A takeover that keeps breaking the network must not keep breaking it every minute.
        var guard = NewGuard();
        long now = 0;
        var expected = FirstBackoff;

        for (var i = 0; i < 10; i++)
        {
            guard.EngageFailed(now);
            Assert.False(guard.MayEngage(now + Ms(expected) - 1));
            Assert.True(guard.MayEngage(now + Ms(expected)));

            now += Ms(expected);
            expected = TimeSpan.FromTicks(Math.Min(expected.Ticks * 2, MaxBackoff.Ticks));
        }
    }

    [Fact]
    public void ARefusedEngageRetriesOnTheCheckIntervalWithoutEscalating()
    {
        // Not taking over harms nothing, so being offline for an hour must not leave a
        // half-hour window of no blocking when the network comes back.
        var guard = NewGuard();
        long now = 0;

        for (var i = 0; i < 10; i++)
        {
            guard.EngageRefused(now);
            Assert.False(guard.MayEngage(now + Ms(Interval) - 1));
            Assert.True(guard.MayEngage(now + Ms(Interval)));
            now += Ms(Interval);
        }
    }

    [Fact]
    public void ARefusalDoesNotResetTheBackoffOfEarlierBreakage()
    {
        var guard = NewGuard();
        guard.EngageFailed(nowMs: 0);                       // next failure waits 2 min
        guard.EngageRefused(nowMs: Ms(FirstBackoff));

        guard.EngageFailed(nowMs: Ms(FirstBackoff) + Ms(Interval));

        Assert.False(guard.MayEngage(Ms(FirstBackoff) + Ms(Interval) + Ms(TimeSpan.FromMinutes(2)) - 1));
    }

    [Fact]
    public void AnEngagedTakeoverIsCheckedOnTheInterval()
    {
        var guard = NewGuard();

        guard.Engaged(nowMs: 1000);

        Assert.False(guard.CheckDue(1000 + Ms(Interval) - 1));
        Assert.True(guard.CheckDue(1000 + Ms(Interval)));
    }

    [Fact]
    public void OneFailedCheckIsToleratedButConsecutiveFailuresRelease()
    {
        var guard = NewGuard();
        guard.Engaged(nowMs: 0);

        Assert.False(guard.RecordCheck(Ms(Interval), resolved: false));
        Assert.True(guard.RecordCheck(Ms(Interval) * 2, resolved: false));
    }

    [Fact]
    public void ASuccessfulCheckClearsEarlierFailures()
    {
        var guard = NewGuard();
        guard.Engaged(nowMs: 0);

        Assert.False(guard.RecordCheck(Ms(Interval), resolved: false));
        Assert.False(guard.RecordCheck(Ms(Interval) * 2, resolved: true));
        Assert.False(guard.RecordCheck(Ms(Interval) * 3, resolved: false));
    }

    [Fact]
    public void ReleasingAfterFailedChecksStartsTheBackoff()
    {
        var guard = NewGuard();
        guard.Engaged(nowMs: 0);
        guard.RecordCheck(10, resolved: false);

        Assert.True(guard.RecordCheck(20, resolved: false));

        Assert.False(guard.MayEngage(20 + Ms(FirstBackoff) - 1));
        Assert.True(guard.MayEngage(20 + Ms(FirstBackoff)));
    }

    [Fact]
    public void ResetForgetsTheBackoff()
    {
        // When the last website block ends, the next one starts with a clean slate.
        var guard = NewGuard();
        guard.EngageFailed(nowMs: 0);
        guard.EngageFailed(nowMs: Ms(FirstBackoff));

        guard.Reset();

        Assert.True(guard.MayEngage(Ms(FirstBackoff)));
        guard.EngageFailed(nowMs: 0);
        Assert.True(guard.MayEngage(Ms(FirstBackoff)));
    }
}

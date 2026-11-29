namespace Wolfstare.Core.Enforcement;

/// <summary>
/// Decides when a website takeover may engage, and when it must be released because DNS
/// through the sinkhole has stopped working.
///
/// A takeover points the machine's DNS at the sinkhole and firewalls every other resolver. If
/// the sinkhole then can't resolve anything, websites aren't blocked — the whole internet is.
/// So the caller checks resolution before engaging, right after engaging, and every
/// <c>checkInterval</c> while engaged; this class holds the timing.
///
/// This is a deliberate exception to "fail closed": releasing the takeover unblocks websites
/// until it can engage again. The spec puts not stranding the machine's networking above the
/// block (spec §7.4), and the bypass it opens — making the upstream unreachable — is no easier
/// for an administrator than resetting DNS by hand. Failures back off exponentially so a
/// takeover that keeps breaking the network can't keep breaking it every minute.
///
/// Times are monotonic milliseconds (<see cref="Time.IClock.MonotonicMs"/>), so changing the
/// clock can't shorten a backoff.
///
/// Only a takeover that broke resolution escalates the backoff (<see cref="EngageFailed"/>).
/// Declining to engage because the resolver is already unreachable — the machine is offline —
/// harms nothing, so it retries on the check interval (<see cref="EngageRefused"/>); otherwise
/// an hour offline would leave half an hour unblocked once the network came back.
/// </summary>
public sealed class TakeoverGuard(TimeSpan checkInterval, int failuresToRelease, TimeSpan firstBackoff, TimeSpan maxBackoff)
{
    private readonly TimeSpan _firstBackoff = firstBackoff;
    private long _retryAtMs = long.MinValue;
    private long _nextCheckMs = long.MinValue;
    private int _failures;
    private TimeSpan _backoff = firstBackoff;

    /// <summary>The production settings.</summary>
    public static TakeoverGuard CreateDefault()
        => new(TimeSpan.FromSeconds(30), failuresToRelease: 2, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(30));

    /// <summary>False while backing off after a failure.</summary>
    public bool MayEngage(long nowMs) => nowMs >= _retryAtMs;

    /// <summary>
    /// Resolution wasn't working before engaging, so the takeover was not attempted. Try again
    /// after one check interval; the backoff is untouched.
    /// </summary>
    public void EngageRefused(long nowMs)
    {
        _retryAtMs = nowMs + (long)checkInterval.TotalMilliseconds;
    }

    /// <summary>
    /// Resolution broke once the takeover was applied — right after, or while engaged: hold off
    /// for the backoff, which doubles each time up to the cap.
    /// </summary>
    public void EngageFailed(long nowMs)
    {
        _retryAtMs = nowMs + (long)_backoff.TotalMilliseconds;
        _backoff = TimeSpan.FromTicks(Math.Min(_backoff.Ticks * 2, maxBackoff.Ticks));
        _failures = 0;
    }

    /// <summary>The takeover engaged and resolution was confirmed afterwards.</summary>
    public void Engaged(long nowMs)
    {
        _failures = 0;
        _nextCheckMs = nowMs + (long)checkInterval.TotalMilliseconds;
    }

    public bool CheckDue(long nowMs) => nowMs >= _nextCheckMs;

    /// <summary>
    /// Records a periodic check. Returns true when the takeover must be released — after
    /// <c>failuresToRelease</c> consecutive failures, so one dropped packet doesn't release it.
    /// </summary>
    public bool RecordCheck(long nowMs, bool resolved)
    {
        _nextCheckMs = nowMs + (long)checkInterval.TotalMilliseconds;

        if (resolved)
        {
            _failures = 0;
            return false;
        }

        if (++_failures < failuresToRelease) return false;

        EngageFailed(nowMs);
        return true;
    }

    /// <summary>The last website block ended; the next takeover starts fresh.</summary>
    public void Reset()
    {
        _retryAtMs = long.MinValue;
        _nextCheckMs = long.MinValue;
        _failures = 0;
        _backoff = _firstBackoff;
    }
}

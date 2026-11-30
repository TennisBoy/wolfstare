using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Wolfstare.Core.Enforcement;
using Wolfstare.Core.Rules;
using Wolfstare.Core.Sessions;
using Wolfstare.Core.Time;
using Wolfstare.Enforcement;
using Wolfstare.Enforcement.Apps;
using Wolfstare.Enforcement.Dns;
using Wolfstare.Enforcement.Proxy;
using Wolfstare.Service.ServiceControl;

namespace Wolfstare.Service.Enforcement;

/// <summary>
/// Ties active sessions to actual blocking. It keeps the <see cref="RuleSetCache"/> the servers
/// read in step with the session manager, runs the DNS sinkhole and proxy, and — only when
/// <c>ModifySystem</c> is set — applies and restores the machine configuration that makes the
/// block bite.
///
/// The refresh is idempotent and cheap, so it runs on a short timer as well as being callable
/// directly (which is what the tests use for determinism). System settings are applied when
/// website enforcement engages, re-applied every <see cref="ReapplyInterval"/> while it stays
/// engaged, and restored when it disengages.
///
/// The re-apply is what makes the takeover stick. Applied only on the engage edge, setting DNS
/// back to Automatic switched website blocking off until the next restart, and an adapter that
/// connected mid-session (a cable, a VPN) was never taken over. Re-applying is cheap and safe:
/// the mutator skips a setting that already matches and keeps the original from the first touch,
/// so restore still puts back what was there before Wolfstare.
///
/// A takeover only engages, and only stays engaged, while the sinkhole can actually resolve
/// (<see cref="TakeoverGuard"/>). Without that check a broken resolver turns a website block
/// into a machine with no internet, which is what happened when the IPv6 listener was missing
/// and the firewall rule blocked the service's own lookups.
/// </summary>
public sealed class WebsiteEnforcer : BackgroundService, IEnforcementRefresh
{
    private readonly SessionManager _manager;
    private readonly RuleSetCache _cache;
    private readonly ISystemEnforcement _system;
    private readonly IAppEnforcement _app;
    private readonly IServiceHardening _hardening;
    private readonly ILogger<WebsiteEnforcer> _logger;
    private readonly EnforcementOptions? _options;
    private readonly EnforcementHealth? _health;
    private readonly ProcessWatcher? _watcher;
    private readonly IClock _clock;
    private readonly TakeoverGuard _guard;
    // Whether DNS works. The flag says whether the takeover is applied: before it is, only the
    // sinkhole's upstream matters (the machine's own DNS isn't ours yet); after, the whole path
    // through Windows' resolver must work too.
    private readonly Func<bool, CancellationToken, Task<bool>> _dnsWorks;

    // The timer and the API's immediate refresh both call in; the takeover checks await the
    // network, so two refreshes could otherwise interleave and both engage.
    private readonly SemaphoreSlim _refreshGate = new(1, 1);

    // One sinkhole per loopback family. Takeover points IPv4 DNS at 127.0.0.1 and IPv6 DNS at
    // ::1, and each needs a resolver behind it.
    private DnsSinkhole? _sinkhole;
    private DnsSinkhole? _sinkholeV6;
    private BlockProxy? _proxy;
    private HttpClient? _upstreamHttp;
    private bool _websiteEngaged;
    private long _nextReapplyMs;

    /// <summary>How often an engaged takeover is re-applied. Each pass shells out to netsh to
    /// read every setting, so not on every two-second tick.</summary>
    public static readonly TimeSpan ReapplyInterval = TimeSpan.FromSeconds(10);
    private bool _stopDenied;

    /// <summary>
    /// Test constructor: collaborators only. Servers and refresh are driven explicitly. Unless a
    /// test supplies <paramref name="upstreamCheck"/>, resolution is assumed to work, so tests
    /// that aren't about the takeover guard needn't run a sinkhole.
    /// </summary>
    public WebsiteEnforcer(
        SessionManager manager,
        RuleSetCache cache,
        ISystemEnforcement system,
        ILogger<WebsiteEnforcer> logger,
        IAppEnforcement? app = null,
        IServiceHardening? hardening = null,
        Func<CancellationToken, Task<bool>>? upstreamCheck = null,
        IClock? clock = null,
        EnforcementHealth? health = null)
    {
        _manager = manager;
        _cache = cache;
        _system = system;
        _app = app ?? new NullAppEnforcement();
        _hardening = hardening ?? new NullServiceHardening();
        _logger = logger;
        _dnsWorks = upstreamCheck is null
            ? (_, _) => Task.FromResult(true)
            : (_, ct) => upstreamCheck(ct);
        _clock = clock ?? new SystemClock();
        _health = health;
        _guard = TakeoverGuard.CreateDefault();
    }

    /// <summary>Hosted constructor: DI also supplies options, health, app enforcement, and the watcher.</summary>
    [ActivatorUtilitiesConstructor]
    public WebsiteEnforcer(
        SessionManager manager,
        RuleSetCache cache,
        ISystemEnforcement system,
        IAppEnforcement app,
        IServiceHardening hardening,
        ILogger<WebsiteEnforcer> logger,
        IOptions<EnforcementOptions> options,
        EnforcementHealth health,
        IClock clock,
        ProcessWatcher? watcher = null)
        : this(manager, cache, system, logger, app, hardening, clock: clock, health: health)
    {
        _options = options.Value;
        _watcher = watcher;
        _dnsWorks = DnsWorksAsync;
    }

    /// <summary>The sinkhole's bound endpoint once started; null before <see cref="StartServersAsync"/>.</summary>
    public IPEndPoint? DnsEndpoint => _sinkhole?.LocalEndpoint;

    /// <summary>Every endpoint a sinkhole is serving on, IPv4 and IPv6.</summary>
    public IReadOnlyList<IPEndPoint> DnsEndpoints
        => new[] { _sinkhole, _sinkholeV6 }.OfType<DnsSinkhole>().Select(s => s.LocalEndpoint).ToList();

    private DnsListeners Listeners => new(Ipv4: _sinkhole is not null, Ipv6: _sinkholeV6 is not null);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var options = _options ?? new EnforcementOptions();

        // Startup restore first: if a previous run crashed mid-enforcement, put the machine
        // back before we capture "originals" that are really our own leftover values (spec §7.5).
        if (options.ModifySystem)
        {
            try
            {
                await _system.RestoreAsync(stoppingToken);
                await _app.RestoreAsync(stoppingToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Startup restore failed; continuing.");
            }

            // The watcher needs an elevated ETW session; failing to start it degrades rather
            // than crashes, since IFEO still blocks the common case.
            try
            {
                _watcher?.Start();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Could not start the process watcher; the rename backstop is unavailable.");
                _health?.Degrade("The process watcher could not start; a renamed blocked app may run until relaunch.");
            }
        }

        await StartServersAsync(options, stoppingToken, _health);

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, options.RefreshSeconds)));
        do
        {
            try
            {
                await RefreshOnceAsync(stoppingToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Enforcement refresh failed; will retry.");
            }
        }
        while (await WaitAsync(timer, stoppingToken));

        await StopServersAsync();
    }

    /// <summary>The immediate-refresh hook (spec: no perceptible latency on a session change).</summary>
    public Task RefreshNowAsync(CancellationToken ct) => RefreshOnceAsync(ct);

    /// <summary>
    /// Reconciles enforcement with the current sessions: refreshes the cache the servers read,
    /// then engages or disengages the machine-level settings when that boundary is crossed.
    /// </summary>
    public async Task RefreshOnceAsync(CancellationToken ct)
    {
        await _refreshGate.WaitAsync(ct);
        try
        {
            await RefreshCoreAsync(ct);
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    private async Task RefreshCoreAsync(CancellationToken ct)
    {
        var rules = await _manager.GetEffectiveRuleSetAsync(ct);
        _cache.Update(rules);

        // The two halves engage independently. Website takeover (DNS/proxy) only makes sense
        // when a domain rule is in play; IFEO only when an image-name rule is. An app-only
        // session must not take over DNS, and a site-only session must not write IFEO keys.
        // (The ETW watcher, when running, reads the cache continuously and needs no engagement.)
        var shouldEngageWebsite = rules.Rules.Concat(rules.Allowlist).Any(r => r is DomainRule);

        if (shouldEngageWebsite && !_websiteEngaged)
        {
            await TryEngageWebsiteAsync(rules, ct);
        }
        else if (shouldEngageWebsite)
        {
            await ReapplyIfDueAsync(rules, ct);
            await CheckEngagedWebsiteAsync(ct);
        }
        else if (_websiteEngaged)
        {
            await _system.RestoreAsync(ct);
            _websiteEngaged = false;
            _guard.Reset();
        }
        else
        {
            _guard.Reset();
        }

        // Deny the interactive user the right to stop the service while any block is active, so
        // the enforcement process cannot be killed off from under a lock (spec §9). No-op unless
        // Wolfstare is installed as a service.
        var anyActive = (await _manager.GetActiveAsync(ct)).Count > 0;
        if (anyActive && !_stopDenied)
        {
            await _hardening.DenyStopAsync(ct);
            _stopDenied = true;
        }
        else if (!anyActive && _stopDenied)
        {
            await _hardening.AllowStopAsync(ct);
            _stopDenied = false;
        }

        // App enforcement fully reconciles every tick: ApplyAsync makes the IFEO redirects match
        // the active rules exactly — writing missing ones (self-heals a deleted key, applies a
        // rule added mid-session) and removing any redirect no active block calls for (clears an
        // orphaned key so an app can't be left blocked with no session to unlock). It is not
        // gated on an engaged flag on purpose: that edge-triggering was what let orphans linger
        // across a restart. It is a no-op when ModifySystem is off.
        await _app.ApplyAsync(rules, ct);
    }

    /// <summary>
    /// Engages the takeover only if the sinkhole can resolve, and confirms it still can
    /// afterwards — the takeover itself (firewall, DNS settings) is what broke resolution
    /// before, so checking only beforehand would not have caught it.
    /// </summary>
    private async Task TryEngageWebsiteAsync(RuleSet rules, CancellationToken ct)
    {
        if (!_guard.MayEngage(_clock.MonotonicMs)) return;

        if (!await _dnsWorks(false, ct))
        {
            _guard.EngageRefused(_clock.MonotonicMs);
            _logger.LogError("The DNS sinkhole can't resolve; not taking over the machine's DNS.");
            _health?.Degrade(
                $"Website blocking was paused at {LocalTime()}: Wolfstare's DNS resolver couldn't reach its "
                + "upstream servers, and taking over DNS would have cut off the internet. It retries automatically.");
            return;
        }

        try
        {
            await _system.ApplyAsync(rules, Listeners, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Some settings may have been written before the failure. If DNS still works, leave
            // them: the next refresh retries the takeover, as it always has. If it doesn't, the
            // half-applied takeover is stranding the machine and must come off.
            _logger.LogError(ex, "Taking over the machine's DNS failed partway.");
            if (!await _dnsWorks(true, ct))
            {
                _guard.EngageFailed(_clock.MonotonicMs);
                await ReleaseBrokenTakeoverAsync("while Wolfstare was taking over DNS", ct);
            }

            return;
        }

        _websiteEngaged = true;

        if (await _dnsWorks(true, ct))
        {
            _guard.Engaged(_clock.MonotonicMs);
            _nextReapplyMs = _clock.MonotonicMs + (long)ReapplyInterval.TotalMilliseconds;
            return;
        }

        _guard.EngageFailed(_clock.MonotonicMs);
        await ReleaseBrokenTakeoverAsync("right after taking over DNS", ct);
    }

    /// <summary>
    /// Re-applies an engaged takeover, undoing anything that changed it since: DNS set back by
    /// hand, a deleted firewall rule, an adapter that connected after the takeover. A failure is
    /// logged and retried next time rather than releasing the takeover — whether DNS still works
    /// is the periodic check's call, which runs right after.
    /// </summary>
    private async Task ReapplyIfDueAsync(RuleSet rules, CancellationToken ct)
    {
        var now = _clock.MonotonicMs;
        if (now < _nextReapplyMs) return;
        _nextReapplyMs = now + (long)ReapplyInterval.TotalMilliseconds;

        try
        {
            await _system.ApplyAsync(rules, Listeners, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Re-applying the website takeover failed; will retry.");
        }
    }

    /// <summary>While engaged, re-checks resolution on the guard's interval.</summary>
    private async Task CheckEngagedWebsiteAsync(CancellationToken ct)
    {
        var now = _clock.MonotonicMs;
        if (!_guard.CheckDue(now)) return;

        if (_guard.RecordCheck(now, await _dnsWorks(true, ct)))
            await ReleaseBrokenTakeoverAsync("while website blocking was on", ct);
    }

    /// <summary>
    /// Puts the machine's DNS back because the takeover stopped resolving. This unblocks
    /// websites until the guard lets it engage again; see <see cref="TakeoverGuard"/> for why
    /// that beats leaving the machine with no working DNS.
    /// </summary>
    private async Task ReleaseBrokenTakeoverAsync(string when, CancellationToken ct)
    {
        _logger.LogError("DNS lookups through the sinkhole failed {When}; restoring the machine's DNS.", when);
        await _system.RestoreAsync(ct);
        _websiteEngaged = false;
        _health?.Degrade(
            $"Website blocking was paused at {LocalTime()}: DNS lookups stopped working {when}, so Wolfstare "
            + "put your network settings back rather than cut off the internet. It retries automatically.");
    }

    private string LocalTime() => _clock.UtcNow.ToLocalTime().ToString("HH:mm");

    /// <summary>
    /// The production check. A running sinkhole must be able to reach its upstream; once the
    /// takeover is applied, a lookup through Windows' own resolver must also get an answer.
    /// </summary>
    private async Task<bool> DnsWorksAsync(bool takeoverApplied, CancellationToken ct)
    {
        var sinkhole = _sinkhole ?? _sinkholeV6;
        if (sinkhole is null || !await sinkhole.CanResolveAsync(ct)) return false;

        return !takeoverApplied || await SystemResolverCheck.WorksAsync(ct);
    }

    /// <summary>
    /// Binds the sinkhole and proxy. A port that cannot be bound degrades health and logs; it
    /// never throws out of here and never fails open (spec §7.4).
    /// </summary>
    public async Task StartServersAsync(EnforcementOptions options, CancellationToken ct, EnforcementHealth? health = null)
    {
        // DoH upstreams are addressed by IP and must never go through our own block proxy,
        // which the takeover registers as the system proxy.
        var timeout = TimeSpan.FromSeconds(2);
        _upstreamHttp = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectTimeout = timeout,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        });
        var upstreams = DnsUpstreams.Parse(options.Upstreams, _upstreamHttp, timeout);

        _sinkhole = new DnsSinkhole(_cache, upstreams, _logger);
        try
        {
            await _sinkhole.StartAsync(new IPEndPoint(IPAddress.Loopback, options.DnsPort), ct);
        }
        catch (Exception ex) when (ex is SocketException or InvalidOperationException)
        {
            _logger.LogError(ex, "Could not bind the DNS sinkhole on port {Port}.", options.DnsPort);
            health?.Degrade(
                $"The DNS resolver could not start on port {options.DnsPort} — another program may be using it. "
                + "Website blocking is limited until this is resolved.");
            await _sinkhole.DisposeAsync();
            _sinkhole = null;
        }

        // IPv6 is secondary: IPv4 alone still serves, so a failure here degrades rather than
        // stopping enforcement — and the takeover then leaves IPv6 DNS alone.
        _sinkholeV6 = new DnsSinkhole(_cache, upstreams, _logger);
        try
        {
            await _sinkholeV6.StartAsync(new IPEndPoint(IPAddress.IPv6Loopback, options.DnsPort), ct);
        }
        catch (Exception ex) when (ex is SocketException or InvalidOperationException)
        {
            _logger.LogError(ex, "Could not bind the DNS sinkhole on [::1]:{Port}.", options.DnsPort);
            health?.Degrade(
                $"The DNS resolver could not start on [::1]:{options.DnsPort}, so IPv6 DNS is left unchanged. "
                + "Website blocking is limited until this is resolved.");
            await _sinkholeV6.DisposeAsync();
            _sinkholeV6 = null;
        }

        _proxy = new BlockProxy(_cache, _logger, new NullCertificateProvider());
        try
        {
            await _proxy.StartExplicitAsync(new IPEndPoint(IPAddress.Loopback, options.ProxyPort), ct);
            await _proxy.StartTransparentHttpAsync(new IPEndPoint(IPAddress.Loopback, options.TransparentHttpPort), ct);
            await _proxy.StartTransparentTlsAsync(new IPEndPoint(IPAddress.Loopback, options.TransparentTlsPort), ct);
        }
        catch (SocketException ex)
        {
            _logger.LogError(ex, "Could not bind a proxy listener.");
            health?.Degrade("A proxy listener could not start; the block page may be unavailable.");
        }
    }

    public async Task StopServersAsync()
    {
        _watcher?.Dispose();
        if (_proxy is not null) await _proxy.DisposeAsync();
        if (_sinkhole is not null) await _sinkhole.DisposeAsync();
        if (_sinkholeV6 is not null) await _sinkholeV6.DisposeAsync();
        _upstreamHttp?.Dispose();
        _proxy = null;
        _sinkhole = null;
        _sinkholeV6 = null;
        _upstreamHttp = null;
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken ct)
    {
        try
        {
            return await timer.WaitForNextTickAsync(ct);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }
}

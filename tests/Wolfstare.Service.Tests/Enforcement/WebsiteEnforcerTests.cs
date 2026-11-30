using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging.Abstractions;
using Wolfstare.Core.Rules;
using Wolfstare.Core.Sessions;
using Wolfstare.Enforcement;
using Wolfstare.Service.Enforcement;
using Wolfstare.Service.Tests.Storage;

namespace Wolfstare.Service.Tests.Enforcement;

/// <summary>
/// Drives the enforcer with real in-memory collaborators but no privileged calls: ports are
/// ephemeral and system changes go to a recording fake. <see cref="WebsiteEnforcer.RefreshOnceAsync"/>
/// makes each test deterministic rather than waiting on the timer.
/// </summary>
public sealed class WebsiteEnforcerTests
{
    private readonly FakeClock _clock = new();
    private readonly InMemoryBlockListRepository _lists = new();
    private readonly InMemorySessionRepository _sessions = new();
    private readonly RuleSetCache _cache = new();
    private readonly RecordingSystemEnforcement _system = new();

    private SessionManager NewManager() => new(_lists, _sessions, new Pbkdf2PasswordHasher(), _clock);

    private WebsiteEnforcer NewEnforcer(SessionManager manager)
        => new(manager, _cache, _system, NullLogger<WebsiteEnforcer>.Instance);

    private async Task<Guid> GivenActiveDomainSession(SessionManager manager, string domain = "reddit.com")
    {
        var list = new BlockList(Guid.NewGuid(), "Focus", [new DomainRule(domain)], []);
        await _lists.SaveAsync(list);
        await manager.StartAsync(new SessionStartRequest(list.Id, 3600, new TimedLock()));
        return list.Id;
    }

    [Fact]
    public async Task RefreshCopiesTheEffectiveRuleSetIntoTheCache()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = NewEnforcer(manager);

        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.Equal(Decision.Deny, _cache.Current.EvaluateDomain("reddit.com"));
    }

    [Fact]
    public async Task EndingTheLastSessionEmptiesTheCache()
    {
        var manager = NewManager();
        var list = new BlockList(Guid.NewGuid(), "Focus", [new DomainRule("reddit.com")], []);
        await _lists.SaveAsync(list);
        await manager.StartAsync(new SessionStartRequest(list.Id, 3600, new NoLock()));
        var enforcer = NewEnforcer(manager);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        await manager.StopAsync(list.Id, null);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.Equal(Decision.Permit, _cache.Current.EvaluateDomain("reddit.com"));
    }

    [Fact]
    public async Task DomainRulesPresentAppliesSystemSettings()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = NewEnforcer(manager);

        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.True(_system.IsApplied);
    }

    [Fact]
    public async Task NoRulesRestoresSystemSettings()
    {
        // A stoppable (unlocked) session, since the point here is what happens when enforcement
        // disengages — a timed lock could not be stopped to reach that state.
        var manager = NewManager();
        var list = new BlockList(Guid.NewGuid(), "Focus", [new DomainRule("reddit.com")], []);
        await _lists.SaveAsync(list);
        await manager.StartAsync(new SessionStartRequest(list.Id, 3600, new NoLock()));
        var enforcer = NewEnforcer(manager);
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.True(_system.IsApplied);

        await manager.StopAsync(list.Id, null);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.False(_system.IsApplied);
        Assert.True(_system.Restored);
    }

    [Fact]
    public async Task SystemSettingsAreNotReAppliedEveryRefresh()
    {
        // The applier no-ops unchanged settings, but the enforcer should not even call it again
        // when the rule set has not changed.
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = NewEnforcer(manager);

        await enforcer.RefreshOnceAsync(CancellationToken.None);
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.Equal(1, _system.ApplyCount);
    }

    [Fact]
    public async Task AppRuleAloneDoesNotTriggerWebsiteEnforcement()
    {
        // Website enforcement should only engage when there is something for it to do. An
        // app-only session must not hijack the machine's DNS.
        var manager = NewManager();
        var list = new BlockList(
            Guid.NewGuid(), "Games", [new AppRule(new ImageNameMatcher("steam.exe"))], []);
        await _lists.SaveAsync(list);
        await manager.StartAsync(new SessionStartRequest(list.Id, 3600, new NoLock()));
        var enforcer = NewEnforcer(manager);

        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.False(_system.IsApplied);
    }

    [Fact]
    public async Task StartBindsTheSinkholeAndItBlocksAConfiguredDomain()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = NewEnforcer(manager);
        var options = new EnforcementOptions
        {
            ModifySystem = false,
            DnsPort = 0,
            ProxyPort = 0,
            TransparentHttpPort = 0,
            TransparentTlsPort = 0,
            Upstreams = ["1.1.1.1"],
        };

        await enforcer.StartServersAsync(options, CancellationToken.None);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        try
        {
            var response = await AskDns(enforcer.DnsEndpoint!, DnsQuery("reddit.com"));
            Assert.Equal(IPAddress.Loopback, new IPAddress(response[^4..]));
        }
        finally
        {
            await enforcer.StopServersAsync();
        }
    }

    [Fact]
    public async Task ABoundDnsPortDegradesHealthWithoutCrashing()
    {
        // Something already owns the port (ICS, Docker, another resolver). The service must
        // report degraded and keep serving, never fail open (spec §7.4).
        using var squatter = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var takenPort = ((IPEndPoint)squatter.Client.LocalEndPoint!).Port;

        var enforcer = NewEnforcer(NewManager());
        var health = new EnforcementHealth();
        var options = new EnforcementOptions
        {
            ModifySystem = false,
            DnsPort = takenPort,
            ProxyPort = 0,
            TransparentHttpPort = 0,
            TransparentTlsPort = 0,
            Upstreams = ["1.1.1.1"],
        };

        await enforcer.StartServersAsync(options, CancellationToken.None, health);

        try
        {
            Assert.Equal(EnforcementStatus.Degraded, health.Status);
            Assert.Contains("DNS", health.Detail, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            await enforcer.StopServersAsync();
        }
    }

    /// <summary>An enforcer whose "can the sinkhole resolve?" check answers from a script.</summary>
    private WebsiteEnforcer GuardedEnforcer(SessionManager manager, ScriptedCheck check, EnforcementHealth health)
        => new(manager, _cache, _system, NullLogger<WebsiteEnforcer>.Instance,
            upstreamCheck: check.RunAsync, clock: _clock, health: health);

    [Fact]
    public async Task AnUnreachableUpstreamPreventsTheTakeover()
    {
        // Taking over DNS when the sinkhole can't resolve anything blocks the whole internet.
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var health = new EnforcementHealth();
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(false), health);

        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.False(_system.IsApplied);
        Assert.Equal(0, _system.ApplyCount);
        Assert.Equal(EnforcementStatus.Degraded, health.Status);
        Assert.Contains("paused", health.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ATakeoverThatBreaksDnsIsUndoneAtOnce()
    {
        // Tonight's outage: DNS worked until the takeover, which then broke it. The check right
        // after applying catches that and puts the machine back.
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var health = new EnforcementHealth();
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true, false), health);

        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.Equal(1, _system.ApplyCount);
        Assert.False(_system.IsApplied);
        Assert.True(_system.Restored);
        Assert.Equal(EnforcementStatus.Degraded, health.Status);
    }

    [Fact]
    public async Task AfterBackingOffItRetriesAndEngagesOnceDnsWorks()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var check = new ScriptedCheck(false, true, true);
        var enforcer = GuardedEnforcer(manager, check, new EnforcementHealth());

        await enforcer.RefreshOnceAsync(CancellationToken.None);
        _clock.Advance(TimeSpan.FromSeconds(10));
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.False(_system.IsApplied);
        Assert.Equal(1, check.Calls);   // held off: no re-check every tick during the backoff

        _clock.Advance(TimeSpan.FromMinutes(1));
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.True(_system.IsApplied);
    }

    [Fact]
    public async Task DnsThatStopsWorkingWhileEngagedIsReleased()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true, true, false, false), new EnforcementHealth());
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.True(_system.IsApplied);

        _clock.Advance(TimeSpan.FromSeconds(30));
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.True(_system.IsApplied);   // one failure is tolerated

        _clock.Advance(TimeSpan.FromSeconds(30));
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.False(_system.IsApplied);
        Assert.True(_system.Restored);
    }

    [Fact]
    public async Task AHealthyTakeoverIsNotCheckedEveryTick()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var check = new ScriptedCheck(true);
        var enforcer = GuardedEnforcer(manager, check, new EnforcementHealth());

        for (var i = 0; i < 5; i++)
        {
            await enforcer.RefreshOnceAsync(CancellationToken.None);
            _clock.Advance(TimeSpan.FromSeconds(2));
        }

        Assert.Equal(2, check.Calls);   // before and after applying; next one is due at 30s
        Assert.Equal(1, _system.ApplyCount);
    }

    [Fact]
    public async Task BeingOfflineDoesNotLengthenTheWaitToEngage()
    {
        // Twenty minutes with no network, then it comes back: blocking resumes within one check
        // interval, not after an escalated backoff.
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var offline = Enumerable.Repeat(false, 40).Append(true).ToArray();
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(offline), new EnforcementHealth());

        for (var i = 0; i < 40; i++)
        {
            await enforcer.RefreshOnceAsync(CancellationToken.None);
            _clock.Advance(TimeSpan.FromSeconds(30));
        }
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.True(_system.IsApplied);
    }

    [Fact]
    public async Task ATakeoverThatKeepsBreakingDnsWaitsLongerEachTime()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true, false, true, false, true, false), new EnforcementHealth());

        await enforcer.RefreshOnceAsync(CancellationToken.None);   // breaks: wait 1 min
        _clock.Advance(TimeSpan.FromMinutes(1));
        await enforcer.RefreshOnceAsync(CancellationToken.None);   // breaks again: wait 2 min
        Assert.Equal(2, _system.ApplyCount);

        _clock.Advance(TimeSpan.FromMinutes(1));
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.Equal(2, _system.ApplyCount);                       // still waiting

        _clock.Advance(TimeSpan.FromMinutes(1));
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.Equal(3, _system.ApplyCount);
    }

    [Fact]
    public async Task ATakeoverThatFailsPartwayIsUndoneIfDnsNoLongerWorks()
    {
        // Some settings written, then netsh failed. Whatever was written must not be left
        // stranding the machine.
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        _system.ThrowOnApply = true;
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true, false), new EnforcementHealth());

        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.True(_system.Restored);
    }

    [Fact]
    public async Task ATakeoverThatFailsPartwayButStillResolvesIsRetried()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        _system.ThrowOnApply = true;
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true), new EnforcementHealth());

        await enforcer.RefreshOnceAsync(CancellationToken.None);
        _system.ThrowOnApply = false;
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.False(_system.Restored);
        Assert.Equal(2, _system.ApplyCount);
        Assert.True(_system.IsApplied);
    }

    [Fact]
    public async Task WhileEngagedTheTakeoverIsReappliedSoAManualDnsChangeIsUndone()
    {
        // Setting DNS back to Automatic used to switch website blocking off until the next
        // restart, because the takeover was applied once on the engage edge and never again.
        // Re-applying puts it back (the mutator skips settings that already match, and keeps
        // the original from the first touch, so restore is unaffected).
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true), new EnforcementHealth());
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.Equal(1, _system.ApplyCount);

        _clock.Advance(TimeSpan.FromSeconds(5));
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.Equal(1, _system.ApplyCount);   // not every tick: each re-apply runs netsh

        _clock.Advance(TimeSpan.FromSeconds(5));
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.Equal(2, _system.ApplyCount);
    }

    [Fact]
    public async Task AFailedReapplyKeepsTheTakeoverAndTriesAgainLater()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true), new EnforcementHealth());
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        _system.ThrowOnApply = true;
        _clock.Advance(TimeSpan.FromSeconds(10));
        await enforcer.RefreshOnceAsync(CancellationToken.None);   // must not throw out of refresh

        _system.ThrowOnApply = false;
        _clock.Advance(TimeSpan.FromSeconds(10));
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.False(_system.Restored);
        Assert.Equal(3, _system.ApplyCount);
    }

    [Fact]
    public async Task AReapplyThatBreaksDnsIsCaughtByTheNextCheck()
    {
        // Re-applying can now change things mid-session (say, take over a VPN adapter that
        // just connected). The periodic check still guards against that stranding the machine.
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = GuardedEnforcer(manager, new ScriptedCheck(true, true, false, false), new EnforcementHealth());
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        for (var i = 0; i < 6; i++)
        {
            _clock.Advance(TimeSpan.FromSeconds(10));
            await enforcer.RefreshOnceAsync(CancellationToken.None);
        }

        Assert.True(_system.Restored);
        Assert.False(_system.IsApplied);
    }

    /// <summary>Returns the scripted results in order, then repeats the last one.</summary>
    private sealed class ScriptedCheck(params bool[] results)
    {
        public int Calls { get; private set; }

        public Task<bool> RunAsync(CancellationToken ct)
            => Task.FromResult(results[Math.Min(Calls++, results.Length - 1)]);
    }

    private static EnforcementOptions EphemeralPorts(int dnsPort = 0) => new()
    {
        ModifySystem = false,
        DnsPort = dnsPort,
        ProxyPort = 0,
        TransparentHttpPort = 0,
        TransparentTlsPort = 0,
        Upstreams = ["1.1.1.1"],
    };

    [Fact]
    public async Task TheSinkholeAnswersOnTheIpv6LoopbackToo()
    {
        // Takeover points IPv6 DNS at ::1. A sinkhole that listened only on 127.0.0.1 left
        // Windows asking an address nobody answered, and the whole internet went dark.
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = NewEnforcer(manager);

        await enforcer.StartServersAsync(EphemeralPorts(), CancellationToken.None);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        try
        {
            var v6 = Assert.Single(enforcer.DnsEndpoints, e => e.AddressFamily == AddressFamily.InterNetworkV6);
            Assert.Equal(IPAddress.IPv6Loopback, v6.Address);

            var response = await AskDns(v6, DnsQuery("reddit.com"));
            Assert.Equal(IPAddress.Loopback, new IPAddress(response[^4..]));
        }
        finally
        {
            await enforcer.StopServersAsync();
        }
    }

    [Fact]
    public async Task TakeoverIsToldBothLoopbacksAreListening()
    {
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = NewEnforcer(manager);

        await enforcer.StartServersAsync(EphemeralPorts(), CancellationToken.None);
        try
        {
            await enforcer.RefreshOnceAsync(CancellationToken.None);
            Assert.Equal(new DnsListeners(Ipv4: true, Ipv6: true), _system.LastListeners);
        }
        finally
        {
            await enforcer.StopServersAsync();
        }
    }

    [Fact]
    public async Task AnIpv6PortThatCannotBeBoundIsNotPointedAt()
    {
        // If ::1 can't be bound, pointing IPv6 DNS at it would recreate the outage. IPv4 still
        // serves, so the takeover goes ahead for IPv4 alone.
        using var squatter = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        var takenPort = ((IPEndPoint)squatter.Client.LocalEndPoint!).Port;
        var manager = NewManager();
        await GivenActiveDomainSession(manager);
        var enforcer = NewEnforcer(manager);
        var health = new EnforcementHealth();

        await enforcer.StartServersAsync(EphemeralPorts(takenPort), CancellationToken.None, health);
        try
        {
            await enforcer.RefreshOnceAsync(CancellationToken.None);
            Assert.Equal(new DnsListeners(Ipv4: true, Ipv6: false), _system.LastListeners);
            Assert.Equal(EnforcementStatus.Degraded, health.Status);
        }
        finally
        {
            await enforcer.StopServersAsync();
        }
    }

    /// <summary>A minimal type-A DNS query, enough to exercise the sinkhole end to end.</summary>
    private static byte[] DnsQuery(string name)
    {
        var bytes = new List<byte> { 0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };

        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }

        bytes.AddRange(new byte[] { 0, 0, 1, 0, 1 }); // root, type A, class IN
        return bytes.ToArray();
    }

    private static async Task<byte[]> AskDns(IPEndPoint endpoint, byte[] query)
    {
        using var client = new UdpClient(new IPEndPoint(
            endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 0));
        await client.SendAsync(query, endpoint);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        return (await client.ReceiveAsync(cts.Token)).Buffer;
    }

    [Fact]
    public async Task AppEnforcementSelfHealsByReApplyingEveryTick()
    {
        // If a blocked IFEO key is deleted while the service runs, the next tick must put it
        // back — so ApplyAsync is expected to run on every refresh while engaged, not once.
        var manager = NewManager();
        var app = new RecordingAppEnforcement();
        var list = new BlockList(
            Guid.NewGuid(), "Games", [new AppRule(new ImageNameMatcher("steam.exe"))], []);
        await _lists.SaveAsync(list);
        await manager.StartAsync(new SessionStartRequest(list.Id, 3600, new NoLock()));

        var enforcer = new WebsiteEnforcer(manager, _cache, _system, NullLogger<WebsiteEnforcer>.Instance, app);

        await enforcer.RefreshOnceAsync(CancellationToken.None);
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.Equal(3, app.ApplyCount);
    }

    [Fact]
    public async Task AppEnforcementReconcilesToNoAppRulesWhenTheSessionEnds()
    {
        // With the reconcile model, ending the session doesn't call a separate Restore — the next
        // ApplyAsync just receives rules with no app rule, and the reconcile removes the redirect.
        var manager = NewManager();
        var app = new RecordingAppEnforcement();
        var list = new BlockList(
            Guid.NewGuid(), "Games", [new AppRule(new ImageNameMatcher("steam.exe"))], []);
        await _lists.SaveAsync(list);
        await manager.StartAsync(new SessionStartRequest(list.Id, 3600, new NoLock()));
        var enforcer = new WebsiteEnforcer(manager, _cache, _system, NullLogger<WebsiteEnforcer>.Instance, app);
        await enforcer.RefreshOnceAsync(CancellationToken.None);
        Assert.Equal(1, app.LastAppImageRuleCount);

        await manager.StopAsync(list.Id, null);
        await enforcer.RefreshOnceAsync(CancellationToken.None);

        Assert.Equal(0, app.LastAppImageRuleCount);   // reconcile told to want nothing → removes it
    }

    /// <summary>Records apply/restore calls so the ModifySystem decision can be asserted.</summary>
    private sealed class RecordingSystemEnforcement : ISystemEnforcement
    {
        public bool IsApplied { get; private set; }

        public bool Restored { get; private set; }

        public int ApplyCount { get; private set; }

        public DnsListeners? LastListeners { get; private set; }

        /// <summary>Simulates netsh failing partway through a takeover.</summary>
        public bool ThrowOnApply { get; set; }

        public Task ApplyAsync(RuleSet rules, DnsListeners listeners, CancellationToken ct)
        {
            LastListeners = listeners;
            ApplyCount++;
            if (ThrowOnApply) throw new InvalidOperationException("netsh failed");

            IsApplied = true;
            Restored = false;
            return Task.CompletedTask;
        }

        public Task RestoreAsync(CancellationToken ct)
        {
            IsApplied = false;
            Restored = true;
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingAppEnforcement : IAppEnforcement
    {
        public int ApplyCount { get; private set; }

        public int LastAppImageRuleCount { get; private set; } = -1;

        public Task ApplyAsync(RuleSet rules, CancellationToken ct)
        {
            ApplyCount++;
            LastAppImageRuleCount = rules.Rules.OfType<AppRule>().Count(r => r.Matcher is ImageNameMatcher);
            return Task.CompletedTask;
        }

        public Task RestoreAsync(CancellationToken ct) => Task.CompletedTask;
    }
}

using System.Net.NetworkInformation;
using Microsoft.Extensions.Logging;
using Wolfstare.Core.Enforcement;
using Wolfstare.Core.Rules;
using Wolfstare.Enforcement.Machine;

namespace Wolfstare.Service.Enforcement;

/// <summary>
/// Applies or restores the machine-level configuration that backs website enforcement — DNS
/// takeover, proxy registration, firewall egress rules, browser DoH policy.
/// </summary>
public interface ISystemEnforcement
{
    /// <summary>
    /// Takes over the machine for website enforcement. <paramref name="listeners"/> says which
    /// loopback addresses the sinkhole is actually serving on: DNS is only ever pointed at one
    /// of those, because pointing it at an address nobody answers cuts off the internet.
    /// </summary>
    Task ApplyAsync(RuleSet rules, DnsListeners listeners, CancellationToken ct);

    Task RestoreAsync(CancellationToken ct);
}

/// <summary>Which loopback addresses the DNS sinkhole is serving on.</summary>
public sealed record DnsListeners(bool Ipv4, bool Ipv6)
{
    public static readonly DnsListeners None = new(false, false);

    public bool Any => Ipv4 || Ipv6;
}

/// <summary>
/// The <c>ModifySystem=false</c> implementation: the servers run, but the machine is left
/// alone. This is the default, so no test or dev run can strand a machine's networking.
/// </summary>
public sealed class NullSystemEnforcement : ISystemEnforcement
{
    public Task ApplyAsync(RuleSet rules, DnsListeners listeners, CancellationToken ct) => Task.CompletedTask;

    public Task RestoreAsync(CancellationToken ct) => Task.CompletedTask;
}

/// <summary>
/// The real implementation. Points every active interface's DNS at the sinkhole, registers the
/// proxy, adds firewall egress rules, and disables browser DoH — all through the shared
/// journalled mutator, so <see cref="RestoreAsync"/> and startup crash-recovery put everything
/// back (spec §7).
///
/// The mutator is shared with app enforcement: both write to one journal, and one
/// <c>RestoreAllAsync</c> covers both. Restore reconstruction is handled by
/// <see cref="SystemSettingResolver"/>, not here.
///
/// Not unit-tested: it enumerates live interfaces and drives the untested Windows settings. The
/// mutator it delegates to is tested; the manual E2E checklist covers this on real hardware.
/// </summary>
public sealed class WindowsSystemEnforcement : ISystemEnforcement
{
    private readonly ISystemMutator _mutator;
    private readonly ILogger<WindowsSystemEnforcement> _logger;
    private readonly Func<DnsListeners, IReadOnlyList<(ISystemSetting Setting, string? Desired)>> _catalog;

    public WindowsSystemEnforcement(
        ISystemMutator mutator,
        IProcessRunner runner,
        string proxyServer,
        string userSid,
        ILogger<WindowsSystemEnforcement> logger)
    {
        _mutator = mutator;
        _logger = logger;
        _catalog = listeners => BuildCatalog(
            runner, ActiveInterfaceNames().ToList(), listeners, proxyServer, userSid);
    }

    public async Task ApplyAsync(RuleSet rules, DnsListeners listeners, CancellationToken ct)
    {
        foreach (var (setting, desired) in _catalog(listeners))
            await _mutator.ApplyAsync(setting, desired, ct);
    }

    public async Task RestoreAsync(CancellationToken ct)
    {
        // Only the website settings — IFEO keys belong to app enforcement and may still be
        // engaged when website enforcement disengages.
        var report = await _mutator.RestoreMatchingAsync(key => !key.StartsWith("ifeo:", StringComparison.Ordinal), ct);

        if (!report.IsComplete)
            _logger.LogWarning(
                "System restore incomplete: {Failed} failed, {Unresolved} unresolved. They remain journalled for retry.",
                report.Failed.Count, report.Unresolved.Count);
    }

    /// <summary>
    /// The settings a takeover writes, and the value each is set to. Pure, so what a takeover
    /// does to the machine is unit-tested even though the settings themselves are not.
    /// </summary>
    public static IReadOnlyList<(ISystemSetting Setting, string? Desired)> BuildCatalog(
        IProcessRunner runner,
        IReadOnlyList<string> interfaceNames,
        DnsListeners listeners,
        string proxyServer,
        string userSid)
    {
        var catalog = new List<(ISystemSetting, string?)>();

        // With no resolver of our own running, every other part of the takeover only breaks
        // things: the firewall would stop DNS reaching anything, and nothing would answer.
        if (!listeners.Any) return catalog;

        // Each family is pointed at its loopback only when the sinkhole is listening there.
        // An unbound family is left as it was rather than aimed at an address nobody answers.
        foreach (var name in interfaceNames)
        {
            if (listeners.Ipv4) catalog.Add((new InterfaceDnsSetting(runner, name, "ipv4"), "127.0.0.1"));
            if (listeners.Ipv6) catalog.Add((new InterfaceDnsSetting(runner, name, "ipv6"), "::1"));
        }

        var proxy = new SystemProxySetting(userSid, proxyServer);
        catalog.Add((proxy, proxy.DesiredValue));

        foreach (var rule in FirewallRules.All(runner))
            catalog.Add((rule, FirewallRuleSetting.PresentMarker));

        foreach (var policy in BrowserDohPolicies.All)
            catalog.Add((policy, BrowserDohPolicies.DesiredValueFor(policy)));

        return catalog;
    }

    private static IEnumerable<string> ActiveInterfaceNames()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            yield return nic.Name;
        }
    }
}

/// <summary>
/// The firewall rules a takeover adds: plain DNS on UDP and TCP 53, and DNS-over-TLS on 853,
/// blocked for every program. Shared by the takeover and by crash-recovery restore, so a rule
/// added here is one the resolver can always rebuild from its journal key.
/// </summary>
public static class FirewallRules
{
    private static readonly (string Name, string Protocol, string Port)[] Rules =
    [
        ("Wolfstare-DNS-Egress-UDP", "UDP", "53"),
        ("Wolfstare-DNS-Egress-TCP", "TCP", "53"),
        ("Wolfstare-DNS-Egress-DoT", "TCP", "853"),
    ];

    public static IEnumerable<FirewallRuleSetting> All(IProcessRunner runner)
        => Rules.Select(r => new FirewallRuleSetting(runner, r.Name, "out", r.Protocol, r.Port));

    public static FirewallRuleSetting? ByName(IProcessRunner runner, string name)
        => All(runner).FirstOrDefault(r => r.Key == $"firewall:{name}");
}

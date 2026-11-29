using Wolfstare.Enforcement.Machine;
using Wolfstare.Service.Enforcement;

namespace Wolfstare.Service.Tests.Enforcement;

/// <summary>
/// What a website takeover writes to the machine. The settings themselves run netsh and are not
/// unit-tested, but which settings are chosen, and with what values, is pure and is the part
/// that decides whether a takeover can strand the machine's networking.
/// </summary>
public sealed class TakeoverCatalogTests
{
    private static IReadOnlyList<(string Key, string? Desired)> Catalog(DnsListeners listeners)
        => WindowsSystemEnforcement
            .BuildCatalog(new NoRunner(), ["Wi-Fi"], listeners, "127.0.0.1:8080", "S-1-5-21-1")
            .Select(e => (e.Setting.Key, e.Desired))
            .ToList();

    [Fact]
    public void BothListenersPointBothFamiliesAtTheirLoopback()
    {
        var catalog = Catalog(new DnsListeners(Ipv4: true, Ipv6: true));

        Assert.Contains(("dns:ipv4:Wi-Fi", "127.0.0.1"), catalog);
        Assert.Contains(("dns:ipv6:Wi-Fi", "::1"), catalog);
    }

    [Fact]
    public void AFamilyWithNoListenerIsLeftAlone()
    {
        var catalog = Catalog(new DnsListeners(Ipv4: true, Ipv6: false));

        Assert.Contains(("dns:ipv4:Wi-Fi", "127.0.0.1"), catalog);
        Assert.DoesNotContain(catalog, e => e.Key.StartsWith("dns:ipv6:", StringComparison.Ordinal));
    }

    [Fact]
    public void NoListenerAtAllTakesOverNothing()
    {
        // Firewalling DNS with no resolver of our own to answer is an outage, not a block.
        Assert.Empty(Catalog(DnsListeners.None));
    }

    [Fact]
    public void PlainDnsIsSealedOnUdpAndTcpAlongWithDnsOverTls()
    {
        var keys = Catalog(new DnsListeners(Ipv4: true, Ipv6: true)).Select(e => e.Key).ToList();

        Assert.Contains("firewall:Wolfstare-DNS-Egress-UDP", keys);
        Assert.Contains("firewall:Wolfstare-DNS-Egress-TCP", keys);
        Assert.Contains("firewall:Wolfstare-DNS-Egress-DoT", keys);
    }

    [Theory]
    [InlineData("firewall:Wolfstare-DNS-Egress-UDP")]
    [InlineData("firewall:Wolfstare-DNS-Egress-TCP")]
    [InlineData("firewall:Wolfstare-DNS-Egress-DoT")]
    public void EveryFirewallRuleCanBeRestoredFromItsJournalKey(string key)
    {
        // A rule the resolver can't rebuild from its key is never removed after a crash.
        var resolver = new SystemSettingResolver(new NoRunner(), "127.0.0.1:8080", @"C:\stub.exe", "S-1-5-21-1");
        Assert.Equal(key, resolver.Resolve(key)?.Key);
    }

    private sealed class NoRunner : IProcessRunner
    {
        public Task<ProcessResult> RunAsync(string fileName, string arguments, CancellationToken ct)
            => throw new InvalidOperationException("Building the catalog must not run anything.");
    }
}

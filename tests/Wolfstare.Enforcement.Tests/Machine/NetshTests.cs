using Wolfstare.Enforcement.Machine;

namespace Wolfstare.Enforcement.Tests.Machine;

/// <summary>
/// The adapters that run netsh are not unit-tested — a mocked test of an external command
/// proves only that the mock was called (spec §13). But the argument construction and output
/// parsing are pure string work, and getting an interface name or a server list wrong is a
/// real bug, so those are tested here.
/// </summary>
public class NetshTests
{
    [Fact]
    public void SetStaticDnsArgumentsQuoteTheInterfaceName()
    {
        var args = Netsh.SetInterfaceDnsArguments("Wi-Fi 2", "ipv4", "127.0.0.1");

        Assert.Equal(
            "interface ipv4 set dnsservers name=\"Wi-Fi 2\" source=static address=127.0.0.1 register=none validate=no",
            args);
    }

    [Fact]
    public void SecondaryServersAreAddedInOrder()
    {
        var args = Netsh.AddInterfaceDnsArguments("Ethernet", "ipv4", "1.1.1.1", index: 2);

        Assert.Equal(
            "interface ipv4 add dnsservers name=\"Ethernet\" address=1.1.1.1 index=2 validate=no",
            args);
    }

    [Fact]
    public void RestoringToDhcpUsesTheDhcpSource()
    {
        var args = Netsh.SetInterfaceDnsDhcpArguments("Wi-Fi", "ipv4");

        Assert.Equal("interface ipv4 set dnsservers name=\"Wi-Fi\" source=dhcp register=none validate=no", args);
    }

    [Fact]
    public void ParsesStaticallyConfiguredServers()
    {
        // Output shape from `netsh interface ipv4 show dnsservers name="Wi-Fi"`.
        const string output =
            """
            Configuration for interface "Wi-Fi"
                Statically Configured DNS Servers:    192.168.1.1
                                                      1.1.1.1
                Register with which suffix:           Primary only
            """;

        var config = Netsh.ParseDnsServers(output);

        Assert.False(config.IsDhcp);
        Assert.Equal(["192.168.1.1", "1.1.1.1"], config.Servers);
    }

    [Fact]
    public void ParsesDhcpConfiguredServers()
    {
        const string output =
            """
            Configuration for interface "Ethernet"
                DNS servers configured through DHCP:  8.8.8.8
                Register with which suffix:           Primary only
            """;

        var config = Netsh.ParseDnsServers(output);

        Assert.True(config.IsDhcp);
        Assert.Equal(["8.8.8.8"], config.Servers);
    }

    [Fact]
    public void ParsesNoConfiguredServers()
    {
        const string output =
            """
            Configuration for interface "Wi-Fi"
                Statically Configured DNS Servers:    None
                Register with which suffix:           Primary only
            """;

        var config = Netsh.ParseDnsServers(output);

        Assert.False(config.IsDhcp);
        Assert.Empty(config.Servers);
    }

    [Fact]
    public void SettingValueRoundTripsThroughDhcpMarker()
    {
        // The ISystemSetting value is the string persisted in the journal. It must survive a
        // round trip so a restore reproduces exactly what was there.
        Assert.Equal("dhcp", Netsh.ToSettingValue(new DnsConfiguration(IsDhcp: true, [])));
        Assert.Equal("192.168.1.1,1.1.1.1", Netsh.ToSettingValue(new DnsConfiguration(false, ["192.168.1.1", "1.1.1.1"])));
        Assert.Equal("", Netsh.ToSettingValue(new DnsConfiguration(false, [])));
    }

    [Theory]
    [InlineData("dhcp", true)]
    [InlineData("192.168.1.1,1.1.1.1", false)]
    public void SettingValueParsesBack(string value, bool isDhcp)
    {
        var config = Netsh.FromSettingValue(value);
        Assert.Equal(isDhcp, config.IsDhcp);
    }

    [Fact]
    public void FirewallBlockRuleAppliesToEveryProgram()
    {
        // netsh's program= means "this rule applies only to that program". The old rule used it
        // to mean "everyone except", and so blocked the service's own upstream lookups while
        // leaving every other program free to bypass the sinkhole.
        var args = Netsh.AddFirewallBlockRuleArguments("Wolfstare-DNS-Egress", "out", "UDP", "53");

        Assert.Contains("advfirewall firewall add rule", args);
        Assert.Contains("name=\"Wolfstare-DNS-Egress\"", args);
        Assert.Contains("dir=out", args);
        Assert.Contains("action=block", args);
        Assert.Contains("protocol=UDP", args);
        Assert.Contains("remoteport=53", args);
        Assert.DoesNotContain("program=", args);
        Assert.Contains($"remoteip={Netsh.NonLoopbackAddresses}", args);
    }

    [Theory]
    [InlineData("127.0.0.1", false)]
    [InlineData("127.255.0.9", false)]
    [InlineData("::1", false)]
    [InlineData("8.8.8.8", true)]
    [InlineData("192.168.2.1", true)]
    [InlineData("1.1.1.1", true)]
    [InlineData("126.255.255.255", true)]
    [InlineData("128.0.0.0", true)]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("fe80::1", true)]
    public void TheFirewallScopeCoversEveryResolverButTheLoopbacks(string address, bool covered)
    {
        // Windows' own DNS client talks to the sinkhole over loopback; blocking that would take
        // down every lookup on the machine.
        var ip = System.Net.IPAddress.Parse(address);
        var inScope = Netsh.NonLoopbackAddresses.Split(',').Any(range => InRange(range, ip));
        Assert.Equal(covered, inScope);
    }

    private static bool InRange(string range, System.Net.IPAddress ip)
    {
        var bounds = range.Split('-');
        var low = System.Net.IPAddress.Parse(bounds[0]);
        var high = System.Net.IPAddress.Parse(bounds[^1]);
        if (low.AddressFamily != ip.AddressFamily) return false;

        static System.Numerics.BigInteger Value(System.Net.IPAddress a)
            => new(a.GetAddressBytes(), isUnsigned: true, isBigEndian: true);

        return Value(ip) >= Value(low) && Value(ip) <= Value(high);
    }

    [Fact]
    public void DeletingAFirewallRuleUsesItsName()
        => Assert.Equal(
            "advfirewall firewall delete rule name=\"Wolfstare-DNS-Egress\"",
            Netsh.DeleteFirewallRuleArguments("Wolfstare-DNS-Egress"));
}

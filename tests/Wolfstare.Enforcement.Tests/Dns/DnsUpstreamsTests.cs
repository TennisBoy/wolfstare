using System.Net;
using Wolfstare.Enforcement.Dns;

namespace Wolfstare.Enforcement.Tests.Dns;

public sealed class DnsUpstreamsTests
{
    private static readonly HttpClient Http = new();
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(1);

    [Fact]
    public void AnHttpsEntryIsDnsOverHttps()
    {
        var upstream = Assert.Single(DnsUpstreams.Parse(["https://1.1.1.1/dns-query"], Http, Timeout));
        Assert.Equal(new Uri("https://1.1.1.1/dns-query"), Assert.IsType<DohUpstream>(upstream).Endpoint);
    }

    [Fact]
    public void AnAddressEntryIsPlainUdpOnPort53()
    {
        var upstream = Assert.Single(DnsUpstreams.Parse(["9.9.9.9"], Http, Timeout));
        Assert.Equal(new IPEndPoint(IPAddress.Parse("9.9.9.9"), 53), Assert.IsType<UdpUpstream>(upstream).Endpoint);
    }

    [Fact]
    public void AnAddressEntryMayNameAPort()
    {
        var upstream = Assert.Single(DnsUpstreams.Parse(["127.0.0.1:5353"], Http, Timeout));
        Assert.Equal(5353, Assert.IsType<UdpUpstream>(upstream).Endpoint.Port);
    }

    [Fact]
    public void UnusableEntriesAreSkipped()
    {
        // Plain http would send lookups in the clear and be caught by the block proxy.
        var upstreams = DnsUpstreams.Parse(["not an address", "http://1.1.1.1/dns-query", "9.9.9.9"], Http, Timeout);
        Assert.IsType<UdpUpstream>(Assert.Single(upstreams));
    }

    [Fact]
    public void NothingUsableFallsBackToDnsOverHttps()
    {
        // The fallback must work with the firewall's port 53 block in place, so it must not
        // be plain DNS.
        var upstreams = DnsUpstreams.Parse([], Http, Timeout);

        Assert.NotEmpty(upstreams);
        Assert.All(upstreams, u => Assert.IsType<DohUpstream>(u));
    }

    [Fact]
    public void TheDefaultUpstreamsAreDnsOverHttps()
    {
        // The installed service runs with the defaults. Plain DNS upstreams would be blocked by
        // the service's own firewall rule and every permitted lookup would fail.
        var upstreams = DnsUpstreams.Parse(DnsUpstreams.Defaults, Http, Timeout);

        Assert.Equal(DnsUpstreams.Defaults.Count, upstreams.Count);
        Assert.All(upstreams, u => Assert.IsType<DohUpstream>(u));
    }
}

using Microsoft.Extensions.Configuration;
using Wolfstare.Enforcement.Dns;
using Wolfstare.Service.Enforcement;

namespace Wolfstare.Service.Tests.Enforcement;

public sealed class EnforcementOptionsTests
{
    private static EnforcementOptions Bind(Dictionary<string, string?> values)
    {
        var options = new EnforcementOptions();
        new ConfigurationBuilder().AddInMemoryCollection(values).Build()
            .GetSection(EnforcementOptions.Section).Bind(options);
        return options;
    }

    [Fact]
    public void ConfiguredUpstreamsReplaceTheDefaultsRatherThanAddingToThem()
    {
        // The binder appends to an array that already has elements, so a non-empty default
        // would mean configured upstreams could never take the defaults' place.
        var options = Bind(new() { [$"{EnforcementOptions.Section}:Upstreams:0"] = "9.9.9.9" });

        Assert.Equal(["9.9.9.9"], options.Upstreams);
    }

    [Fact]
    public void WithNothingConfiguredTheSinkholeUsesTheDnsOverHttpsDefaults()
    {
        var upstreams = DnsUpstreams.Parse(Bind([]).Upstreams, new HttpClient(), TimeSpan.FromSeconds(1));

        Assert.Equal(DnsUpstreams.Defaults.Count, upstreams.Count);
        Assert.All(upstreams, u => Assert.IsType<DohUpstream>(u));
    }
}

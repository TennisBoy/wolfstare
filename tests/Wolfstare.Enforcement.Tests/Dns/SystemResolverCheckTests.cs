using System.Net.Sockets;
using Wolfstare.Enforcement.Dns;

namespace Wolfstare.Enforcement.Tests.Dns;

/// <summary>
/// The end-to-end check resolves a random, nonexistent name through Windows' own resolver, the
/// path every program uses. "No such name" proves a resolver answered; only a failure to get an
/// answer at all means the path is broken.
/// </summary>
public sealed class SystemResolverCheckTests
{
    [Theory]
    [InlineData(SocketError.HostNotFound)]   // NXDOMAIN: a resolver answered (verified on Windows 11)
    [InlineData(SocketError.NoData)]         // the name exists but has no address: also an answer
    public void AnAuthoritativeNoIsAWorkingResolver(SocketError error)
        => Assert.True(SystemResolverCheck.IsWorking(error));

    [Theory]
    [InlineData(SocketError.TryAgain)]       // server failure or no response
    [InlineData(SocketError.NoRecovery)]
    [InlineData(SocketError.TimedOut)]
    [InlineData(SocketError.NetworkUnreachable)]
    [InlineData(SocketError.SocketError)]
    public void AnythingElseIsABrokenResolver(SocketError error)
        => Assert.False(SystemResolverCheck.IsWorking(error));

    [Fact]
    public void EachCheckAsksForANameNoCacheCanHold()
    {
        // Windows caches answers, including "no such name". A fixed probe name would be answered
        // from the cache and say nothing about whether DNS works now.
        Assert.NotEqual(SystemResolverCheck.NewProbeName(), SystemResolverCheck.NewProbeName());
        Assert.EndsWith(".example.com", SystemResolverCheck.NewProbeName());
    }
}

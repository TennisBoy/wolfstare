using System.Net.Sockets;

namespace Wolfstare.Enforcement.Dns;

/// <summary>
/// Checks DNS end to end through Windows' own resolver — the path every program on the machine
/// uses, from the DNS client service through whatever the interfaces point at. The sinkhole's
/// own upstream check can't see a takeover that applied only partly, or an interface (a VPN,
/// say) whose DNS goes somewhere the firewall now blocks.
///
/// It asks for a random name under example.com, so no cached answer can stand in for a live
/// one. That name doesn't exist, and "no such name" is the expected, healthy answer: it proves a
/// resolver replied. Only a failure to get any answer means the path is broken.
/// </summary>
public static class SystemResolverCheck
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    public static async Task<bool> WorksAsync(CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(Timeout);

        try
        {
            await System.Net.Dns.GetHostAddressesAsync(NewProbeName(), deadline.Token);
            return true;    // something answered with an address (a * rule sinkholes the name)
        }
        catch (SocketException ex)
        {
            return IsWorking(ex.SocketErrorCode);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return false;
        }
    }

    /// <summary>
    /// HostNotFound is how Windows reports NXDOMAIN (verified on Windows 11), NoData a name with
    /// no address of the asked type: both are answers. Everything else — TryAgain for a server
    /// failure or no response, timeouts, unreachable networks — means no resolver answered.
    /// </summary>
    public static bool IsWorking(SocketError error) => error is SocketError.HostNotFound or SocketError.NoData;

    public static string NewProbeName() => $"wolfstare-check-{Guid.NewGuid():N}.example.com";
}

using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace Wolfstare.Enforcement.Dns;

/// <summary>A resolver the sinkhole forwards permitted queries to.</summary>
public interface IDnsUpstream
{
    /// <summary>
    /// Sends <paramref name="query"/> and returns the reply, or null if this upstream could not
    /// answer in time. Never throws for a network failure — the sinkhole moves on to the next.
    /// </summary>
    Task<byte[]?> ExchangeAsync(byte[] query, ushort id, CancellationToken ct);
}

/// <summary>Builds the upstream list from configuration.</summary>
public static class DnsUpstreams
{
    /// <summary>
    /// DNS-over-HTTPS, addressed by IP so reaching them needs no lookup of its own. HTTPS rather
    /// than plain DNS because the takeover firewalls outbound port 53 for every program: Windows
    /// Firewall cannot express "every program except the service" (a block rule always beats an
    /// allow rule), so the service has to resolve over a port the block doesn't cover.
    /// </summary>
    public static readonly IReadOnlyList<string> Defaults =
        ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];

    /// <summary>
    /// An <c>https://</c> entry is DNS-over-HTTPS; an address (optionally with a port) is plain
    /// UDP DNS, which is for tests and dev runs — with <c>ModifySystem</c> on, the firewall
    /// blocks it. Anything else is skipped. Nothing usable falls back to <see cref="Defaults"/>.
    /// </summary>
    public static IReadOnlyList<IDnsUpstream> Parse(IReadOnlyList<string> entries, HttpClient http, TimeSpan timeout)
    {
        var upstreams = new List<IDnsUpstream>();

        foreach (var entry in entries)
        {
            if (Uri.TryCreate(entry, UriKind.Absolute, out var uri))
            {
                // Plain http would send lookups in the clear, and through the block proxy.
                if (uri.Scheme == Uri.UriSchemeHttps) upstreams.Add(new DohUpstream(http, uri, timeout));
                continue;
            }

            if (IPEndPoint.TryParse(entry, out var endpoint))
            {
                if (endpoint.Port == 0) endpoint.Port = 53;
                upstreams.Add(new UdpUpstream(endpoint, timeout));
            }
        }

        return upstreams.Count > 0 || ReferenceEquals(entries, Defaults)
            ? upstreams
            : Parse(Defaults, http, timeout);
    }

    /// <summary>
    /// A reply is relayed only if it is a response (QR set) to this query's ID. Anything else
    /// could be a stale answer to another query, or one injected by a spoofer.
    /// </summary>
    internal static bool IsAnswerTo(byte[] reply, ushort id)
        => reply.Length >= 12
           && BinaryPrimitives.ReadUInt16BigEndian(reply) == id
           && (reply[2] & 0x80) != 0;
}

/// <summary>Plain DNS over UDP.</summary>
public sealed class UdpUpstream(IPEndPoint endpoint, TimeSpan timeout) : IDnsUpstream
{
    public IPEndPoint Endpoint { get; } = endpoint;

    public async Task<byte[]?> ExchangeAsync(byte[] query, ushort id, CancellationToken ct)
    {
        using var client = new UdpClient(Endpoint.AddressFamily);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);

        try
        {
            // Connecting filters out datagrams from any address other than the upstream.
            client.Connect(Endpoint);
            await client.SendAsync(query, deadline.Token);

            while (true)
            {
                var reply = (await client.ReceiveAsync(deadline.Token)).Buffer;
                if (DnsUpstreams.IsAnswerTo(reply, id)) return reply;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
    }

    public override string ToString() => Endpoint.ToString();
}

/// <summary>DNS-over-HTTPS (RFC 8484): the wire-format query POSTed as application/dns-message.</summary>
public sealed class DohUpstream(HttpClient http, Uri endpoint, TimeSpan timeout) : IDnsUpstream
{
    private static readonly MediaTypeHeaderValue DnsMessageType = new("application/dns-message");

    /// <summary>The largest DNS message there is; anything longer is not one.</summary>
    private const int MaxMessageLength = 65535;

    public Uri Endpoint { get; } = endpoint;

    public async Task<byte[]?> ExchangeAsync(byte[] query, ushort id, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint)
            {
                Content = new ByteArrayContent(query),
            };
            request.Content.Headers.ContentType = DnsMessageType;
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(DnsMessageType.MediaType!));

            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode) return null;
            if (response.Content.Headers.ContentLength > MaxMessageLength) return null;

            var reply = await response.Content.ReadAsByteArrayAsync(deadline.Token);
            return reply.Length <= MaxMessageLength && DnsUpstreams.IsAnswerTo(reply, id) ? reply : null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        catch (HttpRequestException)
        {
            return null;
        }
    }

    public override string ToString() => Endpoint.ToString();
}

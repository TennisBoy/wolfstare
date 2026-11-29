using System.Net;
using System.Net.Http.Headers;
using Wolfstare.Enforcement.Dns;

namespace Wolfstare.Enforcement.Tests.Dns;

/// <summary>
/// The sinkhole's DNS-over-HTTPS upstream (RFC 8484). It exists so the service never needs
/// outbound port 53, which is what lets the firewall block port 53 for every program.
/// </summary>
public sealed class DohUpstreamTests
{
    private static readonly Uri Endpoint = new("https://1.1.1.1/dns-query");
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(300);

    private static byte[] ReplyTo(byte[] query)
    {
        var reply = query.Concat("DOH!"u8.ToArray()).ToArray();
        reply[2] |= 0x80;
        return reply;
    }

    private static DohUpstream Upstream(FakeHandler handler) => new(new HttpClient(handler), Endpoint, Timeout);

    [Fact]
    public async Task PostsTheQueryAsADnsMessage()
    {
        var handler = new FakeHandler(req => Answer(ReplyTo(req.Body)));
        var query = DnsMessageTests.Query("example.com");

        await Upstream(handler).ExchangeAsync(query, Id(query), CancellationToken.None);

        var sent = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.Equal(Endpoint, sent.Uri);
        Assert.Equal("application/dns-message", sent.ContentType);
        Assert.Contains("application/dns-message", sent.Accept);
        Assert.Equal(query, sent.Body);
    }

    [Fact]
    public async Task ReturnsTheReplyWhenItAnswersTheQuery()
    {
        var query = DnsMessageTests.Query("example.com");
        var upstream = Upstream(new FakeHandler(req => Answer(ReplyTo(req.Body))));

        var reply = await upstream.ExchangeAsync(query, Id(query), CancellationToken.None);

        Assert.Equal(ReplyTo(query), reply);
    }

    [Fact]
    public async Task AReplyWithTheWrongIdIsDiscarded()
    {
        var query = DnsMessageTests.Query("example.com");
        var upstream = Upstream(new FakeHandler(req =>
        {
            var reply = ReplyTo(req.Body);
            reply[0] ^= 0xFF;
            return Answer(reply);
        }));

        Assert.Null(await upstream.ExchangeAsync(query, Id(query), CancellationToken.None));
    }

    [Fact]
    public async Task AMessageThatIsNotAResponseIsDiscarded()
    {
        // The QR bit marks a response. Echoing the query back is not an answer.
        var query = DnsMessageTests.Query("example.com");
        var upstream = Upstream(new FakeHandler(req => Answer(req.Body)));

        Assert.Null(await upstream.ExchangeAsync(query, Id(query), CancellationToken.None));
    }

    [Fact]
    public async Task AnHttpErrorYieldsNoReply()
    {
        var query = DnsMessageTests.Query("example.com");
        var upstream = Upstream(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest)));

        Assert.Null(await upstream.ExchangeAsync(query, Id(query), CancellationToken.None));
    }

    [Fact]
    public async Task AnUnreachableServerYieldsNoReply()
    {
        var query = DnsMessageTests.Query("example.com");
        var upstream = Upstream(new FakeHandler(_ => throw new HttpRequestException("unreachable")));

        Assert.Null(await upstream.ExchangeAsync(query, Id(query), CancellationToken.None));
    }

    [Fact]
    public async Task ASlowServerTimesOutRatherThanHoldingTheClient()
    {
        var query = DnsMessageTests.Query("example.com");
        var upstream = Upstream(new FakeHandler(_ => Answer(ReplyTo(query)), delay: TimeSpan.FromSeconds(10)));

        var started = Environment.TickCount64;
        Assert.Null(await upstream.ExchangeAsync(query, Id(query), CancellationToken.None));
        Assert.True(Environment.TickCount64 - started < 5000);
    }

    private static ushort Id(byte[] message) => (ushort)((message[0] << 8) | message[1]);

    private static HttpResponseMessage Answer(byte[] body)
    {
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
    }

    private sealed record SentRequest(HttpMethod Method, Uri? Uri, string? ContentType, string Accept, byte[] Body);

    private sealed class FakeHandler(Func<SentRequest, HttpResponseMessage> respond, TimeSpan? delay = null)
        : HttpMessageHandler
    {
        public List<SentRequest> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var sent = new SentRequest(
                request.Method,
                request.RequestUri,
                request.Content?.Headers.ContentType?.MediaType,
                request.Headers.Accept.ToString(),
                request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(ct));
            Requests.Add(sent);

            if (delay is { } d) await Task.Delay(d, ct);
            return respond(sent);
        }
    }
}

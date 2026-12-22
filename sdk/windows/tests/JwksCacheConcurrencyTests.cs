// Windows JWKS cache concurrency: session lookups with a cached key never wait for a refresh, and
// a stalled JWKS body is bounded by the HttpClient timeout.

using System.Net;
using System.Text;
using Xid.TestData;

namespace Xid.Windows.Tests;

public class JwksCacheConcurrencyTests
{
    private const string Uri = "https://xid.dev/jwks";
    private const string Kid = "key";
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(5);

    private static readonly string KeySet = PqTestTokens.Jwks(PqTestTokens.Generate(), Kid);

    [Fact]
    public async Task CacheHit_IsServedWhileRefreshIsBlocked()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new ScriptedJwksHandler(async request =>
        {
            if (request == 2)
            {
                started.SetResult();
                await release.Task;
            }
            return Json(KeySet);
        });
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http);
        await cache.GetKeyAsync(Kid);

        var miss = cache.GetKeyAsync("rotated");
        await started.Task.WaitAsync(Guard);
        await cache.GetKeyAsync(Kid).WaitAsync(Guard);

        release.SetResult();
        await Assert.ThrowsAsync<TokenVerificationException>(() => miss.WaitAsync(Guard));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task StalledBody_IsBoundedByHttpClientTimeout()
    {
        var handler = new ScriptedJwksHandler(request => Task.FromResult(request == 1
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new StalledStream()) }
            : Json(KeySet)));
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(200) };
        using var cache = new JwksCache(Uri, httpClient: http);

        var ex = await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync(Kid).WaitAsync(Guard));
        Assert.IsType<TimeoutException>(ex.InnerException);
        await cache.GetKeyAsync(Kid).WaitAsync(Guard);
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}

file sealed class ScriptedJwksHandler(Func<int, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    private int _requests;

    public int Requests => Volatile.Read(ref _requests);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        respond(Interlocked.Increment(ref _requests));
}

/// <summary>Response body that never produces data until its read is cancelled.</summary>
file sealed class StalledStream : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        await Task.Delay(Timeout.Infinite, ct);
        return 0;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
        ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

// JWKS cache concurrency: cache hits stay independent of refreshes, refreshes coalesce, and the
// JWKS request is bounded from headers through the streamed body.

using System.Net;
using System.Text;
using Xid.TestData;

namespace Xid.Tests;

public class JwksCacheConcurrencyTests
{
    private const string Uri = "https://xid.dev/jwks";
    private const string Kid = "pq-key-1";
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(5);

    private static readonly string KeySet = PqTestTokens.Jwks(PqTestTokens.Generate(), Kid);

    // KeySet plus its key again as "rotated", served once the issuer rotates.
    private static readonly string RotatedKeySet = Rotated(KeySet);

    [Fact]
    public async Task CacheHit_IsServedWhileRefreshIsBlocked()
    {
        var started = Signal();
        var release = Signal();
        var handler = new ScriptedJwksHandler(async (request, _) =>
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
        var ex = await Assert.ThrowsAsync<TokenVerificationException>(() => miss.WaitAsync(Guard));
        Assert.Contains("Unknown signing key", ex.Message);
        // The warm miss interval suppresses another refresh for the same unknown kid.
        await Assert.ThrowsAsync<TokenVerificationException>(() => cache.GetKeyAsync("rotated"));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task ConcurrentWarmMiss_WaitsForTheRefreshInFlight()
    {
        var started = Signal();
        var release = Signal();
        var handler = new ScriptedJwksHandler(async (request, _) =>
        {
            if (request == 1) return Json(KeySet);
            started.SetResult();
            await release.Task;
            return Json(RotatedKeySet);
        });
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http);
        await cache.GetKeyAsync(Kid);

        var first = cache.GetKeyAsync("rotated");
        await started.Task.WaitAsync(Guard);
        var second = cache.GetKeyAsync("rotated");
        await Task.Delay(TimeSpan.FromMilliseconds(100));
        // Before the fix the second miss failed at once on the warm-miss interval.
        Assert.False(second.IsCompleted);
        await cache.GetKeyAsync(Kid).WaitAsync(Guard);

        release.SetResult();
        await Task.WhenAll(first, second).WaitAsync(Guard);
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task ExternalSnapshotHit_DoesNotSuppressOriginFetchForConcurrentMiss()
    {
        var store = new SnapshotExternalCache(KeySet);
        var handler = new ScriptedJwksHandler((_, _) => Task.FromResult(Json(RotatedKeySet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http, externalCache: store);

        var fromSnapshot = cache.GetKeyAsync(Kid);
        await store.ReadStarted.Task.WaitAsync(Guard);
        var rotated = cache.GetKeyAsync("rotated");
        store.ReleaseRead.SetResult();

        await Task.WhenAll(fromSnapshot, rotated).WaitAsync(Guard);
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task ExternalSnapshotHit_IsNotTrustedAfterTheStoreExpiresIt()
    {
        var store = new ExpiringExternalCache(KeySet);
        string originSet = PqTestTokens.Jwks(PqTestTokens.Generate(), Kid);
        var handler = new ScriptedJwksHandler((_, _) => Task.FromResult(Json(originSet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http, externalCache: store);

        var fromSnapshot = await cache.GetKeyAsync(Kid);
        Assert.Equal(0, handler.Requests);

        // The store's entry expires; the snapshot key must not outlive it in memory.
        store.Expire();
        var fromOrigin = await cache.GetKeyAsync(Kid);
        Assert.Equal(1, handler.Requests);
        Assert.NotEqual(fromSnapshot.GetEncoded(), fromOrigin.GetEncoded());

        // The origin-fetched set is a fresh local hit: no further store read or origin fetch.
        int reads = store.Reads;
        Assert.Equal(fromOrigin.GetEncoded(), (await cache.GetKeyAsync(Kid)).GetEncoded());
        Assert.Equal(reads, store.Reads);
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task ExternalSnapshotHit_StillThrottlesUnknownKids()
    {
        var store = new ExpiringExternalCache(KeySet);
        var handler = new ScriptedJwksHandler((_, _) => Task.FromResult(Json(KeySet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http, externalCache: store);
        await cache.GetKeyAsync(Kid);
        Assert.Equal(0, handler.Requests);

        // The snapshot lacks the kid, so the origin is fetched once and starts the interval.
        await Assert.ThrowsAsync<TokenVerificationException>(() => cache.GetKeyAsync("unknown"));
        Assert.Equal(1, handler.Requests);
        int reads = store.Reads;
        await Assert.ThrowsAsync<TokenVerificationException>(() => cache.GetKeyAsync("other"));
        Assert.Equal(1, handler.Requests);
        Assert.Equal(reads, store.Reads);
    }

    [Fact]
    public async Task WarmRefreshThatFindsItsKey_StillThrottlesMisses()
    {
        var handler = new ScriptedJwksHandler((request, _) =>
            Task.FromResult(Json(request == 1 ? KeySet : RotatedKeySet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http);
        await cache.GetKeyAsync(Kid);

        await cache.GetKeyAsync("rotated");
        await Assert.ThrowsAsync<TokenVerificationException>(() => cache.GetKeyAsync("unknown"));
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task DuplicateKid_IsAJwksErrorForFirstAndWaitingLookups()
    {
        var started = Signal();
        var release = Signal();
        var handler = new ScriptedJwksHandler(async (_, _) =>
        {
            started.SetResult();
            await release.Task;
            return Json(Duplicated(KeySet));
        });
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http);

        var first = cache.GetKeyAsync(Kid);
        await started.Task.WaitAsync(Guard);
        var waiting = cache.GetKeyAsync(Kid);
        release.SetResult();

        await Assert.ThrowsAsync<JwksException>(() => first.WaitAsync(Guard));
        await Assert.ThrowsAsync<JwksException>(() => waiting.WaitAsync(Guard));
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task WarmRefreshFailure_IsNotAnInvalidToken()
    {
        var handler = new ScriptedJwksHandler((request, _) => Task.FromResult(request == 1
            ? Json(KeySet) : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http);
        await cache.GetKeyAsync(Kid);

        await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync("rotated"));
        // The warm-miss interval limits fetches and shares the failure, not an unknown key.
        await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync("rotated"));
        await cache.GetKeyAsync(Kid);
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task PreCancelledToken_IsHonoredOnCacheHit()
    {
        var handler = new ScriptedJwksHandler((_, _) => Task.FromResult(Json(KeySet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http);
        await cache.GetKeyAsync(Kid);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => cache.GetKeyAsync(Kid, new CancellationToken(canceled: true)));
    }

    [Fact]
    public async Task StalledBody_IsBoundedByFallbackTimeout_WhenHttpClientHasNone()
    {
        var handler = new ScriptedJwksHandler((_, _) => Task.FromResult(Stalled()));
        using var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        using var cache = new JwksCache(Uri, httpClient: http);

        var ex = await Assert.ThrowsAsync<JwksException>(
            () => cache.GetKeyAsync(Kid).WaitAsync(TimeSpan.FromSeconds(15)));
        Assert.IsType<TimeoutException>(ex.InnerException);
    }

    [Fact]
    public async Task CacheHit_IsServedWhileExternalStoreWriteIsBlocked()
    {
        var store = new BlockingExternalCache(blockWrite: 2);
        var handler = new ScriptedJwksHandler((_, _) => Task.FromResult(Json(KeySet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http, externalCache: store);
        await cache.GetKeyAsync(Kid);

        var miss = cache.GetKeyAsync("rotated");
        await store.WriteStarted.Task.WaitAsync(Guard);
        await cache.GetKeyAsync(Kid).WaitAsync(Guard);

        store.ReleaseWrite.SetResult();
        await Assert.ThrowsAsync<TokenVerificationException>(() => miss.WaitAsync(Guard));
        Assert.Equal(2, store.Writes);
    }

    [Fact]
    public async Task ConcurrentLookupsAfterInvalidate_ShareOneRefresh()
    {
        var started = Signal();
        var release = Signal();
        var handler = new ScriptedJwksHandler(async (request, _) =>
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
        var expected = await cache.GetKeyAsync(Kid);
        cache.Invalidate();

        var lookups = Enumerable.Range(0, 4).Select(_ => cache.GetKeyAsync(Kid)).ToArray();
        await started.Task.WaitAsync(Guard);
        release.SetResult();

        foreach (var key in await Task.WhenAll(lookups).WaitAsync(Guard))
            Assert.Equal(expected.GetEncoded(), key.GetEncoded());
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task StalledBody_IsBoundedByHttpClientTimeout_WithoutCallerToken()
    {
        var handler = new ScriptedJwksHandler((request, _) =>
            Task.FromResult(request == 1 ? Stalled() : Json(KeySet)));
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(200) };
        using var cache = new JwksCache(Uri, httpClient: http);

        var ex = await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync(Kid).WaitAsync(Guard));
        Assert.IsType<TimeoutException>(ex.InnerException);

        await cache.GetKeyAsync(Kid).WaitAsync(Guard);
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task StalledBody_CallerCancellationPropagatesAndReleasesTheRefresh()
    {
        var handler = new ScriptedJwksHandler((request, _) =>
            Task.FromResult(request == 1 ? Stalled() : Json(KeySet)));
        using var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        using var cache = new JwksCache(Uri, httpClient: http);
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => cache.GetKeyAsync(Kid, cancel.Token).WaitAsync(Guard));

        await cache.GetKeyAsync(Kid).WaitAsync(Guard);
        Assert.Equal(2, handler.Requests);
    }

    [Fact]
    public async Task ExpiredKeys_AreNotServedWhenRefreshFails_AndRecover()
    {
        var handler = new ScriptedJwksHandler((request, _) => Task.FromResult(request is 2 or 3
            ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            : Json(KeySet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, ttl: TimeSpan.FromMilliseconds(100), httpClient: http);
        await cache.GetKeyAsync(Kid);
        await Task.Delay(TimeSpan.FromMilliseconds(150));

        await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync(Kid));
        await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync(Kid));
        await cache.GetKeyAsync(Kid);
        Assert.Equal(4, handler.Requests);
    }

    [Fact]
    public async Task ExternalStoreWriteFailure_PublishesNoKeys()
    {
        var store = new BlockingExternalCache(blockWrite: 0) { FailWrites = true };
        var handler = new ScriptedJwksHandler((_, _) => Task.FromResult(Json(KeySet)));
        using var http = new HttpClient(handler);
        using var cache = new JwksCache(Uri, httpClient: http, externalCache: store);

        var ex = await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync(Kid));
        Assert.IsType<InvalidOperationException>(ex.InnerException);
        await Assert.ThrowsAsync<JwksException>(() => cache.GetKeyAsync(Kid));

        store.FailWrites = false;
        await cache.GetKeyAsync(Kid);
        Assert.Equal(3, handler.Requests);
    }

    private static string Rotated(string keySet)
    {
        var doc = System.Text.Json.Nodes.JsonNode.Parse(keySet)!;
        var keys = doc["keys"]!.AsArray();
        var rotated = keys[0]!.DeepClone();
        rotated["kid"] = "rotated";
        keys.Add(rotated);
        return doc.ToJsonString();
    }

    private static string Duplicated(string keySet)
    {
        var doc = System.Text.Json.Nodes.JsonNode.Parse(keySet)!;
        var keys = doc["keys"]!.AsArray();
        keys.Add(keys[0]!.DeepClone());
        return doc.ToJsonString();
    }

    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage Stalled() =>
        new(HttpStatusCode.OK) { Content = new StreamContent(new StalledStream()) };
}

file sealed class ScriptedJwksHandler(Func<int, CancellationToken, Task<HttpResponseMessage>> respond)
    : HttpMessageHandler
{
    private int _requests;

    public int Requests => Volatile.Read(ref _requests);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        respond(Interlocked.Increment(ref _requests), ct);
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

/// <summary>External JWKS store whose numbered write can be held open, or whose writes fail.</summary>
file sealed class BlockingExternalCache(int blockWrite) : IJwksExternalCache
{
    private int _writes;

    public int Writes => Volatile.Read(ref _writes);

    public bool FailWrites { get; set; }

    public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TaskCompletionSource ReleaseWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task<string?> GetAsync(string key, CancellationToken ct = default) => Task.FromResult<string?>(null);

    public async Task SetAsync(string key, string value, TimeSpan ttl, CancellationToken ct = default)
    {
        if (FailWrites) throw new InvalidOperationException("store unavailable");
        if (Interlocked.Increment(ref _writes) == blockWrite)
        {
            WriteStarted.SetResult();
            await ReleaseWrite.Task;
        }
    }
}

/// <summary>External JWKS store holding one snapshot whose first read waits for release.</summary>
file sealed class SnapshotExternalCache(string snapshot) : IJwksExternalCache
{
    private int _reads;

    public TaskCompletionSource ReadStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TaskCompletionSource ReleaseRead { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public async Task<string?> GetAsync(string key, CancellationToken ct = default)
    {
        if (Interlocked.Increment(ref _reads) == 1)
        {
            ReadStarted.SetResult();
            await ReleaseRead.Task;
        }
        return snapshot;
    }

    public Task SetAsync(string key, string value, TimeSpan ttl, CancellationToken ct = default) => Task.CompletedTask;
}

/// <summary>External JWKS store whose single snapshot can be expired by the test.</summary>
file sealed class ExpiringExternalCache(string snapshot) : IJwksExternalCache
{
    private string? _snapshot = snapshot;
    private int _reads;

    public int Reads => Volatile.Read(ref _reads);

    public void Expire() => Volatile.Write(ref _snapshot, null);

    public Task<string?> GetAsync(string key, CancellationToken ct = default)
    {
        Interlocked.Increment(ref _reads);
        return Task.FromResult(Volatile.Read(ref _snapshot));
    }

    // Origin writes are not read back, so a later read never sees the origin set.
    public Task SetAsync(string key, string value, TimeSpan ttl, CancellationToken ct = default) => Task.CompletedTask;
}

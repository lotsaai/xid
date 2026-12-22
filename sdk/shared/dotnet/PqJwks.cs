using Org.BouncyCastle.Crypto.Parameters;

namespace Xid.Pq;

internal sealed class PqJwks : IDisposable
{
    private const int MaxBytes = 1 << 20;
    // Bounds the JWKS request when an injected HttpClient has no timeout.
    private static readonly TimeSpan FallbackTimeout = TimeSpan.FromSeconds(10);
    private readonly Uri _uri;
    private readonly TimeSpan _ttl;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    // Serializes refreshes only; cache hits never wait on it.
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Func<CancellationToken, Task<string?>>? _readExternal;
    private readonly Func<string, CancellationToken, Task>? _writeExternal;
    // Keys and fetch time are published together as one immutable snapshot.
    private KeySet? _keySet;
    private long _missUntil;
    // Completed origin refresh attempts, successful or not.
    private long _refreshes;
    // Error of the last completed refresh, cleared by a successful one.
    private Exception? _failure;

    private sealed record KeySet(Dictionary<string, MLDsaPublicKeyParameters> Keys, long FetchedAt);

    internal PqJwks(string uri, TimeSpan? ttl, HttpClient? http,
        Func<CancellationToken, Task<string?>>? readExternal = null,
        Func<string, CancellationToken, Task>? writeExternal = null)
    {
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed) || parsed.Scheme != Uri.UriSchemeHttps
            || string.IsNullOrEmpty(parsed.Host) || parsed.UserInfo.Length != 0 || parsed.Fragment.Length != 0)
            throw new ArgumentException("JWKS requires a trusted HTTPS URL.", nameof(uri));
        _uri = parsed;
        _ttl = ttl ?? TimeSpan.FromHours(1);
        _ownsHttp = http is null;
        _http = http ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
        { Timeout = TimeSpan.FromSeconds(10) };
        _readExternal = readExternal;
        _writeExternal = writeExternal;
    }

    internal async Task<MLDsaPublicKeyParameters> GetAsync(string kid, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        long seen = Interlocked.Read(ref _refreshes);
        // Only a fresh hit bypasses the refresh gate: a miss may be answered by a running refresh.
        if (Hit(kid) is { } hit) return hit;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (Hit(kid) is { } current) return current;
            long now = Environment.TickCount64;
            // A refresh finished while this lookup waited and did not produce the key, or the
            // warm-miss interval is running: share that outcome instead of fetching again.
            if (Interlocked.Read(ref _refreshes) != seen
                || (IsFresh(Volatile.Read(ref _keySet), now) && now < Interlocked.Read(ref _missUntil)))
                throw MissError();
            return await RefreshAsync(kid, ct).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    /// <summary>Returns a fresh cached key, or null.</summary>
    private MLDsaPublicKeyParameters? Hit(string kid)
    {
        var keySet = Volatile.Read(ref _keySet);
        return IsFresh(keySet, Environment.TickCount64) && keySet!.Keys.TryGetValue(kid, out var key) ? key : null;
    }

    // A failed refresh is not evidence that the kid is unknown.
    private Exception MissError() => Volatile.Read(ref _failure) is { } failure
        ? new InvalidOperationException("JWKS refresh failed.", failure)
        : new PqVerificationException("Unknown signing key.");

    private bool IsFresh(KeySet? keySet, long now) =>
        keySet is not null && now - keySet.FetchedAt < _ttl.TotalMilliseconds;

    private void Publish(Dictionary<string, MLDsaPublicKeyParameters> keys, long fetchedAt) =>
        Volatile.Write(ref _keySet, new KeySet(keys, fetchedAt));

    private async Task<MLDsaPublicKeyParameters> RefreshAsync(string kid, CancellationToken ct)
    {
        Dictionary<string, MLDsaPublicKeyParameters> fresh;
        long fetchedAt;
        bool stale = !IsFresh(Volatile.Read(ref _keySet), Environment.TickCount64);
        try
        {
            // External snapshots must not prevent an origin refresh for a rotated key, so a
            // snapshot hit is not a finished refresh that waiting lookups share. It is not
            // published either: the store enforces its TTL, and a local copy would outlive it.
            string? snapshot = stale && _readExternal is not null
                ? await _readExternal(ct).ConfigureAwait(false) : null;
            if (snapshot is not null && snapshot.Length <= MaxBytes)
            {
                var cached = PqJwt.ReadKeys(snapshot);
                if (cached.TryGetValue(kid, out var key)) return key;
            }
            string raw = await FetchAsync(ct).ConfigureAwait(false);
            fresh = PqJwt.ReadKeys(raw);
            // The TTL runs from the fetch, so a slow store write does not extend it.
            fetchedAt = Environment.TickCount64;
            if (_writeExternal is not null) await _writeExternal(raw, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw; // The caller gave up; the next lookup retries.
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _failure, ex);
            // The warm-miss interval starts when the attempt ends, so it never rejects a lookup
            // that the refresh in flight could still answer.
            if (!stale) Interlocked.Exchange(ref _missUntil, Environment.TickCount64 + 5000);
            Interlocked.Increment(ref _refreshes);
            // A structurally invalid JWKS, such as a duplicate kid, is a load error, not an invalid token.
            if (ex is PqVerificationException) throw MissError();
            throw;
        }
        Volatile.Write(ref _failure, null);
        Publish(fresh, fetchedAt);
        Interlocked.Increment(ref _refreshes);
        if (!stale) Interlocked.Exchange(ref _missUntil, Environment.TickCount64 + 5000);
        if (fresh.TryGetValue(kid, out var selected)) return selected;
        Interlocked.Exchange(ref _missUntil, Environment.TickCount64 + 5000);
        throw new PqVerificationException("Unknown signing key.");
    }

    private async Task<string> FetchAsync(CancellationToken ct)
    {
        // HttpClient.Timeout stops at the response headers under ResponseHeadersRead; bound the
        // streamed body by the same timeout.
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(_http.Timeout == Timeout.InfiniteTimeSpan ? FallbackTimeout : _http.Timeout);
        try
        {
            using var response = await _http.GetAsync(_uri, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                .ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            if (response.RequestMessage?.RequestUri is Uri actual && actual != _uri)
                throw new PqVerificationException("JWKS redirect rejected.");
            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int count;
            while ((count = await stream.ReadAsync(chunk.AsMemory(), timeout.Token).ConfigureAwait(false)) != 0)
            {
                if (buffer.Length + count > MaxBytes)
                    throw new PqVerificationException("JWKS exceeds size limit.");
                buffer.Write(chunk, 0, count);
            }
            return new System.Text.UTF8Encoding(false, true).GetString(buffer.ToArray());
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("JWKS request timed out.", ex);
        }
    }

    internal void Invalidate() => Volatile.Write(ref _keySet, null);

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
        _gate.Dispose();
    }
}

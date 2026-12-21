using Org.BouncyCastle.Crypto.Parameters;

namespace Xid.Pq;

internal sealed class PqJwks : IDisposable
{
    private const int MaxBytes = 1 << 20;
    private readonly Uri _uri;
    private readonly TimeSpan _ttl;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Func<CancellationToken, Task<string?>>? _readExternal;
    private readonly Func<string, CancellationToken, Task>? _writeExternal;
    private Dictionary<string, MLDsaPublicKeyParameters> _keys = new(StringComparer.Ordinal);
    private long _fetchedAt = long.MinValue;
    private long _missUntil;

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
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            long now = Environment.TickCount64;
            long fetched = Interlocked.Read(ref _fetchedAt);
            bool stale = fetched == long.MinValue || now - fetched >= _ttl.TotalMilliseconds;
            if (!stale && _keys.TryGetValue(kid, out var current)) return current;
            if (!stale && now < _missUntil) throw new PqVerificationException("Unknown signing key.");

            // External snapshots must not prevent an origin refresh for a rotated key.
            string? snapshot = stale && _readExternal is not null
                ? await _readExternal(ct).ConfigureAwait(false) : null;
            if (snapshot is not null && snapshot.Length <= MaxBytes)
            {
                var cached = PqJwt.ReadKeys(snapshot);
                if (cached.TryGetValue(kid, out var key))
                {
                    _keys = cached;
                    Interlocked.Exchange(ref _fetchedAt, Environment.TickCount64);
                    return key;
                }
            }
            if (!stale) _missUntil = now + 5000;
            using var response = await _http.GetAsync(_uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            if (response.RequestMessage?.RequestUri is Uri actual && actual != _uri)
                throw new PqVerificationException("JWKS redirect rejected.");
            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int count;
            while ((count = await stream.ReadAsync(chunk.AsMemory(), ct).ConfigureAwait(false)) != 0)
            {
                if (buffer.Length + count > MaxBytes)
                    throw new PqVerificationException("JWKS exceeds size limit.");
                buffer.Write(chunk, 0, count);
            }
            string raw = new System.Text.UTF8Encoding(false, true).GetString(buffer.ToArray());
            var fresh = PqJwt.ReadKeys(raw);
            if (_writeExternal is not null) await _writeExternal(raw, ct).ConfigureAwait(false);
            _keys = fresh;
            Interlocked.Exchange(ref _fetchedAt, Environment.TickCount64);
            if (fresh.TryGetValue(kid, out var selected)) return selected;
            _missUntil = Environment.TickCount64 + 5000;
            throw new PqVerificationException("Unknown signing key.");
        }
        finally { _gate.Release(); }
    }

    internal void Invalidate() => Interlocked.Exchange(ref _fetchedAt, long.MinValue);

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
        _gate.Dispose();
    }
}

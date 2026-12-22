using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Crypto.Parameters;
using Xid.Pq;

namespace Xid;

/// <summary>Cache for public keys from a trusted XID HTTPS JWKS.</summary>
public sealed class JwksCache : IDisposable
{
    private readonly PqJwks _cache;
    private readonly ILogger<JwksCache>? _logger;

    /// <summary>Create a JWKS cache. Injected HTTP clients must disable redirects.</summary>
    public JwksCache(string jwksUri, TimeSpan? ttl = null, HttpClient? httpClient = null,
        ILogger<JwksCache>? logger = null, IJwksExternalCache? externalCache = null,
        string? externalCacheKey = null)
    {
        _logger = logger;
        string key = externalCacheKey ?? jwksUri;
        _cache = new PqJwks(jwksUri, ttl, httpClient,
            externalCache is null ? null : ct => externalCache.GetAsync(key, ct),
            externalCache is null ? null : (value, ct) => externalCache.SetAsync(key, value, ttl ?? TimeSpan.FromHours(1), ct));
    }

    /// <summary>Get the public ML-DSA-65 key matching the exact key ID.</summary>
    public async Task<MLDsaPublicKeyParameters> GetKeyAsync(string kid, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kid);
        try { return await _cache.GetAsync(kid, ct).ConfigureAwait(false); }
        catch (PqVerificationException ex) { throw new TokenVerificationException(ex.Message, ex); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogWarning("Failed to load trusted JWKS ({ErrorType}).", ex.GetType().Name);
            throw new JwksException("Unable to load trusted JWKS.", ex);
        }
    }

    /// <summary>Force a cache refresh before use.</summary>
    public void Invalidate() => _cache.Invalidate();

    /// <inheritdoc />
    public void Dispose() => _cache.Dispose();
}

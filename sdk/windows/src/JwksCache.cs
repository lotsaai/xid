using Org.BouncyCastle.Crypto.Parameters;
using Xid.Pq;

namespace Xid.Windows;

internal sealed class JwksCache : IDisposable
{
    private readonly PqJwks _cache;

    internal JwksCache(string jwksUri, TimeSpan? ttl = null, HttpClient? httpClient = null) =>
        _cache = new PqJwks(jwksUri, ttl, httpClient);

    internal async Task<MLDsaPublicKeyParameters> GetKeyAsync(string kid, CancellationToken ct = default)
    {
        try { return await _cache.GetAsync(kid, ct).ConfigureAwait(false); }
        catch (PqVerificationException ex) { throw new TokenVerificationException(ex.Message, ex); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new JwksException("Unable to load trusted JWKS.", ex);
        }
    }

    internal void Invalidate() => _cache.Invalidate();

    public void Dispose() => _cache.Dispose();
}

using System.Text.Json;
using Xid.Pq;

namespace Xid.Windows;

internal static class IdTokenVerifier
{
    internal static async Task<IdTokenClaims> VerifyAsync(string idToken, JwksCache jwksCache,
        string expectedIssuer, string expectedAudience, string? expectedNonce,
        CancellationToken ct = default, string? expectedTenant = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(idToken);
        try
        {
            var claims = await PqJwt.VerifyAsync(idToken, true, jwksCache.GetKeyAsync, ct).ConfigureAwait(false);
            PqJwt.ValidateClaims(claims, expectedIssuer, expectedAudience, expectedTenant,
                TimeSpan.FromMinutes(5), true, expectedNonce);
            return new IdTokenClaims
            {
                Sub = PqJwt.Required(claims, "sub"),
                Email = PqJwt.Text(claims, "email"),
                EmailVerified = claims.TryGetValue("email_verified", out var emailVerified)
                    && emailVerified.ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? emailVerified.GetBoolean() : null,
                Name = PqJwt.Text(claims, "name"),
                Picture = PqJwt.Text(claims, "picture"),
                Exp = PqJwt.Date(claims, "exp"),
                Iss = PqJwt.Required(claims, "iss"),
            };
        }
        catch (PqVerificationException ex) { throw new TokenVerificationException(ex.Message, ex); }
        catch (JsonException ex) { throw new TokenVerificationException("Malformed ID token JSON.", ex); }
    }
}

using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Xid.Pq;

internal sealed class PqVerificationException(string message) : Exception(message);

internal static class PqJwt
{
    private const string Algorithm = "ML-DSA-65";
    private static readonly MLDsaParameters Parameters = MLDsaParameters.ml_dsa_65;

    internal static byte[] Decode(string text)
    {
        if (text.Length == 0 || text.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
            throw new PqVerificationException("Invalid base64url segment.");
        byte[] data;
        try
        {
            data = Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/')
                .PadRight((text.Length + 3) & ~3, '='));
        }
        catch (FormatException)
        {
            throw new PqVerificationException("Invalid base64url segment.");
        }
        if (Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_') != text)
            throw new PqVerificationException("Noncanonical base64url segment.");
        return data;
    }

    internal static Dictionary<string, JsonElement> Object(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new PqVerificationException("Expected JSON object.");
        var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
            if (!fields.TryAdd(property.Name, property.Value))
                throw new PqVerificationException("Duplicate JSON member.");
        return fields;
    }

    internal static string? Text(IReadOnlyDictionary<string, JsonElement> fields, string key) =>
        fields.TryGetValue(key, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() : null;

    internal static string Required(IReadOnlyDictionary<string, JsonElement> fields, string key) =>
        Text(fields, key) is string value && !string.IsNullOrWhiteSpace(value)
            ? value : throw new PqVerificationException($"Missing or invalid {key}.");

    internal static long Date(IReadOnlyDictionary<string, JsonElement> fields, string key) =>
        fields.TryGetValue(key, out var value) && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt64(out long seconds) && seconds is >= -62135596800 and <= 253402300799
            ? seconds : throw new PqVerificationException($"Missing or invalid {key}.");

    internal static async Task<Dictionary<string, JsonElement>> VerifyAsync(string token, bool idToken,
        Func<string, CancellationToken, Task<MLDsaPublicKeyParameters>> findKey, CancellationToken ct)
    {
        string[] parts = token.Split('.', 4);
        if (parts.Length != 3) throw new PqVerificationException("Invalid compact JWT.");
        using var headerDocument = JsonDocument.Parse(Decode(parts[0]));
        var header = Object(headerDocument.RootElement);
        if (Text(header, "alg") != Algorithm)
            throw new PqVerificationException("Unsupported JWT algorithm; expected ML-DSA-65.");
        string kid = Required(header, "kid");
        string? typ = Text(header, "typ");
        if (header.Count != 3 || (idToken ? typ != "JWT" : typ is not ("at+jwt" or "application/at+jwt")))
            throw new PqVerificationException("Invalid token type or protected header.");
        byte[] payload = Decode(parts[1]);
        byte[] signature = Decode(parts[2]);
        if (signature.Length != 3309) throw new PqVerificationException("Invalid ML-DSA-65 signature size.");
        var key = await findKey(kid, ct).ConfigureAwait(false);
        var signer = new MLDsaSigner(Parameters, false);
        signer.Init(false, key);
        byte[] input = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        signer.BlockUpdate(input, 0, input.Length);
        if (!signer.VerifySignature(signature)) throw new PqVerificationException("Invalid ML-DSA-65 signature.");
        using var document = JsonDocument.Parse(payload);
        return Object(document.RootElement).ToDictionary(p => p.Key, p => p.Value.Clone(), StringComparer.Ordinal);
    }

    internal static void ValidateClaims(IReadOnlyDictionary<string, JsonElement> claims, string issuer,
        string? audience, string? tenant, TimeSpan skew, bool idToken, string? nonce = null)
    {
        Required(claims, "sub");
        if (Required(claims, "iss") != issuer) throw new PqVerificationException("Invalid token issuer.");
        var signedTenant = Required(claims, "tenant_id");
        if (tenant is not null && signedTenant != tenant) throw new PqVerificationException("Invalid token tenant.");
        if (string.IsNullOrWhiteSpace(audience) || !claims.TryGetValue("aud", out var aud))
            throw new PqVerificationException("A resource or client audience is required.");
        var audiences = aud.ValueKind switch
        {
            JsonValueKind.String => new[] { aud.GetString() },
            JsonValueKind.Array => aud.EnumerateArray()
                .Select(v => v.ValueKind == JsonValueKind.String ? v.GetString() : null).ToArray(),
            _ => Array.Empty<string?>(),
        };
        if (audiences.Any(string.IsNullOrWhiteSpace) || !audiences.Contains(audience, StringComparer.Ordinal))
            throw new PqVerificationException("Invalid token audience.");
        if (idToken)
        {
            if ((audiences.Length > 1 || claims.ContainsKey("azp")) && Text(claims, "azp") != audience)
                throw new PqVerificationException("Invalid ID token authorized party.");
            if (nonce is not null && (string.IsNullOrWhiteSpace(nonce) || Text(claims, "nonce") != nonce))
                throw new PqVerificationException("ID token nonce mismatch.");
        }
        else if (claims.ContainsKey("cnf"))
        {
            throw new PqVerificationException("Sender-constrained tokens require proof of possession.");
        }
        long iat = Date(claims, "iat");
        long exp = Date(claims, "exp");
        long nbf = idToken && !claims.ContainsKey("nbf") ? iat : Date(claims, "nbf");
        long start = Math.Max(iat, nbf);
        double now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000d;
        if (exp <= start) throw new PqVerificationException("Invalid token lifetime.");
        if (exp <= now - skew.TotalSeconds) throw new PqVerificationException("Token expired.");
        if (start > now + skew.TotalSeconds) throw new PqVerificationException("Token not yet valid.");
    }

    internal static Dictionary<string, MLDsaPublicKeyParameters> ReadKeys(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = Object(document.RootElement);
        if (!root.TryGetValue("keys", out var keys) || keys.ValueKind != JsonValueKind.Array)
            throw new PqVerificationException("Invalid JWKS keys array.");
        var result = new Dictionary<string, MLDsaPublicKeyParameters>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in keys.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object) continue;
            var jwk = Object(entry);
            string? kid = Text(jwk, "kid");
            if (string.IsNullOrWhiteSpace(kid)) continue;
            if (!seen.Add(kid)) throw new PqVerificationException("Duplicate JWKS key identifier.");
            if (Text(jwk, "kty") != "AKP" || Text(jwk, "alg") != Algorithm || jwk.ContainsKey("priv") || jwk.ContainsKey("d")
                || (jwk.ContainsKey("use") && Text(jwk, "use") != "sig")
                || (jwk.TryGetValue("key_ops", out var ops) && (ops.ValueKind != JsonValueKind.Array || ops.GetArrayLength() != 1
                    || ops[0].ValueKind != JsonValueKind.String || ops[0].GetString() != "verify"))) continue;
            string? encoded = Text(jwk, "pub");
            if (encoded is null || encoded.Length != 2603) continue;
            byte[] raw;
            try { raw = Decode(encoded); }
            catch (PqVerificationException) { continue; }
            if (raw.Length == 1952) result.Add(kid, MLDsaPublicKeyParameters.FromEncoding(Parameters, raw));
        }
        return result;
    }
}

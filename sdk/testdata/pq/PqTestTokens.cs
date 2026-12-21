using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Xid.TestData;

internal static class PqTestTokens
{
    internal const string Algorithm = "ML-DSA-65";
    internal static MLDsaPrivateKeyParameters Generate() =>
        MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65,
            System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

    internal static string Jwks(MLDsaPrivateKeyParameters key, string kid) => JsonSerializer.Serialize(new
    {
        keys = new[] { new { kty = "AKP", kid, alg = Algorithm, use = "sig", pub = Encode(key.GetPublicKey().GetEncoded()) } },
    });

    internal static string Sign(MLDsaPrivateKeyParameters key, string kid, string typ, object claims)
    {
        string compact = Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = Algorithm, kid, typ }))
            + "." + Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, false);
        signer.Init(true, key);
        byte[] data = Encoding.ASCII.GetBytes(compact);
        signer.BlockUpdate(data, 0, data.Length);
        return compact + "." + Encode(signer.GenerateSignature());
    }

    private static string Encode(byte[] value) => Convert.ToBase64String(value)
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

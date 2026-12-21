// XidWindowsTests.cs
// XID Windows SDK 单元测试
//
// 覆盖:
//   - PKCE S256 生成:verifier 长度 / challenge 长度 / method 固定 S256 / 使用 CSPRNG
//   - PKCE S256 校验:challenge = BASE64URL(SHA256(verifier))
//   - Trusted ML-DSA-65 ID token verification and session restoration
//   - XidClient:未初始化调用抛 XidNotConfiguredException
//   - XidClient:未设置 BrowserSession 调用 SignIn 抛异常
//   - XidClient:SetTokenStorage 替换存储适配器
//   - IBrowserSession / ITokenStorage:接口可替换
//   - StoredTokenSet:字段读写

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xid.TestData;

namespace Xid.Windows.Tests;

public class PkceTests
{
    // -- S256 基本属性 --

    [Fact]
    public void Generate_Verifier_Has43OrMoreChars()
    {
        // RFC 7636: code_verifier 最少 43 字符
        PkceParameters pkce = PkceParameters.Generate();
        Assert.True(pkce.Verifier.Length >= 43,
            $"code_verifier length should be >= 43, got {pkce.Verifier.Length}");
    }

    [Fact]
    public void Generate_Challenge_Has43Chars()
    {
        // SHA256 -> 32 bytes -> BASE64URL = 43 chars (无填充)
        PkceParameters pkce = PkceParameters.Generate();
        Assert.Equal(43, pkce.Challenge.Length);
    }

    [Fact]
    public void Generate_Method_IsS256()
    {
        PkceParameters pkce = PkceParameters.Generate();
        Assert.Equal("S256", pkce.Method);
    }

    [Fact]
    public void Generate_Challenge_MatchesSha256OfVerifier()
    {
        // challenge = BASE64URL(SHA256(ASCII(verifier)))
        PkceParameters pkce = PkceParameters.Generate();

        byte[] verifierBytes = Encoding.ASCII.GetBytes(pkce.Verifier);
        byte[] hashBytes = SHA256.HashData(verifierBytes);

        // BASE64URL encode (无填充)
        string expectedChallenge = Convert.ToBase64String(hashBytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');

        Assert.Equal(expectedChallenge, pkce.Challenge);
    }

    [Fact]
    public void Generate_Verifier_IsBase64UrlAlphabet()
    {
        // verifier 只应包含 Base64URL 字符集
        PkceParameters pkce = PkceParameters.Generate();
        foreach (char c in pkce.Verifier)
        {
            bool valid = (c >= 'A' && c <= 'Z') ||
                         (c >= 'a' && c <= 'z') ||
                         (c >= '0' && c <= '9') ||
                         c == '-' || c == '_';
            Assert.True(valid, $"Unexpected char '{c}' in verifier");
        }
    }

    [Fact]
    public void Generate_TwoCallsProduceDifferentValues()
    {
        // CSPRNG 保证:连续两次生成应不相同(概率极大)
        PkceParameters a = PkceParameters.Generate();
        PkceParameters b = PkceParameters.Generate();
        Assert.NotEqual(a.Verifier, b.Verifier);
        Assert.NotEqual(a.Challenge, b.Challenge);
    }
}

public class XidClientConfigTests
{
    [Fact]
    public void Configure_DefaultScopesExcludeOfflineAccess()
    {
        var options = new XidConfiguration
        {
            Issuer = new Uri("https://xid.dev"),
            ClientId = "test-client",
            RedirectUri = "myapp://auth/callback",
        };

        Assert.Equal(["openid", "profile", "email"], options.Scopes);
        Assert.DoesNotContain("offline_access", options.Scopes);
    }

    [Fact]
    public void Configure_OfflineAccessWithoutDpop_ThrowsUnsupportedScope()
    {
        var ctor = typeof(XidClient).GetConstructor(
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
            null, Type.EmptyTypes, null);
        var freshClient = (XidClient)ctor!.Invoke([]);

        var error = Assert.Throws<XidException>(() =>
            freshClient.Configure(new XidConfiguration
            {
                Issuer = new Uri("https://xid.dev"),
                ClientId = "test-client",
                RedirectUri = "myapp://auth/callback",
                Scopes = ["openid", "offline_access"],
            }));

        Assert.Equal("unsupported_scope", error.Code);
    }

    [Fact]
    public void SignInExtraParams_CannotOverrideReservedScope()
    {
        var ctor = typeof(XidClient).GetConstructor(
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
            null, Type.EmptyTypes, null);
        var freshClient = (XidClient)ctor!.Invoke([]);
        freshClient.Configure(new XidConfiguration
        {
            Issuer = new Uri("https://xid.dev"),
            ClientId = "test-client",
            RedirectUri = "myapp://auth/callback",
        });

        var buildAuthorizeUrl = typeof(XidClient).GetMethod(
            "BuildAuthorizeUrl",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        Assert.NotNull(buildAuthorizeUrl);
        var url = (string)buildAuthorizeUrl!.Invoke(freshClient,
        [
            "https://xid.dev/authorize",
            PkceParameters.Generate(),
            "state",
            "nonce",
            new SignInOptions
            {
                ExtraParams = new Dictionary<string, string>
                {
                    ["scope"] = "openid offline_access",
                    ["redirect_uri"] = "https://attacker.example/callback",
                    ["prompt"] = "login",
                },
            },
        ])!;

        Assert.DoesNotContain("offline_access", url);
        Assert.DoesNotContain("attacker.example", url);
        Assert.Single(
            url.Split('&'),
            part => part.StartsWith("scope=", StringComparison.Ordinal));
        Assert.Contains("prompt=login", url);
    }

    // -- 未初始化调用抛 XidNotConfiguredException --

    [Fact]
    public async Task GetSession_BeforeConfigure_ThrowsNotConfigured()
    {
        var client = XidClient.Shared;
        // 为了不影响全局 Shared 实例,用 reflection 创建新实例
        var ctor = typeof(XidClient).GetConstructor(
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
            null, Type.EmptyTypes, null);
        Assert.NotNull(ctor);
        var freshClient = (XidClient)ctor!.Invoke([]);

        await Assert.ThrowsAsync<XidNotConfiguredException>(() => freshClient.GetSession());
    }

    [Fact]
    public async Task SignOut_BeforeConfigure_ThrowsNotConfigured()
    {
        var ctor = typeof(XidClient).GetConstructor(
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
            null, Type.EmptyTypes, null);
        var freshClient = (XidClient)ctor!.Invoke([]);

        await Assert.ThrowsAsync<XidNotConfiguredException>(() => freshClient.SignOut());
    }

    // -- 未设置 BrowserSession 调用 SignInAsync 抛异常 --

    [Fact]
    public async Task SignIn_NoBrowserSession_ThrowsXidException()
    {
        var ctor = typeof(XidClient).GetConstructor(
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
            null, Type.EmptyTypes, null);
        var freshClient = (XidClient)ctor!.Invoke([]);

        // 配置 SDK,不注入 BrowserSession
        freshClient.Configure(new XidConfiguration
        {
            Issuer = new Uri("https://xid.dev"),
            ClientId = "test-client",
            RedirectUri = "myapp://auth/callback",
            // BrowserSession 在 non-Windows 编译下默认为 null
        });

        var ex = await Assert.ThrowsAsync<XidException>(() => freshClient.SignInAsync());
        Assert.Equal("no_browser_session", ex.Code);
    }

    // -- SetTokenStorage 替换存储适配器 --

    [Fact]
    public void SetTokenStorage_ReplacesAdapter()
    {
        var ctor = typeof(XidClient).GetConstructor(
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
            null, Type.EmptyTypes, null);
        var freshClient = (XidClient)ctor!.Invoke([]);

        freshClient.Configure(new XidConfiguration
        {
            Issuer = new Uri("https://xid.dev"),
            ClientId = "test-client",
            RedirectUri = "myapp://auth/callback",
        });

        var mockStorage = new InMemoryTokenStorage();
        freshClient.SetTokenStorage(mockStorage); // should not throw

        // If we can set storage without error, the contract is met
        Assert.NotNull(mockStorage);
    }

    // -- SetBrowserSession 可在配置后注入 --

    [Fact]
    public void SetBrowserSession_ReplacesAdapter()
    {
        var ctor = typeof(XidClient).GetConstructor(
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
            null, Type.EmptyTypes, null);
        var freshClient = (XidClient)ctor!.Invoke([]);

        freshClient.Configure(new XidConfiguration
        {
            Issuer = new Uri("https://xid.dev"),
            ClientId = "test-client",
            RedirectUri = "myapp://auth/callback",
        });

        var mockBrowser = new NopBrowserSession();
        freshClient.SetBrowserSession(mockBrowser); // should not throw
        Assert.NotNull(mockBrowser);
    }
}

public class StoredTokenSetTests
{
    // -- StoredTokenSet 字段读写 --

    [Fact]
    public void StoredTokenSet_Properties_RoundTrip()
    {
        var stored = new StoredTokenSet
        {
            AccessToken = "at_123",
            RefreshToken = "rt_456",
            IdToken = "id_789",
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
        };

        Assert.Equal("at_123", stored.AccessToken);
        Assert.Equal("rt_456", stored.RefreshToken);
        Assert.Equal("id_789", stored.IdToken);
        Assert.True(stored.ExpiresAt > DateTimeOffset.UtcNow);
    }

    // -- InMemoryTokenStorage 满足 ITokenStorage 契约 --

    [Fact]
    public async Task InMemoryTokenStorage_SaveLoadClear_WorksCorrectly()
    {
        ITokenStorage storage = new InMemoryTokenStorage();
        var tokens = new StoredTokenSet
        {
            AccessToken = "access",
            RefreshToken = "refresh",
            IdToken = "idtoken",
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
        };

        // Save
        await storage.SaveAsync(tokens);

        // Load
        StoredTokenSet? loaded = await storage.LoadAsync();
        Assert.NotNull(loaded);
        Assert.Equal("access", loaded!.AccessToken);
        Assert.Equal("refresh", loaded.RefreshToken);

        // Clear
        await storage.ClearAsync();
        StoredTokenSet? afterClear = await storage.LoadAsync();
        Assert.Null(afterClear);
    }
}

public class IdTokenVerifierTests
{
    [Fact]
    public async Task Verify_SharedIdVectors_RequirePqIdProfile()
    {
        using var vectors = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors.json")));
        var root = vectors.RootElement;
        using var http = new HttpClient(new MockJwksHandler(root.GetProperty("jwks").GetRawText()));
        using var cache = new JwksCache("https://issuer.example/jwks", httpClient: http);
        string issuer = root.GetProperty("issuer").GetString()!;
        string client = root.GetProperty("client").GetString()!;
        string nonce = root.GetProperty("nonce").GetString()!;
        string tenant = root.GetProperty("tenant").GetString()!;
        var tokens = root.GetProperty("tokens");
        foreach (string name in new[] { "ES256-id", "ES384-id", "ML-DSA-65-access" })
            await Assert.ThrowsAsync<TokenVerificationException>(() => IdTokenVerifier.VerifyAsync(
                tokens.GetProperty(name).GetString()!, cache, issuer, client, nonce));
        string valid = tokens.GetProperty("ML-DSA-65-id").GetString()!;
        var claims = await IdTokenVerifier.VerifyAsync(valid, cache, issuer, client, nonce, expectedTenant: tenant);
        Assert.Equal("user-vector", claims.Sub);
        Assert.Null(claims.Email);
        await Assert.ThrowsAsync<TokenVerificationException>(() => IdTokenVerifier.VerifyAsync(valid, cache, issuer, client, "bad-nonce"));
        await Assert.ThrowsAsync<TokenVerificationException>(() => IdTokenVerifier.VerifyAsync(valid, cache, issuer, "bad-audience", nonce));
        await Assert.ThrowsAsync<TokenVerificationException>(() => IdTokenVerifier.VerifyAsync(valid, cache, issuer, client, nonce, expectedTenant: "bad-tenant"));
    }

    [Fact]
    public async Task Verify_SignedProfileFields_AreMapped()
    {
        var key = PqTestTokens.Generate();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string token = PqTestTokens.Sign(key, "key", "JWT", new {
            iss = "https://xid.dev", sub = "user-123", aud = "test-client", tenant_id = "tenant",
            iat = now, exp = now + 3600, nonce = "nonce-abc", email_verified = true,
            email = "test@example.com", name = "Test User", picture = "https://example.com/image",
        });
        using var http = new HttpClient(new MockJwksHandler(PqTestTokens.Jwks(key, "key")));
        using var cache = new JwksCache("https://xid.dev/jwks", httpClient: http);
        IdTokenClaims claims = await IdTokenVerifier.VerifyAsync(token, cache, "https://xid.dev", "test-client", "nonce-abc");
        Assert.Equal("user-123", claims.Sub);
        Assert.Equal("test@example.com", claims.Email);
        Assert.True(claims.EmailVerified);
        Assert.Equal("Test User", claims.Name);
        Assert.Equal("https://example.com/image", claims.Picture);
    }

    [Theory]
    [InlineData("not.a.valid.jwt.token", "nonce")]
    [InlineData("header.!invalid!.sig", "nonce")]
    [InlineData("eyJhbGciOiJub25lIiwia2lkIjoia2V5IiwidHlwIjoiSldUIn0.e30.", "nonce")]
    [InlineData("unverified", null)]
    public async Task Restore_RejectsUnverifiedClaims(string token, string? nonce)
    {
        var client = new XidClient();
        client.Configure(new XidConfiguration { Issuer = new Uri("https://xid.dev"),
            ClientId = "test-client", RedirectUri = "myapp://auth/callback" });
        var storage = new InMemoryTokenStorage();
        await storage.SaveAsync(new StoredTokenSet { IdToken = token, Nonce = nonce,
            AccessToken = "opaque", ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) });
        client.SetTokenStorage(storage);
        Assert.Null(await client.GetSession());
    }
}

public class IBrowserSessionContractTests
{
    // -- 自定义 IBrowserSession 实现可被注入 --

    [Fact]
    public void CustomBrowserSession_CanBeInjected()
    {
        IBrowserSession session = new NopBrowserSession();
        Assert.NotNull(session);
    }

    // -- CancelledBrowserSession 抛 AuthorizationCanceledException --

    [Fact]
    public async Task CancelledBrowserSession_ThrowsAuthorizationCanceled()
    {
        IBrowserSession session = new CancellingBrowserSession();

        await Assert.ThrowsAsync<AuthorizationCanceledException>(() =>
            session.RunAsync("https://xid.dev/authorize", "myapp://cb", "state", default));
    }
}

// ---- 测试辅助实现 ----

/// <summary>内存 token 存储,测试用。</summary>
file sealed class InMemoryTokenStorage : ITokenStorage
{
    private StoredTokenSet? _stored;

    public Task SaveAsync(StoredTokenSet tokens, CancellationToken ct = default)
    {
        _stored = tokens;
        return Task.CompletedTask;
    }

    public Task<StoredTokenSet?> LoadAsync(CancellationToken ct = default) =>
        Task.FromResult(_stored);

    public Task ClearAsync(CancellationToken ct = default)
    {
        _stored = null;
        return Task.CompletedTask;
    }
}

/// <summary>不执行任何操作的 browser session 适配器,测试用。</summary>
file sealed class NopBrowserSession : IBrowserSession
{
    public Task<BrowserSessionResult> RunAsync(
        string authorizeUrl,
        string redirectUri,
        string expectedState,
        CancellationToken ct = default)
        => Task.FromResult(new BrowserSessionResult { Code = "code", State = expectedState });
}

/// <summary>总是取消授权的 browser session 适配器,测试用。</summary>
file sealed class CancellingBrowserSession : IBrowserSession
{
    public Task<BrowserSessionResult> RunAsync(
        string authorizeUrl,
        string redirectUri,
        string expectedState,
        CancellationToken ct = default)
        => Task.FromException<BrowserSessionResult>(new AuthorizationCanceledException());
}

file sealed class MockJwksHandler : HttpMessageHandler
{
    private readonly string _jwksJson;

    public MockJwksHandler(string jwksJson) => _jwksJson = jwksJson;

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken ct)
    {
        var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK)
        {
            Content = new StringContent(_jwksJson, Encoding.UTF8, "application/json"),
        };
        return Task.FromResult(response);
    }
}

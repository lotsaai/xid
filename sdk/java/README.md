# XID Java SDK

> Distribution: source only. XID publishes no packages to any registry; use this SDK from the XID repository as shown below.
> Run `mvn install` in `sdk/java`, then use the coordinate below from the local Maven repository.

> **Status: implemented (verified locally)**
> 本机 main() 自测全部 PASS(见 `docs/sdks/platform-matrix.md`)。
> 真实 IdP round-trip(L4)尚未验证,生产使用前必须完整测试,见下方"后续增强"。

XID 身份平台 Java 服务端 SDK。Maven 构建，Java 17 bytecode.

JWT verification requires JCA `KeyFactory` and `Signature` support for `ML-DSA-65`.
JDK 25 and Temurin 21.0.13.1 (with the provider backport) were tested locally.
Runtimes without these services fail closed for JWT verification; webhook and session exchange APIs are unchanged.

功能:

- Local XID access JWT verification with public RFC 9964 `AKP` `pub` keys. No classical fallback.
- 默认从 `Authorization: Bearer` 提取并验证 access token;应用自有 JWT cookie 必须显式配置 (non-browser callers only)
- Core opaque browser session -> short-lived JWT 显式 exchange
- webhook HMAC-SHA256 签名验证(svix 风格,5 分钟时间窗防重放)
- JWKS 内存缓存(默认 1h TTL,与 XID 服务端 KV 缓存对齐)

不包含:OAuth 授权流程(那是客户端 SDK 的职责)。

---

## 安装

先从源码 checkout 安装到本地 Maven repository:

```bash
cd sdk/java
mvn install
```

然后将本地 artifact 加入应用 `pom.xml`:

```xml
<dependency>
  <groupId>dev.xid</groupId>
  <artifactId>xid-sdk-java</artifactId>
  <version>0.1.0-alpha.0</version>
</dependency>
```

No third-party runtime dependencies. JWT verification needs a JDK whose provider exposes ML-DSA-65 `KeyFactory` and `Signature`; without one, verification fails closed. Run `bash compile.sh` from `sdk/java` with a JDK that provides ML-DSA-65 for offline tests.

---

## 最小用法示例

### 1. 初始化客户端(应用启动时,单例)

```java
import dev.xid.sdk.XidClient;
import dev.xid.sdk.XidClientOptions;

XidClient xid = XidClient.create(
    XidClientOptions.builder()
        .issuer("https://xid.dev")       // 自托管时改成你的 issuer
        .audience("https://api.example") // exact resource audience
        .webhookSecret("whsec_xxx")       // 来自 XID 控制台的 webhook secret
        .build()
);
```

默认不读取任何 cookie。只有显式设置
`.sessionCookieName(name)` 时才读取应用自己持有的 JWT cookie。
Browsers send the JWT as `Authorization: Bearer` or use the same-origin Core exchange. The cookie
option is compatibility input for non-browser callers that set the `Cookie` header themselves: an
ML-DSA-65 signature alone exceeds 4,096 bytes, so a browser cannot hold the JWT in a cookie.

`__Host-xid.rt.*` 是 opaque Core browser session,SDK 不会扫描或本地验证它。

### 2. 验证 access token

The verifier uses the configured issuer's HTTPS `/jwks` or an explicitly configured HTTPS `.jwksUri(...)` and never follows redirects. It requires an exact issuer, resource audience and `at+jwt` or `application/at+jwt`. `verifyToken` verifies the JWT, not sender proof. `authenticateRequest` rejects `cnf` tokens.

```java
import dev.xid.sdk.XidClaims;
import dev.xid.sdk.XidTokenException;
import dev.xid.sdk.XidJwksException;

try {
    XidClaims claims = xid.verifyToken(accessToken);
    String userId = claims.getSub();
    String scope  = claims.getScope();
} catch (XidTokenException e) {
    // e.getReason() 返回 EXPIRED / INVALID_ISSUER / INVALID_SIGNATURE 等
    response.sendError(401, "Unauthorized: " + e.getReason());
} catch (XidJwksException e) {
    // JWKS 拉取失败,通常是网络问题
    response.sendError(503, "Authentication service unavailable");
}
```

### 3. 从 HTTP 请求认证(Spring MVC 示例)

```java
import dev.xid.sdk.AuthResult;

// 方式 A: 直接传 header 值
String authHeader = request.getHeader("Authorization");
AuthResult result = xid.authenticateRequest(authHeader, null);

// 方式 B: 传 headers Map(Spring 示例)
Map<String, String> headers = Collections.list(request.getHeaderNames())
    .stream()
    .collect(Collectors.toMap(h -> h, request::getHeader));
AuthResult result = xid.authenticateRequest(headers);

if (result.isAuthenticated()) {
    String userId = result.getClaims().get().getSub();
    // 继续处理请求
} else {
    response.sendError(401);
}
```

### 4. 将 Core browser session 交换为 JWT

```java
String token = xid.exchangeSessionToken(
    request.getRequestURL().toString(),
    request.getHeader("Cookie"),
    "/v1/sessions/token"
);
```

SDK 强制 exact same-origin `POST /v1/sessions/token`,完整转发 `Cookie` header,不跟随
redirect,并且只接受 HTTP 200 与 exact `{"token":"..."}` response。特殊 HTTP runtime
可传入 `SessionTokenTransport`,安全校验仍由 SDK 执行。

### 5. 验证 webhook

```java
import dev.xid.sdk.XidWebhookException;

// rawBody 是 InputStream 读出的原始字节,签名验证必须在 body 被框架解析前进行
byte[] rawBody = request.getInputStream().readAllBytes();

Map<String, String> headers = Map.of(
    "svix-id",        request.getHeader("svix-id"),
    "svix-timestamp", request.getHeader("svix-timestamp"),
    "svix-signature", request.getHeader("svix-signature")
);

try {
    xid.verifyWebhook(headers, rawBody);
    // 签名验证通过,处理事件
} catch (XidWebhookException e) {
    response.sendError(400, "Invalid webhook: " + e.getReason());
}
```

---

## API

### XidClientOptions

| 方法                            | 默认值            | 说明                                        |
| ------------------------------- | ----------------- | ------------------------------------------- |
| `.issuer(String)`               | `https://xid.dev` | OIDC issuer,必须与 token iss claim 完全匹配 |
| `.audience(String)`             | null              | Exact resource audience, required for JWT verification |
| `.webhookSecret(String)`        | null              | webhook 密钥(whsec\_ 前缀或纯 base64)       |
| `.jwksCacheDuration(Duration)`  | 1 小时            | JWKS 内存缓存 TTL                           |
| `.jwksUri(String)`              | issuer + "/jwks"  | 自定义 JWKS 端点                            |
| `.connectTimeout(Duration)`     | 5 秒              | HTTP 连接超时                               |
| `.readTimeout(Duration)`        | 10 秒             | HTTP 读超时                                 |
| `.clockSkewTolerance(Duration)` | 30 秒             | exp/nbf 时钟偏差容忍量                      |
| `.sessionCookieName(String)`    | null              | 应用自有 JWT cookie;null 禁用 fallback; non-browser compatibility only |

### XidClient

| 方法                                                      | 说明                                                 |
| --------------------------------------------------------- | ---------------------------------------------------- |
| `verifyToken(String token)`                               | 验证 JWT access token,返回 XidClaims                 |
| `authenticateRequest(String authHeader, String cookie)`   | 从 header/cookie 提取并验证 token                    |
| `authenticateRequest(Map<String, String> headers)`        | 默认从 Bearer header 提取并验证 token       |
| `exchangeSessionToken(...)`                              | Core opaque session -> short-lived JWT       |
| `verifyWebhook(Map<String, String> headers, byte[] body)` | 验证 webhook 签名                                    |
| `invalidateJwksCache()`                                   | 强制使 JWKS 缓存失效                                 |

### XidClaims

| 方法            | 说明                                    |
| --------------- | --------------------------------------- |
| `getSub()`      | 用户 ID                                 |
| `getIss()`      | issuer                                  |
| `getAud()`      | audience 列表                           |
| `getExp()`      | 过期时间                                |
| `getIat()`      | 签发时间                                |
| `getNbf()`      | 生效时间(可 null)                       |
| `getScope()`    | scope 字符串(空格分隔)                  |
| `getClientId()` | client_id claim                         |
| `getAmr()`      | amr 列表(认证方式引用,无 amr 时为空)  |
| `isGuest()`     | 匿名访客判定(amr 包含 `guest`)        |
| `getRaw()`      | 底层 JWTClaimsSet,用于访问自定义 claims |

### 匿名访客(guest)判定

`XidClaims.isGuest()` 在 token 的 `amr` claim 包含 `guest` 时返回 true,可用于拦截匿名访客的敏感操作(如写操作)。访客转正为正式用户后新签发的 token 不含该值,`isGuest()` 返回 false;`amr` 缺失或为空时同样返回 false。

### AuthResult

| 方法                | 说明                                      |
| ------------------- | ----------------------------------------- |
| `isAuthenticated()` | true 表示 token 有效                      |
| `getClaims()`       | Optional<XidClaims>,认证成功时有值        |
| `getStatus()`       | AUTHENTICATED / UNAUTHENTICATED / INVALID |
| `getReason()`       | INVALID 时的失败原因描述                  |

### 异常体系

```
XidException
  +-- XidTokenException (Reason: EXPIRED/NOT_YET_VALID/INVALID_ISSUER/INVALID_AUDIENCE/INVALID_SIGNATURE/MALFORMED/JWKS_ERROR)
  +-- XidJwksException
  +-- XidSessionTokenExchangeException
  +-- XidWebhookException (Reason: MISSING_HEADERS/TIMESTAMP_EXPIRED/INVALID_SIGNATURE)
```

---

## 文件结构

```
sdk/java/
  pom.xml
  README.md
  src/main/java/dev/xid/sdk/
    XidClient.java          -- 主入口,线程安全单例
    XidClientOptions.java   -- Builder 模式配置项
    XidClaims.java          -- 验证成功后的 claims 包装
    AuthResult.java         -- 请求认证结果(AUTHENTICATED/UNAUTHENTICATED/INVALID)
    JwksCache.java          -- Public AKP JWKS cache, default TTL 1h
    TokenVerifier.java      -- ML-DSA-65 access JWT verification via JCA
    WebhookVerifier.java    -- webhook HMAC-SHA256 验证
    SessionTokenTransport.java -- session exchange transport adapter
    XidException.java       -- 顶层异常基类
    XidTokenException.java  -- JWT 验证失败异常
    XidJwksException.java   -- JWKS 拉取失败异常
    XidWebhookException.java -- webhook 验证失败异常
  src/test/java/dev/xid/sdk/
    TokenVerifierTest.java  -- JWT 验证单元测试(含 exp/iss/aud/nbf 边界)
    WebhookVerifierTest.java -- webhook 验证单元测试(含时间窗/多签名)
```

---

## 已实现的增强能力

- Bounded refresh on a warm JWKS `kid` miss. No expired-key fallback on fetch failure.
- Genuine ES256, ES384, RS256 and PS256 signatures are tested as rejections.
- 显式应用自有 JWT cookie 名(`XidClientOptions.sessionCookieName`), non-browser callers only
- exact same-origin Core session token exchange

---

## 后续增强(非阻塞)

1. **HTTP/2 与连接池调优**:`JwksCache` 使用 Java 11+ HttpClient 默认配置。高并发场景可能需要调整连接池参数和 HTTP 版本策略。

2. **异步支持**:当前所有 API 均为同步阻塞。如需在 reactive 框架(如 Spring WebFlux)中使用,需提供基于 CompletableFuture 或 Reactor 的异步变体。

3. **Spring Boot AutoConfiguration**:提供 `xid-sdk-java-spring-boot-starter`,自动读取 `application.properties` 中的 `xid.issuer` / `xid.audience` 等配置并注册 XidClient bean。

4. **Integration tests**: Offline fixtures cover public JWKS parsing and cache rotation. Live issuer and HTTPS ingress compatibility remain unverified.

# Native SDK ML-DSA-65 verification

First-party native SDK verification of XID-issued JWTs accepts only RFC 9964
ML-DSA-65 compact JWS. Use a supported provider; implement JOSE plumbing, not
cryptographic primitives. There is no classical compatibility or unsigned
claims path. Missing provider support fails closed.

Access-token consumers (Python, Go, Rust, .NET, PHP and Ruby) require
`at+jwt` or `application/at+jwt`, the configured issuer and resource audience,
and a valid subject, tenant and lifetime. Bearer/cookie authentication cannot
accept sender-constrained tokens without proof. ID-token consumers (Android,
Flutter, iOS, macOS, Linux and Windows) enforce the ID-token profile, client
ID audience, tenant, lifetime and the expected OIDC nonce at login. Token
claims are not exposed as authenticated until signature and policy checks pass.

Key selection uses an exact, nonempty `kid` from the trusted, configured JWKS
source (or validated issuer discovery). A usable key is public-only `AKP` with
`alg: ML-DSA-65`, canonical base64url `pub` of 1,952 bytes and compatible key
usage. Reject ambiguous identifiers and token-directed key sources. Retain TTL
and bounded refresh for an unknown `kid`; do not follow JWKS redirects. Verify
the original ASCII JWS signing input and a 3,309-byte signature using pure
ML-DSA-65 with empty context.

| SDK                    | Provider                                                                                                              |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Python                 | `cryptography` 50.0.0                                                                                                 |
| Go                     | Cloudflare CIRCL 1.6.3 with the existing JWT claims validator                                                         |
| Rust and Linux desktop | RustCrypto `ml-dsa` 0.1.3                                                                                             |
| .NET and Windows       | Bouncy Castle 2.7.0 through shared managed verification code, without changing target frameworks                      |
| PHP and Ruby           | OpenSSL 3.5+ with one-shot, no-external-digest verification; tested with PHP 8.5 and the Ruby `openssl` 3.2 extension |
| Android                | Bouncy Castle 1.87 lightweight API; no dependency on Android's installed JCA provider                                 |

Tests use synthetic signed inputs with public-only JWKS, valid tokens,
classical and unsigned rejection, claims failures and trusted key rotation.
The shared Node-signed fixtures live in `sdk/testdata/pq/`. Run
`node sdk/testdata/pq/generate.mjs` with Node 24.24.0 or later to regenerate
both token types without checking in private keys.

Current status: Android, Linux and Windows are migrated. Flutter, iOS and macOS
are not: they still verify ID tokens with classical algorithms only, reject
XID-issued ML-DSA-65 ID tokens, and are incompatible with XID until migrated.
Their migration is deferred; the constraints below apply to it.

Apple SDK verification must also work on the existing iOS 16 and macOS 13
minimums. CryptoKit's native ML-DSA-65 API cannot cover those versions;
Swift Crypto 5.4 re-exports CryptoKit on Apple targets instead of providing
its non-Darwin BoringSSL implementation there. An Apple build of a pinned
established provider, such as RustCrypto in a thin XCFramework adapter, needs
Xcode plus target tests. Do not raise deployment minimums as a workaround.

Flutter's existing `cryptography` dependency does not provide ML-DSA-65.
The `oqs` Dart bindings can use the maintained liboqs provider, but require
Dart 3.8.1+ and an ABI-specific installed or bundled liboqs for each native
target. Verify packaging and runtime coverage against the existing platform
matrix before choosing a binding or changing the Dart support floor.

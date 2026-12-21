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

Python uses pinned `cryptography` ML-DSA; Go uses Cloudflare CIRCL's FIPS 204
implementation with the existing JWT claims validator. Other SDKs require a
provider that can verify the same wire bytes on their supported targets.
Tests use synthetic signed inputs with public-only JWKS, valid tokens,
classical and unsigned rejection, claims failures and trusted key rotation.

# SDK verification of XID JWTs

XID identity and access JWTs have one verification algorithm: ML-DSA-65. SDKs verify compact JWS with native cryptography and RFC 9964 AKP `pub` keys. Classical signatures, token-provided key material or URLs, ambiguous keys, and missing runtime support never authenticate a caller. This policy does not change inbound federation or client authentication. Verifying an access JWT is not verifying a DPoP proof or a client certificate. SDK helpers that authenticate bearer requests without checking sender proofs reject tokens with `cnf`.

ID tokens use `JWT` and are bound to the configured issuer and OIDC client. Access tokens use `at+jwt` or `application/at+jwt` and are bound to the configured issuer and resource audience. Verify signed claims before using them. Keep nonce, authorized-party, subject, session, expiration, and organization checks. A browser or native OIDC client is not a resource server: it forwards access tokens to the intended resource, which is responsible for authenticating them.

Networkless verification uses caller-supplied public trust material. Remote verification starts from a configured HTTPS issuer, checks the exact issuer in discovery, and fetches JWKS only from that origin with redirects disabled. Explicitly pinned JWKS URLs are also valid trust configuration. Cache verified key material only within its freshness window; a warm unknown `kid` can cause a bounded refresh. An expired cache never permits offline fallback when refresh fails.

An SDK runtime without native ML-DSA-65 cannot verify these JWTs. Do not restore classical acceptance to work around this. Validate each runtime before claiming SDK support. Local synthetic-key tests do not establish hosted issuer, browser, or mobile support.

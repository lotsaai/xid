/*
 * Copyright 2024-present XID Authors.
 * Licensed under the MIT License.
 */
package dev.xid.sdk;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.Signature;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Verifies XID access JWTs using only the configured issuer's signing keys. */
final class TokenVerifier {
    static final String ALGORITHM = "ML-DSA-65";
    private static final Set<String> HEADER_FIELDS = Set.of("alg", "kid", "typ");

    private final JwksCache jwksCache;
    private final XidClientOptions options;
    private final Clock clock;

    TokenVerifier(JwksCache jwksCache, XidClientOptions options) {
        this(jwksCache, options, Clock.systemUTC());
    }

    TokenVerifier(JwksCache jwksCache, XidClientOptions options, Clock clock) {
        this.jwksCache = jwksCache;
        this.options = options;
        this.clock = clock;
    }

    XidClaims verify(String token) throws XidTokenException, XidJwksException {
        if (token == null || token.isBlank()) throw malformed("Missing JWT");
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) throw malformed("JWT must have three parts");

        Map<String, Object> header = parseJson(parts[0]);
        if (!ALGORITHM.equals(header.get("alg"))) {
            throw new XidTokenException(XidTokenException.Reason.INVALID_SIGNATURE,
                    "Expected ML-DSA-65");
        }
        if (!HEADER_FIELDS.containsAll(header.keySet())) throw malformed("Unexpected JWT header field");
        if (!(header.get("kid") instanceof String kid) || kid.isBlank()) throw malformed("Missing JWT kid");
        Object typ = header.get("typ");
        if (!"at+jwt".equals(typ) && !"application/at+jwt".equals(typ)) {
            throw malformed("Expected access JWT type");
        }
        if (parts[2].length() != 4412) throw malformed("Invalid ML-DSA-65 signature length");
        byte[] signature;
        try {
            signature = JwksCache.base64urlDecode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw new XidTokenException(XidTokenException.Reason.MALFORMED, "Invalid JWT signature encoding", e);
        }
        Map<String, Object> payload = parseJson(parts[1]);

        try {
            Signature verifier = Signature.getInstance(ALGORITHM);
            var key = jwksCache.getKey(kid);
            if (key == null) {
                throw new XidTokenException(XidTokenException.Reason.INVALID_SIGNATURE, "No matching ML-DSA-65 key");
            }
            verifier.initVerify(key);
            verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!verifier.verify(signature)) {
                throw new XidTokenException(XidTokenException.Reason.INVALID_SIGNATURE, "Signature verification failed");
            }
        } catch (NoSuchAlgorithmException e) {
            throw new XidJwksException("Runtime provider does not support ML-DSA-65", e);
        } catch (GeneralSecurityException e) {
            throw new XidTokenException(XidTokenException.Reason.INVALID_SIGNATURE, "Signature verification failed", e);
        } catch (ProviderException e) {
            throw new XidJwksException("ML-DSA-65 provider failed", e);
        }

        checkClaims(payload);
        return new XidClaims(payload);
    }

    private void checkClaims(Map<String, Object> payload) throws XidTokenException {
        if (options.getIssuer().isBlank() || !options.getIssuer().equals(payload.get("iss"))) {
            throw new XidTokenException(XidTokenException.Reason.INVALID_ISSUER, "Issuer mismatch");
        }
        Object aud = payload.get("aud");
        String expected = options.getAudience();
        boolean audienceMatches = nonblank(expected) && (aud instanceof List<?> audiences
                ? audiences.stream().allMatch(TokenVerifier::nonblank) && audiences.contains(expected)
                : expected.equals(aud));
        if (!audienceMatches) {
            throw new XidTokenException(XidTokenException.Reason.INVALID_AUDIENCE, "Resource audience mismatch");
        }
        for (String name : List.of("sub", "client_id", "tenant_id", "jti")) {
            if (!nonblank(payload.get(name))) throw malformed("Missing JWT claim: " + name);
        }
        if (!(payload.get("scope") instanceof String)
                || (payload.containsKey("sid") && !nonblank(payload.get("sid")))
                || (payload.containsKey("azp") && !payload.get("client_id").equals(payload.get("azp")))) {
            throw malformed("Invalid XID access claims");
        }

        double exp = numericDate(payload, "exp");
        double iat = numericDate(payload, "iat");
        double nbf = numericDate(payload, "nbf");
        double now = clock.instant().getEpochSecond();
        double skew = options.getClockSkewTolerance().toSeconds();
        if (exp <= iat || nbf >= exp || skew < 0) throw malformed("Invalid JWT time range");
        if (now - skew > exp) {
            throw new XidTokenException(XidTokenException.Reason.EXPIRED, "JWT expired");
        }
        if (now + skew < nbf || now + skew < iat) {
            throw new XidTokenException(XidTokenException.Reason.NOT_YET_VALID, "JWT not yet valid");
        }
    }

    private static double numericDate(Map<String, Object> payload, String name) throws XidTokenException {
        if (payload.get(name) instanceof Number n && Double.isFinite(n.doubleValue())) return n.doubleValue();
        throw malformed("Invalid JWT NumericDate: " + name);
    }

    private static boolean nonblank(Object value) {
        return value instanceof String text && !text.isBlank();
    }

    private static Map<String, Object> parseJson(String segment) throws XidTokenException {
        try {
            byte[] bytes = JwksCache.base64urlDecode(segment);
            return JsonParser.parseObject(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString());
        } catch (IllegalArgumentException | CharacterCodingException e) {
            throw new XidTokenException(XidTokenException.Reason.MALFORMED, "Invalid JWT JSON segment", e);
        }
    }

    private static XidTokenException malformed(String message) {
        return new XidTokenException(XidTokenException.Reason.MALFORMED, message);
    }
}

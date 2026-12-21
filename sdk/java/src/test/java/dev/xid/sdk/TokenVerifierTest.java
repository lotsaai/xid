/*
 * Copyright 2024-present XID Authors.
 * Licensed under the MIT License.
 */
package dev.xid.sdk;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

public final class TokenVerifierTest {
    private static final String ISSUER = "https://issuer.example";
    private static final String AUDIENCE = "https://resource.example";
    private static final String ALG = "ML-DSA-65";
    private static final long NOW = 1_800_000_000L;
    private static final String PAYLOAD = """
            {"iss":"https://issuer.example","aud":"https://resource.example","sub":"test-user",
             "exp":1800003600,"iat":1800000000,"nbf":1800000000,"jti":"test-jti",
             "client_id":"test-client","tenant_id":"test-tenant","scope":"read"}
            """.strip();
    private static final XidClientOptions OPTIONS = XidClientOptions.builder().issuer(ISSUER).audience(AUDIENCE).build();
    private static KeyPair first;
    private static KeyPair second;

    private static void validAccessTokens() throws Exception {
        Fixture fixture = new Fixture(jwks(jwk("first", first)));
        XidClaims claims = fixture.verifier.verify(mint(first, "first", PAYLOAD));
        assert claims.getSub().equals("test-user");
        assert claims.getIss().equals(ISSUER);
        assert claims.getAud().equals(List.of(AUDIENCE));
        assert claims.getScope().equals("read");
        assert claims.getJti().equals("test-jti");
        assert !claims.isGuest();
        for (String amr : List.of("guest", "pwd")) {
            String payload = append(PAYLOAD.replace("\"aud\":\"" + AUDIENCE + "\"",
                    "\"aud\":[\"other\",\"" + AUDIENCE + "\"]"), "\"amr\":[\"" + amr + "\"]");
            claims = fixture.verifier.verify(sign(first, ALG, header(ALG, "application/at+jwt", "first"), payload));
            assert claims.isGuest() == amr.equals("guest");
            assert claims.getAmr().equals(List.of(amr));
        }
        assert fixture.fetches == 1;
    }

    private static void rejectsClassicalSignatures() throws Exception {
        String pq = jwk("first", first);
        for (boolean p384 : List.of(false, true)) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(p384 ? "secp384r1" : "secp256r1"));
            KeyPair pair = generator.generateKeyPair();
            ECPublicKey key = (ECPublicKey) pair.getPublic();
            String alg = p384 ? "ES384" : "ES256";
            String jca = p384 ? "SHA384withECDSAinP1363Format" : "SHA256withECDSAinP1363Format";
            int size = p384 ? 48 : 32;
            String ec = "{\"alg\":\"" + alg + "\",\"kty\":\"EC\",\"kid\":\"ec\",\"crv\":\"P-" + size * 8
                    + "\",\"x\":\"" + coordinate(key.getW().getAffineX().toByteArray(), size)
                    + "\",\"y\":\"" + coordinate(key.getW().getAffineY().toByteArray(), size) + "\"}";
            Fixture fixture = new Fixture(jwks(ec, pq));
            String token = sign(pair, jca, header(alg, "at+jwt", "ec"), PAYLOAD);
            assertSignatureValid(pair, jca, token);
            reject(fixture.verifier, token, XidTokenException.Reason.INVALID_SIGNATURE);
            assert fixture.fetches == 0;
            fixture.verifier.verify(mint(first, "first", PAYLOAD));
            reject(fixture.verifier, token, XidTokenException.Reason.INVALID_SIGNATURE);
            assert fixture.fetches == 1;
        }
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair rsaKey = rsa.generateKeyPair();
        Fixture fixture = new Fixture(jwks(pq));
        for (String alg : List.of("RS256", "PS256")) {
            String jca = alg.equals("RS256") ? "SHA256withRSA" : "RSASSA-PSS";
            String token = sign(rsaKey, jca, header(alg, "at+jwt", "rsa"), PAYLOAD);
            assertSignatureValid(rsaKey, jca, token);
            reject(fixture.verifier, token, XidTokenException.Reason.INVALID_SIGNATURE);
        }
        assert fixture.fetches == 0;
    }

    private static void rejectsBadSignatures() throws Exception {
        Fixture fixture = new Fixture(jwks(jwk("first", first)));
        String token = mint(first, "first", PAYLOAD);
        int lastDot = token.lastIndexOf('.');
        byte[] signature = Base64.getUrlDecoder().decode(token.substring(lastDot + 1));
        signature[0] ^= 1;
        reject(fixture.verifier, token.substring(0, lastDot + 1) + encode(signature), XidTokenException.Reason.INVALID_SIGNATURE);
        reject(fixture.verifier, mint(second, "first", PAYLOAD), XidTokenException.Reason.INVALID_SIGNATURE);
        reject(fixture.verifier, token.substring(0, lastDot + 1) + "AA", XidTokenException.Reason.MALFORMED);
        assert fixture.fetches == 1 : "bad signature for a known kid must not refresh";
    }

    private static void rejectsBadHeaders() throws Exception {
        Fixture fixture = new Fixture(jwks(jwk("first", first)));
        for (String header : List.of(header(ALG, "JWT", "first"), header(ALG, "at+jwt", " "),
                "{\"alg\":\"ML-DSA-65\",\"typ\":\"at+jwt\"}",
                append(header(ALG, "at+jwt", "first"), "\"kid\":\"first\""),
                append(header(ALG, "at+jwt", "first"), "\"crit\":[\"b64\"],\"b64\":false"),
                append(header(ALG, "at+jwt", "first"), "\"jwk\":" + jwk("first", first)),
                append(header(ALG, "at+jwt", "first"), "\"jku\":\"https://other.invalid/jwks\""))) {
            reject(fixture.verifier, sign(first, ALG, header, PAYLOAD), XidTokenException.Reason.MALFORMED);
        }
        reject(fixture.verifier, "  ", XidTokenException.Reason.MALFORMED);
        reject(fixture.verifier, "not.a.jwt", XidTokenException.Reason.MALFORMED);
        reject(fixture.verifier, mint(first, "first", "[1]"), XidTokenException.Reason.MALFORMED);
        reject(fixture.verifier, mint(first, "first", "[".repeat(70) + "]".repeat(70)), XidTokenException.Reason.MALFORMED);
        reject(fixture.verifier, sign(first, ALG, "{\"alg\":\"ML-DSA-65\"", PAYLOAD), XidTokenException.Reason.MALFORMED);
        reject(fixture.verifier, mint(first, "first", "{\"aud\":[1"), XidTokenException.Reason.MALFORMED);
        reject(fixture.verifier, encode(header("none", "at+jwt", "first")) + "." + encode(PAYLOAD) + ".",
                XidTokenException.Reason.INVALID_SIGNATURE);
        assert fixture.fetches == 0;
    }

    private static void rejectsInvalidAkp() throws Exception {
        String jwk = jwk("first", first);
        for (String bad : List.of(jwk.replace("\"AKP\"", "\"OKP\""), jwk.replace("ML-DSA-65", "ML-DSA-44"),
                jwk.replace("\"pub\"", "\"x\""), append(jwk, "\"priv\":null"), append(jwk, "\"d\":\"AA\""),
                append(jwk, "\"x5u\":\"https://other.invalid/cert\""), append(jwk, "\"use\":\"enc\""),
                append(jwk, "\"key_ops\":[\"sign\",\"verify\"]"), append(jwk, "\"pub\":null"),
                jwk.replace("\"}", "=\"}"), jwk.replace("\"pub\":\"", "\"pub\":\"A"))) {
            Fixture fixture = new Fixture(jwks(bad));
            expectJwksFailure(fixture.verifier, mint(first, "first", PAYLOAD));
            assert fixture.fetches == 1;
        }
        for (String duplicate : List.of(jwk("first", second), "{\"kid\":\"first\",\"alg\":\"ES256\",\"kty\":\"EC\"}")) {
            Fixture fixture = new Fixture(jwks(jwk, duplicate));
            expectJwksFailure(fixture.verifier, mint(first, "first", PAYLOAD));
        }
    }

    private static void preservesClaimChecks() throws Exception {
        Fixture fixture = new Fixture(jwks(jwk("first", first)));
        var verifier = fixture.verifier;
        reject(verifier, mint(first, "first", PAYLOAD.replace(ISSUER, ISSUER + "/")), XidTokenException.Reason.INVALID_ISSUER);
        reject(verifier, mint(first, "first", PAYLOAD.replace(AUDIENCE, "wrong")), XidTokenException.Reason.INVALID_AUDIENCE);
        reject(verifier, mint(first, "first", PAYLOAD.replace("\"" + AUDIENCE + "\"", "[\"" + AUDIENCE + "\",7]")),
                XidTokenException.Reason.INVALID_AUDIENCE);
        var withoutAudience = new TokenVerifier(fixture.cache, XidClientOptions.builder().issuer(ISSUER).build(), fixture.clock);
        reject(withoutAudience, mint(first, "first", PAYLOAD), XidTokenException.Reason.INVALID_AUDIENCE);
        reject(verifier, mint(first, "first", PAYLOAD.replace("1800003600", "1799999940").replace("1800000000", "1799999900")),
                XidTokenException.Reason.EXPIRED);
        for (String claim : List.of("iat", "nbf")) {
            reject(verifier, mint(first, "first", PAYLOAD.replace("\"" + claim + "\":1800000000", "\"" + claim + "\":1800000060")),
                    XidTokenException.Reason.NOT_YET_VALID);
        }
        for (String invalid : List.of(PAYLOAD.replace("\"exp\":1800003600,", ""), PAYLOAD.replace("1800003600", "1e999"),
                PAYLOAD.replace("1800003600", "\"1800003600\""), PAYLOAD.replace("test-user", ""),
                PAYLOAD.replace("\"test-tenant\"", "null"), append(PAYLOAD, "\"sid\":null"),
                append(PAYLOAD, "\"azp\":\"other-client\""))) {
            reject(verifier, mint(first, "first", invalid), XidTokenException.Reason.MALFORMED);
        }
    }

    private static void refreshesWarmCache() throws Exception {
        Fixture fixture = new Fixture(jwks(jwk("first", first)));
        String old = mint(first, "first", PAYLOAD);
        String next = mint(second, "second", PAYLOAD);
        reject(fixture.verifier, next, XidTokenException.Reason.INVALID_SIGNATURE);
        assert fixture.fetches == 1 : "cold miss must not fetch twice";
        fixture.verifier.verify(old);
        fixture.document = jwks(jwk("first", first), jwk("second", second));
        fixture.verifier.verify(next);
        fixture.verifier.verify(old);
        reject(fixture.verifier, mint(first, "unknown", PAYLOAD), XidTokenException.Reason.INVALID_SIGNATURE);
        assert fixture.fetches == 2 : "warm miss must refresh once, then be throttled";

        fixture.clock.now = fixture.clock.now.plusSeconds(60);
        fixture.document = null;
        expectJwksFailure(fixture.verifier, old);
        fixture.document = jwks(jwk("second", second));
        fixture.verifier.verify(next);
        reject(fixture.verifier, old, XidTokenException.Reason.INVALID_SIGNATURE);
    }

    private static void rejectsSenderConstrainedBearerAndCookie() throws Exception {
        Fixture fixture = new Fixture(jwks(jwk("first", first)));
        var options = XidClientOptions.builder().issuer(ISSUER).audience(AUDIENCE).sessionCookieName("xid-app").build();
        var client = new XidClient(options, fixture.cache);
        Instant now = Instant.now();
        String current = PAYLOAD.replace("1800003600", Long.toString(now.plusSeconds(3600).getEpochSecond()))
                .replace("1800000000", Long.toString(now.getEpochSecond()));
        assert client.authenticateRequest("Bearer " + mint(first, "first", current), null).isAuthenticated();
        assert client.authenticateRequest("Bearer " + sign(first, ALG, "{\"alg\":\"ML-DSA-65\"", current), null)
                .getStatus() == AuthResult.Status.INVALID;
        for (String confirmation : List.of("null", "{\"jkt\":\"test\"}", "{\"x5t#S256\":\"test\"}")) {
            String token = mint(first, "first", append(current, "\"cnf\":" + confirmation));
            assert client.verifyToken(token).getRaw().containsKey("cnf");
            assert client.authenticateRequest("Bearer " + token, null).getStatus() == AuthResult.Status.INVALID;
            assert client.authenticateRequest(null, token).getStatus() == AuthResult.Status.INVALID;
        }
    }

    private static void rejectsInsecureJwksConfiguration() throws Exception {
        String token = mint(first, "first", PAYLOAD);
        for (String uri : List.of("http://unreachable.invalid/jwks", "https://user@unreachable.invalid/jwks",
                "https://unreachable.invalid/jwks#fragment", "file:///tmp/xid-jwks.json")) {
            var cache = new JwksCache(uri, Duration.ofMinutes(1), Duration.ofSeconds(1), Duration.ofSeconds(1));
            try {
                new TokenVerifier(cache, OPTIONS, Clock.fixed(Instant.ofEpochSecond(NOW), ZoneOffset.UTC)).verify(token);
                throw new AssertionError("Expected unsafe configured JWKS to fail");
            } catch (XidJwksException expected) {
                assert expected.getMessage().contains("configured HTTPS URL");
            }
        }
    }

    public static void main(String[] args) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALG);
        first = generator.generateKeyPair();
        second = generator.generateKeyPair();
        validAccessTokens();
        rejectsClassicalSignatures();
        rejectsBadSignatures();
        rejectsBadHeaders();
        rejectsInvalidAkp();
        preservesClaimChecks();
        refreshesWarmCache();
        rejectsSenderConstrainedBearerAndCookie();
        rejectsInsecureJwksConfiguration();
        System.out.println("TokenVerifierTest: 9 passed, 0 failed");
    }

    private static void reject(TokenVerifier verifier, String token, XidTokenException.Reason reason) throws Exception {
        try {
            verifier.verify(token);
            throw new AssertionError("Expected rejection: " + reason);
        } catch (XidTokenException e) {
            assert e.getReason() == reason : "Expected " + reason + ", got " + e.getReason() + ": " + e.getMessage();
        }
    }

    private static void expectJwksFailure(TokenVerifier verifier, String token) throws Exception {
        try {
            verifier.verify(token);
            throw new AssertionError("Expected JWKS failure");
        } catch (XidJwksException expected) {
            // No claims returned.
        }
    }

    private static String mint(KeyPair pair, String kid, String payload) throws Exception {
        return sign(pair, ALG, header(ALG, "at+jwt", kid), payload);
    }

    private static String header(String alg, String typ, String kid) {
        return "{\"alg\":\"" + alg + "\",\"typ\":\"" + typ + "\",\"kid\":\"" + kid + "\"}";
    }

    private static String append(String json, String member) {
        return json.substring(0, json.length() - 1) + "," + member + "}";
    }

    private static String jwk(String kid, KeyPair pair) {
        byte[] spki = pair.getPublic().getEncoded();
        String pub = encode(Arrays.copyOfRange(spki, spki.length - 1952, spki.length));
        return "{\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\",\"kid\":\"" + kid + "\",\"pub\":\"" + pub + "\"}";
    }

    private static String jwks(String... keys) {
        return "{\"keys\":[" + String.join(",", keys) + "]}";
    }

    private static String coordinate(byte[] value, int size) {
        byte[] padded = new byte[size];
        int length = Math.min(size, value.length);
        System.arraycopy(value, value.length - length, padded, size - length, length);
        return encode(padded);
    }

    private static String sign(KeyPair pair, String algorithm, String header, String payload) throws Exception {
        String input = encode(header) + "." + encode(payload);
        Signature signature = signature(algorithm);
        signature.initSign(pair.getPrivate());
        signature.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + encode(signature.sign());
    }

    private static void assertSignatureValid(KeyPair key, String algorithm, String token) throws Exception {
        int end = token.lastIndexOf('.');
        Signature signature = signature(algorithm);
        signature.initVerify(key.getPublic());
        signature.update(token.substring(0, end).getBytes(StandardCharsets.US_ASCII));
        assert signature.verify(Base64.getUrlDecoder().decode(token.substring(end + 1)));
    }

    private static Signature signature(String algorithm) throws Exception {
        Signature signature = Signature.getInstance(algorithm);
        if ("RSASSA-PSS".equals(algorithm)) {
            signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        }
        return signature;
    }

    private static String encode(String text) {
        return encode(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static final class TestClock extends Clock {
        private Instant now = Instant.ofEpochSecond(NOW);
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(now, zone); }
        @Override public Instant instant() { return now; }
    }

    private static final class Fixture {
        private final TestClock clock = new TestClock();
        private String document;
        private int fetches;
        private final JwksCache cache = new JwksCache(Duration.ofMinutes(1), clock, () -> {
            fetches++;
            if (document == null) throw new XidJwksException("Fixture JWKS unavailable");
            return document;
        });
        private final TokenVerifier verifier = new TokenVerifier(cache, OPTIONS, clock);

        Fixture(String document) {
            this.document = document;
        }
    }
}

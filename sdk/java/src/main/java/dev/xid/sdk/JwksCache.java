/*
 * Copyright 2024-present XID Authors.
 * Licensed under the MIT License.
 */
package dev.xid.sdk;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Caches public XID signing keys obtained from a configured JWKS endpoint. */
final class JwksCache {
    private static final Duration KID_MISS_COOLDOWN = Duration.ofSeconds(2);
    private static final int PUBLIC_KEY_BYTES = 1952;
    private static final Set<String> JWK_FIELDS = Set.of("kty", "alg", "kid", "pub", "use", "key_ops", "ext");
    // RFC 9881 SubjectPublicKeyInfo for id-ml-dsa-65: absent parameters, 1952-byte BIT STRING.
    private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex("308207b2300b0609608648016503040312038207a100");

    @FunctionalInterface
    interface Source {
        String fetch() throws XidJwksException;
    }

    private final Duration cacheDuration;
    private final Clock clock;
    private final Source source;
    private Map<String, PublicKey> cachedKeys = Map.of();
    private Instant cacheExpiry = Instant.MIN;
    private Instant nextMissRefresh = Instant.MIN;

    JwksCache(String jwksUri, Duration cacheDuration, Duration connectTimeout, Duration readTimeout) {
        this(cacheDuration, Clock.systemUTC(), remoteSource(jwksUri, connectTimeout, readTimeout));
    }

    JwksCache(Duration cacheDuration, Clock clock, Source source) {
        this.cacheDuration = cacheDuration;
        this.clock = clock;
        this.source = source;
    }

    synchronized PublicKey getKey(String kid) throws XidJwksException {
        Instant now = clock.instant();
        if (!now.isBefore(cacheExpiry)) {
            refresh();
        } else if (!cachedKeys.containsKey(kid) && !now.isBefore(nextMissRefresh)) {
            nextMissRefresh = now.plus(KID_MISS_COOLDOWN);
            refresh();
        }
        return cachedKeys.get(kid);
    }

    synchronized void invalidate() {
        cacheExpiry = Instant.MIN;
        nextMissRefresh = Instant.MIN;
    }

    private void refresh() throws XidJwksException {
        Map<String, PublicKey> keys = parseJwks(source.fetch());
        cacheExpiry = clock.instant().plus(cacheDuration);
        cachedKeys = keys;
    }

    private static Source remoteSource(String jwksUri, Duration connectTimeout, Duration readTimeout) {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        return () -> fetchBody(client, jwksUri, readTimeout);
    }

    private static String fetchBody(HttpClient client, String jwksUri, Duration readTimeout) throws XidJwksException {
        try {
            URI uri = URI.create(jwksUri);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                    || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
                throw new XidJwksException("JWKS requires a configured HTTPS URL without user info or fragment");
            }
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .header("Accept", "application/json")
                    .timeout(readTimeout)
                    .GET()
                    .build();
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new XidJwksException("JWKS endpoint returned HTTP " + response.statusCode());
            }
            return response.body();
        } catch (IOException | InterruptedException | IllegalArgumentException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            throw new XidJwksException("Failed to fetch configured JWKS", e);
        }
    }

    static Map<String, PublicKey> parseJwks(String json) throws XidJwksException {
        try {
            if (!(JsonParser.parseObject(json).get("keys") instanceof List<?> entries)) {
                throw new XidJwksException("JWKS keys must be an array");
            }
            Map<String, PublicKey> keys = new HashMap<>();
            Set<String> kids = new HashSet<>();
            for (Object entry : entries) {
                if (!(entry instanceof Map<?, ?> jwk)) continue;
                if (jwk.get("kid") instanceof String kid && !kids.add(kid)) {
                    throw new XidJwksException("Duplicate JWKS kid");
                }
                if (!TokenVerifier.ALGORITHM.equals(jwk.get("alg"))) continue;
                if (!"AKP".equals(jwk.get("kty")) || !(jwk.get("kid") instanceof String kid) || kid.isBlank()
                        || !(jwk.get("pub") instanceof String pub) || pub.length() != 2603
                        || !JWK_FIELDS.containsAll(jwk.keySet())
                        || (jwk.containsKey("use") && !"sig".equals(jwk.get("use")))
                        || (jwk.containsKey("key_ops") && !List.of("verify").equals(jwk.get("key_ops")))
                        || (jwk.containsKey("ext") && !(jwk.get("ext") instanceof Boolean))) {
                    throw new XidJwksException("Invalid public ML-DSA-65 AKP key");
                }
                byte[] rawKey = base64urlDecode(pub);
                if (rawKey.length != PUBLIC_KEY_BYTES) throw new XidJwksException("Invalid ML-DSA-65 public key length");
                byte[] spki = Arrays.copyOf(SPKI_PREFIX, SPKI_PREFIX.length + PUBLIC_KEY_BYTES);
                System.arraycopy(rawKey, 0, spki, SPKI_PREFIX.length, rawKey.length);
                keys.put(kid, KeyFactory.getInstance(TokenVerifier.ALGORITHM).generatePublic(new X509EncodedKeySpec(spki)));
            }
            if (keys.isEmpty()) throw new XidJwksException("No public ML-DSA-65 keys in configured JWKS");
            return Map.copyOf(keys);
        } catch (GeneralSecurityException | ProviderException | IllegalArgumentException e) {
            throw new XidJwksException("Cannot import public ML-DSA-65 keys from configured JWKS", e);
        }
    }

    static byte[] base64urlDecode(String input) {
        byte[] bytes = Base64.getUrlDecoder().decode(input);
        if (input.isEmpty() || !Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(input)) {
            throw new IllegalArgumentException("Expected canonical base64url");
        }
        return bytes;
    }
}

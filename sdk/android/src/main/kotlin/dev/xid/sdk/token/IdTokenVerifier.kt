/*
 * Copyright 2024 XID contributors
 * SPDX-License-Identifier: MIT
 */

package dev.xid.sdk.token

import dev.xid.sdk.model.XidException
import dev.xid.sdk.model.XidUser
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import java.util.Base64
import java.util.concurrent.TimeUnit

/** Verify ID tokens against the public ML-DSA-65 keys of the configured issuer. */
internal class IdTokenVerifier(
    jwksUri: String,
    private val issuer: String,
    private val clientId: String,
    httpClient: OkHttpClient,
    private val tenantId: String? = null,
    private val jwksCacheTtlMs: Long = 3_600_000L,
    private val clockToleranceSec: Int = 60,
    private val monotonicMs: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
) {
    private companion object {
        const val ALG = "ML-DSA-65"
        const val MAX_JWKS = 1_048_576L
        const val MISS_INTERVAL_MS = 5_000L
        val BASE64URL = Regex("[A-Za-z0-9_-]+")
    }

    private val url = jwksUri.toHttpUrlOrNull()?.takeIf {
        it.isHttps && it.username.isEmpty() && it.password.isEmpty() && it.fragment == null
    } ?: invalid("JWKS requires a trusted HTTPS URL")
    private val http = httpClient.newBuilder().followRedirects(false).followSslRedirects(false).build()
    private var keys = emptyMap<String, MLDSAPublicKeyParameters>()
    private var fetchedAt: Long? = null
    private var lastMiss: Long? = null

    @Synchronized
    private fun getKey(kid: String): MLDSAPublicKeyParameters {
        val now = monotonicMs()
        val stale = fetchedAt?.let { now - it >= jwksCacheTtlMs } ?: true
        if (!stale) {
            keys[kid]?.let { return it }
            if (lastMiss?.let { now - it < MISS_INTERVAL_MS } == true) invalid("Unknown JWKS key")
            lastMiss = now
        }

        val request = Request.Builder().url(url).header("Accept", "application/json").build()
        val jwks = http.newCall(request).execute().use { response ->
            if (response.code != 200 || response.request.url != url) invalid("JWKS fetch failed")
            val source = response.body.source()
            if (source.request(MAX_JWKS + 1)) invalid("JWKS exceeds size limit")
            readObject(source.readByteArray())
        }
        val entries = jwks["keys"] as? JsonArray ?: invalid("Missing JWKS keys array")
        val seen = mutableSetOf<String>()
        val next = mutableMapOf<String, MLDSAPublicKeyParameters>()
        for (value in entries) {
            val jwk = value as? JsonObject ?: continue
            val keyId = jwk.text("kid")?.takeIf { it.isNotBlank() } ?: continue
            if (!seen.add(keyId)) invalid("Duplicate JWKS key identifier")
            if (jwk.text("kty") != "AKP" || jwk.text("alg") != ALG || "priv" in jwk || "d" in jwk) continue
            if ("use" in jwk && jwk.text("use") != "sig") continue
            if ("key_ops" in jwk && jwk["key_ops"] != JsonArray(listOf(JsonPrimitive("verify")))) continue
            val encoded = jwk.text("pub") ?: continue
            val raw = try { decode(encoded) } catch (_: XidException.TokenValidationFailed) { continue }
            if (raw.size == 1952) next[keyId] = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, raw)
        }
        keys = next
        fetchedAt = now
        return keys[kid] ?: run {
            lastMiss = now
            invalid("Unknown JWKS key")
        }
    }

    fun verify(idToken: String, nonce: String): XidUser {
        try {
            val parts = idToken.split('.', limit = 4)
            if (parts.size != 3) invalid("Invalid compact JWT")
            val header = readObject(decode(parts[0]))
            val kid = header.text("kid")?.takeIf { it.isNotBlank() } ?: invalid("Missing JWT kid")
            if (header.size != 3 || header.text("typ") != "JWT" || header.text("alg") != ALG) {
                invalid("Invalid ID token header; expected ML-DSA-65")
            }
            val payload = decode(parts[1])
            val signature = decode(parts[2])
            if (signature.size != 3309) invalid("Invalid ML-DSA-65 signature encoding")

            val verifier = MLDSASigner()
            verifier.init(false, getKey(kid))
            val input = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
            verifier.update(input, 0, input.size)
            if (!verifier.verifySignature(signature)) invalid("ID token signature verification failed")
            return validateClaims(readObject(payload), nonce)
        } catch (e: XidException.TokenValidationFailed) {
            throw e
        } catch (_: Exception) {
            invalid("Unable to verify ID token with the trusted ML-DSA-65 JWKS")
        }
    }

    private fun validateClaims(claims: JsonObject, nonce: String): XidUser {
        val subject = claims.text("sub")?.takeIf { it.isNotBlank() } ?: invalid("Missing ID token subject")
        val tenant = claims.text("tenant_id")?.takeIf { it.isNotBlank() } ?: invalid("Missing ID token tenant")
        if (issuer.isBlank() || claims.text("iss") != issuer) invalid("ID token issuer mismatch")
        if (tenantId != null && tenant != tenantId) invalid("ID token tenant mismatch")
        val audiences = when (val aud = claims["aud"]) {
            is JsonPrimitive -> listOf(aud.takeIf { it.isString }?.content)
            is JsonArray -> aud.map { (it as? JsonPrimitive)?.takeIf { v -> v.isString }?.content }
            else -> emptyList()
        }
        if (clientId.isBlank() || audiences.any { it.isNullOrBlank() } || clientId !in audiences ||
            ((audiences.size > 1 || "azp" in claims) && claims.text("azp") != clientId)
        ) invalid("ID token audience mismatch")
        if (nonce.isBlank() || claims.text("nonce") != nonce) invalid("ID token nonce mismatch")

        val exp = claims.date("exp")
        val iat = claims.date("iat")
        val start = maxOf(iat, if ("nbf" in claims) claims.date("nbf") else iat)
        val now = System.currentTimeMillis() / 1000.0
        if (exp <= start || exp <= now - clockToleranceSec || start > now + clockToleranceSec) {
            invalid("Invalid ID token lifetime")
        }
        return XidUser(
            sub = subject,
            email = claims.text("email"),
            emailVerified = (claims["email_verified"] as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull ?: false,
            name = claims.text("name"),
            picture = claims.text("picture"),
            organization = claims.text("org_id"),
        )
    }

    private fun decode(segment: String): ByteArray {
        if (!BASE64URL.matches(segment)) invalid("Invalid base64url encoding")
        val bytes = Base64.getUrlDecoder().decode(segment)
        if (Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) != segment) invalid("Noncanonical base64url encoding")
        return bytes
    }

    private fun readObject(bytes: ByteArray): JsonObject =
        Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject
            ?: invalid("Expected JSON object")

    private fun JsonObject.text(name: String): String? =
        (get(name) as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun JsonObject.date(name: String): Long =
        (get(name) as? JsonPrimitive)?.takeUnless { it.isString }?.longOrNull
            ?.takeIf { it in -62135596800L..253402300799L } ?: invalid("Invalid $name claim")

    private fun invalid(reason: String): Nothing = throw XidException.TokenValidationFailed(reason)
}

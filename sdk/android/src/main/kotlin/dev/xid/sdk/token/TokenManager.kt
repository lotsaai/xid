/*
 * Copyright 2024 XID contributors
 * SPDX-License-Identifier: MIT
 */

package dev.xid.sdk.token

import dev.xid.sdk.model.OidcDiscovery
import dev.xid.sdk.model.TokenErrorResponse
import dev.xid.sdk.model.TokenResponse
import dev.xid.sdk.model.XidException
import dev.xid.sdk.model.XidSession
import dev.xid.sdk.storage.StorageKeys
import dev.xid.sdk.storage.TokenStorageAdapter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

/**
 * Handles token exchange, session reconstruction, and sign-out.
 *
 * Security guarantees:
 * - ID tokens are fully verified (signature + exp/iat/iss/aud/nonce) via [IdTokenVerifier].
 * - Only ML-DSA-65 ID tokens can create or restore a session.
 * - Tokens are persisted exclusively in EncryptedSharedPreferences (AES-256-GCM via Keystore).
 * - Token endpoint POST carries Cache-Control: no-store per RFC 6749.
 */
internal class TokenManager(
    private val storage: TokenStorageAdapter,
    private val discovery: OidcDiscovery? = null,
    private val idTokenVerifier: IdTokenVerifier? = null,
) {
    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = true
    }

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        // Certificate pinning: enable in production builds via a CertificatePinner.
        .build()

    // ---------------------------------------------------------------------------
    // Code Exchange
    // ---------------------------------------------------------------------------

    /**
     * Exchanges an authorization code for a token set.
     *
     * @param code          Authorization code from the callback URL.
     * @param codeVerifier  PKCE code_verifier corresponding to the code_challenge in /authorize.
     * @param clientId      OAuth2 client ID.
     * @param redirectUri   redirect_uri matching the value sent to /authorize.
     * @param nonce         Nonce sent in /authorize and verified against the signed ID token.
     * @return [XidSession] after persisting tokens.
     */
    suspend fun exchangeCode(
        code: String,
        codeVerifier: String,
        clientId: String,
        redirectUri: String,
        nonce: String,
    ): XidSession = withContext(Dispatchers.IO) {
        val discovery = discovery
            ?: throw XidException.DiscoveryFailed("token exchange requires discovery")
        val body = FormBody.Builder()
            .add("grant_type", "authorization_code")
            .add("code", code)
            .add("redirect_uri", redirectUri)
            .add("client_id", clientId)
            .add("code_verifier", codeVerifier)
            .build()

        val tokenResponse = postToTokenEndpoint(body, discovery)
        persistAndBuildSession(tokenResponse, nonce)
    }

    // ---------------------------------------------------------------------------
    // Session Reconstruction
    // ---------------------------------------------------------------------------

    /**
     * Reconstructs a [XidSession] from persisted EncryptedSharedPreferences.
     *
     * Reverify the ID token against the nonce stored at successful code exchange.
     *
     * @return Stored [XidSession] or null if no session exists.
     */
    suspend fun loadSession(): XidSession? = withContext(Dispatchers.IO) {
        val accessToken = storage.get(StorageKeys.ACCESS_TOKEN) ?: return@withContext null
        val idToken = storage.get(StorageKeys.ID_TOKEN) ?: return@withContext null
        val nonce = storage.get(StorageKeys.ID_TOKEN_NONCE) ?: return@withContext null
        val expiresAt = storage.get(StorageKeys.ACCESS_TOKEN_EXPIRES_AT)?.toLongOrNull() ?: 0L
        if (expiresAt <= System.currentTimeMillis()) {
            clearAll()
            return@withContext null
        }
        val user = try {
            requireVerifier().verify(idToken, nonce)
        } catch (_: XidException.TokenValidationFailed) {
            return@withContext null
        }

        XidSession(
            user = user,
            accessToken = accessToken,
            accessTokenExpiresAt = expiresAt,
            refreshToken = null,
            idToken = idToken,
        )
    }

    /**
     * Clears all persisted tokens. Called on sign-out.
     */
    suspend fun clearAll() {
        storage.clear(StorageKeys.ACCESS_TOKEN)
        storage.clear(StorageKeys.ACCESS_TOKEN_EXPIRES_AT)
        storage.clear(StorageKeys.REFRESH_TOKEN)
        storage.clear(StorageKeys.ID_TOKEN)
        storage.clear(StorageKeys.ID_TOKEN_NONCE)
        storage.clear(StorageKeys.PKCE_STATE)
        storage.clear(StorageKeys.PKCE_VERIFIER)
        storage.clear(StorageKeys.OIDC_NONCE)
    }

    // ---------------------------------------------------------------------------
    // Internal
    // ---------------------------------------------------------------------------

    private fun postToTokenEndpoint(body: FormBody, discovery: OidcDiscovery): TokenResponse {
        val request = Request.Builder()
            .url(discovery.tokenEndpoint)
            .post(body)
            .header("Accept", "application/json")
            // RFC 6749: token endpoint response must not be cached.
            .header("Cache-Control", "no-store")
            .build()

        val responseBody = httpClient.newCall(request).execute().use { response ->
            val bodyStr = response.body?.string() ?: ""
            if (!response.isSuccessful) {
                val errorResp = runCatching {
                    json.decodeFromString<TokenErrorResponse>(bodyStr)
                }.getOrNull()
                throw XidException.TokenExchangeFailed(
                    errorCode = errorResp?.error ?: "http_${response.code}",
                    description = errorResp?.errorDescription ?: bodyStr.take(200),
                )
            }
            bodyStr
        }

        return runCatching { json.decodeFromString<TokenResponse>(responseBody) }
            .getOrElse { e -> throw XidException.NetworkError("Failed to parse token response", e) }
    }

    private suspend fun persistAndBuildSession(
        tokenResponse: TokenResponse,
        nonce: String,
    ): XidSession {
        val idToken = tokenResponse.idToken
            ?: throw XidException.TokenValidationFailed("Token response missing id_token")
        val user = requireVerifier().verify(idToken, nonce)

        val expiresAt = System.currentTimeMillis() + (tokenResponse.expiresIn * 1000L)

        storage.set(StorageKeys.ACCESS_TOKEN, tokenResponse.accessToken)
        storage.set(StorageKeys.ACCESS_TOKEN_EXPIRES_AT, expiresAt.toString())
        storage.set(StorageKeys.ID_TOKEN, idToken)
        storage.set(StorageKeys.ID_TOKEN_NONCE, nonce)
        storage.clear(StorageKeys.REFRESH_TOKEN)

        // Clear PKCE ephemeral data after successful exchange.
        storage.clear(StorageKeys.PKCE_STATE)
        storage.clear(StorageKeys.PKCE_VERIFIER)
        storage.clear(StorageKeys.OIDC_NONCE)

        return XidSession(
            user = user,
            accessToken = tokenResponse.accessToken,
            accessTokenExpiresAt = expiresAt,
            refreshToken = null,
            idToken = idToken,
        )
    }

    private fun requireVerifier(): IdTokenVerifier = idTokenVerifier
        ?: throw XidException.TokenValidationFailed("Missing trusted ID token verifier")
}

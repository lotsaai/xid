package dev.xid.sdk

import dev.xid.sdk.model.XidException
import dev.xid.sdk.storage.StorageKeys
import dev.xid.sdk.storage.TokenStorageAdapter
import dev.xid.sdk.token.IdTokenVerifier
import dev.xid.sdk.token.TokenManager
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File

class PqIdTokenTest {
    private val vectors = Json.parseToJsonElement(
        File(checkNotNull(System.getProperty("xid.pq.vectors"))).readText(),
    ).jsonObject
    private val issuer = vectors.getValue("issuer").jsonPrimitive.content
    private val client = vectors.getValue("client").jsonPrimitive.content
    private val nonce = vectors.getValue("nonce").jsonPrimitive.content
    private val jwks = vectors.getValue("jwks").jsonObject
    private var requests = 0
    private var nowMs = 0L

    private fun token(name: String) = vectors.getValue("tokens").jsonObject.getValue(name).jsonPrimitive.content

    private fun verifier(jwksByRequest: (Int) -> JsonObject = { jwks }) = IdTokenVerifier(
        jwksUri = "$issuer/jwks",
        issuer = issuer,
        clientId = client,
        tenantId = vectors.getValue("tenant").jsonPrimitive.content,
        monotonicMs = { nowMs },
        httpClient = OkHttpClient.Builder().addInterceptor { chain ->
            assertEquals("$issuer/jwks", chain.request().url.toString())
            val document = jwksByRequest(++requests)
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(200).message("OK").body(document.toString().toResponseBody("application/json".toMediaType()))
                .build()
        }.build(),
    )

    @Test fun `accepts shared PQ ID token and rejects classical and access tokens before fetching`() {
        val verifier = verifier()
        for (name in listOf("ES256-id", "ES384-id", "ML-DSA-65-access")) {
            assertThrows(XidException.TokenValidationFailed::class.java) { verifier.verify(token(name), nonce) }
        }
        assertEquals(0, requests)
        assertEquals("user-vector", verifier.verify(token("ML-DSA-65-id"), nonce).sub)
        assertThrows(XidException.TokenValidationFailed::class.java) {
            verifier.verify(token("ML-DSA-65-id"), "wrong-nonce")
        }
        assertEquals(1, requests)
    }

    @Test fun `unknown key refresh can recover on next authorized verification`() {
        val older = jwks.getValue("keys").let { it as JsonArray }.first().jsonObject
        val oldDocument = JsonObject(mapOf("keys" to JsonArray(listOf(JsonObject(older + ("kid" to JsonPrimitive("older")))))))
        val verifier = verifier { if (it == 1) oldDocument else jwks }
        assertThrows(XidException.TokenValidationFailed::class.java) { verifier.verify(token("ML-DSA-65-id"), nonce) }
        assertThrows(XidException.TokenValidationFailed::class.java) { verifier.verify(token("ML-DSA-65-id"), nonce) }
        assertEquals(1, requests)
        nowMs += 5000
        assertEquals("user-vector", verifier.verify(token("ML-DSA-65-id"), nonce).sub)
        assertEquals(2, requests)
    }

    @Test fun `does not restore stored classical or unsigned identity`() = runTest {
        val storage = MemoryStorage()
        val manager = TokenManager(storage, idTokenVerifier = verifier())
        storage.set(StorageKeys.ACCESS_TOKEN, "opaque")
        storage.set(StorageKeys.ACCESS_TOKEN_EXPIRES_AT, (System.currentTimeMillis() + 60000).toString())
        storage.set(StorageKeys.ID_TOKEN, token("ML-DSA-65-id"))
        assertNull(manager.loadSession())
        storage.set(StorageKeys.ID_TOKEN_NONCE, nonce)
        assertEquals("user-vector", manager.loadSession()?.user?.sub)
        storage.set(StorageKeys.ID_TOKEN, token("ES256-id"))
        assertNull(manager.loadSession())
        storage.set(StorageKeys.ID_TOKEN, "eyJhbGciOiJub25lIiwia2lkIjoia2V5IiwidHlwIjoiSldUIn0.e30.")
        assertNull(manager.loadSession())
        assertEquals(1, requests)
    }

    private class MemoryStorage : TokenStorageAdapter {
        private val entries = mutableMapOf<String, String>()
        override suspend fun get(key: String): String? = entries[key]
        override suspend fun set(key: String, value: String) { entries[key] = value }
        override suspend fun clear(key: String) { entries.remove(key) }
        override suspend fun clearAll() { entries.clear() }
    }
}

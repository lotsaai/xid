"""XidClient 与 JwksCache 集成测试。"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from tests.pq_helpers import jwk, sign
from xid.client import XidClient
from xid.exceptions import SessionTokenExchangeError, TokenVerificationError
from xid.jwks import JwksCache


@pytest.fixture(scope="module")
def pq_keypair():
    priv = MLDSA65PrivateKey.generate()
    return priv, priv.public_key()


def _pq_jwks(public_key: Any, kid: str = "preset-kid") -> dict[str, Any]:
    return {"keys": [jwk(public_key, kid)]}


def _make_token(private_key: Any, **claims: Any) -> str:
    now = int(time.time())
    return sign(
        private_key,
        {
            "sub": "usr_preset",
            "iss": "https://xid.dev",
            "aud": "myapp",
            "exp": now + 300,
            "iat": now,
            "nbf": now,
            "tenant_id": "tenant-test",
            **claims,
        },
        {"kid": "preset-kid", "typ": "at+jwt", "alg": "ML-DSA-65"},
    )


class TestPresetJwks:
    async def test_verify_token_without_http(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv)
        client = XidClient(
            issuer="https://xid.dev",
            audience="myapp",
            preset_jwks=_pq_jwks(pub),
        )
        try:
            claims = await client.verify_token(token)
            assert claims.sub == "usr_preset"
        finally:
            await client.aclose()

    async def test_jwks_cache_preset_skips_refresh(self, pq_keypair):
        _priv, pub = pq_keypair
        cache = JwksCache(
            jwks_uri="https://should-not-be-called.example/jwks",
            preset_jwks=_pq_jwks(pub),
        )
        key, alg = await cache.get_key("preset-kid")
        assert alg == "ML-DSA-65"
        assert key is not None


class TestRequestAuthentication:
    async def test_extracts_bearer_before_cookie(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv)
        client = XidClient(
            issuer="https://xid.dev",
            audience="myapp",
            preset_jwks=_pq_jwks(pub),
        )
        try:
            status = await client.authenticate_request(
                headers={"Authorization": f"Bearer {token}"},
                cookies={"__Host-xid.rt.01HZ9K2S": "opaque-refresh"},
            )
            assert status.authenticated
            assert status.claims is not None
            assert status.claims.sub == "usr_preset"
        finally:
            await client.aclose()

    async def test_does_not_treat_implicit_or_core_cookie_as_jwt(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv)
        client = XidClient(
            issuer="https://xid.dev",
            audience="myapp",
            preset_jwks=_pq_jwks(pub),
        )
        try:
            status = await client.authenticate_request(
                headers={},
                cookies={
                    "other": "ignored",
                    "__session": token,
                    "__Host-xid.rt.01HZ9K2S": token,
                },
            )
            assert not status.authenticated
            assert status.claims is None
        finally:
            await client.aclose()

    async def test_explicit_cookie_name_override(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv)
        client = XidClient(
            issuer="https://xid.dev",
            audience="myapp",
            preset_jwks=_pq_jwks(pub),
            cookie_name="__custom_session",
        )
        try:
            status = await client.authenticate_request(
                headers={},
                cookies={
                    "__Host-xid.rt.01HZ9K2S": "ignored",
                    "__custom_session": token,
                },
            )
            assert status.authenticated
        finally:
            await client.aclose()


class TestSessionTokenExchange:
    async def test_exact_same_origin_success_and_complete_cookie_forwarding(self):
        requests: list[httpx.Request] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(200, json={"token": "jwt-value"})

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http_client:
            client = XidClient(issuer="https://app.example")
            try:
                token = await client.exchange_session_token(
                    incoming_request_url="https://app.example/api",
                    cookie_header="__Host-xid.rt.abc=opaque; __Host-xid.active=sess_abc",
                    http_client=http_client,
                )
            finally:
                await client.aclose()

        assert token == "jwt-value"
        assert len(requests) == 1
        assert requests[0].method == "POST"
        assert str(requests[0].url) == "https://app.example/v1/sessions/token"
        assert requests[0].headers["cookie"] == (
            "__Host-xid.rt.abc=opaque; __Host-xid.active=sess_abc"
        )

    async def test_rejects_cross_origin_before_transport(self):
        called = False

        async def handler(_request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200, json={"token": "jwt"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = XidClient(issuer="https://app.example")
            try:
                with pytest.raises(SessionTokenExchangeError, match="same-origin"):
                    await client.exchange_session_token(
                        incoming_request_url="https://app.example/api",
                        cookie_header="__Host-xid.rt.abc=opaque",
                        endpoint="https://xid.dev/v1/sessions/token",
                        http_client=http_client,
                    )
            finally:
                await client.aclose()
        assert not called

    @pytest.mark.parametrize(
        ("status", "body"),
        [
            (302, {"token": "jwt"}),
            (200, {"jwt": "wrong"}),
            (200, {"token": ""}),
            (200, {"token": "jwt", "extra": True}),
        ],
    )
    async def test_rejects_redirect_and_invalid_response(self, status, body):
        async def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(status, json=body, headers={"location": "/sign-in"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            client = XidClient(issuer="https://app.example")
            try:
                with pytest.raises(SessionTokenExchangeError):
                    await client.exchange_session_token(
                        incoming_request_url="https://app.example/api",
                        cookie_header="__Host-xid.rt.abc=opaque",
                        http_client=http_client,
                    )
            finally:
                await client.aclose()


class TestExternalCache:
    async def test_uses_external_cache_on_refresh(self, pq_keypair):
        _priv, pub = pq_keypair
        jwks = _pq_jwks(pub)

        class MemoryCache:
            def __init__(self) -> None:
                self.store: dict[str, str] = {}

            async def get(self, key: str) -> str | None:
                return self.store.get(key)

            async def set(self, key: str, value: str | bytes, ttl: int) -> None:
                self.store[key] = value.decode() if isinstance(value, bytes) else value

        jwks_uri = "https://should-not-be-called.example/jwks"
        cache_impl = MemoryCache()
        cache_impl.store[jwks_uri] = json.dumps(jwks)

        cache = JwksCache(
            jwks_uri=jwks_uri,
            external_cache=cache_impl,
        )
        key, alg = await cache.get_key("preset-kid")
        assert alg == "ML-DSA-65"
        assert key is not None


class TestLoggerHook:
    async def test_logs_unparsable_jwk(self, caplog, pq_keypair):
        _priv, pub = pq_keypair
        jwks = _pq_jwks(pub)
        jwks["keys"].append({"kid": "bad-key", "kty": "AKP", "alg": "ML-DSA-65", "pub": "!!!"})

        logger = logging.getLogger("xid.test")
        with caplog.at_level(logging.WARNING, logger="xid.test"):
            cache = JwksCache("https://xid.dev/jwks", preset_jwks=jwks, logger=logger)
            await cache.get_key("preset-kid")

        assert any(
            "Skipping unparsable ML-DSA-65 JWK" in record.message for record in caplog.records
        )


class TestJtiStoreOnClient:
    async def test_rejects_replayed_jti(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, sub="usr_jti", jti="jti_replay_me")
        seen: set[str] = set()

        async def jti_store(jti: str, _exp: int) -> bool:
            if jti in seen:
                return False
            seen.add(jti)
            return True

        client = XidClient(
            issuer="https://xid.dev",
            audience="myapp",
            preset_jwks=_pq_jwks(pub),
            jti_store=jti_store,
        )
        try:
            await client.verify_token(token)
            with pytest.raises(TokenVerificationError, match="replayed"):
                await client.verify_token(token)
        finally:
            await client.aclose()

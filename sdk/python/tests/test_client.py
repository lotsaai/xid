"""XidClient 与 JwksCache 集成测试。"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from tests.pq_helpers import jwk, sign
from xid import jwks as jwks_module
from xid.client import XidClient
from xid.exceptions import JwksError, SessionTokenExchangeError, TokenVerificationError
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

    async def test_external_snapshot_is_not_trusted_after_store_expiry(self, pq_keypair):
        _priv, snapshot_pub = pq_keypair
        origin_pub = MLDSA65PrivateKey.generate().public_key()
        jwks_uri = "https://issuer.example/jwks"

        class ExpiringCache:
            def __init__(self) -> None:
                self.snapshot: str | None = json.dumps(_pq_jwks(snapshot_pub))
                self.reads = 0

            async def get(self, key: str) -> str | None:
                self.reads += 1
                return self.snapshot

            # Origin writes are not read back, so a later read never sees the origin set.
            async def set(self, key: str, value: str | bytes, ttl: int) -> None:
                pass

        requests = 0

        async def handler(_request: httpx.Request) -> httpx.Response:
            nonlocal requests
            requests += 1
            return httpx.Response(200, json=_pq_jwks(origin_pub))

        store = ExpiringCache()
        cache = JwksCache(jwks_uri=jwks_uri, external_cache=store)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            from_snapshot, _ = await cache.get_key("preset-kid", http_client)
            assert requests == 0

            # The store's entry expires; the snapshot key must not outlive it in memory.
            store.snapshot = None
            from_origin, _ = await cache.get_key("preset-kid", http_client)
            assert requests == 1
            assert from_origin.public_bytes_raw() != from_snapshot.public_bytes_raw()

            # The origin-fetched set is a fresh local hit: no further store read or origin fetch.
            reads = store.reads
            again, _ = await cache.get_key("preset-kid", http_client)
            assert again.public_bytes_raw() == from_origin.public_bytes_raw()
            assert (store.reads, requests) == (reads, 1)


class _SnapshotStore:
    """External JWKS store whose snapshot the test sets; origin writes are not read back."""

    def __init__(self, snapshot: dict[str, Any] | None = None) -> None:
        self.snapshot = snapshot
        self.reads = 0

    async def get(self, key: str) -> str | None:
        self.reads += 1
        return None if self.snapshot is None else json.dumps(self.snapshot)

    async def set(self, key: str, value: str | bytes, ttl: int) -> None:
        pass


class _Origin:
    """JWKS origin that serves scripted responses or awaits scripted handlers; counts requests."""

    def __init__(self, *responses: Any) -> None:
        self.responses = list(responses)
        self.requests = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        response = self.responses[min(self.requests, len(self.responses)) - 1]
        return await response(request) if callable(response) else response


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(jwks_module, "time", SimpleNamespace(monotonic=lambda: now[0]))
    return now


class TestMissRefresh:
    jwks_uri = "https://issuer.example/jwks"

    async def test_empty_store_fetches_origin_once_for_unknown_kid(self, pq_keypair, clock):
        _priv, pub = pq_keypair
        origin = _Origin(httpx.Response(200, json=_pq_jwks(pub, "old")))
        cache = JwksCache(jwks_uri=self.jwks_uri, external_cache=_SnapshotStore())
        async with httpx.AsyncClient(transport=httpx.MockTransport(origin)) as http_client:
            with pytest.raises(TokenVerificationError, match="Public key not found"):
                await cache.get_key("unknown", http_client)
            # The first fetch lacked the kid, so it started the interval.
            with pytest.raises(TokenVerificationError, match="Public key not found"):
                await cache.get_key("unknown", http_client)
        assert origin.requests == 1

    async def test_expired_keys_are_never_served_during_interval_or_outage(self, pq_keypair, clock):
        _priv, old_pub = pq_keypair
        rotated_pub = MLDSA65PrivateKey.generate().public_key()
        old_set = httpx.Response(200, json=_pq_jwks(old_pub, "old"))
        origin = _Origin(
            old_set,
            old_set,
            httpx.Response(503),
            httpx.Response(200, json=_pq_jwks(rotated_pub, "old")),
        )
        store = _SnapshotStore()
        cache = JwksCache(jwks_uri=self.jwks_uri, ttl=1, external_cache=store)
        async with httpx.AsyncClient(transport=httpx.MockTransport(origin)) as http_client:
            await cache.get_key("old", http_client)
            clock[0] += 0.5
            # A warm miss fetches the origin and starts the interval.
            with pytest.raises(TokenVerificationError):
                await cache.get_key("unknown", http_client)
            assert origin.requests == 2

            # The local set expires inside the interval and the store snapshot lacks the kid,
            # so the origin must answer; its outage is a load error, not the expired key.
            clock[0] += 1
            store.snapshot = _pq_jwks(rotated_pub, "new")
            with pytest.raises(JwksError):
                await cache.get_key("old", http_client)
            assert origin.requests == 3

            # A failed expired-cache refresh starts no interval: the next lookup recovers.
            key, _ = await cache.get_key("old", http_client)
            assert key.public_bytes_raw() == rotated_pub.public_bytes_raw()
            assert origin.requests == 4

    async def test_warm_failure_is_shared_by_later_misses_until_recovery(self, pq_keypair, clock):
        _priv, pub = pq_keypair
        known = httpx.Response(200, json=_pq_jwks(pub, "old"))
        origin = _Origin(known, httpx.Response(503), known)
        cache = JwksCache(jwks_uri=self.jwks_uri)
        async with httpx.AsyncClient(transport=httpx.MockTransport(origin)) as http_client:
            await cache.get_key("old", http_client)
            with pytest.raises(JwksError):
                await cache.get_key("a", http_client)
            # An immediate miss for another kid shares the failure, not an unknown kid.
            with pytest.raises(JwksError, match="JWKS refresh failed"):
                await cache.get_key("b", http_client)
            assert origin.requests == 2

            clock[0] += 5
            # The recovered fetch lacks the kid; the earlier failure is not reported again.
            with pytest.raises(TokenVerificationError):
                await cache.get_key("b", http_client)
            with pytest.raises(TokenVerificationError):
                await cache.get_key("c", http_client)
            assert origin.requests == 3

    async def test_interval_starts_when_slow_warm_fetch_ends(self, pq_keypair, clock):
        _priv, pub = pq_keypair
        rotated = _pq_jwks(pub, "old")
        rotated["keys"].append(_pq_jwks(pub, "new")["keys"][0])

        async def slow(_request: httpx.Request) -> httpx.Response:
            clock[0] += 10
            return httpx.Response(200, json=rotated)

        origin = _Origin(httpx.Response(200, json=_pq_jwks(pub, "old")), slow)
        cache = JwksCache(jwks_uri=self.jwks_uri)
        async with httpx.AsyncClient(transport=httpx.MockTransport(origin)) as http_client:
            await cache.get_key("old", http_client)
            # A warm attempt that finds the kid still starts the interval, on completion.
            await cache.get_key("new", http_client)
            clock[0] += 4
            with pytest.raises(TokenVerificationError):
                await cache.get_key("unknown", http_client)
            assert origin.requests == 2
            clock[0] += 1
            with pytest.raises(TokenVerificationError):
                await cache.get_key("unknown", http_client)
            assert origin.requests == 3

    async def test_cancelled_warm_fetch_starts_no_interval(self, pq_keypair, clock):
        _priv, pub = pq_keypair
        started = asyncio.Event()

        async def hang(_request: httpx.Request) -> httpx.Response:
            started.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        known = httpx.Response(200, json=_pq_jwks(pub, "old"))
        origin = _Origin(known, hang, known)
        cache = JwksCache(jwks_uri=self.jwks_uri)
        async with httpx.AsyncClient(transport=httpx.MockTransport(origin)) as http_client:
            await cache.get_key("old", http_client)
            lookup = asyncio.create_task(cache.get_key("unknown", http_client))
            await asyncio.wait_for(started.wait(), timeout=30)
            lookup.cancel()
            with pytest.raises(asyncio.CancelledError):
                await lookup
            with pytest.raises(TokenVerificationError):
                await cache.get_key("unknown", http_client)
            assert origin.requests == 3

    @pytest.mark.parametrize("store", ["absent", "empty", "other"])
    async def test_zero_ttl_fetches_origin_once_per_lookup(self, pq_keypair, store):
        _priv, pub = pq_keypair
        origin = _Origin(httpx.Response(200, json=_pq_jwks(pub)))
        external = {
            "absent": None,
            "empty": _SnapshotStore(),
            "other": _SnapshotStore(_pq_jwks(pub, "other")),
        }[store]
        cache = JwksCache(jwks_uri=self.jwks_uri, ttl=0, external_cache=external)
        async with httpx.AsyncClient(transport=httpx.MockTransport(origin)) as http_client:
            for lookups in (1, 2):
                key, _ = await cache.get_key("preset-kid", http_client)
                assert key.public_bytes_raw() == pub.public_bytes_raw()
                assert origin.requests == lookups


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

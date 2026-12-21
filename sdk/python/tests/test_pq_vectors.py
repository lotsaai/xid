import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from tests.pq_helpers import jwk, sign
from xid.client import XidClient
from xid.exceptions import JwksError, TokenVerificationError
from xid.jwks import JwksCache

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "testdata/pq/vectors.json").read_text())


@pytest.fixture(autouse=True)
def fixed_token_clock(monkeypatch):
    monkeypatch.setattr("xid.verify.time", SimpleNamespace(time=lambda: 1_800_000_000))


async def test_shared_vectors():
    async with XidClient(
        VECTORS["issuer"],
        audience=VECTORS["audience"],
        tenant_id=VECTORS["tenant"],
        preset_jwks=VECTORS["jwks"],
    ) as client:
        claims = await client.verify_token(VECTORS["tokens"]["ML-DSA-65-access"])
        assert claims.sub == "user-vector"
        for name in ("ES256-access", "ES384-access", "ML-DSA-65-id"):
            with pytest.raises(TokenVerificationError):
                await client.verify_token(VECTORS["tokens"][name])


async def test_signed_wrong_tenant_rejected():
    async with XidClient(
        VECTORS["issuer"],
        audience=VECTORS["audience"],
        tenant_id="another-tenant",
        preset_jwks=VECTORS["jwks"],
    ) as client:
        with pytest.raises(TokenVerificationError, match="tenant_id"):
            await client.verify_token(VECTORS["tokens"]["ML-DSA-65-access"])


@pytest.mark.parametrize("cnf", [{"jkt": "synthetic"}, {"x5t#S256": "synthetic"}])
async def test_sender_constrained_access_token_not_accepted_as_bearer(cnf):
    key = MLDSA65PrivateKey.generate()
    token = sign(
        key,
        {
            "iss": VECTORS["issuer"],
            "sub": "user-vector",
            "aud": VECTORS["audience"],
            "tenant_id": VECTORS["tenant"],
            "iat": 1_800_000_000,
            "nbf": 1_800_000_000,
            "exp": 1_800_000_060,
            "cnf": cnf,
        },
        {"alg": "ML-DSA-65", "kid": "bound-vector", "typ": "at+jwt"},
    )
    async with XidClient(
        VECTORS["issuer"],
        audience=VECTORS["audience"],
        tenant_id=VECTORS["tenant"],
        preset_jwks={"keys": [jwk(key.public_key(), "bound-vector")]},
    ) as client:
        with pytest.raises(TokenVerificationError, match="require proof of possession"):
            await client.verify_token(token)


async def test_trusted_jwks_rotation_and_miss_limit():
    old = jwk(MLDSA65PrivateKey.generate().public_key(), "old")
    requests = []

    def handler(request):
        assert str(request.url) == "https://issuer.example/jwks"
        requests.append(request)
        return httpx.Response(200, json={"keys": [old]} if len(requests) == 1 else VECTORS["jwks"])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        cache = JwksCache("https://issuer.example/jwks")
        await cache.get_key("old", http)
        await cache.get_key("vector-ML-DSA-65", http)
        with pytest.raises(TokenVerificationError, match="Public key not found"):
            await cache.get_key("unknown", http)
    assert len(requests) == 2


async def test_no_jwks_redirect_even_with_injected_client():
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://other.example/jwks"})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=True
    ) as http:
        with pytest.raises(JwksError, match="JWKS fetch failed"):
            await JwksCache("https://issuer.example/jwks").get_key("key", http)
    assert seen == ["issuer.example"]


async def test_duplicate_and_private_keys_rejected():
    key = VECTORS["jwks"]["keys"][0]
    with pytest.raises(JwksError, match="Duplicate"):
        JwksCache("https://issuer.example/jwks", preset_jwks={"keys": [key, key]})
    cache = JwksCache("https://issuer.example/jwks", preset_jwks={"keys": [{**key, "priv": None}]})
    with pytest.raises(TokenVerificationError, match="Public key not found"):
        await cache.get_key(key["kid"])

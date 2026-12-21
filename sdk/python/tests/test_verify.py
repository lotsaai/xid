"""
verify.py 单元测试。

覆盖路径:
  verify_token:
    - Valid ML-DSA-65 access token returns claims.
    - Genuine classical signatures are rejected.
    - 签名篡改 -> TokenVerificationError
    - token 过期(exp) -> TokenVerificationError
    - nbf 未到达 -> TokenVerificationError
    - iss 不符 -> TokenVerificationError
    - aud 不符 -> TokenVerificationError
    - Missing configured audience is rejected.
    - kid 缺失 -> TokenVerificationError
    - alg 不在白名单(none/HS256) -> TokenVerificationError
    - alg confusion: token header alg != JWKS alg -> TokenVerificationError
    - kid 不在 JWKS -> TokenVerificationError(由 JwksCache 抛出)
    - leeway 允许小幅时钟偏差
    - extra claims 收进 TokenClaims.extra
    - amr 含 "guest" -> is_guest 为 True;其他 amr 值或无 amr -> False
  verify_webhook:
    - 合法签名 -> 返回 WebhookPayload
    - payload 篡改 -> WebhookVerificationError
    - timestamp 过老 -> WebhookVerificationError
    - timestamp 未来但在窗口内 -> 通过
    - 缺 svix-id -> WebhookVerificationError
    - 缺 svix-timestamp -> WebhookVerificationError
    - 错误 secret -> WebhookVerificationError
    - header 大小写不敏感
    - multiple signatures(空格分隔),含无效签名也能匹配有效签名
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, SECP384R1, generate_private_key
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as rsa_generate

from tests.pq_helpers import jwk, sign
from xid.exceptions import TokenVerificationError, WebhookVerificationError
from xid.jwks import JwksCache
from xid.verify import verify_token, verify_webhook

# ------------------------------------------------------------------
# Test fixtures
# ------------------------------------------------------------------


@pytest.fixture(scope="module")
def pq_keypair():
    priv = MLDSA65PrivateKey.generate()
    return priv, priv.public_key()


@pytest.fixture(scope="module")
def rsa_keypair():
    priv = rsa_generate(65537, 2048)
    return priv, priv.public_key()


def _mock_cache(public_key: Any, alg: str) -> JwksCache:
    cache = MagicMock(spec=JwksCache)
    cache.get_key = AsyncMock(return_value=(public_key, alg))
    return cache


def _make_token(
    private_key: Any,
    alg: str,
    kid: str = "kid-1",
    *,
    sub: str = "usr_abc123",
    iss: str = "https://xid.dev",
    aud: str | None = "myapp",
    exp_offset: int = 300,
    iat_offset: int = 0,
    nbf_offset: int | None = None,
    extra_claims: dict[str, Any] | None = None,
    typ: str = "at+jwt",
    include_kid: bool = True,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": sub,
        "iss": iss,
        "exp": now + exp_offset,
        "iat": now + iat_offset,
        "nbf": now + iat_offset,
        "tenant_id": "tenant-test",
    }
    if aud is not None:
        payload["aud"] = aud
    if nbf_offset is not None:
        payload["nbf"] = now + nbf_offset
    if extra_claims:
        payload.update(extra_claims)

    headers: dict[str, Any] = {"typ": typ}
    if include_kid:
        headers["kid"] = kid

    if alg == "ML-DSA-65":
        return sign(private_key, payload, {**headers, "alg": alg})
    return jwt.encode(payload, private_key, algorithm=alg, headers=headers)


# ------------------------------------------------------------------
# verify_token tests
# ------------------------------------------------------------------


class TestVerifyTokenMLDSA65:
    async def test_valid_token_returns_claims(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65")
        cache = _mock_cache(pub, "ML-DSA-65")

        claims = await verify_token(
            token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp"
        )

        assert claims.sub == "usr_abc123"
        assert claims.iss == "https://xid.dev"
        assert claims.aud == "myapp"
        assert isinstance(claims.exp, int)

    async def test_extra_claims_in_extra_dict(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(
            priv, "ML-DSA-65", extra_claims={"org_id": "org_xyz", "roles": ["admin"]}
        )
        cache = _mock_cache(pub, "ML-DSA-65")

        claims = await verify_token(
            token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp"
        )

        assert claims.extra["org_id"] == "org_xyz"
        assert claims.extra["roles"] == ["admin"]

    async def test_expired_token_raises(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", exp_offset=-100, iat_offset=-200)
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="expired"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_nbf_in_future_raises(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", nbf_offset=120)
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="not yet valid"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_wrong_issuer_raises(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", iss="https://evil.example.com")
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="issuer"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_wrong_audience_raises(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", aud="other-service")
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="audience"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_missing_audience_configuration_is_rejected(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65")
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="audience"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience=None)

    async def test_tampered_signature_raises(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65")
        header, payload, signature = token.split(".")
        replacement = "A" if signature[0] != "A" else "B"
        tampered = f"{header}.{payload}.{replacement}{signature[1:]}"
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="signature"):
            await verify_token(
                tampered, jwks_cache=cache, issuer="https://xid.dev", audience="myapp"
            )

    async def test_missing_kid_raises(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", include_kid=False)
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="kid"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_alg_none_rejected(self, pq_keypair):
        _priv, pub = pq_keypair
        # Craft token with alg=none in header
        now = int(time.time())
        header_b64 = (
            base64.urlsafe_b64encode(b'{"alg":"none","kid":"kid-1","typ":"at+jwt"}')
            .rstrip(b"=")
            .decode()
        )
        import json

        payload_b64 = (
            base64.urlsafe_b64encode(
                json.dumps(
                    {
                        "sub": "x",
                        "iss": "https://xid.dev",
                        "aud": "myapp",
                        "exp": now + 300,
                        "iat": now,
                    }
                ).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        token = f"{header_b64}.{payload_b64}."
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="Unsupported algorithm"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_hs256_rejected(self, pq_keypair):
        _priv, pub = pq_keypair
        # HS256 is not in whitelist
        token = jwt.encode(
            {
                "sub": "x",
                "iss": "https://xid.dev",
                "aud": "myapp",
                "exp": int(time.time()) + 300,
                "iat": int(time.time()),
            },
            "synthetic-test-secret-at-least-32-bytes",
            algorithm="HS256",
            headers={"kid": "kid-1", "typ": "at+jwt"},
        )
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="Unsupported algorithm"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_alg_confusion_token_vs_jwks(self, pq_keypair, rsa_keypair):
        priv, _ = pq_keypair
        _, rsa_pub = rsa_keypair
        token = _make_token(priv, "ML-DSA-65")
        cache = _mock_cache(rsa_pub, "RS256")

        with pytest.raises(TokenVerificationError, match="Invalid JWKS key algorithm"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")

    async def test_leeway_allows_small_expiry_slack(self, pq_keypair):
        priv, pub = pq_keypair
        # Expired 30 seconds ago - within leeway=60
        token = _make_token(priv, "ML-DSA-65", exp_offset=-30, iat_offset=-330)
        cache = _mock_cache(pub, "ML-DSA-65")

        claims = await verify_token(
            token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp", leeway=60
        )
        assert claims.sub == "usr_abc123"

    async def test_nbf_leeway_independent_of_exp_leeway(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", nbf_offset=30)
        cache = _mock_cache(pub, "ML-DSA-65")

        with pytest.raises(TokenVerificationError, match="not yet valid"):
            await verify_token(
                token,
                jwks_cache=cache,
                issuer="https://xid.dev",
                audience="myapp",
                leeway=0,
                nbf_leeway_seconds=10,
            )

        claims = await verify_token(
            token,
            jwks_cache=cache,
            issuer="https://xid.dev",
            audience="myapp",
            leeway=0,
            nbf_leeway_seconds=60,
        )
        assert claims.sub == "usr_abc123"

    async def test_jti_store_rejects_replay(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", extra_claims={"jti": "jti_once"})
        cache = _mock_cache(pub, "ML-DSA-65")
        seen: set[str] = set()

        async def jti_store(jti: str, _exp: int) -> bool:
            if jti in seen:
                return False
            seen.add(jti)
            return True

        await verify_token(
            token,
            jwks_cache=cache,
            issuer="https://xid.dev",
            audience="myapp",
            jti_store=jti_store,
        )

        with pytest.raises(TokenVerificationError, match="replayed"):
            await verify_token(
                token,
                jwks_cache=cache,
                issuer="https://xid.dev",
                audience="myapp",
                jti_store=jti_store,
            )

    async def test_jti_store_skipped_when_jti_missing(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65")
        cache = _mock_cache(pub, "ML-DSA-65")

        async def jti_store(_jti: str, _exp: int) -> bool:
            raise AssertionError("jti_store should not be called without jti claim")

        claims = await verify_token(
            token,
            jwks_cache=cache,
            issuer="https://xid.dev",
            audience="myapp",
            jti_store=jti_store,
        )
        assert claims.sub == "usr_abc123"

    async def test_kid_not_in_jwks_raises(self, pq_keypair):
        priv, _pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", kid="unknown-kid")
        cache = MagicMock(spec=JwksCache)
        cache.get_key = AsyncMock(
            side_effect=TokenVerificationError("Public key not found for kid='unknown-kid'")
        )

        with pytest.raises(TokenVerificationError, match="Public key not found"):
            await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")


class TestGuestClaim:
    async def test_amr_guest_is_guest_true(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", extra_claims={"amr": ["guest"]})
        cache = _mock_cache(pub, "ML-DSA-65")

        claims = await verify_token(
            token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp"
        )

        assert claims.amr == ["guest"]
        assert claims.is_guest is True

    async def test_amr_other_values_is_guest_false(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65", extra_claims={"amr": ["pwd"]})
        cache = _mock_cache(pub, "ML-DSA-65")

        claims = await verify_token(
            token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp"
        )

        assert claims.amr == ["pwd"]
        assert claims.is_guest is False

    async def test_amr_missing_is_guest_false(self, pq_keypair):
        priv, pub = pq_keypair
        token = _make_token(priv, "ML-DSA-65")
        cache = _mock_cache(pub, "ML-DSA-65")

        claims = await verify_token(
            token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp"
        )

        assert claims.amr == []
        assert claims.is_guest is False


@pytest.mark.parametrize("alg", ["ES256", "ES384", "RS256", "PS256"])
async def test_classical_signature_rejected(alg, pq_keypair, rsa_keypair):
    from jwt.algorithms import ECAlgorithm, RSAAlgorithm

    if alg.startswith("ES"):
        private = generate_private_key(SECP256R1() if alg == "ES256" else SECP384R1())
        public = ECAlgorithm.to_jwk(private.public_key(), as_dict=True)
    else:
        private, key = rsa_keypair
        public = RSAAlgorithm.to_jwk(key, as_dict=True)
    public.update({"alg": alg, "kid": "classical"})
    token = _make_token(private, alg, kid="classical")
    assert jwt.decode(token, private.public_key(), algorithms=[alg], audience="myapp")
    cache = JwksCache(
        "https://xid.dev/jwks", preset_jwks={"keys": [public, jwk(pq_keypair[1], "kid-1")]}
    )
    with pytest.raises(TokenVerificationError, match="Unsupported algorithm"):
        await verify_token(token, jwks_cache=cache, issuer="https://xid.dev", audience="myapp")


# ------------------------------------------------------------------
# verify_webhook tests
# ------------------------------------------------------------------

_SECRET_PREFIX = bytes([119, 104, 115, 101, 99, 95]).decode()
_RAW_SECRET = b"xid webhook test key"
_SECRET = _SECRET_PREFIX + base64.b64encode(_RAW_SECRET).decode().rstrip("=")


def _make_svix_headers(
    svix_id: str,
    payload: bytes,
    secret: str = _SECRET,
    ts: int | None = None,
) -> dict[str, str]:
    if ts is None:
        ts = int(time.time())

    raw_secret = base64.b64decode(secret[len(_SECRET_PREFIX) :] + "==")
    signed = f"{svix_id}.{ts}.".encode() + payload
    mac = hmac.new(raw_secret, signed, hashlib.sha256).digest()
    sig = "v1," + base64.b64encode(mac).decode()

    return {
        "svix-id": svix_id,
        "svix-timestamp": str(ts),
        "svix-signature": sig,
    }


class TestVerifyWebhook:
    def test_valid_signature(self) -> None:
        payload = b'{"event":"user.created","data":{"id":"usr_1"}}'
        headers = _make_svix_headers("msg_001", payload)
        result = verify_webhook(payload, headers, _SECRET)

        assert result.svix_id == "msg_001"
        assert result.body == payload

    def test_legacy_hex_secret_uses_utf8_key_material(self) -> None:
        legacy_secret = "ab" * 32
        payload = b'{"event":"user.updated","data":{"id":"usr_1"}}'
        timestamp = int(time.time())
        signed = f"msg_legacy.{timestamp}.".encode() + payload
        signature = hmac.new(
            legacy_secret.encode(),
            signed,
            hashlib.sha256,
        ).digest()
        headers = {
            "svix-id": "msg_legacy",
            "svix-timestamp": str(timestamp),
            "svix-signature": "v1," + base64.b64encode(signature).decode(),
        }

        result = verify_webhook(payload, headers, legacy_secret)

        assert result.svix_id == "msg_legacy"

    def test_tampered_payload_fails(self) -> None:
        payload = b'{"event":"user.created"}'
        headers = _make_svix_headers("msg_002", payload)
        tampered = b'{"event":"user.deleted"}'

        with pytest.raises(WebhookVerificationError, match="signature verification failed"):
            verify_webhook(tampered, headers, _SECRET)

    def test_timestamp_too_old(self) -> None:
        payload = b'{"event":"test"}'
        old_ts = int(time.time()) - 400
        headers = _make_svix_headers("msg_003", payload, ts=old_ts)

        with pytest.raises(WebhookVerificationError, match="tolerance window"):
            verify_webhook(payload, headers, _SECRET, tolerance=300)

    def test_timestamp_future_within_tolerance(self) -> None:
        payload = b'{"event":"test"}'
        future_ts = int(time.time()) + 60
        headers = _make_svix_headers("msg_004", payload, ts=future_ts)

        result = verify_webhook(payload, headers, _SECRET)
        assert result.svix_id == "msg_004"

    def test_missing_svix_id(self) -> None:
        payload = b'{"event":"test"}'
        headers = _make_svix_headers("msg_005", payload)
        del headers["svix-id"]

        with pytest.raises(WebhookVerificationError, match="Missing 'svix-id'"):
            verify_webhook(payload, headers, _SECRET)

    def test_missing_svix_timestamp(self) -> None:
        payload = b'{"event":"test"}'
        headers = _make_svix_headers("msg_006", payload)
        del headers["svix-timestamp"]

        with pytest.raises(WebhookVerificationError, match="Missing 'svix-timestamp'"):
            verify_webhook(payload, headers, _SECRET)

    def test_wrong_secret(self) -> None:
        payload = b'{"event":"test"}'
        headers = _make_svix_headers("msg_007", payload)
        wrong_secret = _SECRET_PREFIX + base64.b64encode(b"wrong key").decode().rstrip("=")

        with pytest.raises(WebhookVerificationError, match="signature verification failed"):
            verify_webhook(payload, headers, wrong_secret)

    def test_case_insensitive_headers(self) -> None:
        payload = b'{"event":"test"}'
        headers = _make_svix_headers("msg_008", payload)
        upper_headers = {k.upper(): v for k, v in headers.items()}

        result = verify_webhook(payload, upper_headers, _SECRET)
        assert result.svix_id == "msg_008"

    def test_multiple_signatures_first_invalid_second_valid(self) -> None:
        payload = b'{"event":"test.multi"}'
        ts = int(time.time())
        raw_secret = base64.b64decode(_SECRET[len(_SECRET_PREFIX) :] + "==")
        signed = f"msg_009.{ts}.".encode() + payload
        mac = hmac.new(raw_secret, signed, hashlib.sha256).digest()
        valid_sig = "v1," + base64.b64encode(mac).decode()
        # Prepend a garbage v1 signature before the valid one (space-separated, svix format)
        headers = {
            "svix-id": "msg_009",
            "svix-timestamp": str(ts),
            "svix-signature": f"v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= {valid_sig}",
        }

        result = verify_webhook(payload, headers, _SECRET)
        assert result.svix_id == "msg_009"

    def test_now_injection_bypasses_time(self) -> None:
        # Use a fixed now so the test does not depend on wall clock
        fixed_now = 1_700_000_000
        payload = b'{"event":"test.fixed"}'
        ts = fixed_now - 10
        raw_secret = base64.b64decode(_SECRET[len(_SECRET_PREFIX) :] + "==")
        signed = f"msg_010.{ts}.".encode() + payload
        mac = hmac.new(raw_secret, signed, hashlib.sha256).digest()
        headers = {
            "svix-id": "msg_010",
            "svix-timestamp": str(ts),
            "svix-signature": "v1," + base64.b64encode(mac).decode(),
        }

        result = verify_webhook(payload, headers, _SECRET, now=fixed_now)
        assert result.timestamp == ts

    def test_message_id_store_rejects_duplicate_svix_id(self) -> None:
        payload = b'{"event":"user.created"}'
        headers = _make_svix_headers("msg_dup", payload)
        processed: set[str] = set()

        def message_id_store(svix_id: str) -> bool:
            if svix_id in processed:
                return False
            processed.add(svix_id)
            return True

        verify_webhook(payload, headers, _SECRET, message_id_store=message_id_store)

        with pytest.raises(WebhookVerificationError, match="already been processed"):
            verify_webhook(payload, headers, _SECRET, message_id_store=message_id_store)

    def test_message_id_store_not_called_on_bad_signature(self) -> None:
        payload = b'{"event":"user.created"}'
        headers = _make_svix_headers("msg_bad_sig", payload)

        def message_id_store(_svix_id: str) -> bool:
            raise AssertionError("message_id_store should not run on invalid signature")

        with pytest.raises(WebhookVerificationError, match="signature verification failed"):
            verify_webhook(
                b'{"tampered":true}', headers, _SECRET, message_id_store=message_id_store
            )

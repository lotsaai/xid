"""
核心验证逻辑。

verify_token  -- networkless JWT 验证(JWKS 拉取后 in-process 验签)
verify_webhook -- svix 风格 HMAC-SHA256 webhook 签名 + 5 分钟时间窗防重放

本模块设计为无状态函数;状态(JWKS 缓存)由调用方(XidClient)持有并注入。
"""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from xid._jose import ALG, SIGNATURE_SIZE, decode_segment, json_object
from xid.exceptions import TokenVerificationError, WebhookVerificationError
from xid.jwks import JwksCache
from xid.models import TokenClaims, WebhookPayload
from xid.types import JtiStore, MessageIdStore

# webhook 时间窗:5 分钟,与 XID 协议约定一致
_WEBHOOK_TOLERANCE_SECONDS = 300

_ACCESS_TOKEN_TYPES = ("at+jwt", "application/at+jwt")


def _numeric_date(payload: dict[str, Any], key: str) -> int | float:
    value = payload.get(key)
    if type(value) not in (int, float) or abs(value) > 2**53 - 1 or not math.isfinite(value):
        raise TokenVerificationError(f"Invalid or missing {key} claim.")
    return value


async def verify_token(
    token: str,
    *,
    jwks_cache: JwksCache,
    issuer: str,
    audience: str | list[str] | None = None,
    http_client: httpx.AsyncClient | None = None,
    leeway: int = 0,
    nbf_leeway_seconds: int | None = None,
    jti_store: JtiStore | None = None,
    tenant_id: str | None = None,
) -> TokenClaims:
    """Verify an XID access token against a trusted JWKS and resource audience."""
    expected = [audience] if isinstance(audience, str) else audience
    if not expected or not all(isinstance(x, str) and x.strip() for x in expected):
        raise TokenVerificationError("A resource audience is required.")
    if not issuer:
        raise TokenVerificationError("An issuer is required.")

    try:
        encoded_header, encoded_payload, encoded_signature = token.split(".")
        header = json_object(decode_segment(encoded_header))
    except (ValueError, RecursionError) as exc:
        raise TokenVerificationError("Malformed JWT header.") from exc
    if header.get("alg") != ALG:
        raise TokenVerificationError("Unsupported algorithm; expected ML-DSA-65.")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise TokenVerificationError("JWT header missing 'kid'.")
    if header.get("typ") not in _ACCESS_TOKEN_TYPES or set(header) != {"alg", "kid", "typ"}:
        raise TokenVerificationError("Invalid access token header.")

    try:
        signature = decode_segment(encoded_signature)
        raw_payload = decode_segment(encoded_payload)
        if len(signature) != SIGNATURE_SIZE:
            raise ValueError("Invalid signature size.")
    except ValueError as exc:
        raise TokenVerificationError("Malformed JWT signature or payload.") from exc
    public_key, resolved_alg = await jwks_cache.get_key(kid, http_client=http_client)
    if resolved_alg != ALG:
        raise TokenVerificationError("Invalid JWKS key algorithm.")
    try:
        public_key.verify(signature, f"{encoded_header}.{encoded_payload}".encode("ascii"))
    except (InvalidSignature, ValueError) as exc:
        raise TokenVerificationError("Token signature verification failed.") from exc
    except UnsupportedAlgorithm as exc:
        raise TokenVerificationError("ML-DSA-65 provider unavailable.") from exc
    try:
        payload = json_object(raw_payload)
    except (ValueError, RecursionError) as exc:
        raise TokenVerificationError("Malformed JWT payload.") from exc

    if payload.get("iss") != issuer:
        raise TokenVerificationError("Invalid issuer.")
    actual = payload.get("aud")
    actual = [actual] if isinstance(actual, str) else actual
    if (
        not isinstance(actual, list)
        or not all(isinstance(x, str) and x.strip() for x in actual)
        or not any(x in actual for x in expected)
    ):
        raise TokenVerificationError("Invalid audience.")
    for field in ("sub", "tenant_id"):
        value = payload.get(field)
        if not isinstance(value, str) or not value.strip():
            raise TokenVerificationError(f"Invalid or missing {field} claim.")
    if tenant_id is not None and payload["tenant_id"] != tenant_id:
        raise TokenVerificationError("Invalid tenant_id claim.")

    exp, iat, nbf = (_numeric_date(payload, key) for key in ("exp", "iat", "nbf"))
    now = time.time()
    if exp <= now - leeway:
        raise TokenVerificationError("Token has expired.")
    nbf_leeway = leeway if nbf_leeway_seconds is None else nbf_leeway_seconds
    if nbf > now + nbf_leeway or iat > now + leeway:
        raise TokenVerificationError("Token is not yet valid.")
    if exp <= iat or exp <= nbf:
        raise TokenVerificationError("Invalid token lifetime.")

    if "cnf" in payload:
        raise TokenVerificationError("Sender-constrained tokens require proof of possession.")
    amr = payload.get("amr", [])
    if not isinstance(amr, list) or not all(isinstance(method, str) for method in amr):
        raise TokenVerificationError("Invalid amr claim.")
    jti = payload.get("jti")
    if "jti" in payload and (not isinstance(jti, str) or not jti.strip()):
        raise TokenVerificationError("Invalid jti claim.")
    if jti_store is not None and jti is not None:
        if not await jti_store(jti, math.ceil(exp)):
            raise TokenVerificationError("Token jti has been replayed.")
    return TokenClaims.from_payload(payload)


def verify_webhook(
    payload: bytes,
    headers: dict[str, str],
    secret: str,
    *,
    tolerance: int = _WEBHOOK_TOLERANCE_SECONDS,
    now: int | None = None,
    message_id_store: MessageIdStore | None = None,
) -> WebhookPayload:
    """
    验证 svix 风格 webhook 签名。

    期望头部(大小写不敏感 -- 调用方负责统一):
        svix-id        -- 消息唯一 ID(防重放用)
        svix-timestamp -- Unix 秒时间戳字符串
        svix-signature -- "v1,<base64>" 格式签名(可多个逗号分隔)

    签名算法:
        HMAC-SHA256(secret_bytes, "{svix_id}.{svix_timestamp}.{payload}")
        secret 格式:"whsec_<base64>"(兼容 svix 客户端);或裸 base64;或裸 hex。
        本实现接受 "whsec_" 前缀后的 base64url 解码字节,以及直接 UTF-8 字节两种形式。

    参数:
        message_id_store -- 可选 hook:svix_id -> bool;True=首次处理,False=已处理(重放)

    异常:
        WebhookVerificationError -- 签名不符或时间窗超限
    """
    lower_headers = {k.lower(): v for k, v in headers.items()}

    svix_id = lower_headers.get("svix-id", "").strip()
    svix_timestamp_str = lower_headers.get("svix-timestamp", "").strip()
    svix_signature = lower_headers.get("svix-signature", "").strip()

    if not svix_id:
        raise WebhookVerificationError("Missing 'svix-id' header.")
    if not svix_timestamp_str:
        raise WebhookVerificationError("Missing 'svix-timestamp' header.")
    if not svix_signature:
        raise WebhookVerificationError("Missing 'svix-signature' header.")

    try:
        svix_timestamp = int(svix_timestamp_str)
    except ValueError as exc:
        raise WebhookVerificationError(
            f"Invalid 'svix-timestamp' value: {svix_timestamp_str!r}"
        ) from exc

    current_time = now if now is not None else int(time.time())
    age = abs(current_time - svix_timestamp)
    if age > tolerance:
        raise WebhookVerificationError(
            f"Webhook timestamp out of tolerance window ({age}s > {tolerance}s). "
            "Possible replay attack or severe clock skew."
        )

    secret_bytes = _parse_webhook_secret(secret)
    signed_content = f"{svix_id}.{svix_timestamp_str}.".encode() + payload
    expected_mac = hmac.new(secret_bytes, signed_content, hashlib.sha256).digest()

    import base64

    verified = False
    for part in svix_signature.split(" "):
        part = part.strip()
        if not part.startswith("v1,"):
            continue
        try:
            sig_bytes = base64.b64decode(part[3:])
        except Exception:
            continue
        if hmac.compare_digest(expected_mac, sig_bytes):
            verified = True
            break

    if not verified:
        raise WebhookVerificationError(
            "Webhook signature verification failed. "
            "Check that the secret matches and the payload was not modified."
        )

    if message_id_store is not None and not message_id_store(svix_id):
        raise WebhookVerificationError(f"Webhook svix-id {svix_id!r} has already been processed.")

    return WebhookPayload(
        svix_id=svix_id,
        timestamp=svix_timestamp,
        body=payload,
    )


def _parse_webhook_secret(secret: str) -> bytes:
    """
    解析 webhook secret 为字节。

    支持格式:
        "whsec_<base64>"  -- svix 标准格式
        裸 base64 字符串  -- 直接 base64 decode
        旧版 64 位小写 hex -- 按 UTF-8 key bytes 使用
        其他              -- 直接 UTF-8 编码作为 key bytes(兼容自定义 secret)
    """
    import base64

    if _is_legacy_webhook_hex_secret(secret):
        return secret.encode("utf-8")

    if secret.startswith("whsec_"):
        raw = secret[len("whsec_") :]
        try:
            return base64.b64decode(raw + "==")
        except Exception as exc:
            raise WebhookVerificationError(
                f"Cannot decode 'whsec_' prefixed secret: {exc}"
            ) from exc

    try:
        return base64.b64decode(secret + "==")
    except Exception:
        pass

    return secret.encode("utf-8")


def _is_legacy_webhook_hex_secret(secret: str) -> bool:
    return len(secret) == 64 and all(char in "0123456789abcdef" for char in secret)

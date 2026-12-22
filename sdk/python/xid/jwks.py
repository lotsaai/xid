"""
JWKS 拉取与缓存。

Only public ML-DSA-65 keys are used for verification.
缓存策略:内存 TTL,默认 3600 秒,与 KV 端 JWKS 缓存 TTL 对齐。
线程安全:用 asyncio.Lock 保护刷新路径(同一进程内单一事件循环场景)。

多进程/多 worker 部署:可注入 ``JwksExternalCache`` 协议实现(Redis / Memcached),
在进程间共享 JWKS 快照,避免每个 worker 独立击穿源站。
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from xid._jose import ALG, PUBLIC_KEY_SIZE, decode_segment, json_object
from xid.exceptions import JwksError, TokenVerificationError
from xid.types import JwksExternalCache

_MISS_REFRESH_INTERVAL = 5.0

# 模块级 logger;调用方可用 set_logger() 注入
_logger: logging.Logger = logging.getLogger("xid.jwks")


def get_logger() -> logging.Logger:
    """返回 SDK 内部使用的 logger 实例。"""
    return _logger


def set_logger(logger: logging.Logger) -> None:
    """注入 SDK 内部 logger(多 worker 可挂到统一 logging 配置)。"""
    global _logger
    _logger = logger


def _unknown_kid(kid: str) -> TokenVerificationError:
    return TokenVerificationError(
        f"Public key not found for kid={kid!r}. "
        "The token may use a rotated key not yet published, or the kid is invalid."
    )


class JwksCache:
    """
    从 JWKS endpoint 拉取公钥并按 kid 缓存。

    用法:
        cache = JwksCache(jwks_uri="https://xid.dev/jwks")
        public_key, algorithm = await cache.get_key(kid="abc123")

    纯 networkless 场景可传入 ``preset_jwks``(JWKS 文档 dict),完全跳过 HTTP。
    """

    def __init__(
        self,
        jwks_uri: str,
        ttl: int = 3600,
        http_timeout: float = 10.0,
        *,
        preset_jwks: dict[str, Any] | None = None,
        logger: logging.Logger | None = None,
        external_cache: JwksExternalCache | None = None,
        external_cache_key: str | None = None,
    ) -> None:
        self._jwks_uri = jwks_uri
        self._ttl = ttl
        self._http_timeout = http_timeout
        self._logger = logger or _logger
        self._external_cache = external_cache
        self._external_cache_key = external_cache_key or jwks_uri
        self._preset = preset_jwks is not None

        # kid -> (public_key_object, algorithm_str)
        self._keys: dict[str, tuple[MLDSA65PublicKey, str]] = {}
        self._fetched_at = float("-inf")
        # End of the last refresh attempt that started the warm-miss interval.
        self._last_attempt_end = float("-inf")
        # Message of the last failed origin fetch, cleared by a successful one.
        self._failure: str | None = None
        self._lock = asyncio.Lock()

        if preset_jwks is not None:
            self._load_keys(preset_jwks)

    def _is_stale(self) -> bool:
        if self._preset:
            return False
        return (time.monotonic() - self._fetched_at) >= self._ttl

    def _load_keys(self, data: dict[str, Any]) -> None:
        """解析 JWKS 文档并更新内存 kid 索引。"""
        self._keys = self._parse_keys(data)
        self._fetched_at = time.monotonic()

    def _parse_keys(self, data: dict[str, Any]) -> dict[str, tuple[MLDSA65PublicKey, str]]:
        keys: dict[str, tuple[MLDSA65PublicKey, str]] = {}
        seen: set[str] = set()
        entries = data.get("keys")
        if not isinstance(entries, list):
            raise JwksError("Invalid JWKS keys array.")
        for jwk in entries:
            if not isinstance(jwk, dict):
                continue
            kid = jwk.get("kid")
            if not isinstance(kid, str) or not kid.strip():
                continue
            if kid in seen:
                raise JwksError("Duplicate JWKS key identifier.")
            seen.add(kid)
            if jwk.get("kty") != "AKP" or jwk.get("alg") != ALG:
                continue
            if (
                "priv" in jwk
                or "d" in jwk
                or jwk.get("use", "sig") != "sig"
                or jwk.get("key_ops", ["verify"]) != ["verify"]
            ):
                continue
            try:
                raw = decode_segment(jwk.get("pub"))
                if len(raw) != PUBLIC_KEY_SIZE:
                    raise ValueError("Invalid ML-DSA-65 public key size.")
                keys[kid] = (MLDSA65PublicKey.from_public_bytes(raw), ALG)
            except ValueError:
                self._logger.warning("Skipping unparsable ML-DSA-65 JWK.")
        return keys

    async def _read_external(self) -> dict[str, tuple[MLDSA65PublicKey, str]] | None:
        """
        Read the external JWKS snapshot; return None on a miss or a parse failure.

        The snapshot is returned without being published: the store enforces its TTL, and a
        local copy would outlive it.
        """
        if self._external_cache is None:
            return None
        cached = await self._external_cache.get(self._external_cache_key)
        if cached is None:
            return None
        try:
            raw = cached if isinstance(cached, bytes) else cached.encode()
            return self._parse_keys(json_object(raw))
        except Exception as exc:
            self._logger.warning(
                "External JWKS cache hit but parse failed for key=%r: %s",
                self._external_cache_key,
                exc,
            )
            return None

    async def _fetch_origin(self, http_client: httpx.AsyncClient | None) -> None:
        """Fetch JWKS from the origin, publish it in memory and write it to the external cache."""
        own_client = http_client is None
        client = http_client or httpx.AsyncClient(timeout=self._http_timeout)
        try:
            url = httpx.URL(self._jwks_uri)
            if url.scheme != "https" or not url.host or url.userinfo or url.fragment:
                raise JwksError("JWKS URI must be a trusted HTTPS URL.")
            resp = await client.get(url, follow_redirects=False)
            resp.raise_for_status()
            data = json_object(resp.content)
        except httpx.HTTPError as exc:
            raise JwksError(f"JWKS fetch failed: {exc}") from exc
        except Exception as exc:
            raise JwksError(f"JWKS parse error: {exc}") from exc
        finally:
            if own_client:
                await client.aclose()

        self._load_keys(data)

        if self._external_cache is not None:
            try:
                await self._external_cache.set(
                    self._external_cache_key,
                    json.dumps(data),
                    self._ttl,
                )
            except Exception as exc:
                self._logger.warning(
                    "Failed to write JWKS to external cache key=%r: %s",
                    self._external_cache_key,
                    exc,
                )

    async def get_key(
        self,
        kid: str,
        http_client: httpx.AsyncClient | None = None,
    ) -> tuple[MLDSA65PublicKey, str]:
        """
        返回 (public_key, algorithm) 元组。

        命中缓存且未过期直接返回;否则刷新一次。
        刷新后仍找不到 kid -> 可能是极罕见的轮换竞态,抛 TokenVerificationError。
        """
        async with self._lock:
            warm = self._preset or not self._is_stale()
            if warm:
                if kid in self._keys:
                    return self._keys[kid]
                if self._preset:
                    raise _unknown_kid(kid)
                # A warm miss inside the interval shares the last attempt's outcome.
                if time.monotonic() - self._last_attempt_end < _MISS_REFRESH_INTERVAL:
                    if self._failure is not None:
                        raise JwksError(f"JWKS refresh failed: {self._failure}")
                    raise _unknown_kid(kid)
            else:
                # Expired local keys are never served: the store or the origin must answer.
                snapshot = await self._read_external()
                if snapshot is not None and kid in snapshot:
                    return snapshot[kid]

            # Cancellation propagates before the interval or outcome is recorded.
            try:
                await self._fetch_origin(http_client)
            except JwksError as exc:
                # Keep only the message: the exception would pin its traceback and request.
                self._failure = str(exc)
                if warm:
                    self._last_attempt_end = time.monotonic()
                raise
            self._failure = None
            if warm or kid not in self._keys:
                self._last_attempt_end = time.monotonic()
            if kid not in self._keys:
                raise _unknown_kid(kid)
            return self._keys[kid]

    def invalidate(self) -> None:
        """手动清空缓存,强制下次请求重新拉 JWKS。预置 JWKS 模式下为 no-op。"""
        if self._preset:
            return
        self._fetched_at = float("-inf")

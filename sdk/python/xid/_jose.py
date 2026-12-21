"""Compact JWS encoding and the XID ML-DSA-65 profile."""

import base64
import json
import re
from typing import Any

ALG = "ML-DSA-65"
PUBLIC_KEY_SIZE = 1952
SIGNATURE_SIZE = 3309
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


def decode_segment(segment: str) -> bytes:
    if not isinstance(segment, str) or not _BASE64URL.fullmatch(segment):
        raise ValueError("Invalid base64url segment.")
    decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    if base64.urlsafe_b64encode(decoded).decode().rstrip("=") != segment:
        raise ValueError("Noncanonical base64url segment.")
    return decoded


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON member.")
        obj[key] = value
    return obj


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def json_object(raw: bytes) -> dict[str, Any]:
    obj = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
    )
    if not isinstance(obj, dict):
        raise ValueError("Expected a JSON object.")
    return obj

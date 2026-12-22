import base64
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def sign(key: MLDSA65PrivateKey, payload: dict[str, Any], header: dict[str, Any]) -> str:
    encoded = b64(json.dumps(header).encode()) + "." + b64(json.dumps(payload).encode())
    return encoded + "." + b64(key.sign(encoded.encode("ascii")))


def jwk(key: MLDSA65PublicKey, kid: str) -> dict[str, str]:
    return {
        "alg": "ML-DSA-65",
        "kty": "AKP",
        "kid": kid,
        "pub": b64(key.public_bytes_raw()),
        "use": "sig",
    }

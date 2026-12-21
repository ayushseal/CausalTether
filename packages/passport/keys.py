"""Ed25519 key handling using process memory and optional environment input."""

import base64
import binascii
import os
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def encode_base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_base64url(value: str, size: int) -> bytes:
    if len(value) != (size * 8 + 5) // 6 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid base64url encoding")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error:
        raise ValueError("Invalid base64url encoding") from None
    if len(raw) != size or encode_base64url(raw) != value:
        raise ValueError("Invalid base64url encoding")
    return raw


def generate_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def load_signing_key(env_var: str) -> Ed25519PrivateKey:
    """Load an unpadded base64url 32-byte Ed25519 seed from the environment."""
    seed = os.environ.get(env_var)
    if seed is None:
        raise ValueError("Signing key environment variable is missing")
    return Ed25519PrivateKey.from_private_bytes(decode_base64url(seed, 32))


def export_public_key(key: Ed25519PublicKey) -> str:
    return encode_base64url(key.public_bytes_raw())


def load_public_key(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(decode_base64url(value, 32))


def verify_signature(key: Ed25519PublicKey, message: bytes, signature: str) -> bool:
    try:
        key.verify(decode_base64url(signature, 64), message)
    except (InvalidSignature, ValueError):
        return False
    return True

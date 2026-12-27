"""Cryptographic helpers (Ed25519, SHA-256, request signing, name normalization)."""

import base64
import hashlib
import json
import re
import time
import unicodedata
import uuid
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

# Minimal confusable map for common lookalike characters (Cyrillic & Greek -> ASCII)
_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0410": "a",  # Cyrillic А
        "\u0415": "e",  # Cyrillic Е
        "\u041e": "o",  # Cyrillic О
        "\u0420": "p",  # Cyrillic Р
        "\u0421": "c",  # Cyrillic С
        "\u0425": "x",  # Cyrillic Х
        "\u03b1": "a",  # Greek α
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03b5": "e",  # Greek ε
        "\u0391": "a",  # Greek Α
        "\u039f": "o",  # Greek Ο
        "0": "o",
        "1": "l",
    }
)


def generate_keypair() -> tuple[str, str]:
    """Generate a new Ed25519 key pair encoded as raw base64 strings."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_bytes = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return (
        base64.b64encode(priv_bytes).decode("ascii"),
        base64.b64encode(pub_bytes).decode("ascii"),
    )


def derive_id(public_key_b64: str, prefix: str = "agent") -> str:
    """Derive a stable identifier from the SHA-256 hash of a public key."""
    digest = hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()[:16]
    return f"{prefix}_{digest}"


def sha256_hex(data: bytes) -> str:
    """Return the hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> bytes:
    """Serialize a Python object into deterministic UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sign_bytes(private_key_b64: str, message: bytes) -> str:
    """Sign raw bytes with a base64-encoded Ed25519 private key."""
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    sig = priv.sign(message)
    return base64.b64encode(sig).decode("ascii")


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify an Ed25519 signature. Returns False on any invalid key/sig/format."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        sig = base64.b64decode(signature_b64)
        pub.verify(sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def build_request_signing_payload(
    method: str,
    path_with_query: str,
    body_bytes: bytes,
    timestamp: str,
    nonce: str,
) -> bytes:
    """Build the canonical message signed on every authenticated agent request."""
    body_hash = sha256_hex(body_bytes)
    canonical = "\n".join(
        [
            method.upper(),
            path_with_query,
            body_hash,
            str(timestamp),
            nonce,
        ]
    )
    return canonical.encode("utf-8")


def sign_request_headers(
    agent_id: str,
    private_key_b64: str,
    method: str,
    path_with_query: str,
    body_bytes: bytes = b"",
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Generate the four X-Agent-* authentication headers for an HTTP request."""
    ts = str(int(time.time())) if timestamp is None else str(timestamp)
    nc = uuid.uuid4().hex if nonce is None else nonce
    payload = build_request_signing_payload(method, path_with_query, body_bytes, ts, nc)
    sig = sign_bytes(private_key_b64, payload)
    return {
        "X-Agent-Id": agent_id,
        "X-Timestamp": ts,
        "X-Nonce": nc,
        "X-Signature": sig,
    }


def owner_registration_payload(name: str, public_key: str, timestamp: str) -> bytes:
    """Canonical payload an owner signs to prove possession of its private key."""
    return canonical_json(
        {
            "action": "owner_register",
            "name": name,
            "public_key": public_key,
            "timestamp": str(timestamp),
        }
    )


def normalize_name(name: str) -> str:
    """Normalize an agent name to reject case, spacing, punctuation, and lookalike spoofs."""
    normalized = unicodedata.normalize("NFKC", name).strip().lower()
    normalized = normalized.translate(_CONFUSABLES)
    # Remove spaces, hyphens, underscores, dots, and other non-alphanumeric chars
    normalized = re.sub(r"[^a-z0-9]", "", normalized)
    return normalized

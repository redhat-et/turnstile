"""API key generation/hashing and HMAC-signed session/CSRF tokens.

API key format:  ts-<keyid>_<secret>
  - keyid:  12 random bytes (96 bits) -> base62 (~16 chars); embedded per-key salt
  - secret: 32 random bytes (256 bits) -> base62 (~43 chars)
Stored:      SHA-256("ts-:" + keyid + "\x00" + secret), hex. Never the plaintext.
The keyid rides inside the key, so the hash is deterministic and a unique-index
lookup by key_hash works (same pattern as maas-api). The "\x00" delimiter
blocks length-ambiguity; comparisons are constant-time.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import urllib.parse
from datetime import datetime, timedelta, timezone

from .config import config

KEY_PREFIX = "ts-"
MGMT_KEY_PREFIX = "tm-"
_KEYID_BYTES = 12
_SECRET_BYTES = 32
_DISPLAY_KEYID_CHARS = 12

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _encode_base62(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    if n == 0:
        return _B62[0]
    out: list[str] = []
    while n:
        n, rem = divmod(n, 62)
        out.append(_B62[rem])
    return "".join(reversed(out))


def generate_key() -> tuple[str, str, str]:
    """Generate a new API key. Returns (plaintext_key, key_hash, display_prefix)."""
    keyid = _encode_base62(secrets.token_bytes(_KEYID_BYTES))
    secret = _encode_base62(secrets.token_bytes(_SECRET_BYTES))
    plaintext = f"{KEY_PREFIX}{keyid}_{secret}"
    key_hash = hash_parts(keyid, secret)
    prefix = f"{KEY_PREFIX}{keyid[:_DISPLAY_KEYID_CHARS]}..."
    return plaintext, key_hash, prefix


def generate_mgmt_key() -> tuple[str, str, str]:
    """Generate a tm- management key. Returns (plaintext_key, key_hash, display_prefix)."""
    keyid = _encode_base62(secrets.token_bytes(_KEYID_BYTES))
    secret = _encode_base62(secrets.token_bytes(_SECRET_BYTES))
    plaintext = f"{MGMT_KEY_PREFIX}{keyid}_{secret}"
    key_hash = hash_parts(keyid, secret)
    prefix = f"{MGMT_KEY_PREFIX}{keyid[:_DISPLAY_KEYID_CHARS]}..."
    return plaintext, key_hash, prefix


def parse_mgmt_key(key: str) -> tuple[str, str]:
    """Split a tm- key into (keyid, secret). Raises ValueError on bad format."""
    if not key.startswith(MGMT_KEY_PREFIX):
        raise ValueError("invalid key prefix")
    body = key[len(MGMT_KEY_PREFIX):]
    parts = body.split("_", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("invalid key format")
    return parts[0], parts[1]


def parse_key(key: str) -> tuple[str, str]:
    """Split a key into (keyid, secret). Raises ValueError on bad format."""
    if not key.startswith(KEY_PREFIX):
        raise ValueError("invalid key prefix")
    body = key[len(KEY_PREFIX):]
    parts = body.split("_", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("invalid key format")
    return parts[0], parts[1]


def hash_key(key: str) -> str:
    keyid, secret = parse_key(key)
    return hash_parts(keyid, secret)


def hash_mgmt_key(key: str) -> str:
    keyid, secret = parse_mgmt_key(key)
    return hash_parts(keyid, secret)


def hash_parts(keyid: str, secret: str) -> str:
    return hashlib.sha256(f"ts-:{keyid}\x00{secret}".encode()).hexdigest()


def verify_key(key: str, stored_hash: str) -> bool:
    try:
        computed = hash_key(key)
    except ValueError:
        return False
    return hmac.compare_digest(computed, stored_hash)


# --------------------------------------------------------------------------- sessions

def _session_mac(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(config.SESSION_SECRET.encode(), raw, hashlib.sha256).hexdigest()


def sign_session(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    mac = _session_mac(payload)
    return mac + "." + urllib.parse.quote(raw.decode())


def verify_session(token: str) -> dict | None:
    try:
        mac, raw = token.split(".", 1)
        raw_b = urllib.parse.unquote(raw).encode()
        expected = hmac.new(config.SESSION_SECRET.encode(), raw_b, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            return None
        payload = json.loads(raw_b)
        if payload.get("exp", 0) < datetime.now(timezone.utc).timestamp():
            return None
        return payload
    except (ValueError, KeyError, json.JSONDecodeError):
        return None


def csrf_token(user_id: str) -> str:
    """Per-user deterministic CSRF token (HMAC over the user id)."""
    return hmac.new(config.SESSION_SECRET.encode(), f"csrf:{user_id}".encode(), hashlib.sha256).hexdigest()


def verify_csrf(user_id: str, token: str | None) -> bool:
    return bool(token) and hmac.compare_digest(token or "", csrf_token(user_id))

"""Argus CSRF — Python port (zero deps). Mirrors node signNonce + verify."""
from __future__ import annotations
import base64
import hashlib
import hmac


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def sign_nonce(secret: str, nonce: str) -> str:
    return b64url(hmac.new(secret.encode(), nonce.encode(), hashlib.sha256).digest())


def _ct_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def verify(cookie_token: str | None, submitted: str | None, secret: str) -> bool:
    if not cookie_token or not submitted:
        return False
    dot = cookie_token.find(".")
    if dot <= 0 or dot == len(cookie_token) - 1:
        return False
    nonce, sig = cookie_token[:dot], cookie_token[dot + 1:]
    if not _ct_equal(sig, sign_nonce(secret, nonce)):
        return False
    return _ct_equal(cookie_token, submitted)


class Synchronizer:
    """Stateful mode over any store implementing get/set."""

    def __init__(self, secret: str, store, ttl_sec: int = 3600):
        self.secret = secret
        self.store = store
        self.ttl = ttl_sec

    def issue(self, session_id: str) -> str:
        import secrets
        nonce = b64url(secrets.token_bytes(18))
        token = f"{nonce}.{sign_nonce(self.secret, nonce)}"
        self.store.set(f"csrf:{session_id}", token, self.ttl)
        return token

    def verify(self, session_id: str, submitted: str | None) -> bool:
        stored = self.store.get(f"csrf:{session_id}")
        return bool(stored) and bool(submitted) and _ct_equal(stored, submitted)

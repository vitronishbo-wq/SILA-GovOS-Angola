from __future__ import annotations

import hashlib
import hmac
import re
import secrets

IDENTIFIER_RE = re.compile(r"^[a-z0-9._@\-]+$")
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64


def normalize_identifier(value: str) -> str | None:
    cleaned = value.strip().lower()
    if len(cleaned) < 3 or len(cleaned) > 120:
        return None
    if not IDENTIFIER_RE.match(cleaned):
        return None
    return cleaned


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = salt_hex or secrets.token_hex(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    ).hex()
    return derived, salt


def verify_password(password: str, expected_hash: str, salt_hex: str) -> bool:
    candidate, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(candidate, expected_hash)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def timing_safe_equal(provided: str | None, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


class LoginRateLimiter:
    """In-memory attempt limiter (use Redis/shared store for multi-worker deployments)."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 900) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._buckets: dict[str, tuple[int, float]] = {}

    def check(self, key: str, now: float) -> tuple[bool, int]:
        entry = self._buckets.get(key)
        if not entry or now >= entry[1]:
            return True, 0
        count, reset_at = entry
        if count >= self._max_attempts:
            return False, max(1, int(reset_at - now))
        return True, 0

    def register_failure(self, key: str, now: float) -> tuple[bool, int]:
        entry = self._buckets.get(key)
        if not entry or now >= entry[1]:
            self._buckets[key] = (1, now + self._window_seconds)
            return False, 0
        count = entry[0] + 1
        reset_at = entry[1]
        self._buckets[key] = (count, reset_at)
        if count >= self._max_attempts:
            return True, max(1, int(reset_at - now))
        return False, 0

    def clear(self, key: str) -> None:
        self._buckets.pop(key, None)


ROLE_MATRIX: dict[str, tuple[str, list[str]]] = {
    "administrator": (
        "Administrador do Sistema",
        [
            "shell:access",
            "search:execute",
            "documents:read",
            "media:ingest",
            "audit:read",
            "audit:read:global",
            "access:read",
            "system:read",
            "metadata:read",
            "metadata:write",
            "crosslink:execute",
            "jobs:read",
            "jobs:cancel",
        ],
    ),
    "analyst": (
        "Analista Autorizado",
        [
            "shell:access",
            "search:execute",
            "documents:read",
            "media:ingest",
            "system:read",
            "metadata:read",
            "metadata:write",
            "crosslink:execute",
            "jobs:read",
            "jobs:cancel",
        ],
    ),
    "auditor": (
        "Auditor de Segurança",
        [
            "shell:access",
            "audit:read",
            "audit:read:global",
            "access:read",
            "system:read",
            "metadata:read",
            "jobs:read",
        ],
    ),
}

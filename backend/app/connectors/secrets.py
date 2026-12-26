from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

# Only valid reference identifiers are allowed (never arbitrary raw secret strings).
_ENV_REF_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_VAULT_PREFIXES = ("vault://", "secret://", "gsm://")

SecretProvider = Callable[[str], str | None]


@dataclass(frozen=True, slots=True)
class SecretResolution:
    """Outcome of resolving a secret reference without exposing raw values in summaries."""

    configured: bool
    resolved: bool
    value: str | None = None
    reason: str | None = None

    def redacted_status(self) -> dict[str, object]:
        return {
            "configured": self.configured,
            "resolved": self.resolved,
            "reason": self.reason,
        }


def resolve_secret_ref(
    ref: str | None,
    *,
    env: Mapping[str, str] | None = None,
    secret_provider: SecretProvider | None = None,
) -> SecretResolution:
    """Resolve a declarative secret reference strictly via env var or configured vault provider.

    Security guarantees:
      - Never treats the reference string itself as a credential value.
      - Never returns or logs the secret value in diagnostic summaries.
      - Fails closed (resolved=False) if the reference format is invalid,
        no vault provider is configured, or the target variable is unset/empty.
    """
    if ref is None or not ref.strip():
        return SecretResolution(configured=False, resolved=False, value=None, reason="NOT_CONFIGURED")

    cleaned = ref.strip()

    if cleaned.startswith(_VAULT_PREFIXES):
        if secret_provider is None:
            return SecretResolution(
                configured=True,
                resolved=False,
                value=None,
                reason="VAULT_NOT_CONFIGURED",
            )
        try:
            secret = secret_provider(cleaned)
        except Exception:
            return SecretResolution(
                configured=True,
                resolved=False,
                value=None,
                reason="VAULT_ERROR",
            )
        if not isinstance(secret, str) or not secret.strip():
            return SecretResolution(
                configured=True,
                resolved=False,
                value=None,
                reason="SECRET_NOT_RESOLVED",
            )
        return SecretResolution(configured=True, resolved=True, value=secret, reason=None)

    if not _ENV_REF_RE.match(cleaned):
        return SecretResolution(
            configured=True,
            resolved=False,
            value=None,
            reason="INVALID_SECRET_REF",
        )

    source = os.environ if env is None else env
    raw_value = source.get(cleaned)
    if not isinstance(raw_value, str) or not raw_value.strip():
        return SecretResolution(
            configured=True,
            resolved=False,
            value=None,
            reason="SECRET_NOT_RESOLVED",
        )

    return SecretResolution(configured=True, resolved=True, value=raw_value, reason=None)

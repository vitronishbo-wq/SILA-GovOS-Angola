from __future__ import annotations

import os
from collections.abc import Mapping

from .types import CONNECTOR_DOMAINS, ConnectorConfig, ConnectorMode

DEFAULT_MODE = ConnectorMode.SIMULATED
DEFAULT_TIMEOUT_MS = 5000
DEFAULT_MAX_RETRIES = 2
DEFAULT_MAX_CONCURRENCY = 4

_VALID_MODES = {mode.value: mode for mode in ConnectorMode}


def _env_prefix(domain: str) -> str:
    return f"CONNECTOR_{domain.upper()}"


def _parse_mode(raw: str | None, domain: str) -> ConnectorMode:
    if raw is None or not raw.strip():
        return DEFAULT_MODE
    normalized = raw.strip().lower()
    mode = _VALID_MODES.get(normalized)
    if mode is None:
        allowed = ", ".join(sorted(_VALID_MODES))
        raise ValueError(
            f"CONNECTOR_{domain.upper()}_MODE inválido: '{raw}'. Permitidos: {allowed}."
        )
    return mode


def _parse_bounded_int(
    raw: str | None,
    *,
    default: int,
    minimum: int,
    maximum: int,
    var_name: str,
) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{var_name} deve ser um inteiro válido.") from exc
    if value < minimum or value > maximum:
        raise ValueError(f"{var_name} deve estar entre {minimum} e {maximum}.")
    return value


def _clean_optional(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    return cleaned or None


def load_connector_config(
    domain: str,
    env: Mapping[str, str] | None = None,
) -> ConnectorConfig:
    """Load declarative connector configuration from environment variables.

    Reads:
      - CONNECTOR_<DOMINIO>_MODE (simulated|live|disabled; default: simulated)
      - CONNECTOR_<DOMINIO>_BASE_URL
      - CONNECTOR_<DOMINIO>_TIMEOUT_MS
      - CONNECTOR_<DOMINIO>_MAX_RETRIES
      - CONNECTOR_<DOMINIO>_API_KEY_REF (env var name/reference only, never raw secret)
    """
    if domain not in CONNECTOR_DOMAINS:
        raise ValueError(f"Domínio de conector desconhecido: {domain}")
    source = os.environ if env is None else env
    prefix = _env_prefix(domain)

    mode = _parse_mode(source.get(f"{prefix}_MODE"), domain)
    base_url = _clean_optional(source.get(f"{prefix}_BASE_URL"))
    timeout_ms = _parse_bounded_int(
        source.get(f"{prefix}_TIMEOUT_MS"),
        default=DEFAULT_TIMEOUT_MS,
        minimum=1,
        maximum=120_000,
        var_name=f"{prefix}_TIMEOUT_MS",
    )
    max_retries = _parse_bounded_int(
        source.get(f"{prefix}_MAX_RETRIES"),
        default=DEFAULT_MAX_RETRIES,
        minimum=0,
        maximum=5,
        var_name=f"{prefix}_MAX_RETRIES",
    )
    api_key_ref = _clean_optional(source.get(f"{prefix}_API_KEY_REF"))

    return ConnectorConfig(
        domain=domain,
        mode=mode,
        base_url=base_url,
        timeout_ms=timeout_ms,
        max_retries=max_retries,
        api_key_ref=api_key_ref,
        max_concurrency=DEFAULT_MAX_CONCURRENCY,
    )


def load_all_connector_configs(
    env: Mapping[str, str] | None = None,
) -> dict[str, ConnectorConfig]:
    """Load configuration for every registered connector domain."""
    return {domain: load_connector_config(domain, env=env) for domain in CONNECTOR_DOMAINS}

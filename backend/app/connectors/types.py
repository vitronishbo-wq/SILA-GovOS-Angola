from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Final

CONNECTOR_CONTRACT_VERSION: Final[str] = "v1"

CONNECTOR_DOMAINS: Final[tuple[str, ...]] = (
    "consulta_entidade",
    "registo_fiscal",
    "registo_automovel",
    "fontes_abertas",
)

CANONICAL_ENVELOPE_FIELDS: Final[tuple[str, ...]] = (
    "status",
    "source_id",
    "contract_version",
    "fetched_at_utc",
    "correlation_id",
    "is_synthetic",
    "payload",
    "error_code",
    "latency_ms",
)

CONNECTOR_STATUS_VALUES: Final[frozenset[str]] = frozenset(
    {"SIMULADO", "LIGADO", "INDISPONIVEL", "ERRO"}
)

KNOWN_ERROR_CODES: Final[frozenset[str]] = frozenset(
    {
        "CONNECTOR_DISABLED",
        "ADAPTER_NOT_CONFIGURED",
        "ENDPOINT_NOT_CONFIGURED",
        "INVALID_ENDPOINT_URL",
        "SECRET_NOT_CONFIGURED",
        "SECRET_NOT_RESOLVED",
        "INVALID_SECRET_REF",
        "VAULT_NOT_CONFIGURED",
        "CONNECTIVITY_NOT_VERIFIED",
        "CONNECTIVITY_PROBE_EXPIRED",
        "MOCK_REJECTED_IN_LIVE_MODE",
        "INVALID_UPSTREAM_PAYLOAD",
        "INVALID_CONTRACT_VERSION",
        "TIMEOUT",
        "CONNECTION_ERROR",
        "BULKHEAD_SATURATED",
        "RETRY_BLOCKED_NON_IDEMPOTENT",
        "CONNECTOR_EXCEPTION",
        "AUDIT_LOG_FAILED",
    }
)


class ConnectorStatus(str, Enum):
    """Canonical availability/outcome state returned by every connector."""

    SIMULADO = "SIMULADO"
    LIGADO = "LIGADO"
    INDISPONIVEL = "INDISPONIVEL"
    ERRO = "ERRO"


class ConnectorMode(str, Enum):
    """Explicit runtime mode resolved from CONNECTOR_<DOMINIO>_MODE."""

    SIMULATED = "simulated"
    LIVE = "live"
    DISABLED = "disabled"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_valid_utc_iso(value: Any) -> bool:
    """Return True strictly when value is a valid timezone-aware UTC ISO-8601 string."""
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return False
    if parsed.tzinfo is None:
        return False
    offset = parsed.utcoffset()
    return offset is not None and offset.total_seconds() == 0


def normalize_correlation_id(correlation_id: str | None) -> str:
    """Preserve non-blank caller correlation IDs without regenerating; otherwise generate UUIDv4."""
    import uuid

    if isinstance(correlation_id, str):
        cleaned = correlation_id.strip()
        if cleaned:
            return cleaned
    return str(uuid.uuid4())


def normalize_error_code(error_code: str | None) -> str | None:
    """Keep error codes strictly separated from status literals."""
    if error_code is None:
        return None
    cleaned = str(error_code).strip().upper()
    if not cleaned:
        return None
    if cleaned in CONNECTOR_STATUS_VALUES:
        return "CONNECTOR_EXCEPTION"
    return cleaned


@dataclass(frozen=True, slots=True)
class ConnectorConfig:
    """Declarative connector configuration without raw secrets."""

    domain: str
    mode: ConnectorMode = ConnectorMode.SIMULATED
    base_url: str | None = None
    timeout_ms: int = 5000
    max_retries: int = 2
    api_key_ref: str | None = None
    max_concurrency: int = 4

    def __post_init__(self) -> None:
        if self.domain not in CONNECTOR_DOMAINS:
            raise ValueError(f"Domínio de conector desconhecido: {self.domain}")
        if self.timeout_ms < 1 or self.timeout_ms > 120_000:
            raise ValueError("timeout_ms deve estar entre 1 e 120000.")
        if self.max_retries < 0 or self.max_retries > 5:
            raise ValueError("max_retries deve estar entre 0 e 5.")
        if self.max_concurrency < 1 or self.max_concurrency > 64:
            raise ValueError("max_concurrency deve estar entre 1 e 64.")

    def redacted_summary(self) -> dict[str, Any]:
        """Safe diagnostic snapshot containing only references, never secrets."""
        return {
            "domain": self.domain,
            "mode": self.mode.value,
            "base_url_configured": bool(self.base_url),
            "timeout_ms": self.timeout_ms,
            "max_retries": self.max_retries,
            "api_key_ref": self.api_key_ref,
            "max_concurrency": self.max_concurrency,
        }


@dataclass(frozen=True, slots=True)
class ConnectorEnvelope:
    """Canonical response envelope returned by all connector ports and adapters."""

    status: ConnectorStatus
    source_id: str
    contract_version: str
    fetched_at_utc: str
    correlation_id: str
    is_synthetic: bool
    payload: dict[str, Any] | list[dict[str, Any]] | None
    error_code: str | None
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "source_id": self.source_id,
            "contract_version": self.contract_version,
            "fetched_at_utc": self.fetched_at_utc,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
            "payload": self.payload,
            "error_code": self.error_code,
            "latency_ms": round(float(self.latency_ms), 3),
        }

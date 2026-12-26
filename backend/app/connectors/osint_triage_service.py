"""Authoritative backend service integrating existing OSINT adapters and fail-closed triage.

Pure stdlib module (no DB driver, FastAPI, or network imports here).
- Reuses ``OsmNominatimProvider``, ``RdapNetworkProvider``, ``GdeltEventsProvider``,
  and ``GleifEntitiesProvider`` directly from ``.osint_providers`` (zero duplication).
- Enforces central PEP policies (``OSINT_RESOURCE_POLICIES`` and ``PROTECTED_RESOURCE_POLICIES``)
  and mandatory fail-closed audit logging before returning results.
- Never fabricates ``LIGADO``/``LIVE`` status, timestamps, metrics, or triage records.
- Triage storage fails closed with ``TRIAGE_STORAGE_NOT_CONFIGURED`` (503) until an
  approved persistent migration/repository is explicitly configured.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from ..authz_abac import SubjectClaims
from ..pep import (
    OSINT_RESOURCE_POLICIES,
    AuditWriter,
    PolicyAuditError,
    PolicyDeniedError,
    TrustedPolicyConfig,
    enforce_policy,
)
from .http_adapter import validate_endpoint_url
from .osint_providers import (
    OSINT_DEFAULT_ENDPOINTS,
    OSINT_PROVIDERS,
    BaseOsintProvider,
    GdeltEventsProvider,
    GleifEntitiesProvider,
    OsmNominatimProvider,
    OsintSettings,
    RdapNetworkProvider,
    load_osint_settings,
)
from .service import AuditPersistenceError, ConnectorValidationError
from .types import (
    ConnectorStatus,
    normalize_correlation_id,
    utc_now_iso,
)

TRIAGE_STORAGE_NOT_CONFIGURED: Final[str] = "TRIAGE_STORAGE_NOT_CONFIGURED"
TRIAGE_MUTATION_DISABLED: Final[str] = "TRIAGE_MUTATION_DISABLED"
_MAX_ITEM_ID_LEN: Final[int] = 80
_SAFE_ITEM_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:-]+$")
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{3,4}(?!\d)"
)


class TriageStorageNotConfiguredError(RuntimeError):
    """Raised when triage is accessed without an approved persistent storage backend."""

    def __init__(
        self,
        message: str = "Armazenamento persistente de triagem não configurado neste ambiente.",
        *,
        error_code: str = TRIAGE_STORAGE_NOT_CONFIGURED,
        provenance: dict[str, Any] | None = None,
    ) -> None:
        self.error_code = error_code
        self.mode = "unavailable"
        self.health = ConnectorStatus.INDISPONIVEL.value
        self.provenance = provenance or {}
        super().__init__(message)

    def to_response_payload(self) -> dict[str, Any]:
        return {
            "code": self.error_code,
            "error": str(self),
            "mode": self.mode,
            "health": self.health,
            "error_code": self.error_code,
            "storage_mode": "unavailable",
            "repository_available": False,
            "is_synthetic": False,
            "items": [],
            "total": 0,
            "actionsEnabled": False,
            "actionsDisabledReason": (
                "Persistência e mutações de triagem bloqueadas até migração homologada "
                "e configuração de repositório persistente."
            ),
            "provenance": dict(self.provenance),
        }


def _hash_short(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _sanitize_detail(text: str, *, max_len: int = 200) -> str:
    cleaned = " ".join(text.split())
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    return cleaned[:max_len]


def _emit_mandatory_audit(
    audit_writer: AuditWriter | None,
    event: str,
    actor: str,
    outcome: str,
    ip: str,
    detail: str,
) -> None:
    if audit_writer is None:
        raise AuditPersistenceError("Writer de auditoria obrigatório não configurado.")
    try:
        audit_writer(event, actor, outcome, ip, _sanitize_detail(detail))
    except (AuditPersistenceError, PolicyAuditError):
        raise
    except Exception as exc:
        raise AuditPersistenceError("Falha ao persistir evento de auditoria OSINT/triagem.") from exc


@dataclass(frozen=True, slots=True)
class OsintProviderRegistry:
    """Immutable container wrapping existing concrete OSINT provider adapters."""

    providers: Mapping[str, BaseOsintProvider]
    settings: OsintSettings

    def get(self, provider_id: str) -> BaseOsintProvider | None:
        return self.providers.get(provider_id)

    def ids(self) -> tuple[str, ...]:
        return tuple(p for p in OSINT_PROVIDERS if p in self.providers)


def build_osint_registry(
    *,
    env: Mapping[str, str] | None = None,
    settings: OsintSettings | None = None,
    providers_override: Mapping[str, BaseOsintProvider] | None = None,
) -> OsintProviderRegistry:
    """Construct OSINT provider registry reusing existing adapter classes (fail-closed defaults)."""
    cfg = settings if settings is not None else load_osint_settings(env)
    if providers_override is not None:
        filtered = {
            pid: adapter
            for pid, adapter in providers_override.items()
            if pid in OSINT_PROVIDERS
        }
        return OsintProviderRegistry(providers=filtered, settings=cfg)

    built: dict[str, BaseOsintProvider] = {
        "osm_nominatim": OsmNominatimProvider(settings=cfg),
        "rdap_network": RdapNetworkProvider(settings=cfg),
        "gdelt_events": GdeltEventsProvider(settings=cfg),
        "gleif_entities": GleifEntitiesProvider(settings=cfg),
    }
    return OsintProviderRegistry(providers=built, settings=cfg)


def validate_osint_provider_id(provider_id: str) -> str:
    if not isinstance(provider_id, str):
        raise ConnectorValidationError("Identificador de provedor OSINT inválido.")
    cleaned = provider_id.strip().lower()
    if cleaned not in OSINT_PROVIDERS:
        raise ConnectorValidationError("Provedor OSINT não suportado.")
    return cleaned


def validate_triage_item_id(item_id: str) -> str:
    if not isinstance(item_id, str):
        raise ConnectorValidationError("Identificador de item de triagem inválido.")
    cleaned = item_id.strip()
    if not cleaned or len(cleaned) > _MAX_ITEM_ID_LEN or not _SAFE_ITEM_ID_RE.match(cleaned):
        raise ConnectorValidationError("Identificador de item de triagem inválido.")
    return cleaned


def _build_provider_status_item(
    provider_id: str,
    adapter: BaseOsintProvider,
    checked_at_utc: str,
) -> dict[str, Any]:
    endpoint_check = validate_endpoint_url(adapter.base_url, require_https=True)
    endpoint_url = endpoint_check.normalized_url if endpoint_check.valid else None
    preflight_error = adapter._extra_preflight()  # noqa: SLF001 - internal adapter preflight reuse

    live_enabled = bool(adapter.settings.live_enabled)
    mode = "live" if live_enabled else "disabled"

    # Never report LIGADO on status without an explicit verified live connectivity probe.
    health = ConnectorStatus.INDISPONIVEL.value
    if not endpoint_check.valid:
        error_code: str | None = endpoint_check.error_code or "INVALID_ENDPOINT_URL"
    elif not live_enabled:
        error_code = "OSINT_LIVE_DISABLED"
    elif preflight_error is not None:
        error_code = preflight_error
    else:
        error_code = "CONNECTIVITY_NOT_VERIFIED"

    cb_state = adapter.circuit_breaker.state
    cache_entries = len(adapter.cache)

    return {
        "provider_id": provider_id,
        "source_id": adapter.source_id,
        "mode": mode,
        "health": health,
        "error_code": error_code,
        "is_synthetic": False,
        "live_enabled": live_enabled,
        "live_probe_verified": False,
        "timeout_ms": int(adapter.settings.timeout_ms),
        "circuit_breaker_state": cb_state,
        "cache_entries": cache_entries,
        "endpoint_url": endpoint_url,
        "endpoint_valid": bool(endpoint_check.valid),
        "provenance": {
            "provider_id": provider_id,
            "source_id": adapter.source_id,
            "endpoint_url": endpoint_url,
            "endpoint_valid": bool(endpoint_check.valid),
            "endpoint_hash": _hash_short(endpoint_url) if endpoint_url else None,
            "checked_at_utc": checked_at_utc,
            "last_probe_at_utc": None,
            "live_probe_verified": False,
            "is_synthetic": False,
            "default_endpoint": OSINT_DEFAULT_ENDPOINTS.get(provider_id),
        },
    }


def get_osint_providers_status(
    registry: OsintProviderRegistry,
    *,
    subject: SubjectClaims | None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter | None,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, tuple[str, ...]]] | None = None,
    audit_on_allow: bool = False,
    now_utc: datetime | None = None,
    clock: Any = utc_now_iso,
) -> list[dict[str, Any]]:
    """Return PEP-protected status snapshot for registered OSINT adapters (never fabricates LIGADO)."""
    checked_at = clock()
    items: list[dict[str, Any]] = []
    for provider_id in registry.ids():
        policy = OSINT_RESOURCE_POLICIES.get(provider_id)
        try:
            enforce_policy(
                subject=subject,
                resource=policy,
                actor=actor,
                ip=ip,
                audit_writer=audit_writer,
                policy_config=policy_config,
                role_matrix=role_matrix,
                now_utc=now_utc,
                audit_on_allow=audit_on_allow,
            )
        except PolicyAuditError as exc:
            raise AuditPersistenceError("Falha ao registar auditoria obrigatória.") from exc

        adapter = registry.get(provider_id)
        if adapter is None:
            continue
        items.append(_build_provider_status_item(provider_id, adapter, checked_at))
    return items


def execute_osint_provider_query(
    registry: OsintProviderRegistry,
    *,
    provider_id: str,
    query: str,
    limit: int = 5,
    correlation_id: str | None = None,
    actor: str,
    ip: str,
    subject: SubjectClaims | None,
    audit_writer: AuditWriter | None,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, tuple[str, ...]]] | None = None,
    audit_on_allow: bool = False,
    now_utc: datetime | None = None,
    clock: Any = utc_now_iso,
) -> dict[str, Any]:
    """Execute one PEP-enforced OSINT provider query reusing existing adapter implementation."""
    clean_provider = validate_osint_provider_id(provider_id)
    corr_id = normalize_correlation_id(correlation_id)

    cleaned_query = query.strip() if isinstance(query, str) else ""
    if not cleaned_query or len(cleaned_query) > 120:
        raise ConnectorValidationError("Introduza um termo de consulta entre 1 e 120 caracteres.")
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 20):
        raise ConnectorValidationError("O limite deve ser um número inteiro entre 1 e 20.")

    policy = OSINT_RESOURCE_POLICIES.get(clean_provider)
    try:
        enforce_policy(
            subject=subject,
            resource=policy,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            policy_config=policy_config,
            role_matrix=role_matrix,
            correlation_id=corr_id,
            now_utc=now_utc,
            audit_on_allow=audit_on_allow,
        )
    except PolicyAuditError as exc:
        raise AuditPersistenceError("Falha ao registar auditoria obrigatória.") from exc

    adapter = registry.get(clean_provider)
    if adapter is None:
        raise ConnectorValidationError("Adaptador OSINT não registado neste ambiente.")

    envelope = adapter.query(cleaned_query, limit=limit, correlation_id=corr_id)
    query_hash = _hash_short(f"{clean_provider}:{cleaned_query.upper()}")
    endpoint_check = validate_endpoint_url(adapter.base_url, require_https=True)
    endpoint_url = endpoint_check.normalized_url if endpoint_check.valid else None
    checked_at = clock()

    _emit_mandatory_audit(
        audit_writer,
        "OSINT_QUERY",
        actor,
        "ALLOWED" if envelope.status == ConnectorStatus.LIGADO else "INFO",
        ip,
        (
            f"provider={clean_provider} corr={corr_id} qHash={query_hash} "
            f"health={envelope.status.value} error={envelope.error_code or 'NONE'} "
            f"is_synthetic={envelope.is_synthetic}"
        ),
    )

    mode = "live" if adapter.settings.live_enabled else "disabled"
    return {
        "provider_id": clean_provider,
        "source_id": envelope.source_id,
        "contract_version": envelope.contract_version,
        "correlation_id": envelope.correlation_id,
        "mode": mode,
        "health": envelope.status.value,
        "error_code": envelope.error_code,
        "is_synthetic": envelope.is_synthetic,
        "fetched_at_utc": envelope.fetched_at_utc,
        "latency_ms": envelope.latency_ms,
        "query_hash": query_hash,
        "payload": envelope.payload,
        "provenance": {
            "provider_id": clean_provider,
            "source_id": envelope.source_id,
            "endpoint_url": endpoint_url,
            "endpoint_valid": bool(endpoint_check.valid),
            "endpoint_hash": _hash_short(endpoint_url) if endpoint_url else None,
            "checked_at_utc": checked_at,
            "last_probe_at_utc": envelope.fetched_at_utc if envelope.status == ConnectorStatus.LIGADO else None,
            "live_probe_verified": envelope.status == ConnectorStatus.LIGADO,
            "is_synthetic": envelope.is_synthetic,
        },
    }


def _triage_provenance(*, action: str, item_id: str | None, checked_at_utc: str) -> dict[str, Any]:
    return {
        "component": "triage_quarantine",
        "action": action,
        "item_id": item_id,
        "storage_mode": "unavailable",
        "migration_required": "0005_triage_quarantine (not approved/applied)",
        "checked_at_utc": checked_at_utc,
        "is_synthetic": False,
    }


def get_triage_queue_status(
    *,
    triage_repo: Any | None = None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter | None,
    clock: Any = utc_now_iso,
) -> dict[str, Any]:
    """Fail-closed triage queue read: raises 503 TRIAGE_STORAGE_NOT_CONFIGURED when unconfigured."""
    checked_at = clock()
    if triage_repo is None:
        prov = _triage_provenance(action="list", item_id=None, checked_at_utc=checked_at)
        _emit_mandatory_audit(
            audit_writer,
            "TRIAGE_STATUS_BLOCKED",
            actor,
            "DENIED",
            ip,
            f"code={TRIAGE_STORAGE_NOT_CONFIGURED} storage=unavailable action=list",
        )
        raise TriageStorageNotConfiguredError(provenance=prov)

    raise TriageStorageNotConfiguredError(
        "Repositório de triagem ainda não homologado para produção.",
        error_code=TRIAGE_STORAGE_NOT_CONFIGURED,
        provenance=_triage_provenance(action="list", item_id=None, checked_at_utc=checked_at),
    )


def execute_triage_mutation_blocked(
    *,
    action: str,
    item_id: str,
    triage_repo: Any | None = None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter | None,
    clock: Any = utc_now_iso,
) -> None:
    """Fail-closed promote/discard guard until approved persistent migration + ABAC are enabled."""
    if action not in ("promote", "discard"):
        raise ConnectorValidationError("Acção de triagem inválida.")
    clean_item_id = validate_triage_item_id(item_id)
    checked_at = clock()
    code = TRIAGE_STORAGE_NOT_CONFIGURED if triage_repo is None else TRIAGE_MUTATION_DISABLED
    event = "TRIAGE_PROMOTE_BLOCKED" if action == "promote" else "TRIAGE_DISCARD_BLOCKED"
    prov = _triage_provenance(action=action, item_id=clean_item_id, checked_at_utc=checked_at)

    _emit_mandatory_audit(
        audit_writer,
        event,
        actor,
        "DENIED",
        ip,
        f"code={code} item={clean_item_id} action={action} storage=unavailable",
    )
    raise TriageStorageNotConfiguredError(
        "Operações de promoção/descarte de triagem bloqueadas até migração homologada e validação ABAC.",
        error_code=code,
        provenance=prov,
    )

from __future__ import annotations

import json
import math
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from ..authz_abac import ResourceAttributes, SubjectClaims
from ..pep import (
    CONNECTOR_RESOURCE_POLICIES,
    PolicyAuditError,
    TrustedPolicyConfig,
    enforce_policy,
)
from .registry import ConnectorRegistry
from .secrets import SecretProvider, resolve_secret_ref
from .types import (
    CONNECTOR_CONTRACT_VERSION,
    CONNECTOR_DOMAINS,
    ConnectorEnvelope,
    ConnectorMode,
    ConnectorStatus,
    is_valid_utc_iso,
    normalize_error_code,
    utc_now_iso,
)

AuditWriter = Callable[[str, str, str, str, str], None]

QUERY_KEY_MAX_LEN = 120
QUERY_LIMIT_MIN = 1
QUERY_LIMIT_MAX = 20
CORRELATION_ID_MAX_LEN = 128


class ConnectorValidationError(ValueError):
    """Raised when connector domain or query payload fails strict validation."""


class AuditPersistenceError(RuntimeError):
    """Raised when mandatory fail-closed audit logging cannot be persisted."""


def validate_connector_domain(domain: str) -> str:
    cleaned = domain.strip().lower() if isinstance(domain, str) else ""
    if cleaned not in CONNECTOR_DOMAINS:
        allowed = ", ".join(CONNECTOR_DOMAINS)
        raise ConnectorValidationError(
            f"Domínio de conector inválido: '{domain}'. Permitidos: {allowed}."
        )
    return cleaned


def validate_connector_query(
    *,
    query: str,
    limit: int = 5,
    correlation_id: str | None = None,
) -> tuple[str, int, str]:
    if not isinstance(query, str) or len(query.strip()) < 1 or len(query.strip()) > QUERY_KEY_MAX_LEN:
        raise ConnectorValidationError(
            f"Parâmetro 'query' obrigatório (1..{QUERY_KEY_MAX_LEN} caracteres)."
        )
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ConnectorValidationError("Parâmetro 'limit' deve ser um inteiro.")
    if limit < QUERY_LIMIT_MIN or limit > QUERY_LIMIT_MAX:
        raise ConnectorValidationError(
            f"Parâmetro 'limit' deve estar entre {QUERY_LIMIT_MIN} e {QUERY_LIMIT_MAX}."
        )
    if correlation_id is not None:
        if not isinstance(correlation_id, str):
            raise ConnectorValidationError("Parâmetro 'correlation_id' inválido.")
        cleaned_corr = correlation_id.strip()
        if not cleaned_corr or len(cleaned_corr) > CORRELATION_ID_MAX_LEN:
            raise ConnectorValidationError(
                f"Parâmetro 'correlation_id' deve ter entre 1 e {CORRELATION_ID_MAX_LEN} caracteres."
            )
        corr_id = cleaned_corr
    else:
        corr_id = str(uuid.uuid4())
    return query.strip(), limit, corr_id


def _resolve_effective_status(
    registry: ConnectorRegistry,
    domain: str,
    *,
    env: Mapping[str, str] | None = None,
    secret_provider: SecretProvider | None = None,
) -> tuple[ConnectorStatus, str, str | None]:
    cfg = registry.get_config(domain)
    if cfg.mode == ConnectorMode.DISABLED:
        return ConnectorStatus.INDISPONIVEL, f"disabled:{domain}:v1", "CONNECTOR_DISABLED"
    if cfg.mode == ConnectorMode.SIMULATED:
        return ConnectorStatus.SIMULADO, f"sim:{domain}:v1", None

    # Live mode: require explicit registered adapter, endpoint (when required), resolvable secret ref, and readiness
    adapter = registry.resolve(domain)
    adapter_source_id = getattr(adapter, "source_id", f"live:{domain}:v1")
    if isinstance(adapter_source_id, str) and adapter_source_id.startswith("live:") and getattr(
        adapter, "_error_code", None
    ) == "ADAPTER_NOT_CONFIGURED":
        return ConnectorStatus.INDISPONIVEL, adapter_source_id, "ADAPTER_NOT_CONFIGURED"

    readiness_fn = getattr(adapter, "readiness_check", None)
    if callable(readiness_fn):
        try:
            ready, reason = readiness_fn()
        except Exception:
            return ConnectorStatus.INDISPONIVEL, adapter_source_id, "CONNECTIVITY_NOT_VERIFIED"
        if not ready:
            return ConnectorStatus.INDISPONIVEL, adapter_source_id, reason or "CONNECTIVITY_NOT_VERIFIED"
        return ConnectorStatus.LIGADO, adapter_source_id, None

    if getattr(adapter, "requires_endpoint", False) and not cfg.base_url:
        return ConnectorStatus.INDISPONIVEL, adapter_source_id, "ENDPOINT_NOT_CONFIGURED"

    if cfg.api_key_ref:
        resolution = resolve_secret_ref(
            cfg.api_key_ref,
            env=env,
            secret_provider=secret_provider,
        )
        if not resolution.resolved:
            return ConnectorStatus.INDISPONIVEL, adapter_source_id, "SECRET_NOT_RESOLVED"

    return ConnectorStatus.LIGADO, adapter_source_id, None


def get_connectors_status(
    registry: ConnectorRegistry,
    *,
    env: Mapping[str, str] | None = None,
    secret_provider: SecretProvider | None = None,
    subject: SubjectClaims | None = None,
    actor: str | None = None,
    ip: str = "unknown",
    audit_writer: AuditWriter | None = None,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
    now_utc: datetime | str | None = None,
) -> list[dict[str, Any]]:
    """Return redacted status for all 4 domains without exposing secret names or values.

    When ``subject`` is supplied, enforces ABAC/MAC PEP with fail-closed auditing
    for every connector domain before returning status metadata.
    """
    if subject is not None:
        if audit_writer is None:
            raise AuditPersistenceError("audit_writer obrigatório para avaliação PEP de status.")
        safe_actor = actor if isinstance(actor, str) and actor.strip() else subject.user_id
        for domain in CONNECTOR_DOMAINS:
            try:
                enforce_policy(
                    subject=subject,
                    resource=CONNECTOR_RESOURCE_POLICIES.get(domain),
                    actor=safe_actor,
                    ip=ip,
                    audit_writer=audit_writer,
                    policy_config=policy_config,
                    role_matrix=role_matrix,
                    now_utc=now_utc,
                    audit_on_allow=False,
                )
            except PolicyAuditError as exc:
                raise AuditPersistenceError("Falha ao registar auditoria obrigatória.") from exc

    items: list[dict[str, Any]] = []
    for domain in CONNECTOR_DOMAINS:
        cfg = registry.get_config(domain)
        status, source_id, error_code = _resolve_effective_status(
            registry,
            domain,
            env=env,
            secret_provider=secret_provider,
        )
        entry: dict[str, Any] = {
            "domain": domain,
            "mode": cfg.mode.value,
            "status": status.value,
            "source_id": source_id,
            "has_secret_ref": bool(cfg.api_key_ref),
        }
        if error_code is not None:
            entry["error_code"] = error_code
        items.append(entry)
    return items


def _audit_outcome_for_status(status: ConnectorStatus) -> str:
    if status in (ConnectorStatus.SIMULADO, ConnectorStatus.LIGADO):
        return "ALLOWED"
    if status == ConnectorStatus.INDISPONIVEL:
        return "INFO"
    return "DENIED"


def _build_audit_detail(domain: str, envelope: ConnectorEnvelope) -> str:
    # Strictly sanitized: no secrets, no secret ref names, no query text or payload contents.
    detail = {
        "domain": domain,
        "status": envelope.status.value,
        "source_id": envelope.source_id,
        "is_synthetic": envelope.is_synthetic,
        "latency_ms": round(float(envelope.latency_ms), 3),
        "correlation_id": envelope.correlation_id,
        "error_code": envelope.error_code,
    }
    return json.dumps(detail, ensure_ascii=False, separators=(",", ":"))


def _dispatch_adapter(
    registry: ConnectorRegistry,
    domain: str,
    query: str,
    limit: int,
    correlation_id: str,
) -> ConnectorEnvelope:
    adapter = registry.resolve(domain)
    if domain == "consulta_entidade":
        return adapter.consultar_entidade(query, correlation_id=correlation_id)
    if domain == "registo_fiscal":
        return adapter.consultar_registo_fiscal(query, correlation_id=correlation_id)
    if domain == "registo_automovel":
        return adapter.consultar_registo_automovel(query, correlation_id=correlation_id)
    if domain == "fontes_abertas":
        return adapter.pesquisar_fontes_abertas(query, limite=limit, correlation_id=correlation_id)
    raise ConnectorValidationError(f"Domínio de conector inválido: '{domain}'.")


def _safe_utc_now(clock: Callable[[], str]) -> str:
    raw = clock()
    return raw if is_valid_utc_iso(raw) else utc_now_iso()


def _normalize_envelope(
    envelope: ConnectorEnvelope,
    *,
    mode: ConnectorMode,
    domain: str,
    expected_source_id: str,
    correlation_id: str,
    latency_ms: float,
    clock: Callable[[], str],
) -> ConnectorEnvelope:
    """Enforce consistent provenance and strict SIMULADO/LIVE separation on the 9 canonical fields.

    Temporal provenance rule for `fetched_at_utc`:
      - LIVE / DISABLED: always stamps SINSE local UTC receipt/evaluation time (`clock()`),
        never overwriting it with a vendor-asserted origin timestamp (vendor timestamps stay
        intact inside `payload`).
      - SIMULATED: preserves valid deterministic UTC generation timestamp when provided,
        falling back to `clock()` if missing/non-UTC.
    """
    raw_env_latency = float(envelope.latency_ms) if isinstance(envelope.latency_ms, (int, float)) and not isinstance(envelope.latency_ms, bool) else 0.0
    safe_latency = max(0.0, round(raw_env_latency, 3)) if math.isfinite(raw_env_latency) else 0.0
    raw_call_latency = float(latency_ms) if isinstance(latency_ms, (int, float)) and not isinstance(latency_ms, bool) else 0.0
    safe_call_latency = max(0.0, round(raw_call_latency, 3)) if math.isfinite(raw_call_latency) else 0.0
    received_at_utc = _safe_utc_now(clock)
    fetched_at_live = received_at_utc
    fetched_at_sim = envelope.fetched_at_utc if is_valid_utc_iso(envelope.fetched_at_utc) else received_at_utc
    error_code = normalize_error_code(envelope.error_code)
    source_id = envelope.source_id.strip() if isinstance(envelope.source_id, str) and envelope.source_id.strip() else expected_source_id

    if envelope.contract_version != CONNECTOR_CONTRACT_VERSION:
        return ConnectorEnvelope(
            status=ConnectorStatus.ERRO,
            source_id=expected_source_id,
            contract_version=CONNECTOR_CONTRACT_VERSION,
            fetched_at_utc=fetched_at_live if mode != ConnectorMode.SIMULATED else fetched_at_sim,
            correlation_id=correlation_id,
            is_synthetic=False,
            payload=None,
            error_code="INVALID_CONTRACT_VERSION",
            latency_ms=safe_call_latency,
        )

    if mode == ConnectorMode.LIVE:
        if (
            envelope.is_synthetic
            or envelope.status == ConnectorStatus.SIMULADO
            or source_id.startswith(("sim:", "disabled:"))
        ):
            return ConnectorEnvelope(
                status=ConnectorStatus.INDISPONIVEL,
                source_id=expected_source_id,
                contract_version=CONNECTOR_CONTRACT_VERSION,
                fetched_at_utc=fetched_at_live,
                correlation_id=correlation_id,
                is_synthetic=False,
                payload=None,
                error_code="MOCK_REJECTED_IN_LIVE_MODE",
                latency_ms=safe_call_latency,
            )
        if envelope.status in (ConnectorStatus.INDISPONIVEL, ConnectorStatus.ERRO):
            return ConnectorEnvelope(
                status=envelope.status,
                source_id=source_id,
                contract_version=CONNECTOR_CONTRACT_VERSION,
                fetched_at_utc=fetched_at_live,
                correlation_id=correlation_id,
                is_synthetic=False,
                payload=None,
                error_code=error_code or "CONNECTOR_EXCEPTION",
                latency_ms=safe_latency,
            )
        return ConnectorEnvelope(
            status=ConnectorStatus.LIGADO,
            source_id=source_id,
            contract_version=CONNECTOR_CONTRACT_VERSION,
            fetched_at_utc=fetched_at_live,
            correlation_id=correlation_id,
            is_synthetic=False,
            payload=envelope.payload,
            error_code=None,
            latency_ms=safe_latency,
        )

    if mode == ConnectorMode.DISABLED:
        return ConnectorEnvelope(
            status=ConnectorStatus.INDISPONIVEL,
            source_id=f"disabled:{domain}:v1",
            contract_version=CONNECTOR_CONTRACT_VERSION,
            fetched_at_utc=fetched_at_live,
            correlation_id=correlation_id,
            is_synthetic=False,
            payload=None,
            error_code=error_code or "CONNECTOR_DISABLED",
            latency_ms=safe_latency,
        )

    # Simulated mode: synthetic provenance is explicit and never masked as live.
    if envelope.status == ConnectorStatus.SIMULADO:
        return ConnectorEnvelope(
            status=ConnectorStatus.SIMULADO,
            source_id=f"sim:{domain}:v1",
            contract_version=CONNECTOR_CONTRACT_VERSION,
            fetched_at_utc=fetched_at_sim,
            correlation_id=correlation_id,
            is_synthetic=True,
            payload=envelope.payload,
            error_code=None,
            latency_ms=safe_latency,
        )

    return ConnectorEnvelope(
        status=envelope.status,
        source_id=f"sim:{domain}:v1",
        contract_version=CONNECTOR_CONTRACT_VERSION,
        fetched_at_utc=fetched_at_sim,
        correlation_id=correlation_id,
        is_synthetic=True,
        payload=None,
        error_code=error_code or "CONNECTOR_EXCEPTION",
        latency_ms=safe_latency,
    )


def execute_connector_query(
    registry: ConnectorRegistry,
    *,
    domain: str,
    query: str,
    limit: int = 5,
    correlation_id: str | None = None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    subject: SubjectClaims | None = None,
    resource_policy: ResourceAttributes | None = None,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
    now_utc: datetime | str | None = None,
    env: Mapping[str, str] | None = None,
    secret_provider: SecretProvider | None = None,
    clock: Callable[[], str] = utc_now_iso,
    perf_clock: Callable[[], float] = time.perf_counter,
    audit_on_allow: bool = True,
) -> ConnectorEnvelope:
    """Validate, enforce ABAC/MAC PEP, execute, normalize, and fail-closed audit a connector query."""
    norm_domain = validate_connector_domain(domain)
    clean_query, clean_limit, corr_id = validate_connector_query(
        query=query,
        limit=limit,
        correlation_id=correlation_id,
    )

    # Mandatory ABAC/MAC PEP before any adapter dispatch (no silent bypass).
    effective_resource = (
        resource_policy
        if resource_policy is not None
        else CONNECTOR_RESOURCE_POLICIES.get(norm_domain)
    )
    try:
        enforce_policy(
            subject=subject,
            resource=effective_resource,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            policy_config=policy_config,
            role_matrix=role_matrix,
            now_utc=now_utc if now_utc is not None else _safe_utc_now(clock),
            correlation_id=corr_id,
            audit_on_allow=audit_on_allow,
        )
    except PolicyAuditError as exc:
        raise AuditPersistenceError("Falha ao registar auditoria obrigatória.") from exc

    started = perf_clock()
    cfg = registry.get_config(norm_domain)

    envelope: ConnectorEnvelope
    if cfg.mode == ConnectorMode.LIVE:
        status, source_id, err_code = _resolve_effective_status(
            registry,
            norm_domain,
            env=env,
            secret_provider=secret_provider,
        )
        if status != ConnectorStatus.LIGADO:
            envelope = ConnectorEnvelope(
                status=ConnectorStatus.INDISPONIVEL,
                source_id=source_id,
                contract_version=CONNECTOR_CONTRACT_VERSION,
                fetched_at_utc=_safe_utc_now(clock),
                correlation_id=corr_id,
                is_synthetic=False,
                payload=None,
                error_code=normalize_error_code(err_code) or "ADAPTER_NOT_CONFIGURED",
                latency_ms=round((perf_clock() - started) * 1000.0, 3),
            )
        else:
            try:
                raw_envelope = _dispatch_adapter(
                    registry,
                    norm_domain,
                    clean_query,
                    clean_limit,
                    corr_id,
                )
                envelope = _normalize_envelope(
                    raw_envelope,
                    mode=cfg.mode,
                    domain=norm_domain,
                    expected_source_id=source_id,
                    correlation_id=corr_id,
                    latency_ms=(perf_clock() - started) * 1000.0,
                    clock=clock,
                )
            except Exception:
                envelope = ConnectorEnvelope(
                    status=ConnectorStatus.ERRO,
                    source_id=source_id,
                    contract_version=CONNECTOR_CONTRACT_VERSION,
                    fetched_at_utc=_safe_utc_now(clock),
                    correlation_id=corr_id,
                    is_synthetic=False,
                    payload=None,
                    error_code="CONNECTOR_EXCEPTION",
                    latency_ms=round((perf_clock() - started) * 1000.0, 3),
                )
    else:
        source_id = (
            f"disabled:{norm_domain}:v1"
            if cfg.mode == ConnectorMode.DISABLED
            else f"sim:{norm_domain}:v1"
        )
        try:
            raw_envelope = _dispatch_adapter(
                registry,
                norm_domain,
                clean_query,
                clean_limit,
                corr_id,
            )
            envelope = _normalize_envelope(
                raw_envelope,
                mode=cfg.mode,
                domain=norm_domain,
                expected_source_id=source_id,
                correlation_id=corr_id,
                latency_ms=(perf_clock() - started) * 1000.0,
                clock=clock,
            )
        except Exception:
            envelope = ConnectorEnvelope(
                status=ConnectorStatus.ERRO,
                source_id=source_id,
                contract_version=CONNECTOR_CONTRACT_VERSION,
                fetched_at_utc=_safe_utc_now(clock),
                correlation_id=corr_id,
                is_synthetic=cfg.mode == ConnectorMode.SIMULATED,
                payload=None,
                error_code="CONNECTOR_EXCEPTION",
                latency_ms=round((perf_clock() - started) * 1000.0, 3),
            )

    # Mandatory fail-closed audit: never return success if audit persistence fails.
    try:
        audit_writer(
            "CONNECTOR_QUERY",
            actor,
            _audit_outcome_for_status(envelope.status),
            ip,
            _build_audit_detail(norm_domain, envelope),
        )
    except Exception as exc:
        raise AuditPersistenceError("Falha ao registar auditoria obrigatória.") from exc

    return envelope

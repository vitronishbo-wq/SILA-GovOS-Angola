"""ABAC/MAC disclosure control and Tear-Line minimization facade (pure stdlib).

Reuses ``app.authz_abac``, ``app.clearance_provider``, ``app.pep``,
``app.tear_line``, and ``app.dossiers`` without duplicating core logic or
mutating protected modules.

Guarantees:
- Explicit separation of ``DATA_ERROR``, ``POLICY_DENIED``,
  ``PROVIDER_UNAVAILABLE``, ``AUDIT_FAILED``, and ``STORAGE_NOT_CONFIGURED``.
- Strict rejection of client-supplied classification, clearance, provenance,
  release authority, or ``is_synthetic`` authority claims.
- Fail-closed conflict guard for mixed valid + policy-disqualified clearance
  rows without modifying ``SqlAlchemyDraftClearanceProvider._parse_rows``.
- Closed allowlists removing protected identifiers and unapproved fields before
  serialization.
- Mandatory fail-closed auditing without leaking secrets or full dossiers.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Final

from .authz_abac import (
    CLEARANCE_PUBLICO,
    COMPARTMENT_CODE_RE,
    MIN_BREAK_GLASS_REASON_LEN,
    ResourceAttributes,
    SubjectClaims,
    clearance_label,
    parse_clearance_rank,
    parse_utc_datetime,
)
from .clearance_provider import ClearanceLoadResult, ClearanceProviderStatus
from .connectors.types import utc_now_iso
from .dossiers import (
    AUDIT_LOG_FAILED,
    CLEARANCE_PROVIDER_UNCONFIGURED,
    DOSSIER_STORAGE_NOT_CONFIGURED,
    DossierRecord,
    DossierStorageNotConfiguredError,
    DossierValidationError,
    list_dossiers_guarded,
    project_dossier_for_subject,
)
from .pep import (
    AuditWriter,
    ClearanceProvider,
    PolicyAuditError,
    PolicyDeniedError,
    TrustedPolicyConfig,
    clearance_provider_status,
    enforce_policy,
    enforce_tear_line_projection,
)
from .tear_line import TearLineProjection

CLEARANCE_POLICY_CONFLICT_DENIED: Final[str] = "CLEARANCE_POLICY_CONFLICT_DENIED"
CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN: Final[str] = "CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN"
SYNTHETIC_PROVENANCE_MISMATCH: Final[str] = "SYNTHETIC_PROVENANCE_MISMATCH"
DISCLOSURE_ABOVE_PUBLICO_BLOCKED: Final[str] = "DISCLOSURE_ABOVE_PUBLICO_BLOCKED"

# Client payload fields that must NEVER be accepted as authorization/provenance authority.
CLIENT_AUTHORITY_FORBIDDEN_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "active",
        "authorized_authorities",
        "authorized_break_glass_grantors",
        "claims_valid",
        "classification_level",
        "classification_rank",
        "clearance_ceiling",
        "clearance_locked_reason",
        "clearance_rank",
        "compartments",
        "granted_by_user_id",
        "is_break_glass",
        "is_synthetic",
        "is_technical_admin",
        "origin_classification",
        "provenance",
        "release_authority",
        "role_id",
        "secret_ref",
        "token_expires_at_utc",
    }
)

# Protected internal keys stripped from any Tear-Line disclosure output.
FORBIDDEN_DISCLOSURE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "api_key",
        "classification_rank",
        "credentials",
        "db_id",
        "granted_by_user_id",
        "internal_notes",
        "password_hash",
        "raw_payload",
        "secret_ref",
        "session_token",
        "token_hash",
    }
)

ARTIFACT_DISCLOSURE_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {
        "artifact_id",
        "bucket",
        "classification_level",
        "correlation_id",
        "is_synthetic",
        "provenance_date",
        "source",
        "summary",
        "type",
        "validation_state",
    }
)

NODE_DISCLOSURE_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {
        "artifact_ids",
        "classification_level",
        "correlation_id",
        "is_synthetic",
        "label",
        "node_id",
        "node_type",
        "provenance_date",
        "source",
        "validation_state",
    }
)

EDGE_DISCLOSURE_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {
        "classification_level",
        "edge_id",
        "evidence_artifact_id",
        "explicit_basis",
        "is_synthetic",
        "relation_type",
        "source",
        "source_node_id",
        "target_node_id",
        "validation_state",
    }
)

EVENT_DISCLOSURE_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {
        "artifact_id",
        "bucket",
        "classification_level",
        "correlation_id",
        "event_id",
        "is_synthetic",
        "label",
        "node_id",
        "occurred_at_utc",
        "source",
        "validation_state",
    }
)

DOSSIER_DISCLOSURE_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {
        "artifacts",
        "buckets",
        "classification_level",
        "clearance_ceiling",
        "clearance_locked_reason",
        "correlation_id",
        "dossier_id",
        "graph",
        "is_synthetic",
        "timeline",
        "title",
        "validation_state",
        "withheld_classified_items",
    }
)


class DisclosureErrorCategory(str, Enum):
    """Explicit separation between data errors, policy denials, and infrastructure failures."""

    DATA_ERROR = "DATA_ERROR"
    POLICY_DENIED = "POLICY_DENIED"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    AUDIT_FAILED = "AUDIT_FAILED"
    STORAGE_NOT_CONFIGURED = "STORAGE_NOT_CONFIGURED"


class DisclosureError(RuntimeError):
    """Structured fail-closed disclosure error with sanitized response payload."""

    def __init__(
        self,
        *,
        category: DisclosureErrorCategory,
        error_code: str,
        http_status: int,
        message: str,
        clearance_ceiling: str = "PUBLICO",
        clearance_locked_reason: str | None = None,
    ) -> None:
        self.category = category
        self.error_code = error_code
        self.http_status = http_status
        self.clearance_ceiling = clearance_ceiling
        self.clearance_locked_reason = clearance_locked_reason
        super().__init__(message)

    def to_response_payload(self) -> dict[str, Any]:
        return {
            "category": self.category.value,
            "code": self.error_code,
            "error_code": self.error_code,
            "error": str(self),
            "clearance_ceiling": self.clearance_ceiling,
            "clearance_locked_reason": self.clearance_locked_reason,
            "actionsEnabled": False,
        }


def _emit_sanitized_disclosure_audit(
    audit_writer: AuditWriter,
    *,
    event: str,
    actor: str,
    outcome: str,
    ip: str,
    category: DisclosureErrorCategory | None,
    reason_code: str,
    correlation_id: str | None = None,
    parent_correlation_id: str | None = None,
    origin_classification: str | None = None,
    target_classification: str | None = None,
    redacted_count: int = 0,
    withheld_count: int = 0,
    is_synthetic: bool | None = None,
) -> None:
    """Emit structured metadata-only audit event (never logs dossiers or secrets)."""
    detail = json.dumps(
        {
            "category": category.value if category else "ALLOW",
            "reason_code": reason_code,
            "correlation_id": correlation_id,
            "parent_correlation_id": parent_correlation_id,
            "origin_classification": origin_classification,
            "target_classification": target_classification,
            "redacted_count": int(redacted_count),
            "withheld_count": int(withheld_count),
            "is_synthetic": is_synthetic,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    try:
        audit_writer(event, actor, outcome, ip, detail)
    except Exception as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.AUDIT_FAILED,
            error_code=AUDIT_LOG_FAILED,
            http_status=503,
            message="Falha ao registar auditoria obrigatória de divulgação.",
        ) from exc


def reject_client_authority_fields(client_payload: Mapping[str, Any] | None) -> None:
    """Reject any client-supplied authorization, classification, or provenance field."""
    if client_payload is None:
        return
    if not isinstance(client_payload, Mapping):
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code="INVALID_CLIENT_PAYLOAD",
            http_status=400,
            message="Payload de cliente inválido.",
        )
    offending = sorted(
        key
        for key in client_payload.keys()
        if isinstance(key, str) and key.strip().lower() in CLIENT_AUTHORITY_FORBIDDEN_FIELDS
    )
    if offending:
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code=CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN,
            http_status=400,
            message=(
                "Campos de autorização, classificação, proveniência ou is_synthetic "
                "vindos do cliente são proibidos: " + ", ".join(offending)
            ),
        )


def classify_clearance_load_result(
    result: ClearanceLoadResult | None,
    *,
    required_rank: int = CLEARANCE_PUBLICO,
    allow_unconfigured_public_ceiling: bool = False,
) -> tuple[bool, DisclosureErrorCategory | None, str]:
    """Classify a clearance resolution outcome without masking errors as NOT_FOUND/ALLOW."""
    if result is None or not isinstance(result, ClearanceLoadResult):
        return (
            False,
            DisclosureErrorCategory.PROVIDER_UNAVAILABLE,
            CLEARANCE_PROVIDER_UNCONFIGURED,
        )

    if result.status == ClearanceProviderStatus.UNCONFIGURED:
        if allow_unconfigured_public_ceiling and required_rank <= CLEARANCE_PUBLICO:
            return (True, None, CLEARANCE_PROVIDER_UNCONFIGURED)
        return (
            False,
            DisclosureErrorCategory.PROVIDER_UNAVAILABLE,
            CLEARANCE_PROVIDER_UNCONFIGURED,
        )

    if result.status == ClearanceProviderStatus.UNAVAILABLE:
        return (
            False,
            DisclosureErrorCategory.PROVIDER_UNAVAILABLE,
            result.reason_code or "CLEARANCE_PROVIDER_UNAVAILABLE",
        )

    if result.status == ClearanceProviderStatus.NOT_FOUND:
        return (
            False,
            DisclosureErrorCategory.POLICY_DENIED,
            result.reason_code or "CLEARANCE_RECORD_NOT_FOUND",
        )

    parsed_rank = parse_clearance_rank(result.clearance_rank)
    if parsed_rank is None:
        return (
            False,
            DisclosureErrorCategory.DATA_ERROR,
            "CLEARANCE_INVALID_RANK_DATA",
        )
    return (True, None, "CLEARANCE_LOADED")


def detect_policy_disqualified_clearance_conflict(
    rows: Iterable[Mapping[str, Any]],
    *,
    user_id: str | uuid.UUID,
    authorized_break_glass_grantors: Iterable[str] = (),
) -> ClearanceLoadResult | None:
    """Fail-closed conflict guard for mixed valid + policy-disqualified rows.

    Does NOT alter ``SqlAlchemyDraftClearanceProvider._parse_rows``. Evaluates
    raw rows for ``user_id`` and returns ``UNAVAILABLE``
    (``CLEARANCE_POLICY_CONFLICT_DENIED``) whenever at least one valid row
    coexists with any disqualified row (self-grant, inactive grantor,
    unauthorized break-glass, missing reason, invalid compartment, or bad
    timestamp).
    """
    try:
        norm_user = str(uuid.UUID(str(user_id).strip())).strip().lower()
    except (ValueError, TypeError):
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.NOT_FOUND,
            reason_code="CLEARANCE_INVALID_USER_ID",
        )

    allowed_grantors = frozenset(
        g.strip().lower()
        for g in authorized_break_glass_grantors
        if isinstance(g, str) and g.strip()
    )

    valid_rows = 0
    disqualified_rows = 0

    for row in rows:
        if not isinstance(row, Mapping):
            disqualified_rows += 1
            continue
        if "user_id" in row:
            try:
                row_user = str(uuid.UUID(str(row.get("user_id")).strip())).strip().lower()
            except (ValueError, TypeError):
                disqualified_rows += 1
                continue
            if row_user != norm_user:
                continue

        rank = parse_clearance_rank(row.get("clearance_rank"))
        granted_dt = parse_utc_datetime(row.get("granted_at_utc"))
        if rank is None or granted_dt is None:
            disqualified_rows += 1
            continue

        expires_raw = row.get("expires_at_utc")
        expires_dt = parse_utc_datetime(expires_raw) if expires_raw is not None else None
        if expires_raw is not None and (expires_dt is None or expires_dt <= granted_dt):
            disqualified_rows += 1
            continue

        revoked_raw = row.get("revoked_at_utc")
        revoked_dt = parse_utc_datetime(revoked_raw) if revoked_raw is not None else None
        if revoked_raw is not None and (revoked_dt is None or revoked_dt < granted_dt):
            disqualified_rows += 1
            continue

        comp = row.get("compartment_code")
        if comp is not None:
            if not isinstance(comp, str) or not COMPARTMENT_CODE_RE.match(comp.strip().upper()):
                disqualified_rows += 1
                continue

        reason_ref = row.get("reason_ref")
        if not isinstance(reason_ref, str) or len(reason_ref.strip()) < MIN_BREAK_GLASS_REASON_LEN:
            disqualified_rows += 1
            continue

        grantor_raw = row.get("granted_by_user_id")
        norm_grantor = (
            str(grantor_raw).strip().lower()
            if grantor_raw is not None and str(grantor_raw).strip()
            else None
        )
        if norm_grantor is None:
            disqualified_rows += 1
            continue

        is_bg = row.get("is_break_glass")
        if not isinstance(is_bg, bool):
            disqualified_rows += 1
            continue

        # Policy disqualifications that MUST fail closed when mixed with valid rows.
        if norm_grantor == norm_user:
            disqualified_rows += 1
            continue
        if row.get("grantor_active") is not True:
            disqualified_rows += 1
            continue
        if is_bg and (expires_dt is None or norm_grantor not in allowed_grantors):
            disqualified_rows += 1
            continue

        valid_rows += 1

    if disqualified_rows > 0:
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.UNAVAILABLE,
            clearance_rank=None,
            compartments=(),
            is_technical_admin=None,
            reason_code=CLEARANCE_POLICY_CONFLICT_DENIED if valid_rows > 0 else "CLEARANCE_INTEGRITY_ERROR",
        )
    return None


def _strip_forbidden_keys_recursive(value: Any) -> Any:
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.strip().lower() in FORBIDDEN_DISCLOSURE_KEYS:
                continue
            cleaned[k] = _strip_forbidden_keys_recursive(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_strip_forbidden_keys_recursive(item) for item in value]
    return value


def _filter_allowlist(item: Mapping[str, Any], allowlist: frozenset[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in allowlist:
        if key in item and key not in FORBIDDEN_DISCLOSURE_KEYS:
            out[key] = _strip_forbidden_keys_recursive(item[key])
    return out


def disclose_record_with_tear_line(
    record: Mapping[str, Any],
    *,
    subject: SubjectClaims | None,
    resource: ResourceAttributes | None,
    origin_classification: int | str,
    target_classification: int | str,
    release_authority: str,
    server_is_synthetic: bool,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    clearance_provider: ClearanceProvider | None = None,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
    allowed_fields: Iterable[str] | None = None,
    redact_fields: Iterable[str] = (),
    field_classifications: Mapping[str, int | str] | None = None,
    client_payload: Mapping[str, Any] | None = None,
    correlation_id: str | None = None,
    parent_correlation_id: str | None = None,
    now_utc: datetime | str | None = None,
) -> TearLineProjection:
    """Enforce ABAC/MAC + provider gate + Tear-Line allowlist + fail-closed audit."""
    target_rank = parse_clearance_rank(target_classification)
    origin_rank = parse_clearance_rank(origin_classification)
    if target_rank is None or origin_rank is None:
        _emit_sanitized_disclosure_audit(
            audit_writer,
            event="DISCLOSURE_DENIED",
            actor=actor,
            outcome="DENIED",
            ip=ip,
            category=DisclosureErrorCategory.DATA_ERROR,
            reason_code="INVALID_CLASSIFICATION",
            correlation_id=correlation_id,
            parent_correlation_id=parent_correlation_id,
        )
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code="INVALID_CLASSIFICATION",
            http_status=400,
            message="Classificação de origem ou alvo inválida.",
        )

    # 1. Block client-supplied authorization/classification/provenance authority fields.
    try:
        reject_client_authority_fields(client_payload)
    except DisclosureError as exc:
        _emit_sanitized_disclosure_audit(
            audit_writer,
            event="DISCLOSURE_DENIED",
            actor=actor,
            outcome="DENIED",
            ip=ip,
            category=exc.category,
            reason_code=exc.error_code,
            correlation_id=correlation_id,
            parent_correlation_id=parent_correlation_id,
            origin_classification=clearance_label(origin_rank),
            target_classification=clearance_label(target_rank),
        )
        raise

    # 2. Validate server-enforced synthetic/real provenance isolation.
    if not isinstance(record, Mapping) or not isinstance(server_is_synthetic, bool):
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code="INVALID_DISCLOSURE_RECORD",
            http_status=400,
            message="Registo ou marcação sintética do servidor inválidos.",
        )
    if "is_synthetic" in record and (
        not isinstance(record["is_synthetic"], bool)
        or record["is_synthetic"] is not server_is_synthetic
    ):
        _emit_sanitized_disclosure_audit(
            audit_writer,
            event="DISCLOSURE_DENIED",
            actor=actor,
            outcome="DENIED",
            ip=ip,
            category=DisclosureErrorCategory.DATA_ERROR,
            reason_code=SYNTHETIC_PROVENANCE_MISMATCH,
            correlation_id=correlation_id,
            parent_correlation_id=parent_correlation_id,
            origin_classification=clearance_label(origin_rank),
            target_classification=clearance_label(target_rank),
            is_synthetic=server_is_synthetic,
        )
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code=SYNTHETIC_PROVENANCE_MISMATCH,
            http_status=400,
            message="Divergência entre proveniência is_synthetic do registo e autoridade do servidor.",
        )

    # 3. Provider gate: refuse disclosure above PUBLICO when clearance provider is unconfigured/unavailable.
    prov_status = clearance_provider_status(clearance_provider)
    prov_state = prov_status.get("state", ClearanceProviderStatus.UNAVAILABLE.value)
    if target_rank > CLEARANCE_PUBLICO and prov_state != ClearanceProviderStatus.CONFIGURED.value:
        reason_code = (
            CLEARANCE_PROVIDER_UNCONFIGURED
            if prov_state == ClearanceProviderStatus.UNCONFIGURED.value
            else prov_status.get("reason_code", "CLEARANCE_PROVIDER_UNAVAILABLE")
        )
        _emit_sanitized_disclosure_audit(
            audit_writer,
            event="DISCLOSURE_DENIED",
            actor=actor,
            outcome="DENIED",
            ip=ip,
            category=DisclosureErrorCategory.PROVIDER_UNAVAILABLE,
            reason_code=reason_code,
            correlation_id=correlation_id,
            parent_correlation_id=parent_correlation_id,
            origin_classification=clearance_label(origin_rank),
            target_classification=clearance_label(target_rank),
            is_synthetic=server_is_synthetic,
        )
        raise DisclosureError(
            category=DisclosureErrorCategory.PROVIDER_UNAVAILABLE,
            error_code=reason_code,
            http_status=503,
            message="Divulgação acima de PUBLICO bloqueada até credenciação homologada.",
            clearance_ceiling="PUBLICO",
            clearance_locked_reason=CLEARANCE_PROVIDER_UNCONFIGURED,
        )

    # 4. Enforce central ABAC/MAC PEP with mandatory fail-closed audit.
    try:
        enforce_policy(
            subject=subject,
            resource=resource,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            policy_config=policy_config,
            role_matrix=role_matrix,
            now_utc=now_utc,
            correlation_id=correlation_id,
            audit_on_allow=False,  # avoid duplicate ALLOW audit; TEAR_LINE_PROJECTED audits release
        )
    except PolicyAuditError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.AUDIT_FAILED,
            error_code=AUDIT_LOG_FAILED,
            http_status=503,
            message="Falha ao registar auditoria obrigatória de acesso.",
        ) from exc
    except PolicyDeniedError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.POLICY_DENIED,
            error_code=exc.reason_code,
            http_status=403,
            message=str(exc),
        ) from exc

    # 5. Strip protected internal keys via mandatory redact_fields before projection.
    merged_redact = set(redact_fields) | set(FORBIDDEN_DISCLOSURE_KEYS)
    sanitized_source = _strip_forbidden_keys_recursive(record)

    # 6. Execute Tear-Line downgrade & fail-closed audit via existing PEP helper.
    try:
        projection = enforce_tear_line_projection(
            sanitized_source,
            origin_classification=origin_rank,
            target_classification=target_rank,
            release_authority=release_authority,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            policy_config=policy_config,
            allowed_fields=allowed_fields,
            redact_fields=merged_redact,
            field_classifications=field_classifications,
            correlation_id=correlation_id,
            parent_correlation_id=parent_correlation_id,
            is_synthetic=server_is_synthetic,
            projected_at_utc=now_utc,
        )
    except PolicyAuditError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.AUDIT_FAILED,
            error_code=AUDIT_LOG_FAILED,
            http_status=503,
            message="Falha ao registar auditoria obrigatória de Tear-Line.",
        ) from exc
    except ValueError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.POLICY_DENIED,
            error_code="TEAR_LINE_RELEASE_DENIED",
            http_status=403,
            message=str(exc),
        ) from exc

    return projection


def disclose_dossier_minimized(
    record: DossierRecord,
    *,
    subject: SubjectClaims | None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    target_classification: int | str = CLEARANCE_PUBLICO,
    clearance_provider: ClearanceProvider | None = None,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
    client_payload: Mapping[str, Any] | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Project dossier through B1 PEP + PUBLICO ceiling + strict B3 disclosure allowlists."""
    reject_client_authority_fields(client_payload)

    target_rank = parse_clearance_rank(target_classification)
    if target_rank is None:
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code="INVALID_CLASSIFICATION",
            http_status=400,
            message="target_classification inválida.",
        )

    prov_status = clearance_provider_status(clearance_provider)
    provider_configured = prov_status.get("state") == ClearanceProviderStatus.CONFIGURED.value
    if target_rank > CLEARANCE_PUBLICO and not provider_configured:
        _emit_sanitized_disclosure_audit(
            audit_writer,
            event="DISCLOSURE_DENIED",
            actor=actor,
            outcome="DENIED",
            ip=ip,
            category=DisclosureErrorCategory.PROVIDER_UNAVAILABLE,
            reason_code=CLEARANCE_PROVIDER_UNCONFIGURED,
            correlation_id=record.correlation_id,
            target_classification=clearance_label(target_rank),
            is_synthetic=record.is_synthetic,
        )
        raise DisclosureError(
            category=DisclosureErrorCategory.PROVIDER_UNAVAILABLE,
            error_code=DISCLOSURE_ABOVE_PUBLICO_BLOCKED,
            http_status=503,
            message="Conteúdo acima de PUBLICO retido: provedor de credenciação não homologado.",
            clearance_ceiling="PUBLICO",
            clearance_locked_reason=CLEARANCE_PROVIDER_UNCONFIGURED,
        )

    try:
        projected = project_dossier_for_subject(
            record,
            subject=subject,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            clearance_provider_configured=provider_configured,
            policy_config=policy_config,
            role_matrix=role_matrix,
            now_utc=now_utc,
        )
    except PolicyAuditError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.AUDIT_FAILED,
            error_code=AUDIT_LOG_FAILED,
            http_status=503,
            message="Falha ao registar auditoria obrigatória do dossier.",
        ) from exc
    except PolicyDeniedError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.POLICY_DENIED,
            error_code=exc.reason_code,
            http_status=403,
            message=str(exc),
        ) from exc
    except DossierValidationError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code="INVALID_DOSSIER_DATA",
            http_status=400,
            message=str(exc),
        ) from exc

    # Minimize every nested object via closed allowlists (strips classification_rank, internal IDs, etc.)
    minimized = _filter_allowlist(projected, DOSSIER_DISCLOSURE_ALLOWLIST)
    minimized["artifacts"] = [
        _filter_allowlist(a, ARTIFACT_DISCLOSURE_ALLOWLIST) for a in projected["artifacts"]
    ]
    minimized["buckets"] = {
        bucket: [_filter_allowlist(a, ARTIFACT_DISCLOSURE_ALLOWLIST) for a in items]
        for bucket, items in projected["buckets"].items()
    }
    minimized["graph"] = {
        "nodes": [
            _filter_allowlist(n, NODE_DISCLOSURE_ALLOWLIST) for n in projected["graph"]["nodes"]
        ],
        "edges": [
            _filter_allowlist(e, EDGE_DISCLOSURE_ALLOWLIST) for e in projected["graph"]["edges"]
        ],
    }
    minimized["timeline"] = [
        _filter_allowlist(ev, EVENT_DISCLOSURE_ALLOWLIST) for ev in projected["timeline"]
    ]
    return minimized


def require_approved_dossier_storage(
    *,
    dossier_repo: Any | None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    clock: Any = utc_now_iso,
) -> None:
    """Fail closed with STORAGE_NOT_CONFIGURED (503) or AUDIT_FAILED (503); never fake atomicity."""
    try:
        list_dossiers_guarded(
            dossier_repo=dossier_repo,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            clock=clock,
        )
    except PolicyAuditError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.AUDIT_FAILED,
            error_code=AUDIT_LOG_FAILED,
            http_status=503,
            message="Falha ao registar auditoria obrigatória.",
        ) from exc
    except DossierStorageNotConfiguredError as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.STORAGE_NOT_CONFIGURED,
            error_code=DOSSIER_STORAGE_NOT_CONFIGURED,
            http_status=503,
            message=str(exc),
            clearance_ceiling="PUBLICO",
            clearance_locked_reason=CLEARANCE_PROVIDER_UNCONFIGURED,
        ) from exc


BRIEFING_ARTIFACT_SCHEMA: Final[str] = "briefing.pdf.v1"
BRIEFING_PDF_EXPORTED: Final[str] = "BRIEFING_PDF_EXPORTED"

BRIEFING_OVERRIDE_QUERY_PARAMS: Final[frozenset[str]] = CLIENT_AUTHORITY_FORBIDDEN_FIELDS | frozenset(
    {
        "allow_fields",
        "allowed_fields",
        "bypass_tear_line",
        "disable_watermark",
        "max_rank",
        "min_rank",
        "redact",
        "redact_fields",
        "skip_redaction",
        "target_classification",
        "watermark",
    }
)

_SCRIPT_STYLE_RE = re.compile(r"(?is)<(script|style)\b[^>]*>.*?</\1>")
_HTML_TAG_RE = re.compile(r"(?s)<[^>]*>")
_DANGEROUS_URI_RE = re.compile(r"(?i)\b(?:javascript|vbscript|data)\s*:")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"\s+")

_BUCKET_ORDER: Final[tuple[str, ...]] = (
    "FACT_CONFIRMED",
    "METADATA",
    "UNVERIFIED_CONTENT",
    "SOURCE_UNAVAILABLE",
)

_BUCKET_DISPLAY_LABELS: Final[dict[str, str]] = {
    "FACT_CONFIRMED": "FACTOS CONFIRMADOS",
    "METADATA": "METADADOS",
    "UNVERIFIED_CONTENT": "CONTEUDO NAO VERIFICADO",
    "SOURCE_UNAVAILABLE": "FONTE INDISPONIVEL",
}


@dataclass(frozen=True, slots=True)
class BriefingPdfArtifact:
    """Immutable exported executive briefing PDF with provenance and SHA-256 hashes."""

    artifact_id: str
    dossier_id: str
    correlation_id: str
    schema_version: str
    classification_level: str
    origin_classification: str
    clearance_ceiling: str
    redacted_fields: tuple[str, ...]
    withheld_classified_items: int
    is_synthetic: bool
    generated_at_utc: str
    content_sha256: str
    pdf_sha256: str
    page_count: int
    pdf_bytes: bytes

    def metadata_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "dossier_id": self.dossier_id,
            "correlation_id": self.correlation_id,
            "schema_version": self.schema_version,
            "classification_level": self.classification_level,
            "origin_classification": self.origin_classification,
            "clearance_ceiling": self.clearance_ceiling,
            "redacted_fields": list(self.redacted_fields),
            "withheld_classified_items": self.withheld_classified_items,
            "is_synthetic": self.is_synthetic,
            "generated_at_utc": self.generated_at_utc,
            "content_sha256": self.content_sha256,
            "pdf_sha256": self.pdf_sha256,
            "page_count": self.page_count,
            "byte_size": len(self.pdf_bytes),
        }


def _sanitize_pdf_text(value: Any, *, max_len: int = 360) -> str:
    """Strip HTML/scripts, dangerous URI schemes, and control chars for safe PDF text."""
    if value is None:
        return "-"
    raw = str(value)
    cleaned = _SCRIPT_STYLE_RE.sub(" ", raw)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = _DANGEROUS_URI_RE.sub("blocked-uri:", cleaned)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if not cleaned:
        return "-"
    # Restrict strictly to WinAnsi/Latin-1 safe characters so PDF Type1 fonts render deterministically.
    cleaned = cleaned.encode("latin-1", errors="replace").decode("latin-1")
    if len(cleaned) > max_len:
        return cleaned[: max(1, max_len - 3)].rstrip() + "..."
    return cleaned


def _escape_pdf_literal(text: str) -> bytes:
    """Escape a sanitized Latin-1 string for use inside PDF literal parentheses."""
    safe = _sanitize_pdf_text(text, max_len=2000)
    safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return safe.encode("latin-1", errors="replace")


def _wrap_pdf_lines(text: str, *, width: int = 86) -> list[str]:
    clean = _sanitize_pdf_text(text, max_len=1200)
    if len(clean) <= width:
        return [clean]
    words = clean.split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        while len(word) > width:
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:width])
            word = word[width:]
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= width:
            current = f"{current} {word}"
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or ["-"]


def _compute_high_water_mark_rank(minimized: Mapping[str, Any]) -> int:
    """Propagate the maximum classification rank across the dossier and all included items."""
    ranks: list[int] = []
    top_rank = parse_clearance_rank(minimized.get("classification_level"))
    ranks.append(top_rank if top_rank is not None else CLEARANCE_PUBLICO)

    for art in minimized.get("artifacts") or ():
        if isinstance(art, Mapping):
            r = parse_clearance_rank(art.get("classification_level"))
            if r is not None:
                ranks.append(r)
    graph = minimized.get("graph")
    if isinstance(graph, Mapping):
        for node in graph.get("nodes") or ():
            if isinstance(node, Mapping):
                r = parse_clearance_rank(node.get("classification_level"))
                if r is not None:
                    ranks.append(r)
        for edge in graph.get("edges") or ():
            if isinstance(edge, Mapping):
                r = parse_clearance_rank(edge.get("classification_level"))
                if r is not None:
                    ranks.append(r)
    for ev in minimized.get("timeline") or ():
        if isinstance(ev, Mapping):
            r = parse_clearance_rank(ev.get("classification_level"))
            if r is not None:
                ranks.append(r)
    return max(ranks)


def _render_briefing_pdf_bytes(
    *,
    artifact_id: str,
    dossier_id: str,
    correlation_id: str,
    title: str,
    classification_level: str,
    origin_classification: str,
    clearance_ceiling: str,
    is_synthetic: bool,
    validation_state: str,
    generated_at_utc: str,
    content_sha256: str,
    redacted_fields: tuple[str, ...],
    withheld_classified_items: int,
    minimized: Mapping[str, Any],
) -> tuple[bytes, int]:
    """Build a deterministic pure-stdlib PDF 1.4 executive briefing with watermark on every page."""
    page_w = 595
    page_h = 842
    margin_x = 42
    top_y = 776
    bottom_y = 62

    # Structured display rows: (font_key, size, leading, text, gray)
    rows: list[tuple[str, int, int, str, float]] = []

    def add_section(heading: str) -> None:
        rows.append(("F2", 11, 18, heading, 0.08))

    def add_kv(label: str, value: Any) -> None:
        text = f"{label}: {_sanitize_pdf_text(value, max_len=500)}"
        for line in _wrap_pdf_lines(text, width=90):
            rows.append(("F1", 9, 13, line, 0.16))

    def add_body(text: str, *, mono: bool = False, width: int = 92) -> None:
        fk = "F3" if mono else "F1"
        for line in _wrap_pdf_lines(text, width=width):
            rows.append((fk, 8 if mono else 9, 12 if mono else 13, line, 0.2))

    def add_gap(pts: int = 6) -> None:
        rows.append(("F1", 1, pts, "", 1.0))

    # Executive Summary & Provenance
    rows.append(("F2", 15, 22, _sanitize_pdf_text(title, max_len=140), 0.05))
    if is_synthetic:
        rows.append(
            (
                "F2",
                10,
                16,
                "DADOS FICTICIOS / SINTETICO - NAO CONSTITUI INTELIGENCIA REAL",
                0.35,
            )
        )
    add_gap(4)
    add_section("1. IDENTIFICACAO, CLASSIFICACAO E PROVENIENCIA")
    add_kv("Artefacto ID", artifact_id)
    add_kv("Dossier ID", dossier_id)
    add_kv("Correlation ID", correlation_id)
    add_kv("Schema", BRIEFING_ARTIFACT_SCHEMA)
    add_kv("Classificacao (High-Water Mark)", classification_level)
    add_kv("Classificacao de Origem", origin_classification)
    add_kv("Tecto Efetivo (Server Ceiling)", clearance_ceiling)
    add_kv("Estado de Validacao", validation_state)
    add_kv(
        "Natureza dos Dados",
        "SINTETICO (DADOS FICTICIOS / DEMO)" if is_synthetic else "OPERACIONAL / PERSISTIDO",
    )
    add_kv("Gerado em (UTC)", generated_at_utc)
    add_kv("SHA-256 do Conteudo Projectado", content_sha256)
    add_kv("Itens Retidos por Classificacao", withheld_classified_items)
    if redacted_fields:
        add_kv("Campos Redigidos (Tear-Line)", ", ".join(redacted_fields))
    else:
        add_kv("Campos Redigidos (Tear-Line)", "Nenhum campo adicional omitido na projeccao")
    add_gap(8)

    # Evidence buckets
    add_section("2. ARTEFACTOS E PROVENIENCIA POR CATEGORIA")
    buckets = minimized.get("buckets") if isinstance(minimized.get("buckets"), Mapping) else {}
    total_artifacts = 0
    for bkey in _BUCKET_ORDER:
        items = buckets.get(bkey) if isinstance(buckets.get(bkey), list) else []
        total_artifacts += len(items)
        rows.append(("F2", 9, 15, f"{_BUCKET_DISPLAY_LABELS[bkey]} ({len(items)})", 0.12))
        if not items:
            add_body("  [Sem registos nesta categoria]", mono=True)
        for art in items:
            if not isinstance(art, Mapping):
                continue
            head = (
                f"- [{art.get('classification_level', '-')}] {art.get('artifact_id', '-')} "
                f"({art.get('validation_state', '-')}) | Fonte: {art.get('source', '-')} "
                f"| Data: {art.get('provenance_date') or 'N/D'}"
            )
            add_body(head, mono=True, width=96)
            add_body(f"  {art.get('summary', '-')}", width=92)
    if total_artifacts == 0:
        add_body("Nenhum artefacto autorizado disponivel para este nivel.", mono=True)
    add_gap(8)

    # Graph
    graph = minimized.get("graph") if isinstance(minimized.get("graph"), Mapping) else {}
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), list) else []
    edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    add_section(f"3. GRAFO EXPLICITO ({len(nodes)} NOS / {len(edges)} ARESTAS)")
    if not nodes:
        add_body("Sem nos autorizados.", mono=True)
    for node in nodes:
        if not isinstance(node, Mapping):
            continue
        add_body(
            f"- NO [{node.get('classification_level', '-')}] {node.get('node_id', '-')} "
            f"({node.get('node_type', '-')}) {node.get('label', '-')} | Fonte: {node.get('source', '-')}",
            mono=True,
            width=96,
        )
    if edges:
        add_gap(4)
    for edge in edges:
        if not isinstance(edge, Mapping):
            continue
        add_body(
            f"- LIGACAO [{edge.get('classification_level', '-')}] "
            f"{edge.get('source_node_id', '-')} --[{edge.get('relation_type', '-')}]--> "
            f"{edge.get('target_node_id', '-')} | Base: {edge.get('explicit_basis', '-')} "
            f"| Evid.: {edge.get('evidence_artifact_id', '-')}",
            mono=True,
            width=96,
        )
    add_gap(8)

    # Timeline
    timeline = minimized.get("timeline") if isinstance(minimized.get("timeline"), list) else []
    add_section(f"4. LINHA TEMPORAL ({len(timeline)} EVENTOS)")
    if not timeline:
        add_body("Sem eventos autorizados.", mono=True)
    for ev in timeline:
        if not isinstance(ev, Mapping):
            continue
        add_body(
            f"- {ev.get('occurred_at_utc') or 'SEM DATA UTC'} "
            f"[{ev.get('classification_level', '-')}] {ev.get('label', '-')} "
            f"| Fonte: {ev.get('source', '-')} | Evid.: {ev.get('artifact_id', '-')}",
            mono=True,
            width=96,
        )

    # Paginate deterministically
    pages: list[list[tuple[str, int, int, str, float, int]]] = []
    current_page: list[tuple[str, int, int, str, float, int]] = []
    y = top_y
    for fk, size, leading, text, gray in rows:
        if y - leading < bottom_y and current_page:
            pages.append(current_page)
            current_page = []
            y = top_y
        if text:
            current_page.append((fk, size, leading, text, gray, y))
        y -= leading
    if current_page or not pages:
        pages.append(current_page)

    watermark_text = (
        f"{_sanitize_pdf_text(classification_level, max_len=40)} - DADOS SINTETICOS"
        if is_synthetic
        else f"{_sanitize_pdf_text(classification_level, max_len=40)}"
    )
    header_tag = (
        f"SINSE 2.0 | BRIEFING EXECUTIVO | {classification_level} | DADOS FICTICIOS (SINTETICO)"
        if is_synthetic
        else f"SINSE 2.0 | BRIEFING EXECUTIVO | {classification_level} | OPERACIONAL"
    )
    total_pages = len(pages)

    # Build PDF objects
    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog_id = add_obj(b"")  # placeholder 1
    pages_id = add_obj(b"")  # placeholder 2
    font_regular_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    font_bold_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    font_mono_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

    page_ids: list[int] = []
    for page_idx, page_rows in enumerate(pages, start=1):
        cmds: list[bytes] = []
        # Diagonal light-gray classification watermark on every page
        cmds.append(b"q\n0.88 g\nBT\n/F2 36 Tf\n0.7071 0.7071 -0.7071 0.7071 115 265 Tm\n(")
        cmds[-1] += _escape_pdf_literal(watermark_text) + b") Tj\nET\nQ\n"

        # Top classification header bar
        cmds.append(b"0.12 g\n" + f"{margin_x} 808 {page_w - 2 * margin_x} 18 re f\n".encode("ascii"))
        cmds.append(b"1 g\nBT\n/F2 8 Tf\n" + f"{margin_x + 8} 814 Td\n(".encode("ascii"))
        cmds[-1] += _escape_pdf_literal(header_tag) + b") Tj\nET\n"

        # Subtle top rule
        cmds.append(b"0.75 G\n0.5 w\n" + f"{margin_x} 798 m {page_w - margin_x} 798 l S\n".encode("ascii"))

        # Content lines
        for fk, size, _leading, text, gray, row_y in page_rows:
            cmds.append(
                f"{gray:.2f} g\nBT\n/{fk} {size} Tf\n{margin_x} {row_y} Td\n(".encode("ascii")
                + _escape_pdf_literal(text)
                + b") Tj\nET\n"
            )

        # Bottom rule & provenance footer
        footer_left = f"{artifact_id} | content-sha256: {content_sha256[:24]}..."
        footer_right = f"{classification_level} | Pagina {page_idx}/{total_pages}"
        cmds.append(b"0.75 G\n0.5 w\n" + f"{margin_x} 46 m {page_w - margin_x} 46 l S\n".encode("ascii"))
        cmds.append(b"0.35 g\nBT\n/F3 7 Tf\n" + f"{margin_x} 34 Td\n(".encode("ascii"))
        cmds[-1] += _escape_pdf_literal(footer_left) + b") Tj\nET\n"
        cmds.append(b"0.25 g\nBT\n/F2 7 Tf\n" + f"{page_w - margin_x - 165} 34 Td\n(".encode("ascii"))
        cmds[-1] += _escape_pdf_literal(footer_right) + b") Tj\nET\n"

        # Lower classification banner
        cmds.append(b"0.12 g\n" + f"{margin_x} 14 {page_w - 2 * margin_x} 14 re f\n".encode("ascii"))
        cmds.append(b"1 g\nBT\n/F2 7 Tf\n" + f"{margin_x + 8} 19 Td\n(".encode("ascii"))
        cmds[-1] += _escape_pdf_literal(
            f"CLASSIFICACAO MAXIMA: {classification_level} | "
            + ("DADOS SINTETICOS - NAO USAR COMO INTELIGENCIA REAL" if is_synthetic else "USO AUTORIZADO - AUDITORIA OBRIGATORIA")
        ) + b") Tj\nET\n"

        stream = b"".join(cmds)
        stream_obj = (
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"endstream"
        )
        content_id = add_obj(stream_obj)
        page_id = add_obj(
            (
                f"<< /Type /Page /Parent {pages_id} 0 R "
                f"/MediaBox [0 0 {page_w} {page_h}] "
                f"/Resources << /Font << /F1 {font_regular_id} 0 R /F2 {font_bold_id} 0 R /F3 {font_mono_id} 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")

    info_id = add_obj(
        b"<< /Title ("
        + _escape_pdf_literal(f"SINSE Briefing - {title}")
        + b") /Author (SINSE 2.0) /Subject ("
        + _escape_pdf_literal(f"Dossier {dossier_id} | {classification_level}")
        + b") /Keywords ("
        + _escape_pdf_literal(
            f"artifact_id={artifact_id}; content_sha256={content_sha256}; synthetic={'true' if is_synthetic else 'false'}"
        )
        + b") /Producer (SINSE 2.0 Disclosure Engine "
        + BRIEFING_ARTIFACT_SCHEMA.encode("ascii")
        + b") >>"
    )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_offset = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R /Info {info_id} 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out), total_pages


def reject_briefing_override_params(params: Mapping[str, Any] | None) -> None:
    """Reject query/payload fields that attempt to alter classification, provenance, or redaction."""
    if not params:
        return
    if not isinstance(params, Mapping):
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code="INVALID_CLIENT_PAYLOAD",
            http_status=400,
            message="Parâmetros de exportação inválidos.",
        )
    offending = sorted(
        key
        for key in params.keys()
        if isinstance(key, str) and key.strip().lower() in BRIEFING_OVERRIDE_QUERY_PARAMS
    )
    if offending:
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code=CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN,
            http_status=400,
            message=(
                "Parâmetros proibidos na exportação de briefing PDF: " + ", ".join(offending)
            ),
        )


def export_dossier_briefing_pdf(
    record: DossierRecord,
    *,
    subject: SubjectClaims | None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    clearance_provider: ClearanceProvider | None = None,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
    release_authority: str | None = None,
    extra_redacted_fields: Iterable[str] = (),
    client_payload: Mapping[str, Any] | None = None,
    now_utc: datetime | None = None,
) -> BriefingPdfArtifact:
    """Export an authorized, minimized, watermarked PDF 1.4 executive briefing with fail-closed audit.

    Reuses ``disclose_dossier_minimized``, ``enforce_tear_line_projection`` (when a server-trusted
    ``release_authority`` is configured), closed allowlists, high-water-mark propagation, SHA-256
    over the final PDF bytes, and mandatory fail-closed audit BEFORE returning bytes.
    """
    # 1. Reject any client attempt to override classification, clearance, provenance, or redaction.
    try:
        reject_briefing_override_params(client_payload)
    except DisclosureError as exc:
        _emit_sanitized_disclosure_audit(
            audit_writer,
            event="DISCLOSURE_DENIED",
            actor=actor,
            outcome="DENIED",
            ip=ip,
            category=exc.category,
            reason_code=exc.error_code,
            correlation_id=record.correlation_id,
            is_synthetic=record.is_synthetic,
        )
        raise

    # 2. Enforce ABAC/MAC, clearance ceiling, and B3 closed allowlists via existing facade.
    prov_status = clearance_provider_status(clearance_provider)
    provider_configured = prov_status.get("state") == ClearanceProviderStatus.CONFIGURED.value
    subject_rank = (
        parse_clearance_rank(subject.clearance_rank)
        if subject is not None and getattr(subject, "claims_valid", False)
        else CLEARANCE_PUBLICO
    )
    if subject_rank is None:
        subject_rank = CLEARANCE_PUBLICO
    server_ceiling_rank = subject_rank if provider_configured else CLEARANCE_PUBLICO
    if (
        subject is not None
        and getattr(subject, "claims_valid", False)
        and int(record.classification_level) > subject_rank
    ):
        _emit_sanitized_disclosure_audit(
            audit_writer,
            event="DISCLOSURE_DENIED",
            actor=actor,
            outcome="DENIED",
            ip=ip,
            category=DisclosureErrorCategory.POLICY_DENIED,
            reason_code="DENY_INSUFFICIENT_CLEARANCE",
            correlation_id=record.correlation_id,
            origin_classification=clearance_label(int(record.classification_level)),
            target_classification=clearance_label(subject_rank),
            is_synthetic=record.is_synthetic,
        )
        raise DisclosureError(
            category=DisclosureErrorCategory.POLICY_DENIED,
            error_code="DENY_INSUFFICIENT_CLEARANCE",
            http_status=403,
            message="Credenciação insuficiente para exportar este dossier em PDF.",
        )
    effective_target_rank = min(int(record.classification_level), server_ceiling_rank)

    minimized = disclose_dossier_minimized(
        record,
        subject=subject,
        actor=actor,
        ip=ip,
        audit_writer=audit_writer,
        target_classification=effective_target_rank,
        clearance_provider=clearance_provider,
        policy_config=policy_config,
        role_matrix=role_matrix,
        now_utc=now_utc,
    )

    # 3. Propagate high-water mark across dossier + every included artifact, node, edge, and event.
    origin_rank = max(
        [
            int(record.classification_level),
            *(int(a.classification_level) for a in record.artifacts),
            *(int(n.classification_level) for n in record.graph_nodes),
            *(int(e.classification_level) for e in record.graph_edges),
            *(int(ev.classification_level) for ev in record.timeline_events),
        ]
    )
    hwm_rank = _compute_high_water_mark_rank(minimized)
    hwm_label = clearance_label(hwm_rank)
    origin_label = clearance_label(origin_rank)

    # 4. Optional server-trusted Tear-Line projection audit & explicit redaction trail.
    redacted_set: set[str] = {str(f).strip() for f in extra_redacted_fields if str(f).strip()}
    for forbidden_key in sorted(FORBIDDEN_DISCLOSURE_KEYS):
        if forbidden_key == "classification_rank":
            redacted_set.add(forbidden_key)

    cfg = policy_config if policy_config is not None else TrustedPolicyConfig.from_env()
    if release_authority is not None:
        clean_authority = release_authority.strip()
        if clean_authority not in cfg.authorized_release_authorities:
            _emit_sanitized_disclosure_audit(
                audit_writer,
                event="DISCLOSURE_DENIED",
                actor=actor,
                outcome="DENIED",
                ip=ip,
                category=DisclosureErrorCategory.POLICY_DENIED,
                reason_code="TEAR_LINE_RELEASE_DENIED",
                correlation_id=record.correlation_id,
                origin_classification=origin_label,
                target_classification=hwm_label,
                is_synthetic=record.is_synthetic,
            )
            raise DisclosureError(
                category=DisclosureErrorCategory.POLICY_DENIED,
                error_code="TEAR_LINE_RELEASE_DENIED",
                http_status=403,
                message="release_authority não consta nas autoridades homologadas do servidor.",
            )
        try:
            tl_proj = enforce_tear_line_projection(
                minimized,
                origin_classification=origin_rank,
                target_classification=hwm_rank,
                release_authority=clean_authority,
                actor=actor,
                ip=ip,
                audit_writer=audit_writer,
                policy_config=cfg,
                allowed_fields=sorted(DOSSIER_DISCLOSURE_ALLOWLIST),
                redact_fields=sorted(FORBIDDEN_DISCLOSURE_KEYS | redacted_set),
                correlation_id=record.correlation_id,
                is_synthetic=bool(minimized.get("is_synthetic", record.is_synthetic)),
                projected_at_utc=now_utc,
            )
            minimized = tl_proj.to_dict()["payload"]
            redacted_set.update(tl_proj.redacted_fields)
        except PolicyAuditError as exc:
            raise DisclosureError(
                category=DisclosureErrorCategory.AUDIT_FAILED,
                error_code=AUDIT_LOG_FAILED,
                http_status=503,
                message="Falha ao registar auditoria obrigatória de Tear-Line.",
            ) from exc
        except ValueError as exc:
            raise DisclosureError(
                category=DisclosureErrorCategory.POLICY_DENIED,
                error_code="TEAR_LINE_RELEASE_DENIED",
                http_status=403,
                message=str(exc),
            ) from exc

    # Re-ensure high-water-mark label stays reflected in rendered output.
    is_synthetic = bool(record.is_synthetic)
    if bool(minimized.get("is_synthetic")) is not is_synthetic:
        raise DisclosureError(
            category=DisclosureErrorCategory.DATA_ERROR,
            error_code=SYNTHETIC_PROVENANCE_MISMATCH,
            http_status=400,
            message="Divergência de proveniência is_synthetic na exportação de briefing.",
        )

    generated_dt = now_utc if now_utc is not None else datetime.now(timezone.utc)
    if generated_dt.tzinfo is None:
        generated_dt = generated_dt.replace(tzinfo=timezone.utc)
    generated_iso = generated_dt.astimezone(timezone.utc).isoformat()
    withheld_count = int(minimized.get("withheld_classified_items") or 0)
    sorted_redacted = tuple(sorted(redacted_set))

    canonical_payload = {
        "schema_version": BRIEFING_ARTIFACT_SCHEMA,
        "dossier_id": record.dossier_id,
        "correlation_id": record.correlation_id,
        "classification_level": hwm_label,
        "origin_classification": origin_label,
        "clearance_ceiling": str(minimized.get("clearance_ceiling") or clearance_label(server_ceiling_rank)),
        "is_synthetic": is_synthetic,
        "withheld_classified_items": withheld_count,
        "redacted_fields": list(sorted_redacted),
        "generated_at_utc": generated_iso,
        "payload": _strip_forbidden_keys_recursive(minimized),
    }
    content_bytes = json.dumps(
        canonical_payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    content_sha256 = hashlib.sha256(content_bytes).hexdigest()
    artifact_id = f"brf-{content_sha256[:16]}"

    # 5. Render deterministic PDF 1.4 bytes and calculate SHA-256 over the exact final bytes.
    pdf_bytes, page_count = _render_briefing_pdf_bytes(
        artifact_id=artifact_id,
        dossier_id=record.dossier_id,
        correlation_id=record.correlation_id,
        title=str(minimized.get("title") or record.title),
        classification_level=hwm_label,
        origin_classification=origin_label,
        clearance_ceiling=canonical_payload["clearance_ceiling"],
        is_synthetic=is_synthetic,
        validation_state=str(minimized.get("validation_state") or record.validation_state.value),
        generated_at_utc=generated_iso,
        content_sha256=content_sha256,
        redacted_fields=sorted_redacted,
        withheld_classified_items=withheld_count,
        minimized=canonical_payload["payload"],
    )
    pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()

    # 6. Mandatory fail-closed append-only audit BEFORE returning download bytes.
    audit_detail = json.dumps(
        {
            "artifact_id": artifact_id,
            "dossier_id": record.dossier_id,
            "correlation_id": record.correlation_id,
            "schema_version": BRIEFING_ARTIFACT_SCHEMA,
            "classification_level": hwm_label,
            "origin_classification": origin_label,
            "clearance_ceiling": canonical_payload["clearance_ceiling"],
            "redacted_count": len(sorted_redacted),
            "withheld_count": withheld_count,
            "is_synthetic": is_synthetic,
            "content_sha256": content_sha256,
            "pdf_sha256": pdf_sha256,
            "page_count": page_count,
            "byte_size": len(pdf_bytes),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    try:
        audit_writer(BRIEFING_PDF_EXPORTED, actor, "ALLOWED", ip, audit_detail)
    except Exception as exc:
        raise DisclosureError(
            category=DisclosureErrorCategory.AUDIT_FAILED,
            error_code=AUDIT_LOG_FAILED,
            http_status=503,
            message="Falha ao registar auditoria obrigatória de exportação PDF.",
        ) from exc

    return BriefingPdfArtifact(
        artifact_id=artifact_id,
        dossier_id=record.dossier_id,
        correlation_id=record.correlation_id,
        schema_version=BRIEFING_ARTIFACT_SCHEMA,
        classification_level=hwm_label,
        origin_classification=origin_label,
        clearance_ceiling=canonical_payload["clearance_ceiling"],
        redacted_fields=sorted_redacted,
        withheld_classified_items=withheld_count,
        is_synthetic=is_synthetic,
        generated_at_utc=generated_iso,
        content_sha256=content_sha256,
        pdf_sha256=pdf_sha256,
        page_count=page_count,
        pdf_bytes=pdf_bytes,
    )


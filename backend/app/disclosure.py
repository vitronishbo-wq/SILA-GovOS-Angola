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

import json
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime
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

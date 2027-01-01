"""Pure-stdlib Domain DTOs, validators, error hierarchy, and Repository Ports for Phase 5.3.

Aligned strictly with:
- docs/SPEC_0005_DOSSIERS_TRIAGE.md
- backend/alembic/versions/0006_dossiers_triage.py
- backend/app/authz_abac.py (CLEARANCE_LABELS: 1=PUBLICO..4=ULTRASSECRETO)

Architecture rule (Hexagonal / Clean Domain):
- Python stdlib + pure internal domain modules ONLY.
- FORBIDDEN imports: SQLAlchemy, FastAPI, PostgreSQL drivers, Firebase, network/I/O.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Final, Generic, Protocol, TypeVar, runtime_checkable

from .authz_abac import (
    COMPARTMENT_CODE_RE,
    clearance_label,
    parse_clearance_rank,
)
from .connectors.types import is_valid_utc_iso, utc_now_iso
from .domain import PAGINATION_DEFAULT_LIMIT, PAGINATION_MAX_LIMIT
from .dossiers import EvidenceBucket, ValidationState

T = TypeVar("T")

DOSSIER_TRIAGE_PAGE_DEFAULT: Final[int] = PAGINATION_DEFAULT_LIMIT  # 25
DOSSIER_TRIAGE_PAGE_MAX: Final[int] = PAGINATION_MAX_LIMIT  # 100
DISCARDED_RETENTION_POLICY_REASON: Final[str] = "DISCARDED_RETENTION_POLICY"
AUDIT_LOG_FAILED_CODE: Final[str] = "AUDIT_LOG_FAILED"
CLASSIFICATION_DOWNGRADE_FORBIDDEN_CODE: Final[str] = "CLASSIFICATION_DOWNGRADE_FORBIDDEN"
CLASSIFICATION_POLICY_VIOLATION_CODE: Final[str] = "CLASSIFICATION_POLICY_VIOLATION"
DISCARDED_REQUIRED_KEYS: Final[frozenset[str]] = frozenset(
    {"redacted", "reason", "redacted_at_utc", "original_sha256"}
)

SAFE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_RELATION_TYPES: Final[frozenset[str]] = frozenset(
    {
        "coincidencia",
        "coincidence",
        "inferred",
        "inferred_association",
        "possiveis_lacos",
        "possible_link",
        "rumour",
        "rumor",
        "same_person_guess",
        "suspeita",
        "suspicion",
        "unverified_link",
    }
)


class TriageStatus(str, Enum):
    """Canonical lifecycle status for triage_items."""

    QUARANTINED = "QUARANTINED"
    PROMOTED = "PROMOTED"
    DISCARDED = "DISCARDED"


# ---------------------------------------------------------------------------
# Domain Error Hierarchy (explicit HTTP semantics without importing FastAPI)
# ---------------------------------------------------------------------------


class DossierTriageDomainError(Exception):
    """Base domain error carrying HTTP-aligned status code and machine code."""

    default_status_code: int = 500
    default_code: str = "DOMAIN_ERROR"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
    ) -> None:
        self.status_code = self.default_status_code if status_code is None else status_code
        self.code = self.default_code if code is None else code
        super().__init__(message)


class DossierTriageValidationError(DossierTriageDomainError, ValueError):
    """Raised when input or contract invariants are violated (HTTP 400)."""

    default_status_code = 400
    default_code = "VALIDATION_ERROR"


class DossierTriageNotFoundError(DossierTriageDomainError, LookupError):
    """Raised when a referenced dossier/triage/node/artifact is missing (HTTP 404)."""

    default_status_code = 404
    default_code = "NOT_FOUND"


class DossierTriageConflictError(DossierTriageDomainError, RuntimeError):
    """Raised on lifecycle conflict, duplicate ID, or RESTRICT violation (HTTP 409)."""

    default_status_code = 409
    default_code = "CONFLICT"


class SyntheticIsolationError(DossierTriageConflictError):
    """Raised when synthetic and operational records are mixed (HTTP 409)."""

    default_status_code = 409
    default_code = "SYNTHETIC_ISOLATION_VIOLATION"


class CrossDossierReferenceError(DossierTriageConflictError):
    """Raised when a child entity references a node/artifact from another dossier (HTTP 409)."""

    default_status_code = 409
    default_code = "CROSS_DOSSIER_REFERENCE"


class DossierClassificationForbiddenError(DossierTriageDomainError, PermissionError):
    """Raised when a dossier update violates anti-downgrade or clearance ceiling rules (HTTP 403)."""

    default_status_code = 403
    default_code = CLASSIFICATION_DOWNGRADE_FORBIDDEN_CODE


class DossierTriageAuditError(DossierTriageDomainError, RuntimeError):
    """Raised when mandatory transactional audit persistence fails (HTTP 503 AUDIT_LOG_FAILED)."""

    default_status_code = 503
    default_code = AUDIT_LOG_FAILED_CODE

    def __init__(
        self,
        message: str = "Falha ao registar auditoria obrigatória; transacção revertida.",
        *,
        status_code: int = 503,
        code: str = AUDIT_LOG_FAILED_CODE,
    ) -> None:
        super().__init__(message, status_code=status_code, code=code)


# ---------------------------------------------------------------------------
# Pure Validators & Helpers
# ---------------------------------------------------------------------------


def validate_safe_id(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise DossierTriageValidationError(f"{field_name} deve ser string.")
    cleaned = value.strip()
    if not SAFE_ID_RE.match(cleaned):
        raise DossierTriageValidationError(f"{field_name} fora do formato seguro permitido.")
    return cleaned


def validate_non_blank_text(value: Any, field_name: str, *, min_len: int = 1, max_len: int = 280) -> str:
    if not isinstance(value, str):
        raise DossierTriageValidationError(f"{field_name} obrigatório.")
    cleaned = value.strip()
    if len(cleaned) < min_len:
        raise DossierTriageValidationError(f"{field_name} deve ter pelo menos {min_len} caracteres.")
    if len(cleaned) > max_len:
        raise DossierTriageValidationError(f"{field_name} excede o limite de {max_len} caracteres.")
    return cleaned


def validate_classification_rank(value: Any, field_name: str = "classification_rank") -> int:
    """Strictly validate MAC rank 1..4 (rejects bool, 0, 5, 'MUITO_SECRETO')."""
    rank = parse_clearance_rank(value)
    if rank is None:
        raise DossierTriageValidationError(
            f"{field_name} inválido (esperado 1..4 ou PUBLICO/RESERVADO/SECRETO/ULTRASSECRETO)."
        )
    return rank


def validate_uuid_str(value: Any, field_name: str) -> str:
    if isinstance(value, uuid.UUID):
        return str(value)
    if not isinstance(value, str) or not value.strip():
        raise DossierTriageValidationError(f"{field_name} deve ser UUID válido.")
    try:
        return str(uuid.UUID(value.strip()))
    except (ValueError, TypeError) as exc:
        raise DossierTriageValidationError(f"{field_name} deve ser UUID válido.") from exc


def validate_utc_datetime(
    value: Any,
    field_name: str,
    *,
    allow_none: bool = False,
) -> datetime | None:
    """Strictly require timezone-aware finite UTC datetime (or ISO-8601 UTC string)."""
    if value is None:
        if allow_none:
            return None
        raise DossierTriageValidationError(f"{field_name} obrigatório (UTC).")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise DossierTriageValidationError(f"{field_name} deve incluir fuso horário UTC.")
        offset = value.utcoffset()
        if offset is None or offset.total_seconds() != 0:
            raise DossierTriageValidationError(f"{field_name} deve estar em UTC (offset +00:00).")
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        cleaned = value.strip()
        if not is_valid_utc_iso(cleaned):
            raise DossierTriageValidationError(f"{field_name} deve estar em UTC ISO-8601 válido.")
        iso = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        dt = datetime.fromisoformat(iso)
        return dt.astimezone(timezone.utc)
    raise DossierTriageValidationError(f"{field_name} deve ser datetime UTC ou ISO-8601 UTC.")


def validate_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise DossierTriageValidationError(f"{field_name} deve ser booleano.")
    return value


def validate_sha256_hex(value: Any, field_name: str = "query_hash") -> str:
    if not isinstance(value, str):
        raise DossierTriageValidationError(f"{field_name} deve ser SHA-256 hex (64 caracteres minúsculos).")
    cleaned = value.strip()
    if not SHA256_HEX_RE.match(cleaned):
        raise DossierTriageValidationError(f"{field_name} deve ser SHA-256 hex (64 caracteres minúsculos).")
    return cleaned


def validate_compartment_code(value: Any) -> str:
    if not isinstance(value, str):
        raise DossierTriageValidationError("compartment_code inválido.")
    cleaned = value.strip().upper()
    if not COMPARTMENT_CODE_RE.match(cleaned):
        raise DossierTriageValidationError(
            "compartment_code fora do padrão ^[A-Z0-9][A-Z0-9_-]{1,63}$."
        )
    return cleaned


def validate_relation_type(value: Any) -> str:
    cleaned = validate_non_blank_text(value, "relation_type", min_len=1, max_len=64)
    normalized = cleaned.lower()
    if normalized in FORBIDDEN_RELATION_TYPES:
        raise DossierTriageValidationError(
            f"relation_type '{normalized}' proibido por política anti-inferência."
        )
    return normalized


def validate_explicit_basis(value: Any) -> str:
    return validate_non_blank_text(value, "explicit_basis", min_len=4, max_len=280)


def validate_evidence_bucket(value: EvidenceBucket | str) -> EvidenceBucket:
    if isinstance(value, EvidenceBucket):
        return value
    if isinstance(value, str):
        try:
            return EvidenceBucket(value.strip().upper())
        except ValueError:
            pass
    raise DossierTriageValidationError("bucket de evidência inválido.")


def validate_validation_state(value: ValidationState | str) -> ValidationState:
    if isinstance(value, ValidationState):
        return value
    if isinstance(value, str):
        try:
            return ValidationState(value.strip().upper())
        except ValueError:
            pass
    raise DossierTriageValidationError("validation_state inválido.")


def validate_triage_status(value: TriageStatus | str) -> TriageStatus:
    if isinstance(value, TriageStatus):
        return value
    if isinstance(value, str):
        try:
            return TriageStatus(value.strip().upper())
        except ValueError:
            pass
    raise DossierTriageValidationError("triage_status inválido.")


@dataclass(frozen=True, slots=True)
class PageRequest:
    """Strict pagination bounds (default=25, max=100; rejects out-of-range without clamping)."""

    limit: int = DOSSIER_TRIAGE_PAGE_DEFAULT
    offset: int = 0


def validate_pagination(
    limit: int = DOSSIER_TRIAGE_PAGE_DEFAULT,
    offset: int = 0,
) -> PageRequest:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise DossierTriageValidationError("limit deve ser um número inteiro.")
    if limit < 1 or limit > DOSSIER_TRIAGE_PAGE_MAX:
        raise DossierTriageValidationError(
            f"limit fora do intervalo permitido (1..{DOSSIER_TRIAGE_PAGE_MAX})."
        )
    if isinstance(offset, bool) or not isinstance(offset, int):
        raise DossierTriageValidationError("offset deve ser um número inteiro.")
    if offset < 0:
        raise DossierTriageValidationError("offset não pode ser negativo.")
    return PageRequest(limit=limit, offset=offset)


def compute_canonical_payload_sha256(payload: Mapping[str, Any]) -> str:
    if not isinstance(payload, Mapping):
        raise DossierTriageValidationError("payload_json deve ser um objecto JSON.")
    canonical = json.dumps(
        dict(payload),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_discarded_payload_envelope(
    original_payload: Mapping[str, Any],
    *,
    redacted_at_utc: datetime | str | None = None,
) -> dict[str, Any]:
    """Build canonical DISCARDED_RETENTION_POLICY envelope replacing raw triage payload."""
    original_sha256 = compute_canonical_payload_sha256(original_payload)
    if redacted_at_utc is None:
        redacted_iso = utc_now_iso()
    else:
        dt = validate_utc_datetime(redacted_at_utc, "redacted_at_utc", allow_none=False)
        if dt is None:
            raise DossierTriageValidationError("redacted_at_utc é obrigatório.")
        redacted_iso = dt.isoformat().replace("+00:00", "Z")
    envelope = {
        "redacted": True,
        "reason": DISCARDED_RETENTION_POLICY_REASON,
        "redacted_at_utc": redacted_iso,
        "original_sha256": original_sha256,
    }
    return validate_discarded_payload_envelope(envelope)


def validate_discarded_payload_envelope(payload: Any) -> dict[str, Any]:
    """Strictly validate DISCARDED redaction envelope matching 0005 CHECK constraint."""
    if not isinstance(payload, Mapping):
        raise DossierTriageValidationError("payload_json em DISCARDED deve ser um objecto JSON.")
    keys = set(payload.keys())
    if not DISCARDED_REQUIRED_KEYS.issubset(keys):
        missing = sorted(DISCARDED_REQUIRED_KEYS - keys)
        raise DossierTriageValidationError(
            f"Envelope DISCARDED incompleto; chaves em falta: {missing}."
        )
    if payload.get("redacted") is not True:
        raise DossierTriageValidationError("Envelope DISCARDED exige redacted=true (booleano).")
    reason = payload.get("reason")
    if not isinstance(reason, str) or reason != DISCARDED_RETENTION_POLICY_REASON:
        raise DossierTriageValidationError(
            f"Envelope DISCARDED exige reason='{DISCARDED_RETENTION_POLICY_REASON}'."
        )
    redacted_at = payload.get("redacted_at_utc")
    if not isinstance(redacted_at, str) or not redacted_at.strip():
        raise DossierTriageValidationError("Envelope DISCARDED exige redacted_at_utc não vazio.")
    validate_utc_datetime(redacted_at, "redacted_at_utc", allow_none=False)
    orig_sha = payload.get("original_sha256")
    if not isinstance(orig_sha, str) or not SHA256_HEX_RE.match(orig_sha):
        raise DossierTriageValidationError(
            "Envelope DISCARDED exige original_sha256 em hex minúsculo de 64 caracteres."
        )
    return {
        "redacted": True,
        "reason": DISCARDED_RETENTION_POLICY_REASON,
        "redacted_at_utc": redacted_at.strip(),
        "original_sha256": orig_sha,
    }


def _to_iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Immutable Audit, Pagination & Domain DTOs
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Sanitized audit record written inside the same transaction as data mutation."""

    event: str
    actor: str
    outcome: str
    ip_address: str
    detail: str


@dataclass(frozen=True, slots=True)
class PageResult(Generic[T]):
    """Explicit paginated response container."""

    items: tuple[T, ...]
    total: int
    limit: int
    offset: int


@dataclass(frozen=True, slots=True)
class DossierCreateInput:
    dossier_id: str
    title: str
    classification_rank: int
    validation_state: ValidationState
    correlation_id: str
    created_by_user_id: str
    is_synthetic: bool = False


@dataclass(frozen=True, slots=True)
class DossierUpdateInput:
    title: str | None = None
    classification_rank: int | None = None
    validation_state: ValidationState | None = None
    archived_at_utc: datetime | str | None = None
    set_archived: bool = False


@dataclass(frozen=True, slots=True)
class DossierDTO:
    dossier_id: str
    title: str
    classification_rank: int
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool
    created_by_user_id: str
    created_at_utc: datetime
    updated_at_utc: datetime
    archived_at_utc: datetime | None = None

    @property
    def classification_level(self) -> str:
        return clearance_label(self.classification_rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dossier_id": self.dossier_id,
            "title": self.title,
            "classification_rank": self.classification_rank,
            "classification_level": self.classification_level,
            "validation_state": self.validation_state.value,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
            "created_by_user_id": self.created_by_user_id,
            "created_at_utc": _to_iso_utc(self.created_at_utc),
            "updated_at_utc": _to_iso_utc(self.updated_at_utc),
            "archived_at_utc": _to_iso_utc(self.archived_at_utc),
        }


@dataclass(frozen=True, slots=True)
class DossierArtifactCreateInput:
    artifact_id: str
    dossier_id: str
    source: str
    artifact_type: str
    bucket: EvidenceBucket
    classification_rank: int
    validation_state: ValidationState
    correlation_id: str
    summary: str
    is_synthetic: bool = False
    source_triage_item_id: str | None = None
    provenance_date_utc: datetime | str | None = None


@dataclass(frozen=True, slots=True)
class DossierArtifactDTO:
    artifact_id: str
    dossier_id: str
    source_triage_item_id: str | None
    source: str
    artifact_type: str
    bucket: EvidenceBucket
    classification_rank: int
    provenance_date_utc: datetime | None
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool
    summary: str
    created_at_utc: datetime

    @property
    def classification_level(self) -> str:
        return clearance_label(self.classification_rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "dossier_id": self.dossier_id,
            "source_triage_item_id": self.source_triage_item_id,
            "source": self.source,
            "artifact_type": self.artifact_type,
            "bucket": self.bucket.value,
            "classification_rank": self.classification_rank,
            "classification_level": self.classification_level,
            "provenance_date_utc": _to_iso_utc(self.provenance_date_utc),
            "validation_state": self.validation_state.value,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
            "summary": self.summary,
            "created_at_utc": _to_iso_utc(self.created_at_utc),
        }


@dataclass(frozen=True, slots=True)
class DossierNodeCreateInput:
    node_id: str
    dossier_id: str
    label: str
    node_type: str
    source: str
    classification_rank: int
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool = False
    provenance_date_utc: datetime | str | None = None


@dataclass(frozen=True, slots=True)
class DossierNodeDTO:
    node_id: str
    dossier_id: str
    label: str
    node_type: str
    source: str
    classification_rank: int
    provenance_date_utc: datetime | None
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool
    created_at_utc: datetime
    artifact_ids: tuple[str, ...] = ()

    @property
    def classification_level(self) -> str:
        return clearance_label(self.classification_rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "dossier_id": self.dossier_id,
            "label": self.label,
            "node_type": self.node_type,
            "source": self.source,
            "classification_rank": self.classification_rank,
            "classification_level": self.classification_level,
            "provenance_date_utc": _to_iso_utc(self.provenance_date_utc),
            "validation_state": self.validation_state.value,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
            "created_at_utc": _to_iso_utc(self.created_at_utc),
            "artifact_ids": list(self.artifact_ids),
        }


@dataclass(frozen=True, slots=True)
class DossierEdgeCreateInput:
    edge_id: str
    dossier_id: str
    source_node_id: str
    target_node_id: str
    relation_type: str
    explicit_basis: str
    evidence_artifact_id: str
    source: str
    classification_rank: int
    validation_state: ValidationState
    is_synthetic: bool = False


@dataclass(frozen=True, slots=True)
class DossierEdgeDTO:
    edge_id: str
    dossier_id: str
    source_node_id: str
    target_node_id: str
    relation_type: str
    explicit_basis: str
    evidence_artifact_id: str
    source: str
    classification_rank: int
    validation_state: ValidationState
    is_synthetic: bool
    created_at_utc: datetime

    @property
    def classification_level(self) -> str:
        return clearance_label(self.classification_rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "dossier_id": self.dossier_id,
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "relation_type": self.relation_type,
            "explicit_basis": self.explicit_basis,
            "evidence_artifact_id": self.evidence_artifact_id,
            "source": self.source,
            "classification_rank": self.classification_rank,
            "classification_level": self.classification_level,
            "validation_state": self.validation_state.value,
            "is_synthetic": self.is_synthetic,
            "created_at_utc": _to_iso_utc(self.created_at_utc),
        }


@dataclass(frozen=True, slots=True)
class DossierTemporalEventCreateInput:
    event_id: str
    dossier_id: str
    artifact_id: str
    label: str
    source: str
    bucket: EvidenceBucket
    classification_rank: int
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool = False
    node_id: str | None = None
    occurred_at_utc: datetime | str | None = None


@dataclass(frozen=True, slots=True)
class DossierTemporalEventDTO:
    event_id: str
    dossier_id: str
    node_id: str | None
    artifact_id: str
    occurred_at_utc: datetime | None
    label: str
    source: str
    bucket: EvidenceBucket
    classification_rank: int
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool
    created_at_utc: datetime

    @property
    def classification_level(self) -> str:
        return clearance_label(self.classification_rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "dossier_id": self.dossier_id,
            "node_id": self.node_id,
            "artifact_id": self.artifact_id,
            "occurred_at_utc": _to_iso_utc(self.occurred_at_utc),
            "label": self.label,
            "source": self.source,
            "bucket": self.bucket.value,
            "classification_rank": self.classification_rank,
            "classification_level": self.classification_level,
            "validation_state": self.validation_state.value,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
            "created_at_utc": _to_iso_utc(self.created_at_utc),
        }


@dataclass(frozen=True, slots=True)
class DossierCompartmentAssignInput:
    dossier_id: str
    compartment_code: str
    assigned_by_user_id: str


@dataclass(frozen=True, slots=True)
class DossierCompartmentDTO:
    dossier_id: str
    compartment_code: str
    assigned_by_user_id: str
    assigned_at_utc: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "dossier_id": self.dossier_id,
            "compartment_code": self.compartment_code,
            "assigned_by_user_id": self.assigned_by_user_id,
            "assigned_at_utc": _to_iso_utc(self.assigned_at_utc),
        }


@dataclass(frozen=True, slots=True)
class DossierDetailDTO:
    dossier: DossierDTO
    artifacts: tuple[DossierArtifactDTO, ...]
    nodes: tuple[DossierNodeDTO, ...]
    edges: tuple[DossierEdgeDTO, ...]
    temporal_events: tuple[DossierTemporalEventDTO, ...]
    required_compartments: tuple[DossierCompartmentDTO, ...]


@dataclass(frozen=True, slots=True)
class TriageItemCreateInput:
    item_id: str
    provider_id: str
    source_id: str
    correlation_id: str
    query_hash: str
    classification_rank: int
    payload_json: Mapping[str, Any]
    is_synthetic: bool = False


@dataclass(frozen=True, slots=True)
class TriagePromoteInput:
    item_id: str
    promoted_dossier_id: str
    decision_by_user_id: str
    decision_reason: str | None = None


@dataclass(frozen=True, slots=True)
class TriageDiscardInput:
    item_id: str
    decision_by_user_id: str
    decision_reason: str | None = None


@dataclass(frozen=True, slots=True)
class TriageItemDTO:
    item_id: str
    provider_id: str
    source_id: str
    correlation_id: str
    query_hash: str
    triage_status: TriageStatus
    classification_rank: int
    is_synthetic: bool
    payload_json: dict[str, Any]
    promoted_dossier_id: str | None
    decision_by_user_id: str | None
    decision_reason: str | None
    ingested_at_utc: datetime
    decided_at_utc: datetime | None

    @property
    def classification_level(self) -> str:
        return clearance_label(self.classification_rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "provider_id": self.provider_id,
            "source_id": self.source_id,
            "correlation_id": self.correlation_id,
            "query_hash": self.query_hash,
            "triage_status": self.triage_status.value,
            "classification_rank": self.classification_rank,
            "classification_level": self.classification_level,
            "is_synthetic": self.is_synthetic,
            "payload_json": dict(self.payload_json),
            "promoted_dossier_id": self.promoted_dossier_id,
            "decision_by_user_id": self.decision_by_user_id,
            "decision_reason": self.decision_reason,
            "ingested_at_utc": _to_iso_utc(self.ingested_at_utc),
            "decided_at_utc": _to_iso_utc(self.decided_at_utc),
        }


# ---------------------------------------------------------------------------
# Ports (Dependency Inversion Interfaces)
# ---------------------------------------------------------------------------

TransactionalAuditHook = Callable[[Any, AuditEntry], None]


@runtime_checkable
class DossierRepositoryPort(Protocol):
    """Port for durable dossier, artifact, graph, temporal, and compartment persistence."""

    def create_dossier(
        self,
        data: DossierCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierDTO: ...

    def get_dossier(self, dossier_id: str) -> DossierDTO | None: ...

    def get_dossier_detail(self, dossier_id: str) -> DossierDetailDTO | None: ...

    def list_dossiers(
        self,
        *,
        limit: int = DOSSIER_TRIAGE_PAGE_DEFAULT,
        offset: int = 0,
        is_synthetic: bool | None = None,
        include_archived: bool = False,
        min_rank: int | None = None,
        max_rank: int | None = None,
        created_by_user_id: str | None = None,
        allowed_compartments: frozenset[str] | None = None,
    ) -> PageResult[DossierDTO]: ...

    def update_dossier(
        self,
        dossier_id: str,
        data: DossierUpdateInput,
        *,
        actor: str,
        ip_address: str = "internal",
        subject_clearance_rank: int | None = None,
        classification_field_provided: bool = False,
        archived_at_provided: bool = False,
        title_field_provided: bool = False,
    ) -> DossierDTO | None: ...

    def attach_artifact(
        self,
        data: DossierArtifactCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierArtifactDTO: ...

    def create_node(
        self,
        data: DossierNodeCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierNodeDTO: ...

    def link_node_artifact(
        self,
        *,
        node_id: str,
        artifact_id: str,
        dossier_id: str,
        is_synthetic: bool,
        actor: str,
        ip_address: str = "internal",
    ) -> None: ...

    def create_edge(
        self,
        data: DossierEdgeCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierEdgeDTO: ...

    def create_temporal_event(
        self,
        data: DossierTemporalEventCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierTemporalEventDTO: ...

    def assign_required_compartment(
        self,
        data: DossierCompartmentAssignInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierCompartmentDTO: ...


@runtime_checkable
class TriageRepositoryPort(Protocol):
    """Port for durable OSINT triage queue persistence, promotion, and redacted discard."""

    def enqueue_triage_item(
        self,
        data: TriageItemCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> TriageItemDTO: ...

    def get_triage_item(self, item_id: str) -> TriageItemDTO | None: ...

    def list_triage_items(
        self,
        *,
        limit: int = DOSSIER_TRIAGE_PAGE_DEFAULT,
        offset: int = 0,
        status: TriageStatus | None = None,
        is_synthetic: bool | None = None,
        correlation_id: str | None = None,
        min_rank: int | None = None,
        max_rank: int | None = None,
        owner_user_id: str | None = None,
        allowed_compartments: frozenset[str] | None = None,
    ) -> PageResult[TriageItemDTO]: ...

    def promote_triage_item(
        self,
        data: TriagePromoteInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> TriageItemDTO: ...

    def discard_triage_item(
        self,
        data: TriageDiscardInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> TriageItemDTO: ...

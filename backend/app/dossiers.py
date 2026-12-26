"""Pure-stdlib Dossier, Graph and Timeline contracts with fail-closed PEP & audit.

No database driver, FastAPI, or external network imports.
- Preserves provenance (``source``, ``type``, ``classification_level``,
  ``provenance_date`` only when proven UTC ISO, ``validation_state``,
  ``correlation_id``, and server-enforced ``is_synthetic``).
- Separates confirmed facts, metadata, unverified content, and source unavailability.
- Forbids sensitive relation inference and coincidences treated as facts.
- Withholds content above ``PUBLICO`` while clearance provider is unconfigured.
- Fails closed with ``DOSSIER_STORAGE_NOT_CONFIGURED`` (503) when no approved
  persistent repository is configured.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Final

from .authz_abac import (
    CLEARANCE_PUBLICO,
    ResourceAttributes,
    SubjectClaims,
    clearance_label,
    parse_clearance_rank,
)
from .connectors.types import is_valid_utc_iso, normalize_correlation_id, utc_now_iso
from .pep import (
    AuditWriter,
    PolicyAuditError,
    TrustedPolicyConfig,
    enforce_policy,
)

DOSSIER_STORAGE_NOT_CONFIGURED: Final[str] = "DOSSIER_STORAGE_NOT_CONFIGURED"
CLEARANCE_PROVIDER_UNCONFIGURED: Final[str] = "CLEARANCE_PROVIDER_UNCONFIGURED"
AUDIT_LOG_FAILED: Final[str] = "AUDIT_LOG_FAILED"

_SAFE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_FORBIDDEN_INFERRED_RELATIONS: Final[frozenset[str]] = frozenset(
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


class EvidenceBucket(str, Enum):
    """Explicit separation between confirmed facts, metadata, unverified content, and outages."""

    FACT_CONFIRMED = "FACT_CONFIRMED"
    METADATA = "METADATA"
    UNVERIFIED_CONTENT = "UNVERIFIED_CONTENT"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"


class ValidationState(str, Enum):
    """Canonical verification state for artifacts, graph elements, and timeline events."""

    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    UNAVAILABLE = "UNAVAILABLE"
    DISPUTED = "DISPUTED"


class DossierValidationError(ValueError):
    """Raised when dossier, graph edge, provenance, or timeline invariants are violated."""


class DossierStorageNotConfiguredError(RuntimeError):
    """Raised when persistent dossier storage is absent or not approved for production."""

    def __init__(
        self,
        message: str = "Armazenamento persistente de dossiers não configurado neste ambiente.",
        *,
        provenance: Mapping[str, Any] | None = None,
    ) -> None:
        self.error_code = DOSSIER_STORAGE_NOT_CONFIGURED
        self.mode = "unavailable"
        self.health = "INDISPONIVEL"
        self.provenance = dict(provenance) if provenance is not None else {}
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
            "clearance_ceiling": clearance_label(CLEARANCE_PUBLICO),
            "clearance_locked_reason": CLEARANCE_PROVIDER_UNCONFIGURED,
            "is_synthetic": False,
            "items": [],
            "total": 0,
            "actionsEnabled": False,
            "provenance": dict(self.provenance),
        }


def _require_safe_id(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise DossierValidationError(f"{field_name} inválido.")
    cleaned = value.strip()
    if not _SAFE_ID_RE.match(cleaned):
        raise DossierValidationError(f"{field_name} fora do formato seguro.")
    return cleaned


def _require_non_empty_text(value: Any, field_name: str, max_len: int = 280) -> str:
    if not isinstance(value, str):
        raise DossierValidationError(f"{field_name} obrigatório.")
    cleaned = " ".join(value.split()).strip()
    if not cleaned:
        raise DossierValidationError(f"{field_name} obrigatório.")
    return cleaned[:max_len]


def _normalize_provenance_date(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise DossierValidationError("provenance_date deve ser UTC ISO-8601 ou null.")
    cleaned = value.strip()
    if not cleaned:
        return None
    if not is_valid_utc_iso(cleaned):
        raise DossierValidationError("provenance_date deve estar em UTC ISO-8601 válido.")
    return cleaned


def _normalize_relation_type(value: Any) -> str:
    cleaned = _require_non_empty_text(value, "relation_type", max_len=64).lower()
    normalized = re.sub(r"[\s\-]+", "_", cleaned)
    if normalized in _FORBIDDEN_INFERRED_RELATIONS:
        raise DossierValidationError(
            f"Relação '{normalized}' proibida: inferência sensível ou coincidência não constitui facto."
        )
    return normalized


@dataclass(frozen=True, slots=True)
class DossierArtifact:
    artifact_id: str
    source: str
    artifact_type: str
    bucket: EvidenceBucket
    classification_level: int
    provenance_date: str | None
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "source": self.source,
            "type": self.artifact_type,
            "bucket": self.bucket.value,
            "classification_level": clearance_label(self.classification_level),
            "classification_rank": self.classification_level,
            "provenance_date": self.provenance_date,
            "validation_state": self.validation_state.value,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
            "summary": self.summary,
        }


@dataclass(frozen=True, slots=True)
class GraphNode:
    node_id: str
    label: str
    node_type: str
    source: str
    classification_level: int
    provenance_date: str | None
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool
    artifact_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "label": self.label,
            "node_type": self.node_type,
            "source": self.source,
            "classification_level": clearance_label(self.classification_level),
            "classification_rank": self.classification_level,
            "provenance_date": self.provenance_date,
            "validation_state": self.validation_state.value,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
            "artifact_ids": list(self.artifact_ids),
        }


@dataclass(frozen=True, slots=True)
class GraphEdge:
    edge_id: str
    source_node_id: str
    target_node_id: str
    relation_type: str
    explicit_basis: str
    evidence_artifact_id: str
    source: str
    classification_level: int
    validation_state: ValidationState
    is_synthetic: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "relation_type": self.relation_type,
            "explicit_basis": self.explicit_basis,
            "evidence_artifact_id": self.evidence_artifact_id,
            "source": self.source,
            "classification_level": clearance_label(self.classification_level),
            "classification_rank": self.classification_level,
            "validation_state": self.validation_state.value,
            "is_synthetic": self.is_synthetic,
        }


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    event_id: str
    node_id: str | None
    artifact_id: str
    occurred_at_utc: str | None
    label: str
    source: str
    bucket: EvidenceBucket
    classification_level: int
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "node_id": self.node_id,
            "artifact_id": self.artifact_id,
            "occurred_at_utc": self.occurred_at_utc,
            "label": self.label,
            "source": self.source,
            "bucket": self.bucket.value,
            "classification_level": clearance_label(self.classification_level),
            "classification_rank": self.classification_level,
            "validation_state": self.validation_state.value,
            "correlation_id": self.correlation_id,
            "is_synthetic": self.is_synthetic,
        }


@dataclass(frozen=True, slots=True)
class DossierRecord:
    dossier_id: str
    title: str
    classification_level: int
    validation_state: ValidationState
    correlation_id: str
    is_synthetic: bool
    artifacts: tuple[DossierArtifact, ...]
    graph_nodes: tuple[GraphNode, ...]
    graph_edges: tuple[GraphEdge, ...]
    timeline_events: tuple[TimelineEvent, ...]


def build_dossier_artifact(
    *,
    artifact_id: str,
    source: str,
    artifact_type: str,
    bucket: EvidenceBucket,
    classification_level: int | str = CLEARANCE_PUBLICO,
    provenance_date: str | None = None,
    validation_state: ValidationState = ValidationState.UNVERIFIED,
    correlation_id: str | None = None,
    server_is_synthetic: bool,
    client_is_synthetic: bool | None = None,
    summary: str,
) -> DossierArtifact:
    """Create validated artifact; enforces server_is_synthetic and strict provenance rules."""
    if not isinstance(server_is_synthetic, bool):
        raise DossierValidationError("server_is_synthetic deve ser booleano.")
    if client_is_synthetic is not None and client_is_synthetic != server_is_synthetic:
        raise DossierValidationError(
            "Autoridade de marcação is_synthetic pertence exclusivamente ao servidor."
        )

    rank = parse_clearance_rank(classification_level)
    if rank is None:
        raise DossierValidationError("classification_level inválido.")

    prov_date = _normalize_provenance_date(provenance_date)
    if bucket == EvidenceBucket.FACT_CONFIRMED:
        if validation_state != ValidationState.VERIFIED:
            raise DossierValidationError("FACT_CONFIRMED exige validation_state=VERIFIED.")
        if prov_date is None:
            raise DossierValidationError("FACT_CONFIRMED exige provenance_date UTC comprovada.")
    if bucket == EvidenceBucket.SOURCE_UNAVAILABLE and validation_state != ValidationState.UNAVAILABLE:
        raise DossierValidationError("SOURCE_UNAVAILABLE exige validation_state=UNAVAILABLE.")

    return DossierArtifact(
        artifact_id=_require_safe_id(artifact_id, "artifact_id"),
        source=_require_non_empty_text(source, "source", max_len=120),
        artifact_type=_require_non_empty_text(artifact_type, "type", max_len=64),
        bucket=bucket,
        classification_level=rank,
        provenance_date=prov_date,
        validation_state=validation_state,
        correlation_id=normalize_correlation_id(correlation_id),
        is_synthetic=server_is_synthetic,
        summary=_require_non_empty_text(summary, "summary", max_len=280),
    )


def sort_timeline_events(events: Iterable[TimelineEvent]) -> tuple[TimelineEvent, ...]:
    """Deterministic chronological sort placing undated events strictly last."""
    return tuple(
        sorted(
            events,
            key=lambda ev: (
                0 if ev.occurred_at_utc is not None else 1,
                ev.occurred_at_utc or "",
                ev.event_id,
            ),
        )
    )


def validate_dossier_integrity(record: DossierRecord) -> DossierRecord:
    """Verify node/edge referential integrity, synthetic isolation, and relation rules."""
    artifact_map = {a.artifact_id: a for a in record.artifacts}
    if len(artifact_map) != len(record.artifacts):
        raise DossierValidationError("IDs de artefacto duplicados no dossier.")

    node_map = {n.node_id: n for n in record.graph_nodes}
    if len(node_map) != len(record.graph_nodes):
        raise DossierValidationError("IDs de nó duplicados no grafo.")

    for node in record.graph_nodes:
        _require_safe_id(node.node_id, "node_id")
        if node.is_synthetic != record.is_synthetic:
            raise DossierValidationError("Isolamento sintético violado em nó do grafo.")
        for aid in node.artifact_ids:
            if aid not in artifact_map:
                raise DossierValidationError(f"Nó '{node.node_id}' referencia artefacto inexistente '{aid}'.")

    seen_edges: set[str] = set()
    for edge in record.graph_edges:
        _require_safe_id(edge.edge_id, "edge_id")
        if edge.edge_id in seen_edges:
            raise DossierValidationError("IDs de aresta duplicados no grafo.")
        seen_edges.add(edge.edge_id)
        _normalize_relation_type(edge.relation_type)
        _require_non_empty_text(edge.explicit_basis, "explicit_basis", max_len=160)
        if edge.source_node_id not in node_map or edge.target_node_id not in node_map:
            raise DossierValidationError(f"Aresta '{edge.edge_id}' referencia nó inexistente.")
        if edge.source_node_id == edge.target_node_id:
            raise DossierValidationError(f"Aresta '{edge.edge_id}' auto-referenciada não permitida.")
        if edge.evidence_artifact_id not in artifact_map:
            raise DossierValidationError(
                f"Aresta '{edge.edge_id}' sem artefacto de evidência válido."
            )
        if edge.is_synthetic != record.is_synthetic:
            raise DossierValidationError("Isolamento sintético violado em aresta do grafo.")

    for ev in record.timeline_events:
        _require_safe_id(ev.event_id, "event_id")
        if ev.artifact_id not in artifact_map:
            raise DossierValidationError(f"Evento '{ev.event_id}' referencia artefacto inexistente.")
        if ev.node_id is not None and ev.node_id not in node_map:
            raise DossierValidationError(f"Evento '{ev.event_id}' referencia nó inexistente.")
        _normalize_provenance_date(ev.occurred_at_utc)
        if ev.is_synthetic != record.is_synthetic:
            raise DossierValidationError("Isolamento sintético violado em evento temporal.")

    return DossierRecord(
        dossier_id=_require_safe_id(record.dossier_id, "dossier_id"),
        title=_require_non_empty_text(record.title, "title", max_len=160),
        classification_level=record.classification_level,
        validation_state=record.validation_state,
        correlation_id=normalize_correlation_id(record.correlation_id),
        is_synthetic=record.is_synthetic,
        artifacts=record.artifacts,
        graph_nodes=record.graph_nodes,
        graph_edges=record.graph_edges,
        timeline_events=sort_timeline_events(record.timeline_events),
    )


def project_dossier_for_subject(
    record: DossierRecord,
    *,
    subject: SubjectClaims | None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    clearance_provider_configured: bool = False,
    policy_config: TrustedPolicyConfig | None = None,
    role_matrix: Mapping[str, tuple[str, tuple[str, ...]]] | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Enforce PEP + PUBLICO ceiling (while clearance provider is unconfigured) and bucket view."""
    validated = validate_dossier_integrity(record)
    resource = ResourceAttributes(
        resource_id=f"dossier:{validated.dossier_id}",
        required_permission="metadata:read",
        clearance_rank=CLEARANCE_PUBLICO,
        required_compartments=(),
        require_all_compartments=True,
    )
    enforce_policy(
        subject=subject,
        resource=resource,
        actor=actor,
        ip=ip,
        audit_writer=audit_writer,
        policy_config=policy_config,
        role_matrix=role_matrix,
        correlation_id=validated.correlation_id,
        now_utc=now_utc,
        audit_on_allow=True,
    )

    ceiling = CLEARANCE_PUBLICO if not clearance_provider_configured else validated.classification_level
    withheld_count = 0

    visible_artifacts: list[DossierArtifact] = []
    for art in validated.artifacts:
        if art.classification_level > ceiling:
            withheld_count += 1
            continue
        visible_artifacts.append(art)
    visible_artifact_ids = {a.artifact_id for a in visible_artifacts}

    visible_nodes: list[GraphNode] = []
    for node in validated.graph_nodes:
        if node.classification_level > ceiling:
            withheld_count += 1
            continue
        visible_nodes.append(node)
    visible_node_ids = {n.node_id for n in visible_nodes}

    visible_edges = [
        edge
        for edge in validated.graph_edges
        if edge.classification_level <= ceiling
        and edge.source_node_id in visible_node_ids
        and edge.target_node_id in visible_node_ids
        and edge.evidence_artifact_id in visible_artifact_ids
    ]

    visible_events = [
        ev
        for ev in sort_timeline_events(validated.timeline_events)
        if ev.classification_level <= ceiling
        and ev.artifact_id in visible_artifact_ids
        and (ev.node_id is None or ev.node_id in visible_node_ids)
    ]

    buckets = {
        EvidenceBucket.FACT_CONFIRMED.value: [
            a.to_dict() for a in visible_artifacts if a.bucket == EvidenceBucket.FACT_CONFIRMED
        ],
        EvidenceBucket.METADATA.value: [
            a.to_dict() for a in visible_artifacts if a.bucket == EvidenceBucket.METADATA
        ],
        EvidenceBucket.UNVERIFIED_CONTENT.value: [
            a.to_dict() for a in visible_artifacts if a.bucket == EvidenceBucket.UNVERIFIED_CONTENT
        ],
        EvidenceBucket.SOURCE_UNAVAILABLE.value: [
            a.to_dict() for a in visible_artifacts if a.bucket == EvidenceBucket.SOURCE_UNAVAILABLE
        ],
    }

    return {
        "dossier_id": validated.dossier_id,
        "title": validated.title,
        "classification_level": clearance_label(CLEARANCE_PUBLICO if not clearance_provider_configured else validated.classification_level),
        "validation_state": validated.validation_state.value,
        "correlation_id": validated.correlation_id,
        "is_synthetic": validated.is_synthetic,
        "clearance_ceiling": clearance_label(ceiling),
        "clearance_locked_reason": CLEARANCE_PROVIDER_UNCONFIGURED if not clearance_provider_configured else None,
        "withheld_classified_items": withheld_count,
        "buckets": buckets,
        "artifacts": [a.to_dict() for a in visible_artifacts],
        "graph": {
            "nodes": [n.to_dict() for n in visible_nodes],
            "edges": [e.to_dict() for e in visible_edges],
        },
        "timeline": [ev.to_dict() for ev in visible_events],
    }


def list_dossiers_guarded(
    *,
    dossier_repo: Any | None = None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    clock: Any = utc_now_iso,
) -> dict[str, Any]:
    """Fail-closed dossier list when no approved persistent repository exists."""
    prov = {
        "component": "dossiers",
        "action": "list",
        "storage_mode": "unavailable",
        "migration_required": "0005_dossiers (not approved/applied)",
        "checked_at_utc": clock(),
        "is_synthetic": False,
    }
    try:
        audit_writer(
            "DOSSIER_LIST_BLOCKED",
            actor,
            "DENIED",
            ip,
            f"code={DOSSIER_STORAGE_NOT_CONFIGURED} storage=unavailable action=list",
        )
    except PolicyAuditError:
        raise
    except Exception as exc:
        raise PolicyAuditError("Falha ao registar auditoria obrigatória.") from exc

    if dossier_repo is None:
        raise DossierStorageNotConfiguredError(provenance=prov)
    raise DossierStorageNotConfiguredError(
        "Repositório de dossiers ainda não homologado para produção.",
        provenance=prov,
    )


def create_dossier_guarded(
    *,
    dossier_repo: Any | None = None,
    actor: str,
    ip: str,
    audit_writer: AuditWriter,
    clock: Any = utc_now_iso,
) -> None:
    """Fail-closed dossier persistence write guard (never simulates production storage)."""
    prov = {
        "component": "dossiers",
        "action": "create",
        "storage_mode": "unavailable",
        "migration_required": "0005_dossiers (not approved/applied)",
        "checked_at_utc": clock(),
        "is_synthetic": False,
    }
    try:
        audit_writer(
            "DOSSIER_WRITE_BLOCKED",
            actor,
            "DENIED",
            ip,
            f"code={DOSSIER_STORAGE_NOT_CONFIGURED} storage=unavailable action=create",
        )
    except PolicyAuditError:
        raise
    except Exception as exc:
        raise PolicyAuditError("Falha ao registar auditoria obrigatória.") from exc

    raise DossierStorageNotConfiguredError(provenance=prov)

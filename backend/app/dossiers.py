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
        "migration_required": "0006_dossiers_triage",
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
        "migration_required": "0006_dossiers_triage",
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


_RESOLUTION_EDGE_MAP: Final[dict[str, tuple[str, EvidenceBucket, ValidationState]]] = {
    "CONTESTED": (
        "conflicting_attribute_signal",
        EvidenceBucket.UNVERIFIED_CONTENT,
        ValidationState.DISPUTED,
    ),
    "AMBIGUOUS": (
        "shared_key_ambiguous_entity",
        EvidenceBucket.METADATA,
        ValidationState.UNVERIFIED,
    ),
    "DUPLICATE_SOURCE": (
        "duplicate_source_echo",
        EvidenceBucket.METADATA,
        ValidationState.UNVERIFIED,
    ),
    "EXACT_CORROBORATED": (
        "corroborated_metadata_link",
        EvidenceBucket.METADATA,
        ValidationState.UNVERIFIED,
    ),
}


def project_correlation_to_dossier_graph(
    *,
    dossier_id: str,
    title: str,
    records: Iterable[Mapping[str, Any]],
    cross_link_result: Mapping[str, Any],
    correlation_id: str,
    server_is_synthetic: bool,
    classification_level: int | str = CLEARANCE_PUBLICO,
) -> DossierRecord:
    """Bridge crosslink.v1 matches into a validated DossierRecord without promoting inferences to facts.

    - Preserves provenance, source references, and UTC timestamps when valid.
    - Maps ``CONTESTED`` contradictions to ``ValidationState.DISPUTED`` (never silently merged).
    - Never auto-promotes correlation output to ``FACT_CONFIRMED`` / ``VERIFIED``.
    - Fails closed on mixed synthetic/operational inputs.
    """
    rank = parse_clearance_rank(classification_level)
    if rank is None:
        raise DossierValidationError("classification_level inválido.")
    corr_id = normalize_correlation_id(correlation_id)

    record_map: dict[str, Mapping[str, Any]] = {}
    for rec in records:
        rec_id = str(rec.get("id", "")).strip()
        if not rec_id:
            continue
        if bool(rec.get("is_synthetic", False)) != server_is_synthetic:
            raise DossierValidationError(
                "Isolamento sintético violado ao projectar correlação para grafo."
            )
        record_map[rec_id] = rec

    matches = list(cross_link_result.get("matches") or [])
    artifacts: dict[str, DossierArtifact] = {}
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    events: list[TimelineEvent] = []
    has_disputed = False

    for idx, match in enumerate(matches, start=1):
        src_id = str(match.get("sourceId", "")).strip()
        tgt_id = str(match.get("targetId", "")).strip()
        if src_id not in record_map or tgt_id not in record_map:
            continue
        rec_a = record_map[src_id]
        rec_b = record_map[tgt_id]
        res_state = str(match.get("resolutionState") or "EXACT_CORROBORATED")
        relation_type, bucket, val_state = _RESOLUTION_EDGE_MAP.get(
            res_state,
            _RESOLUTION_EDGE_MAP["EXACT_CORROBORATED"],
        )
        if val_state == ValidationState.DISPUTED:
            has_disputed = True

        provenances = list(match.get("provenance") or [])
        contradictions = list(match.get("contradictions") or [])
        prov_label = ",".join(provenances) if provenances else "unknown"
        art_id = f"art-xl-{idx}"
        basis_parts = [
            f"rule={match.get('ruleVersion', 'crosslink.v1')}",
            f"score={match.get('score', 0)}",
            f"state={res_state}",
        ]
        if contradictions:
            basis_parts.append(f"contradictions={','.join(contradictions)}")
        explicit_basis = " ".join(basis_parts)[:160]

        artifacts[art_id] = build_dossier_artifact(
            artifact_id=art_id,
            source=f"crosslink:{prov_label}"[:120],
            artifact_type="correlacao_metadados",
            bucket=bucket,
            classification_level=rank,
            provenance_date=None,
            validation_state=val_state,
            correlation_id=corr_id,
            server_is_synthetic=server_is_synthetic,
            summary=f"Correlação {res_state} ({src_id} <-> {tgt_id}): {explicit_basis}",
        )

        for rec_id, rec in ((src_id, rec_a), (tgt_id, rec_b)):
            node_id = f"node-{rec_id}"
            raw_date = rec.get("windowStart")
            safe_date = raw_date.strip() if isinstance(raw_date, str) and is_valid_utc_iso(raw_date.strip()) else None
            existing = nodes.get(node_id)
            if existing is None:
                nodes[node_id] = GraphNode(
                    node_id=node_id,
                    label=str(rec.get("entityRef") or rec_id)[:120],
                    node_type=str(rec.get("entityType") or "entidade")[:64],
                    source=str(rec.get("provenance") or "unknown")[:120],
                    classification_level=rank,
                    provenance_date=safe_date,
                    validation_state=val_state,
                    correlation_id=corr_id,
                    is_synthetic=server_is_synthetic,
                    artifact_ids=(art_id,),
                )
            else:
                merged_state = (
                    ValidationState.DISPUTED
                    if existing.validation_state == ValidationState.DISPUTED or val_state == ValidationState.DISPUTED
                    else existing.validation_state
                )
                merged_arts = tuple(sorted(set(existing.artifact_ids) | {art_id}))
                nodes[node_id] = GraphNode(
                    node_id=existing.node_id,
                    label=existing.label,
                    node_type=existing.node_type,
                    source=existing.source,
                    classification_level=existing.classification_level,
                    provenance_date=existing.provenance_date or safe_date,
                    validation_state=merged_state,
                    correlation_id=existing.correlation_id,
                    is_synthetic=existing.is_synthetic,
                    artifact_ids=merged_arts,
                )

        edges.append(
            GraphEdge(
                edge_id=f"edge-xl-{idx}",
                source_node_id=f"node-{src_id}",
                target_node_id=f"node-{tgt_id}",
                relation_type=relation_type,
                explicit_basis=explicit_basis,
                evidence_artifact_id=art_id,
                source=f"crosslink:{prov_label}"[:120],
                classification_level=rank,
                validation_state=val_state,
                is_synthetic=server_is_synthetic,
            )
        )

        raw_ev_date = rec_a.get("windowStart")
        ev_date = raw_ev_date.strip() if isinstance(raw_ev_date, str) and is_valid_utc_iso(raw_ev_date.strip()) else None
        events.append(
            TimelineEvent(
                event_id=f"ev-xl-{idx}",
                node_id=f"node-{src_id}",
                artifact_id=art_id,
                occurred_at_utc=ev_date,
                label=f"{res_state}: {src_id} ↔ {tgt_id}",
                source=f"crosslink:{prov_label}"[:120],
                bucket=bucket,
                classification_level=rank,
                validation_state=val_state,
                correlation_id=corr_id,
                is_synthetic=server_is_synthetic,
            )
        )

    record = DossierRecord(
        dossier_id=dossier_id,
        title=title,
        classification_level=rank,
        validation_state=ValidationState.DISPUTED if has_disputed else ValidationState.UNVERIFIED,
        correlation_id=corr_id,
        is_synthetic=server_is_synthetic,
        artifacts=tuple(artifacts.values()),
        graph_nodes=tuple(nodes.values()),
        graph_edges=tuple(edges),
        timeline_events=tuple(events),
    )
    return validate_dossier_integrity(record)


def build_crosslink_graph_projection(
    *,
    records: Iterable[Mapping[str, Any]],
    cross_link_result: Mapping[str, Any],
    correlation_id: str,
    classification_level: int | str = CLEARANCE_PUBLICO,
) -> dict[str, Any]:
    """Runtime read-only bridge from crosslink.v1 matches into partitioned, validated dossier graphs.

    - Strictly partitions operational (is_synthetic=False) vs synthetic (is_synthetic=True) records.
    - Rejects any match attempting to cross the synthetic/operational boundary.
    - Reuses ``project_correlation_to_dossier_graph`` so ``CONTESTED`` maps to ``DISPUTED``
      and zero items are ever auto-promoted to ``FACT_CONFIRMED`` or ``VERIFIED``.
    - Marks projection explicitly as ``persisted=False``.
    """
    corr_id = normalize_correlation_id(correlation_id)
    by_id: dict[str, Mapping[str, Any]] = {}
    for rec in records:
        rec_id = str(rec.get("id", "")).strip()
        if rec_id:
            by_id[rec_id] = rec

    matches = list(cross_link_result.get("matches") or [])
    partition_matches: dict[bool, list[Mapping[str, Any]]] = {False: [], True: []}
    contested_count = 0
    ambiguous_count = 0
    duplicate_count = 0

    for match in matches:
        src_id = str(match.get("sourceId", "")).strip()
        tgt_id = str(match.get("targetId", "")).strip()
        rec_a = by_id.get(src_id)
        rec_b = by_id.get(tgt_id)
        if rec_a is None or rec_b is None:
            continue
        syn_a = bool(rec_a.get("is_synthetic", False))
        syn_b = bool(rec_b.get("is_synthetic", False))
        if syn_a != syn_b:
            raise DossierValidationError(
                "Isolamento sintético violado ao projectar correlação para grafo."
            )
        state = str(match.get("resolutionState") or "EXACT_CORROBORATED")
        if state == "CONTESTED":
            contested_count += 1
        elif state == "AMBIGUOUS":
            ambiguous_count += 1
        elif state == "DUPLICATE_SOURCE":
            duplicate_count += 1
        partition_matches[syn_a].append(match)

    partitions: list[dict[str, Any]] = []
    for is_synthetic in (False, True):
        part_matches = partition_matches[is_synthetic]
        if not part_matches:
            continue
        part_ids: set[str] = set()
        for m in part_matches:
            part_ids.add(str(m.get("sourceId", "")).strip())
            part_ids.add(str(m.get("targetId", "")).strip())
        part_records = [by_id[rid] for rid in sorted(part_ids) if rid in by_id]
        tag = "syn" if is_synthetic else "ops"
        dossier_rec = project_correlation_to_dossier_graph(
            dossier_id=f"proj-{tag}-{corr_id[:48]}",
            title=f"Projecção crosslink.v1 ({tag})",
            records=part_records,
            cross_link_result={"matches": part_matches},
            correlation_id=corr_id,
            server_is_synthetic=is_synthetic,
            classification_level=classification_level,
        )
        auto_confirmed = sum(
            1 for a in dossier_rec.artifacts if a.bucket == EvidenceBucket.FACT_CONFIRMED
        ) + sum(
            1 for e in dossier_rec.graph_edges if e.validation_state == ValidationState.VERIFIED
        )
        contested_edges = sum(
            1 for e in dossier_rec.graph_edges if e.validation_state == ValidationState.DISPUTED
        )
        partitions.append(
            {
                "is_synthetic": is_synthetic,
                "validationState": dossier_rec.validation_state.value,
                "nodeCount": len(dossier_rec.graph_nodes),
                "edgeCount": len(dossier_rec.graph_edges),
                "timelineEventCount": len(dossier_rec.timeline_events),
                "contestedEdgeCount": contested_edges,
                "autoPromotedConfirmedCount": auto_confirmed,
                "edges": [
                    {
                        "sourceNodeId": e.source_node_id,
                        "targetNodeId": e.target_node_id,
                        "relationType": e.relation_type,
                        "validationState": e.validation_state.value,
                        "source": e.source,
                        "explicitBasis": e.explicit_basis,
                    }
                    for e in dossier_rec.graph_edges
                ],
            }
        )

    return {
        "persisted": False,
        "autoPromotedConfirmedCount": sum(p["autoPromotedConfirmedCount"] for p in partitions),
        "contestedCount": contested_count,
        "ambiguousCount": ambiguous_count,
        "duplicateSourceCount": duplicate_count,
        "validationState": (
            ValidationState.DISPUTED.value if contested_count > 0 else ValidationState.UNVERIFIED.value
        ),
        "partitions": partitions,
    }

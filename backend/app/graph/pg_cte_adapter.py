"""PostgreSQL 16 recursive CTE adapter for dossier graph traversal (fail-closed).

Prepared SQL templates against Alembic ``0006_dossiers_triage`` tables:
- ``dossiers``, ``dossier_required_compartments``
- ``dossier_nodes``, ``dossier_edges``, ``dossier_artifacts``

Security guarantees:
- All SQL statements are strictly parameterized (zero string interpolation of user inputs).
- ``pep.enforce_policy`` executes BEFORE any graph SQL query with mandatory fail-closed audit.
- Dossier classification_rank and required_compartments are loaded server-side from PostgreSQL
  and evaluated by the PEP before traversing nodes/edges (never trusts client claims).
- Effective clearance rank is capped at ``CLEARANCE_PUBLICO`` when
  ``clearance_provider_configured=False``.
- Every CTE step filters dossier, source node, target node, edge, AND evidence artifact
  by ``classification_rank <= :max_clearance_rank`` and ``is_synthetic = :is_synthetic``,
  preventing topology leaks across clearance tiers.
- Non-PostgreSQL dialects are rejected explicitly with ``GRAPH_DIALECT_UNSUPPORTED``.
- Database errors raise ``GRAPH_QUERY_UNAVAILABLE`` (never fall back silently to memory).
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Final

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from ..authz_abac import (
    CLEARANCE_PUBLICO,
    ResourceAttributes,
    SubjectClaims,
    parse_clearance_rank,
)
from ..dossiers import _FORBIDDEN_INFERRED_RELATIONS
from ..pep import (
    AuditWriter,
    PolicyAuditError,
    PolicyDeniedError,
    TrustedPolicyConfig,
    enforce_policy,
)
from .domain import (
    DegreeCentralityEntry,
    GraphAccessDeniedError,
    GraphDialectUnsupportedError,
    GraphQueryUnavailableError,
    GraphTraversalQuery,
    ShortestPathResult,
)

# Forbidden relation list is a constant derived from pure domain rules (no user input).
_FORBIDDEN_RELATIONS_SQL_LIST: Final[str] = ", ".join(
    f"'{rel}'" for rel in sorted(_FORBIDDEN_INFERRED_RELATIONS)
)

DOSSIER_POLICY_QUERY_SQL: Final[str] = """
SELECT
    d.dossier_id,
    d.classification_rank,
    d.is_synthetic,
    d.correlation_id,
    COALESCE(
        ARRAY_AGG(drc.compartment_code ORDER BY drc.compartment_code)
            FILTER (WHERE drc.compartment_code IS NOT NULL),
        ARRAY[]::varchar[]
    ) AS required_compartments
FROM dossiers d
LEFT JOIN dossier_required_compartments drc
    ON drc.dossier_id = d.dossier_id
WHERE d.dossier_id = :dossier_id
  AND d.is_synthetic = :is_synthetic
  AND d.archived_at_utc IS NULL
GROUP BY d.dossier_id, d.classification_rank, d.is_synthetic, d.correlation_id
"""

NEIGHBORHOOD_RECURSIVE_CTE_SQL: Final[str] = f"""
WITH RECURSIVE authorized_edges AS (
    SELECT
        e.edge_id,
        e.source_node_id,
        e.target_node_id,
        e.relation_type,
        e.explicit_basis,
        e.evidence_artifact_id,
        e.source,
        e.classification_rank,
        e.validation_state,
        e.is_synthetic
    FROM dossier_edges e
    INNER JOIN dossiers d
        ON d.dossier_id = e.dossier_id
       AND d.is_synthetic = e.is_synthetic
       AND d.archived_at_utc IS NULL
       AND d.classification_rank <= :max_clearance_rank
    INNER JOIN dossier_nodes sn
        ON sn.node_id = e.source_node_id
       AND sn.dossier_id = e.dossier_id
       AND sn.is_synthetic = e.is_synthetic
       AND sn.classification_rank <= :max_clearance_rank
    INNER JOIN dossier_nodes tn
        ON tn.node_id = e.target_node_id
       AND tn.dossier_id = e.dossier_id
       AND tn.is_synthetic = e.is_synthetic
       AND tn.classification_rank <= :max_clearance_rank
    INNER JOIN dossier_artifacts ea
        ON ea.artifact_id = e.evidence_artifact_id
       AND ea.dossier_id = e.dossier_id
       AND ea.is_synthetic = e.is_synthetic
       AND ea.classification_rank <= :max_clearance_rank
    WHERE e.dossier_id = :dossier_id
      AND e.is_synthetic = :is_synthetic
      AND e.classification_rank <= :max_clearance_rank
      AND e.source_node_id <> e.target_node_id
      AND lower(btrim(e.relation_type)) NOT IN ({_FORBIDDEN_RELATIONS_SQL_LIST})
      AND (
          COALESCE(cardinality(CAST(:relation_types AS text[])), 0) = 0
          OR lower(regexp_replace(btrim(e.relation_type), '[[:space:]-]+', '_', 'g')) = ANY(CAST(:relation_types AS text[]))
      )
      AND (
          COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
          OR e.validation_state = ANY(CAST(:validation_states AS text[]))
      )
),
undirected_edges AS (
    SELECT
        edge_id,
        source_node_id AS from_node_id,
        target_node_id AS to_node_id,
        relation_type,
        explicit_basis,
        evidence_artifact_id,
        source,
        classification_rank,
        validation_state,
        is_synthetic
    FROM authorized_edges
    UNION ALL
    SELECT
        edge_id,
        target_node_id AS from_node_id,
        source_node_id AS to_node_id,
        relation_type,
        explicit_basis,
        evidence_artifact_id,
        source,
        classification_rank,
        validation_state,
        is_synthetic
    FROM authorized_edges
),
walk AS (
    SELECT
        n.node_id,
        0 AS depth,
        ARRAY[n.node_id]::varchar[] AS path,
        NULL::varchar AS via_edge_id
    FROM dossier_nodes n
    INNER JOIN dossiers d
        ON d.dossier_id = n.dossier_id
       AND d.is_synthetic = n.is_synthetic
       AND d.archived_at_utc IS NULL
       AND d.classification_rank <= :max_clearance_rank
    WHERE n.dossier_id = :dossier_id
      AND n.node_id = :seed_node_id
      AND n.is_synthetic = :is_synthetic
      AND n.classification_rank <= :max_clearance_rank
      AND (
          COALESCE(cardinality(CAST(:node_types AS text[])), 0) = 0
          OR n.node_type = ANY(CAST(:node_types AS text[]))
      )
      AND (
          COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
          OR n.validation_state = ANY(CAST(:validation_states AS text[]))
      )
    UNION ALL
    SELECT
        ue.to_node_id AS node_id,
        w.depth + 1 AS depth,
        w.path || ue.to_node_id,
        ue.edge_id AS via_edge_id
    FROM walk w
    INNER JOIN undirected_edges ue
        ON ue.from_node_id = w.node_id
    INNER JOIN dossier_nodes nn
        ON nn.node_id = ue.to_node_id
       AND nn.dossier_id = :dossier_id
       AND nn.is_synthetic = :is_synthetic
       AND nn.classification_rank <= :max_clearance_rank
       AND (
           COALESCE(cardinality(CAST(:node_types AS text[])), 0) = 0
           OR nn.node_type = ANY(CAST(:node_types AS text[]))
       )
       AND (
           COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
           OR nn.validation_state = ANY(CAST(:validation_states AS text[]))
       )
    WHERE w.depth < :max_depth
      AND NOT (ue.to_node_id = ANY(w.path))
),
reached_nodes AS (
    SELECT
        w.node_id,
        MIN(w.depth) AS depth
    FROM walk w
    GROUP BY w.node_id
    ORDER BY MIN(w.depth) ASC, w.node_id ASC
    LIMIT :max_nodes
)
SELECT
    rn.node_id,
    rn.depth,
    n.label,
    n.node_type,
    n.source,
    n.classification_rank,
    n.provenance_date_utc,
    n.validation_state,
    n.correlation_id,
    n.is_synthetic
FROM reached_nodes rn
INNER JOIN dossier_nodes n
    ON n.node_id = rn.node_id
   AND n.dossier_id = :dossier_id
   AND n.is_synthetic = :is_synthetic
   AND n.classification_rank <= :max_clearance_rank
ORDER BY rn.depth ASC, rn.node_id ASC
"""

SHORTEST_PATH_RECURSIVE_CTE_SQL: Final[str] = f"""
WITH RECURSIVE authorized_edges AS (
    SELECT
        e.edge_id,
        e.source_node_id,
        e.target_node_id
    FROM dossier_edges e
    INNER JOIN dossiers d
        ON d.dossier_id = e.dossier_id
       AND d.is_synthetic = e.is_synthetic
       AND d.archived_at_utc IS NULL
       AND d.classification_rank <= :max_clearance_rank
    INNER JOIN dossier_nodes sn
        ON sn.node_id = e.source_node_id
       AND sn.dossier_id = e.dossier_id
       AND sn.is_synthetic = e.is_synthetic
       AND sn.classification_rank <= :max_clearance_rank
    INNER JOIN dossier_nodes tn
        ON tn.node_id = e.target_node_id
       AND tn.dossier_id = e.dossier_id
       AND tn.is_synthetic = e.is_synthetic
       AND tn.classification_rank <= :max_clearance_rank
    INNER JOIN dossier_artifacts ea
        ON ea.artifact_id = e.evidence_artifact_id
       AND ea.dossier_id = e.dossier_id
       AND ea.is_synthetic = e.is_synthetic
       AND ea.classification_rank <= :max_clearance_rank
    WHERE e.dossier_id = :dossier_id
      AND e.is_synthetic = :is_synthetic
      AND e.classification_rank <= :max_clearance_rank
      AND e.source_node_id <> e.target_node_id
      AND lower(btrim(e.relation_type)) NOT IN ({_FORBIDDEN_RELATIONS_SQL_LIST})
      AND (
          COALESCE(cardinality(CAST(:relation_types AS text[])), 0) = 0
          OR lower(regexp_replace(btrim(e.relation_type), '[[:space:]-]+', '_', 'g')) = ANY(CAST(:relation_types AS text[]))
      )
      AND (
          COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
          OR e.validation_state = ANY(CAST(:validation_states AS text[]))
      )
),
undirected_edges AS (
    SELECT edge_id, source_node_id AS from_node_id, target_node_id AS to_node_id FROM authorized_edges
    UNION ALL
    SELECT edge_id, target_node_id AS from_node_id, source_node_id AS to_node_id FROM authorized_edges
),
search_paths AS (
    SELECT
        n.node_id,
        0 AS depth,
        ARRAY[n.node_id]::varchar[] AS node_path,
        ARRAY[]::varchar[] AS edge_path
    FROM dossier_nodes n
    INNER JOIN dossiers d
        ON d.dossier_id = n.dossier_id
       AND d.is_synthetic = n.is_synthetic
       AND d.archived_at_utc IS NULL
       AND d.classification_rank <= :max_clearance_rank
    WHERE n.dossier_id = :dossier_id
      AND n.node_id = :seed_node_id
      AND n.is_synthetic = :is_synthetic
      AND n.classification_rank <= :max_clearance_rank
      AND (
          COALESCE(cardinality(CAST(:node_types AS text[])), 0) = 0
          OR n.node_type = ANY(CAST(:node_types AS text[]))
      )
      AND (
          COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
          OR n.validation_state = ANY(CAST(:validation_states AS text[]))
      )
    UNION ALL
    SELECT
        ue.to_node_id AS node_id,
        sp.depth + 1 AS depth,
        sp.node_path || ue.to_node_id,
        sp.edge_path || ue.edge_id
    FROM search_paths sp
    INNER JOIN undirected_edges ue
        ON ue.from_node_id = sp.node_id
    INNER JOIN dossier_nodes nn
        ON nn.node_id = ue.to_node_id
       AND nn.dossier_id = :dossier_id
       AND nn.is_synthetic = :is_synthetic
       AND nn.classification_rank <= :max_clearance_rank
       AND (
           COALESCE(cardinality(CAST(:node_types AS text[])), 0) = 0
           OR nn.node_type = ANY(CAST(:node_types AS text[]))
       )
       AND (
           COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
           OR nn.validation_state = ANY(CAST(:validation_states AS text[]))
       )
    WHERE sp.depth < :max_depth
      AND NOT (ue.to_node_id = ANY(sp.node_path))
      AND sp.node_id <> :target_node_id
)
SELECT
    node_path,
    edge_path,
    depth
FROM search_paths
WHERE node_id = :target_node_id
ORDER BY depth ASC, node_path ASC, edge_path ASC
LIMIT 1
"""

DEGREE_CENTRALITY_CTE_SQL: Final[str] = f"""
WITH authorized_nodes AS (
    SELECT
        n.node_id,
        n.label,
        n.node_type,
        n.classification_rank
    FROM dossier_nodes n
    INNER JOIN dossiers d
        ON d.dossier_id = n.dossier_id
       AND d.is_synthetic = n.is_synthetic
       AND d.archived_at_utc IS NULL
       AND d.classification_rank <= :max_clearance_rank
    WHERE n.dossier_id = :dossier_id
      AND n.is_synthetic = :is_synthetic
      AND n.classification_rank <= :max_clearance_rank
      AND (
          COALESCE(cardinality(CAST(:node_types AS text[])), 0) = 0
          OR n.node_type = ANY(CAST(:node_types AS text[]))
      )
      AND (
          COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
          OR n.validation_state = ANY(CAST(:validation_states AS text[]))
      )
),
authorized_edges AS (
    SELECT
        e.source_node_id,
        e.target_node_id
    FROM dossier_edges e
    INNER JOIN authorized_nodes sn ON sn.node_id = e.source_node_id
    INNER JOIN authorized_nodes tn ON tn.node_id = e.target_node_id
    INNER JOIN dossier_artifacts ea
        ON ea.artifact_id = e.evidence_artifact_id
       AND ea.dossier_id = e.dossier_id
       AND ea.is_synthetic = e.is_synthetic
       AND ea.classification_rank <= :max_clearance_rank
    WHERE e.dossier_id = :dossier_id
      AND e.is_synthetic = :is_synthetic
      AND e.classification_rank <= :max_clearance_rank
      AND e.source_node_id <> e.target_node_id
      AND lower(btrim(e.relation_type)) NOT IN ({_FORBIDDEN_RELATIONS_SQL_LIST})
      AND (
          COALESCE(cardinality(CAST(:relation_types AS text[])), 0) = 0
          OR lower(regexp_replace(btrim(e.relation_type), '[[:space:]-]+', '_', 'g')) = ANY(CAST(:relation_types AS text[]))
      )
      AND (
          COALESCE(cardinality(CAST(:validation_states AS text[])), 0) = 0
          OR e.validation_state = ANY(CAST(:validation_states AS text[]))
      )
),
in_deg AS (
    SELECT target_node_id AS node_id, COUNT(*)::int AS cnt
    FROM authorized_edges
    GROUP BY target_node_id
),
out_deg AS (
    SELECT source_node_id AS node_id, COUNT(*)::int AS cnt
    FROM authorized_edges
    GROUP BY source_node_id
)
SELECT
    an.node_id,
    an.label,
    an.node_type,
    an.classification_rank,
    COALESCE(ind.cnt, 0) AS in_degree,
    COALESCE(outd.cnt, 0) AS out_degree,
    COALESCE(ind.cnt, 0) + COALESCE(outd.cnt, 0) AS total_degree
FROM authorized_nodes an
LEFT JOIN in_deg ind ON ind.node_id = an.node_id
LEFT JOIN out_deg outd ON outd.node_id = an.node_id
ORDER BY total_degree DESC, an.node_id ASC
LIMIT :max_nodes
"""


class PgGraphCteAdapter:
    """Fail-closed PostgreSQL 16 recursive CTE executor guarded by the central PEP."""

    def __init__(
        self,
        *,
        clearance_provider_configured: bool = False,
        policy_config: TrustedPolicyConfig | None = None,
    ) -> None:
        self._clearance_provider_configured = bool(clearance_provider_configured)
        self._policy_config = policy_config

    def _assert_postgresql_dialect(self, session: Session) -> None:
        bind = session.get_bind()
        dialect_name = getattr(getattr(bind, "dialect", None), "name", None)
        if dialect_name != "postgresql":
            raise GraphDialectUnsupportedError(
                f"Dialecto '{dialect_name}' não suportado: CTEs recursivas de grafo exigem PostgreSQL 16+."
            )

    def _authorize_and_cap_clearance(
        self,
        session: Session,
        *,
        dossier_id: str,
        is_synthetic: bool,
        requested_max_clearance_rank: int,
        subject: SubjectClaims | None,
        actor: str,
        ip: str,
        audit_writer: AuditWriter,
        role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
        now_utc: datetime | None = None,
    ) -> tuple[int, str]:
        """Load dossier classification + required compartments from DB, enforce PEP, and cap rank."""
        try:
            row = session.execute(
                text(DOSSIER_POLICY_QUERY_SQL),
                {"dossier_id": dossier_id, "is_synthetic": is_synthetic},
            ).fetchone()
        except SQLAlchemyError as exc:
            session.rollback()
            raise GraphQueryUnavailableError("Falha ao consultar política do dossier.") from exc

        if row is None:
            # Evaluate base permission even when dossier is absent to avoid unauthenticated probing.
            base_resource = ResourceAttributes(
                resource_id=f"dossier_graph:{dossier_id}",
                required_permission="search:execute",
                clearance_rank=CLEARANCE_PUBLICO,
                required_compartments=(),
                require_all_compartments=True,
            )
            enforce_policy(
                subject=subject,
                resource=base_resource,
                actor=actor,
                ip=ip,
                audit_writer=audit_writer,
                policy_config=self._policy_config,
                role_matrix=role_matrix,
                now_utc=now_utc,
                audit_on_allow=False,
            )
            return (0, "")

        mapping = row._mapping
        dossier_rank = parse_clearance_rank(mapping["classification_rank"])
        if dossier_rank is None:
            raise GraphQueryUnavailableError("Classificação do dossier inválida na base de dados.")

        raw_comps = mapping.get("required_compartments") or ()
        required_compartments = tuple(
            str(code).strip().upper() for code in raw_comps if isinstance(code, str) and code.strip()
        )
        correlation_id = str(mapping.get("correlation_id") or "")

        resource = ResourceAttributes(
            resource_id=f"dossier_graph:{dossier_id}",
            required_permission="search:execute",
            clearance_rank=dossier_rank,
            required_compartments=required_compartments,
            require_all_compartments=True,
        )
        decision = enforce_policy(
            subject=subject,
            resource=resource,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            policy_config=self._policy_config,
            role_matrix=role_matrix,
            now_utc=now_utc,
            correlation_id=correlation_id or None,
            audit_on_allow=True,
        )

        subject_rank = parse_clearance_rank(decision.effective_clearance_rank)
        if subject_rank is None:
            raise GraphAccessDeniedError(
                "Credenciação efectiva inválida para consulta de grafo.",
                reason_code="DENY_INVALID_CLEARANCE",
            )

        provider_cap = subject_rank if self._clearance_provider_configured else CLEARANCE_PUBLICO
        if requested_max_clearance_rank > provider_cap:
            try:
                audit_writer(
                    "ACCESS_DENIED",
                    actor,
                    "DENIED",
                    ip,
                    json.dumps(
                        {
                            "resource_id": resource.resource_id,
                            "reason_code": "DENY_CLEARANCE_ESCALATION_ATTEMPT",
                            "requested_rank": requested_max_clearance_rank,
                            "effective_cap": provider_cap,
                            "correlation_id": correlation_id or None,
                        },
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                )
            except Exception as exc:
                raise PolicyAuditError("Falha ao registar auditoria obrigatória.") from exc
            raise GraphAccessDeniedError(
                "Nível de sigilo solicitado excede a credenciação autorizada.",
                reason_code="DENY_CLEARANCE_ESCALATION_ATTEMPT",
            )

        effective_rank = min(requested_max_clearance_rank, provider_cap)
        return effective_rank, correlation_id

    def query_neighborhood(
        self,
        session: Session,
        query: GraphTraversalQuery,
        *,
        subject: SubjectClaims | None,
        actor: str,
        ip: str,
        audit_writer: AuditWriter,
        role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Execute bounded multi-hop neighborhood recursive CTE under PEP & clearance cap."""
        self._assert_postgresql_dialect(session)
        effective_rank, correlation_id = self._authorize_and_cap_clearance(
            session,
            dossier_id=query.dossier_id,
            is_synthetic=query.is_synthetic,
            requested_max_clearance_rank=query.requested_max_clearance_rank,
            subject=subject,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            role_matrix=role_matrix,
            now_utc=now_utc,
        )
        if effective_rank == 0:
            return {
                "dossier_id": query.dossier_id,
                "seed_node_id": query.seed_node_id,
                "effective_clearance_rank": 0,
                "max_depth": query.max_depth,
                "is_synthetic": query.is_synthetic,
                "nodes": [],
                "truncated": False,
            }

        params = {
            "dossier_id": query.dossier_id,
            "seed_node_id": query.seed_node_id,
            "max_clearance_rank": effective_rank,
            "is_synthetic": query.is_synthetic,
            "max_depth": query.max_depth,
            "max_nodes": query.max_nodes,
            "relation_types": list(query.relation_types),
            "node_types": list(query.node_types),
            "validation_states": list(query.validation_states),
        }
        try:
            rows = session.execute(text(NEIGHBORHOOD_RECURSIVE_CTE_SQL), params).fetchall()
        except SQLAlchemyError as exc:
            session.rollback()
            raise GraphQueryUnavailableError("Falha na execução da CTE recursiva de vizinhança.") from exc

        nodes = [
            {
                "node_id": r._mapping["node_id"],
                "depth": int(r._mapping["depth"]),
                "label": r._mapping["label"],
                "node_type": r._mapping["node_type"],
                "source": r._mapping["source"],
                "classification_rank": int(r._mapping["classification_rank"]),
                "provenance_date_utc": r._mapping["provenance_date_utc"],
                "validation_state": r._mapping["validation_state"],
                "correlation_id": r._mapping["correlation_id"],
                "is_synthetic": bool(r._mapping["is_synthetic"]),
            }
            for r in rows
        ]
        return {
            "dossier_id": query.dossier_id,
            "seed_node_id": query.seed_node_id,
            "correlation_id": correlation_id,
            "effective_clearance_rank": effective_rank,
            "max_depth": query.max_depth,
            "is_synthetic": query.is_synthetic,
            "nodes": nodes,
            "truncated": len(nodes) >= query.max_nodes,
        }

    def query_shortest_path(
        self,
        session: Session,
        query: GraphTraversalQuery,
        *,
        subject: SubjectClaims | None,
        actor: str,
        ip: str,
        audit_writer: AuditWriter,
        role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
        now_utc: datetime | None = None,
    ) -> ShortestPathResult:
        """Execute shortest authorized path recursive CTE without crossing higher-clearance items."""
        self._assert_postgresql_dialect(session)
        target_id = query.target_node_id or query.seed_node_id
        effective_rank, _ = self._authorize_and_cap_clearance(
            session,
            dossier_id=query.dossier_id,
            is_synthetic=query.is_synthetic,
            requested_max_clearance_rank=query.requested_max_clearance_rank,
            subject=subject,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            role_matrix=role_matrix,
            now_utc=now_utc,
        )
        if effective_rank == 0:
            return ShortestPathResult(
                dossier_id=query.dossier_id,
                source_node_id=query.seed_node_id,
                target_node_id=target_id,
                effective_clearance_rank=0,
                found=False,
                node_ids=(),
                edge_ids=(),
                hops=None,
            )

        params = {
            "dossier_id": query.dossier_id,
            "seed_node_id": query.seed_node_id,
            "target_node_id": target_id,
            "max_clearance_rank": effective_rank,
            "is_synthetic": query.is_synthetic,
            "max_depth": query.max_depth,
            "relation_types": list(query.relation_types),
            "node_types": list(query.node_types),
            "validation_states": list(query.validation_states),
        }
        try:
            row = session.execute(text(SHORTEST_PATH_RECURSIVE_CTE_SQL), params).fetchone()
        except SQLAlchemyError as exc:
            session.rollback()
            raise GraphQueryUnavailableError("Falha na execução da CTE recursiva de caminho mínimo.") from exc

        if row is None:
            return ShortestPathResult(
                dossier_id=query.dossier_id,
                source_node_id=query.seed_node_id,
                target_node_id=target_id,
                effective_clearance_rank=effective_rank,
                found=False,
                node_ids=(),
                edge_ids=(),
                hops=None,
            )

        mapping = row._mapping
        node_path = tuple(str(item) for item in (mapping.get("node_path") or ()))
        edge_path = tuple(str(item) for item in (mapping.get("edge_path") or ()))
        return ShortestPathResult(
            dossier_id=query.dossier_id,
            source_node_id=query.seed_node_id,
            target_node_id=target_id,
            effective_clearance_rank=effective_rank,
            found=True,
            node_ids=node_path,
            edge_ids=edge_path,
            hops=int(mapping["depth"]),
        )

    def query_degree_centrality(
        self,
        session: Session,
        query: GraphTraversalQuery,
        *,
        subject: SubjectClaims | None,
        actor: str,
        ip: str,
        audit_writer: AuditWriter,
        role_matrix: Mapping[str, tuple[str, list[str] | tuple[str, ...]]] | None = None,
        now_utc: datetime | None = None,
    ) -> tuple[DegreeCentralityEntry, ...]:
        """Compute authorized induced-subgraph degree centrality via PostgreSQL 16 CTE."""
        self._assert_postgresql_dialect(session)
        effective_rank, _ = self._authorize_and_cap_clearance(
            session,
            dossier_id=query.dossier_id,
            is_synthetic=query.is_synthetic,
            requested_max_clearance_rank=query.requested_max_clearance_rank,
            subject=subject,
            actor=actor,
            ip=ip,
            audit_writer=audit_writer,
            role_matrix=role_matrix,
            now_utc=now_utc,
        )
        if effective_rank == 0:
            return ()

        params = {
            "dossier_id": query.dossier_id,
            "max_clearance_rank": effective_rank,
            "is_synthetic": query.is_synthetic,
            "max_nodes": query.max_nodes,
            "relation_types": list(query.relation_types),
            "node_types": list(query.node_types),
            "validation_states": list(query.validation_states),
        }
        try:
            rows = session.execute(text(DEGREE_CENTRALITY_CTE_SQL), params).fetchall()
        except SQLAlchemyError as exc:
            session.rollback()
            raise GraphQueryUnavailableError("Falha na execução da CTE de centralidade.") from exc

        return tuple(
            DegreeCentralityEntry(
                node_id=str(r._mapping["node_id"]),
                label=str(r._mapping["label"]),
                node_type=str(r._mapping["node_type"]),
                classification_rank=int(r._mapping["classification_rank"]),
                in_degree=int(r._mapping["in_degree"]),
                out_degree=int(r._mapping["out_degree"]),
                total_degree=int(r._mapping["total_degree"]),
            )
            for r in rows
        )

"""Pure-stdlib graph traversal, shortest-path, and centrality domain (fail-closed).

No database driver, FastAPI, or network imports.
Security invariants (TD-09.L1 / SINSE-UI-GRAPH-001):
- Zero topology leak: nodes, edges, and evidence artifacts above ``effective_clearance_rank``
  (or crossing ``is_synthetic`` isolation) are excluded BEFORE traversal, shortest-path
  search, or degree centrality aggregation.
- Shortest path never traverses through unauthorized intermediate nodes or edges.
- Forbidden inferred relation types (coincidences, suspicions, rumours) are rejected.
- No runtime ``assert`` statements (SINSE-CLEAN-002).
"""
from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from ..authz_abac import CLEARANCE_PUBLICO, clearance_label, parse_clearance_rank
from ..dossiers import (
    DossierArtifact,
    DossierRecord,
    GraphEdge,
    GraphNode,
    ValidationState,
    _FORBIDDEN_INFERRED_RELATIONS,
)

GRAPH_DIALECT_UNSUPPORTED: Final[str] = "GRAPH_DIALECT_UNSUPPORTED"
GRAPH_QUERY_UNAVAILABLE: Final[str] = "GRAPH_QUERY_UNAVAILABLE"

DEFAULT_MAX_DEPTH: Final[int] = 3
MAX_ALLOWED_DEPTH: Final[int] = 6
DEFAULT_MAX_NODES: Final[int] = 100
MAX_ALLOWED_NODES: Final[int] = 200

_SAFE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SAFE_REL_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9_]{1,64}$")
_SAFE_TYPE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class GraphValidationError(ValueError):
    """Raised when graph traversal query parameters violate domain invariants."""


class GraphAccessDeniedError(PermissionError):
    """Raised when requested clearance or graph scope exceeds subject authorization."""

    def __init__(self, message: str, *, reason_code: str = "DENY_CLEARANCE_INSUFFICIENT") -> None:
        self.reason_code = reason_code
        super().__init__(message)


class GraphDialectUnsupportedError(RuntimeError):
    """Raised when a PostgreSQL 16 CTE adapter is invoked against a non-PG dialect."""

    def __init__(self, message: str = "Consultas CTE recursivas de grafo exigem PostgreSQL 16+.") -> None:
        self.code = GRAPH_DIALECT_UNSUPPORTED
        super().__init__(message)


class GraphQueryUnavailableError(RuntimeError):
    """Raised when database graph traversal fails (fail-closed, never falls back to memory)."""

    def __init__(self, message: str = "Consulta recursiva de grafo indisponível.") -> None:
        self.code = GRAPH_QUERY_UNAVAILABLE
        super().__init__(message)


def _require_safe_id(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise GraphValidationError(f"{field_name} inválido.")
    cleaned = value.strip()
    if not _SAFE_ID_RE.match(cleaned):
        raise GraphValidationError(f"{field_name} fora do formato seguro.")
    return cleaned


def _normalize_relation_filter(values: Iterable[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, (str, bytes)):
        raise GraphValidationError("relation_types deve ser uma colecção de strings.")
    cleaned: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            raise GraphValidationError("relation_type inválido.")
        norm = re.sub(r"[\s\-]+", "_", raw.strip().lower())
        if not norm or not _SAFE_REL_RE.match(norm):
            raise GraphValidationError(f"relation_type fora do formato seguro: {raw!r}")
        if norm in _FORBIDDEN_INFERRED_RELATIONS:
            raise GraphValidationError(
                f"Relação '{norm}' proibida: inferência sensível não permitida em consultas de grafo."
            )
        cleaned.add(norm)
    return tuple(sorted(cleaned))


def _normalize_node_type_filter(values: Iterable[str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, (str, bytes)):
        raise GraphValidationError("node_types deve ser uma colecção de strings.")
    cleaned: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            raise GraphValidationError("node_type inválido.")
        norm = raw.strip()
        if not norm or not _SAFE_TYPE_RE.match(norm):
            raise GraphValidationError(f"node_type fora do formato seguro: {raw!r}")
        cleaned.add(norm)
    return tuple(sorted(cleaned))


def _normalize_validation_states(values: Iterable[ValidationState | str] | None) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, (str, bytes)):
        raise GraphValidationError("validation_states deve ser uma colecção.")
    valid_names = {state.value for state in ValidationState}
    cleaned: set[str] = set()
    for raw in values:
        name = raw.value if isinstance(raw, ValidationState) else (raw.strip().upper() if isinstance(raw, str) else "")
        if name not in valid_names:
            raise GraphValidationError(f"validation_state inválido: {raw!r}")
        cleaned.add(name)
    return tuple(sorted(cleaned))


@dataclass(frozen=True, slots=True)
class GraphTraversalQuery:
    """Validated query parameters for bounded, clearance-enforced graph traversal."""

    dossier_id: str
    seed_node_id: str
    target_node_id: str | None = None
    requested_max_clearance_rank: int = CLEARANCE_PUBLICO
    max_depth: int = DEFAULT_MAX_DEPTH
    max_nodes: int = DEFAULT_MAX_NODES
    relation_types: tuple[str, ...] = ()
    node_types: tuple[str, ...] = ()
    validation_states: tuple[str, ...] = ()
    is_synthetic: bool = False


@dataclass(frozen=True, slots=True)
class GraphTraversalResult:
    """Result of a bounded multi-hop neighborhood traversal over authorized subgraph only."""

    dossier_id: str
    seed_node_id: str
    effective_clearance_rank: int
    max_depth: int
    is_synthetic: bool
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    distances: dict[str, int]
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "dossier_id": self.dossier_id,
            "seed_node_id": self.seed_node_id,
            "effective_clearance_level": clearance_label(self.effective_clearance_rank),
            "effective_clearance_rank": self.effective_clearance_rank,
            "max_depth": self.max_depth,
            "is_synthetic": self.is_synthetic,
            "truncated": self.truncated,
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "distances": dict(self.distances),
        }


@dataclass(frozen=True, slots=True)
class ShortestPathResult:
    """Shortest authorized path without crossing forbidden/higher-clearance items."""

    dossier_id: str
    source_node_id: str
    target_node_id: str
    effective_clearance_rank: int
    found: bool
    node_ids: tuple[str, ...]
    edge_ids: tuple[str, ...]
    hops: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dossier_id": self.dossier_id,
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "effective_clearance_level": clearance_label(self.effective_clearance_rank),
            "effective_clearance_rank": self.effective_clearance_rank,
            "found": self.found,
            "node_ids": list(self.node_ids),
            "edge_ids": list(self.edge_ids),
            "hops": self.hops,
        }


@dataclass(frozen=True, slots=True)
class DegreeCentralityEntry:
    """Degree centrality computed strictly over the authorized induced subgraph."""

    node_id: str
    label: str
    node_type: str
    classification_rank: int
    in_degree: int
    out_degree: int
    total_degree: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "label": self.label,
            "node_type": self.node_type,
            "classification_level": clearance_label(self.classification_rank),
            "classification_rank": self.classification_rank,
            "in_degree": self.in_degree,
            "out_degree": self.out_degree,
            "total_degree": self.total_degree,
        }


def validate_traversal_query(
    *,
    dossier_id: str,
    seed_node_id: str,
    target_node_id: str | None = None,
    requested_max_clearance_rank: int | str = CLEARANCE_PUBLICO,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_nodes: int = DEFAULT_MAX_NODES,
    relation_types: Iterable[str] | None = None,
    node_types: Iterable[str] | None = None,
    validation_states: Iterable[ValidationState | str] | None = None,
    is_synthetic: bool = False,
) -> GraphTraversalQuery:
    """Strictly validate traversal inputs before authorization or SQL execution."""
    clean_dossier = _require_safe_id(dossier_id, "dossier_id")
    clean_seed = _require_safe_id(seed_node_id, "seed_node_id")
    clean_target: str | None = None
    if target_node_id is not None:
        clean_target = _require_safe_id(target_node_id, "target_node_id")

    parsed_rank = parse_clearance_rank(requested_max_clearance_rank)
    if parsed_rank is None:
        raise GraphValidationError("requested_max_clearance_rank inválido (esperado 1..4 ou rótulo canónico).")

    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        raise GraphValidationError("max_depth deve ser um inteiro.")
    if max_depth < 1 or max_depth > MAX_ALLOWED_DEPTH:
        raise GraphValidationError(f"max_depth deve estar entre 1 e {MAX_ALLOWED_DEPTH}.")

    if isinstance(max_nodes, bool) or not isinstance(max_nodes, int):
        raise GraphValidationError("max_nodes deve ser um inteiro.")
    if max_nodes < 1 or max_nodes > MAX_ALLOWED_NODES:
        raise GraphValidationError(f"max_nodes deve estar entre 1 e {MAX_ALLOWED_NODES}.")

    if not isinstance(is_synthetic, bool):
        raise GraphValidationError("is_synthetic deve ser booleano.")

    return GraphTraversalQuery(
        dossier_id=clean_dossier,
        seed_node_id=clean_seed,
        target_node_id=clean_target,
        requested_max_clearance_rank=parsed_rank,
        max_depth=max_depth,
        max_nodes=max_nodes,
        relation_types=_normalize_relation_filter(relation_types),
        node_types=_normalize_node_type_filter(node_types),
        validation_states=_normalize_validation_states(validation_states),
        is_synthetic=is_synthetic,
    )


def filter_authorized_subgraph(
    record: DossierRecord,
    *,
    effective_clearance_rank: int,
    relation_types: Iterable[str] = (),
    node_types: Iterable[str] = (),
    validation_states: Iterable[str] = (),
    expected_is_synthetic: bool | None = None,
) -> tuple[dict[str, GraphNode], list[GraphEdge]]:
    """Build the strictly authorized induced subgraph BEFORE any traversal.

    An edge is retained ONLY if:
    1. Its classification_rank <= effective_clearance_rank.
    2. Both source and target nodes pass clearance, node_type, validation_state, and synthetic isolation.
    3. Its evidence artifact exists and passes clearance and synthetic isolation.
    4. Its relation_type is NOT a forbidden inferred relation and passes relation_types filter.
    """
    rank = parse_clearance_rank(effective_clearance_rank)
    if rank is None:
        return {}, []

    iso_target = record.is_synthetic if expected_is_synthetic is None else bool(expected_is_synthetic)
    if record.classification_level > rank or record.is_synthetic != iso_target:
        return {}, []

    rel_filter = set(_normalize_relation_filter(relation_types))
    node_type_filter = set(_normalize_node_type_filter(node_types))
    state_filter = set(_normalize_validation_states(validation_states))

    visible_artifacts: dict[str, DossierArtifact] = {
        art.artifact_id: art
        for art in record.artifacts
        if art.classification_level <= rank and art.is_synthetic == iso_target
    }

    visible_nodes: dict[str, GraphNode] = {}
    for node in record.graph_nodes:
        if node.classification_level > rank or node.is_synthetic != iso_target:
            continue
        if node_type_filter and node.node_type not in node_type_filter:
            continue
        if state_filter and node.validation_state.value not in state_filter:
            continue
        visible_nodes[node.node_id] = node

    visible_edges: list[GraphEdge] = []
    for edge in record.graph_edges:
        if edge.classification_level > rank or edge.is_synthetic != iso_target:
            continue
        norm_rel = re.sub(r"[\s\-]+", "_", edge.relation_type.strip().lower())
        if norm_rel in _FORBIDDEN_INFERRED_RELATIONS:
            continue
        if rel_filter and norm_rel not in rel_filter:
            continue
        if state_filter and edge.validation_state.value not in state_filter:
            continue
        if edge.source_node_id == edge.target_node_id:
            continue
        if edge.source_node_id not in visible_nodes or edge.target_node_id not in visible_nodes:
            continue
        if edge.evidence_artifact_id not in visible_artifacts:
            continue
        visible_edges.append(edge)

    visible_edges.sort(key=lambda e: e.edge_id)
    return visible_nodes, visible_edges


def _build_undirected_adjacency(edges: Iterable[GraphEdge]) -> dict[str, list[tuple[str, GraphEdge]]]:
    adj: dict[str, list[tuple[str, GraphEdge]]] = {}
    for edge in edges:
        adj.setdefault(edge.source_node_id, []).append((edge.target_node_id, edge))
        adj.setdefault(edge.target_node_id, []).append((edge.source_node_id, edge))
    for node_id in adj:
        adj[node_id].sort(key=lambda item: (item[0], item[1].edge_id))
    return adj


def compute_neighborhood_bfs(
    record: DossierRecord,
    query: GraphTraversalQuery,
    *,
    effective_clearance_rank: int,
) -> GraphTraversalResult:
    """Reference deterministic BFS neighborhood strictly over the authorized subgraph."""
    rank = parse_clearance_rank(effective_clearance_rank)
    if rank is None:
        return GraphTraversalResult(
            dossier_id=query.dossier_id,
            seed_node_id=query.seed_node_id,
            effective_clearance_rank=0,
            max_depth=query.max_depth,
            is_synthetic=query.is_synthetic,
            nodes=(),
            edges=(),
            distances={},
            truncated=False,
        )

    visible_nodes, visible_edges = filter_authorized_subgraph(
        record,
        effective_clearance_rank=rank,
        relation_types=query.relation_types,
        node_types=query.node_types,
        validation_states=query.validation_states,
        expected_is_synthetic=query.is_synthetic,
    )

    # Zero topology leak: absent seed and higher-clearance seed return identical empty payload.
    if query.seed_node_id not in visible_nodes:
        return GraphTraversalResult(
            dossier_id=query.dossier_id,
            seed_node_id=query.seed_node_id,
            effective_clearance_rank=rank,
            max_depth=query.max_depth,
            is_synthetic=query.is_synthetic,
            nodes=(),
            edges=(),
            distances={},
            truncated=False,
        )

    adj = _build_undirected_adjacency(visible_edges)
    distances: dict[str, int] = {query.seed_node_id: 0}
    queue: deque[str] = deque([query.seed_node_id])
    truncated = False

    while queue:
        current = queue.popleft()
        cur_depth = distances[current]
        if cur_depth >= query.max_depth:
            continue
        for neighbor, _edge in adj.get(current, ()):
            if neighbor in distances:
                continue
            if len(distances) >= query.max_nodes:
                truncated = True
                break
            distances[neighbor] = cur_depth + 1
            queue.append(neighbor)
        if truncated:
            break

    reached_ids = set(distances.keys())
    reached_nodes = tuple(
        sorted(
            (visible_nodes[nid] for nid in reached_ids),
            key=lambda n: (distances[n.node_id], n.node_id),
        )
    )
    reached_edges = tuple(
        e for e in visible_edges if e.source_node_id in reached_ids and e.target_node_id in reached_ids
    )
    return GraphTraversalResult(
        dossier_id=query.dossier_id,
        seed_node_id=query.seed_node_id,
        effective_clearance_rank=rank,
        max_depth=query.max_depth,
        is_synthetic=query.is_synthetic,
        nodes=reached_nodes,
        edges=reached_edges,
        distances=distances,
        truncated=truncated,
    )


def compute_shortest_authorized_path(
    record: DossierRecord,
    query: GraphTraversalQuery,
    *,
    effective_clearance_rank: int,
) -> ShortestPathResult:
    """Deterministic BFS shortest path that never crosses unauthorized nodes or edges."""
    target_id = query.target_node_id or query.seed_node_id
    rank = parse_clearance_rank(effective_clearance_rank)
    if rank is None:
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

    visible_nodes, visible_edges = filter_authorized_subgraph(
        record,
        effective_clearance_rank=rank,
        relation_types=query.relation_types,
        node_types=query.node_types,
        validation_states=query.validation_states,
        expected_is_synthetic=query.is_synthetic,
    )

    if query.seed_node_id not in visible_nodes or target_id not in visible_nodes:
        return ShortestPathResult(
            dossier_id=query.dossier_id,
            source_node_id=query.seed_node_id,
            target_node_id=target_id,
            effective_clearance_rank=rank,
            found=False,
            node_ids=(),
            edge_ids=(),
            hops=None,
        )

    if query.seed_node_id == target_id:
        return ShortestPathResult(
            dossier_id=query.dossier_id,
            source_node_id=query.seed_node_id,
            target_node_id=target_id,
            effective_clearance_rank=rank,
            found=True,
            node_ids=(query.seed_node_id,),
            edge_ids=(),
            hops=0,
        )

    adj = _build_undirected_adjacency(visible_edges)
    visited: dict[str, tuple[str | None, str | None, int]] = {query.seed_node_id: (None, None, 0)}
    queue: deque[str] = deque([query.seed_node_id])

    while queue:
        current = queue.popleft()
        _, _, cur_depth = visited[current]
        if cur_depth >= query.max_depth:
            continue
        for neighbor, edge in adj.get(current, ()):
            if neighbor in visited:
                continue
            visited[neighbor] = (current, edge.edge_id, cur_depth + 1)
            if neighbor == target_id:
                node_path: list[str] = []
                edge_path: list[str] = []
                cursor: str | None = target_id
                while cursor is not None:
                    node_path.append(cursor)
                    parent, via_edge, _ = visited[cursor]
                    if via_edge is not None:
                        edge_path.append(via_edge)
                    cursor = parent
                node_path.reverse()
                edge_path.reverse()
                return ShortestPathResult(
                    dossier_id=query.dossier_id,
                    source_node_id=query.seed_node_id,
                    target_node_id=target_id,
                    effective_clearance_rank=rank,
                    found=True,
                    node_ids=tuple(node_path),
                    edge_ids=tuple(edge_path),
                    hops=len(edge_path),
                )
            queue.append(neighbor)

    return ShortestPathResult(
        dossier_id=query.dossier_id,
        source_node_id=query.seed_node_id,
        target_node_id=target_id,
        effective_clearance_rank=rank,
        found=False,
        node_ids=(),
        edge_ids=(),
        hops=None,
    )


def compute_degree_centrality(
    record: DossierRecord,
    *,
    effective_clearance_rank: int,
    relation_types: Iterable[str] = (),
    node_types: Iterable[str] = (),
    validation_states: Iterable[str] = (),
    expected_is_synthetic: bool | None = None,
) -> tuple[DegreeCentralityEntry, ...]:
    """Compute basic degree centrality strictly over the authorized induced subgraph."""
    visible_nodes, visible_edges = filter_authorized_subgraph(
        record,
        effective_clearance_rank=effective_clearance_rank,
        relation_types=relation_types,
        node_types=node_types,
        validation_states=validation_states,
        expected_is_synthetic=expected_is_synthetic,
    )
    in_counts: dict[str, int] = {nid: 0 for nid in visible_nodes}
    out_counts: dict[str, int] = {nid: 0 for nid in visible_nodes}
    for edge in visible_edges:
        out_counts[edge.source_node_id] = out_counts.get(edge.source_node_id, 0) + 1
        in_counts[edge.target_node_id] = in_counts.get(edge.target_node_id, 0) + 1

    entries = [
        DegreeCentralityEntry(
            node_id=node.node_id,
            label=node.label,
            node_type=node.node_type,
            classification_rank=node.classification_level,
            in_degree=in_counts[node.node_id],
            out_degree=out_counts[node.node_id],
            total_degree=in_counts[node.node_id] + out_counts[node.node_id],
        )
        for node in visible_nodes.values()
    ]
    entries.sort(key=lambda item: (-item.total_degree, item.node_id))
    return tuple(entries)

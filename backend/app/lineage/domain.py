"""Pure, deterministic data lineage chain and staleness propagation model.

Strictly zero infrastructure imports (no SQLAlchemy, no psycopg, no FastAPI, no I/O).
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass
from typing import Any, Iterable

LINEAGE_NODE_TYPES = frozenset({"SOURCE_RECORD", "DOCUMENT", "TRANSFORM", "ASSERTION", "CONCLUSION"})
LINEAGE_NODE_STATUSES = frozenset({"ACTIVE", "SUPERSEDED", "REVOKED", "DISCARDED", "QUARANTINED"})
LINEAGE_RELATIONS = frozenset({"DERIVED_FROM", "CITED_BY", "CORROBORATES", "SUPERSEDES"})
SYNTHETIC_ORIGINS = frozenset({"SYNTHETIC", "DEMO"})
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_COMPROMISED_STATUSES: dict[str, str] = {
    "REVOKED": "STALE_REVOKED_SOURCE",
    "DISCARDED": "STALE_DISCARDED_SOURCE",
    "QUARANTINED": "STALE_QUARANTINED_SOURCE",
}
_STALE_STATUSES: dict[str, str] = {
    "SUPERSEDED": "STALE_SUPERSEDED_SOURCE",
}


class LineageDomainError(ValueError):
    """Raised when a lineage node, edge, or graph violates structural invariants."""


@dataclass(frozen=True)
class LineageNode:
    """Immutable node in an analytical provenance/lineage graph."""

    node_id: str
    node_type: str
    version: int = 1
    status: str = "ACTIVE"
    origin: str = "OFFICIAL"
    source_ref: str = ""
    classification_rank: int = 1
    sha256_checksum: str | None = None
    superseded_by: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise LineageDomainError("node_id obrigatório.")
        if self.node_type not in LINEAGE_NODE_TYPES:
            raise LineageDomainError(f"node_type inválido: {self.node_type}.")
        if self.status not in LINEAGE_NODE_STATUSES:
            raise LineageDomainError(f"status inválido para '{self.node_id}': {self.status}.")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise LineageDomainError(f"version inválida para '{self.node_id}': {self.version}.")
        if (
            isinstance(self.classification_rank, bool)
            or not isinstance(self.classification_rank, int)
            or not (1 <= self.classification_rank <= 4)
        ):
            raise LineageDomainError(f"classification_rank inválido para '{self.node_id}'.")
        if not isinstance(self.origin, str) or not self.origin.strip():
            raise LineageDomainError(f"origin obrigatório para '{self.node_id}'.")
        if self.sha256_checksum is not None and not _SHA256_RE.match(self.sha256_checksum):
            raise LineageDomainError(f"sha256_checksum inválido para '{self.node_id}'.")


@dataclass(frozen=True)
class LineageEdge:
    """Directed edge pointing from upstream dependency (parent_id) to downstream item (child_id)."""

    parent_id: str
    child_id: str
    relation: str = "DERIVED_FROM"
    recorded_version: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.parent_id, str) or not self.parent_id.strip():
            raise LineageDomainError("parent_id obrigatório.")
        if not isinstance(self.child_id, str) or not self.child_id.strip():
            raise LineageDomainError("child_id obrigatório.")
        if self.parent_id.strip() == self.child_id.strip():
            raise LineageDomainError(f"Auto-ciclo proibido na linhagem: '{self.parent_id}'.")
        if self.relation not in LINEAGE_RELATIONS:
            raise LineageDomainError(f"relation inválida: {self.relation}.")
        if self.recorded_version is not None:
            if (
                isinstance(self.recorded_version, bool)
                or not isinstance(self.recorded_version, int)
                or self.recorded_version < 1
            ):
                raise LineageDomainError("recorded_version deve ser inteiro >= 1.")


@dataclass(frozen=True)
class StalenessFinding:
    """Explains a specific staleness, revocation, version drift, or provenance defect."""

    code: str
    severity: str
    culprit_node_id: str
    detail: str
    path: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "culpritNodeId": self.culprit_node_id,
            "detail": self.detail,
            "path": list(self.path),
        }


@dataclass(frozen=True)
class LineageChainReport:
    """Complete deterministic provenance and staleness report for a target node."""

    target_id: str
    integrity_status: str
    is_stale: bool
    effective_classification_rank: int
    upstream_ids: tuple[str, ...]
    max_depth: int
    origins: tuple[str, ...]
    source_refs: tuple[str, ...]
    findings: tuple[StalenessFinding, ...]
    digest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "targetId": self.target_id,
            "integrityStatus": self.integrity_status,
            "isStale": self.is_stale,
            "effectiveClassificationRank": self.effective_classification_rank,
            "upstreamIds": list(self.upstream_ids),
            "maxDepth": self.max_depth,
            "origins": list(self.origins),
            "sourceRefs": list(self.source_refs),
            "findings": [f.to_dict() for f in self.findings],
            "digestSha256": self.digest_sha256,
        }


def validate_lineage_graph(
    nodes: Iterable[LineageNode],
    edges: Iterable[LineageEdge],
) -> tuple[dict[str, LineageNode], list[LineageEdge]]:
    """Validate unique node IDs, closed edge references, and acyclic lineage DAG."""
    node_map: dict[str, LineageNode] = {}
    for node in nodes:
        nid = node.node_id.strip()
        if nid in node_map:
            raise LineageDomainError(f"Nó de linhagem duplicado: '{nid}'.")
        node_map[nid] = node

    edge_list = list(edges)
    children_by_parent: dict[str, list[str]] = {nid: [] for nid in node_map}
    in_degree: dict[str, int] = {nid: 0 for nid in node_map}

    for edge in edge_list:
        pid = edge.parent_id.strip()
        cid = edge.child_id.strip()
        if pid not in node_map:
            raise LineageDomainError(f"Aresta referencia parent_id inexistente: '{pid}'.")
        if cid not in node_map:
            raise LineageDomainError(f"Aresta referencia child_id inexistente: '{cid}'.")
        children_by_parent[pid].append(cid)
        in_degree[cid] += 1

    # Kahn topological sort to reject any cycle deterministically.
    queue = deque(sorted(nid for nid, deg in in_degree.items() if deg == 0))
    visited = 0
    while queue:
        current = queue.popleft()
        visited += 1
        for nxt in sorted(children_by_parent[current]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if visited != len(node_map):
        raise LineageDomainError("Ciclo detectado no grafo de linhagem.")

    return node_map, edge_list


def _compute_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def trace_lineage_chain(
    target_id: str,
    nodes: Iterable[LineageNode],
    edges: Iterable[LineageEdge],
) -> LineageChainReport:
    """Trace upstream lineage for target_id and propagate staleness/revocation/classification."""
    node_map, edge_list = validate_lineage_graph(nodes, edges)
    clean_target = target_id.strip()
    if clean_target not in node_map:
        raise LineageDomainError(f"Nó alvo inexistente na linhagem: '{clean_target}'.")

    incoming_by_child: dict[str, list[LineageEdge]] = {nid: [] for nid in node_map}
    for edge in edge_list:
        incoming_by_child[edge.child_id.strip()].append(edge)
    for child_edges in incoming_by_child.values():
        child_edges.sort(key=lambda e: (e.parent_id, e.relation, e.recorded_version or 0))

    target_node = node_map[clean_target]
    target_is_synthetic = target_node.origin.strip().upper() in SYNTHETIC_ORIGINS

    # Traverse all upstream paths deterministically using DFS with memoized best depth.
    upstream_set: set[str] = set()
    max_depth = 0
    findings_by_key: dict[tuple[str, str, tuple[str, ...]], StalenessFinding] = {}

    def _add_finding(code: str, severity: str, culprit_id: str, detail: str, path: tuple[str, ...]) -> None:
        key = (code, culprit_id, path)
        if key not in findings_by_key:
            findings_by_key[key] = StalenessFinding(
                code=code,
                severity=severity,
                culprit_node_id=culprit_id,
                detail=detail,
                path=path,
            )

    def _evaluate_node(node: LineageNode, path: tuple[str, ...]) -> None:
        if node.status in _COMPROMISED_STATUSES:
            _add_finding(
                _COMPROMISED_STATUSES[node.status],
                "COMPROMISED",
                node.node_id,
                f"Nó '{node.node_id}' em estado {node.status}.",
                path,
            )
        elif node.status in _STALE_STATUSES:
            replacement = f" (substituído por {node.superseded_by})" if node.superseded_by else ""
            _add_finding(
                _STALE_STATUSES[node.status],
                "STALE",
                node.node_id,
                f"Nó '{node.node_id}' está obsoleto (SUPERSEDED){replacement}.",
                path,
            )
        if node.node_type in {"SOURCE_RECORD", "DOCUMENT"} and not node.source_ref.strip():
            _add_finding(
                "MISSING_PROVENANCE",
                "COMPROMISED",
                node.node_id,
                f"Fonte '{node.node_id}' sem source_ref verificável.",
                path,
            )
        if not target_is_synthetic and node.origin.strip().upper() in SYNTHETIC_ORIGINS:
            _add_finding(
                "SYNTHETIC_CONTAMINATION",
                "COMPROMISED",
                node.node_id,
                f"Conclusão não-sintética depende de nó {node.origin} ('{node.node_id}').",
                path,
            )

    _evaluate_node(target_node, (clean_target,))

    stack: list[tuple[str, tuple[str, ...]]] = [(clean_target, (clean_target,))]
    while stack:
        current_id, path = stack.pop()
        for edge in incoming_by_child[current_id]:
            parent_id = edge.parent_id.strip()
            parent = node_map[parent_id]
            next_path = path + (parent_id,)
            upstream_set.add(parent_id)
            depth = len(next_path) - 1
            if depth > max_depth:
                max_depth = depth

            if edge.recorded_version is not None and edge.recorded_version < parent.version:
                _add_finding(
                    "STALE_VERSION_DRIFT",
                    "STALE",
                    parent_id,
                    (
                        f"Derivação de '{current_id}' usou v{edge.recorded_version} de '{parent_id}', "
                        f"mas a versão vigente é v{parent.version}."
                    ),
                    next_path,
                )

            _evaluate_node(parent, next_path)
            stack.append((parent_id, next_path))

    upstream_ids = tuple(sorted(upstream_set))
    involved_nodes = [target_node] + [node_map[uid] for uid in upstream_ids]
    effective_rank = max(n.classification_rank for n in involved_nodes)
    origins = tuple(sorted({n.origin.strip().upper() for n in involved_nodes}))
    source_refs = tuple(sorted({n.source_ref.strip() for n in involved_nodes if n.source_ref.strip()}))

    severity_order = {"COMPROMISED": 0, "STALE": 1}
    findings = tuple(
        sorted(
            findings_by_key.values(),
            key=lambda f: (severity_order.get(f.severity, 99), f.code, f.culprit_node_id, f.path),
        )
    )
    if any(f.severity == "COMPROMISED" for f in findings):
        integrity_status = "COMPROMISED"
    elif any(f.severity == "STALE" for f in findings):
        integrity_status = "STALE"
    else:
        integrity_status = "CURRENT"

    digest_payload = {
        "targetId": clean_target,
        "integrityStatus": integrity_status,
        "effectiveClassificationRank": effective_rank,
        "upstreamIds": list(upstream_ids),
        "maxDepth": max_depth,
        "origins": list(origins),
        "sourceRefs": list(source_refs),
        "findings": [f.to_dict() for f in findings],
    }
    return LineageChainReport(
        target_id=clean_target,
        integrity_status=integrity_status,
        is_stale=integrity_status != "CURRENT",
        effective_classification_rank=effective_rank,
        upstream_ids=upstream_ids,
        max_depth=max_depth,
        origins=origins,
        source_refs=source_refs,
        findings=findings,
        digest_sha256=_compute_digest(digest_payload),
    )


def find_impacted_conclusions(
    changed_node_id: str,
    nodes: Iterable[LineageNode],
    edges: Iterable[LineageEdge],
) -> tuple[str, ...]:
    """Return all downstream ASSERTION/CONCLUSION IDs impacted by a change to changed_node_id."""
    node_map, edge_list = validate_lineage_graph(nodes, edges)
    clean_id = changed_node_id.strip()
    if clean_id not in node_map:
        raise LineageDomainError(f"Nó inexistente na linhagem: '{clean_id}'.")

    children_by_parent: dict[str, list[str]] = {nid: [] for nid in node_map}
    for edge in edge_list:
        children_by_parent[edge.parent_id.strip()].append(edge.child_id.strip())

    visited: set[str] = set()
    impacted: set[str] = set()
    queue: deque[str] = deque([clean_id])
    while queue:
        current = queue.popleft()
        for child_id in sorted(children_by_parent[current]):
            if child_id in visited:
                continue
            visited.add(child_id)
            if node_map[child_id].node_type in {"ASSERTION", "CONCLUSION"}:
                impacted.add(child_id)
            queue.append(child_id)

    return tuple(sorted(impacted))

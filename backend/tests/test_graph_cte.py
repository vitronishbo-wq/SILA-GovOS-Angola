"""Offline unit & security regression tests for TD-09.L1 graph domain and PG16 recursive CTE adapter."""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.authz_abac import (  # noqa: E402
    CLEARANCE_PUBLICO,
    CLEARANCE_RESERVADO,
    CLEARANCE_SECRETO,
    CompartmentGrant,
    SubjectClaims,
)
from app.dossiers import (  # noqa: E402
    DossierRecord,
    EvidenceBucket,
    GraphEdge,
    GraphNode,
    ValidationState,
    build_dossier_artifact,
)
from app.graph import (  # noqa: E402
    GRAPH_DIALECT_UNSUPPORTED,
    GRAPH_QUERY_UNAVAILABLE,
    GraphAccessDeniedError,
    GraphDialectUnsupportedError,
    GraphQueryUnavailableError,
    GraphValidationError,
    compute_degree_centrality,
    compute_neighborhood_bfs,
    compute_shortest_authorized_path,
    filter_authorized_subgraph,
    validate_traversal_query,
)
from app.pep import PolicyAuditError, PolicyDeniedError  # noqa: E402

GRAPH_DOMAIN_PATH = ROOT / "backend" / "app" / "graph" / "domain.py"
GRAPH_ADAPTER_PATH = ROOT / "backend" / "app" / "graph" / "pg_cte_adapter.py"
VERIFY_SCRIPT_PATH = ROOT / "scripts" / "verify_graph_cte_pg16.sh"


class _FakeSQLAlchemyError(Exception):
    pass


class _FakeText:
    def __init__(self, sql: str) -> None:
        self.text = sql


class _FakeRow:
    def __init__(self, data: dict) -> None:
        self._mapping = data


class _FakeResult:
    def __init__(self, rows: list[_FakeRow]) -> None:
        self._rows = rows

    def fetchone(self) -> _FakeRow | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[_FakeRow]:
        return list(self._rows)


class _FakeDialect:
    def __init__(self, name: str) -> None:
        self.name = name


class _FakeBind:
    def __init__(self, dialect_name: str) -> None:
        self.dialect = _FakeDialect(dialect_name)


class _FakeSession:
    def __init__(
        self,
        *,
        dialect_name: str = "postgresql",
        policy_row: dict | None = None,
        query_rows: list[dict] | None = None,
        execute_error: Exception | None = None,
    ) -> None:
        self._dialect_name = dialect_name
        self._policy_row = policy_row
        self._query_rows = query_rows or []
        self._execute_error = execute_error
        self.calls: list[tuple[str, dict]] = []
        self.rollback_count = 0

    def get_bind(self) -> _FakeBind:
        return _FakeBind(self._dialect_name)

    def execute(self, statement: _FakeText, params: dict) -> _FakeResult:
        self.calls.append((statement.text, dict(params)))
        if self._execute_error is not None:
            raise self._execute_error
        if "FROM dossiers d" in statement.text and "required_compartments" in statement.text:
            return _FakeResult([_FakeRow(self._policy_row)] if self._policy_row is not None else [])
        return _FakeResult([_FakeRow(r) for r in self._query_rows])

    def rollback(self) -> None:
        self.rollback_count += 1


def _load_pg_cte_module_with_stub():
    inserted: dict[str, types.ModuleType | None] = {}
    if importlib.util.find_spec("sqlalchemy") is None:
        sa_mod = types.ModuleType("sqlalchemy")
        sa_mod.text = _FakeText  # type: ignore[attr-defined]
        exc_mod = types.ModuleType("sqlalchemy.exc")
        exc_mod.SQLAlchemyError = _FakeSQLAlchemyError  # type: ignore[attr-defined]
        orm_mod = types.ModuleType("sqlalchemy.orm")
        orm_mod.Session = object  # type: ignore[attr-defined]
        for name, mod in (
            ("sqlalchemy", sa_mod),
            ("sqlalchemy.exc", exc_mod),
            ("sqlalchemy.orm", orm_mod),
        ):
            inserted[name] = sys.modules.get(name)
            sys.modules[name] = mod

    sys.modules.pop("app.graph.pg_cte_adapter", None)
    try:
        from app.graph import pg_cte_adapter as mod
        return mod
    finally:
        for name, old in inserted.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old


def _sample_record() -> DossierRecord:
    """Build a graph where A(PUBLICO) --bridge S(SECRETO)--> B(PUBLICO) and A --C(PUBLICO)--> D(PUBLICO)."""
    art_pub = build_dossier_artifact(
        artifact_id="art-pub",
        source="registo-oficial",
        artifact_type="documento",
        bucket=EvidenceBucket.METADATA,
        classification_level=CLEARANCE_PUBLICO,
        provenance_date="2026-12-20T10:00:00Z",
        validation_state=ValidationState.UNVERIFIED,
        correlation_id="corr-g1",
        server_is_synthetic=True,
        summary="Evidência pública.",
    )
    art_sec = build_dossier_artifact(
        artifact_id="art-sec",
        source="fonte-reservada",
        artifact_type="relatorio",
        bucket=EvidenceBucket.METADATA,
        classification_level=CLEARANCE_SECRETO,
        provenance_date="2026-12-21T10:00:00Z",
        validation_state=ValidationState.UNVERIFIED,
        correlation_id="corr-g1",
        server_is_synthetic=True,
        summary="Evidência secreta.",
    )
    nodes = (
        GraphNode("n-a", "Alfa", "entidade", "src", CLEARANCE_PUBLICO, None, ValidationState.UNVERIFIED, "corr-g1", True, ("art-pub",)),
        GraphNode("n-b", "Beta", "entidade", "src", CLEARANCE_PUBLICO, None, ValidationState.UNVERIFIED, "corr-g1", True, ("art-pub",)),
        GraphNode("n-c", "Gama", "documento", "src", CLEARANCE_PUBLICO, None, ValidationState.VERIFIED, "corr-g1", True, ("art-pub",)),
        GraphNode("n-d", "Delta", "infraestrutura", "src", CLEARANCE_PUBLICO, None, ValidationState.DISPUTED, "corr-g1", True, ("art-pub",)),
        GraphNode("n-s", "NoSecreto", "entidade", "sec-src", CLEARANCE_SECRETO, None, ValidationState.VERIFIED, "corr-g1", True, ("art-sec",)),
    )
    edges = (
        GraphEdge("e-a-s", "n-a", "n-s", "vinculo_societario", "Registo", "art-pub", "src", CLEARANCE_PUBLICO, ValidationState.UNVERIFIED, True),
        GraphEdge("e-s-b", "n-s", "n-b", "vinculo_societario", "Registo", "art-pub", "src", CLEARANCE_PUBLICO, ValidationState.UNVERIFIED, True),
        GraphEdge("e-a-b-sec-ev", "n-a", "n-b", "referenciado_em", "Relatório secreto", "art-sec", "sec-src", CLEARANCE_PUBLICO, ValidationState.UNVERIFIED, True),
        GraphEdge("e-a-c", "n-a", "n-c", "referenciado_em", "Ofício", "art-pub", "src", CLEARANCE_PUBLICO, ValidationState.VERIFIED, True),
        GraphEdge("e-c-d", "n-c", "n-d", "opera_em", "Nota", "art-pub", "src", CLEARANCE_PUBLICO, ValidationState.DISPUTED, True),
    )
    return DossierRecord(
        dossier_id="dos-graph-01",
        title="Dossier de Teste de Grafo",
        classification_level=CLEARANCE_PUBLICO,
        validation_state=ValidationState.UNVERIFIED,
        correlation_id="corr-g1",
        is_synthetic=True,
        artifacts=(art_pub, art_sec),
        graph_nodes=nodes,
        graph_edges=edges,
        timeline_events=(),
    )


def _subject(
    *,
    role_id: str = "analyst",
    rank: int = CLEARANCE_PUBLICO,
    compartments: tuple[CompartmentGrant, ...] = (),
    active: bool = True,
    claims_valid: bool = True,
) -> SubjectClaims:
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    return SubjectClaims(
        user_id="user-1",
        role_id=role_id,
        clearance_rank=rank,
        compartments=compartments,
        active=active,
        is_technical_admin=role_id == "administrator",
        token_expires_at_utc=expires,
        claims_valid=claims_valid,
    )


class TestGraphDomainAndZeroLeak(unittest.TestCase):
    def test_domain_is_pure_stdlib_and_zero_runtime_asserts(self) -> None:
        source = GRAPH_DOMAIN_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.Assert, "No runtime assert allowed in backend/app/graph/domain.py")
            if isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn("sqlalchemy", node.module)
                self.assertNotIn("fastapi", node.module)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn("sqlalchemy", alias.name)
                    self.assertNotIn("fastapi", alias.name)

    def test_validate_traversal_query_rejects_inferred_relations_and_bounds(self) -> None:
        q = validate_traversal_query(
            dossier_id="dos-1",
            seed_node_id="n-a",
            target_node_id="n-d",
            requested_max_clearance_rank="RESERVADO",
            max_depth=4,
            max_nodes=50,
            relation_types=["Referenciado Em", "opera-em"],
            is_synthetic=True,
        )
        self.assertEqual(q.requested_max_clearance_rank, CLEARANCE_RESERVADO)
        self.assertEqual(q.relation_types, ("opera_em", "referenciado_em"))

        with self.assertRaises(GraphValidationError):
            validate_traversal_query(dossier_id="dos-1", seed_node_id="n-a", relation_types=["coincidencia"])
        with self.assertRaises(GraphValidationError):
            validate_traversal_query(dossier_id="dos-1", seed_node_id="n-a", max_depth=7)
        with self.assertRaises(GraphValidationError):
            validate_traversal_query(dossier_id="dos-1", seed_node_id="n-a", max_nodes=201)
        with self.assertRaises(GraphValidationError):
            validate_traversal_query(dossier_id="dos-1", seed_node_id="n-a; DROP TABLE dossiers")
        with self.assertRaises(GraphValidationError):
            validate_traversal_query(dossier_id="dos-1", seed_node_id="n-a", max_depth=True)  # type: ignore[arg-type]

    def test_zero_topology_leak_across_clearance_and_secret_evidence(self) -> None:
        rec = _sample_record()
        # At PUBLICO, neither n-s nor edges through n-s nor edge backed by art-sec exist.
        pub_nodes, pub_edges = filter_authorized_subgraph(rec, effective_clearance_rank=CLEARANCE_PUBLICO)
        self.assertNotIn("n-s", pub_nodes)
        self.assertEqual({e.edge_id for e in pub_edges}, {"e-a-c", "e-c-d"})

        q_path = validate_traversal_query(
            dossier_id=rec.dossier_id,
            seed_node_id="n-a",
            target_node_id="n-b",
            requested_max_clearance_rank=CLEARANCE_PUBLICO,
            is_synthetic=True,
        )
        pub_path = compute_shortest_authorized_path(rec, q_path, effective_clearance_rank=CLEARANCE_PUBLICO)
        self.assertFalse(pub_path.found)
        self.assertEqual(pub_path.node_ids, ())
        self.assertIsNone(pub_path.hops)

        # Degree centrality for n-a at PUBLICO must be 1 (only e-a-c), NOT 3.
        pub_deg = {c.node_id: c for c in compute_degree_centrality(rec, effective_clearance_rank=CLEARANCE_PUBLICO)}
        self.assertNotIn("n-s", pub_deg)
        self.assertEqual(pub_deg["n-a"].total_degree, 1)

        # Seed targeting a secret node returns identical empty neighborhood as an absent node.
        q_sec_seed = validate_traversal_query(
            dossier_id=rec.dossier_id,
            seed_node_id="n-s",
            is_synthetic=True,
        )
        q_missing_seed = validate_traversal_query(
            dossier_id=rec.dossier_id,
            seed_node_id="n-nonexistent",
            is_synthetic=True,
        )
        r_sec = compute_neighborhood_bfs(rec, q_sec_seed, effective_clearance_rank=CLEARANCE_PUBLICO)
        r_miss = compute_neighborhood_bfs(rec, q_missing_seed, effective_clearance_rank=CLEARANCE_PUBLICO)
        self.assertEqual(r_sec.nodes, r_miss.nodes)
        self.assertEqual(r_sec.edges, r_miss.edges)
        self.assertEqual(r_sec.distances, r_miss.distances)

        # At SECRETO, the authorized shortest path A->B is direct via e-a-b-sec-ev (1 hop).
        sec_path = compute_shortest_authorized_path(rec, q_path, effective_clearance_rank=CLEARANCE_SECRETO)
        self.assertTrue(sec_path.found)
        self.assertEqual(sec_path.edge_ids, ("e-a-b-sec-ev",))
        self.assertEqual(sec_path.hops, 1)

    def test_neighborhood_respects_max_depth_and_truncation(self) -> None:
        rec = _sample_record()
        q1 = validate_traversal_query(dossier_id=rec.dossier_id, seed_node_id="n-a", max_depth=1, is_synthetic=True)
        r1 = compute_neighborhood_bfs(rec, q1, effective_clearance_rank=CLEARANCE_PUBLICO)
        self.assertEqual({n.node_id for n in r1.nodes}, {"n-a", "n-c"})

        q2 = validate_traversal_query(dossier_id=rec.dossier_id, seed_node_id="n-a", max_depth=2, is_synthetic=True)
        r2 = compute_neighborhood_bfs(rec, q2, effective_clearance_rank=CLEARANCE_PUBLICO)
        self.assertEqual({n.node_id for n in r2.nodes}, {"n-a", "n-c", "n-d"})
        self.assertEqual(r2.distances["n-d"], 2)


class TestPgGraphCteAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_pg_cte_module_with_stub()
        self.events: list[tuple[str, str, str, str, str]] = []

    def _audit(self, event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
        self.events.append((event, actor, outcome, ip, detail))

    def test_sql_templates_are_parameterized_and_use_cast(self) -> None:
        for sql in (
            self.mod.NEIGHBORHOOD_RECURSIVE_CTE_SQL,
            self.mod.SHORTEST_PATH_RECURSIVE_CTE_SQL,
            self.mod.DEGREE_CENTRALITY_CTE_SQL,
        ):
            self.assertNotIn(":relation_types::text[]", sql)
            self.assertNotIn(":node_types::text[]", sql)
            self.assertNotIn(":validation_states::text[]", sql)
            self.assertIn("classification_rank <= :max_clearance_rank", sql)
            self.assertIn("is_synthetic = :is_synthetic", sql)
            self.assertIn("dossier_artifacts ea", sql)

    def test_rejects_non_postgresql_dialect(self) -> None:
        adapter = self.mod.PgGraphCteAdapter(clearance_provider_configured=False)
        session = _FakeSession(dialect_name="sqlite")
        query = validate_traversal_query(dossier_id="dos-1", seed_node_id="n-a", is_synthetic=True)
        with self.assertRaises(GraphDialectUnsupportedError) as ctx:
            adapter.query_neighborhood(
                session,
                query,
                subject=_subject(),
                actor="analista",
                ip="127.0.0.1",
                audit_writer=self._audit,
            )
        self.assertEqual(ctx.exception.code, GRAPH_DIALECT_UNSUPPORTED)

    def test_enforces_pep_compartments_and_blocks_clearance_escalation(self) -> None:
        adapter = self.mod.PgGraphCteAdapter(clearance_provider_configured=True)
        policy_row = {
            "dossier_id": "dos-sec",
            "classification_rank": CLEARANCE_SECRETO,
            "is_synthetic": False,
            "correlation_id": "corr-sec",
            "required_compartments": ["OP_ALPHA"],
        }
        session = _FakeSession(policy_row=policy_row)
        query = validate_traversal_query(
            dossier_id="dos-sec",
            seed_node_id="n-a",
            target_node_id="n-b",
            requested_max_clearance_rank=CLEARANCE_SECRETO,
            is_synthetic=False,
        )

        # Missing compartment -> PEP denies before running CTE SQL.
        with self.assertRaises(PolicyDeniedError):
            adapter.query_shortest_path(
                session,
                query,
                subject=_subject(rank=CLEARANCE_SECRETO, compartments=()),
                actor="analista",
                ip="127.0.0.1",
                audit_writer=self._audit,
            )
        self.assertEqual(len(session.calls), 1)  # Only policy lookup ran.

        # Unconfigured provider caps effective ceiling to PUBLICO even for SECRETO subject.
        unconfigured = self.mod.PgGraphCteAdapter(clearance_provider_configured=False)
        pub_session = _FakeSession(
            policy_row={
                "dossier_id": "dos-pub",
                "classification_rank": CLEARANCE_PUBLICO,
                "is_synthetic": False,
                "correlation_id": "corr-pub",
                "required_compartments": [],
            }
        )
        esc_query = validate_traversal_query(
            dossier_id="dos-pub",
            seed_node_id="n-a",
            requested_max_clearance_rank=CLEARANCE_RESERVADO,
            is_synthetic=False,
        )
        with self.assertRaises(GraphAccessDeniedError) as ctx:
            unconfigured.query_neighborhood(
                pub_session,
                esc_query,
                subject=_subject(rank=CLEARANCE_SECRETO),
                actor="analista",
                ip="127.0.0.1",
                audit_writer=self._audit,
            )
        self.assertEqual(ctx.exception.reason_code, "DENY_CLEARANCE_ESCALATION_ATTEMPT")
        self.assertEqual(len(pub_session.calls), 1)

    def test_audit_failure_and_sql_error_fail_closed(self) -> None:
        adapter = self.mod.PgGraphCteAdapter(clearance_provider_configured=False)
        policy_row = {
            "dossier_id": "dos-pub",
            "classification_rank": CLEARANCE_PUBLICO,
            "is_synthetic": True,
            "correlation_id": "corr-pub",
            "required_compartments": [],
        }

        def failing_audit(*_args: str) -> None:
            raise RuntimeError("AUDIT_DOWN")

        session = _FakeSession(policy_row=policy_row)
        q = validate_traversal_query(dossier_id="dos-pub", seed_node_id="n-a", is_synthetic=True)
        with self.assertRaises(PolicyAuditError):
            adapter.query_degree_centrality(
                session,
                q,
                subject=_subject(rank=CLEARANCE_PUBLICO),
                actor="analista",
                ip="127.0.0.1",
                audit_writer=failing_audit,
            )

        err_session = _FakeSession(policy_row=policy_row, execute_error=_FakeSQLAlchemyError("DB_FAIL"))
        with self.assertRaises(GraphQueryUnavailableError) as ctx:
            adapter.query_neighborhood(
                err_session,
                q,
                subject=_subject(rank=CLEARANCE_PUBLICO),
                actor="analista",
                ip="127.0.0.1",
                audit_writer=self._audit,
            )
        self.assertEqual(ctx.exception.code, GRAPH_QUERY_UNAVAILABLE)
        self.assertEqual(err_session.rollback_count, 1)

    def test_authorized_cte_execution_passes_bound_params(self) -> None:
        now = datetime.now(timezone.utc)
        grant = CompartmentGrant(
            compartment_code="OP_ALPHA",
            granted_by_user_id="chefe.seg",
            granted_at_utc=now - timedelta(hours=1),
            expires_at_utc=now + timedelta(hours=2),
            revoked_at_utc=None,
        )
        adapter = self.mod.PgGraphCteAdapter(clearance_provider_configured=True)
        session = _FakeSession(
            policy_row={
                "dossier_id": "dos-sec",
                "classification_rank": CLEARANCE_SECRETO,
                "is_synthetic": False,
                "correlation_id": "corr-sec",
                "required_compartments": ["OP_ALPHA"],
            },
            query_rows=[{"node_path": ["n-a", "n-b"], "edge_path": ["e-1"], "depth": 1}],
        )
        q = validate_traversal_query(
            dossier_id="dos-sec",
            seed_node_id="n-a",
            target_node_id="n-b",
            requested_max_clearance_rank=CLEARANCE_SECRETO,
            is_synthetic=False,
        )
        result = adapter.query_shortest_path(
            session,
            q,
            subject=_subject(rank=CLEARANCE_SECRETO, compartments=(grant,)),
            actor="analista",
            ip="127.0.0.1",
            audit_writer=self._audit,
        )
        self.assertTrue(result.found)
        self.assertEqual(result.node_ids, ("n-a", "n-b"))
        self.assertEqual(result.edge_ids, ("e-1",))
        self.assertEqual(result.hops, 1)
        self.assertEqual(len(session.calls), 2)
        self.assertEqual(session.calls[1][1]["max_clearance_rank"], CLEARANCE_SECRETO)
        self.assertEqual(session.calls[1][1]["is_synthetic"], False)
        self.assertTrue(VERIFY_SCRIPT_PATH.exists())


if __name__ == "__main__":
    unittest.main()

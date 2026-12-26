"""Phase 5.3 tests: Pure Ports, ORM Contract Alignment, Transactional Repository & Audit Rollback.

Offline suite runs without SQLAlchemy/PostgreSQL installed via stateful in-memory
fake session + fake ORM models mirroring the exact PK/FK/snapshot semantics.
Live PostgreSQL 16 test case skips cleanly when PG16/SQLAlchemy are absent.
"""
from __future__ import annotations

import ast
import copy
import os
import re
import sys
import types
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.dossiers import EvidenceBucket, ValidationState  # noqa: E402
from app.dossiers_triage_ports import (  # noqa: E402
    AUDIT_LOG_FAILED_CODE,
    DISCARDED_RETENTION_POLICY_REASON,
    DOSSIER_TRIAGE_PAGE_DEFAULT,
    DOSSIER_TRIAGE_PAGE_MAX,
    AuditEntry,
    CrossDossierReferenceError,
    DossierArtifactCreateInput,
    DossierCompartmentAssignInput,
    DossierCreateInput,
    DossierEdgeCreateInput,
    DossierNodeCreateInput,
    DossierRepositoryPort,
    DossierTemporalEventCreateInput,
    DossierTriageAuditError,
    DossierTriageConflictError,
    DossierTriageNotFoundError,
    DossierTriageValidationError,
    DossierUpdateInput,
    SyntheticIsolationError,
    TriageDiscardInput,
    TriageItemCreateInput,
    TriagePromoteInput,
    TriageRepositoryPort,
    TriageStatus,
    build_discarded_payload_envelope,
    compute_canonical_payload_sha256,
    validate_classification_rank,
    validate_compartment_code,
    validate_discarded_payload_envelope,
    validate_pagination,
    validate_relation_type,
    validate_sha256_hex,
    validate_utc_datetime,
)
from app.dossiers_triage_repository import SqlAlchemyDossierTriageRepository  # noqa: E402


# ---------------------------------------------------------------------------
# Stateful transactional fake ORM & session (for offline unit verification)
# ---------------------------------------------------------------------------


class _FakeRow:
    def __init__(self, table: str, pk_fields: tuple[str, ...], **kwargs: Any) -> None:
        self._table = table
        self._pk_fields = pk_fields
        self.__dict__.update(kwargs)

    def pk(self) -> Any:
        if len(self._pk_fields) == 1:
            return getattr(self, self._pk_fields[0])
        return tuple(getattr(self, f) for f in self._pk_fields)


def _make_fake_model(table: str, pk_fields: tuple[str, ...]) -> type[_FakeRow]:
    class _Model(_FakeRow):
        __tablename__ = table

        def __init__(self, **kwargs: Any) -> None:
            super().__init__(table, pk_fields, **kwargs)

    _Model.__name__ = f"Fake_{table}"
    return _Model


class _FakeAuditEvent(_FakeRow):
    __tablename__ = "audit_events"

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("id", uuid.uuid4())
        super().__init__("audit_events", ("id",), **kwargs)


class _FakeSession:
    """In-memory transactional store supporting flush/commit/rollback snapshot isolation."""

    def __init__(
        self,
        *,
        fail_on_audit_add: bool = False,
        fail_on_commit: bool = False,
    ) -> None:
        self.fail_on_audit_add = fail_on_audit_add
        self.fail_on_commit = fail_on_commit
        self._committed: dict[str, dict[Any, Any]] = {}
        self._working: dict[str, dict[Any, Any]] = {}
        self._pending: list[Any] = []
        self.flush_count = 0
        self.commit_count = 0
        self.rollback_count = 0
        self.audit_rows_committed: list[_FakeAuditEvent] = []

    def _active_map(self, table: str) -> dict[Any, Any]:
        if table not in self._working:
            base = self._committed.get(table, {})
            self._working[table] = {k: copy.deepcopy(v) for k, v in base.items()}
        return self._working[table]

    def add(self, obj: Any) -> None:
        if self.fail_on_audit_add and obj.__tablename__ == "audit_events":
            raise RuntimeError("audit INSERT denied")
        self._pending.append(obj)
        tbl = obj.__tablename__
        self._active_map(tbl)[obj.pk()] = obj

    def get(self, model_cls: Any, ident: Any) -> Any:
        tbl = model_cls.__tablename__
        return self._active_map(tbl).get(ident)

    def flush(self) -> None:
        self.flush_count += 1

    def commit(self) -> None:
        if self.fail_on_commit:
            raise RuntimeError("commit failed on audit_events")
        self.commit_count += 1
        for tbl, rows in self._working.items():
            self._committed[tbl] = {k: copy.deepcopy(v) for k, v in rows.items()}
            if tbl == "audit_events":
                self.audit_rows_committed = list(self._committed[tbl].values())
        self._working.clear()
        self._pending.clear()

    def rollback(self) -> None:
        self.rollback_count += 1
        self._working.clear()
        self._pending.clear()

    def count_committed(self, table: str) -> int:
        return len(self._committed.get(table, {}))

    def committed_row(self, table: str, ident: Any) -> Any:
        return self._committed.get(table, {}).get(ident)


def _install_fake_models() -> tuple[Any, dict[str, Any]]:
    prev = sys.modules.get("app.models")
    mod = types.ModuleType("app.models")
    cls_map = {
        "AuditEvent": _FakeAuditEvent,
        "Dossier": _make_fake_model("dossiers", ("dossier_id",)),
        "TriageItem": _make_fake_model("triage_items", ("item_id",)),
        "DossierArtifactModel": _make_fake_model("dossier_artifacts", ("artifact_id",)),
        "DossierNode": _make_fake_model("dossier_nodes", ("node_id",)),
        "DossierNodeArtifact": _make_fake_model("dossier_node_artifacts", ("node_id", "artifact_id")),
        "DossierEdge": _make_fake_model("dossier_edges", ("edge_id",)),
        "DossierTemporalEvent": _make_fake_model("dossier_temporal_events", ("event_id",)),
        "DossierRequiredCompartment": _make_fake_model(
            "dossier_required_compartments", ("dossier_id", "compartment_code")
        ),
    }
    for name, cls in cls_map.items():
        setattr(mod, name, cls)
    sys.modules["app.models"] = mod
    return prev, cls_map


def _restore_module(name: str, prev: Any) -> None:
    if prev is None:
        sys.modules.pop(name, None)
    else:
        sys.modules[name] = prev


class _AdvancingClock:
    def __init__(self, start: datetime | None = None) -> None:
        self._now = start or datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        val = self._now
        self._now = self._now + timedelta(seconds=1)
        return val


class Phase53DomainIsolationAndOrmTests(unittest.TestCase):
    def test_ports_module_imports_stdlib_and_pure_domain_only(self) -> None:
        ports_path = ROOT / "backend" / "app" / "dossiers_triage_ports.py"
        tree = ast.parse(ports_path.read_text(encoding="utf-8"), filename=str(ports_path))
        forbidden_prefixes = ("sqlalchemy", "fastapi", "psycopg", "firebase", "urllib", "http", "socket")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for bad in forbidden_prefixes:
                        self.assertFalse(
                            alias.name == bad or alias.name.startswith(bad + "."),
                            f"Forbidden import in ports module: {alias.name}",
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                for bad in forbidden_prefixes:
                    self.assertFalse(
                        node.module == bad or node.module.startswith(bad + "."),
                        f"Forbidden from-import in ports module: {node.module}",
                    )

    def test_models_py_0005_contract_matches_candidate_migration(self) -> None:
        models_src = (ROOT / "backend" / "app" / "models.py").read_text(encoding="utf-8")
        mig_src = (
            ROOT / "backend" / "alembic" / "versions_candidate" / "0005_dossiers_triage.py"
        ).read_text(encoding="utf-8")

        expected_tables = [
            "dossiers",
            "triage_items",
            "dossier_artifacts",
            "dossier_nodes",
            "dossier_node_artifacts",
            "dossier_edges",
            "dossier_temporal_events",
            "dossier_required_compartments",
        ]
        # Extract section of models.py dedicated to 0005
        section = models_src.split("# Candidate schema 0005_dossiers_triage", 1)[1]
        code_only = "\n".join(
            line for line in section.splitlines() if not line.lstrip().startswith("#")
        )
        code_upper = code_only.upper()
        model_tables = re.findall(r'__tablename__\s*=\s*"([^"]+)"', code_only)
        self.assertEqual(model_tables, expected_tables)
        self.assertFalse("CASCADE" in code_upper, "Forbidden CASCADE found in 0005 ORM models")
        self.assertFalse("ARRAY(" in code_upper, "Forbidden ARRAY( found in 0005 ORM models")
        self.assertFalse("TEXT[]" in code_upper, "Forbidden TEXT[] found in 0005 ORM models")
        self.assertFalse("MUITO_SECRETO" in code_upper, "Forbidden MUITO_SECRETO found in 0005 ORM models")
        self.assertEqual(code_only.count('ondelete="RESTRICT"'), 17)

        expected_indexes = re.findall(r"CREATE INDEX IF NOT EXISTS\s+(\w+)", mig_src)
        self.assertEqual(len(expected_indexes), 10)
        for idx in expected_indexes:
            self.assertIn(f'Index("{idx}"', section, f"Missing ORM index: {idx}")

        expected_uniques = [
            "uq_dossiers_id_synthetic",
            "uq_dossier_artifacts_id_dossier_synthetic",
            "uq_dossier_nodes_id_dossier_synthetic",
        ]
        for uq in expected_uniques:
            self.assertIn(f'name="{uq}"', section, f"Missing ORM unique constraint: {uq}")

        self.assertEqual(DOSSIER_TRIAGE_PAGE_DEFAULT, 25)
        self.assertEqual(DOSSIER_TRIAGE_PAGE_MAX, 100)


class Phase53ValidatorsTests(unittest.TestCase):
    def test_classification_rank_strict(self) -> None:
        self.assertEqual(validate_classification_rank(1), 1)
        self.assertEqual(validate_classification_rank(4), 4)
        self.assertEqual(validate_classification_rank("ULTRASSECRETO"), 4)
        for bad in (0, 5, True, False, "MUITO_SECRETO", "", None):
            with self.assertRaises(DossierTriageValidationError, msg=f"Should reject {bad!r}"):
                validate_classification_rank(bad)

    def test_pagination_strict_25_100(self) -> None:
        self.assertEqual(validate_pagination().limit, 25)
        self.assertEqual(validate_pagination(100, 0).limit, 100)
        for bad_limit, bad_offset in ((0, 0), (101, 0), (-1, 0), (True, 0), (25, -1), (25, False)):
            with self.assertRaises(DossierTriageValidationError):
                validate_pagination(bad_limit, bad_offset)

    def test_relation_type_compartment_hash_datetime_and_discarded_envelope(self) -> None:
        self.assertEqual(validate_relation_type("Documento_Vinculado"), "documento_vinculado")
        for forbidden in ("suspicion", "  Suspicion  ", "coincidencia", "rumor", "inferred_association"):
            with self.assertRaises(DossierTriageValidationError):
                validate_relation_type(forbidden)

        self.assertEqual(validate_compartment_code("op_alpha-1"), "OP_ALPHA-1")
        with self.assertRaises(DossierTriageValidationError):
            validate_compartment_code("bad code!")

        valid_sha = "a" * 64
        self.assertEqual(validate_sha256_hex(valid_sha), valid_sha)
        for bad_sha in ("A" * 64, "a" * 63, "g" * 64):
            with self.assertRaises(DossierTriageValidationError):
                validate_sha256_hex(bad_sha)

        self.assertIsNotNone(validate_utc_datetime("2026-12-26T10:00:00Z", "ts"))
        with self.assertRaises(DossierTriageValidationError):
            validate_utc_datetime(datetime(2026, 12, 26, 10, 0, 0), "ts")  # naive
        with self.assertRaises(DossierTriageValidationError):
            validate_utc_datetime(datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone(timedelta(hours=1))), "ts")

        raw = {"email_canary": "CANARY_SECRET@sinse.ao", "k": 1}
        env = build_discarded_payload_envelope(raw, redacted_at_utc="2026-12-26T10:00:00Z")
        self.assertEqual(env["redacted"], True)
        self.assertEqual(env["reason"], DISCARDED_RETENTION_POLICY_REASON)
        self.assertEqual(env["original_sha256"], compute_canonical_payload_sha256(raw))
        self.assertNotIn("CANARY_SECRET", str(env))

        for bad_env in (
            {**env, "redacted": False},
            {**env, "redacted": "true"},
            {**env, "reason": "OTHER"},
            {**env, "original_sha256": None},
            {**env, "redacted_at_utc": "   "},
            {"redacted": True, "reason": DISCARDED_RETENTION_POLICY_REASON},
        ):
            with self.assertRaises(DossierTriageValidationError):
                validate_discarded_payload_envelope(bad_env)


class Phase53RepositoryLifecycleAndTransactionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_models, _ = _install_fake_models()
        self.user_id = str(uuid.uuid4())
        self.other_user_id = str(uuid.uuid4())
        self.clock = _AdvancingClock()

    def tearDown(self) -> None:
        _restore_module("app.models", self._prev_models)

    def _repo(self, session: _FakeSession, *, audit_writer: Any = None) -> SqlAlchemyDossierTriageRepository:
        repo = SqlAlchemyDossierTriageRepository(
            session,
            audit_writer=audit_writer,
            clock=self.clock,
        )
        self.assertIsInstance(repo, DossierRepositoryPort)
        self.assertIsInstance(repo, TriageRepositoryPort)
        return repo

    def test_full_dossier_graph_temporal_triage_lifecycle(self) -> None:
        sess = _FakeSession()
        repo = self._repo(sess)

        # Create dossiers (operational + second operational + synthetic)
        d_op = repo.create_dossier(
            DossierCreateInput(
                dossier_id="DOS-OP-1",
                title="Dossier Operacional 1",
                classification_rank=2,
                validation_state=ValidationState.VERIFIED,
                correlation_id="CORR-OP-1",
                created_by_user_id=self.user_id,
                is_synthetic=False,
            ),
            actor="analista.1",
            ip_address="127.0.0.1",
        )
        self.assertEqual(d_op.classification_level, "RESERVADO")
        self.assertEqual(sess.commit_count, 1)
        self.assertEqual(len(sess.audit_rows_committed), 1)
        self.assertEqual(sess.audit_rows_committed[-1].event, "dossier.create")

        repo.create_dossier(
            DossierCreateInput(
                dossier_id="DOS-OP-2",
                title="Dossier Operacional 2",
                classification_rank=4,
                validation_state=ValidationState.UNVERIFIED,
                correlation_id="CORR-OP-2",
                created_by_user_id=self.user_id,
                is_synthetic=False,
            ),
            actor="analista.1",
        )
        repo.create_dossier(
            DossierCreateInput(
                dossier_id="DOS-SYN-1",
                title="Dossier Sintetico 1",
                classification_rank=1,
                validation_state=ValidationState.DISPUTED,
                correlation_id="CORR-SYN-1",
                created_by_user_id=self.user_id,
                is_synthetic=True,
            ),
            actor="analista.1",
        )

        # Read & update
        got = repo.get_dossier("DOS-OP-1")
        self.assertIsNotNone(got)
        assert got is not None
        self.assertEqual(got.title, "Dossier Operacional 1")

        upd = repo.update_dossier(
            "DOS-OP-1",
            DossierUpdateInput(title="Dossier Actualizado", classification_rank=3),
            actor="analista.1",
        )
        assert upd is not None
        self.assertEqual(upd.title, "Dossier Actualizado")
        self.assertEqual(upd.classification_level, "SECRETO")
        self.assertGreaterEqual(upd.updated_at_utc, upd.created_at_utc)

        # Triage enqueue, promote, discard with redaction & canary non-leakage
        raw_payload_discard = {"canary": "CANARY_PII_991122", "note": "raw"}
        item_promote = repo.enqueue_triage_item(
            TriageItemCreateInput(
                item_id="TRI-PROM-1",
                provider_id="gleif_entities",
                source_id="src-gleif",
                correlation_id="CORR-T1",
                query_hash="b" * 64,
                classification_rank=2,
                payload_json={"entity": "ACME"},
                is_synthetic=False,
            ),
            actor="analista.1",
        )
        self.assertEqual(item_promote.triage_status, TriageStatus.QUARANTINED)

        item_discard = repo.enqueue_triage_item(
            TriageItemCreateInput(
                item_id="TRI-DISC-1",
                provider_id="osm_nominatim",
                source_id="src-osm",
                correlation_id="CORR-T2",
                query_hash="c" * 64,
                classification_rank=1,
                payload_json=raw_payload_discard,
                is_synthetic=False,
            ),
            actor="analista.1",
        )
        self.assertEqual(item_discard.triage_status, TriageStatus.QUARANTINED)

        # Synthetic promotion mismatch blocked (no commit)
        commits_before = sess.commit_count
        with self.assertRaises(SyntheticIsolationError):
            repo.promote_triage_item(
                TriagePromoteInput(
                    item_id="TRI-PROM-1",
                    promoted_dossier_id="DOS-SYN-1",
                    decision_by_user_id=self.other_user_id,
                    decision_reason="mismatch",
                ),
                actor="analista.2",
            )
        self.assertEqual(sess.commit_count, commits_before)

        promoted = repo.promote_triage_item(
            TriagePromoteInput(
                item_id="TRI-PROM-1",
                promoted_dossier_id="DOS-OP-1",
                decision_by_user_id=self.other_user_id,
                decision_reason="verificado",
            ),
            actor="analista.2",
        )
        self.assertEqual(promoted.triage_status, TriageStatus.PROMOTED)
        self.assertEqual(promoted.promoted_dossier_id, "DOS-OP-1")
        self.assertIsNotNone(promoted.decided_at_utc)

        # Double promote / discard after promote rejected
        with self.assertRaises(DossierTriageConflictError):
            repo.promote_triage_item(
                TriagePromoteInput(
                    item_id="TRI-PROM-1",
                    promoted_dossier_id="DOS-OP-2",
                    decision_by_user_id=self.other_user_id,
                ),
                actor="analista.2",
            )
        with self.assertRaises(DossierTriageConflictError):
            repo.discard_triage_item(
                TriageDiscardInput(
                    item_id="TRI-PROM-1",
                    decision_by_user_id=self.other_user_id,
                ),
                actor="analista.2",
            )

        discarded = repo.discard_triage_item(
            TriageDiscardInput(
                item_id="TRI-DISC-1",
                decision_by_user_id=self.other_user_id,
                decision_reason="retencao expirada",
            ),
            actor="analista.2",
        )
        self.assertEqual(discarded.triage_status, TriageStatus.DISCARDED)
        self.assertIsNone(discarded.promoted_dossier_id)
        self.assertEqual(discarded.payload_json["redacted"], True)
        self.assertEqual(discarded.payload_json["reason"], DISCARDED_RETENTION_POLICY_REASON)
        self.assertEqual(
            discarded.payload_json["original_sha256"],
            compute_canonical_payload_sha256(raw_payload_discard),
        )
        self.assertNotIn("CANARY_PII_991122", str(discarded.payload_json))
        for audit_row in sess.audit_rows_committed:
            self.assertNotIn("CANARY_PII_991122", audit_row.detail)

        # Artifact, nodes, link, edge, temporal event, compartment
        repo.attach_artifact(
            DossierArtifactCreateInput(
                artifact_id="ART-OP-1",
                dossier_id="DOS-OP-1",
                source_triage_item_id="TRI-PROM-1",
                source="src-gleif",
                artifact_type="doc",
                bucket=EvidenceBucket.FACT_CONFIRMED,
                classification_rank=2,
                provenance_date_utc="2026-12-26T09:00:00Z",
                validation_state=ValidationState.VERIFIED,
                correlation_id="CORR-A1",
                summary="Oficio confirmado",
                is_synthetic=False,
            ),
            actor="analista.1",
        )
        repo.attach_artifact(
            DossierArtifactCreateInput(
                artifact_id="ART-OP-2",
                dossier_id="DOS-OP-2",
                source="src-gleif",
                artifact_type="doc",
                bucket=EvidenceBucket.METADATA,
                classification_rank=4,
                validation_state=ValidationState.UNVERIFIED,
                correlation_id="CORR-A2",
                summary="Outro dossier",
                is_synthetic=False,
            ),
            actor="analista.1",
        )
        repo.attach_artifact(
            DossierArtifactCreateInput(
                artifact_id="ART-SYN-1",
                dossier_id="DOS-SYN-1",
                source="src-sim",
                artifact_type="doc",
                bucket=EvidenceBucket.UNVERIFIED_CONTENT,
                classification_rank=1,
                validation_state=ValidationState.DISPUTED,
                correlation_id="CORR-AS1",
                summary="Sintetico",
                is_synthetic=True,
            ),
            actor="analista.1",
        )

        repo.create_node(
            DossierNodeCreateInput(
                node_id="NOD-OP-1A",
                dossier_id="DOS-OP-1",
                label="Entidade A",
                node_type="entidade",
                source="src-gleif",
                classification_rank=2,
                validation_state=ValidationState.VERIFIED,
                correlation_id="CORR-N1A",
                is_synthetic=False,
            ),
            actor="analista.1",
        )
        repo.create_node(
            DossierNodeCreateInput(
                node_id="NOD-OP-1B",
                dossier_id="DOS-OP-1",
                label="Entidade B",
                node_type="processo",
                source="src-gleif",
                classification_rank=2,
                validation_state=ValidationState.VERIFIED,
                correlation_id="CORR-N1B",
                is_synthetic=False,
            ),
            actor="analista.1",
        )
        repo.create_node(
            DossierNodeCreateInput(
                node_id="NOD-OP-2A",
                dossier_id="DOS-OP-2",
                label="Entidade Outro Dossier",
                node_type="entidade",
                source="src-gleif",
                classification_rank=4,
                validation_state=ValidationState.UNVERIFIED,
                correlation_id="CORR-N2A",
                is_synthetic=False,
            ),
            actor="analista.1",
        )

        # Cross-dossier & synthetic rejections
        with self.assertRaises(CrossDossierReferenceError):
            repo.link_node_artifact(
                node_id="NOD-OP-1A",
                artifact_id="ART-OP-2",
                dossier_id="DOS-OP-1",
                is_synthetic=False,
                actor="analista.1",
            )
        with self.assertRaises(SyntheticIsolationError):
            repo.link_node_artifact(
                node_id="NOD-OP-1A",
                artifact_id="ART-SYN-1",
                dossier_id="DOS-OP-1",
                is_synthetic=False,
                actor="analista.1",
            )
        repo.link_node_artifact(
            node_id="NOD-OP-1A",
            artifact_id="ART-OP-1",
            dossier_id="DOS-OP-1",
            is_synthetic=False,
            actor="analista.1",
        )

        # Edge anti-loop, forbidden relation, cross-dossier, valid
        with self.assertRaises(DossierTriageValidationError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="EDG-LOOP",
                    dossier_id="DOS-OP-1",
                    source_node_id="NOD-OP-1A",
                    target_node_id="NOD-OP-1A",
                    relation_type="documento_vinculado",
                    explicit_basis="Oficio validado",
                    evidence_artifact_id="ART-OP-1",
                    source="src-gleif",
                    classification_rank=2,
                    validation_state=ValidationState.VERIFIED,
                ),
                actor="analista.1",
            )
        with self.assertRaises(DossierTriageValidationError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="EDG-INF",
                    dossier_id="DOS-OP-1",
                    source_node_id="NOD-OP-1A",
                    target_node_id="NOD-OP-1B",
                    relation_type="suspicion",
                    explicit_basis="Oficio validado",
                    evidence_artifact_id="ART-OP-1",
                    source="src-gleif",
                    classification_rank=2,
                    validation_state=ValidationState.VERIFIED,
                ),
                actor="analista.1",
            )
        with self.assertRaises(CrossDossierReferenceError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="EDG-XDOS",
                    dossier_id="DOS-OP-1",
                    source_node_id="NOD-OP-1A",
                    target_node_id="NOD-OP-2A",
                    relation_type="documento_vinculado",
                    explicit_basis="Oficio validado",
                    evidence_artifact_id="ART-OP-1",
                    source="src-gleif",
                    classification_rank=2,
                    validation_state=ValidationState.VERIFIED,
                ),
                actor="analista.1",
            )
        with self.assertRaises(SyntheticIsolationError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="EDG-XSYN",
                    dossier_id="DOS-OP-1",
                    source_node_id="NOD-OP-1A",
                    target_node_id="NOD-OP-1B",
                    relation_type="documento_vinculado",
                    explicit_basis="Oficio validado",
                    evidence_artifact_id="ART-SYN-1",
                    source="src-gleif",
                    classification_rank=2,
                    validation_state=ValidationState.VERIFIED,
                ),
                actor="analista.1",
            )
        edge = repo.create_edge(
            DossierEdgeCreateInput(
                edge_id="EDG-OK",
                dossier_id="DOS-OP-1",
                source_node_id="NOD-OP-1A",
                target_node_id="NOD-OP-1B",
                relation_type="Documento_Vinculado",
                explicit_basis="Oficio n. 42/2026",
                evidence_artifact_id="ART-OP-1",
                source="src-gleif",
                classification_rank=2,
                validation_state=ValidationState.VERIFIED,
            ),
            actor="analista.1",
        )
        self.assertEqual(edge.relation_type, "documento_vinculado")

        # Temporal event cross-dossier blocked; node_id=None valid
        with self.assertRaises(CrossDossierReferenceError):
            repo.create_temporal_event(
                DossierTemporalEventCreateInput(
                    event_id="EVT-XDOS",
                    dossier_id="DOS-OP-1",
                    node_id="NOD-OP-2A",
                    artifact_id="ART-OP-1",
                    label="Cruzado",
                    source="src-gleif",
                    bucket=EvidenceBucket.METADATA,
                    classification_rank=2,
                    validation_state=ValidationState.VERIFIED,
                    correlation_id="CORR-E0",
                ),
                actor="analista.1",
            )
        ev = repo.create_temporal_event(
            DossierTemporalEventCreateInput(
                event_id="EVT-NULL",
                dossier_id="DOS-OP-1",
                node_id=None,
                artifact_id="ART-OP-1",
                occurred_at_utc=None,
                label="Sem data comprovada",
                source="src-gleif",
                bucket=EvidenceBucket.METADATA,
                classification_rank=2,
                validation_state=ValidationState.UNVERIFIED,
                correlation_id="CORR-E1",
            ),
            actor="analista.1",
        )
        self.assertIsNone(ev.node_id)
        self.assertIsNone(ev.occurred_at_utc)

        # Compartment assignment
        comp = repo.assign_required_compartment(
            DossierCompartmentAssignInput(
                dossier_id="DOS-OP-1",
                compartment_code="op_alpha",
                assigned_by_user_id=self.user_id,
            ),
            actor="analista.1",
        )
        self.assertEqual(comp.compartment_code, "OP_ALPHA")
        with self.assertRaises(DossierTriageConflictError):
            repo.assign_required_compartment(
                DossierCompartmentAssignInput(
                    dossier_id="DOS-OP-1",
                    compartment_code="OP_ALPHA",
                    assigned_by_user_id=self.user_id,
                ),
                actor="analista.1",
            )

        # Missing dossier raises NotFoundError
        with self.assertRaises(DossierTriageNotFoundError):
            repo.attach_artifact(
                DossierArtifactCreateInput(
                    artifact_id="ART-MISS",
                    dossier_id="DOS-NONEXIST",
                    source="s",
                    artifact_type="doc",
                    bucket=EvidenceBucket.METADATA,
                    classification_rank=1,
                    validation_state=ValidationState.UNVERIFIED,
                    correlation_id="C",
                    summary="missing",
                ),
                actor="analista.1",
            )

    def test_audit_writer_failure_rolls_back_and_raises_503(self) -> None:
        # 1. Failure on audit INSERT during dossier create
        sess_add_fail = _FakeSession(fail_on_audit_add=True)
        repo_add_fail = self._repo(sess_add_fail)
        with self.assertRaises(DossierTriageAuditError) as ctx:
            repo_add_fail.create_dossier(
                DossierCreateInput(
                    dossier_id="DOS-RB-1",
                    title="Deve Reverter",
                    classification_rank=1,
                    validation_state=ValidationState.VERIFIED,
                    correlation_id="CORR-RB-1",
                    created_by_user_id=self.user_id,
                ),
                actor="analista.1",
            )
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.code, AUDIT_LOG_FAILED_CODE)
        self.assertEqual(sess_add_fail.rollback_count, 1)
        self.assertEqual(sess_add_fail.commit_count, 0)
        self.assertEqual(sess_add_fail.count_committed("dossiers"), 0)
        self.assertEqual(sess_add_fail.count_committed("audit_events"), 0)

        # 2. Failure on commit during triage discard keeps original QUARANTINED payload intact
        sess_commit_fail = _FakeSession()
        repo_ok = self._repo(sess_commit_fail)
        repo_ok.enqueue_triage_item(
            TriageItemCreateInput(
                item_id="TRI-RB-1",
                provider_id="rdap_network",
                source_id="src-rdap",
                correlation_id="CORR-RB-2",
                query_hash="d" * 64,
                classification_rank=1,
                payload_json={"kept": True},
            ),
            actor="analista.1",
        )
        sess_commit_fail.fail_on_commit = True
        with self.assertRaises(DossierTriageAuditError) as ctx2:
            repo_ok.discard_triage_item(
                TriageDiscardInput(
                    item_id="TRI-RB-1",
                    decision_by_user_id=self.other_user_id,
                ),
                actor="analista.2",
            )
        self.assertEqual(ctx2.exception.status_code, 503)
        self.assertEqual(ctx2.exception.code, AUDIT_LOG_FAILED_CODE)
        self.assertEqual(sess_commit_fail.rollback_count, 1)
        committed_item = sess_commit_fail.committed_row("triage_items", "TRI-RB-1")
        self.assertEqual(committed_item.triage_status, "QUARANTINED")
        self.assertEqual(committed_item.payload_json, {"kept": True})

        # 3. Custom audit writer hook raising arbitrary exception maps to 503 AUDIT_LOG_FAILED
        def _boom(_db: Any, _entry: AuditEntry) -> None:
            raise OSError("disk full")

        sess_hook_fail = _FakeSession()
        repo_hook = self._repo(sess_hook_fail, audit_writer=_boom)
        with self.assertRaises(DossierTriageAuditError) as ctx3:
            repo_hook.create_dossier(
                DossierCreateInput(
                    dossier_id="DOS-RB-2",
                    title="Hook Fail",
                    classification_rank=1,
                    validation_state=ValidationState.VERIFIED,
                    correlation_id="CORR-RB-3",
                    created_by_user_id=self.user_id,
                ),
                actor="analista.1",
            )
        self.assertEqual(ctx3.exception.status_code, 503)
        self.assertEqual(ctx3.exception.code, AUDIT_LOG_FAILED_CODE)
        self.assertEqual(sess_hook_fail.rollback_count, 1)
        self.assertEqual(sess_hook_fail.count_committed("dossiers"), 0)

    def test_pagination_defaults_and_bounds_on_repository_lists(self) -> None:
        # Mock sqlalchemy module minimally for list_dossiers / list_triage_items validation check
        sess = _FakeSession()
        repo = self._repo(sess)

        prev_sa = sys.modules.get("sqlalchemy")
        fake_sa = types.ModuleType("sqlalchemy")
        fake_sa.func = types.SimpleNamespace(count=lambda: "count")  # type: ignore[attr-defined]
        fake_sa.select = lambda *a: None  # type: ignore[attr-defined]
        sys.modules["sqlalchemy"] = fake_sa
        try:
            for bad_limit in (0, 101, -5, True):
                with self.assertRaises(DossierTriageValidationError):
                    repo.list_dossiers(limit=bad_limit)
                with self.assertRaises(DossierTriageValidationError):
                    repo.list_triage_items(limit=bad_limit)
            with self.assertRaises(DossierTriageValidationError):
                repo.list_dossiers(offset=-1)
            with self.assertRaises(DossierTriageValidationError):
                repo.list_triage_items(offset=-1)
        finally:
            _restore_module("sqlalchemy", prev_sa)


@unittest.skipUnless(
    (
        os.environ.get("ENABLE_PG16_TESTS", "").strip().lower() == "true"
        or bool(os.environ.get("EPHEMERAL_DATABASE_URL"))
        or bool(os.environ.get("EPHEMERAL_ADMIN_DATABASE_URL"))
    )
    and os.environ.get("APP_ENV", "").strip().lower() in {"test", "ci", "staging"},
    "BLOCKED: PG16 efémero não disponível neste ambiente offline.",
)
class Phase53LivePostgresIntegrationPlaceholder(unittest.TestCase):
    """Reserved for PG16 ephemeral CI runner where sqlalchemy + psycopg + postgres:16 are installed."""

    def test_sqlalchemy_models_import_cleanly(self) -> None:
        import app.models as models

        self.assertTrue(hasattr(models, "Dossier"))
        self.assertTrue(hasattr(models, "TriageItem"))
        self.assertTrue(hasattr(models, "DossierArtifactModel"))
        self.assertTrue(hasattr(models, "DossierNode"))
        self.assertTrue(hasattr(models, "DossierNodeArtifact"))
        self.assertTrue(hasattr(models, "DossierEdge"))
        self.assertTrue(hasattr(models, "DossierTemporalEvent"))
        self.assertTrue(hasattr(models, "DossierRequiredCompartment"))


if __name__ == "__main__":
    unittest.main()

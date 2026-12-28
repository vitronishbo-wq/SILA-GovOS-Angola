"""Regression tests for staging-dossiers-acceptance hardening (TEST 1–7 & contracts)."""
from __future__ import annotations

import ast
import sys
import types
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.authz_abac import (  # noqa: E402
    CLEARANCE_PUBLICO,
    CLEARANCE_RESERVADO,
    CompartmentGrant,
    ResourceAttributes,
    SubjectClaims,
    evaluate_access,
    resolve_active_compartments,
)
from app.dossiers import EvidenceBucket, ValidationState  # noqa: E402
from app.dossiers_triage_ports import (  # noqa: E402
    CrossDossierReferenceError,
    DossierCreateInput,
    DossierEdgeCreateInput,
    DossierTriageValidationError,
    DossierUpdateInput,
    SyntheticIsolationError,
)
from app.dossiers_triage_repository import SqlAlchemyDossierTriageRepository  # noqa: E402
from app.pep import PROTECTED_RESOURCE_POLICIES, ROUTE_ACCESS_MATRIX  # noqa: E402

FIXED_NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
VALID_EXP = FIXED_NOW + timedelta(hours=1)
OWNER_UID = str(uuid.UUID("11111111-1111-1111-1111-111111111111"))
OTHER_UID = str(uuid.UUID("22222222-2222-2222-2222-222222222222"))


class _FakeDossierRow:
    def __init__(
        self,
        *,
        dossier_id: str = "dos-1",
        title: str = "Original Title",
        classification_rank: int = 1,
        validation_state: str = "UNVERIFIED",
        correlation_id: str = "corr-1",
        is_synthetic: bool = True,
        created_by_user_id: str = OWNER_UID,
    ) -> None:
        self.dossier_id = dossier_id
        self.title = title
        self.classification_rank = classification_rank
        self.validation_state = validation_state
        self.correlation_id = correlation_id
        self.is_synthetic = is_synthetic
        self.created_by_user_id = uuid.UUID(created_by_user_id)
        self.created_at_utc = FIXED_NOW - timedelta(minutes=10)
        self.updated_at_utc = FIXED_NOW - timedelta(minutes=5)
        self.archived_at_utc = None


class _FakeNodeRow:
    def __init__(self, node_id: str, dossier_id: str, is_synthetic: bool) -> None:
        self.node_id = node_id
        self.dossier_id = dossier_id
        self.is_synthetic = is_synthetic


class _FakeArtifactRow:
    def __init__(self, artifact_id: str, dossier_id: str, is_synthetic: bool) -> None:
        self.artifact_id = artifact_id
        self.dossier_id = dossier_id
        self.is_synthetic = is_synthetic


class _FakeExecResult:
    def __init__(self, rowcount: int = 1) -> None:
        self.rowcount = rowcount


class _FakeUpdateStmt:
    def __init__(self, model: Any) -> None:
        self.model = model
        self.criteria: tuple[Any, ...] = ()
        self.payload: dict[str, Any] = {}

    def where(self, *criteria: Any) -> "_FakeUpdateStmt":
        self.criteria = criteria
        return self

    def values(self, **kwargs: Any) -> "_FakeUpdateStmt":
        self.payload = kwargs
        return self


class _FakeSession:
    def __init__(self) -> None:
        self.store: dict[tuple[str, str], Any] = {}
        self.added: list[Any] = []
        self.executed: list[Any] = []
        self.committed = False
        self.rolled_back = False

    def put(self, cls_name: str, key: str, row: Any) -> None:
        self.store[(cls_name, key)] = row

    def get(self, model: Any, key: Any, **_kwargs: Any) -> Any:
        return self.store.get((model.__name__, str(key)))

    def add(self, obj: Any) -> None:
        self.added.append(obj)
        if obj.__class__.__name__ == "Dossier":
            self.store[("Dossier", obj.dossier_id)] = obj

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        self.rolled_back = True

    def execute(self, stmt: Any) -> _FakeExecResult:
        self.executed.append(stmt)
        if isinstance(stmt, _FakeUpdateStmt):
            for (cls_name, _k), row in self.store.items():
                if cls_name == "Dossier":
                    for col, val in stmt.payload.items():
                        setattr(row, col, val)
        return _FakeExecResult(rowcount=1)


def _install_fake_models_and_sa() -> tuple[dict[str, Any], dict[str, Any]]:
    prev_sa = {k: v for k, v in sys.modules.items() if k == "sqlalchemy" or k.startswith("sqlalchemy.")}
    prev_models = {"app.models": sys.modules.get("app.models")}

    sa = types.ModuleType("sqlalchemy")
    sa.update = lambda model: _FakeUpdateStmt(model)  # type: ignore[attr-defined]
    sa.select = lambda *args, **kwargs: None  # type: ignore[attr-defined]
    sa.func = types.SimpleNamespace()  # type: ignore[attr-defined]
    sa.exists = lambda *args, **kwargs: None  # type: ignore[attr-defined]
    sa.and_ = lambda *args: args  # type: ignore[attr-defined]
    sa.or_ = lambda *args: args  # type: ignore[attr-defined]
    sys.modules["sqlalchemy"] = sa

    models = types.ModuleType("app.models")

    class _DummyModel:
        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

    for name in (
        "AuditEvent",
        "Dossier",
        "DossierArtifactModel",
        "DossierEdge",
        "DossierNode",
        "DossierNodeArtifact",
        "DossierRequiredCompartment",
        "DossierTemporalEvent",
        "TriageItem",
    ):
        cls = type(name, (_DummyModel,), {"dossier_id": "dossier_id", "classification_rank": "classification_rank"})
        setattr(models, name, cls)
    sys.modules["app.models"] = models
    return prev_sa, prev_models


def _restore_modules(prev_sa: dict[str, Any], prev_models: dict[str, Any]) -> None:
    for key in list(sys.modules.keys()):
        if key == "sqlalchemy" or key.startswith("sqlalchemy."):
            sys.modules.pop(key, None)
    sys.modules.update(prev_sa)
    for k, v in prev_models.items():
        if v is None:
            sys.modules.pop(k, None)
        else:
            sys.modules[k] = v


class DossiersTriageHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_sa, self._prev_models = _install_fake_models_and_sa()

    def tearDown(self) -> None:
        _restore_modules(self._prev_sa, self._prev_models)

    def test_title_mapping_persistence_and_null_rejection_post_patch(self) -> None:
        db = _FakeSession()
        audit_entries: list[Any] = []
        repo = SqlAlchemyDossierTriageRepository(
            db,
            audit_writer=lambda _s, e: audit_entries.append(e),
            clock=lambda: FIXED_NOW,
        )

        created = repo.create_dossier(
            DossierCreateInput(
                dossier_id="dos-title-1",
                title="  Título Inicial  ",
                classification_rank=CLEARANCE_PUBLICO,
                validation_state=ValidationState.UNVERIFIED,
                correlation_id="corr-title-1",
                created_by_user_id=OWNER_UID,
                is_synthetic=True,
            ),
            actor="analyst.test",
        )
        self.assertEqual(created.title, "Título Inicial")
        self.assertEqual(created.to_dict()["title"], "Título Inicial")
        self.assertEqual(db.store[("Dossier", "dos-title-1")].title, "Título Inicial")

        # Explicit title=None on PATCH is rejected fail-closed
        with self.assertRaises(DossierTriageValidationError):
            repo.update_dossier(
                "dos-title-1",
                DossierUpdateInput(title=None),
                actor="analyst.test",
                subject_clearance_rank=CLEARANCE_RESERVADO,
                title_field_provided=True,
            )

        # Whitespace-only title on POST and PATCH is rejected fail-closed
        with self.assertRaises(DossierTriageValidationError):
            repo.create_dossier(
                DossierCreateInput(
                    dossier_id="dos-title-blank",
                    title="   ",
                    classification_rank=CLEARANCE_PUBLICO,
                    validation_state=ValidationState.UNVERIFIED,
                    correlation_id="corr-title-blank",
                    created_by_user_id=OWNER_UID,
                    is_synthetic=True,
                ),
                actor="analyst.test",
            )
        with self.assertRaises(DossierTriageValidationError):
            repo.update_dossier(
                "dos-title-1",
                DossierUpdateInput(title="   "),
                actor="analyst.test",
                subject_clearance_rank=CLEARANCE_RESERVADO,
                title_field_provided=True,
            )

        # Updating both title and classification_rank persists title in atomic CAS update
        updated = repo.update_dossier(
            "dos-title-1",
            DossierUpdateInput(title="  Título Actualizado  ", classification_rank=CLEARANCE_RESERVADO),
            actor="analyst.test",
            subject_clearance_rank=CLEARANCE_RESERVADO,
            classification_field_provided=True,
            title_field_provided=True,
        )
        assert updated is not None
        self.assertEqual(updated.title, "Título Actualizado")
        self.assertEqual(updated.to_dict()["title"], "Título Actualizado")
        self.assertEqual(updated.classification_rank, CLEARANCE_RESERVADO)
        self.assertEqual(db.store[("Dossier", "dos-title-1")].title, "Título Actualizado")
        self.assertTrue(
            any(
                isinstance(st, _FakeUpdateStmt) and st.payload.get("title") == "Título Actualizado"
                for st in db.executed
            ),
            "CAS update statement must include the updated title.",
        )

    def test_edge_anti_loop_forbidden_relation_cross_dossier_and_synthetic_isolation(self) -> None:
        db = _FakeSession()
        db.put("Dossier", "dos-a", _FakeDossierRow(dossier_id="dos-a", is_synthetic=True))
        db.put("DossierNode", "n1", _FakeNodeRow("n1", "dos-a", True))
        db.put("DossierNode", "n2", _FakeNodeRow("n2", "dos-a", True))
        db.put("DossierNode", "n-other", _FakeNodeRow("n-other", "dos-b", True))
        db.put("DossierArtifactModel", "a1", _FakeArtifactRow("a1", "dos-a", True))

        repo = SqlAlchemyDossierTriageRepository(
            db,
            audit_writer=lambda _s, _e: None,
            clock=lambda: FIXED_NOW,
        )

        # Self-loop denied (400)
        with self.assertRaises(DossierTriageValidationError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="e-loop",
                    dossier_id="dos-a",
                    source_node_id="n1",
                    target_node_id="n1",
                    relation_type="referenced_in",
                    explicit_basis="explicit test basis",
                    evidence_artifact_id="a1",
                    source="test",
                    classification_rank=1,
                    validation_state=ValidationState.UNVERIFIED,
                    is_synthetic=True,
                ),
                actor="analyst.test",
            )

        # Forbidden inferred relation denied (400)
        with self.assertRaises(DossierTriageValidationError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="e-inf",
                    dossier_id="dos-a",
                    source_node_id="n1",
                    target_node_id="n2",
                    relation_type="coincidencia",
                    explicit_basis="explicit test basis",
                    evidence_artifact_id="a1",
                    source="test",
                    classification_rank=1,
                    validation_state=ValidationState.UNVERIFIED,
                    is_synthetic=True,
                ),
                actor="analyst.test",
            )

        # Cross-dossier node reference denied (409)
        with self.assertRaises(CrossDossierReferenceError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="e-cross",
                    dossier_id="dos-a",
                    source_node_id="n1",
                    target_node_id="n-other",
                    relation_type="referenced_in",
                    explicit_basis="explicit test basis",
                    evidence_artifact_id="a1",
                    source="test",
                    classification_rank=1,
                    validation_state=ValidationState.UNVERIFIED,
                    is_synthetic=True,
                ),
                actor="analyst.test",
            )

        # Synthetic / operational mix denied (409)
        with self.assertRaises(SyntheticIsolationError):
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="e-mix",
                    dossier_id="dos-a",
                    source_node_id="n1",
                    target_node_id="n2",
                    relation_type="referenced_in",
                    explicit_basis="explicit test basis",
                    evidence_artifact_id="a1",
                    source="test",
                    classification_rank=1,
                    validation_state=ValidationState.UNVERIFIED,
                    is_synthetic=False,
                ),
                actor="analyst.test",
            )

    def test_mandatory_compartments_enforcement_all_states(self) -> None:
        resource = ResourceAttributes(
            resource_id="api:dossiers:dos-comp",
            required_permission="search:execute",
            clearance_rank=CLEARANCE_PUBLICO,
            required_compartments=("ALPHA", "BETA"),
            require_all_compartments=True,
        )

        # Missing one compartment -> denied
        sub_missing = SubjectClaims(
            user_id=OWNER_UID,
            role_id="analyst",
            clearance_rank=CLEARANCE_PUBLICO,
            compartments=(CompartmentGrant("ALPHA", FIXED_NOW - timedelta(minutes=5), granted_by_user_id=OTHER_UID),),
            token_expires_at_utc=VALID_EXP,
        )
        d_missing = evaluate_access(sub_missing, resource, now_utc=FIXED_NOW)
        self.assertFalse(d_missing.allowed)
        self.assertEqual(d_missing.reason_code, "DENY_COMPARTMENT_MISSING")

        # Expired compartment -> denied
        sub_expired = SubjectClaims(
            user_id=OWNER_UID,
            role_id="analyst",
            clearance_rank=CLEARANCE_PUBLICO,
            compartments=(
                CompartmentGrant("ALPHA", FIXED_NOW - timedelta(hours=2), granted_by_user_id=OTHER_UID),
                CompartmentGrant(
                    "BETA",
                    FIXED_NOW - timedelta(hours=2),
                    expires_at_utc=FIXED_NOW - timedelta(seconds=1),
                    granted_by_user_id=OTHER_UID,
                ),
            ),
            token_expires_at_utc=VALID_EXP,
        )
        d_expired = evaluate_access(sub_expired, resource, now_utc=FIXED_NOW)
        self.assertFalse(d_expired.allowed)
        self.assertEqual(d_expired.reason_code, "DENY_COMPARTMENT_EXPIRED")

        # Revoked compartment -> denied
        sub_revoked = SubjectClaims(
            user_id=OWNER_UID,
            role_id="analyst",
            clearance_rank=CLEARANCE_PUBLICO,
            compartments=(
                CompartmentGrant("ALPHA", FIXED_NOW - timedelta(hours=2), granted_by_user_id=OTHER_UID),
                CompartmentGrant(
                    "BETA",
                    FIXED_NOW - timedelta(hours=2),
                    revoked_at_utc=FIXED_NOW - timedelta(seconds=1),
                    granted_by_user_id=OTHER_UID,
                ),
            ),
            token_expires_at_utc=VALID_EXP,
        )
        d_revoked = evaluate_access(sub_revoked, resource, now_utc=FIXED_NOW)
        self.assertFalse(d_revoked.allowed)
        self.assertEqual(d_revoked.reason_code, "DENY_COMPARTMENT_REVOKED")

        # All active compartments -> allowed & resolved set matches
        sub_ok = SubjectClaims(
            user_id=OWNER_UID,
            role_id="analyst",
            clearance_rank=CLEARANCE_PUBLICO,
            compartments=(
                CompartmentGrant("ALPHA", FIXED_NOW - timedelta(hours=1), granted_by_user_id=OTHER_UID),
                CompartmentGrant("BETA", FIXED_NOW - timedelta(hours=1), granted_by_user_id=OTHER_UID),
            ),
            token_expires_at_utc=VALID_EXP,
        )
        d_ok = evaluate_access(sub_ok, resource, now_utc=FIXED_NOW)
        self.assertTrue(d_ok.allowed)
        active, _exp, _rev = resolve_active_compartments(
            sub_ok.compartments, FIXED_NOW, subject_user_id=OWNER_UID
        )
        self.assertEqual(active, frozenset({"ALPHA", "BETA"}))

    def test_main_routes_enforce_unified_authz_and_fail_closed_defaults(self) -> None:
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(main_src, filename="backend/app/main.py")

        expected_helpers_by_route = {
            "list_triage_items": "_authorize_resource_for_subject",
            "enqueue_triage_item": "_authorize_resource_for_subject",
            "promote_triage_item": "_authorize_dossier_access",
            "discard_triage_item": "_authorize_resource_for_subject",
            "list_dossiers": "_authorize_resource_for_subject",
            "create_dossier": "_authorize_resource_for_subject",
            "get_dossier_detail": "_authorize_dossier_access",
            "update_dossier": "_authorize_dossier_access",
            "attach_dossier_artifact": "_authorize_dossier_access",
            "create_dossier_node": "_authorize_dossier_access",
            "link_dossier_node_artifact": "_authorize_dossier_access",
            "create_dossier_edge": "_authorize_dossier_access",
            "create_dossier_temporal_event": "_authorize_dossier_access",
            "assign_dossier_required_compartment": "_authorize_dossier_access",
        }
        funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        for fn_name, required_helper in expected_helpers_by_route.items():
            self.assertIn(fn_name, funcs, f"Missing route handler {fn_name}.")
            fn_src = ast.unparse(funcs[fn_name])
            self.assertIn(required_helper, fn_src, f"{fn_name} must call {required_helper}.")
            self.assertIn("DOSSIERS_STORAGE_ENABLED", fn_src, f"{fn_name} must gate on DOSSIERS_STORAGE_ENABLED.")
            self.assertNotIn("_record_audit(", fn_src, f"{fn_name} must not call _record_audit.")

        # Verify list routes call _authorize_resource_for_subject unconditionally (even when min_rank is None)
        for list_fn_name in ("list_triage_items", "list_dossiers"):
            fn_node = funcs[list_fn_name]
            top_level_calls = [
                n
                for stmt in fn_node.body
                if not isinstance(stmt, ast.If)
                for n in ast.walk(stmt)
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id == "_authorize_resource_for_subject"
            ]
            self.assertEqual(
                len(top_level_calls),
                1,
                f"{list_fn_name} must call _authorize_resource_for_subject unconditionally at top level.",
            )

        # Verify promote and discard align decision_by_user_id owner isolation
        for tri_fn_name in ("promote_triage_item", "discard_triage_item"):
            self.assertIn(
                "triage_item.decision_by_user_id",
                ast.unparse(funcs[tri_fn_name]),
                f"{tri_fn_name} must enforce decision_by_user_id owner isolation.",
            )

        # Verify explicit title_field_provided wiring in update_dossier
        self.assertIn('title_field_provided=\'title\' in payload.model_fields_set', ast.unparse(funcs["update_dossier"]))

        # Verify sub-resources derive is_synthetic from persisted dossier row
        for fn_name in (
            "attach_dossier_artifact",
            "create_dossier_node",
            "link_dossier_node_artifact",
            "create_dossier_edge",
            "create_dossier_temporal_event",
        ):
            self.assertIn(
                "is_synthetic=bool(detail.dossier.is_synthetic)",
                ast.unparse(funcs[fn_name]),
                f"{fn_name} must inherit is_synthetic from persisted dossier row.",
            )

        # Verify fail-closed env defaults in .env.example & config.py
        env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("CLEARANCE_PROVIDER_ENABLED=false", env_example)
        self.assertIn("OSINT_LIVE_ENABLED=false", env_example)
        self.assertIn("DOSSIERS_STORAGE_ENABLED=false", env_example)
        self.assertIn("ALLOW_SYNTHETIC_HTTP_WRITES=false", env_example)

        # Verify synthetic HTTP write guard is fail-closed and hard-blocked in production
        self.assertIn("ALLOW_SYNTHETIC_HTTP_WRITES: bool = False", main_src)
        self.assertIn('if resolved_env == "production":', main_src)
        for fn_name in ("create_dossier", "enqueue_triage_item"):
            self.assertIn(
                "_resolve_requested_synthetic_flag",
                ast.unparse(funcs[fn_name]),
                f"{fn_name} must enforce _resolve_requested_synthetic_flag.",
            )

        # Verify PEP matrix counts remain synchronized
        self.assertEqual(len(PROTECTED_RESOURCE_POLICIES), 40)
        self.assertEqual(len(ROUTE_ACCESS_MATRIX), 49)

    def test_ci_workflow_actions_use_node20_versions(self) -> None:
        ci_src = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", ci_src)
        self.assertIn("secrets.STAGING_DOSSIERS_ADMIN_URL", ci_src)
        self.assertIn("secrets.STAGING_DOSSIERS_DATABASE_URL", ci_src)
        # TEST 1 and TEST 3 validate flag-off 422 and use HTTP POST routes
        self.assertIn("allow_synthetic_http_writes=False", ci_src)
        self.assertIn("allow_synthetic_http_writes=True", ci_src)
        self.assertIn("CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN", ci_src)
        # TEST 2 real compartment route check
        self.assertNotIn("NOT_IMPLEMENTED_IN_ROUTE", ci_src)
        self.assertIn("/api/dossiers/{syn_comp_dossier_id}/compartments", ci_src)
        # TEST 4 real HTTP write routes
        for suffix in ("artifacts", "nodes", "edges", "timeline"):
            self.assertIn(f"/api/dossiers/{{syn_dossier_id}}/{suffix}", ci_src)
        # TEST 6 explicit boolean conversion for PostgreSQL 14+/18
        self.assertNotIn("rolsuper||','||rolcreatedb", ci_src)
        self.assertIn("CASE WHEN rolsuper THEN 't' ELSE 'f' END", ci_src)
        # CI harness sends canonical CSRF header on mutating HTTP requests
        self.assertIn('headers["X-Requested-With"] = "SINSE-Client"', ci_src)
        # main.py preserves strict CSRF guard and includes machine-readable error code
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertEqual(main_src.count('"code": "CSRF_ORIGIN_INVALID"'), 2)
        self.assertIn("_derive_http_error_code(exc.status_code, detail_text)", main_src)
        for line in ci_src.splitlines():
            stripped = line.strip()
            if stripped.startswith("- uses: actions/"):
                self.assertTrue(
                    stripped.endswith("actions/checkout@v4")
                    or stripped.endswith("actions/setup-node@v4")
                    or stripped.endswith("actions/setup-python@v5"),
                    f"Unexpected outdated action version: {stripped}",
                )


if __name__ == "__main__":
    unittest.main()

"""Phase 5.4 tests: FastAPI gating, startup validation, PEP coverage, pagination & audit contracts."""
from __future__ import annotations

import ast
import sys
import types
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.dossiers_storage_gating import (  # noqa: E402
    DOSSIER_STORAGE_NOT_CONFIGURED_CODE,
    REQUIRED_DOSSIERS_ALEMBIC_REVISION,
    REQUIRED_DOSSIERS_TABLES,
    SUPPORTED_DOSSIERS_ALEMBIC_REVISIONS,
    TRIAGE_STORAGE_NOT_CONFIGURED_CODE,
    DossiersStorageActivationError,
    DossiersStorageDisabledError,
    parse_dossiers_storage_enabled_flag,
    resolve_dossiers_storage_enabled,
    verify_dossiers_storage_preconditions,
)
from app.dossiers_triage_ports import (  # noqa: E402
    AUDIT_LOG_FAILED_CODE,
    DOSSIER_TRIAGE_PAGE_DEFAULT,
    DOSSIER_TRIAGE_PAGE_MAX,
    DossierTriageAuditError,
    DossierTriageValidationError,
    validate_pagination,
)
from app.pep import PROTECTED_RESOURCE_POLICIES, ROUTE_ACCESS_MATRIX  # noqa: E402


class _FakeScalarResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar(self) -> Any:
        return self._value

    def scalars(self) -> "_FakeScalarResult":
        return self

    def all(self) -> list[Any]:
        if isinstance(self._value, list):
            return self._value
        return [self._value]


class _FakePreconditionSession:
    def __init__(
        self,
        *,
        revisions: list[str] | None = None,
        existing_tables: set[str] | None = None,
        audit_exists: bool = True,
        audit_can_insert: bool = True,
        raise_on_exec: Exception | None = None,
    ) -> None:
        self.revisions = [REQUIRED_DOSSIERS_ALEMBIC_REVISION] if revisions is None else revisions
        self.existing_tables = (
            set(REQUIRED_DOSSIERS_TABLES) if existing_tables is None else set(existing_tables)
        )
        self.audit_exists = audit_exists
        self.audit_can_insert = audit_can_insert
        self.raise_on_exec = raise_on_exec
        self.closed = False

    def execute(self, stmt: Any, params: dict[str, Any] | None = None) -> _FakeScalarResult:
        if self.raise_on_exec is not None:
            raise self.raise_on_exec
        sql = str(stmt)
        if "alembic_version" in sql:
            return _FakeScalarResult(list(self.revisions))
        if "has_table_privilege" in sql:
            return _FakeScalarResult(self.audit_can_insert)
        if "public.audit_events" in sql:
            return _FakeScalarResult(self.audit_exists)
        if "to_regclass(:regname)" in sql and params:
            reg = str(params.get("regname", ""))
            tbl = reg.replace("public.", "", 1)
            return _FakeScalarResult(tbl in self.existing_tables)
        return _FakeScalarResult(False)

    def close(self) -> None:
        self.closed = True


class Phase54GatingAndStartupTests(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_sa = sys.modules.get("sqlalchemy")
        fake_sa = types.ModuleType("sqlalchemy")
        fake_sa.text = lambda s: s  # type: ignore[attr-defined]
        sys.modules["sqlalchemy"] = fake_sa

    def tearDown(self) -> None:
        if self._prev_sa is None:
            sys.modules.pop("sqlalchemy", None)
        else:
            sys.modules["sqlalchemy"] = self._prev_sa

    def test_flag_parsing_strict_fail_closed(self) -> None:
        self.assertFalse(parse_dossiers_storage_enabled_flag(None))
        self.assertFalse(parse_dossiers_storage_enabled_flag("false"))
        self.assertFalse(parse_dossiers_storage_enabled_flag("  FALSE  "))
        self.assertTrue(parse_dossiers_storage_enabled_flag("true"))
        self.assertTrue(parse_dossiers_storage_enabled_flag(" True "))
        for bad in ("", "1", "0", "yes", "on", "enabled", "truthy"):
            with self.assertRaises(DossiersStorageActivationError, msg=f"Should reject {bad!r}"):
                parse_dossiers_storage_enabled_flag(bad)

    def test_disabled_error_payload_matches_503_contract(self) -> None:
        err_dos = DossiersStorageDisabledError(domain="dossier")
        payload_dos = err_dos.to_response_payload()
        self.assertEqual(err_dos.code, DOSSIER_STORAGE_NOT_CONFIGURED_CODE)
        self.assertEqual(payload_dos["code"], DOSSIER_STORAGE_NOT_CONFIGURED_CODE)
        self.assertEqual(payload_dos["storage_mode"], "unavailable")
        self.assertFalse(payload_dos["repository_available"])
        self.assertFalse(payload_dos["actionsEnabled"])
        self.assertEqual(payload_dos["items"], [])
        self.assertEqual(payload_dos["total"], 0)
        self.assertEqual(payload_dos["limit"], 25)
        self.assertEqual(payload_dos["offset"], 0)

        err_tri = DossiersStorageDisabledError(domain="triage")
        self.assertEqual(err_tri.code, TRIAGE_STORAGE_NOT_CONFIGURED_CODE)

    def test_startup_preconditions_fail_fast_on_every_missing_requirement(self) -> None:
        # Flag disabled never touches session_factory
        self.assertFalse(resolve_dossiers_storage_enabled(raw_flag="false", use_env=False, session_factory=None))
        self.assertFalse(resolve_dossiers_storage_enabled(raw_flag=None, use_env=False, session_factory=None))

        # Flag enabled without session_factory
        with self.assertRaises(DossiersStorageActivationError):
            resolve_dossiers_storage_enabled(raw_flag="true", use_env=False, session_factory=None)

        # Wrong Alembic revision (0004 instead of 0005)
        s_rev = _FakePreconditionSession(revisions=["0004_abac_clearance"])
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_rev)
        self.assertTrue(s_rev.closed)

        # Missing one of the 8 required tables
        missing_one = set(REQUIRED_DOSSIERS_TABLES) - {"dossier_required_compartments"}
        s_tbl = _FakePreconditionSession(existing_tables=missing_one)
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_tbl)
        self.assertTrue(s_tbl.closed)

        # Missing audit_events table
        s_ae = _FakePreconditionSession(audit_exists=False)
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_ae)
        self.assertTrue(s_ae.closed)

        # Missing INSERT privilege on public.audit_events
        s_priv = _FakePreconditionSession(audit_can_insert=False)
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_priv)
        self.assertTrue(s_priv.closed)

        # Unexpected DB exception fails closed
        s_err = _FakePreconditionSession(raise_on_exec=RuntimeError("db unreachable"))
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_err)
        self.assertTrue(s_err.closed)

        # All preconditions satisfied -> True
        s_ok = _FakePreconditionSession()
        self.assertTrue(resolve_dossiers_storage_enabled(raw_flag="true", use_env=False, session_factory=lambda: s_ok))
        self.assertTrue(s_ok.closed)

    def test_0007_media_descendant_allowed_only_with_all_dossiers_preconditions(self) -> None:
        self.assertEqual(
            SUPPORTED_DOSSIERS_ALEMBIC_REVISIONS,
            frozenset(
                {
                    "0006_dossiers_triage",
                    "0007_media_assets_persistence",
                    "0008_role_permission_bootstrap",
                    "0009_watchlists_outbox_persistence",
                }
            ),
        )

        # 0007 with all 8 dossiers tables + audit_events INSERT -> allowed
        s_0007_ok = _FakePreconditionSession(revisions=["0007_media_assets_persistence"])
        self.assertTrue(
            resolve_dossiers_storage_enabled(
                raw_flag="true",
                use_env=False,
                session_factory=lambda: s_0007_ok,
            )
        )
        self.assertTrue(s_0007_ok.closed)

        # 0007 missing a dossiers table -> still blocked
        s_0007_missing_tbl = _FakePreconditionSession(
            revisions=["0007_media_assets_persistence"],
            existing_tables=set(REQUIRED_DOSSIERS_TABLES) - {"dossiers"},
        )
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_0007_missing_tbl)
        self.assertTrue(s_0007_missing_tbl.closed)

        # 0007 missing audit_events INSERT -> still blocked
        s_0007_no_priv = _FakePreconditionSession(
            revisions=["0007_media_assets_persistence"],
            audit_can_insert=False,
        )
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_0007_no_priv)
        self.assertTrue(s_0007_no_priv.closed)

        # 0008 with all 8 dossiers tables + audit_events INSERT -> allowed
        s_0008_ok = _FakePreconditionSession(revisions=["0008_role_permission_bootstrap"])
        self.assertTrue(
            resolve_dossiers_storage_enabled(
                raw_flag="true",
                use_env=False,
                session_factory=lambda: s_0008_ok,
            )
        )
        self.assertTrue(s_0008_ok.closed)

        # 0008 missing a dossiers table -> still blocked
        s_0008_missing_tbl = _FakePreconditionSession(
            revisions=["0008_role_permission_bootstrap"],
            existing_tables=set(REQUIRED_DOSSIERS_TABLES) - {"dossiers"},
        )
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_0008_missing_tbl)
        self.assertTrue(s_0008_missing_tbl.closed)

        # 0008 missing audit_events INSERT -> still blocked
        s_0008_no_priv = _FakePreconditionSession(
            revisions=["0008_role_permission_bootstrap"],
            audit_can_insert=False,
        )
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_0008_no_priv)
        self.assertTrue(s_0008_no_priv.closed)

        # 0009 with all 8 dossiers tables + audit_events INSERT -> allowed
        s_0009_ok = _FakePreconditionSession(revisions=["0009_watchlists_outbox_persistence"])
        self.assertTrue(
            resolve_dossiers_storage_enabled(
                raw_flag="true",
                use_env=False,
                session_factory=lambda: s_0009_ok,
            )
        )
        self.assertTrue(s_0009_ok.closed)

        # 0009 missing a dossiers table -> still blocked
        s_0009_missing_tbl = _FakePreconditionSession(
            revisions=["0009_watchlists_outbox_persistence"],
            existing_tables=set(REQUIRED_DOSSIERS_TABLES) - {"dossiers"},
        )
        with self.assertRaises(DossiersStorageActivationError):
            verify_dossiers_storage_preconditions(session_factory=lambda: s_0009_missing_tbl)
        self.assertTrue(s_0009_missing_tbl.closed)

        # Empty, older, unknown, or multiple Alembic heads -> strictly blocked
        for bad_revs in (
            [],
            ["0005_audit_events_append_only"],
            ["0008_unapproved_future"],
            ["0006_dossiers_triage", "0007_media_assets_persistence"],
        ):
            s_bad = _FakePreconditionSession(revisions=bad_revs)
            with self.assertRaises(DossiersStorageActivationError, msg=f"Should reject {bad_revs!r}"):
                verify_dossiers_storage_preconditions(session_factory=lambda: s_bad)
            self.assertTrue(s_bad.closed)


class Phase54ApiWiringAndContractsTests(unittest.TestCase):
    def test_pep_covers_all_dossiers_and_triage_routes(self) -> None:
        expected = {
            ("GET", "/api/dossiers"),
            ("POST", "/api/dossiers"),
            ("GET", "/api/dossiers/{dossier_id}"),
            ("PATCH", "/api/dossiers/{dossier_id}"),
            ("POST", "/api/dossiers/{dossier_id}/artifacts"),
            ("POST", "/api/dossiers/{dossier_id}/nodes"),
            ("POST", "/api/dossiers/{dossier_id}/nodes/{node_id}/artifacts"),
            ("POST", "/api/dossiers/{dossier_id}/edges"),
            ("POST", "/api/dossiers/{dossier_id}/timeline"),
            ("POST", "/api/dossiers/{dossier_id}/compartments"),
            ("GET", "/api/triage"),
            ("POST", "/api/triage"),
            ("POST", "/api/triage/{item_id}/promote"),
            ("POST", "/api/triage/{item_id}/discard"),
        }
        self.assertTrue(expected.issubset(set(PROTECTED_RESOURCE_POLICIES.keys())))
        self.assertTrue(expected.issubset(set(ROUTE_ACCESS_MATRIX.keys())))
        self.assertEqual(len(PROTECTED_RESOURCE_POLICIES), 50)
        self.assertEqual(len(ROUTE_ACCESS_MATRIX), 59)

    def test_main_py_wiring_gating_pagination_extra_forbid_and_audit_handler(self) -> None:
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(main_src, filename="backend/app/main.py")

        self.assertIn("DOSSIERS_STORAGE_ENABLED: bool = False", main_src)
        self.assertIn('os.environ.get("DOSSIERS_STORAGE_ENABLED")', main_src)
        self.assertIn("resolve_dossiers_storage_enabled(", main_src)
        self.assertIn("DossierTriageDomainError", main_src)
        self.assertIn("SqlAlchemyDossierTriageRepository", main_src)
        self.assertIn("DOSSIER_TRIAGE_PAGE_DEFAULT", main_src)
        self.assertIn("DOSSIER_TRIAGE_PAGE_MAX", main_src)
        self.assertIn("ALLOW_SYNTHETIC_HTTP_WRITES: bool = False", main_src)
        self.assertIn("_resolve_requested_synthetic_flag", main_src)
        self.assertIn("AUDIT_LOG_FAILED", main_src)

        # Verify request models reject extra client fields (prevent spoofing is_synthetic / actor)
        for model_name in (
            "DossierCreateRequest",
            "DossierUpdateRequest",
            "TriagePromoteRequest",
            "TriageDiscardRequest",
            "TriageEnqueueRequest",
            "DossierArtifactCreateRequest",
            "DossierNodeCreateRequest",
            "DossierNodeArtifactLinkRequest",
            "DossierEdgeCreateRequest",
            "DossierTemporalEventCreateRequest",
            "DossierCompartmentAssignRequest",
        ):
            found = False
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef) and node.name == model_name:
                    cls_src = ast.unparse(node)
                    found = "extra='forbid'" in cls_src or 'extra="forbid"' in cls_src
            self.assertTrue(found, f"{model_name} must declare ConfigDict(extra='forbid').")

        # Verify audit exception contract maps to 503 AUDIT_LOG_FAILED
        audit_exc = DossierTriageAuditError("audit failed")
        self.assertEqual(audit_exc.status_code, 503)
        self.assertEqual(audit_exc.code, AUDIT_LOG_FAILED_CODE)

    def test_pagination_constants_and_bounds(self) -> None:
        self.assertEqual(DOSSIER_TRIAGE_PAGE_DEFAULT, 25)
        self.assertEqual(DOSSIER_TRIAGE_PAGE_MAX, 100)
        self.assertEqual(validate_pagination().limit, 25)
        self.assertEqual(validate_pagination(100, 0).limit, 100)
        for bad_limit, bad_offset in ((0, 0), (101, 0), (-1, 0), (25, -1)):
            with self.assertRaises(DossierTriageValidationError):
                validate_pagination(bad_limit, bad_offset)

    def test_gating_module_keeps_no_forbidden_imports(self) -> None:
        path = ROOT / "backend" / "app" / "dossiers_storage_gating.py"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        forbidden = {"fastapi", "psycopg", "firebase", "urllib", "http", "socket"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()

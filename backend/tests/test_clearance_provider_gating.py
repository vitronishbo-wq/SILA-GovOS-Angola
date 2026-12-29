"""Unit tests for fail-closed CLEARANCE_PROVIDER_ENABLED gating and ADR-0001 regressions."""
from __future__ import annotations

import os
import sys
import types
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.authz_abac import CLEARANCE_RESERVADO, CLEARANCE_ULTRASSECRETO  # noqa: E402
from app.clearance_provider import (  # noqa: E402
    AUDIT_LOG_FAILED_CODE,
    CLEARANCE_POLICY_ROW_REJECTED_EVENT,
    ClearanceActivationError,
    ClearanceAuditError,
    ClearanceProviderStatus,
    REQUIRED_CLEARANCE_ALEMBIC_REVISION,
    SqlAlchemyDraftClearanceProvider,
    UnconfiguredClearanceProvider,
    parse_clearance_provider_enabled_flag,
    resolve_runtime_clearance_provider,
)

FIXED_NOW = datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc)
USER_UUID = uuid.UUID("11111111-1111-4111-8111-111111111111")
GRANTOR_UUID = uuid.UUID("33333333-3333-4333-8333-333333333333")


class _FakeResult:
    def __init__(self, values: list[Any]) -> None:
        self._values = values

    def scalars(self) -> "_FakeResult":
        return self

    def all(self) -> list[Any]:
        return list(self._values)

    def scalar(self) -> Any:
        return self._values[0] if self._values else None


class _FakePreconditionSession:
    def __init__(
        self,
        *,
        alembic_revs: list[str] | None = None,
        sc_exists: bool = True,
        ae_exists: bool = True,
        ae_can_insert: bool = True,
        exc: Exception | None = None,
    ) -> None:
        self.alembic_revs = (
            [REQUIRED_CLEARANCE_ALEMBIC_REVISION] if alembic_revs is None else alembic_revs
        )
        self.sc_exists = sc_exists
        self.ae_exists = ae_exists
        self.ae_can_insert = ae_can_insert
        self.exc = exc
        self.closed = False

    def execute(self, sql: Any, _params: Any = None) -> _FakeResult:
        if self.exc is not None:
            raise self.exc
        stmt = str(sql)
        if "alembic_version" in stmt:
            return _FakeResult(self.alembic_revs)
        if "subject_clearances" in stmt:
            return _FakeResult([self.sc_exists])
        if "to_regclass('public.audit_events')" in stmt:
            return _FakeResult([self.ae_exists])
        if "has_table_privilege" in stmt:
            return _FakeResult([self.ae_can_insert])
        raise AssertionError(f"Unexpected SQL in precondition check: {stmt}")

    def close(self) -> None:
        self.closed = True


def _fake_sqlalchemy_module() -> types.ModuleType:
    mod = types.ModuleType("sqlalchemy")
    mod.text = lambda sql: sql  # type: ignore[attr-defined]
    return mod


class ClearanceProviderGatingTests(unittest.TestCase):
    def test_flag_absent_returns_unconfigured_provider(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CLEARANCE_PROVIDER_ENABLED", None)
            provider = resolve_runtime_clearance_provider()
            self.assertIsInstance(provider, UnconfiguredClearanceProvider)
            self.assertEqual(provider.status()["state"], "UNCONFIGURED")

    def test_flag_false_returns_unconfigured_provider(self) -> None:
        for raw in ("false", "FALSE", " false "):
            with self.subTest(raw=raw):
                provider = resolve_runtime_clearance_provider(
                    raw_flag=raw,
                    use_env=False,
                    session_factory=lambda: (_ for _ in ()).throw(AssertionError("should not connect")),
                )
                self.assertIsInstance(provider, UnconfiguredClearanceProvider)

    def test_invalid_flag_values_fail_closed(self) -> None:
        for raw in ("", "   ", "1", "0", "yes", "no", "on", "enabled", "tru"):
            with self.subTest(raw=raw):
                with self.assertRaises(ClearanceActivationError):
                    parse_clearance_provider_enabled_flag(raw)
                with self.assertRaises(ClearanceActivationError):
                    resolve_runtime_clearance_provider(raw_flag=raw, use_env=False)

    def test_flag_true_with_valid_0004_and_audit_writer_activates_provider_and_preserves_adr0001(
        self,
    ) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        sess = _FakePreconditionSession()
        with mock.patch.dict(sys.modules, {"sqlalchemy": _fake_sqlalchemy_module()}):
            provider = resolve_runtime_clearance_provider(
                raw_flag="true",
                use_env=False,
                session_factory=lambda: sess,
                audit_writer=lambda *args: audit_events.append(args),
                authorized_break_glass_grantors=(str(GRANTOR_UUID),),
                clock=lambda: FIXED_NOW,
            )
        self.assertTrue(sess.closed)
        self.assertIsInstance(provider, SqlAlchemyDraftClearanceProvider)

        # ADR-0001 regression: policy conflict rejects row and emits CLEARANCE_POLICY_ROW_REJECTED
        rows = [
            {
                "user_id": str(USER_UUID),
                "clearance_rank": CLEARANCE_RESERVADO,
                "compartment_code": "OP_VALID",
                "is_break_glass": False,
                "granted_by_user_id": str(GRANTOR_UUID),
                "reason_ref": "OFICIO-OK",
                "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                "expires_at_utc": FIXED_NOW + timedelta(hours=2),
                "revoked_at_utc": None,
                "grantor_active": True,
            },
            {
                "user_id": str(USER_UUID),
                "clearance_rank": CLEARANCE_ULTRASSECRETO,
                "compartment_code": "OP_SELF",
                "is_break_glass": False,
                "granted_by_user_id": str(USER_UUID),
                "reason_ref": "SECRET_SELF",
                "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                "expires_at_utc": FIXED_NOW + timedelta(hours=2),
                "revoked_at_utc": None,
                "grantor_active": True,
            },
        ]
        res = provider._parse_rows(rows, USER_UUID, "analyst")
        self.assertEqual(res.status, ClearanceProviderStatus.CONFIGURED)
        self.assertEqual(res.clearance_rank, CLEARANCE_RESERVADO)
        self.assertEqual(len(audit_events), 1)
        self.assertEqual(audit_events[0][0], CLEARANCE_POLICY_ROW_REJECTED_EVENT)

        # ADR-0001 regression: broken audit writer raises 503 AUDIT_LOG_FAILED
        with mock.patch.dict(sys.modules, {"sqlalchemy": _fake_sqlalchemy_module()}):
            broken_provider = resolve_runtime_clearance_provider(
                raw_flag="true",
                use_env=False,
                session_factory=lambda: _FakePreconditionSession(),
                audit_writer=lambda *_a: (_ for _ in ()).throw(OSError("audit down")),
                authorized_break_glass_grantors=(str(GRANTOR_UUID),),
                clock=lambda: FIXED_NOW,
            )
        assert isinstance(broken_provider, SqlAlchemyDraftClearanceProvider)
        with self.assertRaises(ClearanceAuditError) as ctx:
            broken_provider._parse_rows(rows, USER_UUID, "analyst")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.code, AUDIT_LOG_FAILED_CODE)

    def test_flag_true_blocks_startup_when_schema_below_0004_or_corrupt(self) -> None:
        with mock.patch.dict(sys.modules, {"sqlalchemy": _fake_sqlalchemy_module()}):
            for label, sess in (
                ("0003_head", _FakePreconditionSession(alembic_revs=["0003_metadata_ver_append_only"])),
                ("empty_alembic", _FakePreconditionSession(alembic_revs=[])),
                ("multi_head", _FakePreconditionSession(alembic_revs=["0003", "0004_abac_clearance"])),
                ("unknown_head", _FakePreconditionSession(alembic_revs=["9999_unknown"])),
                ("missing_subject_clearances", _FakePreconditionSession(sc_exists=False)),
            ):
                with self.subTest(case=label):
                    with self.assertRaises(ClearanceActivationError):
                        resolve_runtime_clearance_provider(
                            raw_flag="true",
                            use_env=False,
                            session_factory=lambda s=sess: s,
                            audit_writer=lambda *_a: None,
                        )
                    self.assertTrue(sess.closed)

    def test_flag_true_accepts_validated_descendant_revisions(self) -> None:
        with mock.patch.dict(sys.modules, {"sqlalchemy": _fake_sqlalchemy_module()}):
            for rev in (
                "0004_abac_clearance",
                "0005_audit_events_append_only",
                "0006_dossiers_triage",
                "0007_media_assets_persistence",
                "0008_role_permission_bootstrap",
                "0009_watchlists_outbox_persistence",
            ):
                with self.subTest(rev=rev):
                    sess = _FakePreconditionSession(alembic_revs=[rev])
                    provider = resolve_runtime_clearance_provider(
                        raw_flag="true",
                        use_env=False,
                        session_factory=lambda s=sess: s,
                        audit_writer=lambda *_a: None,
                    )
                    self.assertTrue(sess.closed)
                    self.assertIsInstance(provider, SqlAlchemyDraftClearanceProvider)

    def test_flag_true_blocks_startup_when_audit_writer_unavailable(self) -> None:
        with mock.patch.dict(sys.modules, {"sqlalchemy": _fake_sqlalchemy_module()}):
            # Missing audit_writer callable
            with self.assertRaises(ClearanceActivationError):
                resolve_runtime_clearance_provider(
                    raw_flag="true",
                    use_env=False,
                    session_factory=lambda: _FakePreconditionSession(),
                    audit_writer=None,
                )
            # Missing session_factory
            with self.assertRaises(ClearanceActivationError):
                resolve_runtime_clearance_provider(
                    raw_flag="true",
                    use_env=False,
                    session_factory=None,
                    audit_writer=lambda *_a: None,
                )
            # audit_events table absent
            sess_no_tbl = _FakePreconditionSession(ae_exists=False)
            with self.assertRaises(ClearanceActivationError):
                resolve_runtime_clearance_provider(
                    raw_flag="true",
                    use_env=False,
                    session_factory=lambda: sess_no_tbl,
                    audit_writer=lambda *_a: None,
                )
            self.assertTrue(sess_no_tbl.closed)
            # INSERT privilege revoked
            sess_no_ins = _FakePreconditionSession(ae_can_insert=False)
            with self.assertRaises(ClearanceActivationError):
                resolve_runtime_clearance_provider(
                    raw_flag="true",
                    use_env=False,
                    session_factory=lambda: sess_no_ins,
                    audit_writer=lambda *_a: None,
                )
            self.assertTrue(sess_no_ins.closed)
            # DB connectivity failure during precondition check
            sess_err = _FakePreconditionSession(exc=ConnectionError("db unreachable"))
            with self.assertRaises(ClearanceActivationError):
                resolve_runtime_clearance_provider(
                    raw_flag="true",
                    use_env=False,
                    session_factory=lambda: sess_err,
                    audit_writer=lambda *_a: None,
                )
            self.assertTrue(sess_err.closed)

    def test_deployment_configs_and_main_keep_provider_disabled(self) -> None:
        render_text = (ROOT / "render.yaml").read_text(encoding="utf-8")
        compose_text = (ROOT / "docker-compose.staging.yml").read_text(encoding="utf-8")
        main_text = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("key: CLEARANCE_PROVIDER_ENABLED", render_text)
        self.assertRegex(render_text, r'CLEARANCE_PROVIDER_ENABLED\s*\n\s*value:\s*"false"')
        self.assertRegex(render_text, r'OSINT_LIVE_ENABLED\s*\n\s*value:\s*"false"')
        self.assertIn('CLEARANCE_PROVIDER_ENABLED: "false"', compose_text)
        self.assertIn('OSINT_LIVE_ENABLED: "false"', compose_text)
        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", main_text)
        self.assertIn("lifespan=_app_lifespan", main_text)
        self.assertIn("@app.exception_handler(ClearanceAuditError)", main_text)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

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
    CLEARANCE_SECRETO,
    CLEARANCE_ULTRASSECRETO,
    CompartmentGrant,
    ResourceAttributes,
)
from app.clearance_provider import (  # noqa: E402
    ClearanceProviderStatus,
    InMemoryClearanceProvider,
    SqlAlchemyDraftClearanceProvider,
    UnconfiguredClearanceProvider,
)
from app.pep import (  # noqa: E402
    PolicyDeniedError,
    TrustedPolicyConfig,
    clearance_provider_status,
    enforce_policy,
    resolve_subject_claims,
)

FIXED_NOW = datetime(2026, 12, 25, 13, 0, 0, tzinfo=timezone.utc)
VALID_EXP = FIXED_NOW + timedelta(hours=1)
USER_UUID = uuid.UUID("11111111-1111-4111-8111-111111111111")
GRANTOR_UUID = uuid.UUID("22222222-2222-4222-8222-222222222222")
OTHER_UUID = uuid.UUID("33333333-3333-4333-8333-333333333333")


class _FakeResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def mappings(self) -> "_FakeResult":
        return self

    def all(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeSession:
    def __init__(self, rows: list[dict[str, Any]] | None = None, exc: Exception | None = None) -> None:
        self._rows = rows or []
        self._exc = exc
        self.closed = False
        self.last_sql: str | None = None
        self.last_params: dict[str, Any] | None = None

    def execute(self, statement: Any, params: dict[str, Any]) -> _FakeResult:
        self.last_sql = str(statement)
        self.last_params = dict(params)
        if self._exc is not None:
            raise self._exc
        return _FakeResult(self._rows)

    def close(self) -> None:
        self.closed = True


class ClearanceProviderTests(unittest.TestCase):
    def _with_fake_sqlalchemy(self) -> Any:
        prev = sys.modules.get("sqlalchemy")
        fake_mod = types.ModuleType("sqlalchemy")
        fake_mod.text = lambda sql: sql  # type: ignore[attr-defined]
        sys.modules["sqlalchemy"] = fake_mod
        return prev

    def _restore_sqlalchemy(self, prev: Any) -> None:
        if prev is None:
            sys.modules.pop("sqlalchemy", None)
        else:
            sys.modules["sqlalchemy"] = prev

    def test_unconfigured_provider_fails_closed_without_fabricating_publico(self) -> None:
        provider = UnconfiguredClearanceProvider()
        res = provider.load(str(USER_UUID), "analyst")
        self.assertEqual(res.status, ClearanceProviderStatus.UNCONFIGURED)
        self.assertFalse(res.is_usable)
        self.assertIsNone(res.clearance_rank)
        self.assertIsNone(res.as_legacy_tuple())

        st = clearance_provider_status(provider)
        self.assertEqual(st["provider"], "unconfigured")
        self.assertEqual(st["state"], "UNCONFIGURED")

        subject = resolve_subject_claims(
            user_id=str(USER_UUID),
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=provider,
        )
        self.assertFalse(subject.claims_valid)
        self.assertEqual(subject.clearance_rank, 0)

        audit_events: list[tuple[str, ...]] = []
        with self.assertRaises(PolicyDeniedError) as ctx:
            enforce_policy(
                subject=subject,
                resource=ResourceAttributes(
                    resource_id="api:search",
                    required_permission="search:execute",
                    clearance_rank=CLEARANCE_PUBLICO,
                ),
                actor="analista.1",
                ip="127.0.0.1",
                audit_writer=lambda *args: audit_events.append(args),
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx.exception.reason_code, "DENY_INVALID_SUBJECT_CLAIMS")
        self.assertEqual(len(audit_events), 1)
        self.assertEqual(audit_events[0][0], "ACCESS_DENIED")

    def test_in_memory_provider_handles_unknown_sod_and_break_glass(self) -> None:
        cfg = TrustedPolicyConfig(
            authorized_break_glass_grantors=frozenset({str(GRANTOR_UUID)}),
        )
        provider = InMemoryClearanceProvider()
        provider.set_clearance(
            user_id=str(USER_UUID),
            clearance_rank=CLEARANCE_SECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_ALPHA",
                    granted_at_utc=FIXED_NOW - timedelta(minutes=30),
                    expires_at_utc=FIXED_NOW + timedelta(minutes=30),
                    granted_by_user_id=str(GRANTOR_UUID),
                    is_break_glass=True,
                    reason_ref="INC-2026-0042 autorizado pelo chefe",
                ),
                CompartmentGrant(
                    compartment_code="OP_REVOGADO",
                    granted_at_utc=FIXED_NOW - timedelta(hours=2),
                    revoked_at_utc=FIXED_NOW - timedelta(minutes=5),
                    granted_by_user_id=str(GRANTOR_UUID),
                ),
            ),
        )

        # Unknown user -> NOT_FOUND -> claims_valid=False
        unknown = provider.load(str(OTHER_UUID), "analyst")
        self.assertEqual(unknown.status, ClearanceProviderStatus.NOT_FOUND)
        self.assertFalse(unknown.is_usable)
        unknown_subject = resolve_subject_claims(
            user_id=str(OTHER_UUID),
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=provider,
        )
        self.assertFalse(unknown_subject.claims_valid)

        # Known analyst passes with active break-glass OP_ALPHA.
        analyst_subject = resolve_subject_claims(
            user_id=str(USER_UUID),
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=provider,
        )
        self.assertTrue(analyst_subject.claims_valid)
        self.assertEqual(analyst_subject.clearance_rank, CLEARANCE_SECRETO)

        decision_ok = enforce_policy(
            subject=analyst_subject,
            resource=ResourceAttributes(
                resource_id="res:alpha",
                required_permission="search:execute",
                clearance_rank=CLEARANCE_SECRETO,
                required_compartments=("OP_ALPHA",),
            ),
            actor="analista.1",
            ip="127.0.0.1",
            audit_writer=lambda *_a: None,
            policy_config=cfg,
            now_utc=FIXED_NOW,
        )
        self.assertTrue(decision_ok.allowed)

        # Revoked compartment denied.
        with self.assertRaises(PolicyDeniedError) as ctx_rev:
            enforce_policy(
                subject=analyst_subject,
                resource=ResourceAttributes(
                    resource_id="res:rev",
                    required_permission="search:execute",
                    clearance_rank=CLEARANCE_RESERVADO,
                    required_compartments=("OP_REVOGADO",),
                ),
                actor="analista.1",
                ip="127.0.0.1",
                audit_writer=lambda *_a: None,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_rev.exception.reason_code, "DENY_COMPARTMENT_REVOKED")

        # Technical admin role preserves SoD even when provider row exists.
        admin_subject = resolve_subject_claims(
            user_id=str(USER_UUID),
            role_id="administrator",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=provider,
        )
        self.assertTrue(admin_subject.is_technical_admin)
        with self.assertRaises(PolicyDeniedError) as ctx_sod:
            enforce_policy(
                subject=admin_subject,
                resource=ResourceAttributes(
                    resource_id="res:alpha",
                    required_permission="search:execute",
                    clearance_rank=CLEARANCE_SECRETO,
                    required_compartments=("OP_ALPHA",),
                ),
                actor="admin.1",
                ip="127.0.0.1",
                audit_writer=lambda *_a: None,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_sod.exception.reason_code, "DENY_SOD_TECHNICAL_ADMIN")

    def test_sqlalchemy_draft_provider_states_and_invalid_row_rejection(self) -> None:
        # 1. Missing session_factory -> UNCONFIGURED
        unconf = SqlAlchemyDraftClearanceProvider(None)
        self.assertEqual(unconf.load(str(USER_UUID), "analyst").status, ClearanceProviderStatus.UNCONFIGURED)
        self.assertEqual(clearance_provider_status(unconf)["state"], "UNCONFIGURED")

        prev_sa = self._with_fake_sqlalchemy()
        try:
            # 2. Invalid UUID -> NOT_FOUND
            sess_ok = _FakeSession([])
            p_empty = SqlAlchemyDraftClearanceProvider(lambda: sess_ok, clock=lambda: FIXED_NOW)
            self.assertEqual(p_empty.load("not-a-uuid", "analyst").reason_code, "CLEARANCE_INVALID_USER_ID")

            # 3. Empty rows -> NOT_FOUND & session closed
            res_empty = p_empty.load(str(USER_UUID), "analyst")
            self.assertEqual(res_empty.status, ClearanceProviderStatus.NOT_FOUND)
            self.assertTrue(sess_ok.closed)
            self.assertIsNotNone(sess_ok.last_sql)
            self.assertIn("subject_clearances", sess_ok.last_sql or "")
            self.assertEqual(sess_ok.last_params, {"user_id": USER_UUID})

            # 4. DB exception (e.g. draft table not applied) -> UNAVAILABLE & session closed
            sess_err = _FakeSession(exc=RuntimeError("relation subject_clearances does not exist"))
            p_err = SqlAlchemyDraftClearanceProvider(lambda: sess_err, clock=lambda: FIXED_NOW)
            res_err = p_err.load(str(USER_UUID), "analyst")
            self.assertEqual(res_err.status, ClearanceProviderStatus.UNAVAILABLE)
            self.assertEqual(res_err.reason_code, "CLEARANCE_TABLE_UNAVAILABLE")
            self.assertTrue(sess_err.closed)

            # 5. Self-grant, unauthorized break-glass, expired & revoked rows MUST NOT inflate max_rank.
            rows = [
                {
                    "clearance_rank": CLEARANCE_ULTRASSECRETO,
                    "compartment_code": "OP_SELF",
                    "is_break_glass": False,
                    "granted_by_user_id": str(USER_UUID),  # self-grant
                    "reason_ref": "self",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": FIXED_NOW + timedelta(hours=1),
                    "revoked_at_utc": None,
                },
                {
                    "clearance_rank": CLEARANCE_ULTRASSECRETO,
                    "compartment_code": "OP_BAD_BG",
                    "is_break_glass": True,
                    "granted_by_user_id": str(OTHER_UUID),  # unauthorized grantor
                    "reason_ref": "INC-2026-9999 autorizado",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": FIXED_NOW + timedelta(hours=1),
                    "revoked_at_utc": None,
                },
                {
                    "clearance_rank": CLEARANCE_SECRETO,
                    "compartment_code": "OP_EXPIRED",
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "expirado",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=2),
                    "expires_at_utc": FIXED_NOW - timedelta(seconds=1),
                    "revoked_at_utc": None,
                    "grantor_active": True,
                },
                {
                    "clearance_rank": CLEARANCE_SECRETO,
                    "compartment_code": "OP_REV",
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "revogado",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=2),
                    "expires_at_utc": FIXED_NOW + timedelta(hours=2),
                    "revoked_at_utc": FIXED_NOW - timedelta(seconds=1),
                    "grantor_active": True,
                },
                {
                    "clearance_rank": CLEARANCE_RESERVADO,
                    "compartment_code": "OP_VALID",
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "normal",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": FIXED_NOW + timedelta(hours=2),
                    "revoked_at_utc": None,
                    "grantor_active": True,
                },
                {
                    "clearance_rank": CLEARANCE_ULTRASSECRETO,
                    "compartment_code": "OP_INACTIVE_GRANTOR",
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "grantor inativo",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": FIXED_NOW + timedelta(hours=2),
                    "revoked_at_utc": None,
                    "grantor_active": False,
                },
            ]
            sess_mixed = _FakeSession(rows=rows)
            p_mixed = SqlAlchemyDraftClearanceProvider(
                lambda: sess_mixed,
                clock=lambda: FIXED_NOW,
                authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            )
            res_mixed = p_mixed.load(str(USER_UUID), "analyst")
            self.assertEqual(res_mixed.status, ClearanceProviderStatus.CONFIGURED)
            self.assertEqual(res_mixed.clearance_rank, CLEARANCE_RESERVADO)
            self.assertEqual(
                {g.compartment_code for g in res_mixed.compartments},
                {"OP_EXPIRED", "OP_REV", "OP_VALID"},
            )
            self.assertTrue(sess_mixed.closed)

            # 6. Only valid expired/revoked rows -> NOT_FOUND (CLEARANCE_NO_ACTIVE_RANK)
            sess_only_bad = _FakeSession(rows=rows[:-2])
            p_only_bad = SqlAlchemyDraftClearanceProvider(
                lambda: sess_only_bad,
                clock=lambda: FIXED_NOW,
                authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            )
            res_bad = p_only_bad.load(str(USER_UUID), "analyst")
            self.assertEqual(res_bad.status, ClearanceProviderStatus.NOT_FOUND)
            self.assertEqual(res_bad.reason_code, "CLEARANCE_NO_ACTIVE_RANK")
        finally:
            self._restore_sqlalchemy(prev_sa)

    def test_clearance_provider_status_sanitizes_errors(self) -> None:
        self.assertEqual(clearance_provider_status(None)["state"], "UNCONFIGURED")

        class _BrokenProvider:
            def status(self) -> dict[str, str]:
                raise RuntimeError("db://secret-password@host")

        st = clearance_provider_status(_BrokenProvider())  # type: ignore[arg-type]
        self.assertEqual(st["state"], "UNAVAILABLE")
        self.assertEqual(st["reason_code"], "CLEARANCE_PROVIDER_STATUS_ERROR")
        self.assertNotIn("secret-password", str(st))

    def test_draft_0004_strict_checks_and_shared_session_savepoint(self) -> None:
        from app.clearance_provider import build_draft_sqlalchemy_clearance_provider

        unconf_factory = build_draft_sqlalchemy_clearance_provider(None)
        self.assertEqual(
            unconf_factory.load(str(USER_UUID), "analyst").status,
            ClearanceProviderStatus.UNCONFIGURED,
        )

        class _SavepointCtx:
            def __init__(self, sess: "_SharedFakeSession") -> None:
                self._sess = sess

            def __enter__(self) -> "_SavepointCtx":
                self._sess.savepoints_entered += 1
                return self

            def __exit__(self, exc_type: Any, _exc: Any, _tb: Any) -> bool:
                if exc_type is not None:
                    self._sess.savepoints_rolled_back += 1
                return False

        class _SharedFakeSession(_FakeSession):
            def __init__(self, rows: list[dict[str, Any]] | None = None, exc: Exception | None = None) -> None:
                super().__init__(rows=rows, exc=exc)
                self.savepoints_entered = 0
                self.savepoints_rolled_back = 0
                self.rollbacks = 0

            def in_transaction(self) -> bool:
                return True

            def begin_nested(self) -> _SavepointCtx:
                return _SavepointCtx(self)

            def rollback(self) -> None:
                self.rollbacks += 1

        prev_sa = self._with_fake_sqlalchemy()
        try:
            # 1. Shared session error uses SAVEPOINT, does NOT close or roll back outer session.
            err_sess = _SharedFakeSession(exc=RuntimeError("relation subject_clearances does not exist"))
            provider = build_draft_sqlalchemy_clearance_provider(
                lambda: (_ for _ in ()).throw(AssertionError("should reuse shared session")),
                clock=lambda: FIXED_NOW,
                authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            )
            subject_err = resolve_subject_claims(
                user_id=str(USER_UUID),
                role_id="analyst",
                active=True,
                token_expires_at_utc=VALID_EXP,
                clearance_provider=provider,
                db_session=err_sess,
            )
            self.assertFalse(subject_err.claims_valid)
            self.assertEqual(subject_err.clearance_rank, 0)
            self.assertEqual(err_sess.savepoints_entered, 1)
            self.assertEqual(err_sess.savepoints_rolled_back, 1)
            self.assertEqual(err_sess.rollbacks, 0)
            self.assertFalse(err_sess.closed)

            # 2. Malformed non-null timestamps, invalid compartment code, and short reason_ref rejected.
            bad_rows = [
                {
                    "clearance_rank": CLEARANCE_ULTRASSECRETO,
                    "compartment_code": "OP_NAIVE_EXP",
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "motivo valido",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": datetime(2026, 12, 26, 0, 0, 0),  # naive non-null!
                    "revoked_at_utc": None,
                },
                {
                    "clearance_rank": CLEARANCE_ULTRASSECRETO,
                    "compartment_code": "OP_BAD_REV",
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "motivo valido",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": None,
                    "revoked_at_utc": "not-a-timestamp",  # corrupt non-null!
                },
                {
                    "clearance_rank": CLEARANCE_SECRETO,
                    "compartment_code": "OP INVALID!!",  # fails 0004 regex
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "motivo valido",
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": None,
                    "revoked_at_utc": None,
                },
                {
                    "clearance_rank": CLEARANCE_SECRETO,
                    "compartment_code": "OP_SHORT",
                    "is_break_glass": False,
                    "granted_by_user_id": str(GRANTOR_UUID),
                    "reason_ref": "ab",  # < 4 chars fails 0004 CHECK
                    "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                    "expires_at_utc": None,
                    "revoked_at_utc": None,
                },
            ]
            bad_sess = _SharedFakeSession(rows=bad_rows)
            res_bad = provider.load_with_session(bad_sess, str(USER_UUID), "analyst")
            self.assertEqual(res_bad.status, ClearanceProviderStatus.UNAVAILABLE)
            self.assertEqual(res_bad.reason_code, "CLEARANCE_INTEGRITY_ERROR")
            self.assertEqual(res_bad.compartments, ())
            self.assertFalse(bad_sess.closed)

            # 3. Concurrent calls against provider remain isolated.
            import concurrent.futures

            valid_row = {
                "clearance_rank": CLEARANCE_RESERVADO,
                "compartment_code": "OP_CONC",
                "is_break_glass": False,
                "granted_by_user_id": str(GRANTOR_UUID),
                "reason_ref": "autorizado ok",
                "granted_at_utc": FIXED_NOW - timedelta(hours=1),
                "expires_at_utc": FIXED_NOW + timedelta(hours=1),
                "revoked_at_utc": None,
                "grantor_active": True,
            }
            p_conc = build_draft_sqlalchemy_clearance_provider(
                lambda: _FakeSession(rows=[valid_row]),
                clock=lambda: FIXED_NOW,
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda _i: p_conc.load(str(USER_UUID), "analyst"), range(8)))
            self.assertTrue(all(r.status == ClearanceProviderStatus.CONFIGURED for r in results))
            self.assertTrue(all(r.clearance_rank == CLEARANCE_RESERVADO for r in results))
        finally:
            self._restore_sqlalchemy(prev_sa)

    def test_explicit_activation_gate_blocks_unapproved_draft_0004(self) -> None:
        from app.clearance_provider import (
            ClearanceActivationError,
            activate_clearance_provider,
        )

        # Default mode stays unconfigured.
        default_p = activate_clearance_provider()
        self.assertIsInstance(default_p, UnconfiguredClearanceProvider)
        self.assertEqual(default_p.status()["state"], "UNCONFIGURED")

        # Draft 0004 cannot activate without explicit approval AND session factory.
        with self.assertRaises(ClearanceActivationError):
            activate_clearance_provider("sqlalchemy-draft-0004", session_factory=lambda: None)
        with self.assertRaises(ClearanceActivationError):
            activate_clearance_provider("sqlalchemy-draft-0004", schema_0004_approved=True, session_factory=None)

        # Explicit approval + existing session factory yields draft SQL adapter.
        approved = activate_clearance_provider(
            "sqlalchemy-draft-0004",
            session_factory=lambda: None,
            schema_0004_approved=True,
        )
        self.assertIsInstance(approved, SqlAlchemyDraftClearanceProvider)

        # In-memory requires explicit allow_in_memory=True; unknown modes rejected.
        with self.assertRaises(ClearanceActivationError):
            activate_clearance_provider("in-memory")
        self.assertIsInstance(
            activate_clearance_provider("in-memory", allow_in_memory=True),
            InMemoryClearanceProvider,
        )
        with self.assertRaises(ClearanceActivationError):
            activate_clearance_provider("auto-env-magic")

    def test_unavailable_and_not_found_never_fallback_even_with_legacy_opt_in(self) -> None:
        from app.clearance_provider import ClearanceLoadResult

        class _StaticProvider:
            def __init__(self, result: ClearanceLoadResult) -> None:
                self._result = result

            def load(self, _user_id: str, _role_id: str) -> ClearanceLoadResult:
                return self._result

            def status(self) -> dict[str, str]:
                return {"provider": "static", "state": self._result.status.value, "reason_code": self._result.reason_code}

        for status, reason in (
            (ClearanceProviderStatus.UNAVAILABLE, "CLEARANCE_TABLE_UNAVAILABLE"),
            (ClearanceProviderStatus.UNAVAILABLE, "CLEARANCE_INTEGRITY_ERROR"),
            (ClearanceProviderStatus.NOT_FOUND, "CLEARANCE_RECORD_NOT_FOUND"),
        ):
            p = _StaticProvider(ClearanceLoadResult(status=status, reason_code=reason))
            subject = resolve_subject_claims(
                user_id=str(USER_UUID),
                role_id="analyst",
                active=True,
                token_expires_at_utc=VALID_EXP,
                clearance_provider=p,
                allow_unconfigured_public_baseline=True,
            )
            self.assertFalse(subject.claims_valid)
            self.assertEqual(subject.clearance_rank, 0)
            with self.assertRaises(PolicyDeniedError) as ctx:
                enforce_policy(
                    subject=subject,
                    resource=ResourceAttributes(
                        resource_id="api:search",
                        required_permission="search:execute",
                        clearance_rank=CLEARANCE_PUBLICO,
                    ),
                    actor="analista.1",
                    ip="127.0.0.1",
                    audit_writer=lambda *_a: None,
                    now_utc=FIXED_NOW,
                )
            self.assertEqual(ctx.exception.reason_code, "DENY_INVALID_SUBJECT_CLAIMS")

        # Verify draft 0004 SQL carries exact PG 16 and 0003 revision guards.
        draft_sql = (ROOT / "schemas" / "migrations_draft" / "0004_abac_clearance.sql").read_text(encoding="utf-8")
        self.assertIn("0003_metadata_ver_append_only", draft_sql)
        self.assertIn("chk_subject_clearances_finite_timestamps", draft_sql)
        self.assertIn("isfinite(granted_at_utc)", draft_sql)
        self.assertIn("INNER JOIN users g", draft_sql)


if __name__ == "__main__":
    unittest.main()

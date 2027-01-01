from __future__ import annotations

import ast
import io
import json
import math
import os
import re
import sys
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "scripts"))

from app.authz_abac import CLEARANCE_PUBLICO, SubjectClaims  # noqa: E402
from app.clearance_provider import ClearanceProviderStatus, SqlAlchemyDraftClearanceProvider  # noqa: E402
from app.connectors import (  # noqa: E402
    CONNECTOR_CONTRACT_VERSION,
    ConnectorEnvelope,
    ConnectorHttpError,
    ConnectorStatus,
    build_default_registry,
    execute_connector_query,
    execute_with_resilience,
    resolve_secret_ref,
)
from app.connectors.http_adapter import (  # noqa: E402
    MAX_RESPONSE_BYTES,
    _NoRedirectHandler,
    _is_blocked_ip,
    _stdlib_get_transport,
    validate_endpoint_url,
)
from app.connectors.osint_providers import (  # noqa: E402
    GlobalRateLimiter,
    OsintCircuitBreaker,
    OsintLruCache,
    OsintSettings,
    RdapNetworkProvider,
    _stdlib_osint_get,
)
from app.connectors.resilience import ConnectorError  # noqa: E402
from app.authz_abac import CLEARANCE_RESERVADO, CLEARANCE_SECRETO, ResourceAttributes  # noqa: E402
from app.connectors.service import AuditPersistenceError  # noqa: E402
from app.pep import PolicyAuditError, PolicyDeniedError, enforce_policy  # noqa: E402
from app.repositories import MemoryCoreRepository  # noqa: E402
from app.security import ROLE_MATRIX  # noqa: E402
import load_demo_seed  # noqa: E402

FIXED_CLOCK = lambda: "2026-12-25T12:00:00+00:00"
TEST_ANALYST = SubjectClaims(
    user_id="analyst-reg-1",
    role_id="analyst",
    clearance_rank=CLEARANCE_PUBLICO,
    token_expires_at_utc="2026-12-26T12:00:00+00:00",
)


class _FakeHttpResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self._status = status
        self._body = io.BytesIO(body)

    def getcode(self) -> int:
        return self._status

    def read(self, n: int = -1) -> bytes:
        return self._body.read(n)

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *_args: Any) -> None:
        return None


class _FakeClearanceSession:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def in_transaction(self) -> bool:
        return False

    def execute(self, *_args: Any, **_kwargs: Any) -> Any:
        rows = self._rows

        class _Mappings:
            def all(self) -> list[dict[str, Any]]:
                return rows

        class _Res:
            def mappings(self) -> _Mappings:
                return _Mappings()

        return _Res()


class SecurityHardeningRegressionTests(unittest.TestCase):
    def test_http_adapter_blocks_redirects_oversized_bodies_and_ipv4_mapped_ipv6(self) -> None:
        # IPv4-mapped IPv6 loopback/metadata addresses blocked
        self.assertTrue(_is_blocked_ip("::ffff:127.0.0.1"))
        self.assertTrue(_is_blocked_ip("::ffff:169.254.169.254"))
        self.assertFalse(validate_endpoint_url("https://[::ffff:127.0.0.1]/v1").valid)

        # Redirect handler raises HTTPError instead of following Location
        handler = _NoRedirectHandler()
        req = urllib.request.Request("https://api.vendor.invalid/v1")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, "http://127.0.0.1/admin")
        self.assertEqual(ctx.exception.code, 302)

        # Oversized upstream response rejected with INVALID_UPSTREAM_PAYLOAD
        oversized = b"{" + (b"a" * (MAX_RESPONSE_BYTES + 10)) + b"}"

        class _FakeOpener:
            def open(self, *_args: Any, **_kwargs: Any) -> _FakeHttpResponse:
                return _FakeHttpResponse(200, oversized)

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(ConnectorError) as err_ctx:
                _stdlib_get_transport("https://api.vendor.invalid/v1", {}, 1.0)
            self.assertEqual(err_ctx.exception.error_code, "INVALID_UPSTREAM_PAYLOAD")

        # OSINT transport also uses _NoRedirectHandler opener
        redirect_called = {"ok": False}

        class _RedirectOpener:
            def open(self, *_args: Any, **_kwargs: Any) -> Any:
                redirect_called["ok"] = True
                raise urllib.error.HTTPError("https://rdap.org/domain/example.org", 302, "blocked", {}, None)  # type: ignore[arg-type]

        with mock.patch("urllib.request.build_opener", return_value=_RedirectOpener()) as build_mock:
            with self.assertRaises(ConnectorHttpError) as osint_err:
                _stdlib_osint_get("https://rdap.org/domain/example.org", {}, 1.0)
            self.assertEqual(osint_err.exception.status_code, 302)
            self.assertTrue(redirect_called["ok"])
            self.assertTrue(isinstance(build_mock.call_args.args[0], _NoRedirectHandler))

    def test_osint_rejects_non_finite_numeric_bounds(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf"), True):
            with self.assertRaises(ValueError):
                GlobalRateLimiter(min_interval_seconds=bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                OsintLruCache(ttl_seconds=bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                OsintCircuitBreaker(recovery_seconds=bad)  # type: ignore[arg-type]

    def test_secrets_reject_whitespace_only_vault_value(self) -> None:
        res = resolve_secret_ref("vault://sinse/test/key", secret_provider=lambda _ref: "   \t\n  ")
        self.assertTrue(res.configured)
        self.assertFalse(res.resolved)
        self.assertIsNone(res.value)
        self.assertEqual(res.reason, "SECRET_NOT_RESOLVED")

    def test_non_finite_latency_sanitized_and_keyboard_interrupt_not_swallowed(self) -> None:
        # 1. resilience.py does not swallow KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            execute_with_resilience(
                lambda: (_ for _ in ()).throw(KeyboardInterrupt()),
                source_id="test:kb:v1",
                idempotent=True,
                max_retries=1,
            )

        # 2. osint_providers.py does not swallow KeyboardInterrupt
        provider = RdapNetworkProvider(
            settings=OsintSettings(live_enabled=True),
            transport=lambda *_args: (_ for _ in ()).throw(KeyboardInterrupt()),
            clock=FIXED_CLOCK,
        )
        with self.assertRaises(KeyboardInterrupt):
            provider.query("example.org")

        # 3. service.py sanitizes NaN/inf latency and propagates KeyboardInterrupt
        env = {"CONNECTOR_REGISTO_FISCAL_MODE": "live"}
        registry = build_default_registry(env=env, clock=FIXED_CLOCK)

        class _NanLatencyAdapter:
            source_id = "live:registo_fiscal:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_registo_fiscal(self, referencia_fiscal: str, *, correlation_id: str | None = None):
                return ConnectorEnvelope(
                    status=ConnectorStatus.LIGADO,
                    source_id=self.source_id,
                    contract_version="v1",
                    fetched_at_utc=FIXED_CLOCK(),
                    correlation_id=correlation_id or "auto",
                    is_synthetic=False,
                    payload={"ref": referencia_fiscal},
                    error_code=None,
                    latency_ms=float("nan"),
                )

        registry.register_live_adapter("registo_fiscal", _NanLatencyAdapter())
        audits: list[dict[str, Any]] = []
        result = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query="REF-NAN-1",
            correlation_id="corr-nan",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=lambda ev, act, out, ip, det: audits.append({"ev": ev, "det": det}),
            subject=TEST_ANALYST,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertTrue(math.isfinite(result.latency_ms))
        self.assertEqual(result.latency_ms, 0.0)
        # Ensure JSON serialized audit detail is strictly valid (no NaN)
        for a in audits:
            json.loads(a["det"])

        class _InterruptAdapter:
            source_id = "live:registo_fiscal:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_registo_fiscal(self, referencia_fiscal: str, *, correlation_id: str | None = None):
                _ = (referencia_fiscal, correlation_id)
                raise KeyboardInterrupt()

        registry.register_live_adapter("registo_fiscal", _InterruptAdapter())
        with self.assertRaises(KeyboardInterrupt):
            execute_connector_query(
                registry,
                domain="registo_fiscal",
                query="REF-KB-1",
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=lambda *_args: None,
                subject=TEST_ANALYST,
                env=env,
                clock=FIXED_CLOCK,
            )

    def test_clearance_provider_rejects_non_bool_break_glass(self) -> None:
        import types

        now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        user_id = str(uuid.uuid4())
        grantor_id = str(uuid.uuid4())
        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            authorized_break_glass_grantors=(grantor_id,),
            clock=lambda: now,
        )
        fake_sa = types.ModuleType("sqlalchemy")
        fake_sa.text = lambda sql: sql  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"sqlalchemy": fake_sa}):
            for bad_bg in ("false", 1, None, "true"):
                rows = [
                    {
                        "clearance_rank": 2,
                        "compartment_code": "OP_ALPHA",
                        "granted_at_utc": now - timedelta(hours=1),
                        "expires_at_utc": now + timedelta(hours=1),
                        "revoked_at_utc": None,
                        "is_break_glass": bad_bg,
                        "granted_by_user_id": grantor_id,
                        "grantor_active": True,
                        "reason_ref": "OFICIO-2026-01",
                    }
                ]
                res = provider.load_with_session(
                    _FakeClearanceSession(rows),
                    user_id=user_id,
                    role_id="analyst",
                )
                self.assertEqual(res.status, ClearanceProviderStatus.UNAVAILABLE)
                self.assertEqual(res.reason_code, "CLEARANCE_INTEGRITY_ERROR")

    def test_clearance_provider_valid_corrupt_mixed_and_unrelated_subject(self) -> None:
        import types

        now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        user_id = str(uuid.uuid4())
        unrelated_user_id = str(uuid.uuid4())
        grantor_id = str(uuid.uuid4())
        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            authorized_break_glass_grantors=(grantor_id,),
            clock=lambda: now,
        )
        valid_row = {
            "user_id": user_id,
            "clearance_rank": 2,
            "compartment_code": "OP_VALID",
            "granted_at_utc": now - timedelta(hours=1),
            "expires_at_utc": now + timedelta(hours=1),
            "revoked_at_utc": None,
            "is_break_glass": False,
            "granted_by_user_id": grantor_id,
            "grantor_active": True,
            "reason_ref": "OFICIO-2026-01",
        }
        corrupt_row = {
            "user_id": user_id,
            "clearance_rank": 3,
            "compartment_code": "OP_CORRUPT",
            "granted_at_utc": now - timedelta(hours=1),
            "expires_at_utc": None,
            "revoked_at_utc": "not-a-timestamp",
            "is_break_glass": False,
            "granted_by_user_id": grantor_id,
            "grantor_active": True,
            "reason_ref": "OFICIO-2026-02",
        }
        unrelated_corrupt_row = {
            **corrupt_row,
            "user_id": unrelated_user_id,
            "compartment_code": "OP_OTHER_USER",
        }
        malformed_uid_row = {
            **valid_row,
            "user_id": "not-a-uuid",
        }

        fake_sa = types.ModuleType("sqlalchemy")
        fake_sa.text = lambda sql: sql  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"sqlalchemy": fake_sa}):
            # 1. Valid-only -> CONFIGURED
            res_valid = provider.load_with_session(_FakeClearanceSession([valid_row]), user_id=user_id, role_id="analyst")
            self.assertEqual(res_valid.status, ClearanceProviderStatus.CONFIGURED)
            self.assertEqual(res_valid.clearance_rank, 2)
            self.assertEqual({g.compartment_code for g in res_valid.compartments}, {"OP_VALID"})

            # 2. Corrupt-only -> UNAVAILABLE (CLEARANCE_INTEGRITY_ERROR)
            res_corrupt = provider.load_with_session(_FakeClearanceSession([corrupt_row]), user_id=user_id, role_id="analyst")
            self.assertEqual(res_corrupt.status, ClearanceProviderStatus.UNAVAILABLE)
            self.assertEqual(res_corrupt.reason_code, "CLEARANCE_INTEGRITY_ERROR")
            self.assertEqual(res_corrupt.compartments, ())

            # 3. Valid-plus-corrupt for the SAME subject -> MUST fail closed (never grant valid row)
            for label, bad in (
                ("bad_revocation", corrupt_row),
                ("bad_rank", {**valid_row, "clearance_rank": 99}),
                ("bad_reason", {**valid_row, "reason_ref": "ab"}),
                ("bad_compartment", {**valid_row, "compartment_code": "INVALID!!"}),
                ("bad_break_glass", {**valid_row, "is_break_glass": "false"}),
                ("malformed_user_id", malformed_uid_row),
            ):
                with self.subTest(case=label):
                    res_mixed = provider.load_with_session(
                        _FakeClearanceSession([valid_row, bad]),
                        user_id=user_id,
                        role_id="analyst",
                    )
                    self.assertEqual(res_mixed.status, ClearanceProviderStatus.UNAVAILABLE)
                    self.assertEqual(res_mixed.reason_code, "CLEARANCE_INTEGRITY_ERROR")
                    self.assertEqual(res_mixed.compartments, ())

            # 4. Unrelated subject corrupt row MUST NOT affect or poison target subject
            res_unrelated = provider.load_with_session(
                _FakeClearanceSession([valid_row, unrelated_corrupt_row]),
                user_id=user_id,
                role_id="analyst",
            )
            self.assertEqual(res_unrelated.status, ClearanceProviderStatus.CONFIGURED)
            self.assertEqual(res_unrelated.clearance_rank, 2)
            self.assertEqual({g.compartment_code for g in res_unrelated.compartments}, {"OP_VALID"})

    def test_connector_query_audit_deduplication_allowed_denied_and_failure(self) -> None:
        source = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(source, filename="backend/app/main.py")
        fns = {n.name: ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        self.assertIn("_require_permission('search:execute')", fns["query_connector"])
        self.assertIn("audit_on_allow=False", fns["query_connector"])

        registry = build_default_registry(env={}, clock=FIXED_CLOCK)
        route_resource = ResourceAttributes(
            resource_id="api:connectors:query",
            required_permission="search:execute",
            clearance_rank=CLEARANCE_PUBLICO,
        )

        # 1. Allowed path (route PEP + execute_connector_query with audit_on_allow=False):
        #    exactly ONE ACCESS_ALLOWED + ONE CONNECTOR_QUERY.
        events: list[str] = []

        def record(ev: str, *_args: Any) -> None:
            events.append(ev)

        enforce_policy(
            subject=TEST_ANALYST,
            resource=route_resource,
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record,
            now_utc=FIXED_CLOCK(),
            audit_on_allow=True,
        )
        env_ok = execute_connector_query(
            registry,
            domain="consulta_entidade",
            query="REF-DEDUP-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record,
            subject=TEST_ANALYST,
            clock=FIXED_CLOCK,
            audit_on_allow=False,
        )
        self.assertEqual(env_ok.status, ConnectorStatus.SIMULADO)
        self.assertEqual(events, ["ACCESS_ALLOWED", "CONNECTOR_QUERY"])

        # 2. Direct service call without route PEP still emits ACCESS_ALLOWED + CONNECTOR_QUERY.
        direct_events: list[str] = []
        execute_connector_query(
            registry,
            domain="consulta_entidade",
            query="REF-DIRECT-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=lambda ev, *_a: direct_events.append(ev),
            subject=TEST_ANALYST,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(direct_events, ["ACCESS_ALLOWED", "CONNECTOR_QUERY"])

        # 3. Denied at domain level even when audit_on_allow=False -> emits ACCESS_DENIED and raises PolicyDeniedError.
        deny_events: list[str] = []
        classified_domain_policy = ResourceAttributes(
            resource_id="connector:consulta_entidade",
            required_permission="search:execute",
            clearance_rank=CLEARANCE_SECRETO,
        )
        with self.assertRaises(PolicyDeniedError):
            execute_connector_query(
                registry,
                domain="consulta_entidade",
                query="REF-DENY-1",
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=lambda ev, *_a: deny_events.append(ev),
                subject=TEST_ANALYST,
                resource_policy=classified_domain_policy,
                clock=FIXED_CLOCK,
                audit_on_allow=False,
            )
        self.assertEqual(deny_events, ["ACCESS_DENIED"])

        # 4. Audit failure on route allow, domain deny, or post-query CONNECTOR_QUERY fails closed.
        def always_fail(*_args: Any) -> None:
            raise OSError("audit db down")

        with self.assertRaises(PolicyAuditError):
            enforce_policy(
                subject=TEST_ANALYST,
                resource=route_resource,
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=always_fail,
                now_utc=FIXED_CLOCK(),
                audit_on_allow=True,
            )

        with self.assertRaises(AuditPersistenceError):
            execute_connector_query(
                registry,
                domain="consulta_entidade",
                query="REF-FAIL-1",
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=always_fail,
                subject=TEST_ANALYST,
                resource_policy=classified_domain_policy,
                clock=FIXED_CLOCK,
                audit_on_allow=False,
            )

        with self.assertRaises(AuditPersistenceError):
            execute_connector_query(
                registry,
                domain="consulta_entidade",
                query="REF-FAIL-2",
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=always_fail,
                subject=TEST_ANALYST,
                clock=FIXED_CLOCK,
                audit_on_allow=False,
            )

    def test_system_status_derives_real_auth_bootstrap_and_db_state(self) -> None:
        source = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(source, filename="backend/app/main.py")
        fn_node = next(
            n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "system_status"
        )
        # Strip FastAPI decorator so we can execute handler logic directly without FastAPI installed.
        fn_clean = ast.FunctionDef(
            name=fn_node.name,
            args=fn_node.args,
            body=fn_node.body,
            decorator_list=[],
            returns=fn_node.returns,
            type_comment=fn_node.type_comment,
        )
        ast.fix_missing_locations(fn_clean)

        class _FakeHttpExc(Exception):
            pass

        class _FakeReq:
            def __init__(self, cookie_val: str | None = None) -> None:
                self.cookies = {"sinse_session": cookie_val} if cookie_val is not None else {}

        class _FakeDb:
            def __init__(self) -> None:
                self.closed = False

            def close(self) -> None:
                self.closed = True

        class _FakeSettings:
            session_cookie_name = "sinse_session"
            api_contract_version = "1.0.0"

        def run_case(
            *,
            session_local: Any,
            engine_obj: Any,
            cookie_val: str | None = None,
            bootstrap_fn: Any = lambda _db: False,
            session_fn: Any = lambda _req, _db: (_ for _ in ()).throw(_FakeHttpExc("invalid")),
        ) -> dict[str, Any]:
            ns: dict[str, Any] = {
                "Request": object,
                "SessionLocal": session_local,
                "engine": engine_obj,
                "settings": _FakeSettings(),
                "HTTPException": _FakeHttpExc,
                "_bootstrap_allowed": bootstrap_fn,
                "_current_session": session_fn,
                "STARTED_AT": 0.0,
                "time": type("_T", (), {"monotonic": staticmethod(lambda: 42.0)}),
                "datetime": datetime,
                "timezone": timezone,
            }
            exec(compile(ast.Module(body=[fn_clean], type_ignores=[]), "main.py", "exec"), ns)
            return ns["system_status"](_FakeReq(cookie_val))

        # 1. DB unconfigured -> degraded, unauthenticated, bootstrapRequired=False (never infers readiness)
        unconf = run_case(session_local=None, engine_obj=None)
        self.assertEqual(unconf["status"], "degraded")
        self.assertEqual(unconf["activePersistence"], "unconfigured")
        self.assertFalse(unconf["authenticated"])
        self.assertFalse(unconf["bootstrapRequired"])

        # 2. DB error -> degraded, fails closed, leaks no error string/secret
        err_db = _FakeDb()

        def boom_bootstrap(_db: Any) -> bool:
            raise RuntimeError("postgresql://admin:CANARY_SECRET@db/sinse")

        err_res = run_case(session_local=lambda: err_db, engine_obj=object(), bootstrap_fn=boom_bootstrap)
        self.assertEqual(err_res["status"], "degraded")
        self.assertFalse(err_res["authenticated"])
        self.assertFalse(err_res["bootstrapRequired"])
        self.assertTrue(err_db.closed)
        self.assertNotIn("CANARY_SECRET", json.dumps(err_res))

        # 3. DB reachable, unauthenticated, bootstrap required
        boot_db = _FakeDb()
        boot_res = run_case(
            session_local=lambda: boot_db,
            engine_obj=object(),
            bootstrap_fn=lambda _db: True,
        )
        self.assertEqual(boot_res["status"], "operational")
        self.assertFalse(boot_res["authenticated"])
        self.assertTrue(boot_res["bootstrapRequired"])
        self.assertTrue(boot_db.closed)

        # 4. DB reachable, valid session cookie -> authenticated=True, bootstrapRequired=False
        auth_db = _FakeDb()
        auth_res = run_case(
            session_local=lambda: auth_db,
            engine_obj=object(),
            cookie_val="valid-token",
            bootstrap_fn=lambda _db: False,
            session_fn=lambda _req, _db: ("sess", "user", ["system:read"]),
        )
        self.assertEqual(auth_res["status"], "operational")
        self.assertTrue(auth_res["authenticated"])
        self.assertFalse(auth_res["bootstrapRequired"])
        self.assertTrue(auth_db.closed)

        # 5. DB reachable, invalid/expired cookie -> authenticated=False
        exp_db = _FakeDb()
        exp_res = run_case(
            session_local=lambda: exp_db,
            engine_obj=object(),
            cookie_val="expired-token",
            bootstrap_fn=lambda _db: False,
        )
        self.assertEqual(exp_res["status"], "operational")
        self.assertFalse(exp_res["authenticated"])
        self.assertFalse(exp_res["bootstrapRequired"])
        self.assertTrue(exp_db.closed)

    def test_repositories_sanitize_tags_and_normalize_entity_type(self) -> None:
        repo = MemoryCoreRepository(app_env="test", allow_memory_repo=True)
        rec = repo.create_metadata(
            {
                "recordKey": "TAG-1",
                "entityType": "processo",
                "entityRef": "PROC-1",
                "provenance": "RT",
                "sourceRef": "SRC-1",
                "tags": [" energia ", ""],
            },
            actor="analista",
        )
        self.assertEqual(rec["tags"], ["energia"])

        upd_none = repo.update_metadata(rec["id"], {"tags": None}, actor="analista")
        assert upd_none is not None
        self.assertEqual(upd_none["tags"], [])

        upd_dirty = repo.update_metadata(rec["id"], {"tags": [" rede ", "  ", 42]}, actor="analista")
        assert upd_dirty is not None
        self.assertEqual(upd_dirty["tags"], ["rede"])

        repo_src = (ROOT / "backend" / "app" / "repositories.py").read_text(encoding="utf-8")
        self.assertIn("MetadataRecordModel.entity_type == entity_type.strip().lower()", repo_src)

    def test_main_auth_routes_rollback_audit_and_sanitize_permissions(self) -> None:
        source = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(source, filename="backend/app/main.py")
        fns = {n.name: ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}

        for fn_name in ("bootstrap_admin", "login", "logout"):
            self.assertIn("_record_audit_fail_closed(", fns[fn_name], f"{fn_name} deve usar _record_audit_fail_closed.")

        for fn_name in ("get_session", "login"):
            self.assertIn("build_effective_role_matrix(", fns[fn_name], f"{fn_name} deve sanitizar permissões.")

        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", source)

    def test_load_demo_seed_uses_accepted_field_on_identify(self) -> None:
        calls: list[tuple[str, str]] = []

        class _FakeClient:
            def __init__(self, _url: str) -> None:
                pass

            def request(self, method: str, path: str, payload: dict[str, Any] | None = None):
                _ = payload
                calls.append((method, path))
                if path == "/api/auth/identify":
                    return 200, {"accepted": True, "identifier": "demo.op", "bootstrapRequired": False}
                if path == "/api/auth/login":
                    return 200, {"authenticated": True}
                if path.startswith("/api/metadata?"):
                    return 200, {"data": []}
                if path == "/api/auth/logout":
                    return 200, {"authenticated": False}
                raise AssertionError(f"Unexpected call: {method} {path}")

        with (
            mock.patch.dict(os.environ, {"DEMO_IDENTIFIER": "demo.op", "DEMO_PASSWORD": "demo-password-synthetic"}),
            mock.patch.object(load_demo_seed, "DemoApiClient", _FakeClient),
        ):
            counts = load_demo_seed.run_api_seed([], "http://127.0.0.1:8000")
        self.assertEqual(counts, {"created": 0, "revised": 0, "archived": 0, "skipped": 0})
        self.assertEqual(
            calls,
            [
                ("POST", "/api/auth/identify"),
                ("POST", "/api/auth/login"),
                ("GET", "/api/metadata?includeArchived=true&limit=100"),
                ("POST", "/api/auth/logout"),
            ],
        )

    def test_cross_runtime_rbac_matrix_parity_between_python_and_node(self) -> None:
        node_core = (ROOT / "server" / "core.ts").read_text(encoding="utf-8")
        # Extract ROLES object block from server/core.ts
        roles_match = re.search(r"export const ROLES:.*?=\s*\{(.*?)\n\};", node_core, re.DOTALL)
        self.assertIsNotNone(roles_match)
        assert roles_match is not None
        block = roles_match.group(1)

        node_roles: dict[str, set[str]] = {}
        for role_match in re.finditer(r"(\w+):\s*\{[^}]*?permissions:\s*\[([^\]]*)\]", block, re.DOTALL):
            role_id = role_match.group(1)
            perms = set(re.findall(r"'([^']+)'", role_match.group(2)))
            node_roles[role_id] = perms

        py_roles = {role_id: set(perms) for role_id, (_label, perms) in ROLE_MATRIX.items()}
        self.assertEqual(node_roles, py_roles)

    def test_zero_runtime_asserts_in_backend_app(self) -> None:
        from app.domain import _valid_window_bounds
        from app.dossiers_triage_ports import DossierTriageValidationError, build_discarded_payload_envelope

        app_dir = ROOT / "backend" / "app"
        assert_hits: list[str] = []
        for py_file in sorted(app_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    rel = py_file.relative_to(ROOT).as_posix()
                    assert_hits.append(f"{rel}:{node.lineno}")
        self.assertEqual(assert_hits, [], f"Unexpected runtime asserts in backend/app: {assert_hits}")

        self.assertIsNone(_valid_window_bounds(None, None))
        with self.assertRaises(DossierTriageValidationError):
            build_discarded_payload_envelope({"k": "v"}, redacted_at_utc="not-a-timestamp")


if __name__ == "__main__":
    unittest.main()

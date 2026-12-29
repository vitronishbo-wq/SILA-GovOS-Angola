from __future__ import annotations

import ast
import copy
import json
import sys
import unittest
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
    SubjectClaims,
)
from app.connectors import (  # noqa: E402
    AuditPersistenceError,
    build_default_registry,
    execute_connector_query,
    get_connectors_status,
)
from app.pep import (  # noqa: E402
    PROTECTED_RESOURCE_POLICIES,
    PolicyAuditError,
    PolicyDeniedError,
    TrustedPolicyConfig,
    build_effective_role_matrix,
    enforce_policy,
    enforce_tear_line_projection,
    resolve_resource_policy,
    resolve_subject_claims,
)

FIXED_NOW = datetime(2026, 12, 25, 13, 0, 0, tzinfo=timezone.utc)
FIXED_CLOCK = lambda: FIXED_NOW.isoformat()
VALID_EXP = FIXED_NOW + timedelta(hours=1)
CANARY_SECRET = "CANARY_SECRET_PEP_123456"

PUBLIC_ROUTES_ALLOWLIST = frozenset(
    {
        ("GET", "/api/health"),
        ("GET", "/api/system/status"),
        ("GET", "/api/contracts/core.v1"),
        ("GET", "/api/auth/session"),
        ("POST", "/api/auth/identify"),
        ("POST", "/api/auth/bootstrap"),
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/logout"),
    }
)


def _load_main_ast() -> ast.Module:
    source = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    return ast.parse(source, filename="backend/app/main.py")


class PepIntegrationTests(unittest.TestCase):
    def test_all_protected_fastapi_routes_registered_in_central_pep(self) -> None:
        tree = _load_main_ast()
        discovered: list[tuple[str, str, str | None]] = []

        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            route_decs = []
            for dec in node.decorator_list:
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name)
                    and dec.func.value.id == "app"
                    and dec.func.attr in {"get", "post", "put", "patch", "delete"}
                    and dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)
                ):
                    route_decs.append((dec.func.attr.upper(), dec.args[0].value))
            if not route_decs:
                continue

            req_perm: str | None = None
            uses_current_session = False
            for default in node.args.defaults:
                if (
                    isinstance(default, ast.Call)
                    and isinstance(default.func, ast.Name)
                    and default.func.id == "Depends"
                    and default.args
                ):
                    arg = default.args[0]
                    if (
                        isinstance(arg, ast.Call)
                        and isinstance(arg.func, ast.Name)
                        and arg.func.id == "_require_permission"
                        and arg.args
                        and isinstance(arg.args[0], ast.Constant)
                        and isinstance(arg.args[0].value, str)
                    ):
                        req_perm = arg.args[0].value
                    elif isinstance(arg, ast.Name) and arg.id == "_current_session":
                        uses_current_session = True

            for method, path in route_decs:
                if (method, path) in PUBLIC_ROUTES_ALLOWLIST:
                    continue
                if (method, path) == ("GET", "/api/commands"):
                    self.assertTrue(
                        uses_current_session,
                        "GET /api/commands deve depender de _current_session.",
                    )
                    continue
                discovered.append((method, path, req_perm))

        self.assertGreaterEqual(len(discovered), 18)
        for method, path, perm in discovered:
            self.assertIsNotNone(
                perm,
                f"Rota protegida {method} {path} sem _require_permission.",
            )
            assert perm is not None
            policy = resolve_resource_policy(method, path, perm)
            self.assertIsNotNone(
                policy,
                f"Rota protegida {method} {path} ({perm}) ausente em PROTECTED_RESOURCE_POLICIES.",
            )

        # Confirm main.py wires central PEP and fail-closed PolicyAuditError handler.
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("enforce_policy(", main_src)
        self.assertIn("resolve_resource_policy(", main_src)
        self.assertIn("resolve_subject_claims(", main_src)
        self.assertIn("build_effective_role_matrix(", main_src)
        self.assertIn("exception_handler(PolicyAuditError)", main_src)
        self.assertEqual(len(PROTECTED_RESOURCE_POLICIES), len(discovered))

    def test_unregistered_route_and_missing_subject_fail_closed_with_audit(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        subject = resolve_subject_claims(
            user_id="analyst-1",
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
        )
        # Unregistered route fails closed.
        with self.assertRaises(PolicyDeniedError) as ctx_unreg:
            enforce_policy(
                subject=subject,
                resource=resolve_resource_policy("GET", "/api/unknown/bypass", "search:execute"),
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_unreg.exception.reason_code, "DENY_UNREGISTERED_RESOURCE_POLICY")

        # Direct connector service call without subject fails closed and never dispatches adapter.
        registry = build_default_registry(env={}, clock=FIXED_CLOCK)
        with self.assertRaises(PolicyDeniedError) as ctx_no_sub:
            execute_connector_query(
                registry,
                domain="consulta_entidade",
                query="REF-BYPASS",
                actor="anon",
                ip="127.0.0.1",
                audit_writer=audit,
                subject=None,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx_no_sub.exception.reason_code, "DENY_MISSING_SUBJECT_CLAIMS")
        self.assertEqual(len(audit_events), 2)
        self.assertTrue(all(ev["event"] == "ACCESS_DENIED" for ev in audit_events))

    def test_effective_role_matrix_blocks_db_escalation_and_malformed_perms(self) -> None:
        # Extra DB permission not in canonical ROLE_MATRIX is dropped.
        eff = build_effective_role_matrix("analyst", ["search:execute", "audit:read", "root:all"])
        self.assertEqual(eff["analyst"][1], ("search:execute",))

        # Bare string permissions rejected fail-closed.
        self.assertEqual(build_effective_role_matrix("analyst", "search:execute"), {})
        self.assertEqual(build_effective_role_matrix("unknown_role", ["search:execute"]), {})

        # Empty env config yields empty allowlists (fail-closed).
        empty_cfg = TrustedPolicyConfig.from_env({})
        self.assertEqual(empty_cfg.authorized_break_glass_grantors, frozenset())
        self.assertEqual(empty_cfg.authorized_release_authorities, frozenset())

        # Malformed clearance provider marks claims invalid (fail-closed).
        bad_subject = resolve_subject_claims(
            user_id="analyst-1",
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=lambda _u, _r: ("BAD",),  # type: ignore[return-value]
        )
        self.assertFalse(bad_subject.claims_valid)

        # Missing provider fails closed by default (never silently fabricates PUBLICO).
        baseline = resolve_subject_claims(
            user_id="analyst-1",
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=None,
        )
        self.assertFalse(baseline.claims_valid)
        self.assertEqual(baseline.clearance_rank, 0)
        self.assertEqual(baseline.compartments, ())

        # Explicit opt-in legacy baseline yields ONLY PUBLICO with zero compartments.
        legacy_baseline = resolve_subject_claims(
            user_id="analyst-1",
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=None,
            allow_unconfigured_public_baseline=True,
        )
        self.assertTrue(legacy_baseline.claims_valid)
        self.assertEqual(legacy_baseline.clearance_rank, CLEARANCE_PUBLICO)
        self.assertEqual(legacy_baseline.compartments, ())

    def test_main_protected_routes_enforce_mandatory_fail_closed_audit(self) -> None:
        tree = _load_main_ast()
        checked_routes = 0
        found_audit_on_allow_true = False

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_require_permission":
                for call in ast.walk(node):
                    if (
                        isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Name)
                        and call.func.id == "enforce_policy"
                    ):
                        for kw in call.keywords:
                            if (
                                kw.arg == "audit_on_allow"
                                and isinstance(kw.value, ast.Constant)
                                and kw.value.value is True
                            ):
                                found_audit_on_allow_true = True

            if not isinstance(node, ast.FunctionDef):
                continue
            route_decs = [
                (dec.func.attr.upper(), dec.args[0].value)
                for dec in node.decorator_list
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name)
                    and dec.func.value.id == "app"
                    and dec.func.attr in {"get", "post", "put", "patch", "delete"}
                    and dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)
                )
            ]
            if not route_decs:
                continue
            if all((m, p) in PUBLIC_ROUTES_ALLOWLIST for m, p in route_decs):
                continue
            if route_decs == [("GET", "/api/commands")]:
                continue

            checked_routes += len(route_decs)
            for call in ast.walk(node):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)
                    and call.func.id == "_record_audit"
                ):
                    self.fail(
                        f"Rota protegida {route_decs} ({node.name}) usa _record_audit em vez de _audit_protected_fail_closed."
                    )

        self.assertTrue(
            found_audit_on_allow_true,
            "_require_permission deve chamar enforce_policy(..., audit_on_allow=True).",
        )
        self.assertEqual(checked_routes, len(PROTECTED_RESOURCE_POLICIES))
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("UnconfiguredClearanceProvider()", main_src)
        self.assertIn("_audit_protected_fail_closed(", main_src)

    def test_public_and_auth_routes_independent_of_clearance_provider(self) -> None:
        tree = _load_main_ast()
        public_seen: set[tuple[str, str]] = set()

        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            route_decs = [
                (dec.func.attr.upper(), dec.args[0].value)
                for dec in node.decorator_list
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name)
                    and dec.func.value.id == "app"
                    and dec.func.attr in {"get", "post", "put", "patch", "delete"}
                    and dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)
                )
            ]
            for method, path in route_decs:
                if (method, path) not in PUBLIC_ROUTES_ALLOWLIST:
                    continue
                public_seen.add((method, path))
                src = ast.unparse(node)
                self.assertNotIn(
                    "_require_permission",
                    src,
                    f"Rota pública/auth {method} {path} não deve depender do clearance provider.",
                )
                self.assertNotIn(
                    "_build_trusted_subject",
                    src,
                    f"Rota pública/auth {method} {path} não deve bloquear por clearance.",
                )

        self.assertEqual(public_seen, set(PUBLIC_ROUTES_ALLOWLIST))

    def test_route_access_matrix_covers_all_routes_and_aligns_with_pep(self) -> None:
        from app.pep import ROUTE_ACCESS_MATRIX
        from app.security import ROLE_MATRIX

        tree = _load_main_ast()
        discovered: set[tuple[str, str]] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            for dec in node.decorator_list:
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name)
                    and dec.func.value.id == "app"
                    and dec.func.attr in {"get", "post", "put", "patch", "delete"}
                    and dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)
                ):
                    discovered.add((dec.func.attr.upper(), dec.args[0].value))

        # Exact 1-to-1 coverage of all 59 FastAPI route registrations.
        self.assertEqual(discovered, set(ROUTE_ACCESS_MATRIX.keys()))
        self.assertEqual(len(discovered), 59)

        # Public & auth routes explicitly declared (never inferred from missing clearance).
        explicit_non_pep = {
            k
            for k, v in ROUTE_ACCESS_MATRIX.items()
            if v.category in {"public_unauthenticated", "auth_lifecycle"}
        }
        self.assertEqual(explicit_non_pep, set(PUBLIC_ROUTES_ALLOWLIST))

        # Protected routes align 1-to-1 with PROTECTED_RESOURCE_POLICIES.
        protected_in_matrix = {
            k: v
            for k, v in ROUTE_ACCESS_MATRIX.items()
            if v.category in {"protected_public", "protected_admin"}
        }
        self.assertEqual(set(protected_in_matrix.keys()), set(PROTECTED_RESOURCE_POLICIES.keys()))
        for key, meta in protected_in_matrix.items():
            policy = PROTECTED_RESOURCE_POLICIES[key]
            self.assertEqual(meta.required_permission, policy.required_permission)
            self.assertEqual(meta.clearance_rank, policy.clearance_rank)
            self.assertEqual(meta.required_compartments, policy.required_compartments)
            if (
                key[0] in {"POST", "PUT", "PATCH", "DELETE"}
                and key
                not in {
                    ("POST", "/api/metadata/correlate"),
                    ("POST", "/api/connectors/{domain}/query"),
                    ("POST", "/api/connectors/osint/{provider_id}/query"),
                }
            ):
                self.assertEqual(meta.audit_mode, "pre_and_post_atomic")

        # Administrative routes restricted strictly to roles carrying audit:read / access:read.
        self.assertEqual(ROUTE_ACCESS_MATRIX[("GET", "/api/audit")].category, "protected_admin")
        self.assertEqual(ROUTE_ACCESS_MATRIX[("GET", "/api/access/roles")].category, "protected_admin")
        self.assertNotIn("audit:read", ROLE_MATRIX["analyst"][1])
        self.assertNotIn("access:read", ROLE_MATRIX["analyst"][1])
        self.assertNotIn("search:execute", ROLE_MATRIX["auditor"][1])

        # Session-filtered /api/commands returns zero commands when clearance claims are invalid.
        self.assertEqual(ROUTE_ACCESS_MATRIX[("GET", "/api/commands")].category, "session_filtered")




    def test_connector_pep_enforces_clearance_compartments_sod_expiry_and_audit(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        registry = build_default_registry(env={}, clock=FIXED_CLOCK)
        classified_policy = ResourceAttributes(
            resource_id="connector:registo_fiscal:classified",
            required_permission="search:execute",
            clearance_rank=CLEARANCE_SECRETO,
            required_compartments=("OP_ALPHA", "OP_BETA"),
        )
        cfg = TrustedPolicyConfig(
            authorized_break_glass_grantors=frozenset({"sec-officer-1"}),
            authorized_release_authorities=frozenset({"DIR-OPERACOES-01"}),
        )

        # 1. Expired session denied.
        expired = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            token_expires_at_utc=FIXED_NOW - timedelta(seconds=1),
        )
        with self.assertRaises(PolicyDeniedError) as ctx_exp:
            execute_connector_query(
                registry,
                domain="registo_fiscal",
                query="REF-EXP",
                actor="analista.1",
                ip="127.0.0.1",
                audit_writer=audit,
                subject=expired,
                resource_policy=classified_policy,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_exp.exception.reason_code, "DENY_CLAIMS_EXPIRED")

        # 2. Partial compartment denied even with rank 4.
        partial = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_ALPHA",
                    granted_at_utc=FIXED_NOW - timedelta(hours=1),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            token_expires_at_utc=VALID_EXP,
        )
        with self.assertRaises(PolicyDeniedError) as ctx_comp:
            execute_connector_query(
                registry,
                domain="registo_fiscal",
                query="REF-PART",
                actor="analista.1",
                ip="127.0.0.1",
                audit_writer=audit,
                subject=partial,
                resource_policy=classified_policy,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_comp.exception.reason_code, "DENY_COMPARTMENT_MISSING")

        # 3. Technical admin SoD denied even with rank 4 and all compartments.
        both_grants = (
            CompartmentGrant(
                compartment_code="OP_ALPHA",
                granted_at_utc=FIXED_NOW - timedelta(hours=1),
                granted_by_user_id="sec-officer-1",
            ),
            CompartmentGrant(
                compartment_code="OP_BETA",
                granted_at_utc=FIXED_NOW - timedelta(hours=1),
                granted_by_user_id="sec-officer-1",
            ),
        )
        admin = SubjectClaims(
            user_id="admin-1",
            role_id="administrator",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=both_grants,
            token_expires_at_utc=VALID_EXP,
        )
        with self.assertRaises(PolicyDeniedError) as ctx_sod:
            execute_connector_query(
                registry,
                domain="registo_fiscal",
                query="REF-ADMIN",
                actor="admin.1",
                ip="127.0.0.1",
                audit_writer=audit,
                subject=admin,
                resource_policy=classified_policy,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_sod.exception.reason_code, "DENY_SOD_TECHNICAL_ADMIN")

        # 4. Authorized analyst with BOTH active compartments succeeds.
        analyst_ok = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            compartments=both_grants,
            token_expires_at_utc=VALID_EXP,
        )
        env_ok = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query=f"REF-{CANARY_SECRET}",
            correlation_id="corr-pep-ok",
            actor="analista.1",
            ip="127.0.0.1",
            audit_writer=audit,
            subject=analyst_ok,
            resource_policy=classified_policy,
            policy_config=cfg,
            now_utc=FIXED_NOW,
        )
        self.assertEqual(env_ok.status.value, "SIMULADO")
        self.assertEqual(env_ok.correlation_id, "corr-pep-ok")

        # 5. get_connectors_status denies auditor when subject supplied.
        auditor = SubjectClaims(
            user_id="auditor-1",
            role_id="auditor",
            clearance_rank=CLEARANCE_RESERVADO,
            token_expires_at_utc=VALID_EXP,
        )
        with self.assertRaises(PolicyDeniedError) as ctx_aud:
            get_connectors_status(
                registry,
                subject=auditor,
                actor="auditor.1",
                ip="127.0.0.1",
                audit_writer=audit,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_aud.exception.reason_code, "DENY_RBAC_PERMISSION")

        # 6. Audit write failure during PEP check fails closed (AuditPersistenceError / PolicyAuditError).
        def broken_audit(*_args: Any) -> None:
            raise OSError("audit db down")

        with self.assertRaises(AuditPersistenceError):
            execute_connector_query(
                registry,
                domain="consulta_entidade",
                query="REF-AUDIT-FAIL",
                actor="analista.1",
                ip="127.0.0.1",
                audit_writer=broken_audit,
                subject=analyst_ok,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )

        with self.assertRaises(PolicyAuditError):
            enforce_policy(
                subject=auditor,
                resource=resolve_resource_policy("GET", "/api/search", "search:execute"),
                actor="auditor.1",
                ip="127.0.0.1",
                audit_writer=broken_audit,
                policy_config=cfg,
                now_utc=FIXED_NOW,
            )

        # Confirm zero query/secret leakage in audit events.
        serialized = json.dumps(audit_events)
        self.assertNotIn(CANARY_SECRET, serialized)
        self.assertNotIn("REF-ADMIN", serialized)

    def test_enforced_tear_line_is_deeply_immutable_and_audited(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        cfg = TrustedPolicyConfig(
            authorized_release_authorities=frozenset({"DIR-OPERACOES-01"}),
        )
        original = {
            "id": "REC-TL-1",
            "is_synthetic": False,
            "details": {"region": "Luanda", "secret_token": CANARY_SECRET},
            "tags": ["prioridade"],
        }
        snapshot = copy.deepcopy(original)

        proj = enforce_tear_line_projection(
            original,
            origin_classification="SECRETO",
            target_classification="RESERVADO",
            release_authority="DIR-OPERACOES-01",
            actor="analista.1",
            ip="127.0.0.1",
            audit_writer=audit,
            policy_config=cfg,
            allowed_fields=("id", "is_synthetic", "details.region", "tags"),
            correlation_id="corr-tl-child",
            parent_correlation_id="corr-tl-parent",
            is_synthetic=False,
            projected_at_utc=FIXED_NOW,
        )

        # Deep immutability prevents accidental mutation of projection result.
        with self.assertRaises(TypeError):
            proj.payload["id"] = "MUTADO"  # type: ignore[index]
        with self.assertRaises(TypeError):
            proj.payload["details"]["region"] = "MUTADO"
        with self.assertRaises(AttributeError):
            proj.payload["tags"].append("MUTADO")

        # Exported dict copy is mutable JSON-serializable without mutating projection or original.
        exported = proj.to_dict()
        exported["payload"]["tags"].append("copia")
        self.assertEqual(original, snapshot)
        self.assertEqual(proj.payload["tags"], ("prioridade",))
        self.assertEqual(len(audit_events), 1)
        self.assertEqual(audit_events[0]["event"], "TEAR_LINE_PROJECTED")
        self.assertNotIn(CANARY_SECRET, json.dumps(audit_events))

        # Unauthorized authority is denied and audited as TEAR_LINE_DENIED.
        with self.assertRaises(ValueError):
            enforce_tear_line_projection(
                original,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="AUTORIDADE-FALSA",
                actor="analista.1",
                ip="127.0.0.1",
                audit_writer=audit,
                policy_config=cfg,
                allowed_fields=("id",),
            )
        self.assertEqual(audit_events[1]["event"], "TEAR_LINE_DENIED")

        # Audit persistence failure on tear-line fails closed.
        with self.assertRaises(PolicyAuditError):
            enforce_tear_line_projection(
                original,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="DIR-OPERACOES-01",
                actor="analista.1",
                ip="127.0.0.1",
                audit_writer=lambda *_a: (_ for _ in ()).throw(OSError("db down")),
                policy_config=cfg,
                allowed_fields=("id",),
            )

    def test_list_roles_intersects_canonical_matrix_and_fails_closed(self) -> None:
        tree = _load_main_ast()
        fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        self.assertIn("_serialize_effective_roles", fns)
        self.assertIn("list_roles", fns)

        # Verify list_roles delegates to _serialize_effective_roles and fails closed with 503.
        list_roles_src = ast.unparse(fns["list_roles"])
        self.assertIn("_serialize_effective_roles(", list_roles_src)
        self.assertIn("status_code=503", list_roles_src)

        # Compile and execute the exact helper from backend/app/main.py.
        helper_mod = ast.Module(body=[fns["_serialize_effective_roles"]], type_ignores=[])
        ns: dict[str, Any] = {"build_effective_role_matrix": build_effective_role_matrix}
        exec(compile(helper_mod, "backend/app/main.py", "exec"), ns)
        serialize = ns["_serialize_effective_roles"]

        # 1. Valid intersection + canonical labels + deterministic sorting (roles & permissions).
        result = serialize(
            [
                ("auditor", ["jobs:read", "access:read", "audit:read"]),
                ("administrator", ["shell:access", "access:read", "audit:read"]),
            ]
        )
        self.assertEqual(
            result,
            [
                {
                    "id": "administrator",
                    "label": "Administrador do Sistema",
                    "permissions": ["access:read", "audit:read", "shell:access"],
                },
                {
                    "id": "auditor",
                    "label": "Auditor de Segurança",
                    "permissions": ["access:read", "audit:read", "jobs:read"],
                },
            ],
        )

        # 2. Tampered extra permissions stripped; unknown role filtered out.
        sanitized = serialize(
            [
                ("auditor", ["audit:read", "metadata:write", "super:root"]),
                ("superadmin", ["*", "audit:read"]),
            ]
        )
        self.assertEqual(
            sanitized,
            [
                {
                    "id": "auditor",
                    "label": "Auditor de Segurança",
                    "permissions": ["audit:read"],
                }
            ],
        )

        # 3. Malformed / duplicate DB rows fail closed with ValueError (-> HTTP 503).
        malformed_cases = [
            [(None, ["audit:read"])],
            [("   ", ["audit:read"])],
            [(123, ["audit:read"])],
            [("auditor", None)],
            [("auditor", "audit:read")],
            [("auditor", b"audit:read")],
            [("auditor", ["audit:read", None])],
            [("auditor", ["audit:read", "   "])],
            [("auditor", ["audit:read", 42])],
            [("auditor", ["audit:read"]), ("auditor", ["access:read"])],
        ]
        for bad_rows in malformed_cases:
            with self.assertRaises(ValueError, msg=f"Esperava fail-closed para {bad_rows!r}"):
                serialize(bad_rows)


if __name__ == "__main__":
    unittest.main()

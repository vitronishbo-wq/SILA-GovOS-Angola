from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.pep import build_effective_role_matrix  # noqa: E402
from app.security import ROLE_MATRIX  # noqa: E402

MAIN_PY = ROOT / "backend" / "app" / "main.py"


def _load_list_audit_and_sanitizer() -> tuple[str, str]:
    src = MAIN_PY.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(MAIN_PY))
    fns = {
        n.name: ast.unparse(n)
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    return fns["list_audit"], fns["_sanitize_audit_detail"]


class AuditScopeSeparationContractTests(unittest.TestCase):
    def test_role_matrix_declares_explicit_audit_global_permission_and_excludes_analyst(self) -> None:
        self.assertIn("audit:read", ROLE_MATRIX["administrator"][1])
        self.assertIn("audit:read:global", ROLE_MATRIX["administrator"][1])
        self.assertIn("audit:read", ROLE_MATRIX["auditor"][1])
        self.assertIn("audit:read:global", ROLE_MATRIX["auditor"][1])
        self.assertNotIn("audit:read", ROLE_MATRIX["analyst"][1])
        self.assertNotIn("audit:read:global", ROLE_MATRIX["analyst"][1])

    def test_admin_without_explicit_global_permission_does_not_receive_it_automatically(self) -> None:
        # DB row gives administrator audit:read ONLY (omitting audit:read:global)
        effective = build_effective_role_matrix("administrator", ["shell:access", "audit:read"])
        eff_perms = set(effective["administrator"][1])
        self.assertIn("audit:read", eff_perms)
        self.assertNotIn("audit:read:global", eff_perms)

        # DB row trying to inject audit:read:global onto analyst is dropped
        analyst_eff = build_effective_role_matrix("analyst", ["search:execute", "audit:read", "audit:read:global"])
        analyst_perms = set(analyst_eff["analyst"][1])
        self.assertNotIn("audit:read", analyst_perms)
        self.assertNotIn("audit:read:global", analyst_perms)

    def test_fastapi_list_audit_enforces_scope_actor_filter_before_pagination_and_fail_closed(self) -> None:
        list_audit_src, _sanitizer_src = _load_list_audit_and_sanitizer()

        # Defaults strictly to operational and enforces explicit audit:read:global permission
        self.assertIn("default='operational'", list_audit_src)
        self.assertIn("offset: int=Query(default=0, ge=0)", list_audit_src)
        self.assertIn("key.lower() in _AUDIT_ACTOR_OVERRIDE_PARAMS_LOWER", list_audit_src)
        self.assertIn("_AUDIT_GLOBAL_PERMISSION not in effective_perms", list_audit_src)
        self.assertNotIn("role_id == 'administrator'", list_audit_src)
        self.assertNotIn('role_id == "administrator"', list_audit_src)
        self.assertNotIn("role == 'administrator'", list_audit_src)

        # Actor filter applies to both count_stmt and stmt BEFORE offset/limit and hasMore
        self.assertIn("func.lower(AuditEvent.actor) == actor_key", list_audit_src)
        self.assertIn("count_stmt = count_stmt.where(func.lower(AuditEvent.actor) == actor_key)", list_audit_src)
        self.assertIn("db.scalar(count_stmt)", list_audit_src)
        self.assertIn(".offset(offset).limit(limit)", list_audit_src)
        self.assertIn("'hasMore': has_more", list_audit_src)

        # Single non-recursive fail-closed audit write + read-only sanitizer
        self.assertEqual(list_audit_src.count("'AUDIT_VIEWED'"), 1)
        self.assertIn("_audit_protected_fail_closed(", list_audit_src)
        self.assertIn("_sanitize_audit_detail(ev.detail)", list_audit_src)
        self.assertNotIn("db.delete(", list_audit_src)
        self.assertNotIn("update(", list_audit_src)

    def test_audit_detail_sanitizer_patterns_redact_credentials_and_tokens(self) -> None:
        import json
        from typing import Any

        src = MAIN_PY.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(MAIN_PY))
        target_names = {
            "_AUDIT_SENSITIVE_KEY_RE",
            "_AUDIT_QUOTED_KV_RE",
            "_AUDIT_KV_SECRET_RE",
            "_AUDIT_AUTH_SCHEME_RE",
            "_AUDIT_KEY_TOKEN_RE",
            "_sanitize_audit_text",
            "_redact_audit_json_value",
            "_sanitize_audit_detail",
        }
        selected = [
            node
            for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in target_names)
            or (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id in target_names for t in node.targets)
            )
        ]
        mod = ast.Module(body=selected, type_ignores=[])
        ns: dict[str, Any] = {"re": re, "json": json, "Any": Any}
        exec(compile(mod, str(MAIN_PY), "exec"), ns)
        sanitize = ns["_sanitize_audit_detail"]

        samples = [
            json.dumps(
                {
                    "auth": {"password": "MyJsonPassword!99", "token": "tok-json-999", "api_key": "key-json-888"},
                    "headers": {"authorization": "Basic dXNlcjpwYXNz", "cookie": "sinse_session=abc123def"},
                    "nested": [{"secret": "DeepSecretXYZ", "refresh_token": "rt-777"}],
                }
            ),
            'Falha upstream: {"secret":"EmbeddedSecretXYZ","refresh_token":"rt-888"}',
            "Consulta password=MyPass123 token:abcXYZ Bearer eyJhbGciOiJIUzI1 Basic dXNlcjoxMjM= sk-1234567890abcdef ghp_1234567890abcdef AIza1234567890abcdef",
        ]
        leaks = (
            "MyJsonPassword!99",
            "tok-json-999",
            "key-json-888",
            "dXNlcjpwYXNz",
            "abc123def",
            "DeepSecretXYZ",
            "rt-777",
            "EmbeddedSecretXYZ",
            "rt-888",
            "MyPass123",
            "abcXYZ",
            "eyJhbGciOiJIUzI1",
            "dXNlcjoxMjM=",
            "sk-1234567890",
            "ghp_1234567890",
            "AIza1234567890",
        )
        for sample in samples:
            cleaned = sanitize(sample)
            for leak in leaks:
                self.assertNotIn(leak, cleaned, f"Leak '{leak}' found in '{cleaned}'")


if __name__ == "__main__":
    unittest.main()

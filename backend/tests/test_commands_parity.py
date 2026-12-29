"""Parity and PEP schema checks for GET /api/commands vs canonical server/core.ts."""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN_PY = ROOT / "backend" / "app" / "main.py"
CORE_TS = ROOT / "server" / "core.ts"
COMMAND_SEARCH_TSX = ROOT / "src" / "components" / "CommandSearch.tsx"

EXPECTED_IDS = [
    "open-search",
    "open-document",
    "open-audit",
    "open-access",
    "open-access-tearline",
    "open-connectors",
    "open-workspace",
    "open-geo",
    "open-watchlists",
    "open-status",
]


def _parse_fastapi_commands() -> list[dict[str, object]]:
    tree = ast.parse(MAIN_PY.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "list_commands":
            for stmt in node.body:
                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name) and target.id == "catalog":
                            return ast.literal_eval(stmt.value)
    raise AssertionError("list_commands catalog not found in backend/app/main.py")


def _parse_express_commands() -> list[dict[str, object]]:
    src = CORE_TS.read_text(encoding="utf-8")
    match = re.search(
        r"export const COMMAND_CATALOG:\s*CommandDefinition\[\]\s*=\s*\[(.*?)\];",
        src,
        re.DOTALL,
    )
    if not match:
        raise AssertionError("COMMAND_CATALOG not found in server/core.ts")
    block = match.group(1)
    entries: list[dict[str, object]] = []
    for obj_match in re.finditer(r"\{([^{}]+)\}", block, re.DOTALL):
        body = obj_match.group(1)
        item: dict[str, object] = {}
        for field in (
            "id",
            "label",
            "category",
            "shortcut",
            "requiredPermission",
            "windowType",
            "description",
        ):
            m = re.search(rf"\b{field}:\s*'([^']*)'", body)
            if m:
                item[field] = m.group(1)
        avail = re.search(r"\bavailable:\s*(true|false)\b", body)
        if avail:
            item["available"] = avail.group(1) == "true"
        entries.append(item)
    return entries


class TestCommandsParity(unittest.TestCase):
    def test_exact_9_commands_match_server_core_ts(self) -> None:
        fastapi_cmds = _parse_fastapi_commands()
        express_cmds = _parse_express_commands()

        self.assertEqual([c["id"] for c in express_cmds], EXPECTED_IDS)
        self.assertEqual([c["id"] for c in fastapi_cmds], EXPECTED_IDS)
        self.assertEqual(fastapi_cmds, express_cmds)

    def test_command_schema_and_required_fields_for_command_search(self) -> None:
        required_keys = {
            "id",
            "label",
            "category",
            "requiredPermission",
            "windowType",
            "available",
            "description",
        }
        allowed_keys = required_keys | {"shortcut"}
        fastapi_cmds = _parse_fastapi_commands()

        for cmd in fastapi_cmds:
            keys = set(cmd.keys())
            self.assertTrue(required_keys.issubset(keys), f"Missing keys in {cmd.get('id')}")
            self.assertTrue(keys.issubset(allowed_keys), f"Unexpected keys in {cmd.get('id')}")
            self.assertIs(cmd["available"], True)

        command_search_src = COMMAND_SEARCH_TSX.read_text(encoding="utf-8")
        self.assertIn("open-access-tearline", command_search_src)
        self.assertIn(".getCommands()", command_search_src)

    def test_list_commands_preserves_pep_evaluate_access_filtering(self) -> None:
        tree = ast.parse(MAIN_PY.read_text(encoding="utf-8"))
        target_fn = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "list_commands":
                target_fn = node
                break
        self.assertIsNotNone(target_fn)
        assert target_fn is not None

        called_names: set[str] = set()
        for child in ast.walk(target_fn):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                called_names.add(child.func.id)

        self.assertIn("_build_trusted_subject", called_names)
        self.assertIn("build_effective_role_matrix", called_names)
        self.assertIn("evaluate_access", called_names)
        self.assertIn("ResourceAttributes", called_names)


if __name__ == "__main__":
    unittest.main()

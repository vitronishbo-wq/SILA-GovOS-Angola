"""Offline unit & regression tests for TD-11.L3 SQLAlchemy FTS adapter and /api/search wiring."""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.search.domain import (  # noqa: E402
    SearchCursor,
    SearchPageRequest,
    decode_cursor,
)

ADAPTER_PATH = (
    ROOT / "backend" / "app" / "search" / "infrastructure" / "adapters" / "sqlalchemy_adapter.py"
)
MAIN_PATH = ROOT / "backend" / "app" / "main.py"
ENV_EXAMPLE_PATH = ROOT / ".env.example"
VERIFY_SCRIPT_PATH = ROOT / "scripts" / "verify_search_fts_pg16.sh"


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
        rows: list[dict] | None = None,
        execute_error: Exception | None = None,
    ) -> None:
        self._dialect_name = dialect_name
        self._rows = rows or []
        self._execute_error = execute_error
        self.calls: list[tuple[str, dict]] = []
        self.rollback_count = 0

    def get_bind(self) -> _FakeBind:
        return _FakeBind(self._dialect_name)

    def execute(self, statement: _FakeText, params: dict) -> _FakeResult:
        self.calls.append((statement.text, dict(params)))
        if self._execute_error is not None:
            raise self._execute_error
        return _FakeResult([_FakeRow(r) for r in self._rows])

    def rollback(self) -> None:
        self.rollback_count += 1


def _load_adapter_module_with_stub():
    """Load sqlalchemy_adapter with lightweight stubs when SQLAlchemy is absent offline."""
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

    mod_name = "backend.app.search.infrastructure.adapters.sqlalchemy_adapter"
    sys.modules.pop(mod_name, None)
    try:
        import backend.app.search.infrastructure.adapters.sqlalchemy_adapter as adapter_mod
        return adapter_mod, _FakeSQLAlchemyError
    finally:
        for name, prev in inserted.items():
            if prev is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = prev


class SearchFtsAdapterTests(unittest.TestCase):
    def test_adapter_parameterizes_queries_paginates_keyset_and_sanitizes_excerpts(self) -> None:
        adapter_mod, _ = _load_adapter_module_with_stub()
        now = datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc)
        rows = [
            {
                "id": "rec-3",
                "record_key": "DOC-003",
                "entity_type": "documento",
                "entity_ref": "REF-LUANDA-3",
                "provenance": "<b>SINSE</b>",
                "source_ref": "SRC-003",
                "tags_json": '["luanda", "porto"]',
                "updated_at": now,
                "rank_score": 0.92,
            },
            {
                "id": "rec-2",
                "record_key": "DOC-002",
                "entity_type": "evento",
                "entity_ref": "REF-LUANDA-2",
                "provenance": "SINSE",
                "source_ref": "SRC-002",
                "tags_json": "malformed-json",
                "updated_at": now,
                "rank_score": 0.71,
            },
        ]
        session = _FakeSession(dialect_name="postgresql", rows=rows)
        adapter = adapter_mod.SqlAlchemySearchAdapter(session)

        payload = "Luanda' OR 1=1; --"
        page = adapter.search_page(SearchPageRequest(query=payload, scope="documents", limit=1))

        self.assertEqual(page["engine"], "pg_fts_portuguese_trgm")
        self.assertEqual(page["limit"], 1)
        self.assertTrue(page["hasMore"])
        self.assertIsNotNone(page["nextCursor"])
        self.assertEqual(len(page["items"]), 1)
        self.assertEqual(page["items"][0]["id"], "rec-3")
        self.assertEqual(page["items"][0]["tags"], ["luanda", "porto"])
        self.assertNotIn("<b>", page["items"][0]["excerpt"])
        self.assertFalse(page["items"][0]["isSynthetic"])

        sql_text, params = session.calls[0]
        self.assertNotIn("OR 1=1", sql_text)
        self.assertNotIn("Luanda", sql_text)
        self.assertIn("websearch_to_tsquery('portuguese', :fts_query)", sql_text)
        self.assertEqual(params["limit_plus_one"], 2)

        cursor = decode_cursor(page["nextCursor"])
        self.assertEqual(cursor.record_id, "rec-3")
        self.assertEqual(cursor.rank_score, 0.92)

        # Second page passes cursor params cleanly and handles malformed tags_json defensively
        session2 = _FakeSession(dialect_name="postgresql", rows=[rows[1]])
        adapter2 = adapter_mod.SqlAlchemySearchAdapter(session2)
        p2 = adapter2.search_page(
            SearchPageRequest(query="Luanda", scope="all", limit=1, cursor=page["nextCursor"])
        )
        self.assertFalse(p2["hasMore"])
        self.assertIsNone(p2["nextCursor"])
        self.assertEqual(p2["items"][0]["scope"], "events")
        self.assertEqual(p2["items"][0]["tags"], [])
        self.assertEqual(session2.calls[0][1]["cursor_id"], "rec-3")

    def test_adapter_fails_honestly_on_non_pg_dialect_and_db_error(self) -> None:
        adapter_mod, fake_sa_err = _load_adapter_module_with_stub()

        sqlite_session = _FakeSession(dialect_name="sqlite")
        with self.assertRaises(adapter_mod.SearchIndexUnavailableError) as ctx:
            adapter_mod.SqlAlchemySearchAdapter(sqlite_session).search_page(
                SearchPageRequest(query="Luanda", scope="all")
            )
        self.assertEqual(ctx.exception.code, "SEARCH_INDEX_UNAVAILABLE")

        broken_session = _FakeSession(
            dialect_name="postgresql",
            execute_error=fake_sa_err("function sinse_metadata_search_tsv does not exist"),
        )
        with self.assertRaises(adapter_mod.SearchIndexUnavailableError):
            adapter_mod.SqlAlchemySearchAdapter(broken_session).search_page(
                SearchPageRequest(query="Luanda", scope="all")
            )
        self.assertEqual(broken_session.rollback_count, 1)

    def test_env_flag_fail_closed_and_api_search_wiring_invariants(self) -> None:
        env_text = ENV_EXAMPLE_PATH.read_text(encoding="utf-8")
        self.assertIn("SEARCH_FTS_PG_ENABLED=false", env_text)

        main_src = MAIN_PATH.read_text(encoding="utf-8")
        self.assertIn("def _parse_search_fts_pg_enabled(", main_src)
        self.assertIn('os.environ.get("SEARCH_FTS_PG_ENABLED", "false")', main_src)
        self.assertIn("decode_cursor(cursor_clean)", main_src)
        self.assertIn("SqlAlchemySearchAdapter(db)", main_src)
        self.assertIn("ReferenceSearchAdapter(eligible_docs)", main_src)
        self.assertIn('"nextCursor": page["nextCursor"]', main_src)
        self.assertIn('"hasMore": page["hasMore"]', main_src)
        self.assertIn('"engine": page["engine"]', main_src)

        # Verify helper parses strictly via AST exec
        tree = ast.parse(main_src)
        helper_src = None
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "_parse_search_fts_pg_enabled":
                helper_src = ast.get_source_segment(main_src, node)
                break
        self.assertIsNotNone(helper_src)
        ns: dict = {"os": __import__("os")}
        exec(helper_src, ns)  # noqa: S102
        parse_fn = ns["_parse_search_fts_pg_enabled"]
        self.assertFalse(parse_fn(""))
        self.assertFalse(parse_fn("false"))
        self.assertFalse(parse_fn("maybe"))
        self.assertTrue(parse_fn("true"))
        self.assertTrue(parse_fn("1"))
        self.assertTrue(parse_fn("YES"))

    def test_verify_search_fts_pg16_script_and_alembic_isolation(self) -> None:
        self.assertTrue(VERIFY_SCRIPT_PATH.exists())
        script = VERIFY_SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertIn("0010_search_fts_pg16.sql", script)
        self.assertIn("pg_trgm", script)
        self.assertIn("sinse_metadata_search_tsv", script)
        self.assertIn("SqlAlchemySearchAdapter", script)
        self.assertIn("Refusing to run draft FTS verification against production", script)
        # Active Alembic chain remains untouched
        alembic_versions = sorted(p.name for p in (ROOT / "backend" / "alembic" / "versions").glob("*.py"))
        self.assertEqual(alembic_versions[-1], "0009_watchlists_outbox_persistence.py")

    def test_architecture_boundaries_clean_for_search_module(self) -> None:
        forbidden = {"sqlalchemy", "fastapi", "psycopg", "psycopg2", "requests", "httpx", "grpc"}
        for name in ("domain.py", "ports.py", "reference_adapter.py"):
            path = ROOT / "backend" / "app" / "search" / name
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])
            self.assertEqual(imports & forbidden, set(), f"Forbidden import in {name}")


if __name__ == "__main__":
    unittest.main()

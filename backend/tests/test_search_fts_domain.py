"""Offline unit tests for TD-11 pure search domain and PG16 FTS draft SQL invariants."""

from __future__ import annotations

import ast
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.search.domain import (  # noqa: E402
    InvalidSearchCursorError,
    SearchCursor,
    SearchPageRequest,
    build_pg_fts_plan,
    build_safe_excerpt,
    decode_cursor,
    encode_cursor,
    normalize_search_query,
    paginate_ranked_records,
    tokenize_portuguese_terms,
)

FORBIDDEN_INFRA_IMPORTS = {
    "sqlalchemy",
    "fastapi",
    "psycopg",
    "psycopg2",
    "httpx",
    "requests",
    "grpc",
    "sqlite3",
    "uvicorn",
    "pydantic",
}


class SearchFtsDomainTests(unittest.TestCase):
    def test_domain_module_has_zero_infrastructure_imports(self) -> None:
        domain_path = ROOT / "backend" / "app" / "search" / "domain.py"
        tree = ast.parse(domain_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_INFRA_IMPORTS, set())

    def test_query_normalization_and_portuguese_tokenization(self) -> None:
        raw = "  Porto\x00 de Luanda; DROP TABLE metadata_records & (segurança | 'teste')!  "
        cleaned = normalize_search_query(raw)
        self.assertNotIn(";", cleaned)
        self.assertNotIn("'", cleaned)
        self.assertNotIn("&", cleaned)
        self.assertNotIn("|", cleaned)
        self.assertNotIn("\x00", cleaned)

        terms = tokenize_portuguese_terms("Relatório de segurança no Porto de Luanda")
        self.assertIn("relatorio", terms)
        self.assertIn("seguranca", terms)
        self.assertIn("porto", terms)
        self.assertIn("luanda", terms)
        self.assertNotIn("de", terms)
        self.assertNotIn("no", terms)

        self.assertEqual(len(normalize_search_query("a" * 500)), 120)

    def test_cursor_round_trip_and_tamper_rejection(self) -> None:
        cursor = SearchCursor(rank_score=0.75, updated_at="2026-12-29T10:00:00Z", record_id="doc-001")
        token = encode_cursor(cursor)
        decoded = decode_cursor(token)
        self.assertEqual(decoded.rank_score, 0.75)
        self.assertEqual(decoded.updated_at, "2026-12-29T10:00:00Z")
        self.assertEqual(decoded.record_id, "doc-001")

        for bad in ("", "!!!not-base64!!!", "e30", "a" * 2000, token + "\n"):
            with self.assertRaises(InvalidSearchCursorError):
                decode_cursor(bad)

        with self.assertRaises(InvalidSearchCursorError):
            SearchCursor(rank_score=-0.1, updated_at="2026-12-29T10:00:00Z", record_id="doc-001")
        with self.assertRaises(InvalidSearchCursorError):
            SearchCursor(rank_score=float("nan"), updated_at="2026-12-29T10:00:00Z", record_id="doc-001")

    def test_parameterized_pg_fts_plan_never_interpolates_user_input(self) -> None:
        payload = "Luanda' OR 1=1; --"
        cursor_token = encode_cursor(
            SearchCursor(rank_score=0.5, updated_at="2026-12-29T09:00:00Z", record_id="rec-1")
        )
        req = SearchPageRequest(query=payload, scope="documents", limit=20, cursor=cursor_token)
        plan = build_pg_fts_plan(req)

        self.assertEqual(plan.engine, "pg_fts_portuguese_trgm")
        self.assertNotIn("OR 1=1", plan.sql)
        self.assertNotIn("Luanda", plan.sql)
        self.assertIn("websearch_to_tsquery('portuguese', :fts_query)", plan.sql)
        self.assertIn("mr.archived = FALSE", plan.sql)
        self.assertIn("mr.entity_type = 'documento'", plan.sql)
        self.assertIn("LIMIT :limit_plus_one", plan.sql)
        self.assertEqual(plan.params["limit_plus_one"], 21)
        self.assertIn("fts_query", plan.params)
        self.assertIn("trgm_query", plan.params)
        self.assertIn("cursor_id", plan.params)

    def test_keyset_pagination_deterministic_with_ties(self) -> None:
        records = [
            {
                "id": f"doc-{i:02d}",
                "scope": "documents",
                "title": "Relatório Porto Luanda",
                "entityType": "documento",
                "entityRef": f"REF-{i:02d}",
                "provenance": "SINSE",
                "sourceRef": f"SRC-{i:02d}",
                "excerpt": "Operação portuária Luanda",
                "tags": ["luanda"],
                "updatedAt": "2026-12-29T12:00:00Z",
            }
            for i in range(5)
        ]
        p1 = paginate_ranked_records(records, SearchPageRequest(query="Luanda", scope="documents", limit=2))
        self.assertEqual([r["id"] for r in p1["items"]], ["doc-04", "doc-03"])
        self.assertTrue(p1["hasMore"])
        self.assertIsNotNone(p1["nextCursor"])

        p2 = paginate_ranked_records(
            records,
            SearchPageRequest(query="Luanda", scope="documents", limit=2, cursor=p1["nextCursor"]),
        )
        self.assertEqual([r["id"] for r in p2["items"]], ["doc-02", "doc-01"])
        self.assertTrue(p2["hasMore"])

        p3 = paginate_ranked_records(
            records,
            SearchPageRequest(query="Luanda", scope="documents", limit=2, cursor=p2["nextCursor"]),
        )
        self.assertEqual([r["id"] for r in p3["items"]], ["doc-00"])
        self.assertFalse(p3["hasMore"])
        self.assertIsNone(p3["nextCursor"])

    def test_safe_excerpt_strips_html_and_bounds_length(self) -> None:
        text = "<script>alert(1)</script>Nota operacional sobre o Porto de Luanda " + ("contexto " * 40)
        excerpt = build_safe_excerpt(text, "Porto Luanda", max_length=120)
        self.assertNotIn("<script>", excerpt)
        self.assertNotIn("</script>", excerpt)
        self.assertLessEqual(len(excerpt), 126)  # includes optional ellipses
        self.assertIn("Porto de Luanda", excerpt)

    def test_draft_sql_invariants_and_isolation_from_alembic(self) -> None:
        draft_path = ROOT / "schemas" / "migrations_draft" / "0010_search_fts_pg16.sql"
        self.assertTrue(draft_path.exists())
        sql = draft_path.read_text(encoding="utf-8")
        self.assertIn("DRAFT ONLY", sql)
        self.assertIn("pg_trgm", sql)
        self.assertIn("to_tsvector('portuguese'", sql)
        self.assertIn("WHERE archived = FALSE", sql)
        self.assertIn("asset_origin = 'ORIGINAL'", sql)
        self.assertIn("storage_status <> 'FAILED'", sql)
        self.assertIn("extractor_mode <> 'DEMO'", sql)
        # Ensure active Alembic chain was not touched
        alembic_versions = sorted(p.name for p in (ROOT / "backend" / "alembic" / "versions").glob("*.py"))
        self.assertEqual(alembic_versions[-1], "0009_watchlists_outbox_persistence.py")

    def test_search_port_purity_and_reference_adapter_fail_closed(self) -> None:
        from backend.app.search.reference_adapter import ReferenceSearchAdapter

        ports_path = ROOT / "backend" / "app" / "search" / "ports.py"
        tree = ast.parse(ports_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_INFRA_IMPORTS, set())

        adapter = ReferenceSearchAdapter(
            [
                {
                    "id": "real-1",
                    "scope": "documents",
                    "title": "Nota Luanda",
                    "excerpt": "<b>Porto</b> de Luanda",
                    "assetOrigin": "ORIGINAL",
                    "storageStatus": "PERSISTED",
                    "extractorMode": "REAL",
                    "updatedAt": "2026-12-29T12:00:00Z",
                },
                {
                    "id": "syn-1",
                    "scope": "documents",
                    "title": "Nota Luanda Sintética",
                    "isSynthetic": True,
                    "updatedAt": "2026-12-29T12:01:00Z",
                },
                {
                    "id": "fail-1",
                    "scope": "documents",
                    "title": "Nota Luanda Falhada",
                    "storageStatus": "FAILED",
                    "updatedAt": "2026-12-29T12:02:00Z",
                },
                {
                    "id": "demo-1",
                    "scope": "documents",
                    "title": "Nota Luanda Demo",
                    "extractorMode": "DEMO",
                    "updatedAt": "2026-12-29T12:03:00Z",
                },
            ]
        )
        res = adapter.search_page(SearchPageRequest(query="Luanda", scope="documents"))
        self.assertEqual(res["engine"], "offline_reference_keyset")
        self.assertEqual(res["targetPgEngine"], "pg_fts_portuguese_trgm")
        self.assertEqual([item["id"] for item in res["items"]], ["real-1"])
        self.assertNotIn("<b>", res["items"][0]["excerpt"])


if __name__ == "__main__":
    unittest.main()

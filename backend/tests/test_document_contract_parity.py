from __future__ import annotations

import ast
import unittest
from pathlib import Path

from backend.app.demo_documents import (
    DOCUMENT_ORIGIN_DEMO,
    DOCUMENT_ORIGIN_PERSISTED,
    DOCUMENT_ORIGIN_UNAVAILABLE,
    OBJECT_STORAGE_STATUS,
    STORAGE_UNAVAILABLE_CODE,
    build_storage_unavailable_payload,
    is_synthetic_demo_documents_enabled,
    resolve_documents_source,
)

ROOT = Path(__file__).resolve().parents[2]


class DocumentContractParityTests(unittest.TestCase):
    def test_is_synthetic_demo_documents_enabled_is_explicit_and_disabled_in_production(self) -> None:
        self.assertFalse(is_synthetic_demo_documents_enabled(app_env="development", env={}))
        self.assertFalse(
            is_synthetic_demo_documents_enabled(
                app_env="development", env={"SINSE_DEMO_DOCUMENTS": "false"}
            )
        )
        self.assertTrue(
            is_synthetic_demo_documents_enabled(
                app_env="development", env={"SINSE_DEMO_DOCUMENTS": "true"}
            )
        )
        self.assertTrue(
            is_synthetic_demo_documents_enabled(
                app_env="staging", env={"SINSE_DEMO_DOCUMENTS": "1"}
            )
        )
        # ALWAYS disabled in production even if flag is set
        self.assertFalse(
            is_synthetic_demo_documents_enabled(
                app_env="production", env={"SINSE_DEMO_DOCUMENTS": "true"}
            )
        )
        self.assertFalse(
            is_synthetic_demo_documents_enabled(
                app_env="development",
                env={"NODE_ENV": "production", "SINSE_DEMO_DOCUMENTS": "true"},
            )
        )

    def test_resolve_documents_source_separates_empty_store_demo_and_unavailable(self) -> None:
        # Legitimate empty available store -> 200 [] (NOT synthetic, NOT 503)
        empty = resolve_documents_source([], allow_synthetic_fallback=True)
        self.assertTrue(empty["available"])
        self.assertEqual(empty["docs"], [])
        self.assertTrue(empty["sourceConnected"])
        self.assertFalse(empty["isSynthetic"])
        self.assertEqual(empty["origin"], DOCUMENT_ORIGIN_PERSISTED)
        self.assertEqual(empty["objectStorageStatus"], OBJECT_STORAGE_STATUS)

        # Populated available store -> persisted metadata
        populated = resolve_documents_source(
            [
                {
                    "id": "doc-real-1",
                    "recordKey": "KEY-01",
                    "version": 1,
                    "entityType": "documento",
                    "entityRef": "ENT-01",
                    "provenance": "FONTE-REAL",
                    "sourceRef": "SRC-01",
                    "updatedAt": "2026-12-26T12:00:00Z",
                    "tags": ["real"],
                    "attributes": {"nota": "ok"},
                }
            ],
            allow_synthetic_fallback=False,
        )
        self.assertTrue(populated["available"])
        self.assertEqual(len(populated["docs"]), 1)
        self.assertTrue(populated["sourceConnected"])
        self.assertFalse(populated["isSynthetic"])
        self.assertEqual(populated["origin"], DOCUMENT_ORIGIN_PERSISTED)

        # Unavailable store without explicit opt-in -> fail-closed 503 payload
        unavailable = resolve_documents_source(None, allow_synthetic_fallback=False)
        self.assertFalse(unavailable["available"])
        self.assertEqual(unavailable["docs"], [])
        self.assertFalse(unavailable["sourceConnected"])
        self.assertFalse(unavailable["isSynthetic"])
        self.assertEqual(unavailable["origin"], DOCUMENT_ORIGIN_UNAVAILABLE)
        self.assertEqual(unavailable["errorCode"], STORAGE_UNAVAILABLE_CODE)

        payload_503 = build_storage_unavailable_payload()
        self.assertEqual(payload_503["code"], STORAGE_UNAVAILABLE_CODE)
        self.assertFalse(payload_503["sourceConnected"])
        self.assertFalse(payload_503["isSynthetic"])
        self.assertEqual(payload_503["origin"], DOCUMENT_ORIGIN_UNAVAILABLE)
        self.assertEqual(payload_503["objectStorageStatus"], OBJECT_STORAGE_STATUS)

        # Explicit non-prod demo opt-in -> demo-synthetic clearly tagged
        demo = resolve_documents_source(None, allow_synthetic_fallback=True)
        self.assertTrue(demo["available"])
        self.assertGreater(len(demo["docs"]), 0)
        self.assertFalse(demo["sourceConnected"])
        self.assertTrue(demo["isSynthetic"])
        self.assertEqual(demo["origin"], DOCUMENT_ORIGIN_DEMO)
        self.assertEqual(demo["sourceBadge"], "DADOS FICTÍCIOS")
        self.assertEqual(demo["objectStorageStatus"], OBJECT_STORAGE_STATUS)

    def test_fastapi_get_document_returns_additive_provenance_and_503_on_storage_failure(self) -> None:
        main_path = ROOT / "backend" / "app" / "main.py"
        src = main_path.read_text(encoding="utf-8")
        tree = ast.parse(src)

        get_doc_fn = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "get_document"
        )
        fn_src = ast.get_source_segment(src, get_doc_fn) or ""
        self.assertIn('"document": found', fn_src)
        self.assertIn('"sourceConnected": source["sourceConnected"]', fn_src)
        self.assertIn('"isSynthetic": bool(found["isSynthetic"])', fn_src)
        self.assertIn('"origin": source["origin"]', fn_src)
        self.assertIn('"objectStorageStatus": source["objectStorageStatus"]', fn_src)
        self.assertIn("_resolve_document_store_or_503(db)", fn_src)

        helper_fn = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "_resolve_document_store_or_503"
        )
        helper_src = ast.get_source_segment(src, helper_fn) or ""
        self.assertIn("db.rollback()", helper_src)
        self.assertIn("status_code=503", helper_src)
        self.assertIn("build_storage_unavailable_payload", helper_src)
        self.assertIn("is_synthetic_demo_documents_enabled(settings.app_env)", helper_src)


if __name__ == "__main__":
    unittest.main()

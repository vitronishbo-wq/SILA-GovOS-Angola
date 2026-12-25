from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "scripts"))

from app.domain import CORRELATION_RULE_VERSION, correlate_metadata  # noqa: E402
from app.repositories import MemoryCoreRepository  # noqa: E402
from load_demo_seed import (  # noqa: E402
    API_PAYLOAD_KEYS,
    DEFAULT_FIXTURE,
    ensure_demo_safety,
    load_and_validate_fixture,
    run_dry_run,
)


class DemoSeedTests(unittest.TestCase):
    def test_fixture_balanced_contract_valid_and_zero_pii(self) -> None:
        records = load_and_validate_fixture(DEFAULT_FIXTURE)
        self.assertEqual(len(records), 8)
        by_type: dict[str, int] = {}
        for rec in records:
            by_type[rec["entityType"]] = by_type.get(rec["entityType"], 0) + 1
        self.assertEqual(by_type, {"processo": 2, "infraestrutura": 2, "documento": 2, "evento": 2})

    def test_dry_run_deterministic_relationships_and_exclusions(self) -> None:
        records = load_and_validate_fixture(DEFAULT_FIXTURE)
        preview = run_dry_run(records)
        self.assertEqual(preview["processo"]["evaluated_records"], 2)
        self.assertEqual(preview["processo"]["total_matches"], 3)
        self.assertEqual(
            preview["processo"]["rule_ids"],
            ["CORR-ENTITY-01", "CORR-KEY-01", "CORR-WINDOW-01"],
        )
        self.assertEqual(preview["infraestrutura"]["evaluated_records"], 2)
        self.assertEqual(preview["infraestrutura"]["total_matches"], 2)
        self.assertEqual(preview["infraestrutura"]["rule_ids"], ["CORR-ENTITY-01", "CORR-WINDOW-01"])
        # Archived DEMO-DOC-ARQ-02 excluded -> only 1 active documento
        self.assertEqual(preview["documento"]["evaluated_records"], 1)
        self.assertEqual(preview["documento"]["total_matches"], 0)
        # Disjoint eventos -> zero matches
        self.assertEqual(preview["evento"]["evaluated_records"], 2)
        self.assertEqual(preview["evento"]["total_matches"], 0)

    def test_demo_lifecycle_version_history_and_archived_immutability(self) -> None:
        records = load_and_validate_fixture(DEFAULT_FIXTURE)
        repo = MemoryCoreRepository(app_env="test", allow_memory_repo=True)
        created_by_source: dict[str, dict] = {}
        for rec in records:
            payload = {k: rec.get(k) for k in API_PAYLOAD_KEYS}
            created = repo.create_metadata(payload, actor="demo-loader")
            if rec.get("demoRevision"):
                created = repo.update_metadata(created["id"], rec["demoRevision"], actor="demo-loader")
                assert created is not None
            if rec.get("demoArchiveAfterCreate"):
                created = repo.archive_metadata(created["id"], actor="demo-loader")
                assert created is not None
            created_by_source[rec["sourceRef"]] = created

        # Window 1 proof: v1 -> v2 immutable snapshot
        proc_v2 = created_by_source["DEMO-RT-2026-001"]
        history = repo.list_metadata_history(proc_v2["id"])
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["snapshot"]["provenance"], "FONTE-DEMO-RT")
        self.assertEqual(history[1]["snapshot"]["provenance"], "FONTE-DEMO-RT-REV")

        # Window 2 proof: deterministic correlation excludes archived doc
        doc_corr = correlate_metadata(
            repo.list_metadata(entity_type="documento", include_archived=True),
            {"entityType": "documento", "ruleVersion": CORRELATION_RULE_VERSION, "maxResults": 10},
        )
        self.assertEqual(doc_corr["evaluated_records"], 1)
        self.assertEqual(doc_corr["total_matches"], 0)

        # Window 3 proof: archived record cannot be mutated
        archived_doc = created_by_source["DEMO-DOC-2026-002"]
        self.assertTrue(archived_doc["archived"])
        with self.assertRaises(ValueError):
            repo.update_metadata(archived_doc["id"], {"provenance": "TENTATIVA-INVALIDA"}, actor="demo-loader")

    def test_loader_safety_guards_fail_closed(self) -> None:
        with self.assertRaises(RuntimeError):
            ensure_demo_safety("api", confirm_demo=False, allow_prod=False, api_url="http://127.0.0.1:8000")
        with mock.patch.dict(os.environ, {"APP_ENV": "production"}):
            with self.assertRaises(RuntimeError):
                ensure_demo_safety("api", confirm_demo=True, allow_prod=False, api_url="https://example.com")
        with self.assertRaises(RuntimeError):
            ensure_demo_safety("api", confirm_demo=True, allow_prod=False, api_url="")


if __name__ == "__main__":
    unittest.main()

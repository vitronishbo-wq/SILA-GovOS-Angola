from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.domain import (
    ALLOWED_ENTITY_TYPES,
    CONTRACT_VERSION,
    CORRELATION_RULE_IDS,
    CORRELATION_RULE_VERSION,
    DEFAULT_RULE_VERSION,
    assert_no_pii_attributes,
    compute_cross_links,
    correlate_metadata,
    validate_envelope,
    validate_metadata_payload,
)
from app.repositories import MemoryCoreRepository, PersistenceConfigError, resolve_fail_closed_memory_flag


class DomainPhase3Tests(unittest.TestCase):
    def test_contract_loaded_and_aligned_with_render(self) -> None:
        self.assertEqual(CONTRACT_VERSION, "1.0.0")
        self.assertEqual(DEFAULT_RULE_VERSION, "crosslink.v1")
        self.assertEqual(ALLOWED_ENTITY_TYPES, {"processo", "infraestrutura", "documento", "evento"})
        render_text = (ROOT / "render.yaml").read_text(encoding="utf-8")
        m = re.search(r"API_CONTRACT_VERSION\s*\n\s*value:\s*[\"']?([^\"'\s]+)", render_text)
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(m.group(1), CONTRACT_VERSION)
        config_text = (ROOT / "backend" / "app" / "config.py").read_text(encoding="utf-8")
        self.assertIn("api_contract_version: str = CONTRACT_VERSION", config_text)

    def test_envelope_validation(self) -> None:
        valid = {"contractVersion": "1.0.0", "requestId": "req-1", "data": [], "meta": {"total": 0}}
        self.assertEqual(validate_envelope(valid), valid)
        with self.assertRaises(ValueError):
            validate_envelope({"contractVersion": "v1", "requestId": "req-1", "data": []})
        with self.assertRaises(ValueError):
            validate_envelope({"contractVersion": "1.0.0", "requestId": "", "data": []})
        with self.assertRaises(ValueError):
            validate_envelope({"contractVersion": "1.0.0", "requestId": "req-1", "data": [], "extra": True})

    def test_anti_pii_rejects_sensitive_keys(self) -> None:
        with self.assertRaises(ValueError):
            assert_no_pii_attributes({"bi": "000000000LA000"})
        with self.assertRaises(ValueError):
            assert_no_pii_attributes({"latitude": -8.8383})
        assert_no_pii_attributes({"canal": "interno", "prioridade": 2})

    def test_strict_entity_type_attribute_schema(self) -> None:
        et, attrs = validate_metadata_payload("processo", {"canal": " interno ", "prioridade": 2})
        self.assertEqual(et, "processo")
        self.assertEqual(attrs, {"canal": "interno", "prioridade": 2})

        with self.assertRaises(ValueError):
            validate_metadata_payload("desconhecido", {})
        with self.assertRaises(ValueError):
            validate_metadata_payload("processo", {"campoArbitrario": "x"})
        with self.assertRaises(ValueError):
            validate_metadata_payload("processo", {"prioridade": True})
        with self.assertRaises(ValueError):
            validate_metadata_payload("processo", {"prioridade": 9})
        with self.assertRaises(ValueError):
            validate_metadata_payload("infraestrutura", {"bi": "000000000LA000"})

    def test_fail_closed_repository_selection(self) -> None:
        with self.assertRaises(PersistenceConfigError):
            resolve_fail_closed_memory_flag(database_url="", app_env="production", allow_memory_repo=True)
        with self.assertRaises(PersistenceConfigError):
            resolve_fail_closed_memory_flag(database_url="", app_env="development", allow_memory_repo=False)
        self.assertTrue(
            resolve_fail_closed_memory_flag(database_url="", app_env="development", allow_memory_repo=True)
        )

    def test_append_only_versions_pagination_and_archive_immutability(self) -> None:
        repo = MemoryCoreRepository(app_env="test", allow_memory_repo=True)
        a = repo.create_metadata(
            {
                "recordKey": "META-01",
                "entityType": "infraestrutura",
                "entityRef": "NO-LUANDA-01",
                "provenance": "RT",
                "sourceRef": "RT-01",
                "windowStart": "2026-12-20T08:00:00Z",
                "windowEnd": "2026-12-20T12:00:00Z",
                "tags": ["energia"],
                "attributes": {"setor": "energia", "criticidade": 4},
            },
            actor="analista",
        )
        repo.create_metadata(
            {
                "recordKey": "META-02",
                "entityType": "infraestrutura",
                "entityRef": "NO-LUANDA-01",
                "provenance": "RO",
                "sourceRef": "RO-02",
                "windowStart": "2026-12-20T10:00:00Z",
                "windowEnd": "2026-12-20T14:00:00Z",
                "tags": ["energia"],
            },
            actor="analista",
        )
        repo.create_metadata(
            {
                "recordKey": "META-03",
                "entityType": "processo",
                "entityRef": "PROC-01",
                "provenance": "RO",
                "sourceRef": "RO-03",
                "attributes": {"canal": "interno", "prioridade": 3},
            },
            actor="analista",
        )

        # Reject invalid attribute on PATCH/update
        with self.assertRaises(ValueError):
            repo.update_metadata(a["id"], {"attributes": {"arbitrario": "bloqueado"}}, actor="analista")

        updated = repo.update_metadata(a["id"], {"provenance": "RT-Revisto"}, actor="analista")
        assert updated is not None
        self.assertEqual(updated["version"], 2)

        versions = repo.list_metadata_history(a["id"])
        self.assertEqual(len(versions), 2)
        self.assertEqual(versions[0]["version"], 1)
        self.assertEqual(versions[0]["snapshot"]["provenance"], "RT")
        self.assertEqual(versions[1]["version"], 2)
        self.assertEqual(versions[1]["snapshot"]["provenance"], "RT-Revisto")

        # Mutating returned snapshot cannot alter stored history
        versions[0]["snapshot"]["provenance"] = "TAMPERED"
        self.assertEqual(repo.list_metadata_history(a["id"])[0]["snapshot"]["provenance"], "RT")

        # Pagination
        page1, total = repo.list_metadata_page(limit=2, offset=0)
        page2, total2 = repo.list_metadata_page(limit=2, offset=2)
        self.assertEqual(total, 3)
        self.assertEqual(total2, 3)
        self.assertEqual(len(page1), 2)
        self.assertEqual(len(page2), 1)

        # Archive makes record immutable
        archived = repo.archive_metadata(a["id"], actor="analista")
        assert archived is not None
        self.assertTrue(archived["archived"])
        with self.assertRaises(ValueError):
            repo.update_metadata(a["id"], {"provenance": "DEPOIS-ARQUIVO"}, actor="analista")

        res = compute_cross_links(repo.list_metadata(), {"ruleVersion": "crosslink.v1", "minScore": 0.35})
        self.assertEqual(res["matchCount"], 0)

    def test_correlate_metadata_deterministic_traceable_limits_and_pii(self) -> None:
        records = [
            {
                "id": "rec-b",
                "recordKey": "META-KEY-1",
                "entityType": "infraestrutura",
                "entityRef": "NO-LUANDA-01",
                "provenance": "RO",
                "windowStart": "2026-12-20T09:00:00Z",
                "windowEnd": "2026-12-20T12:00:00Z",
                "attributes": {"setor": "energia"},
                "archived": False,
            },
            {
                "id": "rec-a",
                "recordKey": "META-KEY-1",
                "entityType": "infraestrutura",
                "entityRef": "NO-LUANDA-01",
                "provenance": "RT",
                "windowStart": "2026-12-20T10:00:00Z",
                "windowEnd": "2026-12-20T13:00:00Z",
                "attributes": {"setor": "energia"},
                "archived": False,
            },
            {
                "id": "rec-pii",
                "recordKey": "META-KEY-1",
                "entityType": "infraestrutura",
                "entityRef": "NO-LUANDA-01",
                "provenance": "EXT",
                "windowStart": "2026-12-20T10:00:00Z",
                "windowEnd": "2026-12-20T13:00:00Z",
                "attributes": {"bi": "000000000LA000"},
                "archived": False,
            },
            {
                "id": "rec-archived",
                "recordKey": "META-KEY-1",
                "entityType": "infraestrutura",
                "entityRef": "NO-LUANDA-01",
                "provenance": "OLD",
                "windowStart": "2026-12-20T10:00:00Z",
                "windowEnd": "2026-12-20T13:00:00Z",
                "attributes": {},
                "archived": True,
            },
        ]
        criteria = {
            "entityType": "infraestrutura",
            "ruleVersion": CORRELATION_RULE_VERSION,
            "maxResults": 10,
        }
        res1 = correlate_metadata(records, criteria)
        res2 = correlate_metadata(list(reversed(records)), criteria)
        self.assertEqual(res1, res2)
        self.assertEqual(res1["evaluated_records"], 2)
        self.assertEqual(res1["total_matches"], 3)
        self.assertFalse(res1["truncated"])

        for match in res1["matches"]:
            self.assertEqual(
                set(match.keys()),
                {"rule_id", "rule_version", "source_ids", "provenance", "reason", "score"},
            )
            self.assertIn(match["rule_id"], CORRELATION_RULE_IDS)
            self.assertEqual(match["rule_version"], "correlate.v1")
            self.assertEqual(match["source_ids"], ["rec-a", "rec-b"])
            self.assertEqual(match["provenance"], ["RO", "RT"])
            self.assertNotIn("rec-pii", match["source_ids"])
            self.assertNotIn("rec-archived", match["source_ids"])

        # Limit truncation
        capped = correlate_metadata(records, {**criteria, "maxResults": 2})
        self.assertEqual(capped["total_matches"], 3)
        self.assertEqual(len(capped["matches"]), 2)
        self.assertTrue(capped["truncated"])

        # Validation failures (indiscriminate, unknown key, invalid type, bad window, bad maxResults, bad version)
        for bad in (
            {"ruleVersion": "correlate.v1"},
            {"entityType": "infraestrutura", "extra": 1, "ruleVersion": "correlate.v1"},
            {"entityType": "desconhecido", "ruleVersion": "correlate.v1"},
            {"entityType": "infraestrutura", "ruleVersion": "crosslink.v1"},
            {"entityType": "infraestrutura", "maxResults": 0, "ruleVersion": "correlate.v1"},
            {"entityType": "infraestrutura", "maxResults": 101, "ruleVersion": "correlate.v1"},
            {"entityType": "infraestrutura", "maxResults": True, "ruleVersion": "correlate.v1"},
            {
                "windowStart": "2026-12-21T10:00:00Z",
                "windowEnd": "2026-12-20T10:00:00Z",
                "ruleVersion": "correlate.v1",
            },
        ):
            with self.assertRaises(ValueError):
                correlate_metadata(records, bad)


if __name__ == "__main__":
    unittest.main()

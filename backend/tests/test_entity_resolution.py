"""Unit tests for Angolan alias normalization and reversible entity resolution (TD-08.L1)."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from backend.app.entity_resolution.domain import (
    EntityResolutionError,
    compare_angolan_aliases,
    create_merge_record,
    normalize_angolan_alias,
    revert_merge_record,
)

DOMAIN_PATH = Path(__file__).resolve().parents[1] / "app" / "entity_resolution" / "domain.py"
FORBIDDEN_INFRA = frozenset({"sqlalchemy", "psycopg", "fastapi", "httpx", "requests", "sklearn", "torch"})


class EntityResolutionDomainTests(unittest.TestCase):
    def test_zero_infrastructure_or_ml_imports(self) -> None:
        tree = ast.parse(DOMAIN_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_INFRA, set())

    def test_angolan_orthographic_and_legal_suffix_normalization(self) -> None:
        a = normalize_angolan_alias("Kwanza-Norte Logística, Lda.")
        b = normalize_angolan_alias("Cuanza Norte Logistica Limitada")
        self.assertEqual(a.canonical_key, "cuanza norte logistica")
        self.assertEqual(b.canonical_key, "cuanza norte logistica")
        self.assertEqual(a.original, "Kwanza-Norte Logística, Lda.")
        self.assertIn("AO_ORTHO:kwanza->cuanza", a.applied_rules)
        self.assertIn("LEGAL_SUFFIX_STRIP:lda", a.applied_rules)

        cmp = compare_angolan_aliases("Kwanza-Norte Logística, Lda.", "Cuanza Norte Logistica Limitada")
        self.assertEqual(cmp.status, "MATCH_EXACT_CANONICAL")
        self.assertEqual(cmp.similarity_score, 1.0)

    def test_cuando_cubango_and_malanje_variants_match_canonically(self) -> None:
        self.assertEqual(
            compare_angolan_aliases("Kuando Kubango", "Cuando Cubango").status,
            "MATCH_EXACT_CANONICAL",
        )
        self.assertEqual(
            compare_angolan_aliases("Malanje", "Malange").status,
            "MATCH_EXACT_CANONICAL",
        )

    def test_fuzzy_matching_guards_prevent_invented_matches(self) -> None:
        # Short acronyms must never fuzzy match
        short_res = compare_angolan_aliases("BFA", "BPC")
        self.assertEqual(short_res.status, "NO_MATCH")
        self.assertIn("SHORT_TOKEN_EXACT_ONLY", short_res.reasons)

        # Numeric conflicts must never fuzzy match
        num_res = compare_angolan_aliases("Contrato Porto Luanda 102", "Contrato Porto Luanda 103")
        self.assertEqual(num_res.status, "NO_MATCH")
        self.assertIn("NUMERIC_TOKEN_CONFLICT", num_res.reasons)

        # Distinct provinces must not merge
        diff_res = compare_angolan_aliases("Benguela", "Cabinda")
        self.assertEqual(diff_res.status, "NO_MATCH")

        # Typo candidate stays flagged for human review
        fuzzy_res = compare_angolan_aliases("Sonangol Distribuidora", "Sonangol Distribidora")
        self.assertEqual(fuzzy_res.status, "MATCH_CANDIDATE_FUZZY")
        self.assertIn("REQUIRES_HUMAN_REVIEW", fuzzy_res.reasons)

    def test_reversible_merge_ledger_preserves_provenance_and_blocks_mixing(self) -> None:
        match = compare_angolan_aliases("Malanje Transportes, Lda.", "Malange Transportes S.A.")
        before = {"ent-a": {"name": "Malanje Transportes, Lda."}, "ent-b": {"name": "Malange Transportes S.A."}}
        rec = create_merge_record(
            merge_id="mrg-001",
            canonical_entity_id="ent-a",
            merged_entity_id="ent-b",
            match_result=match,
            source_refs=["diario-01", "diario-02"],
            before_snapshot=before,
            canonical_is_synthetic=False,
            merged_is_synthetic=False,
        )
        self.assertEqual(rec.status, "PROPOSED")
        self.assertEqual(rec.source_refs, ("diario-01", "diario-02"))
        reverted = revert_merge_record(rec, actor="analista.01", reason="Entidades distintas confirmadas")
        self.assertEqual(reverted.status, "REVERTED")
        self.assertEqual(reverted.before_snapshot, before)
        self.assertEqual(reverted.digest_sha256, rec.digest_sha256)

        with self.assertRaises(EntityResolutionError):
            create_merge_record(
                merge_id="mrg-mix",
                canonical_entity_id="ent-a",
                merged_entity_id="ent-s",
                match_result=match,
                source_refs=["src-1"],
                before_snapshot=before,
                canonical_is_synthetic=False,
                merged_is_synthetic=True,
            )


if __name__ == "__main__":
    unittest.main()

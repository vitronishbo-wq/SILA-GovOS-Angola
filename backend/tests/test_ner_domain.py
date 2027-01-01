"""Offline unit & security tests for pure deterministic PT-AO NER (SINSE-NER-001)."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import unittest

from backend.app.ner import (
    ANGOLAN_PROVINCES_LEI_14_24,
    MAX_TEXT_LENGTH,
    NerDomainError,
    NerSourceDocument,
    extract_entities,
    extract_from_documents,
    filter_ner_result_for_clearance,
    load_angolan_geo_lexicon_from_seed,
    verify_extraction_reversibility,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
NER_DOMAIN_PATH = REPO_ROOT / "backend" / "app" / "ner" / "domain.py"
GEO_SEED_PATH = REPO_ROOT / "schemas" / "geo" / "angola_territorial_seed.v1.json"

FORBIDDEN_IMPORTS = {
    "urllib",
    "http",
    "socket",
    "ssl",
    "requests",
    "httpx",
    "aiohttp",
    "subprocess",
    "openai",
    "anthropic",
    "google",
    "genai",
    "sqlalchemy",
    "psycopg",
    "psycopg2",
    "fastapi",
    "pydantic",
    "spacy",
    "transformers",
    "torch",
}


class NerDomainTests(unittest.TestCase):
    def test_ast_purity_no_network_llm_db_or_assert(self) -> None:
        source = NER_DOMAIN_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.Assert, "Runtime assert proibido em backend/app/.")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".")[0]
                    self.assertNotIn(root_pkg, FORBIDDEN_IMPORTS, f"Import proibido: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_pkg = node.module.split(".")[0]
                self.assertNotIn(root_pkg, FORBIDDEN_IMPORTS, f"Import proibido: {node.module}")

    def test_extracts_all_five_categories_pt_ao_synthetic(self) -> None:
        text = (
            "No âmbito do Processo n.º 2026/00412 e nos termos da Lei n.º 14/24, "
            "o Dr. António Manuel dos Santos reuniu-se em 15 de Dezembro de 2026 "
            "com a Administração Geral Tributária e a empresa Kwanza Logística, Lda. "
            "na Província de Icolo e Bengo, próximo do Porto de Luanda."
        )
        report = extract_entities(
            text,
            source_ref="DOC-SYNTH-001",
            origin="SYNTHETIC",
            classification="RESERVADO",
        )
        by_cat: dict[str, list[str]] = {}
        for entity in report.entities:
            by_cat.setdefault(entity.category, []).append(entity.canonical_value)

        self.assertTrue(report.contains_synthetic)
        self.assertEqual(report.classification, "RESERVADO")
        self.assertIn("Processo n.º 2026/00412", by_cat.get("IDENTIFIER", []))
        self.assertIn("Lei n.º 14/24", by_cat.get("IDENTIFIER", []))
        self.assertIn("2026-12-15", by_cat.get("DATE", []))
        self.assertIn("António Manuel dos Santos", by_cat.get("PERSON", []))
        self.assertIn("Administração Geral Tributária", by_cat.get("ORGANIZATION", []))
        self.assertIn("Kwanza Logística, Lda.", by_cat.get("ORGANIZATION", []))
        self.assertIn("Porto de Luanda", by_cat.get("ORGANIZATION", []))
        self.assertIn("Icolo e Bengo", by_cat.get("LOCATION", []))
        self.assertTrue(verify_extraction_reversibility(text, report))

    def test_all_21_provinces_lei_14_24_and_orthographic_variants(self) -> None:
        joined = " ; ".join(ANGOLAN_PROVINCES_LEI_14_24)
        report = extract_entities(joined, source_ref="GEO-CHECK-21", origin="SYNTHETIC")
        found_keys = {e.canonical_key for e in report.entities if e.category == "LOCATION"}
        self.assertEqual(len(ANGOLAN_PROVINCES_LEI_14_24), 21)
        self.assertEqual(report.counts_by_category["LOCATION"], 21)
        for prov in ("icolo bengo", "moxico leste", "cubango", "cuando"):
            self.assertIn(prov, found_keys)

        variants = extract_entities(
            "Deslocação entre Kwanza-Norte, Malange e Kubango.",
            source_ref="GEO-ORTHO-1",
            origin="SYNTHETIC",
        )
        canonical_values = {e.canonical_value for e in variants.entities if e.category == "LOCATION"}
        self.assertEqual(canonical_values, {"Cuanza-Norte", "Malanje", "Cubango"})

    def test_optional_territorial_seed_loader(self) -> None:
        lexicon = load_angolan_geo_lexicon_from_seed(GEO_SEED_PATH)
        self.assertIn("Cabinda", lexicon)
        self.assertIn("Buco Zau", lexicon)
        text = "Movimentação registada em Buco Zau, província de Cabinda."
        report = extract_entities(
            text,
            source_ref="GEO-SEED-1",
            origin="SYNTHETIC",
            extra_locations=lexicon,
        )
        locs = {e.canonical_value for e in report.entities if e.category == "LOCATION"}
        self.assertIn("Buco Zau", locs)
        self.assertIn("Cabinda", locs)

    def test_calendar_date_validation_rejects_invalid_dates(self) -> None:
        text = (
            "Datas válidas: 2026-12-31, 05/09/2024, 29 de Fevereiro de 2024 e Dezembro de 2026. "
            "Datas inválidas: 2026-13-01, 32/12/2026 e 31 de Fevereiro de 2026."
        )
        report = extract_entities(text, source_ref="DATE-VAL-1", origin="SYNTHETIC")
        dates = [e.canonical_value for e in report.entities if e.category == "DATE"]
        self.assertEqual(dates, ["2026-12-31", "2024-09-05", "2024-02-29", "2026-12"])

    def test_sensitive_pii_masked_by_default_and_never_leaked_in_dict(self) -> None:
        raw_bi = "000123456LA041"
        raw_iban = "AO06004000001234567890123"
        raw_nif = "5000123456"
        raw_phone = "+244 923 456 789"
        text = (
            f"Titular BI {raw_bi}, NIF {raw_nif}, "
            f"IBAN {raw_iban}, contacto {raw_phone}."
        )
        report = extract_entities(text, source_ref="PII-MASK-1", origin="SYNTHETIC")
        serialized = json.dumps(report.to_dict(), ensure_ascii=False)

        for secret in (raw_bi, raw_iban, raw_nif, raw_phone):
            self.assertNotIn(secret, serialized)

        subtypes = {e.subtype for e in report.entities if e.sensitive_pii}
        self.assertEqual(subtypes, {"AO_BI", "AO_NIF", "AO_IBAN", "AO_PHONE"})
        self.assertTrue(verify_extraction_reversibility(text, report))

        # Raw emission requires explicit opt-in.
        raw_report = extract_entities(
            text,
            source_ref="PII-RAW-OPTIN",
            origin="SYNTHETIC",
            include_raw_sensitive=True,
        )
        raw_values = {e.canonical_value for e in raw_report.entities if e.sensitive_pii}
        self.assertIn(raw_bi, raw_values)
        self.assertIn(raw_nif, raw_values)

    def test_determinism_overlap_free_and_reversibility_tamper_detection(self) -> None:
        text = (
            "Relatório da Procuradoria-Geral da República (PGR) sobre o Município de "
            "Cuito Cuanavale e a Província de Cubango em 12/06/2026 — REF-AO-2026-09."
        )
        run1 = extract_entities(text, source_ref="DET-1", origin="OFFICIAL", classification="RESERVADO")
        run2 = extract_entities(text, source_ref="DET-1", origin="OFFICIAL", classification="RESERVADO")

        self.assertEqual(run1.digest_sha256, run2.digest_sha256)
        self.assertEqual(run1.to_dict(), run2.to_dict())

        # Strictly non-overlapping sorted spans.
        for prev, curr in zip(run1.entities, run1.entities[1:]):
            self.assertLessEqual(prev.provenance.end_offset, curr.provenance.start_offset)

        self.assertTrue(verify_extraction_reversibility(text, run1))
        self.assertFalse(verify_extraction_reversibility(text + " alterado", run1))

    def test_high_water_mark_propagation_and_clearance_redaction(self) -> None:
        docs = [
            NerSourceDocument(
                source_ref="DOC-PUB-1",
                text="Comunicado da TAAG em Luanda em 01/11/2026.",
                origin="OPEN_SOURCE",
                classification="PUBLICO",
            ),
            NerSourceDocument(
                source_ref="DOC-SEC-2",
                text="Nota do SINSE em Cabinda em 02/11/2026.",
                origin="SYNTHETIC",
                classification="SECRETO",
            ),
        ]
        batch = extract_from_documents(docs)
        self.assertEqual(batch.effective_classification, "SECRETO")
        self.assertEqual(batch.effective_classification_rank, 3)
        self.assertTrue(batch.contains_synthetic)
        self.assertEqual(batch.source_refs, ("DOC-PUB-1", "DOC-SEC-2"))
        self.assertEqual(batch.origins, ("OPEN_SOURCE", "SYNTHETIC"))

        secret_report = batch.reports[1]
        redacted = filter_ner_result_for_clearance(secret_report, max_clearance_rank=1)
        self.assertEqual(redacted.entities, ())
        self.assertEqual(redacted.redacted_count, len(secret_report.entities))
        self.assertEqual(redacted.classification, "PUBLICO")
        self.assertNotIn("SINSE", json.dumps(redacted.to_dict()))
        self.assertNotIn("Cabinda", json.dumps(redacted.to_dict()))

    def test_input_validation_and_integrity_checks(self) -> None:
        sample = "Reunião em Luanda em 10/10/2026."
        good_sha = hashlib.sha256(sample.encode("utf-8")).hexdigest()
        ok = extract_entities(sample, source_ref="SHA-OK", source_sha256=good_sha)
        self.assertEqual(ok.source_sha256, good_sha)

        with self.assertRaises(NerDomainError):
            extract_entities(sample, source_ref="SHA-BAD", source_sha256="0" * 64)
        with self.assertRaises(NerDomainError):
            extract_entities(sample, source_ref="   ")
        with self.assertRaises(NerDomainError):
            extract_entities(sample, source_ref="CLS-BAD", classification="TOP_SECRET")
        with self.assertRaises(NerDomainError):
            extract_entities(sample, source_ref="ORG-BAD", origin="UNKNOWN_SRC")
        with self.assertRaises(NerDomainError):
            extract_entities("a" * (MAX_TEXT_LENGTH + 1), source_ref="LEN-BAD")
        with self.assertRaises(NerDomainError):
            extract_from_documents([])
        with self.assertRaises(NerDomainError):
            filter_ner_result_for_clearance(ok, max_clearance_rank=True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()

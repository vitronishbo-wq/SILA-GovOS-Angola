"""Offline unit tests for TD-13 Ontology Layer schema parity, purity, and disclosure invariants."""

from __future__ import annotations

import ast
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.ontology.domain import (  # noqa: E402
    OntologyValidationError,
    can_disclose_ontology_object,
    load_ontology_contract,
    project_metadata_record_to_ontology,
    validate_ontology_entity,
    validate_ontology_relation,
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


def _sample_metadata_record() -> dict:
    return {
        "id": "rec-1",
        "recordKey": "PROC-2026-001",
        "version": 1,
        "entityType": "processo",
        "entityRef": "PROC-001",
        "provenance": "SINSE-TRIAGEM",
        "sourceRef": "SRC-2026-01",
        "windowStart": "2026-12-01T08:00:00Z",
        "windowEnd": None,
        "tags": ["prioritario"],
        "attributes": {"canal": "institucional", "prioridade": 4},
        "archived": False,
        "createdBy": "op-1",
        "createdAt": "2026-12-01T08:00:00Z",
        "updatedBy": "op-1",
        "updatedAt": "2026-12-10T10:00:00Z",
    }


class OntologyContractTests(unittest.TestCase):
    def test_domain_module_has_zero_infrastructure_imports(self) -> None:
        domain_path = ROOT / "backend" / "app" / "ontology" / "domain.py"
        tree = ast.parse(domain_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_INFRA_IMPORTS, set())

    def test_ontology_contract_matches_core_v1_contract(self) -> None:
        ont = load_ontology_contract()
        meta = ont["x-sinse-ontology-meta"]
        self.assertEqual(meta["coreContractVersion"], "1.0.0")
        self.assertEqual(meta["entityTypes"], ["processo", "infraestrutura", "documento", "evento"])
        self.assertIn("watchlists", meta["allowedModules"])
        self.assertIn("geo", meta["allowedModules"])

    def test_projection_from_metadata_record_preserves_provenance_and_rejects_pii(self) -> None:
        rec = _sample_metadata_record()
        ent = project_metadata_record_to_ontology(
            rec,
            classification="RESERVADO",
            origin="ORIGINAL",
            modules=("search", "dossiers", "graph", "watchlists"),
        )
        self.assertEqual(ent["ontologyId"], "ont:processo:PROC-001")
        self.assertEqual(ent["classification"], "RESERVADO")
        self.assertEqual(ent["provenance"]["sourceSystem"], "SINSE-TRIAGEM")
        self.assertEqual(ent["provenance"]["origin"], "ORIGINAL")

        # Reject PII inside attributes
        pii_rec = _sample_metadata_record()
        pii_rec["attributes"] = {"nif": "500000000"}
        with self.assertRaisesRegex(OntologyValidationError, "PII"):
            project_metadata_record_to_ontology(pii_rec)

        # Reject inverted validity window
        bad_window = dict(ent)
        bad_window["validTo"] = "2026-11-01T00:00:00Z"
        with self.assertRaisesRegex(OntologyValidationError, "validTo"):
            validate_ontology_entity(bad_window)

    def test_relation_enforces_high_water_mark_and_blocks_self_loop(self) -> None:
        src = project_metadata_record_to_ontology(
            _sample_metadata_record(),
            classification="SECRETO",
            origin="ORIGINAL",
        )
        doc_rec = _sample_metadata_record()
        doc_rec["entityType"] = "documento"
        doc_rec["entityRef"] = "DOC-002"
        doc_rec["recordKey"] = "DOC-2026-002"
        doc_rec["attributes"] = {"tipoDocumental": "nota"}
        dst = project_metadata_record_to_ontology(
            doc_rec,
            classification="PUBLICO",
            origin="ORIGINAL",
        )
        by_id = {src["ontologyId"]: src, dst["ontologyId"]: dst}

        # Valid relation carrying high-water-mark SECRETO
        valid_rel = {
            "relationId": "rel-1",
            "relationType": "REFERENCES",
            "sourceEntityId": src["ontologyId"],
            "targetEntityId": dst["ontologyId"],
            "classification": "SECRETO",
            "validityState": "CURRENT",
            "validFrom": "2026-12-10T10:00:00Z",
            "confidence": 0.9,
            "provenance": src["provenance"],
        }
        validate_ontology_relation(valid_rel, entities_by_id=by_id)

        # Downgraded relation must fail closed
        downgraded = dict(valid_rel, classification="PUBLICO")
        with self.assertRaisesRegex(OntologyValidationError, "Rebaixamento"):
            validate_ontology_relation(downgraded, entities_by_id=by_id)

        # Self-loop must fail closed
        self_loop = dict(valid_rel, targetEntityId=src["ontologyId"])
        with self.assertRaisesRegex(OntologyValidationError, "Auto-relação"):
            validate_ontology_relation(self_loop, entities_by_id=by_id)

    def test_disclosure_check_is_fail_closed_for_clearance_revoked_and_synthetic(self) -> None:
        ent = project_metadata_record_to_ontology(
            _sample_metadata_record(),
            classification="RESERVADO",
            origin="ORIGINAL",
        )
        self.assertFalse(can_disclose_ontology_object(ent, actor_clearance="PUBLICO"))
        self.assertTrue(can_disclose_ontology_object(ent, actor_clearance="RESERVADO"))
        self.assertTrue(can_disclose_ontology_object(ent, actor_clearance="SECRETO"))

        revoked = dict(ent, validityState="REVOKED")
        self.assertFalse(can_disclose_ontology_object(revoked, actor_clearance="MUITO_SECRETO"))

        synthetic = project_metadata_record_to_ontology(
            _sample_metadata_record(),
            classification="PUBLICO",
            origin="SYNTHETIC",
        )
        self.assertFalse(can_disclose_ontology_object(synthetic, actor_clearance="PUBLICO", allow_synthetic=False))
        self.assertTrue(can_disclose_ontology_object(synthetic, actor_clearance="PUBLICO", allow_synthetic=True))


if __name__ == "__main__":
    unittest.main()

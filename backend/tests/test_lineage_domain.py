"""Unit tests for pure lineage chain and staleness propagation (TD-14.L1)."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from backend.app.lineage.domain import (
    LineageDomainError,
    LineageEdge,
    LineageNode,
    find_impacted_conclusions,
    trace_lineage_chain,
    validate_lineage_graph,
)

DOMAIN_PATH = Path(__file__).resolve().parents[1] / "app" / "lineage" / "domain.py"
FORBIDDEN_INFRA_MODULES = frozenset(
    {"sqlalchemy", "psycopg", "psycopg2", "fastapi", "httpx", "requests", "boto3", "redis"}
)


class LineageDomainTests(unittest.TestCase):
    def test_domain_has_zero_infrastructure_imports(self) -> None:
        tree = ast.parse(DOMAIN_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_INFRA_MODULES, set())

    def test_clean_chain_is_current_and_applies_high_water_mark(self) -> None:
        nodes = [
            LineageNode(
                node_id="src-1",
                node_type="SOURCE_RECORD",
                version=2,
                origin="OFFICIAL",
                source_ref="diario-rep-2026-01",
                classification_rank=2,
                sha256_checksum="a" * 64,
            ),
            LineageNode(
                node_id="assert-1",
                node_type="ASSERTION",
                version=1,
                origin="OFFICIAL",
                classification_rank=1,
            ),
            LineageNode(
                node_id="concl-1",
                node_type="CONCLUSION",
                version=1,
                origin="OFFICIAL",
                classification_rank=1,
            ),
        ]
        edges = [
            LineageEdge(parent_id="src-1", child_id="assert-1", relation="DERIVED_FROM", recorded_version=2),
            LineageEdge(parent_id="assert-1", child_id="concl-1", relation="CITED_BY", recorded_version=1),
        ]
        report = trace_lineage_chain("concl-1", nodes, edges)
        self.assertEqual(report.integrity_status, "CURRENT")
        self.assertFalse(report.is_stale)
        self.assertEqual(report.effective_classification_rank, 2)
        self.assertEqual(report.upstream_ids, ("assert-1", "src-1"))
        self.assertEqual(report.max_depth, 2)
        self.assertEqual(report.source_refs, ("diario-rep-2026-01",))
        self.assertEqual(report.findings, ())
        # Determinism under input permutation
        report_rev = trace_lineage_chain("concl-1", list(reversed(nodes)), list(reversed(edges)))
        self.assertEqual(report.digest_sha256, report_rev.digest_sha256)

    def test_revoked_and_superseded_sources_propagate_staleness_and_impact(self) -> None:
        nodes = [
            LineageNode(
                node_id="src-rev",
                node_type="SOURCE_RECORD",
                version=1,
                status="REVOKED",
                source_ref="ref-rev",
            ),
            LineageNode(
                node_id="src-old",
                node_type="DOCUMENT",
                version=3,
                status="SUPERSEDED",
                source_ref="ref-old",
                superseded_by="src-new",
            ),
            LineageNode(node_id="tx-1", node_type="TRANSFORM", version=1),
            LineageNode(node_id="assert-1", node_type="ASSERTION", version=1),
            LineageNode(node_id="concl-1", node_type="CONCLUSION", version=1),
        ]
        edges = [
            LineageEdge(parent_id="src-rev", child_id="tx-1", relation="DERIVED_FROM", recorded_version=1),
            LineageEdge(parent_id="src-old", child_id="assert-1", relation="CITED_BY", recorded_version=2),
            LineageEdge(parent_id="tx-1", child_id="assert-1", relation="DERIVED_FROM"),
            LineageEdge(parent_id="assert-1", child_id="concl-1", relation="DERIVED_FROM"),
        ]
        report = trace_lineage_chain("concl-1", nodes, edges)
        self.assertEqual(report.integrity_status, "COMPROMISED")
        self.assertTrue(report.is_stale)
        codes = {f.code for f in report.findings}
        self.assertEqual(codes, {"STALE_REVOKED_SOURCE", "STALE_SUPERSEDED_SOURCE", "STALE_VERSION_DRIFT"})
        impacted = find_impacted_conclusions("src-rev", nodes, edges)
        self.assertEqual(impacted, ("assert-1", "concl-1"))

    def test_synthetic_contamination_and_missing_provenance_flagged(self) -> None:
        nodes = [
            LineageNode(node_id="doc-demo", node_type="DOCUMENT", origin="DEMO", source_ref=""),
            LineageNode(node_id="concl-op", node_type="CONCLUSION", origin="OFFICIAL"),
        ]
        edges = [LineageEdge(parent_id="doc-demo", child_id="concl-op")]
        report = trace_lineage_chain("concl-op", nodes, edges)
        self.assertEqual(report.integrity_status, "COMPROMISED")
        codes = {f.code for f in report.findings}
        self.assertEqual(codes, {"MISSING_PROVENANCE", "SYNTHETIC_CONTAMINATION"})

    def test_cycle_and_dangling_edge_rejected_fail_closed(self) -> None:
        a = LineageNode(node_id="a", node_type="ASSERTION")
        b = LineageNode(node_id="b", node_type="CONCLUSION")
        with self.assertRaises(LineageDomainError):
            validate_lineage_graph(
                [a, b],
                [LineageEdge(parent_id="a", child_id="b"), LineageEdge(parent_id="b", child_id="a")],
            )
        with self.assertRaises(LineageDomainError):
            validate_lineage_graph([a], [LineageEdge(parent_id="missing", child_id="a")])
        with self.assertRaises(LineageDomainError):
            LineageEdge(parent_id="a", child_id="a")
        with self.assertRaises(LineageDomainError):
            LineageNode(node_id="bad-hash", node_type="DOCUMENT", sha256_checksum="xyz")


if __name__ == "__main__":
    unittest.main()

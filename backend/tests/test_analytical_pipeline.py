"""SINSE 2.0 — Synthetic validation suite for hardened crosslink/correlation & dossier graph bridge."""

from __future__ import annotations

import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.authz_abac import CLEARANCE_PUBLICO  # noqa: E402
from app.domain import (  # noqa: E402
    compute_cross_links,
    correlate_metadata,
    detect_attribute_contradictions,
    windows_overlap,
)
from app.dossiers import (  # noqa: E402
    DossierValidationError,
    EvidenceBucket,
    ValidationState,
    project_correlation_to_dossier_graph,
    project_dossier_for_subject,
)
from app.pep import resolve_subject_claims  # noqa: E402


def _synthetic_dataset() -> list[dict[str, Any]]:
    return [
        # 1. Exact corroborated pair with diacritic/whitespace drift (independent sources)
        {
            "id": "s-1",
            "recordKey": "  META-INFRA-01 ",
            "entityType": "infraestrutura",
            "entityRef": "No-Luánda-01",
            "provenance": "RT",
            "sourceRef": "RT-DOC-100",
            "windowStart": "2026-12-20T08:00:00Z",
            "windowEnd": "2026-12-20T12:00:00Z",
            "tags": ["Energia"],
            "attributes": {"setor": "energia", "criticidade": 4},
            "archived": False,
            "is_synthetic": False,
        },
        {
            "id": "s-2",
            "recordKey": "meta-infra-01",
            "entityType": "infraestrutura",
            "entityRef": "no-luanda-01",
            "provenance": "RO",
            "sourceRef": "RO-DOC-200",
            "windowStart": "2026-12-20T10:00:00Z",
            "windowEnd": "2026-12-20T14:00:00Z",
            "tags": [" energia "],
            "attributes": {"setor": "energia", "criticidade": 4},
            "archived": False,
            "is_synthetic": False,
        },
        # 2. Duplicate copy from SAME sourceRef
        {
            "id": "s-3",
            "recordKey": "META-DUP-01",
            "entityType": "processo",
            "entityRef": "PROC-77",
            "provenance": "RO",
            "sourceRef": "RO-SAME-FILE",
            "windowStart": "2026-12-21T08:00:00Z",
            "windowEnd": "2026-12-21T09:00:00Z",
            "tags": [],
            "attributes": {"estado": "aberto"},
            "archived": False,
            "is_synthetic": False,
        },
        {
            "id": "s-4",
            "recordKey": "META-DUP-01",
            "entityType": "processo",
            "entityRef": "PROC-77",
            "provenance": "RO",
            "sourceRef": "RO-SAME-FILE",
            "windowStart": "2026-12-21T08:00:00Z",
            "windowEnd": "2026-12-21T09:00:00Z",
            "tags": [],
            "attributes": {"estado": "aberto"},
            "archived": False,
            "is_synthetic": False,
        },
        # 3. Contradicting attributes on same entity
        {
            "id": "s-5",
            "recordKey": "META-CONF-01",
            "entityType": "infraestrutura",
            "entityRef": "SUB-BENGUELA-09",
            "provenance": "RT",
            "sourceRef": "RT-901",
            "windowStart": "2026-12-22T08:00:00Z",
            "windowEnd": "2026-12-22T12:00:00Z",
            "tags": ["agua"],
            "attributes": {"setor": "energia", "estado": "ativo", "criticidade": 5},
            "archived": False,
            "is_synthetic": False,
        },
        {
            "id": "s-6",
            "recordKey": "META-CONF-01",
            "entityType": "infraestrutura",
            "entityRef": "SUB-BENGUELA-09",
            "provenance": "OSINT",
            "sourceRef": "OSINT-902",
            "windowStart": "2026-12-22T09:00:00Z",
            "windowEnd": "2026-12-22T11:00:00Z",
            "tags": ["agua"],
            "attributes": {"setor": "telecom", "estado": "inativo", "criticidade": 1},
            "archived": False,
            "is_synthetic": False,
        },
        # 4. Ambiguous match (shared key, DIFFERENT entityRef)
        {
            "id": "s-7",
            "recordKey": "META-AMB-01",
            "entityType": "documento",
            "entityRef": "DOC-ALPHA",
            "provenance": "RT",
            "sourceRef": "RT-701",
            "windowStart": "2026-12-23T08:00:00Z",
            "windowEnd": "2026-12-23T10:00:00Z",
            "tags": [],
            "attributes": {},
            "archived": False,
            "is_synthetic": False,
        },
        {
            "id": "s-8",
            "recordKey": "META-AMB-01",
            "entityType": "documento",
            "entityRef": "DOC-BETA",
            "provenance": "RO",
            "sourceRef": "RO-702",
            "windowStart": "2026-12-23T08:30:00Z",
            "windowEnd": "2026-12-23T09:30:00Z",
            "tags": [],
            "attributes": {},
            "archived": False,
            "is_synthetic": False,
        },
        # 5. Inverted temporal window (start > end)
        {
            "id": "s-9",
            "recordKey": "META-TIME-01",
            "entityType": "evento",
            "entityRef": "EVT-1",
            "provenance": "RT",
            "sourceRef": "RT-801",
            "windowStart": "2026-12-24T18:00:00Z",
            "windowEnd": "2026-12-24T08:00:00Z",
            "tags": [],
            "attributes": {},
            "archived": False,
            "is_synthetic": False,
        },
        {
            "id": "s-10",
            "recordKey": "META-TIME-02",
            "entityType": "evento",
            "entityRef": "EVT-2",
            "provenance": "RO",
            "sourceRef": "RO-802",
            "windowStart": "2026-12-24T10:00:00Z",
            "windowEnd": "2026-12-24T12:00:00Z",
            "tags": [],
            "attributes": {},
            "archived": False,
            "is_synthetic": False,
        },
        # 6. Synthetic / operational boundary
        {
            "id": "s-11",
            "recordKey": "META-ISO-01",
            "entityType": "processo",
            "entityRef": "PROC-REAL-1",
            "provenance": "RT",
            "sourceRef": "RT-110",
            "windowStart": "2026-12-25T10:00:00Z",
            "windowEnd": "2026-12-25T12:00:00Z",
            "tags": ["seguranca"],
            "attributes": {},
            "archived": False,
            "is_synthetic": False,
        },
        {
            "id": "s-12",
            "recordKey": "META-ISO-01",
            "entityType": "processo",
            "entityRef": "PROC-REAL-1",
            "provenance": "DEMO",
            "sourceRef": "DEMO-120",
            "windowStart": "2026-12-25T10:00:00Z",
            "windowEnd": "2026-12-25T12:00:00Z",
            "tags": ["seguranca"],
            "attributes": {},
            "archived": False,
            "is_synthetic": True,
        },
        # 7. PII record must be excluded from BOTH engines
        {
            "id": "s-13",
            "recordKey": "META-ISO-01",
            "entityType": "processo",
            "entityRef": "PROC-REAL-1",
            "provenance": "EXT",
            "sourceRef": "EXT-130",
            "windowStart": "2026-12-25T10:00:00Z",
            "windowEnd": "2026-12-25T12:00:00Z",
            "tags": ["seguranca"],
            "attributes": {"bi": "000000000LA000"},
            "archived": False,
            "is_synthetic": False,
        },
    ]


class AnalyticalPipelineHardeningTests(unittest.TestCase):
    def test_crosslink_normalization_dedup_ambiguity_contradiction_and_isolation(self) -> None:
        dataset = _synthetic_dataset()
        res1 = compute_cross_links(dataset, {"ruleVersion": "crosslink.v1", "minScore": 0.35})
        res2 = compute_cross_links(list(reversed(dataset)), {"ruleVersion": "crosslink.v1", "minScore": 0.35})
        self.assertEqual(res1, res2)
        self.assertEqual(res1["evaluatedRecords"], 12)  # s-13 (PII) excluded

        pairs = {(m["sourceId"], m["targetId"]): m for m in res1["matches"]}

        # Exact normalized match recovered with provenance
        exact = pairs[("s-1", "s-2")]
        self.assertEqual(exact["resolutionState"], "EXACT_CORROBORATED")
        self.assertEqual(exact["provenance"], ["RO", "RT"])
        self.assertEqual(exact["sourceRefs"], ["RO-DOC-200", "RT-DOC-100"])
        self.assertEqual(exact["contradictions"], [])
        self.assertEqual(exact["score"], 1.0)

        # Duplicate copy damped below independent corroboration
        dup = pairs[("s-3", "s-4")]
        self.assertEqual(dup["resolutionState"], "DUPLICATE_SOURCE")
        self.assertLess(dup["score"], exact["score"])
        self.assertIn("duplicate_source:RO-SAME-FILE", dup["reasons"])

        # Contradictions explicitly detected and penalized (never 1.0)
        conf = pairs[("s-5", "s-6")]
        self.assertEqual(conf["resolutionState"], "CONTESTED")
        self.assertEqual(conf["contradictions"], ["criticidade", "estado", "setor"])
        self.assertLess(conf["score"], 1.0)
        self.assertIn("contradiction:criticidade,estado,setor", conf["reasons"])

        # Ambiguous match separated from certainty
        amb = pairs[("s-7", "s-8")]
        self.assertEqual(amb["resolutionState"], "AMBIGUOUS")
        self.assertIn("entity_ambiguity:divergent_entity_ref", amb["reasons"])
        self.assertLess(amb["score"], exact["score"])

        # Inverted temporal window never overlaps
        self.assertNotIn(("s-9", "s-10"), pairs)

        # Synthetic/operational and PII strictly isolated
        self.assertNotIn(("s-11", "s-12"), pairs)
        self.assertNotIn(("s-11", "s-13"), pairs)

    def test_correlate_v1_preserves_contract_and_flags_conflicts_ambiguity_and_duplicates(self) -> None:
        dataset = _synthetic_dataset()
        criteria = {
            "keys": ["META-INFRA-01", "META-DUP-01", "META-CONF-01", "META-AMB-01", "META-ISO-01"],
            "ruleVersion": "correlate.v1",
            "maxResults": 100,
        }
        res = correlate_metadata(dataset, criteria)
        rev = correlate_metadata(list(reversed(dataset)), criteria)
        self.assertEqual(res, rev)

        expected_keys = {"rule_id", "rule_version", "source_ids", "provenance", "reason", "score"}
        for match in res["matches"]:
            self.assertEqual(set(match.keys()), expected_keys)

        by_pair_rule = {(tuple(m["source_ids"]), m["rule_id"]): m for m in res["matches"]}
        self.assertIn((("s-1", "s-2"), "CORR-ENTITY-01"), by_pair_rule)
        self.assertEqual(by_pair_rule[(("s-1", "s-2"), "CORR-ENTITY-01")]["score"], 0.85)
        self.assertLess(by_pair_rule[(("s-3", "s-4"), "CORR-KEY-01")]["score"], 0.9)
        self.assertIn("duplicado_mesma_fonte", by_pair_rule[(("s-3", "s-4"), "CORR-KEY-01")]["reason"])
        self.assertIn("CONTRADIÇÃO: criticidade,estado,setor", by_pair_rule[(("s-5", "s-6"), "CORR-ENTITY-01")]["reason"])
        self.assertLess(by_pair_rule[(("s-5", "s-6"), "CORR-ENTITY-01")]["score"], 0.85)
        self.assertIn("ambiguidade:", by_pair_rule[(("s-7", "s-8"), "CORR-KEY-01")]["reason"])
        self.assertFalse(any(pair == ("s-11", "s-12") for pair, _ in by_pair_rule))

    def test_temporal_window_safety_and_contradiction_bool_int_strictness(self) -> None:
        self.assertFalse(windows_overlap("2026-12-24T18:00:00Z", "2026-12-24T08:00:00Z", "2026-12-24T10:00:00Z", "2026-12-24T12:00:00Z"))
        self.assertFalse(windows_overlap("not-a-date", None, "2026-12-24T10:00:00Z", "2026-12-24T12:00:00Z"))
        self.assertTrue(windows_overlap("2026-12-24T08:00:00Z", "2026-12-24T12:00:00Z", "2026-12-24T11:00:00Z", "2026-12-24T15:00:00Z"))
        self.assertEqual(
            detect_attribute_contradictions(
                {"attributes": {"prioridade": True}},
                {"attributes": {"prioridade": 1}},
            ),
            ["prioridade"],
        )

    def test_dossier_graph_bridge_never_promotes_inferences_and_flags_disputed(self) -> None:
        operational = [r for r in _synthetic_dataset() if not r["is_synthetic"] and "bi" not in r["attributes"]]
        xl = compute_cross_links(operational, {"ruleVersion": "crosslink.v1", "minScore": 0.35})
        record = project_correlation_to_dossier_graph(
            dossier_id="dos-xl-001",
            title="Projecção Analítica Controlada",
            records=operational,
            cross_link_result=xl,
            correlation_id="corr-xl-001",
            server_is_synthetic=False,
            classification_level=CLEARANCE_PUBLICO,
        )
        self.assertEqual(record.validation_state, ValidationState.DISPUTED)
        # Zero auto-promoted FACT_CONFIRMED or VERIFIED items
        self.assertFalse(any(a.bucket == EvidenceBucket.FACT_CONFIRMED for a in record.artifacts))
        self.assertFalse(any(e.validation_state == ValidationState.VERIFIED for e in record.graph_edges))
        # Contradiction edge explicitly marked DISPUTED
        disputed_edges = [e for e in record.graph_edges if e.relation_type == "conflicting_attribute_signal"]
        self.assertEqual(len(disputed_edges), 1)
        self.assertEqual(disputed_edges[0].validation_state, ValidationState.DISPUTED)

        # Synthetic mixing strictly rejected
        with self.assertRaises(DossierValidationError):
            project_correlation_to_dossier_graph(
                dossier_id="dos-xl-mix",
                title="Mistura Proibida",
                records=_synthetic_dataset(),
                cross_link_result=xl,
                correlation_id="corr-xl-mix",
                server_is_synthetic=False,
            )

        # PEP projection succeeds with mandatory audit
        now = datetime(2026, 12, 28, 16, 0, 0, tzinfo=timezone.utc)
        subject = resolve_subject_claims(
            user_id="analyst-xl-1",
            role_id="analyst",
            active=True,
            token_expires_at_utc=now + timedelta(hours=1),
            clearance_provider=None,
            allow_unconfigured_public_baseline=True,
        )
        audit_log: list[tuple[str, str, str]] = []
        projected = project_dossier_for_subject(
            record,
            subject=subject,
            actor="analyst.1",
            ip="127.0.0.1",
            audit_writer=lambda ev, actor, out, _ip, _d: audit_log.append((ev, actor, out)),
            now_utc=now,
        )
        self.assertEqual(projected["buckets"]["FACT_CONFIRMED"], [])
        self.assertTrue(len(projected["graph"]["edges"]) >= 4)
        self.assertEqual(audit_log[-1][2], "ALLOWED")

    def test_latency_under_budget_for_120_records(self) -> None:
        big = [
            {
                "id": f"b-{i}",
                "recordKey": f"K-{i % 20}",
                "entityType": "infraestrutura",
                "entityRef": f"E-{i % 25}",
                "provenance": f"SRC-{i % 3}",
                "sourceRef": f"DOC-{i}",
                "windowStart": "2026-12-20T08:00:00Z",
                "windowEnd": "2026-12-20T12:00:00Z",
                "tags": [f"t{i % 5}"],
                "attributes": {"setor": "energia"},
                "archived": False,
                "is_synthetic": False,
            }
            for i in range(120)
        ]
        t0 = time.perf_counter()
        for _ in range(10):
            correlate_metadata(big, {"entityType": "infraestrutura", "ruleVersion": "correlate.v1", "maxResults": 50})
        avg_ms = ((time.perf_counter() - t0) / 10) * 1000
        self.assertLess(avg_ms, 50.0, msg=f"Regressão de latência: {avg_ms:.2f}ms")


if __name__ == "__main__":
    unittest.main()

"""SINSE 2.0 — Synthetic E2E through real runtime interfaces (OSINT -> Triage fail-closed -> crosslink.v1 -> correlate.v1 -> Dossier Graph -> PEP -> Audit)."""

from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.authz_abac import CLEARANCE_PUBLICO  # noqa: E402
from app.connectors.osint_triage_service import (  # noqa: E402
    TriageStorageNotConfiguredError,
    build_osint_registry,
    execute_triage_mutation_blocked,
    get_osint_providers_status,
)
from app.domain import compute_cross_links, correlate_metadata  # noqa: E402
from app.dossiers import (  # noqa: E402
    DossierValidationError,
    EvidenceBucket,
    ValidationState,
    build_crosslink_graph_projection,
    project_correlation_to_dossier_graph,
    project_dossier_for_subject,
)
from app.pep import PolicyDeniedError, resolve_subject_claims  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "analytical-parity.v1.json"
FIXED_NOW = datetime(2026, 12, 28, 16, 30, 0, tzinfo=timezone.utc)


def _subject(role_id: str, user_id: str) -> Any:
    return resolve_subject_claims(
        user_id=user_id,
        role_id=role_id,
        active=True,
        token_expires_at_utc=FIXED_NOW + timedelta(hours=1),
        clearance_provider=None,
        allow_unconfigured_public_baseline=True,
    )


class AnalyticalE2ERuntimeTests(unittest.TestCase):
    def test_synthetic_end_to_end_runtime_layers_pep_audit_and_isolation(self) -> None:
        audit_events: list[dict[str, str]] = []

        def audit(ev: str, actor: str, outcome: str, ip: str, detail: str) -> None:
            audit_events.append(
                {"event": ev, "actor": actor, "outcome": outcome, "ip": ip, "detail": detail}
            )

        analyst = _subject("analyst", "analyst-e2e-1")
        restricted = _subject("auditor", "auditor-e2e-1")

        # 1. OSINT status defaults fail-closed (never claims LIGADO without verified probe)
        registry = build_osint_registry(env={})
        osint_status = get_osint_providers_status(
            registry,
            subject=analyst,
            actor="analyst.e2e",
            ip="127.0.0.1",
            audit_writer=audit,
            audit_on_allow=True,
            now_utc=FIXED_NOW,
            clock=lambda: FIXED_NOW.isoformat(),
        )
        self.assertEqual(len(osint_status), 4)
        self.assertTrue(all(item["health"] == "INDISPONIVEL" for item in osint_status))
        self.assertTrue(all(not item["live_probe_verified"] for item in osint_status))

        # 2. Triage write without storage stays fail-closed (never fakes persistence)
        with self.assertRaises(TriageStorageNotConfiguredError):
            execute_triage_mutation_blocked(
                action="promote",
                item_id="tri-e2e-001",
                triage_repo=None,
                actor="analyst.e2e",
                ip="127.0.0.1",
                audit_writer=audit,
                clock=lambda: FIXED_NOW.isoformat(),
            )

        # 3. Unauthorized/missing subject denied at PEP boundary with explicit DENIED audit
        with self.assertRaises(PolicyDeniedError):
            get_osint_providers_status(
                registry,
                subject=None,
                actor="auditor.e2e",
                ip="127.0.0.1",
                audit_writer=audit,
                audit_on_allow=True,
                now_utc=FIXED_NOW,
                clock=lambda: FIXED_NOW.isoformat(),
            )
        with self.assertRaises(PolicyDeniedError):
            get_osint_providers_status(
                registry,
                subject=restricted,
                actor="auditor.e2e",
                ip="127.0.0.1",
                audit_writer=audit,
                audit_on_allow=True,
                now_utc=FIXED_NOW,
                clock=lambda: FIXED_NOW.isoformat(),
            )
        self.assertTrue(any(e["outcome"] == "DENIED" and e["actor"] == "auditor.e2e" for e in audit_events))

        # 4. Shared synthetic fixture through crosslink.v1 and correlate.v1
        fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        records = fx["records"]
        xl_res = compute_cross_links(records, fx["crosslinkQuery"])
        co_res = correlate_metadata(records, fx["correlateCriteria"])
        self.assertEqual(xl_res["evaluatedRecords"], 29)  # p-13 PII, p-24 archived, p-25 invalid type excluded
        self.assertGreaterEqual(co_res["total_matches"], 11)

        # 5. Runtime graph projection bridge (strictly partitioned by is_synthetic, persisted=False)
        proj = build_crosslink_graph_projection(
            records=records,
            cross_link_result=xl_res,
            correlation_id="corr-e2e-runtime-01",
            classification_level=CLEARANCE_PUBLICO,
        )
        self.assertFalse(proj["persisted"])
        self.assertEqual(proj["autoPromotedConfirmedCount"], 0)
        self.assertEqual(proj["contestedCount"], 2)  # p-05/p-06 + p-29/p-30 (CONTESTED over AMBIGUOUS)
        self.assertEqual(proj["ambiguousCount"], 4)  # p-07/p-08, p-14/p-15, p-20/p-21, p-22/p-23
        self.assertEqual(proj["duplicateSourceCount"], 1)  # p-03/p-04
        self.assertEqual(proj["validationState"], ValidationState.DISPUTED.value)
        self.assertEqual(len(proj["partitions"]), 1)
        self.assertTrue(proj["partitions"][0]["is_synthetic"])
        disputed_edges = [
            e for e in proj["partitions"][0]["edges"] if e["validationState"] == ValidationState.DISPUTED.value
        ]
        self.assertEqual(len(disputed_edges), 2)
        self.assertTrue(all(e["relationType"] == "conflicting_attribute_signal" for e in disputed_edges))

        # 6. Cross-boundary contamination must fail closed
        contaminated_match = {
            "matches": [
                {
                    "sourceId": "p-11",  # is_synthetic=True
                    "targetId": "p-12",  # is_synthetic=False
                    "resolutionState": "EXACT_CORROBORATED",
                }
            ]
        }
        with self.assertRaises(DossierValidationError):
            build_crosslink_graph_projection(
                records=records,
                cross_link_result=contaminated_match,
                correlation_id="corr-e2e-mix-01",
            )

        # 7. Project dossier through PEP with mandatory audit & verify zero FACT_CONFIRMED
        syn_records = [r for r in records if r.get("is_synthetic") is True and "bi" not in r.get("attributes", {})]
        syn_xl = compute_cross_links(syn_records, fx["crosslinkQuery"])
        dossier_record = project_correlation_to_dossier_graph(
            dossier_id="dos-e2e-syn-001",
            title="E2E Sintético Isolado",
            records=syn_records,
            cross_link_result=syn_xl,
            correlation_id="corr-e2e-dossier-01",
            server_is_synthetic=True,
            classification_level=CLEARANCE_PUBLICO,
        )
        self.assertEqual(dossier_record.validation_state, ValidationState.DISPUTED)
        self.assertFalse(any(a.bucket == EvidenceBucket.FACT_CONFIRMED for a in dossier_record.artifacts))

        projected = project_dossier_for_subject(
            dossier_record,
            subject=analyst,
            actor="analyst.e2e",
            ip="127.0.0.1",
            audit_writer=audit,
            now_utc=FIXED_NOW,
        )
        self.assertEqual(projected["buckets"]["FACT_CONFIRMED"], [])
        self.assertTrue(projected["is_synthetic"])
        self.assertTrue(any(e["outcome"] == "ALLOWED" and e["actor"] == "analyst.e2e" for e in audit_events))


if __name__ == "__main__":
    unittest.main()

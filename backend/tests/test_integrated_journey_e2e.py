"""SINSE 2.0 — Integrated offline E2E journey reusing existing runtime modules & test fixtures.

Covers the highest-value end-to-end flow testable without external services or real data:
  1. PEP / OSINT fail-honest (INDISPONIVEL) + triage storage fail-closed
  2. Media OCR / STT fail-honest (NOT_CONFIGURED, zero fabricated output)
  3. crosslink.v1 + correlate.v1 on shared synthetic fixture -> Dossier/Graph projection
  4. Controlled disclosure (tear-line) & deterministic Briefing PDF export (PUBLICO ceiling)
  5. Watchlist match -> outbox -> read-only poll -> worker delivery -> acknowledgement -> audit
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "backend" / "tests"))

from app.authz_abac import CLEARANCE_PUBLICO  # noqa: E402
from app.clearance_provider import UnconfiguredClearanceProvider  # noqa: E402
from app.connectors.osint_triage_service import (  # noqa: E402
    TriageStorageNotConfiguredError,
    build_osint_registry,
    execute_triage_mutation_blocked,
    get_osint_providers_status,
)
from app.disclosure import export_dossier_briefing_pdf  # noqa: E402
from app.domain import compute_cross_links, correlate_metadata  # noqa: E402
from app.dossiers import (  # noqa: E402
    DossierValidationError,
    EvidenceBucket,
    ValidationState,
    build_crosslink_graph_projection,
    project_correlation_to_dossier_graph,
    project_dossier_for_subject,
)
from app.media.domain.contracts import ExtractionStatus, ExtractorMode  # noqa: E402
from app.media.infrastructure.adapters.unconfigured_ocr import UnconfiguredOcrEngine  # noqa: E402
from app.media.infrastructure.adapters.unconfigured_transcriber import UnconfiguredTranscriber  # noqa: E402
from app.pep import PolicyDeniedError, resolve_subject_claims  # noqa: E402
from app.watchlists.domain import record_matches_watchlist  # noqa: E402
from app.watchlists.worker import WatchlistOutboxWorker  # noqa: E402
from test_watchlists_persistence import _InMemoryReferenceWatchlistRepo, _ScriptedSink  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "analytical-parity.v1.json"
FIXED_NOW = datetime(2026, 12, 29, 11, 0, 0, tzinfo=timezone.utc)


def _subject(role_id: str, user_id: str) -> Any:
    return resolve_subject_claims(
        user_id=user_id,
        role_id=role_id,
        active=True,
        token_expires_at_utc=FIXED_NOW + timedelta(hours=1),
        clearance_provider=None,
        allow_unconfigured_public_baseline=True,
    )


class IntegratedJourneyE2ETests(unittest.TestCase):
    def test_integrated_synthetic_journey_with_honest_fail_closed_boundaries(self) -> None:
        audit_events: list[dict[str, str]] = []

        def audit(event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
            audit_events.append(
                {
                    "event": event,
                    "actor": actor,
                    "outcome": outcome,
                    "ip": ip,
                    "detail": detail,
                }
            )

        analyst = _subject("analyst", "analyst.journey")
        restricted = _subject("auditor", "auditor.journey")

        # 1. OSINT live disabled + triage write fail-closed + PEP denial audited
        registry = build_osint_registry(env={})
        osint_status = get_osint_providers_status(
            registry,
            subject=analyst,
            actor="analyst.journey",
            ip="127.0.0.1",
            audit_writer=audit,
            audit_on_allow=True,
            now_utc=FIXED_NOW,
            clock=lambda: FIXED_NOW.isoformat(),
        )
        self.assertEqual(len(osint_status), 4)
        self.assertTrue(all(item["health"] == "INDISPONIVEL" for item in osint_status))

        with self.assertRaises(TriageStorageNotConfiguredError):
            execute_triage_mutation_blocked(
                action="promote",
                item_id="tri-journey-001",
                triage_repo=None,
                actor="analyst.journey",
                ip="127.0.0.1",
                audit_writer=audit,
                clock=lambda: FIXED_NOW.isoformat(),
            )

        with self.assertRaises(PolicyDeniedError):
            get_osint_providers_status(
                registry,
                subject=restricted,
                actor="auditor.journey",
                ip="127.0.0.1",
                audit_writer=audit,
                audit_on_allow=True,
                now_utc=FIXED_NOW,
                clock=lambda: FIXED_NOW.isoformat(),
            )
        self.assertTrue(any(e["outcome"] == "DENIED" and e["actor"] == "auditor.journey" for e in audit_events))

        # 2. OCR & STT remain explicitly NOT_CONFIGURED (never fabricate content)
        sample_pdf = b"%PDF-1.4\n% synthetic placeholder\n%%EOF\n"
        sample_sha = hashlib.sha256(sample_pdf).hexdigest()
        ocr_res = UnconfiguredOcrEngine().ocr_pages(
            asset_id="asset-journey-pdf-001",
            pdf_bytes=sample_pdf,
            expected_sha256=sample_sha,
            page_numbers=(1,),
        )
        self.assertEqual(ocr_res.extractor_mode, ExtractorMode.NONE)
        self.assertEqual(ocr_res.extraction_status, ExtractionStatus.NOT_CONFIGURED)
        self.assertEqual(ocr_res.error_code, "OCR_ENGINE_NOT_CONFIGURED")
        self.assertEqual(ocr_res.pages, ())

        stt_res = UnconfiguredTranscriber().transcribe(
            asset_id="asset-journey-audio-001",
            media_bytes=b"RIFF0000WAVE",
            expected_sha256=hashlib.sha256(b"RIFF0000WAVE").hexdigest(),
        )
        self.assertEqual(stt_res.extractor_mode, ExtractorMode.NONE)
        self.assertEqual(stt_res.extraction_status, ExtractionStatus.NOT_CONFIGURED)
        self.assertEqual(stt_res.segments, ())

        # 3. Correlation (crosslink.v1 + correlate.v1) -> Graph projection & Dossier isolation
        fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        records = fx["records"]
        xl_res = compute_cross_links(records, fx["crosslinkQuery"])
        co_res = correlate_metadata(records, fx["correlateCriteria"])
        self.assertEqual(xl_res["evaluatedRecords"], 29)
        self.assertGreaterEqual(co_res["total_matches"], 11)

        proj = build_crosslink_graph_projection(
            records=records,
            cross_link_result=xl_res,
            correlation_id="corr-journey-01",
            classification_level=CLEARANCE_PUBLICO,
        )
        self.assertFalse(proj["persisted"])
        self.assertEqual(proj["autoPromotedConfirmedCount"], 0)
        self.assertEqual(proj["contestedCount"], 2)
        self.assertEqual(proj["ambiguousCount"], 4)
        self.assertEqual(proj["duplicateSourceCount"], 1)
        self.assertEqual(proj["validationState"], ValidationState.DISPUTED.value)

        with self.assertRaises(DossierValidationError):
            build_crosslink_graph_projection(
                records=records,
                cross_link_result={
                    "matches": [
                        {
                            "sourceId": "p-11",
                            "targetId": "p-12",
                            "resolutionState": "EXACT_CORROBORATED",
                        }
                    ]
                },
                correlation_id="corr-journey-mix",
            )

        syn_records = [r for r in records if r.get("is_synthetic") is True and "bi" not in r.get("attributes", {})]
        syn_xl = compute_cross_links(syn_records, fx["crosslinkQuery"])
        dossier_record = project_correlation_to_dossier_graph(
            dossier_id="dos-journey-001",
            title="Percurso Integrado Sintético",
            records=syn_records,
            cross_link_result=syn_xl,
            correlation_id="corr-journey-dossier-01",
            server_is_synthetic=True,
            classification_level=CLEARANCE_PUBLICO,
        )
        self.assertEqual(dossier_record.validation_state, ValidationState.DISPUTED)
        self.assertFalse(any(a.bucket == EvidenceBucket.FACT_CONFIRMED for a in dossier_record.artifacts))

        projected = project_dossier_for_subject(
            dossier_record,
            subject=analyst,
            actor="analyst.journey",
            ip="127.0.0.1",
            audit_writer=audit,
            now_utc=FIXED_NOW,
        )
        self.assertEqual(projected["buckets"]["FACT_CONFIRMED"], [])
        self.assertTrue(projected["is_synthetic"])

        # 4. Controlled disclosure & deterministic Briefing PDF export (PUBLICO ceiling)
        pdf_artifact = export_dossier_briefing_pdf(
            dossier_record,
            subject=analyst,
            actor="analyst.journey",
            ip="127.0.0.1",
            audit_writer=audit,
            clearance_provider=UnconfiguredClearanceProvider(),
            now_utc=FIXED_NOW,
        )
        self.assertTrue(pdf_artifact.is_synthetic)
        self.assertEqual(pdf_artifact.clearance_ceiling, "PUBLICO")
        self.assertTrue(pdf_artifact.pdf_bytes.startswith(b"%PDF-"))
        self.assertEqual(pdf_artifact.pdf_sha256, hashlib.sha256(pdf_artifact.pdf_bytes).hexdigest())
        self.assertGreaterEqual(pdf_artifact.page_count, 1)
        self.assertTrue(any("BRIEFING" in e["event"] or "DISCLOS" in e["event"] for e in audit_events))

        # 5. Watchlist match -> outbox -> read-only poll -> worker delivery -> ack -> audit
        wl_repo = _InMemoryReferenceWatchlistRepo()
        wl, dedup = wl_repo.create_watchlist(
            name="Monitor Sintético Percurso",
            keywords=["META-CONF-01", "benguela"],
            actor="analyst.journey",
            client_request_id="req-journey-wl-1",
        )
        self.assertFalse(dedup)

        matched_rec = next(r for r in syn_records if r.get("id") == "p-05")
        matched_terms = record_matches_watchlist(
            scope="all",
            entity_type_filter=None,
            keywords=["META-CONF-01", "benguela"],
            record=matched_rec,
        )
        self.assertTrue(matched_terms)

        alert, a_dedup = wl_repo.enqueue_alert_with_outbox(
            watchlist_id=wl["id"],
            source_record_id=matched_rec["id"],
            source_record_key=str(matched_rec.get("recordKey") or matched_rec["id"]),
            source_record_version=1,
            matched_terms=matched_terms,
            summary="Match sintético correlacionado no dossier dos-journey-001",
            actor="evaluator.journey",
        )
        self.assertFalse(a_dedup)
        assert alert is not None

        before = wl_repo.poll_alerts(since_seq=0, limit=10)
        self.assertEqual(before["items"][0]["status"], "PROCESSAMENTO")
        self.assertIsNone(before["items"][0]["deliveryAuditEventId"])

        sink = _ScriptedSink()
        worker = WatchlistOutboxWorker(worker_id="worker-journey", repository=wl_repo, sink=sink)
        cycle = worker.run_once()
        self.assertEqual((cycle.claimed, cycle.delivered, cycle.retried, cycle.dead_lettered), (1, 1, 0, 0))

        after = wl_repo.poll_alerts(since_seq=0, limit=10)
        delivered = after["items"][0]
        self.assertEqual(delivered["status"], "ENTREGUE")
        self.assertIsNotNone(delivered["deliveryAuditEventId"])

        acked, ack_dup = wl_repo.acknowledge_alert(
            alert_id=delivered["id"],
            actor="analyst.journey",
            note="Revisto com briefing dos-journey-001",
        )
        self.assertFalse(ack_dup)
        assert acked is not None
        self.assertIsNotNone(acked["ackAuditEventId"])
        self.assertEqual(
            [(t["from"], t["to"]) for t in wl_repo.transitions],
            [(None, "PROCESSAMENTO"), ("PROCESSAMENTO", "ENTREGUE")],
        )
        self.assertTrue(any(e["event"] == "WATCHLIST_ALERT_ACKNOWLEDGED" for e in wl_repo.audits))


if __name__ == "__main__":
    unittest.main()

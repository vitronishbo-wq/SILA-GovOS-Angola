"""Tests for P1 — Executive Briefing PDF export (stdlib PDF 1.4, ABAC/Tear-Line, SHA-256, fail-closed audit)."""

from __future__ import annotations

import ast
import hashlib
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.authz_abac import (
    CLEARANCE_PUBLICO,
    CLEARANCE_RESERVADO,
    CLEARANCE_SECRETO,
    SubjectClaims,
)
from app.clearance_provider import (
    ClearanceLoadResult,
    ClearanceProviderStatus,
    UnconfiguredClearanceProvider,
)
from app.disclosure import (
    BRIEFING_PDF_EXPORTED,
    CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN,
    DisclosureError,
    DisclosureErrorCategory,
    export_dossier_briefing_pdf,
)
from app.dossiers import (
    DossierArtifact,
    DossierRecord,
    EvidenceBucket,
    GraphEdge,
    GraphNode,
    TimelineEvent,
    ValidationState,
)
from app.pep import PROTECTED_RESOURCE_POLICIES, ROUTE_ACCESS_MATRIX, TrustedPolicyConfig

ROOT = Path(__file__).resolve().parents[2]
MAIN_PY = ROOT / "backend" / "app" / "main.py"


class _ConfiguredClearanceProvider:
    def load_subject_clearance(self, user_id: str) -> ClearanceLoadResult:
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.CONFIGURED,
            clearance_rank=CLEARANCE_SECRETO,
            compartments=("COMP_A",),
            is_technical_admin=False,
            reason_code="TEST_OK",
        )


def _make_subject(
    *,
    role_id: str = "analyst",
    clearance_rank: int = CLEARANCE_PUBLICO,
    compartments: tuple[str, ...] = (),
    claims_valid: bool = True,
) -> SubjectClaims:
    return SubjectClaims(
        user_id="00000000-0000-0000-0000-000000000001",
        role_id=role_id,
        clearance_rank=clearance_rank,
        compartments=compartments,
        is_technical_admin=False,
        active=True,
        claims_valid=claims_valid,
        token_expires_at_utc="2099-01-01T00:00:00Z",
    )


def _make_dossier(
    *,
    is_synthetic: bool = False,
    title: str = "Dossier Executivo Angola",
    classification_level: int = CLEARANCE_PUBLICO,
    artifact_ranks: tuple[int, ...] = (CLEARANCE_PUBLICO,),
    summary: str = "Resumo operacional validado.",
    include_many: bool = False,
) -> DossierRecord:
    artifacts = []
    for idx, rank in enumerate(artifact_ranks, start=1):
        artifacts.append(
            DossierArtifact(
                artifact_id=f"art-{idx:03d}",
                source="registo_oficial",
                artifact_type="relatorio",
                bucket=EvidenceBucket.METADATA,
                classification_level=rank,
                provenance_date="2026-06-01T12:00:00Z",
                validation_state=ValidationState.VERIFIED,
                correlation_id="corr-briefing-001",
                is_synthetic=is_synthetic,
                summary=summary,
            )
        )
    if include_many:
        for idx in range(len(artifacts) + 1, 28):
            artifacts.append(
                DossierArtifact(
                    artifact_id=f"art-{idx:03d}",
                    source="registo_oficial",
                    artifact_type="relatorio",
                    bucket=EvidenceBucket.UNVERIFIED_CONTENT,
                    classification_level=CLEARANCE_PUBLICO,
                    provenance_date="2026-06-02T12:00:00Z",
                    validation_state=ValidationState.UNVERIFIED,
                    correlation_id="corr-briefing-001",
                    is_synthetic=is_synthetic,
                    summary=(
                        f"Evidencia extensa numero {idx} com contexto suficiente para "
                        "forcar paginacao deterministica multipagina no PDF executivo."
                    ),
                )
            )
    nodes = (
        GraphNode(
            node_id="node-a",
            label="Entidade A",
            node_type="entidade",
            source="registo_oficial",
            classification_level=CLEARANCE_PUBLICO,
            provenance_date="2026-06-01T12:00:00Z",
            validation_state=ValidationState.VERIFIED,
            correlation_id="corr-briefing-001",
            is_synthetic=is_synthetic,
            artifact_ids=("art-001",),
        ),
        GraphNode(
            node_id="node-b",
            label="Entidade B",
            node_type="infraestrutura",
            source="registo_oficial",
            classification_level=CLEARANCE_PUBLICO,
            provenance_date="2026-06-01T12:00:00Z",
            validation_state=ValidationState.VERIFIED,
            correlation_id="corr-briefing-001",
            is_synthetic=is_synthetic,
            artifact_ids=("art-001",),
        ),
    )
    edges = (
        GraphEdge(
            edge_id="edge-1",
            source_node_id="node-a",
            target_node_id="node-b",
            relation_type="vinculo_documental",
            explicit_basis="referencia explicita em art-001",
            evidence_artifact_id="art-001",
            source="registo_oficial",
            classification_level=CLEARANCE_PUBLICO,
            validation_state=ValidationState.VERIFIED,
            is_synthetic=is_synthetic,
        ),
    )
    events = (
        TimelineEvent(
            event_id="ev-1",
            node_id="node-a",
            artifact_id="art-001",
            occurred_at_utc="2026-06-01T12:00:00Z",
            label="Registo confirmado",
            source="registo_oficial",
            bucket=EvidenceBucket.METADATA,
            classification_level=CLEARANCE_PUBLICO,
            validation_state=ValidationState.VERIFIED,
            correlation_id="corr-briefing-001",
            is_synthetic=is_synthetic,
        ),
    )
    return DossierRecord(
        dossier_id="dos-briefing-001",
        title=title,
        classification_level=classification_level,
        validation_state=ValidationState.VERIFIED,
        correlation_id="corr-briefing-001",
        is_synthetic=is_synthetic,
        artifacts=tuple(artifacts),
        graph_nodes=nodes,
        graph_edges=edges,
        timeline_events=events,
    )


class BriefingPdfExportTests(unittest.TestCase):
    def test_valid_pdf_integrity_hashes_determinism_and_multipage_watermark(self) -> None:
        audits: list[tuple[str, str, str, str, str]] = []
        record = _make_dossier(is_synthetic=False, include_many=True)
        fixed_now = datetime(2026, 6, 15, 10, 30, 0, tzinfo=timezone.utc)

        a1 = export_dossier_briefing_pdf(
            record,
            subject=_make_subject(clearance_rank=CLEARANCE_PUBLICO),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda ev, act, out, ip, det: audits.append((ev, act, out, ip, det)),
            clearance_provider=UnconfiguredClearanceProvider(),
            now_utc=fixed_now,
        )
        a2 = export_dossier_briefing_pdf(
            record,
            subject=_make_subject(clearance_rank=CLEARANCE_PUBLICO),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda ev, act, out, ip, det: None,
            clearance_provider=UnconfiguredClearanceProvider(),
            now_utc=fixed_now,
        )

        self.assertTrue(a1.pdf_bytes.startswith(b"%PDF-1.4\n"))
        self.assertIn(b"xref\n", a1.pdf_bytes)
        self.assertTrue(a1.pdf_bytes.endswith(b"%%EOF\n"))
        self.assertEqual(a1.pdf_sha256, hashlib.sha256(a1.pdf_bytes).hexdigest())
        self.assertEqual(a1.pdf_sha256, a2.pdf_sha256)
        self.assertEqual(a1.content_sha256, a2.content_sha256)
        self.assertGreaterEqual(a1.page_count, 2)
        self.assertEqual(a1.pdf_bytes.count(b"/Type /Page /Parent"), a1.page_count)
        self.assertEqual(a1.pdf_bytes.count(b"0.7071 0.7071 -0.7071 0.7071"), a1.page_count)
        self.assertFalse(a1.is_synthetic)
        self.assertNotIn(b"DADOS SINTETICOS", a1.pdf_bytes)
        self.assertIn(a1.artifact_id.encode("ascii"), a1.pdf_bytes)
        self.assertIn(a1.content_sha256[:24].encode("ascii"), a1.pdf_bytes)

        export_events = [e for e in audits if e[0] == BRIEFING_PDF_EXPORTED]
        self.assertEqual(len(export_events), 1)
        audit_meta = json.loads(export_events[0][4])
        self.assertEqual(audit_meta["artifact_id"], a1.artifact_id)
        self.assertEqual(audit_meta["pdf_sha256"], a1.pdf_sha256)
        self.assertEqual(audit_meta["content_sha256"], a1.content_sha256)
        self.assertFalse(audit_meta["is_synthetic"])

    def test_synthetic_data_never_masked_as_real_intelligence(self) -> None:
        record = _make_dossier(is_synthetic=True)
        artifact = export_dossier_briefing_pdf(
            record,
            subject=_make_subject(),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda *args: None,
            clearance_provider=UnconfiguredClearanceProvider(),
        )
        self.assertTrue(artifact.is_synthetic)
        self.assertIn(b"DADOS SINTETICOS", artifact.pdf_bytes)
        self.assertIn(b"DADOS FICTICIOS", artifact.pdf_bytes)
        self.assertIn(b"NAO CONSTITUI INTELIGENCIA REAL", artifact.pdf_bytes)

    def test_high_water_mark_and_withholding_above_clearance(self) -> None:
        # 1. With configured provider and RESERVADO clearance on a RESERVADO dossier, HWM stays RESERVADO
        rec_reservado = _make_dossier(
            classification_level=CLEARANCE_RESERVADO,
            artifact_ranks=(CLEARANCE_PUBLICO, CLEARANCE_RESERVADO),
        )
        art_hwm = export_dossier_briefing_pdf(
            rec_reservado,
            subject=_make_subject(clearance_rank=CLEARANCE_RESERVADO),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda *args: None,
            clearance_provider=_ConfiguredClearanceProvider(),
        )
        self.assertEqual(art_hwm.classification_level, "RESERVADO")
        self.assertEqual(art_hwm.origin_classification, "RESERVADO")
        self.assertIn(b"RESERVADO", art_hwm.pdf_bytes)
        self.assertIn(b"art-002", art_hwm.pdf_bytes)

        # 2. With unconfigured provider (PUBLICO ceiling), higher artifacts are excluded & counted as withheld
        rec_mixed = _make_dossier(
            classification_level=CLEARANCE_PUBLICO,
            artifact_ranks=(CLEARANCE_PUBLICO, CLEARANCE_RESERVADO),
        )
        art_public = export_dossier_briefing_pdf(
            rec_mixed,
            subject=_make_subject(clearance_rank=CLEARANCE_PUBLICO),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda *args: None,
            clearance_provider=UnconfiguredClearanceProvider(),
        )
        self.assertEqual(art_public.classification_level, "PUBLICO")
        self.assertEqual(art_public.origin_classification, "RESERVADO")
        self.assertEqual(art_public.withheld_classified_items, 1)
        self.assertNotIn(b"art-002", art_public.pdf_bytes)

    def test_empty_dossier_handles_max_safely(self) -> None:
        empty = DossierRecord(
            dossier_id="dos-empty-001",
            title="Dossier Vazio",
            classification_level=CLEARANCE_PUBLICO,
            validation_state=ValidationState.UNVERIFIED,
            correlation_id="corr-empty-001",
            is_synthetic=True,
            artifacts=(),
            graph_nodes=(),
            graph_edges=(),
            timeline_events=(),
        )
        artifact = export_dossier_briefing_pdf(
            empty,
            subject=_make_subject(),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda *args: None,
            clearance_provider=UnconfiguredClearanceProvider(),
        )
        self.assertEqual(artifact.classification_level, "PUBLICO")
        self.assertEqual(artifact.page_count, 1)
        self.assertTrue(artifact.pdf_bytes.startswith(b"%PDF-1.4\n"))

    def test_client_override_params_and_unauthorized_authority_fail_closed(self) -> None:
        record = _make_dossier()
        for bad_param in (
            {"classification_rank": "1"},
            {"target_classification": "PUBLICO"},
            {"skip_redaction": "true"},
            {"is_synthetic": "false"},
            {"release_authority": "fake-authority"},
            {"disable_watermark": "1"},
        ):
            with self.assertRaises(DisclosureError) as ctx:
                export_dossier_briefing_pdf(
                    record,
                    subject=_make_subject(),
                    actor="analyst@sinse.ao",
                    ip="127.0.0.1",
                    audit_writer=lambda *args: None,
                    clearance_provider=UnconfiguredClearanceProvider(),
                    client_payload=bad_param,
                )
            self.assertEqual(ctx.exception.http_status, 400)
            self.assertEqual(ctx.exception.error_code, CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN)

        with self.assertRaises(DisclosureError) as auth_ctx:
            export_dossier_briefing_pdf(
                record,
                subject=_make_subject(),
                actor="analyst@sinse.ao",
                ip="127.0.0.1",
                audit_writer=lambda *args: None,
                clearance_provider=UnconfiguredClearanceProvider(),
                policy_config=TrustedPolicyConfig(authorized_release_authorities=frozenset({"gov-ao-rel-01"})),
                release_authority="untrusted-authority",
            )
        self.assertEqual(auth_ctx.exception.http_status, 403)
        self.assertEqual(auth_ctx.exception.error_code, "TEAR_LINE_RELEASE_DENIED")

    def test_tear_line_authorized_projection_records_redacted_fields(self) -> None:
        audits: list[tuple[str, str, str, str, str]] = []
        record = _make_dossier(is_synthetic=False)
        artifact = export_dossier_briefing_pdf(
            record,
            subject=_make_subject(clearance_rank=CLEARANCE_PUBLICO),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda ev, act, out, ip, det: audits.append((ev, act, out, ip, det)),
            clearance_provider=UnconfiguredClearanceProvider(),
            policy_config=TrustedPolicyConfig(authorized_release_authorities=frozenset({"gov-ao-rel-01"})),
            release_authority="gov-ao-rel-01",
            extra_redacted_fields=("internal_notes",),
        )
        events = [e[0] for e in audits]
        self.assertIn("TEAR_LINE_PROJECTED", events)
        self.assertIn(BRIEFING_PDF_EXPORTED, events)
        self.assertIn("classification_rank", artifact.redacted_fields)
        self.assertIn("internal_notes", artifact.redacted_fields)

    def test_html_script_and_pdf_operator_injection_sanitized(self) -> None:
        record = _make_dossier(
            title="Relatorio <script>alert(1)</script> (evil)\\ /Title",
            summary="<b>Texto</b> javascript:evil() \x00\x07 linha limpa",
        )
        artifact = export_dossier_briefing_pdf(
            record,
            subject=_make_subject(),
            actor="analyst@sinse.ao",
            ip="127.0.0.1",
            audit_writer=lambda *args: None,
            clearance_provider=UnconfiguredClearanceProvider(),
        )
        self.assertNotIn(b"<script>", artifact.pdf_bytes)
        self.assertNotIn(b"alert(1)", artifact.pdf_bytes)
        self.assertNotIn(b"javascript:", artifact.pdf_bytes)
        self.assertIn(b"blocked-uri:", artifact.pdf_bytes)
        self.assertIn(b"\\(evil\\)\\\\", artifact.pdf_bytes)

    def test_audit_failure_blocks_pdf_export_fail_closed(self) -> None:
        record = _make_dossier()

        def _failing_audit(event: str, *args: object) -> None:
            if event == BRIEFING_PDF_EXPORTED:
                raise RuntimeError("audit storage unavailable")

        with self.assertRaises(DisclosureError) as ctx:
            export_dossier_briefing_pdf(
                record,
                subject=_make_subject(),
                actor="analyst@sinse.ao",
                ip="127.0.0.1",
                audit_writer=_failing_audit,
                clearance_provider=UnconfiguredClearanceProvider(),
            )
        self.assertEqual(ctx.exception.category, DisclosureErrorCategory.AUDIT_FAILED)
        self.assertEqual(ctx.exception.error_code, "AUDIT_LOG_FAILED")
        self.assertEqual(ctx.exception.http_status, 503)

    def test_denied_permission_returns_403_without_pdf(self) -> None:
        record = _make_dossier(classification_level=CLEARANCE_RESERVADO)
        with self.assertRaises(DisclosureError) as ctx:
            export_dossier_briefing_pdf(
                record,
                subject=_make_subject(clearance_rank=CLEARANCE_PUBLICO),
                actor="analyst@sinse.ao",
                ip="127.0.0.1",
                audit_writer=lambda *args: None,
                clearance_provider=UnconfiguredClearanceProvider(),
            )
        self.assertEqual(ctx.exception.http_status, 403)
        self.assertEqual(ctx.exception.category, DisclosureErrorCategory.POLICY_DENIED)

    def test_route_registered_in_pep_and_main_ast_invariants(self) -> None:
        key = ("GET", "/api/dossiers/{dossier_id}/briefing.pdf")
        self.assertIn(key, PROTECTED_RESOURCE_POLICIES)
        self.assertIn(key, ROUTE_ACCESS_MATRIX)
        self.assertEqual(PROTECTED_RESOURCE_POLICIES[key].required_permission, "search:execute")
        self.assertEqual(ROUTE_ACCESS_MATRIX[key].audit_mode, "pre_and_post_mandatory")

        src = MAIN_PY.read_text(encoding="utf-8")
        tree = ast.parse(src)
        fn = next(
            (
                n
                for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "export_dossier_briefing_pdf_route"
            ),
            None,
        )
        self.assertIsNotNone(fn)
        assert fn is not None
        called = {
            c.func.id
            for c in ast.walk(fn)
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
        }
        self.assertIn("_authorize_dossier_access", called)
        self.assertIn("export_dossier_briefing_pdf", called)
        self.assertIn("_audit_protected_fail_closed", called)
        self.assertIn("X-SINSE-Artifact-SHA256", src)
        self.assertIn("X-SINSE-Content-SHA256", src)
        self.assertIn('"Cache-Control": "no-store"', src)


if __name__ == "__main__":
    unittest.main()

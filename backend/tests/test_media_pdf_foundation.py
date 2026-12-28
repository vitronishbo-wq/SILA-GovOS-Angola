"""Stage 1 tests — PDF Vertical Foundation (positive, negative, and purity checks)."""

from __future__ import annotations

import ast
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.app.media.domain import (
    AssetOrigin,
    BlobIntegrityError,
    BlobReadResult,
    BlobStorageError,
    BlobWriteResult,
    CustodyAuditError,
    CustodyAuditRecord,
    ExtractionResult,
    ExtractionStatus,
    ExtractorMode,
    InvalidPdfError,
    MediaAsset,
    MediaBadge,
    MediaDomainError,
    MediaJobRecord,
    PromotionCheckRequest,
    StorageStatus,
    TranscriptionResult,
    TranscriptionSegment,
    derive_asset_badges,
    derive_extraction_badges,
    evaluate_promotion_eligibility,
    is_eligible_for_operational_search,
    validate_pdf_bytes,
    validate_transcription_result,
)
from backend.app.media.infrastructure.adapters import (
    EphemeralLocalBlobStore,
    GhostscriptPdfTextExtractor,
    UnconfiguredOcrEngine,
    UnconfiguredTranscriber,
)
from backend.app.media.service import PdfMediaPipelineService

ROOT = Path(__file__).resolve().parents[2]
DOMAIN_DIR = ROOT / "backend" / "app" / "media" / "domain"


class _MemoryAudit:
    def __init__(self, fail_on_event: str | None = None) -> None:
        self.records: list[CustodyAuditRecord] = []
        self._fail_on_event = fail_on_event

    def record(self, entry: CustodyAuditRecord) -> None:
        if self._fail_on_event and entry.event == self._fail_on_event:
            raise CustodyAuditError(f"Forced audit failure on {entry.event}")
        self.records.append(entry)


class _MemoryJobs:
    def __init__(self) -> None:
        self.jobs: dict[str, MediaJobRecord] = {}
        self.transitions: list[tuple[str, str, int]] = []

    def create_job(self, *, job_type: str, actor: str) -> MediaJobRecord:
        job_id = f"job-{len(self.jobs) + 1}"
        job = MediaJobRecord(job_id=job_id, job_type=job_type, status="queued", progress=0, actor=actor)
        self.jobs[job_id] = job
        self.transitions.append((job_id, "queued", 0))
        return job

    def update_job(
        self,
        *,
        job_id: str,
        status: str,
        progress: int,
        error: str | None = None,
        result_summary: str | None = None,
    ) -> MediaJobRecord:
        existing = self.jobs[job_id]
        updated = MediaJobRecord(
            job_id=job_id,
            job_type=existing.job_type,
            status=status,
            progress=progress,
            actor=existing.actor,
            error=error,
            result_summary=result_summary,
        )
        self.jobs[job_id] = updated
        self.transitions.append((job_id, status, progress))
        return updated


class _FailingBlobStore:
    def put(self, *, data: bytes, expected_sha256: str) -> BlobWriteResult:
        raise BlobStorageError("Simulated disk failure", code="STORAGE_WRITE_FAILED")

    def get(self, *, object_key: str, expected_sha256: str | None = None) -> BlobReadResult:
        raise BlobStorageError("Not stored", code="BLOB_NOT_FOUND")

    def exists(self, *, object_key: str) -> bool:
        return False


class _TamperedReadBackBlobStore:
    def put(self, *, data: bytes, expected_sha256: str) -> BlobWriteResult:
        return BlobWriteResult(
            storage_status=StorageStatus.EPHEMERAL,
            storage_backend="tampered-test-store",
            object_key=f"{expected_sha256[:2]}/{expected_sha256}",
            sha256=expected_sha256,
            byte_size=len(data),
            read_back_verified=True,
        )

    def get(self, *, object_key: str, expected_sha256: str | None = None) -> BlobReadResult:
        corrupted = b"%PDF-1.4\ncorrupted-bytes\n%%EOF\n"
        return BlobReadResult(
            object_key=object_key,
            data=corrupted,
            sha256=hashlib.sha256(corrupted).hexdigest(),
            byte_size=len(corrupted),
        )

    def exists(self, *, object_key: str) -> bool:
        return True


def _build_pdf_with_gs(page_texts: list[str | None]) -> bytes:
    gs_bin = shutil.which("gs")
    if not gs_bin:
        raise unittest.SkipTest("Ghostscript (gs) not installed in this environment")
    liberation_ttf = "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"
    if not Path(liberation_ttf).is_file():
        raise unittest.SkipTest("LiberationSans-Regular.ttf not installed")

    ps_lines = ["%!PS"]
    for text in page_texts:
        if text is not None:
            safe = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            ps_lines.append("/LiberationSans-Regular findfont 14 scalefont setfont")
            ps_lines.append(f"72 720 moveto ({safe}) show")
        ps_lines.append("showpage")

    with tempfile.TemporaryDirectory(prefix="sinse-test-pdf-") as tmp_dir:
        tmp = Path(tmp_dir)
        (tmp / "Fontmap.GS").write_text(
            f"/LiberationSans-Regular ({liberation_ttf}) ;\n",
            encoding="utf-8",
        )
        ps_path = tmp / "doc.ps"
        pdf_path = tmp / "doc.pdf"
        ps_path.write_text("\n".join(ps_lines) + "\n", encoding="utf-8")
        proc = subprocess.run(
            [
                gs_bin,
                "-dSAFER",
                "-dBATCH",
                "-dNOPAUSE",
                "-dQUIET",
                f"-I{tmp_dir}",
                "-sFONTPATH=/usr/share/fonts/truetype/liberation",
                "-sDEVICE=pdfwrite",
                f"-sOutputFile={pdf_path}",
                str(ps_path),
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            env={"PATH": "/usr/bin:/bin", "XDG_CACHE_HOME": tmp_dir},
            check=False,
        )
        if proc.returncode != 0 or not pdf_path.is_file():
            raise RuntimeError(f"gs pdfwrite failed ({proc.returncode}): {proc.stderr}")
        return pdf_path.read_bytes()


class MediaPdfFoundationTests(unittest.TestCase):
    def test_domain_layer_has_zero_infrastructure_or_io_imports(self) -> None:
        forbidden = {
            "os",
            "pathlib",
            "shutil",
            "tempfile",
            "subprocess",
            "socket",
            "urllib",
            "http",
            "sqlalchemy",
            "psycopg",
            "fastapi",
            "boto3",
            "infrastructure",
            "adapters",
        }
        for py_file in sorted(DOMAIN_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_mod = alias.name.split(".")[0]
                        self.assertNotIn(root_mod, forbidden, f"{py_file.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    parts = set(node.module.split("."))
                    self.assertTrue(
                        parts.isdisjoint(forbidden),
                        f"{py_file.name} imports from {node.module}",
                    )

    def test_positive_native_two_page_pdf_end_to_end_with_gs_and_ephemeral_store(self) -> None:
        pdf_bytes = _build_pdf_with_gs(
            ["SINSE Angola Relatorio Pagina Um", "Pagina Dois Evidencia Documental"]
        )
        expected_sha = hashlib.sha256(pdf_bytes).hexdigest()
        audit = _MemoryAudit()
        jobs = _MemoryJobs()

        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            store = EphemeralLocalBlobStore(tmp_dir)
            service = PdfMediaPipelineService(
                blob_store=store,
                pdf_extractor=GhostscriptPdfTextExtractor(),
                ocr_engine=UnconfiguredOcrEngine(),
                audit_port=audit,
                job_port=jobs,
            )
            outcome = service.ingest_and_extract_pdf(
                filename="relatorio.pdf",
                pdf_bytes=pdf_bytes,
                actor="analyst.one",
                asset_origin=AssetOrigin.ORIGINAL,
                classification_rank=2,
            )

            self.assertEqual(outcome.asset.asset_origin, AssetOrigin.ORIGINAL)
            self.assertEqual(outcome.asset.storage_status, StorageStatus.EPHEMERAL)
            self.assertEqual(outcome.asset.sha256, expected_sha)
            self.assertEqual(outcome.asset.mime_verified, "application/pdf")
            self.assertEqual(outcome.extraction.extractor_mode, ExtractorMode.REAL)
            self.assertEqual(outcome.extraction.extraction_status, ExtractionStatus.COMPLETED)
            self.assertEqual(outcome.extraction.extractor_name, "ghostscript-txtwrite")
            self.assertTrue(len(outcome.extraction.extractor_version) > 0)
            self.assertEqual(outcome.extraction.page_count, 2)
            self.assertIn("Pagina Um", outcome.extraction.pages[0].text)
            self.assertIn("Pagina Dois", outcome.extraction.pages[1].text)
            self.assertTrue(outcome.extraction.pages[0].has_text)
            self.assertTrue(outcome.extraction.pages[1].has_text)
            # Ephemeral local store MUST carry TEMPORÁRIO badge, never FICTÍCIO or SIMULADO.
            self.assertEqual(outcome.asset_badges, (MediaBadge.TEMPORARIO,))
            self.assertEqual(outcome.extraction_badges, ())
            self.assertEqual(outcome.provenance.sha256, expected_sha)
            self.assertIsNotNone(outcome.job_id)
            assert outcome.job_id is not None
            self.assertEqual(jobs.jobs[outcome.job_id].status, "completed")
            self.assertEqual(
                [r.event for r in audit.records],
                ["MEDIA_RECEIVED", "MEDIA_STORED", "MEDIA_EXTRACTED"],
            )
            self.assertTrue(is_eligible_for_operational_search(outcome.asset, outcome.extraction))

    def test_negative_scanned_pdf_without_ocr_returns_not_configured_and_unavailable_badge(self) -> None:
        # Blank/image-only PDF with zero native text layer on both pages
        pdf_bytes = _build_pdf_with_gs([None, None])
        audit = _MemoryAudit()
        jobs = _MemoryJobs()

        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            service = PdfMediaPipelineService(
                blob_store=EphemeralLocalBlobStore(tmp_dir),
                pdf_extractor=GhostscriptPdfTextExtractor(),
                ocr_engine=UnconfiguredOcrEngine(),
                audit_port=audit,
                job_port=jobs,
            )
            outcome = service.ingest_and_extract_pdf(
                filename="digitalizado.pdf",
                pdf_bytes=pdf_bytes,
                actor="analyst.one",
            )

            self.assertEqual(outcome.extraction.extractor_mode, ExtractorMode.NONE)
            self.assertEqual(outcome.extraction.extraction_status, ExtractionStatus.NOT_CONFIGURED)
            self.assertEqual(outcome.extraction.error_code, "OCR_ENGINE_NOT_CONFIGURED")
            self.assertEqual(outcome.extraction.extracted_char_count, 0)
            self.assertEqual(outcome.extraction.page_count, 2)
            self.assertEqual(outcome.extraction_badges, (MediaBadge.INDISPONIVEL,))
            self.assertEqual(outcome.asset_badges, (MediaBadge.TEMPORARIO,))
            assert outcome.job_id is not None
            self.assertEqual(jobs.jobs[outcome.job_id].status, "unavailable")
            self.assertEqual(audit.records[-1].event, "MEDIA_EXTRACTION_UNAVAILABLE")

    def test_mixed_pdf_with_one_text_page_and_one_empty_page_returns_partial(self) -> None:
        pdf_bytes = _build_pdf_with_gs(["Somente pagina um tem texto", None])
        audit = _MemoryAudit()

        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            service = PdfMediaPipelineService(
                blob_store=EphemeralLocalBlobStore(tmp_dir),
                pdf_extractor=GhostscriptPdfTextExtractor(),
                ocr_engine=UnconfiguredOcrEngine(),
                audit_port=audit,
            )
            outcome = service.ingest_and_extract_pdf(
                filename="misto.pdf",
                pdf_bytes=pdf_bytes,
                actor="analyst.one",
            )

            self.assertEqual(outcome.extraction.extraction_status, ExtractionStatus.PARTIAL)
            self.assertEqual(outcome.extraction.extractor_mode, ExtractorMode.REAL)
            self.assertEqual(outcome.extraction.page_count, 2)
            self.assertTrue(outcome.extraction.pages[0].has_text)
            self.assertFalse(outcome.extraction.pages[1].has_text)
            self.assertIn("Somente pagina um", outcome.extraction.pages[0].text)

    def test_negative_spoofed_magic_and_oversized_pdf_rejected_before_storage(self) -> None:
        with self.assertRaises(InvalidPdfError) as ctx:
            validate_pdf_bytes(b"<html>not a pdf</html>")
        self.assertEqual(ctx.exception.code, "INVALID_PDF_MAGIC")

        with self.assertRaises(InvalidPdfError) as ctx_size:
            validate_pdf_bytes(b"%PDF-1.4\n" + b"x" * 200, max_bytes=64)
        self.assertEqual(ctx_size.exception.code, "PDF_TOO_LARGE")

        audit = _MemoryAudit()
        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            store = EphemeralLocalBlobStore(tmp_dir)
            service = PdfMediaPipelineService(
                blob_store=store,
                pdf_extractor=GhostscriptPdfTextExtractor(),
                ocr_engine=UnconfiguredOcrEngine(),
                audit_port=audit,
            )
            with self.assertRaises(InvalidPdfError):
                service.ingest_and_extract_pdf(
                    filename="fake.pdf",
                    pdf_bytes=b"MZ\x90\x00not-a-pdf",
                    actor="analyst.one",
                )
            self.assertEqual(list(Path(tmp_dir).rglob("*")), [])
            self.assertEqual(audit.records, [])

    def test_negative_storage_failure_never_reports_success(self) -> None:
        pdf_bytes = b"%PDF-1.4\n%minimal\n%%EOF\n"
        audit = _MemoryAudit()
        jobs = _MemoryJobs()
        service = PdfMediaPipelineService(
            blob_store=_FailingBlobStore(),
            pdf_extractor=GhostscriptPdfTextExtractor(),
            ocr_engine=UnconfiguredOcrEngine(),
            audit_port=audit,
            job_port=jobs,
        )
        with self.assertRaises(BlobStorageError):
            service.ingest_and_extract_pdf(
                filename="doc.pdf",
                pdf_bytes=pdf_bytes,
                actor="analyst.one",
            )
        self.assertEqual(jobs.jobs, {})
        self.assertEqual([r.event for r in audit.records], ["MEDIA_RECEIVED", "MEDIA_STORAGE_FAILED"])

    def test_negative_read_back_sha256_mismatch_in_blob_store_pipeline_and_extractor(self) -> None:
        pdf_bytes = b"%PDF-1.4\n%integrity-check\n%%EOF\n"
        good_sha = hashlib.sha256(pdf_bytes).hexdigest()
        bad_sha = "0" * 64

        # 1. Blob store detects pre-write SHA-256 mismatch
        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            store = EphemeralLocalBlobStore(tmp_dir)
            with self.assertRaises(BlobIntegrityError):
                store.put(data=pdf_bytes, expected_sha256=bad_sha)

            # 2. Blob store detects post-write corruption on read-back get()
            written = store.put(data=pdf_bytes, expected_sha256=good_sha)
            stored_path = store.base_dir / written.object_key
            stored_path.write_bytes(b"%PDF-1.4\nTAMPERED\n%%EOF\n")
            with self.assertRaises(BlobIntegrityError):
                store.get(object_key=written.object_key, expected_sha256=good_sha)

            # 3. Path traversal blocked on get()
            with self.assertRaises(BlobStorageError):
                store.get(object_key="../../etc/passwd")

        # 4. Pipeline rejects tampered read-back from blob store before extraction
        audit = _MemoryAudit()
        service = PdfMediaPipelineService(
            blob_store=_TamperedReadBackBlobStore(),
            pdf_extractor=GhostscriptPdfTextExtractor(),
            ocr_engine=UnconfiguredOcrEngine(),
            audit_port=audit,
        )
        with self.assertRaises(BlobIntegrityError):
            service.ingest_and_extract_pdf(
                filename="doc.pdf",
                pdf_bytes=pdf_bytes,
                actor="analyst.one",
            )
        self.assertEqual(audit.records[-1].event, "MEDIA_STORAGE_FAILED")

        # 5. Ghostscript extractor independently rejects mismatched expected_sha256
        extractor = GhostscriptPdfTextExtractor()
        with self.assertRaises(BlobIntegrityError):
            extractor.extract_text(
                asset_id="asset-mismatch",
                pdf_bytes=pdf_bytes,
                expected_sha256=bad_sha,
            )

    def test_negative_gs_missing_and_timeout_fail_honestly(self) -> None:
        pdf_bytes = b"%PDF-1.4\n%minimal\n%%EOF\n"
        sha = hashlib.sha256(pdf_bytes).hexdigest()

        missing_gs = GhostscriptPdfTextExtractor(gs_bin="/nonexistent/gs")
        res_missing = missing_gs.extract_text(asset_id="a1", pdf_bytes=pdf_bytes, expected_sha256=sha)
        self.assertEqual(res_missing.extractor_mode, ExtractorMode.NONE)
        self.assertEqual(res_missing.extraction_status, ExtractionStatus.NOT_CONFIGURED)
        self.assertEqual(res_missing.error_code, "GS_NOT_INSTALLED")

        extractor = GhostscriptPdfTextExtractor(gs_bin="/usr/bin/gs", timeout_seconds=0.2)
        with mock.patch.object(extractor, "_detect_version", return_value="9.55.0"):
            with mock.patch(
                "backend.app.media.infrastructure.adapters.gs_pdf_extractor.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd="gs", timeout=0.2),
            ):
                res_timeout = extractor.extract_text(
                    asset_id="a2", pdf_bytes=pdf_bytes, expected_sha256=sha
                )
        self.assertEqual(res_timeout.extraction_status, ExtractionStatus.FAILED)
        self.assertEqual(res_timeout.error_code, "GS_TIMEOUT")
        self.assertEqual(res_timeout.pages, ())

    def test_negative_unconfigured_transcriber_and_anti_fabrication_invariant(self) -> None:
        transcriber = UnconfiguredTranscriber()
        res = transcriber.transcribe(
            asset_id="audio-1",
            media_bytes=b"fake-audio",
            expected_sha256="a" * 64,
        )
        self.assertEqual(res.extractor_mode, ExtractorMode.NONE)
        self.assertEqual(res.extraction_status, ExtractionStatus.NOT_CONFIGURED)
        self.assertEqual(res.segments, ())
        validate_transcription_result(res)

        fabricated = TranscriptionResult(
            source_asset_id="audio-1",
            source_sha256="a" * 64,
            extractor_mode=ExtractorMode.DEMO,
            extraction_status=ExtractionStatus.COMPLETED,
            extractor_name="demo-whisper",
            extractor_version="0",
            segments=(
                TranscriptionSegment(
                    start_seconds=0.0,
                    end_seconds=3.5,
                    speaker_label="Locutor A",
                    text="texto inventado",
                    confidence=0.98,
                ),
            ),
            processed_at="2026-12-26T00:00:00+00:00",
        )
        with self.assertRaises(MediaDomainError) as ctx:
            validate_transcription_result(fabricated)
        self.assertEqual(ctx.exception.code, "FABRICATED_TRANSCRIPTION_FORBIDDEN")

    def test_independent_badge_matrix_and_synthetic_isolation(self) -> None:
        # Original + Persisted + Real Completed -> zero badges
        self.assertEqual(derive_asset_badges(AssetOrigin.ORIGINAL, StorageStatus.PERSISTED), ())
        self.assertEqual(derive_extraction_badges(ExtractorMode.REAL, ExtractionStatus.COMPLETED), ())

        # Original PDF + DEMO extraction -> SIMULADO only on extraction, NEVER FICTÍCIO on asset
        self.assertEqual(derive_asset_badges(AssetOrigin.ORIGINAL, StorageStatus.PERSISTED), ())
        self.assertEqual(
            derive_asset_badges(AssetOrigin.ORIGINAL, StorageStatus.EPHEMERAL),
            (MediaBadge.TEMPORARIO,),
        )
        self.assertNotIn(
            MediaBadge.FICTICIO,
            derive_asset_badges(AssetOrigin.ORIGINAL, StorageStatus.EPHEMERAL),
        )
        self.assertEqual(
            derive_extraction_badges(ExtractorMode.DEMO, ExtractionStatus.COMPLETED),
            (MediaBadge.SIMULADO,),
        )

        # Synthetic asset -> FICTÍCIO (+ TEMPORÁRIO when ephemeral)
        self.assertEqual(
            derive_asset_badges(AssetOrigin.SYNTHETIC, StorageStatus.EPHEMERAL),
            (MediaBadge.FICTICIO, MediaBadge.TEMPORARIO),
        )

        # Engine unconfigured -> INDISPONÍVEL
        self.assertEqual(
            derive_extraction_badges(ExtractorMode.NONE, ExtractionStatus.NOT_CONFIGURED),
            (MediaBadge.INDISPONIVEL,),
        )

        # Operational search isolation rejects SYNTHETIC assets and DEMO extractions
        orig_asset = MediaAsset(
            asset_id="asset-orig",
            filename="orig.pdf",
            asset_origin=AssetOrigin.ORIGINAL,
            storage_status=StorageStatus.PERSISTED,
            storage_backend="cas",
            object_key="aa/" + "a" * 64,
            sha256="a" * 64,
            byte_size=100,
            mime_verified="application/pdf",
            classification_rank=1,
            received_at="2026-12-26T00:00:00+00:00",
            created_by="analyst.one",
        )
        synth_asset = MediaAsset(
            **{**orig_asset.__dict__, "asset_id": "asset-synth", "asset_origin": AssetOrigin.SYNTHETIC}
        )
        demo_extraction = ExtractionResult(
            source_asset_id="asset-orig",
            source_sha256="a" * 64,
            extractor_mode=ExtractorMode.DEMO,
            extraction_status=ExtractionStatus.COMPLETED,
            extractor_name="demo",
            extractor_version="0",
            pages=(),
            page_count=0,
            extracted_char_count=0,
            processed_at="2026-12-26T00:00:00+00:00",
        )
        self.assertFalse(is_eligible_for_operational_search(synth_asset, None))
        self.assertFalse(is_eligible_for_operational_search(orig_asset, demo_extraction))

    def test_promotion_guard_is_strictly_fail_closed_in_stage_1(self) -> None:
        base_asset = MediaAsset(
            asset_id="asset-1",
            filename="orig.pdf",
            asset_origin=AssetOrigin.ORIGINAL,
            storage_status=StorageStatus.EPHEMERAL,
            storage_backend="local-ephemeral-fs",
            object_key="aa/" + "a" * 64,
            sha256="a" * 64,
            byte_size=100,
            mime_verified="application/pdf",
            classification_rank=2,
            received_at="2026-12-26T00:00:00+00:00",
            created_by="analyst.one",
        )
        ephemeral = evaluate_promotion_eligibility(
            PromotionCheckRequest(
                asset=base_asset,
                human_validated=True,
                validator_actor="supervisor",
                validation_note="ok",
                actor_authorized=True,
                actor_max_rank=4,
                required_classification_rank=2,
                actor_id="operator.two",
            )
        )
        self.assertFalse(ephemeral.allowed)
        self.assertEqual(ephemeral.reason_code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")
        self.assertEqual(
            [g["id"] for g in ephemeral.gates],
            [
                "clearance_match",
                "integrity_verified",
                "storage_persisted",
                "four_eyes_attestation",
            ],
        )

        # EPHEMERAL without server attestation keeps storage_persisted as primary blocker
        # while reporting four_eyes_attestation missing (ignoring human_validated=True).
        ephemeral_no_att = evaluate_promotion_eligibility(
            PromotionCheckRequest(
                asset=base_asset,
                human_validated=True,
                validator_actor=None,
                validation_note="client-only",
                actor_authorized=True,
                actor_max_rank=4,
                required_classification_rank=2,
                actor_id="operator.two",
            )
        )
        self.assertFalse(ephemeral_no_att.allowed)
        self.assertEqual(ephemeral_no_att.reason_code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")
        self.assertEqual(
            ephemeral_no_att.gates[3]["code"], "PROMOTION_REQUIRES_HUMAN_VALIDATION"
        )

        persisted = MediaAsset(**{**base_asset.__dict__, "storage_status": StorageStatus.PERSISTED})
        # Client-supplied human_validated=True without validator_actor is ignored.
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=persisted,
                    human_validated=True,
                    validator_actor=None,
                    validation_note="client-spoof",
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=2,
                    actor_id="operator.two",
                )
            ).reason_code,
            "PROMOTION_REQUIRES_HUMAN_VALIDATION",
        )
        # Invalid SHA-256 or byte_size <= 0 fails integrity_verified before storage/four-eyes.
        bad_sha = MediaAsset(**{**persisted.__dict__, "sha256": "invalid"})
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=bad_sha,
                    human_validated=True,
                    validator_actor="supervisor",
                    validation_note="ok",
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=2,
                    actor_id="operator.two",
                )
            ).reason_code,
            "PROMOTION_INTEGRITY_FAILED",
        )
        zero_bytes = MediaAsset(**{**persisted.__dict__, "byte_size": 0})
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=zero_bytes,
                    human_validated=True,
                    validator_actor="supervisor",
                    validation_note="ok",
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=2,
                    actor_id="operator.two",
                )
            ).reason_code,
            "PROMOTION_INTEGRITY_FAILED",
        )
        # Self-approval by owner or requester is rejected (case-insensitive).
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=persisted,
                    human_validated=True,
                    validator_actor="ANALYST.ONE",
                    validation_note="self-owner",
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=2,
                    actor_id="operator.two",
                )
            ).reason_code,
            "PROMOTION_SELF_APPROVAL_FORBIDDEN",
        )
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=persisted,
                    human_validated=True,
                    validator_actor="operator.two",
                    validation_note="self-actor",
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=2,
                    actor_id="OPERATOR.TWO",
                )
            ).reason_code,
            "PROMOTION_SELF_APPROVAL_FORBIDDEN",
        )
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=persisted,
                    human_validated=False,
                    validator_actor=None,
                    validation_note=None,
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=2,
                )
            ).reason_code,
            "PROMOTION_REQUIRES_HUMAN_VALIDATION",
        )
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=persisted,
                    human_validated=True,
                    validator_actor="supervisor",
                    validation_note="ok",
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=1,
                )
            ).reason_code,
            "PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN",
        )
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=persisted,
                    human_validated=True,
                    validator_actor="supervisor",
                    validation_note="ok",
                    actor_authorized=True,
                    actor_max_rank=2,
                    required_classification_rank=3,
                )
            ).reason_code,
            "PROMOTION_CLEARANCE_INSUFFICIENT",
        )
        # Invalid required_classification_rank values fail closed with INVALID_PROMOTION_PAYLOAD.
        for bad_rank in (True, False, 1.5, float("nan"), 0, 5, "2"):
            bad_req = evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=persisted,
                    human_validated=True,
                    validator_actor="supervisor",
                    validation_note="bad",
                    actor_authorized=True,
                    actor_max_rank=4,
                    required_classification_rank=bad_rank,  # type: ignore[arg-type]
                    actor_id="operator.two",
                )
            )
            self.assertFalse(bad_req.allowed)
            self.assertEqual(bad_req.reason_code, "INVALID_PROMOTION_PAYLOAD")
            self.assertEqual(bad_req.gates[0]["code"], "INVALID_PROMOTION_PAYLOAD")

        # Upgrade request above actor clearance is still rejected.
        rank1_persisted = MediaAsset(**{**persisted.__dict__, "classification_rank": 1})
        self.assertEqual(
            evaluate_promotion_eligibility(
                PromotionCheckRequest(
                    asset=rank1_persisted,
                    human_validated=True,
                    validator_actor="supervisor",
                    validation_note="upgrade",
                    actor_authorized=True,
                    actor_max_rank=1,
                    required_classification_rank=2,
                    actor_id="operator.two",
                )
            ).reason_code,
            "PROMOTION_CLEARANCE_INSUFFICIENT",
        )

        # Even with every precondition satisfied (and independent server attestation),
        # Stage 1 explicitly refuses effective promotion even if client flag is False.
        all_ok = evaluate_promotion_eligibility(
            PromotionCheckRequest(
                asset=persisted,
                human_validated=False,
                validator_actor="supervisor",
                validation_note="validated",
                actor_authorized=True,
                actor_max_rank=4,
                required_classification_rank=2,
                actor_id="operator.two",
            )
        )
        self.assertFalse(all_ok.allowed)
        self.assertEqual(all_ok.reason_code, "PROMOTION_NOT_ENABLED_IN_STAGE_1")
        self.assertTrue(all(g["ok"] for g in all_ok.gates))

    def test_negative_audit_failure_aborts_ingestion_before_storing_bytes(self) -> None:
        pdf_bytes = b"%PDF-1.4\n%audit-fail\n%%EOF\n"
        audit = _MemoryAudit(fail_on_event="MEDIA_RECEIVED")
        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            store = EphemeralLocalBlobStore(tmp_dir)
            service = PdfMediaPipelineService(
                blob_store=store,
                pdf_extractor=GhostscriptPdfTextExtractor(),
                ocr_engine=UnconfiguredOcrEngine(),
                audit_port=audit,
            )
            with self.assertRaises(CustodyAuditError):
                service.ingest_and_extract_pdf(
                    filename="doc.pdf",
                    pdf_bytes=pdf_bytes,
                    actor="analyst.one",
                )
            self.assertEqual(list(Path(tmp_dir).rglob("*")), [])

    def _build_scanned_image_only_pdf(self, pages: int = 2) -> bytes:
        gs_bin = shutil.which("gs")
        if not gs_bin:
            raise unittest.SkipTest("Ghostscript (gs) not installed in this environment")
        # Real raster image (16x16 monochrome checkerboard) with zero text operators
        row_hex = "AAAA" * 1 + "5555" * 1
        img_hex = (row_hex * 8)[:64]
        ps_lines = ["%!PS"]
        for _ in range(pages):
            ps_lines.extend([
                "gsave",
                "100 600 translate",
                "200 200 scale",
                "16 16 1 [16 0 0 -16 0 16] {<" + img_hex + ">} image",
                "grestore",
                "showpage",
            ])
        with tempfile.TemporaryDirectory(prefix="sinse-scan-pdf-") as tmp_dir:
            tmp = Path(tmp_dir)
            ps_path = tmp / "scan.ps"
            pdf_path = tmp / "scan.pdf"
            ps_path.write_text("\n".join(ps_lines) + "\n", encoding="ascii")
            proc = subprocess.run(
                [
                    gs_bin, "-dSAFER", "-dBATCH", "-dNOPAUSE", "-dQUIET",
                    "-sDEVICE=pdfwrite", f"-sOutputFile={pdf_path}", str(ps_path),
                ],
                capture_output=True, text=True, timeout=10.0,
                env={"PATH": "/usr/bin:/bin", "XDG_CACHE_HOME": tmp_dir}, check=False,
            )
            if proc.returncode != 0 or not pdf_path.is_file():
                raise RuntimeError(f"gs pdfwrite scan failed ({proc.returncode}): {proc.stderr}")
            return pdf_path.read_bytes()

    def _build_portuguese_pdf(self, page_texts: list[str]) -> bytes:
        gs_bin = shutil.which("gs")
        if not gs_bin:
            raise unittest.SkipTest("Ghostscript (gs) not installed in this environment")
        ttf = "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"
        if not Path(ttf).is_file():
            raise unittest.SkipTest("LiberationSans-Regular.ttf not installed")

        def _ps_octal(value: str) -> str:
            parts: list[str] = []
            for ch in value:
                b = ch.encode("latin-1")
                if 32 <= b[0] < 127 and ch not in "\\()":
                    parts.append(ch)
                else:
                    parts.append(f"\\{b[0]:03o}")
            return "".join(parts)

        ps_lines = ["%!PS"]
        for text in page_texts:
            ps_lines.append("/LiberationSans-Regular findfont 14 scalefont setfont")
            y = 740
            for line in text.split("\n"):
                ps_lines.append(f"72 {y} moveto ({_ps_octal(line)}) show")
                y -= 18
            ps_lines.append("showpage")

        with tempfile.TemporaryDirectory(prefix="sinse-pt-pdf-") as tmp_dir:
            tmp = Path(tmp_dir)
            (tmp / "Fontmap.GS").write_text(
                f"/LiberationSans-Regular ({ttf}) ;\n", encoding="utf-8"
            )
            ps_path = tmp / "pt.ps"
            pdf_path = tmp / "pt.pdf"
            ps_path.write_text("\n".join(ps_lines) + "\n", encoding="ascii")
            proc = subprocess.run(
                [
                    gs_bin, "-dSAFER", "-dBATCH", "-dNOPAUSE", "-dQUIET",
                    f"-I{tmp_dir}", "-sFONTPATH=/usr/share/fonts/truetype/liberation",
                    "-sDEVICE=pdfwrite", f"-sOutputFile={pdf_path}", str(ps_path),
                ],
                capture_output=True, text=True, timeout=10.0,
                env={"PATH": "/usr/bin:/bin", "XDG_CACHE_HOME": tmp_dir}, check=False,
            )
            if proc.returncode != 0 or not pdf_path.is_file():
                raise RuntimeError(f"gs pdfwrite pt failed ({proc.returncode}): {proc.stderr}")
            return pdf_path.read_bytes()

    def test_proof1_and_proof5_native_text_immutability_and_sha256_before_after(self) -> None:
        pdf_bytes = _build_pdf_with_gs(["Evidencia Original Imutavel Pagina 1", "Anexo Pagina 2"])
        snapshot = bytes(pdf_bytes)
        sha_before = hashlib.sha256(pdf_bytes).hexdigest()

        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            store = EphemeralLocalBlobStore(tmp_dir)
            service = PdfMediaPipelineService(
                blob_store=store,
                pdf_extractor=GhostscriptPdfTextExtractor(),
                ocr_engine=UnconfiguredOcrEngine(),
                audit_port=_MemoryAudit(),
            )
            outcome = service.ingest_and_extract_pdf(
                filename="imutavel.pdf",
                pdf_bytes=pdf_bytes,
                actor="analyst.one",
            )
            sha_after_buffer = hashlib.sha256(pdf_bytes).hexdigest()
            assert outcome.asset.object_key is not None
            stored_read = store.get(object_key=outcome.asset.object_key, expected_sha256=sha_before)
            self.assertEqual(sha_before, sha_after_buffer)
            self.assertEqual(pdf_bytes, snapshot)
            self.assertEqual(stored_read.data, snapshot)
            self.assertEqual(stored_read.sha256, sha_before)
            self.assertEqual(outcome.extraction.source_sha256, sha_before)
            # Original PDF bytes remain strictly separate from extracted text payload
            extracted_joined = "\n".join(p.text for p in outcome.extraction.pages)
            self.assertNotEqual(stored_read.data, extracted_joined.encode("utf-8"))
            self.assertIn("Evidencia Original Imutavel Pagina 1", extracted_joined)
            self.assertIn("Anexo Pagina 2", extracted_joined)

    def test_proof2_real_scanned_raster_pdf_without_ocr_returns_not_configured(self) -> None:
        scanned_pdf = self._build_scanned_image_only_pdf(pages=2)
        sha = hashlib.sha256(scanned_pdf).hexdigest()
        with tempfile.TemporaryDirectory(prefix="sinse-blob-") as tmp_dir:
            service = PdfMediaPipelineService(
                blob_store=EphemeralLocalBlobStore(tmp_dir),
                pdf_extractor=GhostscriptPdfTextExtractor(),
                ocr_engine=UnconfiguredOcrEngine(),
                audit_port=_MemoryAudit(),
            )
            outcome = service.ingest_and_extract_pdf(
                filename="raster_scan.pdf",
                pdf_bytes=scanned_pdf,
                actor="analyst.one",
            )
            self.assertEqual(outcome.asset.sha256, sha)
            self.assertEqual(outcome.extraction.extractor_mode, ExtractorMode.NONE)
            self.assertEqual(outcome.extraction.extraction_status, ExtractionStatus.NOT_CONFIGURED)
            self.assertEqual(outcome.extraction.error_code, "OCR_ENGINE_NOT_CONFIGURED")
            self.assertEqual(outcome.extraction.extracted_char_count, 0)
            self.assertTrue(all(p.text.strip() == "" and not p.has_text for p in outcome.extraction.pages))
            self.assertEqual(outcome.extraction_badges, (MediaBadge.INDISPONIVEL,))

    def test_proof3_malformed_truncated_and_invalid_pdf_fail_cleanly(self) -> None:
        extractor = GhostscriptPdfTextExtractor()
        # Invalid header -> InvalidPdfError
        with self.assertRaises(InvalidPdfError) as ctx_hdr:
            extractor.extract_text(
                asset_id="bad-hdr",
                pdf_bytes=b"NOT-A-PDF-HEADER",
                expected_sha256=hashlib.sha256(b"NOT-A-PDF-HEADER").hexdigest(),
            )
        self.assertEqual(ctx_hdr.exception.code, "INVALID_PDF_MAGIC")

        # Empty -> InvalidPdfError
        with self.assertRaises(InvalidPdfError) as ctx_empty:
            extractor.extract_text(
                asset_id="bad-empty",
                pdf_bytes=b"",
                expected_sha256=hashlib.sha256(b"").hexdigest(),
            )
        self.assertEqual(ctx_empty.exception.code, "EMPTY_PDF")

        if not shutil.which("gs"):
            self.skipTest("Ghostscript (gs) not installed in this environment")

        # Valid %PDF- header with corrupted/truncated body -> controlled FAILED result (no crash)
        corrupted = b"%PDF-1.4\n1 0 obj\n<< /Broken /Stream\nendobj\nTRUNCATED"
        res_corrupt = extractor.extract_text(
            asset_id="bad-body",
            pdf_bytes=corrupted,
            expected_sha256=hashlib.sha256(corrupted).hexdigest(),
        )
        self.assertEqual(res_corrupt.extraction_status, ExtractionStatus.FAILED)
        self.assertIn(res_corrupt.error_code, ("GS_NONZERO_EXIT", "MALFORMED_PDF"))
        self.assertEqual(res_corrupt.pages, ())
        self.assertEqual(res_corrupt.extracted_char_count, 0)

        # Truncated real PDF -> controlled FAILED result without crashing worker
        valid_pdf = _build_pdf_with_gs(["Texto valido antes de truncar"])
        truncated = valid_pdf[: max(40, len(valid_pdf) // 3)]
        res_trunc = extractor.extract_text(
            asset_id="bad-trunc",
            pdf_bytes=truncated,
            expected_sha256=hashlib.sha256(truncated).hexdigest(),
        )
        self.assertIn(res_trunc.extraction_status, (ExtractionStatus.FAILED, ExtractionStatus.UNAVAILABLE))
        self.assertNotEqual(res_trunc.extraction_status, ExtractionStatus.COMPLETED)

    def test_proof4_rlimit_cpu_fsize_max_bytes_max_pages_max_output_and_timeout(self) -> None:
        # 1. Verify RLIMIT_CPU and RLIMIT_FSIZE tuples applied by preexec_fn
        extractor_limits = GhostscriptPdfTextExtractor(cpu_limit_seconds=7, max_output_bytes=4096)
        preexec = extractor_limits._make_preexec_limits()
        applied: list[tuple[int, tuple[int, int]]] = []
        import resource as _resource

        with mock.patch("backend.app.media.infrastructure.adapters.gs_pdf_extractor.resource.setrlimit") as mocked_lim:
            mocked_lim.side_effect = lambda which, pair: applied.append((which, pair))
            preexec()
        self.assertIn((_resource.RLIMIT_CPU, (7, 7)), applied)
        self.assertIn((_resource.RLIMIT_FSIZE, (2 * 1024 * 1024, 2 * 1024 * 1024)), applied)

        # 2. Enforce max_input_bytes
        big_fake = b"%PDF-1.4\n" + (b"0" * 512)
        small_in_extractor = GhostscriptPdfTextExtractor(max_input_bytes=128)
        with self.assertRaises(InvalidPdfError) as ctx_in:
            small_in_extractor.extract_text(
                asset_id="big-in",
                pdf_bytes=big_fake,
                expected_sha256=hashlib.sha256(big_fake).hexdigest(),
            )
        self.assertEqual(ctx_in.exception.code, "PDF_TOO_LARGE")

        # 3. Enforce max_pages on real 3-page PDF
        three_page_pdf = _build_pdf_with_gs(["Pag 1", "Pag 2", "Pag 3"])
        max_pages_extractor = GhostscriptPdfTextExtractor(max_pages=2)
        res_pages = max_pages_extractor.extract_text(
            asset_id="too-many-pages",
            pdf_bytes=three_page_pdf,
            expected_sha256=hashlib.sha256(three_page_pdf).hexdigest(),
        )
        self.assertEqual(res_pages.extraction_status, ExtractionStatus.FAILED)
        self.assertEqual(res_pages.error_code, "PDF_TOO_MANY_PAGES")
        self.assertEqual(res_pages.pages, ())

        # 4. Enforce max_output_bytes on real dense-text PDF (>1024 extracted bytes)
        dense_lines = "\n".join(
            f"Linha de evidencia numero {i:03d} com conteudo textual suficiente para ultrapassar limite."
            for i in range(28)
        )
        dense_pdf = self._build_portuguese_pdf([dense_lines])
        max_out_extractor = GhostscriptPdfTextExtractor(max_output_bytes=1024)
        res_out = max_out_extractor.extract_text(
            asset_id="too-much-output",
            pdf_bytes=dense_pdf,
            expected_sha256=hashlib.sha256(dense_pdf).hexdigest(),
        )
        self.assertEqual(res_out.extraction_status, ExtractionStatus.FAILED)
        self.assertEqual(res_out.error_code, "EXTRACTION_OUTPUT_TOO_LARGE")
        self.assertEqual(res_out.pages, ())

    def test_proof6_zero_fictitious_or_inferred_content(self) -> None:
        token = "MARCADOR_EXACTO_7F4C92"
        pdf_bytes = _build_pdf_with_gs([token])
        res = GhostscriptPdfTextExtractor().extract_text(
            asset_id="exact-only",
            pdf_bytes=pdf_bytes,
            expected_sha256=hashlib.sha256(pdf_bytes).hexdigest(),
        )
        self.assertEqual(res.extraction_status, ExtractionStatus.COMPLETED)
        self.assertEqual(res.extractor_mode, ExtractorMode.REAL)
        self.assertEqual(res.page_count, 1)
        page_clean = " ".join(res.pages[0].text.split())
        self.assertEqual(page_clean, token)
        for forbidden in ("lorem", "placeholder", "simulado", "fictício", "inferido", "demo"):
            self.assertNotIn(forbidden, page_clean.lower())

    def test_proof7_multipage_portuguese_diacritics_lossless_utf8(self) -> None:
        page1 = "Instrução Técnica n.º 114/19: São Paulo, coração, acções, órgãos, relatório útil"
        page2 = "Informação pública: referência à 1.ª secção, defesa estratégica, visão geral"
        page3 = "Conjunto PT: ç ã õ é ê à ú º ª"
        pdf_bytes = self._build_portuguese_pdf([page1, page2, page3])
        res = GhostscriptPdfTextExtractor().extract_text(
            asset_id="pt-diacritics",
            pdf_bytes=pdf_bytes,
            expected_sha256=hashlib.sha256(pdf_bytes).hexdigest(),
        )
        self.assertEqual(res.extraction_status, ExtractionStatus.COMPLETED)
        self.assertEqual(res.extractor_mode, ExtractorMode.REAL)
        self.assertEqual(res.page_count, 3)

        p1_text = res.pages[0].text
        p2_text = res.pages[1].text
        p3_text = res.pages[2].text
        combined = "\n".join((p1_text, p2_text, p3_text))
        # Verify strict UTF-8 round-trip (zero replacement characters)
        self.assertNotIn("\ufffd", combined)
        self.assertEqual(combined.encode("utf-8").decode("utf-8"), combined)
        # Verify page-by-page Portuguese words and every mandated diacritic/symbol
        for expected_word in ("Instrução", "Técnica", "n.º", "coração", "acções", "órgãos", "útil"):
            self.assertIn(expected_word, p1_text)
        for expected_word in ("Informação", "pública", "referência", "1.ª", "secção", "estratégica", "visão"):
            self.assertIn(expected_word, p2_text)
        for ch in ("ç", "ã", "õ", "é", "ê", "à", "ú", "º", "ª"):
            self.assertIn(ch, combined, f"Missing Portuguese character: {ch}")


if __name__ == "__main__":
    unittest.main()

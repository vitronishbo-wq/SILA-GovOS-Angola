"""Focused vertical-slice tests for controlled PDF media reception."""

from __future__ import annotations

import ast
import base64
import hashlib
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.media.domain.contracts import (  # noqa: E402
    AssetOrigin,
    CustodyAuditError,
    CustodyAuditRecord,
    ExtractionResult,
    ExtractionStatus,
    ExtractorMode,
    InvalidPdfError,
    PageText,
    StorageStatus,
)
from app.media.infrastructure.adapters.ephemeral_blob_store import EphemeralLocalBlobStore  # noqa: E402
from app.media.infrastructure.adapters.gs_pdf_extractor import GhostscriptPdfTextExtractor  # noqa: E402
from app.media.vertical_slice import (  # noqa: E402
    EPHEMERAL_STORAGE_BADGE,
    InMemoryMediaJobAdapter,
    MediaIngestHttpError,
    MediaVerticalSliceController,
    RepositoryMediaJobAdapter,
    decode_pdf_base64,
    sanitize_pdf_filename,
)
from app.pep import PROTECTED_RESOURCE_POLICIES, ROUTE_ACCESS_MATRIX  # noqa: E402
from app.security import ROLE_MATRIX  # noqa: E402


def _make_text_pdf(text: str) -> bytes:
    """Create a minimal valid 1-page PDF containing native ASCII text."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def _make_blank_pdf() -> bytes:
    """Create a minimal valid 1-page PDF with zero text operators (scanned/image-like)."""
    stream = b""
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


class _RecordingAudit:
    def __init__(self, fail_on_event: str | None = None) -> None:
        self.events: list[CustodyAuditRecord] = []
        self.fail_on_event = fail_on_event
        self._lock = threading.Lock()

    def record(self, entry: CustodyAuditRecord) -> None:
        if self.fail_on_event and entry.event == self.fail_on_event:
            raise CustodyAuditError(f"Auditoria indisponível para {entry.event}.", code="AUDIT_LOG_FAILED")
        with self._lock:
            self.events.append(entry)


class _CountingBlobStore(EphemeralLocalBlobStore):
    def __init__(self, base_dir: Path) -> None:
        super().__init__(base_dir)
        self.put_calls = 0
        self._count_lock = threading.Lock()

    def put(self, *, data: bytes, expected_sha256: str):
        with self._count_lock:
            self.put_calls += 1
        return super().put(data=data, expected_sha256=expected_sha256)


class _FakeCoreRepo:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.jobs: dict[str, dict[str, object]] = {}
        self.transitions: list[tuple[str, str, int]] = []
        self._seq = 0

    def create_job(self, job_type: str, actor: str) -> dict[str, object]:
        with self._lock:
            self._seq += 1
            jid = f"job-{self._seq}"
            rec: dict[str, object] = {
                "id": jid,
                "type": job_type,
                "status": "queued",
                "progress": 0,
                "createdBy": actor,
                "error": None,
            }
            self.jobs[jid] = rec
            self.transitions.append((jid, "queued", 0))
            return dict(rec)

    def update_job(self, job_id: str, *, status=None, progress=None, error=None, result=None):
        with self._lock:
            rec = self.jobs.get(job_id)
            if rec is None:
                return None
            if status is not None:
                rec["status"] = status
            if progress is not None:
                rec["progress"] = progress
            if error is not None:
                rec["error"] = error
            self.transitions.append((job_id, str(rec["status"]), int(rec["progress"])))  # type: ignore[arg-type]
            return dict(rec)

    def get_job(self, job_id: str):
        with self._lock:
            rec = self.jobs.get(job_id)
            return dict(rec) if rec else None


class _StubExtractor:
    def __init__(self, status: ExtractionStatus, error_code: str | None = None, text: str = "OK") -> None:
        self._status = status
        self._error_code = error_code
        self._text = text

    def extract_text(self, *, asset_id: str, pdf_bytes: bytes, expected_sha256: str) -> ExtractionResult:
        pages = (
            (PageText(page_number=1, text=self._text, char_count=len(self._text), has_text=bool(self._text.strip())),)
            if self._status in (ExtractionStatus.COMPLETED, ExtractionStatus.PARTIAL)
            else ()
        )
        return ExtractionResult(
            source_asset_id=asset_id,
            source_sha256=expected_sha256,
            extractor_mode=ExtractorMode.REAL,
            extraction_status=self._status,
            extractor_name="stub-extractor",
            extractor_version="1.0",
            pages=pages,
            page_count=len(pages),
            extracted_char_count=sum(p.char_count for p in pages),
            processed_at="2026-12-26T20:00:00+00:00",
            error_code=self._error_code,
            error_detail=self._error_code,
        )


class TestMediaVerticalSlice(unittest.TestCase):
    def test_audit_failure_on_media_received_aborts_before_writing_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED),
            )
            audit = _RecordingAudit(fail_on_event="MEDIA_RECEIVED")
            pdf = _make_text_pdf("CONFIDENCIAL TESTE")
            with self.assertRaises(MediaIngestHttpError) as ctx:
                controller.ingest_pdf(
                    filename="relatorio.pdf",
                    pdf_bytes=pdf,
                    actor="analyst.one",
                    audit_port=audit,
                )
            self.assertEqual(ctx.exception.status_code, 503)
            self.assertEqual(ctx.exception.code, "AUDIT_LOG_FAILED")
            self.assertEqual(store.put_calls, 0)
            self.assertEqual(controller.list_assets(), [])

    def test_duplicate_sha256_deduplicates_without_extra_blob_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="SINSE LUANDA"),
            )
            audit = _RecordingAudit()
            pdf = _make_text_pdf("SINSE LUANDA")
            first = controller.ingest_pdf(filename="a.pdf", pdf_bytes=pdf, actor="analyst.one", audit_port=audit)
            second = controller.ingest_pdf(filename="b.pdf", pdf_bytes=pdf, actor="analyst.two", audit_port=audit)

            self.assertFalse(first["deduplicated"])
            self.assertTrue(second["deduplicated"])
            self.assertEqual(first["assetId"], second["assetId"])
            self.assertEqual(first["sha256"], second["sha256"])
            self.assertEqual(store.put_calls, 1)
            self.assertEqual(first["storageStatus"], "EPHEMERAL")
            self.assertEqual(first["storageBadge"], EPHEMERAL_STORAGE_BADGE)
            self.assertTrue(first["isEphemeral"])
            self.assertIn("MEDIA_DUPLICATE_DETECTED", [e.event for e in audit.events])

    def test_concurrent_same_sha256_submissions_produce_single_canonical_asset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="CONCURRENCY"),
            )
            audit = _RecordingAudit()
            pdf = _make_text_pdf("CONCURRENCY")
            barrier = threading.Barrier(5)
            results: list[dict] = []
            errors: list[Exception] = []
            res_lock = threading.Lock()

            def worker(idx: int) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    out = controller.ingest_pdf(
                        filename=f"doc-{idx}.pdf",
                        pdf_bytes=pdf,
                        actor=f"analyst.{idx}",
                        audit_port=audit,
                    )
                    with res_lock:
                        results.append(out)
                except Exception as exc:  # pragma: no cover
                    with res_lock:
                        errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(errors, [])
            self.assertEqual(len(results), 5)
            self.assertEqual(len({r["assetId"] for r in results}), 1)
            self.assertEqual(store.put_calls, 1)
            self.assertEqual(sum(1 for r in results if not r["deduplicated"]), 1)
            self.assertEqual(sum(1 for r in results if r["deduplicated"]), 4)

    def test_ephemeral_promotion_block_returns_409_and_audits_denial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="PROMOTE"),
            )
            audit = _RecordingAudit()
            ingested = controller.ingest_pdf(
                filename="promote.pdf",
                pdf_bytes=_make_text_pdf("PROMOTE"),
                actor="analyst.one",
                audit_port=audit,
            )
            with self.assertRaises(MediaIngestHttpError) as ctx:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=True,
                    actor_max_rank=4,
                    human_validated=True,
                    validation_note="Tentativa controlada",
                )
            self.assertEqual(ctx.exception.status_code, 409)
            self.assertEqual(ctx.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")
            self.assertIn("MEDIA_PROMOTION_DENIED", [e.event for e in audit.events])

    def test_task_jobs_lifecycle_and_malformed_or_scanned_pdf_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EphemeralLocalBlobStore(Path(tmp))
            repo = _FakeCoreRepo()
            job_port = RepositoryMediaJobAdapter(repo)
            audit = _RecordingAudit()

            # 1. Completed extraction using real Ghostscript if installed
            extractor = GhostscriptPdfTextExtractor() if shutil.which("gs") else _StubExtractor(ExtractionStatus.COMPLETED, text="OLA SINSE")
            controller = MediaVerticalSliceController(blob_store=store, pdf_extractor=extractor)
            ok = controller.ingest_pdf(
                filename="valido.pdf",
                pdf_bytes=_make_text_pdf("OLA SINSE"),
                actor="analyst.one",
                audit_port=audit,
                job_port=job_port,
            )
            self.assertEqual(ok["extractionStatus"], "COMPLETED")
            self.assertEqual(ok["jobStatus"], "completed")
            self.assertEqual(
                [s for _id, s, _p in repo.transitions if _id == ok["jobId"]],
                ["queued", "running", "completed"],
            )

            # 2. Blank/scanned PDF without OCR -> NOT_CONFIGURED / unavailable
            if shutil.which("gs"):
                blank = controller.ingest_pdf(
                    filename="scan.pdf",
                    pdf_bytes=_make_blank_pdf(),
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=job_port,
                )
                self.assertEqual(blank["extractionStatus"], "NOT_CONFIGURED")
                self.assertEqual(blank["jobStatus"], "unavailable")
                self.assertIn("INDISPONÍVEL", blank["extractionBadges"])

                # 3. Malformed truncated PDF -> FAILED / MALFORMED_PDF
                malformed = controller.ingest_pdf(
                    filename="corrompido.pdf",
                    pdf_bytes=b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog",
                    actor="analyst.one",
                    audit_port=audit,
                    job_port=job_port,
                )
                self.assertEqual(malformed["extractionStatus"], "FAILED")
                self.assertEqual(malformed["jobStatus"], "failed")
                self.assertIn(malformed["errorCode"], {"MALFORMED_PDF", "GS_NONZERO_EXIT"})

    def test_synthetic_origin_isolated_from_operational_search_and_badged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EphemeralLocalBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="DEMO"),
            )
            out = controller.ingest_pdf(
                filename="demo.pdf",
                pdf_bytes=_make_text_pdf("DEMO"),
                actor="analyst.one",
                audit_port=_RecordingAudit(),
                job_port=InMemoryMediaJobAdapter(),
                asset_origin=AssetOrigin.SYNTHETIC,
            )
            self.assertTrue(out["isSynthetic"])
            self.assertFalse(out["eligibleForOperationalSearch"])
            self.assertIn("FICTÍCIO", out["assetBadges"])
            self.assertEqual(out["storageStatus"], StorageStatus.EPHEMERAL.value)
            self.assertEqual(out["storageBadge"], EPHEMERAL_STORAGE_BADGE)

    def test_validation_helpers_and_rbac_pep_registration(self) -> None:
        self.assertEqual(sanitize_pdf_filename("../../evil/path/\x00relatorio.pdf"), "relatorio.pdf")
        raw = _make_text_pdf("B64")
        encoded = base64.b64encode(raw).decode("ascii")
        self.assertEqual(decode_pdf_base64(encoded), raw)
        with self.assertRaises(InvalidPdfError):
            decode_pdf_base64("not-valid-base64!!!")

        self.assertIn("media:ingest", ROLE_MATRIX["administrator"][1])
        self.assertIn("media:ingest", ROLE_MATRIX["analyst"][1])
        self.assertNotIn("media:ingest", ROLE_MATRIX["auditor"][1])

        expected = {
            ("POST", "/api/media/ingest"): "media:ingest",
            ("GET", "/api/media"): "documents:read",
            ("GET", "/api/media/{asset_id}"): "documents:read",
            ("POST", "/api/media/{asset_id}/promote"): "metadata:write",
        }
        for key, perm in expected.items():
            self.assertIn(key, PROTECTED_RESOURCE_POLICIES)
            self.assertEqual(PROTECTED_RESOURCE_POLICIES[key].required_permission, perm)
            self.assertIn(key, ROUTE_ACCESS_MATRIX)

        # Ensure FastAPI main.py declares all 4 routes cleanly via AST
        tree = ast.parse((BACKEND_DIR / "app" / "main.py").read_text(encoding="utf-8"))
        discovered = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for dec in node.decorator_list:
                    if (
                        isinstance(dec, ast.Call)
                        and isinstance(dec.func, ast.Attribute)
                        and isinstance(dec.func.value, ast.Name)
                        and dec.func.value.id == "app"
                        and dec.func.attr in {"get", "post"}
                        and dec.args
                        and isinstance(dec.args[0], ast.Constant)
                    ):
                        discovered.add((dec.func.attr.upper(), dec.args[0].value))
        for key in expected:
            self.assertIn(key, discovered)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), hashlib.sha256(decode_pdf_base64(encoded)).hexdigest())


if __name__ == "__main__":
    unittest.main()

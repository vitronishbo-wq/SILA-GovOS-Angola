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
            # Client-supplied human_validated=True alone is NOT trusted.
            # With unified deterministic precedence, EPHEMERAL storage blocks promotion
            # before the four_eyes_attestation gate.
            with self.assertRaises(MediaIngestHttpError) as ctx_unval:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=True,
                    actor_max_rank=4,
                    human_validated=True,
                    validation_note="Apenas cliente",
                )
            self.assertEqual(ctx_unval.exception.status_code, 409)
            self.assertEqual(ctx_unval.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")

            # After server-side human validation, EPHEMERAL storage barrier blocks promotion.
            controller.record_human_validation(
                asset_id=ingested["assetId"],
                validator_actor="reviewer.one",
                note="Verificado no servidor",
            )
            with self.assertRaises(MediaIngestHttpError) as ctx:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=True,
                    actor_max_rank=4,
                    human_validated=False,
                    validation_note="Tentativa controlada",
                )
            self.assertEqual(ctx.exception.status_code, 409)
            self.assertEqual(ctx.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")
            self.assertIn("MEDIA_PROMOTION_DENIED", [e.event for e in audit.events])

            # Invalid requested_classification_rank values fail with 400 INVALID_PROMOTION_PAYLOAD
            for bad_rank in (True, False, 1.5, float("nan"), 0, 5, "2"):
                with self.assertRaises(MediaIngestHttpError) as ctx_bad:
                    controller.attempt_promotion(
                        asset_id=ingested["assetId"],
                        actor="analyst.one",
                        audit_port=audit,
                        actor_authorized=True,
                        actor_max_rank=4,
                        requested_classification_rank=bad_rank,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx_bad.exception.status_code, 400)
                self.assertEqual(ctx_bad.exception.code, "INVALID_PROMOTION_PAYLOAD")

            # Upgrade above actor clearance is rejected with 403 PROMOTION_CLEARANCE_INSUFFICIENT
            with self.assertRaises(MediaIngestHttpError) as ctx_up:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=True,
                    actor_max_rank=1,
                    requested_classification_rank=2,
                )
            self.assertEqual(ctx_up.exception.status_code, 403)
            self.assertEqual(ctx_up.exception.code, "PROMOTION_CLEARANCE_INSUFFICIENT")

            # Rank-2 asset downgrade to rank 1 is rejected with 403 PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN
            rank2 = controller.ingest_pdf(
                filename="rank2-downgrade.pdf",
                pdf_bytes=_make_text_pdf("RANK2"),
                actor="analyst.one",
                audit_port=audit,
                classification_rank=2,
            )
            with self.assertRaises(MediaIngestHttpError) as ctx_dg:
                controller.attempt_promotion(
                    asset_id=rank2["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=True,
                    actor_max_rank=4,
                    requested_classification_rank=1,
                )
            self.assertEqual(ctx_dg.exception.status_code, 403)
            self.assertEqual(ctx_dg.exception.code, "PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN")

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

    def test_promote_route_localized_payload_validation(self) -> None:
        source = (BACKEND_DIR / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(source, filename="backend/app/main.py")

        # Confirm no global RequestValidationError handler was added.
        self.assertNotIn("RequestValidationError", source)

        # Confirm promote_media_asset bypasses Pydantic body interception (no MediaPromoteRequest arg)
        # and returns 400 INVALID_PROMOTION_PAYLOAD locally.
        promote_fn = None
        parse_fn = None
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "promote_media_asset":
                promote_fn = node
            elif isinstance(node, ast.FunctionDef) and node.name == "_parse_media_promote_payload":
                parse_fn = node
        self.assertIsNotNone(promote_fn)
        self.assertIsNotNone(parse_fn)
        arg_names = [a.arg for a in promote_fn.args.args]
        self.assertNotIn("payload", arg_names)
        self.assertIn("raw_body", arg_names)
        self.assertIn("ctx", arg_names)

        # Execute the pure validator extracted from main.py with stdlib json only.
        import json as _json
        from typing import Any as _Any

        ns: dict[str, object] = {
            "json": _json,
            "Any": _Any,
            "_MEDIA_PROMOTE_ALLOWED_KEYS": frozenset(
                {"humanValidated", "validationNote", "requestedClassificationRank"}
            ),
            "_MEDIA_PROMOTE_MAX_BODY_BYTES": 65536,
        }
        exec(compile(ast.Module(body=[parse_fn], type_ignores=[]), "main.py", "exec"), ns)
        parse_payload = ns["_parse_media_promote_payload"]

        # Valid payloads (omitted, empty, valid fields)
        self.assertEqual(parse_payload(b""), (None, None, None))
        self.assertEqual(parse_payload(b"   "), (None, None, None))
        self.assertEqual(parse_payload(b"{}"), (None, None, None))
        self.assertEqual(
            parse_payload(
                b'{"humanValidated": true, "validationNote": "ok", "requestedClassificationRank": 2}'
            ),
            ("ok", 2, None),
        )
        self.assertEqual(parse_payload(b'{"validationNote": null}'), (None, None, None))
        for valid_rank in (1, 2, 3, 4):
            note, rank, err = parse_payload(
                _json.dumps({"requestedClassificationRank": valid_rank}).encode("utf-8")
            )
            self.assertIsNone(err)
            self.assertIsNone(note)
            self.assertEqual(rank, valid_rank)

        # Invalid payloads -> error string (mapped by promote_media_asset to HTTP 400 INVALID_PROMOTION_PAYLOAD)
        invalid_payloads = [
            b"{invalid json",
            b"\xff\xfe",
            b"[]" ,
            b'"text"',
            b"123",
            b"true",
            b"null",
            b'{"extra": 1}',
            b'{"storageStatus": "PERSISTED"}',
            b'{"humanValidated": "true"}',
            b'{"humanValidated": 1}',
            b'{"humanValidated": null}',
            b'{"validationNote": 123}',
            _json.dumps({"validationNote": "x" * 501}).encode("utf-8"),
            b'{"requestedClassificationRank": null}',
            b'{"requestedClassificationRank": true}',
            b'{"requestedClassificationRank": false}',
            b'{"requestedClassificationRank": 1.5}',
            b'{"requestedClassificationRank": 2.0}',
            b'{"requestedClassificationRank": "2"}',
            b'{"requestedClassificationRank": 0}',
            b'{"requestedClassificationRank": -1}',
            b'{"requestedClassificationRank": 5}',
            b'{"requestedClassificationRank": []}',
            b'{"requestedClassificationRank": {}}',
            b'{"requestedClassificationRank": NaN}',
            b'{"requestedClassificationRank": Infinity}',
            b" " * 65537,
        ]
        for raw in invalid_payloads:
            _note, _rank, err = parse_payload(raw)
            self.assertIsInstance(err, str, f"Expected error for payload: {raw!r}")
            self.assertTrue(len(err) > 0, f"Expected non-empty error for payload: {raw!r}")

    def test_promote_route_openapi_metadata_declaration(self) -> None:
        source = (BACKEND_DIR / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(source, filename="backend/app/main.py")

        promote_dec = None
        assignments: dict[str, ast.AST] = {}
        allowed_keys: frozenset[str] | None = None
        for node in tree.body:
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                assignments[node.target.id] = node.value
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assignments[target.id] = node.value
            elif isinstance(node, ast.FunctionDef) and node.name == "promote_media_asset":
                for dec in node.decorator_list:
                    if (
                        isinstance(dec, ast.Call)
                        and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr == "post"
                        and dec.args
                        and isinstance(dec.args[0], ast.Constant)
                        and dec.args[0].value == "/api/media/{asset_id}/promote"
                    ):
                        promote_dec = dec

        self.assertIsNotNone(promote_dec)
        kw_map = {kw.arg: kw.value for kw in promote_dec.keywords if kw.arg}
        self.assertIn("openapi_extra", kw_map)
        self.assertIn("responses", kw_map)
        self.assertIsInstance(kw_map["openapi_extra"], ast.Name)
        self.assertIsInstance(kw_map["responses"], ast.Name)

        extra_val = ast.literal_eval(assignments[kw_map["openapi_extra"].id])
        responses_val = ast.literal_eval(assignments[kw_map["responses"].id])
        allowed_keys = frozenset(
            ast.literal_eval(assignments["_MEDIA_PROMOTE_ALLOWED_KEYS"].args[0])  # type: ignore[attr-defined]
        )

        # Explicit JSON requestBody schema with strict allowed keys and no null on requestedClassificationRank
        req_body = extra_val["requestBody"]
        self.assertIs(req_body["required"], False)
        schema = req_body["content"]["application/json"]["schema"]
        self.assertEqual(schema["type"], "object")
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(frozenset(schema["properties"].keys()), allowed_keys)

        rank_schema = schema["properties"]["requestedClassificationRank"]
        self.assertEqual(rank_schema["type"], "integer")
        self.assertEqual(rank_schema["minimum"], 1)
        self.assertEqual(rank_schema["maximum"], 4)

        # Description must explicitly state humanValidated is ignored and never proof
        hv_desc = schema["properties"]["humanValidated"]["description"].lower()
        self.assertIn("ignorado", hv_desc)
        self.assertIn("nunca", hv_desc)
        self.assertIn("prova", hv_desc)

        # Relevant HTTP response codes documented
        for code in (400, 401, 403, 404, 409, 503):
            self.assertIn(code, responses_val)
            self.assertTrue(str(responses_val[code].get("description", "")).strip())

    def test_abac_and_clearance_precedence_before_ephemeral_storage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _CountingBlobStore(Path(tmp))
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="CLASSIFIED"),
            )
            audit = _RecordingAudit()
            ingested = controller.ingest_pdf(
                filename="secret.pdf",
                pdf_bytes=_make_text_pdf("CLASSIFIED"),
                actor="analyst.one",
                audit_port=audit,
                classification_rank=3,
            )
            # 1. Unauthorized checked first
            with self.assertRaises(MediaIngestHttpError) as ctx_auth:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=False,
                    actor_max_rank=1,
                )
            self.assertEqual(ctx_auth.exception.status_code, 403)
            self.assertEqual(ctx_auth.exception.code, "PROMOTION_UNAUTHORIZED")

            # 2. Classification downgrade checked next
            with self.assertRaises(MediaIngestHttpError) as ctx_down:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=True,
                    actor_max_rank=4,
                    requested_classification_rank=1,
                )
            self.assertEqual(ctx_down.exception.status_code, 403)
            self.assertEqual(ctx_down.exception.code, "PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN")

            # 3. Clearance insufficiency checked before human validation / EPHEMERAL
            with self.assertRaises(MediaIngestHttpError) as ctx_clr:
                controller.attempt_promotion(
                    asset_id=ingested["assetId"],
                    actor="analyst.one",
                    audit_port=audit,
                    actor_authorized=True,
                    actor_max_rank=1,
                )
            self.assertEqual(ctx_clr.exception.status_code, 403)
            self.assertEqual(ctx_clr.exception.code, "PROMOTION_CLEARANCE_INSUFFICIENT")

    def test_storage_failed_audit_is_fail_closed_and_extraction_error_compensates(self) -> None:
        class _FailingPutStore(EphemeralLocalBlobStore):
            def put(self, *, data: bytes, expected_sha256: str):
                from app.media.domain.contracts import BlobStorageError
                raise BlobStorageError("DISK_FULL", code="BLOB_WRITE_FAILED")

        class _BoomExtractor:
            def extract_text(self, *, asset_id: str, pdf_bytes: bytes, expected_sha256: str):
                raise RuntimeError("EXTRACTOR_CRASH")

        with tempfile.TemporaryDirectory() as tmp:
            controller = MediaVerticalSliceController(
                blob_store=_FailingPutStore(Path(tmp)),
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED),
            )
            audit = _RecordingAudit(fail_on_event="MEDIA_STORAGE_FAILED")
            with self.assertRaises(MediaIngestHttpError) as ctx:
                controller.ingest_pdf(
                    filename="fail.pdf",
                    pdf_bytes=_make_text_pdf("FAIL"),
                    actor="analyst.one",
                    audit_port=audit,
                )
            self.assertEqual(ctx.exception.status_code, 503)
            self.assertEqual(ctx.exception.code, "AUDIT_LOG_FAILED")

        with tempfile.TemporaryDirectory() as tmp:
            store = EphemeralLocalBlobStore(Path(tmp))
            repo = _FakeCoreRepo()
            job_port = RepositoryMediaJobAdapter(repo)
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_BoomExtractor(),  # type: ignore[arg-type]
            )
            with self.assertRaises(RuntimeError):
                controller.ingest_pdf(
                    filename="boom.pdf",
                    pdf_bytes=_make_text_pdf("BOOM"),
                    actor="analyst.one",
                    audit_port=_RecordingAudit(),
                    job_port=job_port,
                )
            self.assertEqual(len(repo.jobs), 1)
            only_job = next(iter(repo.jobs.values()))
            self.assertEqual(only_job["status"], "failed")
            # Uncommitted blob was compensated/deleted
            blob_files = [
                p for p in Path(tmp).rglob("*") if p.is_file() and ".locks" not in p.parts
            ]
            self.assertEqual(blob_files, [])

    def test_live_job_readback_stale_recovery_and_owner_error_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EphemeralLocalBlobStore(Path(tmp))
            repo = _FakeCoreRepo()
            job_port = RepositoryMediaJobAdapter(repo)
            controller = MediaVerticalSliceController(
                blob_store=store,
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="LIVE"),
            )
            ingested = controller.ingest_pdf(
                filename="live.pdf",
                pdf_bytes=_make_text_pdf("LIVE"),
                actor="analyst.one",
                audit_port=_RecordingAudit(),
                job_port=job_port,
            )
            repo.update_job(ingested["jobId"], status="cancelled", progress=100, error="USER_CANCEL")
            refreshed = controller.get_asset(ingested["assetId"], job_port=job_port)
            assert refreshed is not None
            self.assertEqual(refreshed["jobStatus"], "cancelled")
            self.assertEqual(refreshed["jobError"], "USER_CANCEL")

            # Stale job reconciliation via InMemoryMediaJobAdapter
            mem_jobs = InMemoryMediaJobAdapter()
            stale = mem_jobs.create_job(job_type="media.pdf.extract", actor="analyst.one")
            mem_jobs.update_job(job_id=stale.job_id, status="running", progress=25)
            recovered = controller.reconcile_stale_jobs(
                job_port=mem_jobs,
                max_age_seconds=0.0,
                reason="STALE_JOB_RECOVERED",
            )
            self.assertEqual(len(recovered), 1)
            snap = mem_jobs.get_snapshot(stale.job_id)
            assert snap is not None
            self.assertEqual(snap.status, "failed")
            self.assertEqual(snap.error, "STALE_JOB_RECOVERED")

        # Owner error propagation to concurrent waiters
        started = threading.Event()
        release = threading.Event()

        class _SlowFailExtractor:
            def extract_text(self, *, asset_id: str, pdf_bytes: bytes, expected_sha256: str):
                started.set()
                release.wait(timeout=5.0)
                raise CustodyAuditError("OWNER_FAIL", code="AUDIT_LOG_FAILED")

        with tempfile.TemporaryDirectory() as tmp:
            controller = MediaVerticalSliceController(
                blob_store=EphemeralLocalBlobStore(Path(tmp)),
                pdf_extractor=_SlowFailExtractor(),  # type: ignore[arg-type]
                max_wait_seconds=5.0,
            )
            pdf = _make_text_pdf("PROPAGATE")
            errors: list[MediaIngestHttpError] = []
            lock = threading.Lock()

            def call() -> None:
                try:
                    controller.ingest_pdf(
                        filename="p.pdf",
                        pdf_bytes=pdf,
                        actor="analyst.one",
                        audit_port=_RecordingAudit(),
                    )
                except MediaIngestHttpError as exc:
                    with lock:
                        errors.append(exc)

            t1 = threading.Thread(target=call)
            t1.start()
            self.assertTrue(started.wait(timeout=2.0))
            t2 = threading.Thread(target=call)
            t2.start()
            release.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all(e.status_code == 503 and e.code == "AUDIT_LOG_FAILED" for e in errors))

    def test_operational_search_exclusion_helper(self) -> None:
        from app.demo_documents import is_eligible_for_operational_search

        self.assertTrue(
            is_eligible_for_operational_search(
                {"isSynthetic": False, "assetOrigin": "ORIGINAL", "storageStatus": "PERSISTED", "extractorMode": "REAL"}
            )
        )
        self.assertFalse(is_eligible_for_operational_search({"assetOrigin": "SYNTHETIC"}))
        self.assertFalse(is_eligible_for_operational_search({"storageStatus": "FAILED"}))
        self.assertFalse(is_eligible_for_operational_search({"extractorMode": "DEMO"}))
        self.assertFalse(is_eligible_for_operational_search({"eligibleForOperationalSearch": False}))

    def test_cross_worker_shared_index_deduplication_and_finished_at_parity(self) -> None:
        import json
        import subprocess
        from datetime import datetime

        worker_script = (
            "import json, sys, time\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from app.media.domain.contracts import ExtractionResult, ExtractionStatus, ExtractorMode, PageText\n"
            "from app.media.infrastructure.adapters.ephemeral_blob_store import EphemeralLocalBlobStore\n"
            "from app.media.vertical_slice import InMemoryMediaJobAdapter, MediaVerticalSliceController\n"
            "class Audit:\n"
            "    def record(self, entry): pass\n"
            "class SlowStub:\n"
            "    def extract_text(self, *, asset_id, pdf_bytes, expected_sha256):\n"
            "        time.sleep(0.15)\n"
            "        p = PageText(page_number=1, text='CROSS', char_count=5, has_text=True)\n"
            "        return ExtractionResult(\n"
            "            source_asset_id=asset_id, source_sha256=expected_sha256,\n"
            "            extractor_mode=ExtractorMode.REAL, extraction_status=ExtractionStatus.COMPLETED,\n"
            "            extractor_name='stub', extractor_version='1.0', pages=(p,), page_count=1,\n"
            "            extracted_char_count=5, processed_at='2026-12-26T20:00:00+00:00',\n"
            "            error_code=None, error_detail=None,\n"
            "        )\n"
            "blob_dir = Path(sys.argv[2])\n"
            "pdf_bytes = Path(sys.argv[3]).read_bytes()\n"
            "ctrl = MediaVerticalSliceController(blob_store=EphemeralLocalBlobStore(blob_dir), pdf_extractor=SlowStub())\n"
            "out = ctrl.ingest_pdf(filename='cw.pdf', pdf_bytes=pdf_bytes, actor='analyst.cw', audit_port=Audit(), job_port=InMemoryMediaJobAdapter())\n"
            "print(json.dumps({'assetId': out['assetId'], 'jobId': out['jobId'], 'jobStatus': out['jobStatus'], 'finishedAt': out['finishedAt'], 'deduplicated': out['deduplicated'], 'storageStatus': out['storageStatus']}))\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            blob_dir = Path(tmp) / "blobs"
            pdf_path = Path(tmp) / "shared.pdf"
            pdf_bytes = _make_text_pdf("CROSS WORKER PDF")
            pdf_path.write_bytes(pdf_bytes)

            p1 = subprocess.Popen(
                [sys.executable, "-c", worker_script, str(BACKEND_DIR), str(blob_dir), str(pdf_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            p2 = subprocess.Popen(
                [sys.executable, "-c", worker_script, str(BACKEND_DIR), str(blob_dir), str(pdf_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            out1, err1 = p1.communicate(timeout=15)
            out2, err2 = p2.communicate(timeout=15)
            self.assertEqual(p1.returncode, 0, msg=err1)
            self.assertEqual(p2.returncode, 0, msg=err2)

            r1 = json.loads(out1.strip())
            r2 = json.loads(out2.strip())
            self.assertEqual(r1["assetId"], r2["assetId"])
            self.assertEqual(r1["jobId"], r2["jobId"])
            self.assertEqual(sorted([r1["deduplicated"], r2["deduplicated"]]), [False, True])
            self.assertEqual(r1["storageStatus"], "EPHEMERAL")
            self.assertEqual(r2["storageStatus"], "EPHEMERAL")
            self.assertIsNotNone(r1["finishedAt"])
            self.assertEqual(r1["finishedAt"], r2["finishedAt"])
            datetime.fromisoformat(r1["finishedAt"])

            blob_files = [
                p for p in blob_dir.rglob("*") if p.is_file() and ".locks" not in p.parts
            ]
            self.assertEqual(len(blob_files), 1)

            # Reloaded controller instances share asset metadata, finishedAt, and human validations
            ctrl_a = MediaVerticalSliceController(
                blob_store=EphemeralLocalBlobStore(blob_dir),
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="CROSS"),
            )
            ctrl_a.record_human_validation(
                asset_id=r1["assetId"],
                validator_actor="reviewer.cross",
                note="Validado noutro worker",
            )
            ctrl_b = MediaVerticalSliceController(
                blob_store=EphemeralLocalBlobStore(blob_dir),
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="CROSS"),
            )
            loaded = ctrl_b.get_asset(r1["assetId"])
            assert loaded is not None
            self.assertEqual(loaded["finishedAt"], r1["finishedAt"])
            self.assertEqual(loaded["jobId"], r1["jobId"])
            with self.assertRaises(MediaIngestHttpError) as ctx:
                ctrl_b.attempt_promotion(
                    asset_id=r1["assetId"],
                    actor="analyst.cw",
                    audit_port=_RecordingAudit(),
                    actor_authorized=True,
                    actor_max_rank=4,
                    human_validated=False,
                )
            self.assertEqual(ctx.exception.status_code, 409)
            self.assertEqual(ctx.exception.code, "PROMOTION_REQUIRES_PERSISTED_STORAGE")

            # Live job finishedAt parity with RepositoryMediaJobAdapter / Memory job port
            mem_jobs = InMemoryMediaJobAdapter()
            repo_ctrl = MediaVerticalSliceController(
                blob_store=EphemeralLocalBlobStore(Path(tmp) / "blobs-live"),
                pdf_extractor=_StubExtractor(ExtractionStatus.COMPLETED, text="LIVE FINISHED"),
            )
            live_out = repo_ctrl.ingest_pdf(
                filename="live.pdf",
                pdf_bytes=_make_text_pdf("LIVE FINISHED"),
                actor="analyst.one",
                audit_port=_RecordingAudit(),
                job_port=mem_jobs,
            )
            meta = mem_jobs.get_job_meta(live_out["jobId"])
            assert meta is not None
            self.assertEqual(live_out["finishedAt"], meta["finishedAt"])
            fetched = repo_ctrl.get_asset(live_out["assetId"], job_port=mem_jobs)
            assert fetched is not None
            self.assertEqual(fetched["finishedAt"], meta["finishedAt"])


if __name__ == "__main__":
    unittest.main()

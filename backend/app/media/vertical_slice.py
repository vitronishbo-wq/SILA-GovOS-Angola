"""Thread-safe vertical slice controller for controlled PDF media reception.

Wires pure domain services, Ghostscript PDF extraction, ephemeral CAS storage,
SHA-256 deduplication, existing `task_jobs` tracking, fail-closed custody audit,
and fail-closed promotion blocking without importing FastAPI.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import tempfile
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .domain.contracts import (
    AssetOrigin,
    BlobStorageError,
    CustodyAuditError,
    CustodyAuditRecord,
    ExtractionStatus,
    InvalidPdfError,
    MediaAsset,
    MediaBadge,
    MediaJobRecord,
    MediaPipelineOutcome,
    PromotionCheckRequest,
    StorageStatus,
)
from .domain.policies import (
    DEFAULT_MAX_PDF_BYTES,
    is_eligible_for_operational_search,
    validate_pdf_bytes,
)
from .domain.ports import (
    CustodyAuditPort,
    MediaBlobStore,
    MediaJobPort,
    OcrEngine,
    PdfTextExtractor,
)
from .infrastructure.adapters.ephemeral_blob_store import EphemeralLocalBlobStore
from .infrastructure.adapters.gs_pdf_extractor import GhostscriptPdfTextExtractor
from .infrastructure.adapters.unconfigured_ocr import UnconfiguredOcrEngine
from .service import PdfMediaPipelineService

EPHEMERAL_STORAGE_BADGE = "RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)"
MEDIA_MAX_PDF_BYTES_DEFAULT = 10 * 1024 * 1024  # 10 MiB controlled reception cap
_ASSET_ID_RE = re.compile(r"^asset-[a-f0-9]{16,64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sanitize_pdf_filename(raw: str | None) -> str:
    """Return a safe display basename without path separators or control chars."""
    candidate = (raw or "documento.pdf").strip()
    candidate = candidate.replace("\\", "/").split("/")[-1]
    candidate = _CONTROL_CHAR_RE.sub("", candidate).strip()
    if not candidate or candidate in {".", ".."}:
        candidate = "documento.pdf"
    if len(candidate) > 180:
        candidate = candidate[:176] + ".pdf"
    return candidate


def is_valid_asset_id(asset_id: str) -> bool:
    return isinstance(asset_id, str) and bool(_ASSET_ID_RE.match(asset_id.strip()))


def decode_pdf_base64(
    content_base64: str,
    *,
    max_bytes: int = MEDIA_MAX_PDF_BYTES_DEFAULT,
) -> bytes:
    """Strictly decode a base64 PDF payload respecting byte bounds before decoding."""
    if not isinstance(content_base64, str) or not content_base64.strip():
        raise InvalidPdfError("Conteúdo PDF em base64 ausente.", code="EMPTY_PDF")
    cleaned = "".join(content_base64.strip().split())
    if cleaned.startswith("data:"):
        comma_idx = cleaned.find(",")
        if comma_idx < 0:
            raise InvalidPdfError("Data URI base64 inválida.", code="INVALID_BASE64")
        header = cleaned[:comma_idx].lower()
        if ";base64" not in header:
            raise InvalidPdfError("Codificação base64 obrigatória.", code="INVALID_BASE64")
        cleaned = cleaned[comma_idx + 1 :]
    if not cleaned:
        raise InvalidPdfError("Conteúdo PDF vazio.", code="EMPTY_PDF")

    # Fast upper-bound check before allocating decoded bytes.
    max_b64_len = ((max_bytes + 2) // 3) * 4
    if len(cleaned) > max_b64_len:
        raise InvalidPdfError(
            f"Ficheiro PDF excede o limite máximo permitido ({max_bytes} bytes).",
            code="PDF_TOO_LARGE",
        )
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidPdfError("Conteúdo base64 malformado.", code="INVALID_BASE64") from exc
    if len(decoded) > max_bytes:
        raise InvalidPdfError(
            f"Ficheiro PDF excede o limite máximo permitido ({max_bytes} bytes).",
            code="PDF_TOO_LARGE",
        )
    return decoded


def storage_badge_for_status(storage_status: StorageStatus) -> str:
    if storage_status == StorageStatus.EPHEMERAL:
        return EPHEMERAL_STORAGE_BADGE
    if storage_status == StorageStatus.PERSISTED:
        return "PERSISTIDO (VERIFICADO)"
    return "ARMAZENAMENTO INDISPONÍVEL"


def _serialize_outcome(
    outcome: MediaPipelineOutcome,
    *,
    job_status: str | None,
    job_error: str | None,
    deduplicated: bool,
) -> dict[str, Any]:
    asset = outcome.asset
    extraction = outcome.extraction
    asset_badges = [b.value for b in outcome.asset_badges]
    extraction_badges = [b.value for b in outcome.extraction_badges]
    storage_badge = storage_badge_for_status(asset.storage_status)
    return {
        "assetId": asset.asset_id,
        "filename": asset.filename,
        "assetOrigin": asset.asset_origin.value,
        "storageStatus": asset.storage_status.value,
        "storageBackend": asset.storage_backend,
        "storageBadge": storage_badge,
        "isEphemeral": asset.storage_status == StorageStatus.EPHEMERAL,
        "isSynthetic": asset.asset_origin == AssetOrigin.SYNTHETIC,
        "objectKey": asset.object_key,
        "sha256": asset.sha256,
        "byteSize": asset.byte_size,
        "mimeVerified": asset.mime_verified,
        "classificationRank": asset.classification_rank,
        "receivedAt": asset.received_at,
        "createdBy": asset.created_by,
        "extractorMode": extraction.extractor_mode.value,
        "extractionStatus": extraction.extraction_status.value,
        "extractorName": extraction.extractor_name,
        "extractorVersion": extraction.extractor_version,
        "pageCount": extraction.page_count,
        "extractedCharCount": extraction.extracted_char_count,
        "errorCode": extraction.error_code,
        "errorDetail": extraction.error_detail,
        "pages": [
            {
                "pageNumber": p.page_number,
                "text": p.text,
                "charCount": p.char_count,
                "hasText": p.has_text,
            }
            for p in extraction.pages
        ],
        "assetBadges": asset_badges,
        "extractionBadges": extraction_badges,
        "badges": list(dict.fromkeys([storage_badge, *asset_badges, *extraction_badges])),
        "eligibleForOperationalSearch": is_eligible_for_operational_search(asset, extraction),
        "promotionAllowed": False,
        "promotionBlockedReason": (
            "PROMOTION_REQUIRES_PERSISTED_STORAGE"
            if asset.storage_status != StorageStatus.PERSISTED
            else "PROMOTION_NOT_ENABLED_IN_STAGE_1"
        ),
        "jobId": outcome.job_id,
        "jobStatus": job_status,
        "jobError": job_error,
        "deduplicated": deduplicated,
        "provenance": {
            "sourceAssetId": outcome.provenance.source_asset_id,
            "sha256": outcome.provenance.sha256,
            "extractorName": outcome.provenance.extractor_name,
            "extractorVersion": outcome.provenance.extractor_version,
            "processedAt": outcome.provenance.processed_at,
            "byteSize": outcome.provenance.byte_size,
            "mimeVerified": outcome.provenance.mime_verified,
            "notes": outcome.provenance.notes,
        },
    }


class RepositoryMediaJobAdapter:
    """Adapter reusing existing `CoreRepository` `task_jobs` storage (zero second queue)."""

    def __init__(self, repo: Any) -> None:
        self._repo = repo
        self._lock = threading.Lock()
        self._last_jobs: dict[str, MediaJobRecord] = {}

    def create_job(self, *, job_type: str, actor: str) -> MediaJobRecord:
        created = self._repo.create_job(job_type, actor)
        rec = MediaJobRecord(
            job_id=str(created["id"]),
            job_type=str(created["type"]),
            status=str(created["status"]),
            progress=int(created.get("progress", 0)),
            actor=str(created.get("createdBy", actor)),
            error=created.get("error"),
            result_summary=None,
        )
        with self._lock:
            self._last_jobs[rec.job_id] = rec
        return rec

    def update_job(
        self,
        *,
        job_id: str,
        status: str,
        progress: int,
        error: str | None = None,
        result_summary: str | None = None,
    ) -> MediaJobRecord:
        updated = self._repo.update_job(
            job_id,
            status=status,
            progress=progress,
            error=error,
            result={"summary": result_summary} if result_summary is not None else None,
        )
        if updated is None:
            raise RuntimeError(f"Job {job_id} não encontrado em task_jobs.")
        rec = MediaJobRecord(
            job_id=str(updated["id"]),
            job_type=str(updated["type"]),
            status=str(updated["status"]),
            progress=int(updated.get("progress", progress)),
            actor=str(updated.get("createdBy", "")),
            error=updated.get("error"),
            result_summary=result_summary,
        )
        with self._lock:
            self._last_jobs[rec.job_id] = rec
        return rec

    def get_snapshot(self, job_id: str | None) -> MediaJobRecord | None:
        if not job_id:
            return None
        with self._lock:
            if job_id in self._last_jobs:
                return self._last_jobs[job_id]
        raw = self._repo.get_job(job_id)
        if not raw:
            return None
        return MediaJobRecord(
            job_id=str(raw["id"]),
            job_type=str(raw["type"]),
            status=str(raw["status"]),
            progress=int(raw.get("progress", 0)),
            actor=str(raw.get("createdBy", "")),
            error=raw.get("error"),
            result_summary=None,
        )


class InMemoryMediaJobAdapter:
    """Thread-safe fallback implementing MediaJobPort when no DB repo is injected."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, MediaJobRecord] = {}

    def create_job(self, *, job_type: str, actor: str) -> MediaJobRecord:
        rec = MediaJobRecord(
            job_id=f"job-{uuid.uuid4().hex}",
            job_type=job_type,
            status="queued",
            progress=0,
            actor=actor,
        )
        with self._lock:
            self._jobs[rec.job_id] = rec
        return rec

    def update_job(
        self,
        *,
        job_id: str,
        status: str,
        progress: int,
        error: str | None = None,
        result_summary: str | None = None,
    ) -> MediaJobRecord:
        with self._lock:
            current = self._jobs[job_id]
            updated = MediaJobRecord(
                job_id=current.job_id,
                job_type=current.job_type,
                status=status,
                progress=max(0, min(100, int(progress))),
                actor=current.actor,
                error=error,
                result_summary=result_summary,
            )
            self._jobs[job_id] = updated
            return updated

    def get_snapshot(self, job_id: str | None) -> MediaJobRecord | None:
        if not job_id:
            return None
        with self._lock:
            return self._jobs.get(job_id)


class MediaIngestHttpError(Exception):
    """Framework-agnostic HTTP error descriptor mapped by FastAPI endpoints."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True)
class StoredMediaEntry:
    outcome: MediaPipelineOutcome
    job_status: str | None
    job_error: str | None


class MediaVerticalSliceController:
    """Thread-safe controller coordinating controlled PDF reception & readback.

    Guarantees:
    - Mandatory fail-closed `MEDIA_RECEIVED` audit BEFORE writing any bytes.
    - Deterministic SHA-256 deduplication across sequential and concurrent uploads.
    - Explicit `EPHEMERAL` storage status and `RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)` badge.
    - Fail-closed rejection (`409`) on any promotion attempt for non-`PERSISTED` assets.
    """

    def __init__(
        self,
        *,
        blob_store: MediaBlobStore | None = None,
        pdf_extractor: PdfTextExtractor | None = None,
        ocr_engine: OcrEngine | None = None,
        max_pdf_bytes: int = MEDIA_MAX_PDF_BYTES_DEFAULT,
    ) -> None:
        if blob_store is None:
            ephemeral_root = Path(tempfile.gettempdir()) / "sinse-media-ephemeral"
            blob_store = EphemeralLocalBlobStore(ephemeral_root, max_bytes=max_pdf_bytes)
        self._blob_store = blob_store
        self._pdf_extractor = pdf_extractor or GhostscriptPdfTextExtractor(max_input_bytes=max_pdf_bytes)
        self._ocr_engine = ocr_engine or UnconfiguredOcrEngine()
        self._max_pdf_bytes = max_pdf_bytes
        self._lock = threading.Lock()
        self._by_sha256: dict[str, str] = {}
        self._by_asset_id: dict[str, StoredMediaEntry] = {}
        self._in_flight: dict[str, threading.Event] = {}

    def _build_service(
        self,
        *,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None,
    ) -> PdfMediaPipelineService:
        return PdfMediaPipelineService(
            blob_store=self._blob_store,
            pdf_extractor=self._pdf_extractor,
            ocr_engine=self._ocr_engine,
            audit_port=audit_port,
            job_port=job_port,
            max_pdf_bytes=self._max_pdf_bytes,
        )

    def ingest_pdf(
        self,
        *,
        filename: str,
        pdf_bytes: bytes,
        actor: str,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None = None,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
    ) -> dict[str, Any]:
        safe_filename = sanitize_pdf_filename(filename)
        try:
            validate_pdf_bytes(pdf_bytes, max_bytes=self._max_pdf_bytes)
        except InvalidPdfError as exc:
            status = 413 if exc.code == "PDF_TOO_LARGE" else 415 if exc.code == "INVALID_PDF_MAGIC" else 400
            raise MediaIngestHttpError(status, exc.code, exc.message) from exc

        if not (1 <= classification_rank <= 4):
            raise MediaIngestHttpError(400, "INVALID_CLASSIFICATION", "classificationRank deve estar entre 1 e 4.")

        sha256_hex = hashlib.sha256(pdf_bytes).hexdigest()
        effective_job_port = job_port if job_port is not None else InMemoryMediaJobAdapter()
        service = self._build_service(audit_port=audit_port, job_port=effective_job_port)

        while True:
            is_owner = False
            wait_event: threading.Event | None = None
            existing_entry: StoredMediaEntry | None = None

            with self._lock:
                existing_id = self._by_sha256.get(sha256_hex)
                if existing_id is not None and existing_id in self._by_asset_id:
                    existing_entry = self._by_asset_id[existing_id]
                elif sha256_hex in self._in_flight:
                    wait_event = self._in_flight[sha256_hex]
                else:
                    wait_event = threading.Event()
                    self._in_flight[sha256_hex] = wait_event
                    is_owner = True

            if existing_entry is not None:
                try:
                    audit_port.record(
                        CustodyAuditRecord(
                            event="MEDIA_DUPLICATE_DETECTED",
                            actor=actor,
                            outcome="ALLOWED",
                            asset_id=existing_entry.outcome.asset.asset_id,
                            detail=(
                                f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                f"filename={safe_filename})."
                            ),
                            timestamp_utc=_utc_now_iso(),
                        )
                    )
                except CustodyAuditError as exc:
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                return _serialize_outcome(
                    existing_entry.outcome,
                    job_status=existing_entry.job_status,
                    job_error=existing_entry.job_error,
                    deduplicated=True,
                )

            if not is_owner and wait_event is not None:
                wait_event.wait(timeout=30.0)
                continue

            # Current thread owns ingestion for this SHA-256.
            try:
                asset_id = f"asset-{uuid.uuid4().hex}"
                outcome = service.ingest_and_extract_pdf(
                    filename=safe_filename,
                    pdf_bytes=pdf_bytes,
                    actor=actor,
                    asset_origin=asset_origin,
                    classification_rank=classification_rank,
                    asset_id=asset_id,
                )
                job_status: str | None = None
                job_error: str | None = None
                snap_fn = getattr(effective_job_port, "get_snapshot", None)
                if callable(snap_fn):
                    snap = snap_fn(outcome.job_id)
                    if snap is not None:
                        job_status = snap.status
                        job_error = snap.error
                entry = StoredMediaEntry(
                    outcome=outcome,
                    job_status=job_status,
                    job_error=job_error,
                )
                with self._lock:
                    self._by_sha256[sha256_hex] = outcome.asset.asset_id
                    self._by_asset_id[outcome.asset.asset_id] = entry
                return _serialize_outcome(
                    outcome,
                    job_status=job_status,
                    job_error=job_error,
                    deduplicated=False,
                )
            except CustodyAuditError as exc:
                raise MediaIngestHttpError(503, exc.code, exc.message) from exc
            except BlobStorageError as exc:
                raise MediaIngestHttpError(503, exc.code, exc.message) from exc
            finally:
                with self._lock:
                    ev = self._in_flight.pop(sha256_hex, None)
                    if ev is not None:
                        ev.set()

    def get_asset(self, asset_id: str) -> dict[str, Any] | None:
        if not is_valid_asset_id(asset_id):
            return None
        with self._lock:
            entry = self._by_asset_id.get(asset_id.strip())
        if entry is None:
            return None
        return _serialize_outcome(
            entry.outcome,
            job_status=entry.job_status,
            job_error=entry.job_error,
            deduplicated=False,
        )

    def list_assets(self) -> list[dict[str, Any]]:
        with self._lock:
            entries = list(self._by_asset_id.values())
        entries.sort(key=lambda e: e.outcome.asset.received_at, reverse=True)
        return [
            _serialize_outcome(
                e.outcome,
                job_status=e.job_status,
                job_error=e.job_error,
                deduplicated=False,
            )
            for e in entries
        ]

    def attempt_promotion(
        self,
        *,
        asset_id: str,
        actor: str,
        audit_port: CustodyAuditPort,
        actor_authorized: bool = True,
        actor_max_rank: int = 1,
        human_validated: bool = False,
        validation_note: str | None = None,
    ) -> dict[str, Any]:
        if not is_valid_asset_id(asset_id):
            raise MediaIngestHttpError(404, "MEDIA_NOT_FOUND", "Activo de mídia não encontrado.")
        with self._lock:
            entry = self._by_asset_id.get(asset_id.strip())
        if entry is None:
            raise MediaIngestHttpError(404, "MEDIA_NOT_FOUND", "Activo de mídia não encontrado.")

        service = self._build_service(audit_port=audit_port, job_port=None)
        req = PromotionCheckRequest(
            asset=entry.outcome.asset,
            human_validated=human_validated,
            validator_actor=actor if human_validated else None,
            validation_note=validation_note,
            actor_authorized=actor_authorized,
            actor_max_rank=actor_max_rank,
            required_classification_rank=entry.outcome.asset.classification_rank,
        )
        try:
            decision = service.check_promotion_guard(req=req, actor=actor)
        except CustodyAuditError as exc:
            raise MediaIngestHttpError(503, exc.code, exc.message) from exc

        status_code = 403 if decision.reason_code in {
            "PROMOTION_UNAUTHORIZED",
            "PROMOTION_CLEARANCE_INSUFFICIENT",
        } else 409
        raise MediaIngestHttpError(status_code, decision.reason_code, decision.detail)

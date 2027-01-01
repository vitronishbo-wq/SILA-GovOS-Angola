"""Thread-safe vertical slice controller for controlled PDF media reception.

Wires pure domain services, Ghostscript PDF extraction, ephemeral CAS storage,
SHA-256 deduplication, existing `task_jobs` tracking, fail-closed custody audit,
and fail-closed promotion blocking without importing FastAPI.
"""

from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager, nullcontext
import fcntl
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .domain.contracts import (
    AssetOrigin,
    BlobStorageError,
    CustodyAuditError,
    CustodyAuditRecord,
    ExtractionStatus,
    InvalidAudioError,
    InvalidImageError,
    InvalidPdfError,
    InvalidVideoError,
    MediaAsset,
    MediaBadge,
    MediaDomainError,
    MediaJobRecord,
    MediaPipelineOutcome,
    PromotionCheckRequest,
    StorageStatus,
)
from .domain.policies import (
    DEFAULT_MAX_AUDIO_BYTES,
    DEFAULT_MAX_IMAGE_BYTES,
    DEFAULT_MAX_PDF_BYTES,
    DEFAULT_MAX_VIDEO_BYTES,
    detect_media_kind_by_magic,
    is_eligible_for_operational_search,
    validate_audio_magic,
    validate_image_magic,
    validate_pdf_bytes,
    validate_video_magic,
)
from .domain.ports import (
    AudioMetadataExtractor,
    CustodyAuditPort,
    ImageMetadataExtractor,
    MediaBlobStore,
    MediaJobPort,
    OcrEngine,
    PdfTextExtractor,
    TranscriberPort,
    VideoMetadataExtractor,
)
from .infrastructure.adapters.audio_metadata_extractor import BoundedAudioMetadataExtractor
from .infrastructure.adapters.ephemeral_blob_store import EphemeralLocalBlobStore
from .infrastructure.adapters.gs_pdf_extractor import GhostscriptPdfTextExtractor
from .infrastructure.adapters.image_metadata_extractor import BoundedImageMetadataExtractor
from .infrastructure.adapters.unconfigured_ocr import UnconfiguredOcrEngine
from .infrastructure.adapters.unconfigured_transcriber import UnconfiguredTranscriber
from .infrastructure.adapters.video_metadata_extractor import BoundedVideoMetadataExtractor
from .service import PdfMediaPipelineService

EPHEMERAL_STORAGE_BADGE = "RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)"
MEDIA_MAX_PDF_BYTES_DEFAULT = 10 * 1024 * 1024  # 10 MiB controlled reception cap
MEDIA_MAX_IMAGE_BYTES_DEFAULT = DEFAULT_MAX_IMAGE_BYTES  # 10 MiB controlled reception cap
MEDIA_MAX_AUDIO_BYTES_DEFAULT = DEFAULT_MAX_AUDIO_BYTES  # 10 MiB controlled reception cap
MEDIA_MAX_VIDEO_BYTES_DEFAULT = DEFAULT_MAX_VIDEO_BYTES  # 10 MiB controlled reception cap
_ASSET_ID_RE = re.compile(r"^asset-[a-f0-9]{16,64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_TERMINAL_JOB_STATUSES = frozenset({"completed", "partial", "unavailable", "failed", "cancelled"})
_STATE_SCHEMA_VERSION = 1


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


def decode_media_base64(
    content_base64: str,
    *,
    max_bytes: int = MEDIA_MAX_IMAGE_BYTES_DEFAULT,
) -> tuple[bytes, str]:
    """Strictly decode a PDF or image base64 payload and classify strictly by magic bytes."""
    if not isinstance(content_base64, str) or not content_base64.strip():
        raise InvalidPdfError("Conteúdo de mídia em base64 ausente.", code="EMPTY_MEDIA")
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
        raise InvalidPdfError("Conteúdo de mídia vazio.", code="EMPTY_MEDIA")

    max_b64_len = ((max_bytes + 2) // 3) * 4
    if len(cleaned) > max_b64_len:
        raise InvalidImageError(
            f"Ficheiro excede o limite máximo permitido ({max_bytes} bytes).",
            code="MEDIA_TOO_LARGE",
        )
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidPdfError("Conteúdo base64 malformado.", code="INVALID_BASE64") from exc
    if not decoded:
        raise InvalidPdfError("Ficheiro de mídia vazio.", code="EMPTY_MEDIA")
    if len(decoded) > max_bytes:
        raise InvalidImageError(
            f"Ficheiro excede o limite máximo permitido ({max_bytes} bytes).",
            code="MEDIA_TOO_LARGE",
        )
    kind = detect_media_kind_by_magic(decoded)
    if kind is None:
        raise InvalidImageError(
            "Assinatura binária não suportada: esperado PDF, JPEG, PNG, WEBP, TIFF, WAV, MP3, OGG, FLAC, M4A, MP4, WEBM, MKV ou MOV.",
            code="UNSUPPORTED_MEDIA_FORMAT",
        )
    return decoded, kind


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
    finished_at: str | None = None,
    deduplicated: bool,
) -> dict[str, Any]:
    asset = outcome.asset
    extraction = outcome.extraction
    asset_badges = [b.value for b in outcome.asset_badges]
    extraction_badges = [b.value for b in outcome.extraction_badges]
    storage_badge = storage_badge_for_status(asset.storage_status)
    img_meta = outcome.image_metadata
    serialized_img = (
        {
            "format": img_meta.format.value,
            "mimeType": img_meta.mime_type,
            "width": img_meta.width,
            "height": img_meta.height,
            "colorMode": img_meta.color_mode,
            "pageCount": img_meta.page_count,
            "exif": dict(img_meta.exif),
        }
        if img_meta is not None
        else None
    )
    aud_meta = outcome.audio_metadata
    serialized_audio = (
        {
            "format": aud_meta.format.value,
            "mimeType": aud_meta.mime_type,
            "durationSeconds": aud_meta.duration_seconds,
            "sampleRateHz": aud_meta.sample_rate_hz,
            "channels": aud_meta.channels,
            "codec": aud_meta.codec,
            "bitrateKbps": aud_meta.bitrate_kbps,
        }
        if aud_meta is not None
        else None
    )
    vid_meta = outcome.video_metadata
    serialized_video = (
        {
            "format": vid_meta.format.value,
            "mimeType": vid_meta.mime_type,
            "durationSeconds": vid_meta.duration_seconds,
            "width": vid_meta.width,
            "height": vid_meta.height,
            "frameRate": vid_meta.frame_rate,
            "videoCodec": vid_meta.video_codec,
            "audioCodec": vid_meta.audio_codec,
            "streamCount": vid_meta.stream_count,
        }
        if vid_meta is not None
        else None
    )
    ocr_status_val = outcome.ocr_status.value if outcome.ocr_status is not None else None
    tx_status_val = (
        outcome.transcription_status.value if outcome.transcription_status is not None else None
    )
    return {
        "assetId": asset.asset_id,
        "filename": asset.filename,
        "mediaKind": outcome.media_kind,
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
        "ocrStatus": ocr_status_val,
        "transcriptionStatus": tx_status_val,
        "extractorName": extraction.extractor_name,
        "extractorVersion": extraction.extractor_version,
        "pageCount": extraction.page_count,
        "extractedCharCount": extraction.extracted_char_count,
        "errorCode": extraction.error_code,
        "errorDetail": extraction.error_detail,
        "imageMetadata": serialized_img,
        "audioMetadata": serialized_audio,
        "videoMetadata": serialized_video,
        "segments": [
            {
                "startSeconds": s.start_seconds,
                "endSeconds": s.end_seconds,
                "speakerLabel": s.speaker_label,
                "text": s.text,
                "confidence": s.confidence,
            }
            for s in outcome.transcription_segments
        ],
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
        "finishedAt": finished_at,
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

    def create_job(self, *, job_type: str, actor: str) -> MediaJobRecord:
        created = self._repo.create_job(job_type, actor)
        return MediaJobRecord(
            job_id=str(created["id"]),
            job_type=str(created["type"]),
            status=str(created["status"]),
            progress=int(created.get("progress", 0)),
            actor=str(created.get("createdBy", actor)),
            error=created.get("error"),
            result_summary=None,
        )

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
        return MediaJobRecord(
            job_id=str(updated["id"]),
            job_type=str(updated["type"]),
            status=str(updated["status"]),
            progress=int(updated.get("progress", progress)),
            actor=str(updated.get("createdBy", "")),
            error=updated.get("error"),
            result_summary=result_summary,
        )

    def get_snapshot(self, job_id: str | None) -> MediaJobRecord | None:
        if not job_id:
            return None
        raw = self._repo.get_job(job_id)
        if not raw:
            return None
        result = raw.get("result")
        summary = result.get("summary") if isinstance(result, dict) and isinstance(result.get("summary"), str) else None
        return MediaJobRecord(
            job_id=str(raw["id"]),
            job_type=str(raw["type"]),
            status=str(raw["status"]),
            progress=int(raw.get("progress", 0)),
            actor=str(raw.get("createdBy", "")),
            error=raw.get("error"),
            result_summary=summary,
        )

    def get_job_meta(self, job_id: str | None) -> dict[str, Any] | None:
        if not job_id:
            return None
        raw = self._repo.get_job(job_id)
        if not raw:
            return None
        return {
            "status": str(raw["status"]),
            "error": raw.get("error"),
            "hasFinishedAt": "finishedAt" in raw,
            "finishedAt": raw.get("finishedAt"),
        }

    def reconcile_stale_jobs(
        self,
        *,
        max_age_seconds: float = 300.0,
        reason: str = "STALE_JOB_RECOVERED",
    ) -> list[dict[str, Any]]:
        fn = getattr(self._repo, "reconcile_stale_jobs", None)
        if callable(fn):
            return list(fn(max_age_seconds=max_age_seconds, error=reason))
        return []


class InMemoryMediaJobAdapter:
    """Thread-safe fallback implementing MediaJobPort when no DB repo is injected."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, MediaJobRecord] = {}
        self._updated_at: dict[str, float] = {}
        self._finished_at: dict[str, str | None] = {}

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
            self._updated_at[rec.job_id] = time.time()
            self._finished_at[rec.job_id] = None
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
            self._updated_at[job_id] = time.time()
            if status in _TERMINAL_JOB_STATUSES:
                self._finished_at[job_id] = self._finished_at.get(job_id) or _utc_now_iso()
            else:
                self._finished_at[job_id] = None
            return updated

    def get_snapshot(self, job_id: str | None) -> MediaJobRecord | None:
        if not job_id:
            return None
        with self._lock:
            return self._jobs.get(job_id)

    def get_job_meta(self, job_id: str | None) -> dict[str, Any] | None:
        if not job_id:
            return None
        with self._lock:
            rec = self._jobs.get(job_id)
            if rec is None:
                return None
            return {
                "status": rec.status,
                "error": rec.error,
                "hasFinishedAt": True,
                "finishedAt": self._finished_at.get(job_id),
            }

    def reconcile_stale_jobs(
        self,
        *,
        max_age_seconds: float = 300.0,
        reason: str = "STALE_JOB_RECOVERED",
    ) -> list[dict[str, Any]]:
        cutoff = time.time() - max(0.0, float(max_age_seconds))
        recovered: list[dict[str, Any]] = []
        with self._lock:
            for job_id, rec in list(self._jobs.items()):
                if rec.status not in {"queued", "running"}:
                    continue
                if self._updated_at.get(job_id, 0.0) <= cutoff:
                    finished_at = _utc_now_iso()
                    updated = MediaJobRecord(
                        job_id=rec.job_id,
                        job_type=rec.job_type,
                        status="failed",
                        progress=100,
                        actor=rec.actor,
                        error=reason,
                        result_summary=rec.result_summary,
                    )
                    self._jobs[job_id] = updated
                    self._updated_at[job_id] = time.time()
                    self._finished_at[job_id] = finished_at
                    recovered.append(
                        {
                            "id": updated.job_id,
                            "type": updated.job_type,
                            "status": updated.status,
                            "progress": updated.progress,
                            "error": updated.error,
                            "finishedAt": finished_at,
                        }
                    )
        return recovered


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
    finished_at: str | None = None


@dataclass
class _InFlightSlot:
    event: threading.Event
    error: BaseException | None = None


def _empty_state() -> dict[str, Any]:
    return {
        "version": _STATE_SCHEMA_VERSION,
        "bySha256": {},
        "byAssetId": {},
        "humanValidations": {},
    }


def _asset_from_record(record: dict[str, Any]) -> MediaAsset:
    return MediaAsset(
        asset_id=str(record["assetId"]),
        filename=str(record["filename"]),
        asset_origin=AssetOrigin(str(record["assetOrigin"])),
        storage_status=StorageStatus(str(record["storageStatus"])),
        storage_backend=str(record["storageBackend"]),
        object_key=record.get("objectKey"),
        sha256=str(record["sha256"]),
        byte_size=int(record["byteSize"]),
        mime_verified=record.get("mimeVerified"),
        classification_rank=int(record.get("classificationRank", 1)),
        received_at=str(record["receivedAt"]),
        created_by=str(record["createdBy"]),
    )


def _validate_state_payload(parsed: object) -> dict[str, Any] | None:
    if not isinstance(parsed, dict):
        return None
    if parsed.get("version") != _STATE_SCHEMA_VERSION:
        return None
    by_sha = parsed.get("bySha256")
    by_asset = parsed.get("byAssetId")
    validations = parsed.get("humanValidations")
    if not isinstance(by_sha, dict) or not isinstance(by_asset, dict) or not isinstance(validations, dict):
        return None
    clean_assets: dict[str, Any] = {
        str(k): v
        for k, v in by_asset.items()
        if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("assetId"), str)
    }
    clean_sha: dict[str, str] = {
        str(k): v
        for k, v in by_sha.items()
        if isinstance(k, str) and isinstance(v, str) and v in clean_assets
    }
    clean_vals: dict[str, str] = {
        str(k): v.strip()
        for k, v in validations.items()
        if isinstance(k, str) and isinstance(v, str) and v.strip()
    }
    return {
        "version": _STATE_SCHEMA_VERSION,
        "bySha256": clean_sha,
        "byAssetId": clean_assets,
        "humanValidations": clean_vals,
    }


def _http_status_for_media_error(code: str) -> int:
    if code in {"PDF_TOO_LARGE", "IMAGE_TOO_LARGE", "AUDIO_TOO_LARGE", "VIDEO_TOO_LARGE", "MEDIA_TOO_LARGE"}:
        return 413
    if code in {
        "INVALID_PDF_MAGIC",
        "INVALID_IMAGE_MAGIC",
        "INVALID_AUDIO_MAGIC",
        "INVALID_VIDEO_MAGIC",
        "UNSUPPORTED_MEDIA_FORMAT",
    }:
        return 415
    if code in {
        "IMAGE_BOMB_DETECTED",
        "IMAGE_TOO_MANY_PAGES",
        "MALFORMED_IMAGE",
        "IMAGE_INSPECTION_TIMEOUT",
        "AUDIO_TOO_LONG",
        "MALFORMED_AUDIO",
        "AUDIO_INSPECTION_TIMEOUT",
        "VIDEO_BOMB_DETECTED",
        "VIDEO_TOO_LONG",
        "VIDEO_TOO_MANY_STREAMS",
        "MALFORMED_VIDEO",
        "VIDEO_INSPECTION_TIMEOUT",
    }:
        return 422
    return 400


class MediaVerticalSliceController:
    """Thread-safe, cross-worker controller coordinating controlled PDF, image & audio reception.

    Guarantees:
    - Mandatory fail-closed `MEDIA_RECEIVED` audit BEFORE writing any bytes.
    - Deterministic SHA-256 deduplication across sequential, concurrent, and multi-worker uploads
      via an atomic resilient file-backed state index (`state.json` + `state.json.bak`, `fcntl.flock`).
    - Explicit `EPHEMERAL` storage status and `RECEPÇÃO EFÉMERA (NÃO PERSISTIDA)` badge.
    - Fail-closed rejection (`403`/`409`) on any promotion attempt using server-side checks.
    """

    def __init__(
        self,
        *,
        blob_store: MediaBlobStore | None = None,
        pdf_extractor: PdfTextExtractor | None = None,
        image_extractor: ImageMetadataExtractor | None = None,
        audio_extractor: AudioMetadataExtractor | None = None,
        video_extractor: VideoMetadataExtractor | None = None,
        ocr_engine: OcrEngine | None = None,
        transcriber: TranscriberPort | None = None,
        max_pdf_bytes: int = MEDIA_MAX_PDF_BYTES_DEFAULT,
        max_image_bytes: int = MEDIA_MAX_IMAGE_BYTES_DEFAULT,
        max_audio_bytes: int = MEDIA_MAX_AUDIO_BYTES_DEFAULT,
        max_video_bytes: int = MEDIA_MAX_VIDEO_BYTES_DEFAULT,
        max_wait_seconds: float = 30.0,
    ) -> None:
        if blob_store is None:
            ephemeral_root = Path(tempfile.gettempdir()) / "sinse-media-ephemeral"
            blob_store = EphemeralLocalBlobStore(
                ephemeral_root,
                max_bytes=max(max_pdf_bytes, max_image_bytes, max_audio_bytes, max_video_bytes),
            )
        self._blob_store = blob_store
        self._pdf_extractor = pdf_extractor or GhostscriptPdfTextExtractor(max_input_bytes=max_pdf_bytes)
        self._image_extractor = image_extractor or BoundedImageMetadataExtractor(max_input_bytes=max_image_bytes)
        self._audio_extractor = audio_extractor or BoundedAudioMetadataExtractor(max_input_bytes=max_audio_bytes)
        self._video_extractor = video_extractor or BoundedVideoMetadataExtractor(max_input_bytes=max_video_bytes)
        self._ocr_engine = ocr_engine or UnconfiguredOcrEngine()
        self._transcriber = transcriber or UnconfiguredTranscriber()
        self._max_pdf_bytes = max_pdf_bytes
        self._max_image_bytes = max_image_bytes
        self._max_audio_bytes = max_audio_bytes
        self._max_video_bytes = max_video_bytes
        self._max_wait_seconds = max(0.05, float(max_wait_seconds))
        self._lock = threading.Lock()
        self._in_flight: dict[str, _InFlightSlot] = {}
        base_dir = getattr(self._blob_store, "base_dir", None)
        if base_dir is not None:
            self._state_dir: Path | None = Path(base_dir) / ".locks"
            self._state_path: Path | None = self._state_dir / "state.json"
            self._state_backup_path: Path | None = self._state_dir / "state.json.bak"
            self._state_lock_path: Path | None = self._state_dir / "state.lock"
            self._mem_state: dict[str, Any] | None = None
        else:
            self._state_dir = None
            self._state_path = None
            self._state_backup_path = None
            self._state_lock_path = None
            self._mem_state = _empty_state()

    @contextmanager
    def _state_guard(self, *, create_dir: bool) -> Iterator[None]:
        with self._lock:
            if self._state_dir is None or self._state_lock_path is None:
                yield
                return
            if not create_dir and not self._state_dir.exists():
                yield
                return
            self._state_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self._state_lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @staticmethod
    def _try_load_state_file(path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return None
        try:
            raw = path.read_text(encoding="utf-8")
            if not raw.strip():
                return None
            return _validate_state_payload(json.loads(raw))
        except (OSError, ValueError, json.JSONDecodeError):
            return None

    def _read_state_unlocked(self) -> dict[str, Any]:
        if self._state_path is None:
            if self._mem_state is None:
                raise RuntimeError("Estado em memória do repositório multimédia não inicializado.")
            return self._mem_state
        primary = self._try_load_state_file(self._state_path)
        if primary is not None:
            return primary
        # Graceful recovery from truncated/corrupted state.json via validated backup snapshot.
        if self._state_backup_path is not None:
            backup = self._try_load_state_file(self._state_backup_path)
            if backup is not None:
                try:
                    self._write_state_atomic_unlocked(backup, update_backup=False)
                except OSError:
                    pass
                return backup
        return _empty_state()

    def _write_state_atomic_unlocked(self, state: dict[str, Any], *, update_backup: bool = True) -> None:
        if self._state_path is None or self._state_dir is None:
            self._mem_state = state
            return
        self._state_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".sinse-idx-", dir=str(self._state_dir))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self._state_path)
        except BaseException:
            try:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
            except OSError:
                pass
            raise
        # Mirror the newly committed valid snapshot into state.json.bak atomically.
        # During the state.json replace above, the previous valid backup remains intact.
        if update_backup and self._state_backup_path is not None:
            bak_fd, bak_tmp = tempfile.mkstemp(prefix=".sinse-bak-", dir=str(self._state_dir))
            try:
                with os.fdopen(bak_fd, "wb") as bhandle:
                    bhandle.write(payload)
                    bhandle.flush()
                    os.fsync(bhandle.fileno())
                os.replace(bak_tmp, self._state_backup_path)
            except OSError:
                try:
                    if os.path.exists(bak_tmp):
                        os.unlink(bak_tmp)
                except OSError:
                    pass

    def _lookup_by_sha256(self, sha256_hex: str) -> dict[str, Any] | None:
        with self._state_guard(create_dir=False):
            state = self._read_state_unlocked()
            existing_id = state["bySha256"].get(sha256_hex)
            if not existing_id:
                return None
            rec = state["byAssetId"].get(existing_id)
            return dict(rec) if isinstance(rec, dict) else None

    def _lookup_by_asset_id(self, asset_id: str) -> tuple[dict[str, Any] | None, str | None]:
        with self._state_guard(create_dir=False):
            state = self._read_state_unlocked()
            rec = state["byAssetId"].get(asset_id)
            validator = state["humanValidations"].get(asset_id)
            return (dict(rec) if isinstance(rec, dict) else None, str(validator) if validator else None)

    def _build_service(
        self,
        *,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None,
    ) -> PdfMediaPipelineService:
        return PdfMediaPipelineService(
            blob_store=self._blob_store,
            pdf_extractor=self._pdf_extractor,
            image_extractor=self._image_extractor,
            audio_extractor=self._audio_extractor,
            video_extractor=self._video_extractor,
            ocr_engine=self._ocr_engine,
            transcriber=self._transcriber,
            audit_port=audit_port,
            job_port=job_port,
            max_pdf_bytes=self._max_pdf_bytes,
            max_image_bytes=self._max_image_bytes,
            max_audio_bytes=self._max_audio_bytes,
            max_video_bytes=self._max_video_bytes,
        )

    @staticmethod
    def _live_job_state(
        record: dict[str, Any],
        job_port: MediaJobPort | None,
    ) -> tuple[str | None, str | None, str | None]:
        job_id = record.get("jobId")
        stored_status = record.get("jobStatus")
        stored_error = record.get("jobError")
        stored_finished_at = record.get("finishedAt")
        if job_port is not None and isinstance(job_id, str) and job_id:
            meta_fn = getattr(job_port, "get_job_meta", None)
            if callable(meta_fn):
                meta = meta_fn(job_id)
                if meta is not None:
                    live_status = meta["status"]
                    live_error = meta["error"]
                    if meta.get("hasFinishedAt"):
                        live_finished_at = meta.get("finishedAt")
                    elif live_status in _TERMINAL_JOB_STATUSES:
                        live_finished_at = stored_finished_at if stored_status == live_status else None
                    else:
                        live_finished_at = None
                    return live_status, live_error, live_finished_at
            snap_fn = getattr(job_port, "get_snapshot", None)
            if callable(snap_fn):
                snap = snap_fn(job_id)
                if snap is not None:
                    live_finished_at = (
                        stored_finished_at
                        if (snap.status in _TERMINAL_JOB_STATUSES and snap.status == stored_status)
                        else None
                    )
                    return snap.status, snap.error, live_finished_at
        return stored_status, stored_error, stored_finished_at

    @classmethod
    def _with_live_job(
        cls,
        record: dict[str, Any],
        job_port: MediaJobPort | None,
        *,
        deduplicated: bool,
    ) -> dict[str, Any]:
        job_status, job_error, finished_at = cls._live_job_state(record, job_port)
        out = dict(record)
        out["jobStatus"] = job_status
        out["jobError"] = job_error
        out["finishedAt"] = finished_at
        out["deduplicated"] = deduplicated
        return out

    @staticmethod
    def _map_ingest_exception(exc: BaseException) -> MediaIngestHttpError:
        if isinstance(exc, MediaIngestHttpError):
            return exc
        if isinstance(exc, (CustodyAuditError, BlobStorageError)):
            return MediaIngestHttpError(503, exc.code, exc.message)
        return MediaIngestHttpError(503, "MEDIA_INGEST_FAILED", "Falha ao armazenar ou processar o PDF.")

    def record_human_validation(
        self,
        *,
        asset_id: str,
        validator_actor: str,
        note: str | None = None,
    ) -> None:
        """Record an authoritative server-side human validation decision for an asset."""
        _ = note
        if not is_valid_asset_id(asset_id):
            raise MediaIngestHttpError(404, "MEDIA_NOT_FOUND", "Activo de mídia não encontrado.")
        actor_clean = validator_actor.strip() if isinstance(validator_actor, str) else ""
        if not actor_clean:
            raise MediaIngestHttpError(400, "INVALID_VALIDATOR", "Validador humano inválido.")
        key = asset_id.strip()
        with self._state_guard(create_dir=True):
            state = self._read_state_unlocked()
            if key not in state["byAssetId"]:
                raise MediaIngestHttpError(404, "MEDIA_NOT_FOUND", "Activo de mídia não encontrado.")
            state["humanValidations"][key] = actor_clean
            self._write_state_atomic_unlocked(state)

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
        deadline = time.monotonic() + self._max_wait_seconds

        while True:
            is_owner = False
            wait_slot: _InFlightSlot | None = None
            existing_record = self._lookup_by_sha256(sha256_hex)

            if existing_record is not None:
                try:
                    audit_port.record(
                        CustodyAuditRecord(
                            event="MEDIA_DUPLICATE_DETECTED",
                            actor=actor,
                            outcome="ALLOWED",
                            asset_id=str(existing_record["assetId"]),
                            detail=(
                                f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                f"filename={safe_filename})."
                            ),
                            timestamp_utc=_utc_now_iso(),
                        )
                    )
                except CustodyAuditError as exc:
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                return self._with_live_job(existing_record, effective_job_port, deduplicated=True)

            with self._lock:
                if sha256_hex in self._in_flight:
                    wait_slot = self._in_flight[sha256_hex]
                else:
                    wait_slot = _InFlightSlot(event=threading.Event())
                    self._in_flight[sha256_hex] = wait_slot
                    is_owner = True

            if not is_owner and wait_slot is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not wait_slot.event.wait(timeout=remaining):
                    raise MediaIngestHttpError(
                        503,
                        "MEDIA_INGEST_TIMEOUT",
                        "Tempo limite excedido a aguardar processamento concorrente do mesmo PDF.",
                    )
                if wait_slot.error is not None:
                    raise self._map_ingest_exception(wait_slot.error) from wait_slot.error
                continue

            # Current thread owns ingestion for this SHA-256 (plus cross-process flock when supported).
            lock_fn = getattr(self._blob_store, "acquire_sha256_lock", None)
            lock_ctx = lock_fn(sha256_hex) if callable(lock_fn) else nullcontext()
            try:
                with lock_ctx:
                    existing_after_lock = self._lookup_by_sha256(sha256_hex)
                    if existing_after_lock is not None:
                        try:
                            audit_port.record(
                                CustodyAuditRecord(
                                    event="MEDIA_DUPLICATE_DETECTED",
                                    actor=actor,
                                    outcome="ALLOWED",
                                    asset_id=str(existing_after_lock["assetId"]),
                                    detail=(
                                        f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                        f"filename={safe_filename})."
                                    ),
                                    timestamp_utc=_utc_now_iso(),
                                )
                            )
                        except CustodyAuditError as exc:
                            raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                        return self._with_live_job(
                            existing_after_lock, effective_job_port, deduplicated=True
                        )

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
                    finished_at: str | None = None
                    meta_fn = getattr(effective_job_port, "get_job_meta", None)
                    if callable(meta_fn):
                        meta = meta_fn(outcome.job_id)
                        if meta is not None:
                            job_status = meta["status"]
                            job_error = meta["error"]
                            finished_at = meta.get("finishedAt")
                    else:
                        snap_fn = getattr(effective_job_port, "get_snapshot", None)
                        if callable(snap_fn):
                            snap = snap_fn(outcome.job_id)
                            if snap is not None:
                                job_status = snap.status
                                job_error = snap.error
                    if job_status in _TERMINAL_JOB_STATUSES and finished_at is None:
                        finished_at = _utc_now_iso()

                    serialized = _serialize_outcome(
                        outcome,
                        job_status=job_status,
                        job_error=job_error,
                        finished_at=finished_at,
                        deduplicated=False,
                    )
                    with self._state_guard(create_dir=True):
                        state = self._read_state_unlocked()
                        state["bySha256"][sha256_hex] = outcome.asset.asset_id
                        state["byAssetId"][outcome.asset.asset_id] = serialized
                        self._write_state_atomic_unlocked(state)
                    return dict(serialized)
            except BaseException as exc:
                if wait_slot is not None:
                    wait_slot.error = exc
                if isinstance(exc, MediaIngestHttpError):
                    raise
                if isinstance(exc, (CustodyAuditError, BlobStorageError)):
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                raise
            finally:
                with self._lock:
                    slot = self._in_flight.pop(sha256_hex, None)
                    if slot is not None:
                        slot.event.set()

    def ingest_image(
        self,
        *,
        filename: str,
        image_bytes: bytes,
        actor: str,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None = None,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
    ) -> dict[str, Any]:
        """Controlled reception for JPEG/PNG/WEBP/multi-page TIFF via the unified pipeline."""
        safe_filename = sanitize_pdf_filename(filename)
        try:
            validate_image_magic(image_bytes, max_bytes=self._max_image_bytes)
        except InvalidImageError as exc:
            raise MediaIngestHttpError(_http_status_for_media_error(exc.code), exc.code, exc.message) from exc

        if not (1 <= classification_rank <= 4):
            raise MediaIngestHttpError(400, "INVALID_CLASSIFICATION", "classificationRank deve estar entre 1 e 4.")

        sha256_hex = hashlib.sha256(image_bytes).hexdigest()
        effective_job_port = job_port if job_port is not None else InMemoryMediaJobAdapter()
        service = self._build_service(audit_port=audit_port, job_port=effective_job_port)
        deadline = time.monotonic() + self._max_wait_seconds

        while True:
            is_owner = False
            wait_slot: _InFlightSlot | None = None
            existing_record = self._lookup_by_sha256(sha256_hex)

            if existing_record is not None:
                try:
                    audit_port.record(
                        CustodyAuditRecord(
                            event="MEDIA_DUPLICATE_DETECTED",
                            actor=actor,
                            outcome="ALLOWED",
                            asset_id=str(existing_record["assetId"]),
                            detail=(
                                f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                f"filename={safe_filename})."
                            ),
                            timestamp_utc=_utc_now_iso(),
                        )
                    )
                except CustodyAuditError as exc:
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                return self._with_live_job(existing_record, effective_job_port, deduplicated=True)

            with self._lock:
                if sha256_hex in self._in_flight:
                    wait_slot = self._in_flight[sha256_hex]
                else:
                    wait_slot = _InFlightSlot(event=threading.Event())
                    self._in_flight[sha256_hex] = wait_slot
                    is_owner = True

            if not is_owner and wait_slot is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not wait_slot.event.wait(timeout=remaining):
                    raise MediaIngestHttpError(
                        503,
                        "MEDIA_INGEST_TIMEOUT",
                        "Tempo limite excedido a aguardar processamento concorrente da mesma imagem.",
                    )
                if wait_slot.error is not None:
                    raise self._map_ingest_exception(wait_slot.error) from wait_slot.error
                continue

            lock_fn = getattr(self._blob_store, "acquire_sha256_lock", None)
            lock_ctx = lock_fn(sha256_hex) if callable(lock_fn) else nullcontext()
            try:
                with lock_ctx:
                    existing_after_lock = self._lookup_by_sha256(sha256_hex)
                    if existing_after_lock is not None:
                        try:
                            audit_port.record(
                                CustodyAuditRecord(
                                    event="MEDIA_DUPLICATE_DETECTED",
                                    actor=actor,
                                    outcome="ALLOWED",
                                    asset_id=str(existing_after_lock["assetId"]),
                                    detail=(
                                        f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                        f"filename={safe_filename})."
                                    ),
                                    timestamp_utc=_utc_now_iso(),
                                )
                            )
                        except CustodyAuditError as exc:
                            raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                        return self._with_live_job(
                            existing_after_lock, effective_job_port, deduplicated=True
                        )

                    asset_id = f"asset-{uuid.uuid4().hex}"
                    outcome = service.ingest_and_inspect_image(
                        filename=safe_filename,
                        image_bytes=image_bytes,
                        actor=actor,
                        asset_origin=asset_origin,
                        classification_rank=classification_rank,
                        asset_id=asset_id,
                    )
                    job_status: str | None = None
                    job_error: str | None = None
                    finished_at: str | None = None
                    meta_fn = getattr(effective_job_port, "get_job_meta", None)
                    if callable(meta_fn):
                        meta = meta_fn(outcome.job_id)
                        if meta is not None:
                            job_status = meta["status"]
                            job_error = meta["error"]
                            finished_at = meta.get("finishedAt")
                    if job_status in _TERMINAL_JOB_STATUSES and finished_at is None:
                        finished_at = _utc_now_iso()

                    serialized = _serialize_outcome(
                        outcome,
                        job_status=job_status,
                        job_error=job_error,
                        finished_at=finished_at,
                        deduplicated=False,
                    )
                    with self._state_guard(create_dir=True):
                        state = self._read_state_unlocked()
                        state["bySha256"][sha256_hex] = outcome.asset.asset_id
                        state["byAssetId"][outcome.asset.asset_id] = serialized
                        self._write_state_atomic_unlocked(state)
                    return dict(serialized)
            except BaseException as exc:
                if wait_slot is not None:
                    wait_slot.error = exc
                if isinstance(exc, MediaIngestHttpError):
                    raise
                if isinstance(exc, InvalidImageError):
                    raise MediaIngestHttpError(_http_status_for_media_error(exc.code), exc.code, exc.message) from exc
                if isinstance(exc, MediaDomainError) and exc.code == "SHA256_MISMATCH":
                    raise MediaIngestHttpError(422, exc.code, exc.message) from exc
                if isinstance(exc, (CustodyAuditError, BlobStorageError)):
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                raise
            finally:
                with self._lock:
                    slot = self._in_flight.pop(sha256_hex, None)
                    if slot is not None:
                        slot.event.set()

    def ingest_audio(
        self,
        *,
        filename: str,
        audio_bytes: bytes,
        actor: str,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None = None,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
    ) -> dict[str, Any]:
        """Controlled reception for WAV/MP3/OGG/FLAC/M4A audio via the unified pipeline."""
        safe_filename = sanitize_pdf_filename(filename)
        try:
            validate_audio_magic(audio_bytes, max_bytes=self._max_audio_bytes)
        except InvalidAudioError as exc:
            raise MediaIngestHttpError(_http_status_for_media_error(exc.code), exc.code, exc.message) from exc

        if not (1 <= classification_rank <= 4):
            raise MediaIngestHttpError(400, "INVALID_CLASSIFICATION", "classificationRank deve estar entre 1 e 4.")

        sha256_hex = hashlib.sha256(audio_bytes).hexdigest()
        effective_job_port = job_port if job_port is not None else InMemoryMediaJobAdapter()
        service = self._build_service(audit_port=audit_port, job_port=effective_job_port)
        deadline = time.monotonic() + self._max_wait_seconds

        while True:
            is_owner = False
            wait_slot: _InFlightSlot | None = None
            existing_record = self._lookup_by_sha256(sha256_hex)

            if existing_record is not None:
                try:
                    audit_port.record(
                        CustodyAuditRecord(
                            event="MEDIA_DUPLICATE_DETECTED",
                            actor=actor,
                            outcome="ALLOWED",
                            asset_id=str(existing_record["assetId"]),
                            detail=(
                                f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                f"filename={safe_filename})."
                            ),
                            timestamp_utc=_utc_now_iso(),
                        )
                    )
                except CustodyAuditError as exc:
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                return self._with_live_job(existing_record, effective_job_port, deduplicated=True)

            with self._lock:
                if sha256_hex in self._in_flight:
                    wait_slot = self._in_flight[sha256_hex]
                else:
                    wait_slot = _InFlightSlot(event=threading.Event())
                    self._in_flight[sha256_hex] = wait_slot
                    is_owner = True

            if not is_owner and wait_slot is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not wait_slot.event.wait(timeout=remaining):
                    raise MediaIngestHttpError(
                        503,
                        "MEDIA_INGEST_TIMEOUT",
                        "Tempo limite excedido a aguardar processamento concorrente do mesmo áudio.",
                    )
                if wait_slot.error is not None:
                    raise self._map_ingest_exception(wait_slot.error) from wait_slot.error
                continue

            lock_fn = getattr(self._blob_store, "acquire_sha256_lock", None)
            lock_ctx = lock_fn(sha256_hex) if callable(lock_fn) else nullcontext()
            try:
                with lock_ctx:
                    existing_after_lock = self._lookup_by_sha256(sha256_hex)
                    if existing_after_lock is not None:
                        try:
                            audit_port.record(
                                CustodyAuditRecord(
                                    event="MEDIA_DUPLICATE_DETECTED",
                                    actor=actor,
                                    outcome="ALLOWED",
                                    asset_id=str(existing_after_lock["assetId"]),
                                    detail=(
                                        f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                        f"filename={safe_filename})."
                                    ),
                                    timestamp_utc=_utc_now_iso(),
                                )
                            )
                        except CustodyAuditError as exc:
                            raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                        return self._with_live_job(
                            existing_after_lock, effective_job_port, deduplicated=True
                        )

                    asset_id = f"asset-{uuid.uuid4().hex}"
                    outcome = service.ingest_and_inspect_audio(
                        filename=safe_filename,
                        audio_bytes=audio_bytes,
                        actor=actor,
                        asset_origin=asset_origin,
                        classification_rank=classification_rank,
                        asset_id=asset_id,
                    )
                    job_status: str | None = None
                    job_error: str | None = None
                    finished_at: str | None = None
                    meta_fn = getattr(effective_job_port, "get_job_meta", None)
                    if callable(meta_fn):
                        meta = meta_fn(outcome.job_id)
                        if meta is not None:
                            job_status = meta["status"]
                            job_error = meta["error"]
                            finished_at = meta.get("finishedAt")
                    if job_status in _TERMINAL_JOB_STATUSES and finished_at is None:
                        finished_at = _utc_now_iso()

                    serialized = _serialize_outcome(
                        outcome,
                        job_status=job_status,
                        job_error=job_error,
                        finished_at=finished_at,
                        deduplicated=False,
                    )
                    with self._state_guard(create_dir=True):
                        state = self._read_state_unlocked()
                        state["bySha256"][sha256_hex] = outcome.asset.asset_id
                        state["byAssetId"][outcome.asset.asset_id] = serialized
                        self._write_state_atomic_unlocked(state)
                    return dict(serialized)
            except BaseException as exc:
                if wait_slot is not None:
                    wait_slot.error = exc
                if isinstance(exc, MediaIngestHttpError):
                    raise
                if isinstance(exc, InvalidAudioError):
                    raise MediaIngestHttpError(_http_status_for_media_error(exc.code), exc.code, exc.message) from exc
                if isinstance(exc, MediaDomainError) and exc.code == "SHA256_MISMATCH":
                    raise MediaIngestHttpError(422, exc.code, exc.message) from exc
                if isinstance(exc, (CustodyAuditError, BlobStorageError)):
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                raise
            finally:
                with self._lock:
                    slot = self._in_flight.pop(sha256_hex, None)
                    if slot is not None:
                        slot.event.set()

    def ingest_video(
        self,
        *,
        filename: str,
        video_bytes: bytes,
        actor: str,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None = None,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
    ) -> dict[str, Any]:
        """Controlled reception for MP4/WEBM/MKV/MOV video via the unified pipeline."""
        safe_filename = sanitize_pdf_filename(filename)
        try:
            validate_video_magic(video_bytes, max_bytes=self._max_video_bytes)
        except InvalidVideoError as exc:
            raise MediaIngestHttpError(_http_status_for_media_error(exc.code), exc.code, exc.message) from exc

        if not (1 <= classification_rank <= 4):
            raise MediaIngestHttpError(400, "INVALID_CLASSIFICATION", "classificationRank deve estar entre 1 e 4.")

        sha256_hex = hashlib.sha256(video_bytes).hexdigest()
        effective_job_port = job_port if job_port is not None else InMemoryMediaJobAdapter()
        service = self._build_service(audit_port=audit_port, job_port=effective_job_port)
        deadline = time.monotonic() + self._max_wait_seconds

        while True:
            is_owner = False
            wait_slot: _InFlightSlot | None = None
            existing_record = self._lookup_by_sha256(sha256_hex)

            if existing_record is not None:
                try:
                    audit_port.record(
                        CustodyAuditRecord(
                            event="MEDIA_DUPLICATE_DETECTED",
                            actor=actor,
                            outcome="ALLOWED",
                            asset_id=str(existing_record["assetId"]),
                            detail=(
                                f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                f"filename={safe_filename})."
                            ),
                            timestamp_utc=_utc_now_iso(),
                        )
                    )
                except CustodyAuditError as exc:
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                return self._with_live_job(existing_record, effective_job_port, deduplicated=True)

            with self._lock:
                if sha256_hex in self._in_flight:
                    wait_slot = self._in_flight[sha256_hex]
                else:
                    wait_slot = _InFlightSlot(event=threading.Event())
                    self._in_flight[sha256_hex] = wait_slot
                    is_owner = True

            if not is_owner and wait_slot is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not wait_slot.event.wait(timeout=remaining):
                    raise MediaIngestHttpError(
                        503,
                        "MEDIA_INGEST_TIMEOUT",
                        "Tempo limite excedido a aguardar processamento concorrente do mesmo vídeo.",
                    )
                if wait_slot.error is not None:
                    raise self._map_ingest_exception(wait_slot.error) from wait_slot.error
                continue

            lock_fn = getattr(self._blob_store, "acquire_sha256_lock", None)
            lock_ctx = lock_fn(sha256_hex) if callable(lock_fn) else nullcontext()
            try:
                with lock_ctx:
                    existing_after_lock = self._lookup_by_sha256(sha256_hex)
                    if existing_after_lock is not None:
                        try:
                            audit_port.record(
                                CustodyAuditRecord(
                                    event="MEDIA_DUPLICATE_DETECTED",
                                    actor=actor,
                                    outcome="ALLOWED",
                                    asset_id=str(existing_after_lock["assetId"]),
                                    detail=(
                                        f"Submissão duplicada deduplicada (sha256={sha256_hex}, "
                                        f"filename={safe_filename})."
                                    ),
                                    timestamp_utc=_utc_now_iso(),
                                )
                            )
                        except CustodyAuditError as exc:
                            raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                        return self._with_live_job(
                            existing_after_lock, effective_job_port, deduplicated=True
                        )

                    asset_id = f"asset-{uuid.uuid4().hex}"
                    outcome = service.ingest_and_inspect_video(
                        filename=safe_filename,
                        video_bytes=video_bytes,
                        actor=actor,
                        asset_origin=asset_origin,
                        classification_rank=classification_rank,
                        asset_id=asset_id,
                    )
                    job_status: str | None = None
                    job_error: str | None = None
                    finished_at: str | None = None
                    meta_fn = getattr(effective_job_port, "get_job_meta", None)
                    if callable(meta_fn):
                        meta = meta_fn(outcome.job_id)
                        if meta is not None:
                            job_status = meta["status"]
                            job_error = meta["error"]
                            finished_at = meta.get("finishedAt")
                    if job_status in _TERMINAL_JOB_STATUSES and finished_at is None:
                        finished_at = _utc_now_iso()

                    serialized = _serialize_outcome(
                        outcome,
                        job_status=job_status,
                        job_error=job_error,
                        finished_at=finished_at,
                        deduplicated=False,
                    )
                    with self._state_guard(create_dir=True):
                        state = self._read_state_unlocked()
                        state["bySha256"][sha256_hex] = outcome.asset.asset_id
                        state["byAssetId"][outcome.asset.asset_id] = serialized
                        self._write_state_atomic_unlocked(state)
                    return dict(serialized)
            except BaseException as exc:
                if wait_slot is not None:
                    wait_slot.error = exc
                if isinstance(exc, MediaIngestHttpError):
                    raise
                if isinstance(exc, InvalidVideoError):
                    raise MediaIngestHttpError(_http_status_for_media_error(exc.code), exc.code, exc.message) from exc
                if isinstance(exc, MediaDomainError) and exc.code == "SHA256_MISMATCH":
                    raise MediaIngestHttpError(422, exc.code, exc.message) from exc
                if isinstance(exc, (CustodyAuditError, BlobStorageError)):
                    raise MediaIngestHttpError(503, exc.code, exc.message) from exc
                raise
            finally:
                with self._lock:
                    slot = self._in_flight.pop(sha256_hex, None)
                    if slot is not None:
                        slot.event.set()

    def ingest_media(
        self,
        *,
        filename: str,
        media_bytes: bytes,
        actor: str,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None = None,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
    ) -> dict[str, Any]:
        """Single unified entry point dispatching PDF, IMAGE, VIDEO, or audio strictly by binary magic bytes."""
        kind = detect_media_kind_by_magic(media_bytes)
        if kind == "PDF":
            return self.ingest_pdf(
                filename=filename,
                pdf_bytes=media_bytes,
                actor=actor,
                audit_port=audit_port,
                job_port=job_port,
                asset_origin=asset_origin,
                classification_rank=classification_rank,
            )
        if kind == "IMAGE":
            return self.ingest_image(
                filename=filename,
                image_bytes=media_bytes,
                actor=actor,
                audit_port=audit_port,
                job_port=job_port,
                asset_origin=asset_origin,
                classification_rank=classification_rank,
            )
        if kind == "VIDEO":
            return self.ingest_video(
                filename=filename,
                video_bytes=media_bytes,
                actor=actor,
                audit_port=audit_port,
                job_port=job_port,
                asset_origin=asset_origin,
                classification_rank=classification_rank,
            )
        if kind == "audio":
            return self.ingest_audio(
                filename=filename,
                audio_bytes=media_bytes,
                actor=actor,
                audit_port=audit_port,
                job_port=job_port,
                asset_origin=asset_origin,
                classification_rank=classification_rank,
            )
        raise MediaIngestHttpError(
            415,
            "UNSUPPORTED_MEDIA_FORMAT",
            "Assinatura binária não suportada: esperado PDF, JPEG, PNG, WEBP, TIFF, WAV, MP3, OGG, FLAC, M4A, MP4, WEBM, MKV ou MOV.",
        )

    def get_asset(self, asset_id: str, *, job_port: MediaJobPort | None = None) -> dict[str, Any] | None:
        if not is_valid_asset_id(asset_id):
            return None
        record, _validator = self._lookup_by_asset_id(asset_id.strip())
        if record is None:
            return None
        return self._with_live_job(record, job_port, deduplicated=False)

    def list_assets(self, *, job_port: MediaJobPort | None = None) -> list[dict[str, Any]]:
        with self._state_guard(create_dir=False):
            state = self._read_state_unlocked()
            records = [dict(v) for v in state["byAssetId"].values() if isinstance(v, dict)]
        records.sort(key=lambda r: str(r.get("receivedAt", "")), reverse=True)
        return [self._with_live_job(rec, job_port, deduplicated=False) for rec in records]

    def reconcile_stale_jobs(
        self,
        *,
        job_port: MediaJobPort,
        max_age_seconds: float = 300.0,
        reason: str = "STALE_JOB_RECOVERED",
    ) -> list[dict[str, Any]]:
        reconcile_fn = getattr(job_port, "reconcile_stale_jobs", None)
        if callable(reconcile_fn):
            return list(reconcile_fn(max_age_seconds=max_age_seconds, reason=reason))
        return []

    def attempt_promotion(
        self,
        *,
        asset_id: str,
        actor: str,
        audit_port: CustodyAuditPort,
        actor_authorized: bool = False,
        actor_max_rank: int = 1,
        human_validated: bool = False,
        validation_note: str | None = None,
        requested_classification_rank: int | None = None,
    ) -> dict[str, Any]:
        # Client-supplied `human_validated` is never trusted directly; require server-side record.
        _ = human_validated
        if not is_valid_asset_id(asset_id):
            raise MediaIngestHttpError(404, "MEDIA_NOT_FOUND", "Activo de mídia não encontrado.")
        key = asset_id.strip()
        record, server_validator = self._lookup_by_asset_id(key)
        if record is None:
            raise MediaIngestHttpError(404, "MEDIA_NOT_FOUND", "Activo de mídia não encontrado.")

        asset = _asset_from_record(record)
        effective_human_validated = server_validator is not None
        if requested_classification_rank is not None:
            if (
                not isinstance(requested_classification_rank, int)
                or isinstance(requested_classification_rank, bool)
                or not (1 <= requested_classification_rank <= 4)
            ):
                raise MediaIngestHttpError(
                    400,
                    "INVALID_PROMOTION_PAYLOAD",
                    "requestedClassificationRank deve ser um inteiro entre 1 e 4.",
                )
        required_rank = (
            asset.classification_rank
            if requested_classification_rank is None
            else requested_classification_rank
        )
        service = self._build_service(audit_port=audit_port, job_port=None)
        req = PromotionCheckRequest(
            asset=asset,
            human_validated=effective_human_validated,
            validator_actor=server_validator,
            validation_note=validation_note,
            actor_authorized=actor_authorized,
            actor_max_rank=actor_max_rank,
            required_classification_rank=required_rank,
            actor_id=actor,
        )
        try:
            decision = service.check_promotion_guard(req=req, actor=actor)
        except CustodyAuditError as exc:
            raise MediaIngestHttpError(503, exc.code, exc.message) from exc

        if decision.reason_code == "INVALID_PROMOTION_PAYLOAD":
            status_code = 400
        elif decision.reason_code in {
            "PROMOTION_UNAUTHORIZED",
            "PROMOTION_CLEARANCE_INSUFFICIENT",
            "PROMOTION_CLASSIFICATION_DOWNGRADE_FORBIDDEN",
        }:
            status_code = 403
        else:
            status_code = 409
        raise MediaIngestHttpError(status_code, decision.reason_code, decision.detail)

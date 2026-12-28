"""Pure domain port interfaces (Protocols) for the SINSE 2.0 Media Pipeline."""

from __future__ import annotations

from typing import Any, Protocol

from .contracts import (
    AudioMetadata,
    BlobReadResult,
    BlobWriteResult,
    CustodyAuditRecord,
    ExtractionResult,
    ImageMetadata,
    MediaJobRecord,
    OcrResult,
    TranscriptionResult,
    VideoMetadata,
)


class MediaBlobStore(Protocol):
    """Port for storing and retrieving immutable media byte payloads with SHA-256 verification."""

    def put(self, *, data: bytes, expected_sha256: str) -> BlobWriteResult:
        """Persist bytes and verify read-back SHA-256 before returning."""
        ...

    def get(self, *, object_key: str, expected_sha256: str | None = None) -> BlobReadResult:
        """Retrieve bytes and verify SHA-256 integrity if `expected_sha256` is supplied."""
        ...

    def exists(self, *, object_key: str) -> bool:
        """Check whether an object currently exists in the backing store."""
        ...


class PdfTextExtractor(Protocol):
    """Port for native text extraction from PDF bytes preserving page boundaries."""

    def extract_text(
        self,
        *,
        asset_id: str,
        pdf_bytes: bytes,
        expected_sha256: str,
    ) -> ExtractionResult:
        """Extract native text page-by-page without inventing content."""
        ...


class ImageMetadataExtractor(Protocol):
    """Port for bounded forensic image header/EXIF inspection without full pixel decoding."""

    def inspect_image(
        self,
        *,
        asset_id: str,
        image_bytes: bytes,
        expected_sha256: str,
    ) -> ImageMetadata:
        """Validate binary headers, limits, and extract sanitized EXIF metadata."""
        ...


class AudioMetadataExtractor(Protocol):
    """Port for bounded forensic audio header/container inspection."""

    def inspect_audio(
        self,
        *,
        asset_id: str,
        audio_bytes: bytes,
        expected_sha256: str,
    ) -> AudioMetadata:
        """Validate binary headers, duration/size bounds, and extract real audio metadata."""
        ...


class VideoMetadataExtractor(Protocol):
    """Port for bounded forensic video container/stream inspection."""

    def inspect_video(
        self,
        *,
        asset_id: str,
        video_bytes: bytes,
        expected_sha256: str,
    ) -> VideoMetadata:
        """Validate binary headers, resolution/duration/stream bounds, and extract real metadata."""
        ...


class OcrEngine(Protocol):
    """Port for OCR processing of image-only or empty-text PDF pages."""

    def ocr_pages(
        self,
        *,
        asset_id: str,
        pdf_bytes: bytes,
        expected_sha256: str,
        page_numbers: tuple[int, ...],
    ) -> OcrResult:
        """Run OCR on the requested pages or return NOT_CONFIGURED/UNAVAILABLE honestly."""
        ...


class TranscriberPort(Protocol):
    """Port for audio/video transcription (explicitly NOT_CONFIGURED in Stage 1)."""

    def transcribe(
        self,
        *,
        asset_id: str,
        media_bytes: bytes,
        expected_sha256: str,
    ) -> TranscriptionResult:
        """Transcribe media or return UNAVAILABLE/NOT_CONFIGURED with empty segments."""
        ...


class CustodyAuditPort(Protocol):
    """Port reusing the existing SINSE audit mechanism (fail-closed)."""

    def record(self, entry: CustodyAuditRecord) -> None:
        """Persist a custody event or raise CustodyAuditError on failure."""
        ...


class MediaJobPort(Protocol):
    """Port reusing the existing `task_jobs` queue contract (no second queue)."""

    def create_job(self, *, job_type: str, actor: str) -> MediaJobRecord:
        ...

    def update_job(
        self,
        *,
        job_id: str,
        status: str,
        progress: int,
        error: str | None = None,
        result_summary: str | None = None,
    ) -> MediaJobRecord:
        ...


class MediaAssetRepository(Protocol):
    """Port for durable metadata persistence of media assets, compartments, and attestations."""

    def get_by_asset_id(self, asset_id: str) -> dict[str, Any] | None:
        ...

    def get_by_sha256(self, sha256: str) -> dict[str, Any] | None:
        ...

    def save_received_asset(
        self,
        record: dict[str, Any],
        *,
        compartments: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        ...

    def update_storage_and_processing(self, asset_id: str, **updates: Any) -> dict[str, Any]:
        ...

    def list_assets(self, *, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        ...

    def list_compartments(self, asset_id: str) -> tuple[str, ...]:
        ...

    def record_attestation(
        self,
        asset_id: str,
        *,
        attestor_actor: str,
        note: str | None = None,
        audit_event_id: str | None = None,
    ) -> None:
        ...

    def list_attestations(self, asset_id: str) -> tuple[str, ...]:
        ...


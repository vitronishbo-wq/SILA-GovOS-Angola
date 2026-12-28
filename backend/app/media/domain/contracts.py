"""Pure domain contracts for the SINSE 2.0 Media Pipeline.

This module is strictly technology-agnostic: zero I/O, zero filesystem access,
zero subprocess execution, and zero database/network/SDK imports.

Integrity vs Provenance vs Custody:
- SHA-256 identifies bytes only; it does NOT prove documentary authenticity.
- Provenance records declared origin and known processing events.
- Custody records who received, stored, consulted, and attempted to promote an asset.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class AssetOrigin(str, Enum):
    ORIGINAL = "ORIGINAL"
    SYNTHETIC = "SYNTHETIC"


class StorageStatus(str, Enum):
    PERSISTED = "PERSISTED"
    EPHEMERAL = "EPHEMERAL"
    FAILED = "FAILED"


class ExtractorMode(str, Enum):
    REAL = "REAL"
    DEMO = "DEMO"
    NONE = "NONE"


class ExtractionStatus(str, Enum):
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    FAILED = "FAILED"


class MediaBadge(str, Enum):
    FICTICIO = "FICTÍCIO"
    SIMULADO = "SIMULADO"
    TEMPORARIO = "TEMPORÁRIO"
    INDISPONIVEL = "INDISPONÍVEL"


class MediaDomainError(Exception):
    """Base error for media domain violations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class InvalidPdfError(MediaDomainError):
    """Raised when uploaded bytes fail PDF validation rules."""

    def __init__(self, message: str, code: str = "INVALID_PDF") -> None:
        super().__init__(code, message)


class InvalidImageError(MediaDomainError):
    """Raised when uploaded bytes fail forensic image validation rules."""

    def __init__(self, message: str, code: str = "INVALID_IMAGE") -> None:
        super().__init__(code, message)


class ImageFormat(str, Enum):
    JPEG = "JPEG"
    PNG = "PNG"
    WEBP = "WEBP"
    TIFF = "TIFF"


class InvalidAudioError(MediaDomainError):
    """Raised when uploaded bytes fail forensic audio validation rules."""

    def __init__(self, message: str, code: str = "INVALID_AUDIO") -> None:
        super().__init__(code, message)


class AudioFormat(str, Enum):
    WAV = "WAV"
    MP3 = "MP3"
    OGG = "OGG"
    FLAC = "FLAC"
    M4A = "M4A"


class InvalidVideoError(MediaDomainError):
    """Raised when uploaded bytes fail forensic video validation rules."""

    def __init__(self, message: str, code: str = "INVALID_VIDEO") -> None:
        super().__init__(code, message)


class VideoFormat(str, Enum):
    MP4 = "MP4"
    WEBM = "WEBM"
    MKV = "MKV"
    MOV = "MOV"


class BlobStorageError(MediaDomainError):
    """Raised when blob storage cannot safely store or retrieve bytes."""

    def __init__(self, message: str, code: str = "BLOB_STORAGE_FAILED") -> None:
        super().__init__(code, message)


class BlobIntegrityError(BlobStorageError):
    """Raised when read-back verification detects a SHA-256 or length mismatch."""

    def __init__(self, message: str, code: str = "SHA256_MISMATCH") -> None:
        super().__init__(message, code=code)


class ExtractionError(MediaDomainError):
    """Raised on extraction boundary failures."""

    def __init__(self, message: str, code: str = "EXTRACTION_FAILED") -> None:
        super().__init__(code, message)


class CustodyAuditError(MediaDomainError):
    """Raised when mandatory custody audit logging fails (fail-closed)."""

    def __init__(self, message: str, code: str = "AUDIT_LOG_FAILED") -> None:
        super().__init__(code, message)


@dataclass(frozen=True)
class Provenance:
    """Processing and origin metadata.

    NOTE: `sha256` identifies the exact byte sequence; it does NOT establish
    authenticity of the document's contents or author.
    """

    source_asset_id: str
    sha256: str
    extractor_name: str
    extractor_version: str
    processed_at: str | None
    byte_size: int
    mime_verified: str | None = None
    notes: str | None = None


@dataclass(frozen=True)
class BlobWriteResult:
    storage_status: StorageStatus
    storage_backend: str
    object_key: str
    sha256: str
    byte_size: int
    read_back_verified: bool


@dataclass(frozen=True)
class BlobReadResult:
    object_key: str
    data: bytes
    sha256: str
    byte_size: int


@dataclass(frozen=True)
class MediaAsset:
    asset_id: str
    filename: str
    asset_origin: AssetOrigin
    storage_status: StorageStatus
    storage_backend: str
    object_key: str | None
    sha256: str
    byte_size: int
    mime_verified: str | None
    classification_rank: int
    received_at: str
    created_by: str


@dataclass(frozen=True)
class PageText:
    page_number: int
    text: str
    char_count: int
    has_text: bool


@dataclass(frozen=True)
class ExtractionResult:
    source_asset_id: str
    source_sha256: str
    extractor_mode: ExtractorMode
    extraction_status: ExtractionStatus
    extractor_name: str
    extractor_version: str
    pages: tuple[PageText, ...]
    page_count: int
    extracted_char_count: int
    processed_at: str | None
    error_code: str | None = None
    error_detail: str | None = None


@dataclass(frozen=True)
class ImageMetadata:
    """Bounded forensic image metadata extracted safely without full pixel decoding."""

    format: ImageFormat
    mime_type: str
    width: int
    height: int
    color_mode: str | None
    page_count: int
    exif: dict[str, str | int | float | bool | None]


@dataclass(frozen=True)
class AudioMetadata:
    """Bounded forensic audio metadata extracted strictly from real headers/probes."""

    format: AudioFormat
    mime_type: str
    duration_seconds: float | None
    sample_rate_hz: int | None
    channels: int | None
    codec: str | None
    bitrate_kbps: float | None


@dataclass(frozen=True)
class VideoMetadata:
    """Bounded forensic video metadata extracted strictly from real headers/probes."""

    format: VideoFormat
    mime_type: str
    duration_seconds: float | None
    width: int | None
    height: int | None
    frame_rate: float | None
    video_codec: str | None
    audio_codec: str | None
    stream_count: int | None


@dataclass(frozen=True)
class OcrResult:
    source_asset_id: str
    source_sha256: str
    extractor_mode: ExtractorMode
    extraction_status: ExtractionStatus
    extractor_name: str
    extractor_version: str
    pages: tuple[PageText, ...]
    processed_at: str | None
    error_code: str | None = None
    error_detail: str | None = None


@dataclass(frozen=True)
class TranscriptionSegment:
    """Evidence-backed transcription segment.

    Must never be synthesized with invented timestamps, speakers, or confidence.
    """

    start_seconds: float | None
    end_seconds: float | None
    speaker_label: str | None
    text: str
    confidence: float | None = None


@dataclass(frozen=True)
class TranscriptionResult:
    source_asset_id: str
    source_sha256: str
    extractor_mode: ExtractorMode
    extraction_status: ExtractionStatus
    extractor_name: str
    extractor_version: str
    segments: tuple[TranscriptionSegment, ...]
    processed_at: str | None
    error_code: str | None = None
    error_detail: str | None = None


@dataclass(frozen=True)
class CustodyAuditRecord:
    event: str
    actor: str
    outcome: str
    asset_id: str
    detail: str
    timestamp_utc: str


@dataclass(frozen=True)
class MediaJobRecord:
    """Contract aligned with existing `task_jobs` table (no second job queue)."""

    job_id: str
    job_type: str
    status: str
    progress: int
    actor: str
    error: str | None = None
    result_summary: str | None = None


@dataclass(frozen=True)
class PromotionCheckRequest:
    asset: MediaAsset
    human_validated: bool
    validator_actor: str | None
    validation_note: str | None
    actor_authorized: bool
    actor_max_rank: int
    required_classification_rank: int
    actor_id: str | None = None


@dataclass(frozen=True)
class PromotionCheckDecision:
    allowed: bool
    reason_code: str
    detail: str
    gates: tuple[dict[str, object], ...] = ()


@dataclass(frozen=True)
class MediaPipelineOutcome:
    asset: MediaAsset
    extraction: ExtractionResult
    asset_badges: tuple[MediaBadge, ...]
    extraction_badges: tuple[MediaBadge, ...]
    provenance: Provenance
    job_id: str | None = None
    media_kind: str = "PDF"
    ocr_status: ExtractionStatus | None = None
    image_metadata: ImageMetadata | None = None
    transcription_status: ExtractionStatus | None = None
    audio_metadata: AudioMetadata | None = None
    video_metadata: VideoMetadata | None = None
    transcription_segments: tuple[TranscriptionSegment, ...] = ()

"""Explicit unconfigured transcription adapter (never fabricates transcripts, timestamps, or speakers)."""

from __future__ import annotations

from datetime import datetime, timezone

from ...domain.contracts import (
    ExtractionStatus,
    ExtractorMode,
    TranscriptionResult,
)


class UnconfiguredTranscriber:
    """Fail-honest transcription adapter returning `NOT_CONFIGURED` / `NONE` with zero segments."""

    extractor_name = "unconfigured-transcriber"
    extractor_version = "0"

    def transcribe(
        self,
        *,
        asset_id: str,
        media_bytes: bytes,
        expected_sha256: str,
    ) -> TranscriptionResult:
        del media_bytes
        return TranscriptionResult(
            source_asset_id=asset_id,
            source_sha256=expected_sha256,
            extractor_mode=ExtractorMode.NONE,
            extraction_status=ExtractionStatus.NOT_CONFIGURED,
            extractor_name=self.extractor_name,
            extractor_version=self.extractor_version,
            segments=(),
            processed_at=datetime.now(timezone.utc).isoformat(),
            error_code="TRANSCRIPTION_ENGINE_NOT_CONFIGURED",
            error_detail="Motor de transcrição não configurado neste ambiente.",
        )

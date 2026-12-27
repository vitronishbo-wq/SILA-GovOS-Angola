"""Explicit unconfigured OCR adapter (never fabricates OCR output)."""

from __future__ import annotations

from datetime import datetime, timezone

from ...domain.contracts import ExtractionStatus, ExtractorMode, OcrResult


class UnconfiguredOcrEngine:
    """Fail-honest OCR adapter returning `NOT_CONFIGURED` / `NONE`."""

    extractor_name = "unconfigured-ocr"
    extractor_version = "0"

    def ocr_pages(
        self,
        *,
        asset_id: str,
        pdf_bytes: bytes,
        expected_sha256: str,
        page_numbers: tuple[int, ...],
    ) -> OcrResult:
        del pdf_bytes, page_numbers
        return OcrResult(
            source_asset_id=asset_id,
            source_sha256=expected_sha256,
            extractor_mode=ExtractorMode.NONE,
            extraction_status=ExtractionStatus.NOT_CONFIGURED,
            extractor_name=self.extractor_name,
            extractor_version=self.extractor_version,
            pages=(),
            processed_at=datetime.now(timezone.utc).isoformat(),
            error_code="OCR_ENGINE_NOT_CONFIGURED",
            error_detail="Motor de OCR não configurado neste ambiente.",
        )

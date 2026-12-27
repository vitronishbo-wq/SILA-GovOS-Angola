"""PDF vertical pipeline orchestrator depending exclusively on pure domain ports."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone

from .domain.contracts import (
    AssetOrigin,
    BlobIntegrityError,
    BlobStorageError,
    CustodyAuditRecord,
    ExtractionResult,
    ExtractionStatus,
    ExtractorMode,
    MediaAsset,
    MediaPipelineOutcome,
    PromotionCheckDecision,
    PromotionCheckRequest,
    Provenance,
)
from .domain.policies import (
    DEFAULT_MAX_PDF_BYTES,
    derive_asset_badges,
    derive_extraction_badges,
    evaluate_promotion_eligibility,
    validate_pdf_bytes,
)
from .domain.ports import (
    CustodyAuditPort,
    MediaBlobStore,
    MediaJobPort,
    OcrEngine,
    PdfTextExtractor,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _job_status_for_extraction(status: ExtractionStatus) -> str:
    if status == ExtractionStatus.COMPLETED:
        return "completed"
    if status == ExtractionStatus.PARTIAL:
        return "partial"
    if status in (ExtractionStatus.NOT_CONFIGURED, ExtractionStatus.UNAVAILABLE):
        return "unavailable"
    return "failed"


class PdfMediaPipelineService:
    """Coordinates PDF validation, hashing, verified storage, custody audit, and extraction.

    Does NOT import concrete adapters, does NOT claim durable persistence when the
    backing store reports `EPHEMERAL`, and does NOT perform effective promotion in Stage 1.
    """

    def __init__(
        self,
        *,
        blob_store: MediaBlobStore,
        pdf_extractor: PdfTextExtractor,
        ocr_engine: OcrEngine,
        audit_port: CustodyAuditPort,
        job_port: MediaJobPort | None = None,
        max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
    ) -> None:
        self._blob_store = blob_store
        self._pdf_extractor = pdf_extractor
        self._ocr_engine = ocr_engine
        self._audit_port = audit_port
        self._job_port = job_port
        self._max_pdf_bytes = max_pdf_bytes

    def ingest_and_extract_pdf(
        self,
        *,
        filename: str,
        pdf_bytes: bytes,
        actor: str,
        asset_origin: AssetOrigin = AssetOrigin.ORIGINAL,
        classification_rank: int = 1,
        asset_id: str | None = None,
    ) -> MediaPipelineOutcome:
        if not (1 <= classification_rank <= 4):
            raise ValueError("classification_rank deve estar entre 1 e 4.")

        resolved_asset_id = asset_id or f"asset-{uuid.uuid4().hex}"
        received_at = _utc_now_iso()

        # 1. Validate PDF magic bytes and size bounds BEFORE any storage/extraction.
        validate_pdf_bytes(pdf_bytes, max_bytes=self._max_pdf_bytes)
        original_sha256 = hashlib.sha256(pdf_bytes).hexdigest()

        # 2. Record mandatory MEDIA_RECEIVED audit event (fail-closed).
        self._audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_RECEIVED",
                actor=actor,
                outcome="ALLOWED",
                asset_id=resolved_asset_id,
                detail=(
                    f"PDF recebido (origin={asset_origin.value}, "
                    f"bytes={len(pdf_bytes)}, sha256={original_sha256})."
                ),
                timestamp_utc=received_at,
            )
        )

        # 3. Store bytes and confirm retrievability + SHA-256 read-back.
        try:
            written = self._blob_store.put(data=pdf_bytes, expected_sha256=original_sha256)
            if not written.read_back_verified or written.sha256 != original_sha256:
                raise BlobIntegrityError(
                    "Armazenamento não confirmou read-back SHA-256 válido.",
                    code="READ_BACK_UNVERIFIED",
                )
            retrieved = self._blob_store.get(
                object_key=written.object_key,
                expected_sha256=original_sha256,
            )
            if retrieved.sha256 != original_sha256 or retrieved.byte_size != len(pdf_bytes):
                raise BlobIntegrityError(
                    "Recuperação do ficheiro armazenado falhou na verificação de integridade.",
                    code="READ_BACK_SHA256_MISMATCH",
                )
        except BlobStorageError as exc:
            self._audit_best_effort(
                CustodyAuditRecord(
                    event="MEDIA_STORAGE_FAILED",
                    actor=actor,
                    outcome="DENIED",
                    asset_id=resolved_asset_id,
                    detail=f"Falha de armazenamento ({exc.code}): {exc.message}",
                    timestamp_utc=_utc_now_iso(),
                )
            )
            raise

        asset = MediaAsset(
            asset_id=resolved_asset_id,
            filename=filename,
            asset_origin=asset_origin,
            storage_status=written.storage_status,
            storage_backend=written.storage_backend,
            object_key=written.object_key,
            sha256=original_sha256,
            byte_size=len(pdf_bytes),
            mime_verified="application/pdf",
            classification_rank=classification_rank,
            received_at=received_at,
            created_by=actor,
        )

        self._audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_STORED",
                actor=actor,
                outcome="ALLOWED",
                asset_id=asset.asset_id,
                detail=(
                    f"Armazenamento confirmado (status={asset.storage_status.value}, "
                    f"backend={asset.storage_backend}, sha256={asset.sha256})."
                ),
                timestamp_utc=_utc_now_iso(),
            )
        )

        # 4. Track job via existing task_jobs contract (if injected).
        job_id: str | None = None
        if self._job_port is not None:
            job = self._job_port.create_job(job_type="media.pdf.extract", actor=actor)
            job_id = job.job_id
            self._job_port.update_job(job_id=job_id, status="running", progress=25)

        # 5. Extract native text from the verified read-back bytes.
        extraction = self._pdf_extractor.extract_text(
            asset_id=asset.asset_id,
            pdf_bytes=retrieved.data,
            expected_sha256=original_sha256,
        )

        # 6. If no native text layer exists, consult OCR engine honestly (never fake text).
        if (
            extraction.extraction_status == ExtractionStatus.UNAVAILABLE
            and extraction.error_code == "NO_NATIVE_TEXT_LAYER"
        ):
            empty_pages = tuple(p.page_number for p in extraction.pages if not p.has_text)
            ocr = self._ocr_engine.ocr_pages(
                asset_id=asset.asset_id,
                pdf_bytes=retrieved.data,
                expected_sha256=original_sha256,
                page_numbers=empty_pages,
            )
            if ocr.extraction_status == ExtractionStatus.COMPLETED and ocr.pages:
                extraction = ExtractionResult(
                    source_asset_id=asset.asset_id,
                    source_sha256=original_sha256,
                    extractor_mode=ocr.extractor_mode,
                    extraction_status=ocr.extraction_status,
                    extractor_name=ocr.extractor_name,
                    extractor_version=ocr.extractor_version,
                    pages=ocr.pages,
                    page_count=len(ocr.pages),
                    extracted_char_count=sum(p.char_count for p in ocr.pages),
                    processed_at=ocr.processed_at,
                )
            else:
                extraction = ExtractionResult(
                    source_asset_id=asset.asset_id,
                    source_sha256=original_sha256,
                    extractor_mode=ocr.extractor_mode,
                    extraction_status=ocr.extraction_status,
                    extractor_name=ocr.extractor_name,
                    extractor_version=ocr.extractor_version,
                    pages=extraction.pages,
                    page_count=extraction.page_count,
                    extracted_char_count=0,
                    processed_at=ocr.processed_at,
                    error_code=ocr.error_code or "OCR_UNAVAILABLE",
                    error_detail=ocr.error_detail or extraction.error_detail,
                )

        if self._job_port is not None and job_id is not None:
            final_job_status = _job_status_for_extraction(extraction.extraction_status)
            self._job_port.update_job(
                job_id=job_id,
                status=final_job_status,
                progress=100,
                error=extraction.error_code,
                result_summary=(
                    f"mode={extraction.extractor_mode.value} "
                    f"status={extraction.extraction_status.value} "
                    f"pages={extraction.page_count}"
                ),
            )

        self._audit_port.record(
            CustodyAuditRecord(
                event=(
                    "MEDIA_EXTRACTED"
                    if extraction.extraction_status
                    in (ExtractionStatus.COMPLETED, ExtractionStatus.PARTIAL)
                    else "MEDIA_EXTRACTION_UNAVAILABLE"
                ),
                actor=actor,
                outcome=(
                    "ALLOWED"
                    if extraction.extraction_status
                    in (ExtractionStatus.COMPLETED, ExtractionStatus.PARTIAL)
                    else "INFO"
                ),
                asset_id=asset.asset_id,
                detail=(
                    f"mode={extraction.extractor_mode.value} "
                    f"status={extraction.extraction_status.value} "
                    f"extractor={extraction.extractor_name}@{extraction.extractor_version} "
                    f"pages={extraction.page_count}."
                ),
                timestamp_utc=_utc_now_iso(),
            )
        )

        provenance = Provenance(
            source_asset_id=asset.asset_id,
            sha256=asset.sha256,
            extractor_name=extraction.extractor_name,
            extractor_version=extraction.extractor_version,
            processed_at=extraction.processed_at,
            byte_size=asset.byte_size,
            mime_verified=asset.mime_verified,
            notes="SHA-256 identifica os bytes; não prova autenticidade documental.",
        )

        return MediaPipelineOutcome(
            asset=asset,
            extraction=extraction,
            asset_badges=derive_asset_badges(asset.asset_origin, asset.storage_status),
            extraction_badges=derive_extraction_badges(
                extraction.extractor_mode, extraction.extraction_status
            ),
            provenance=provenance,
            job_id=job_id,
        )

    def check_promotion_guard(
        self,
        *,
        req: PromotionCheckRequest,
        actor: str,
    ) -> PromotionCheckDecision:
        """Evaluate promotion preconditions fail-closed (never promotes in Stage 1)."""
        decision = evaluate_promotion_eligibility(req)
        self._audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_PROMOTION_DENIED",
                actor=actor,
                outcome="DENIED",
                asset_id=req.asset.asset_id,
                detail=f"code={decision.reason_code}: {decision.detail}",
                timestamp_utc=_utc_now_iso(),
            )
        )
        return decision

    def _audit_best_effort(self, record: CustodyAuditRecord) -> None:
        try:
            self._audit_port.record(record)
        except Exception:
            # Preserve the primary storage failure error without swallowing it.
            pass
